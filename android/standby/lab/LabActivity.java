package org.mewedge.standby;

import android.app.*;
import android.content.*;
import android.graphics.Color;
import android.net.*;
import android.os.*;
import android.view.*;
import android.widget.*;
import java.io.File;

/** Signed binding on a dedicated origin. Only the emulator flavor declares a relay service. */
public final class LabActivity extends Activity {
    private final Handler main = new Handler(Looper.getMainLooper());
    private String root, origin, terms;
    private boolean lab;
    private TextView versions;
    private Button loadTerms;
    private Network approved;
    private LinkProperties approvedLinks;
    private ConnectivityManager cm;
    private CheckBox consent;
    private TextView status, network;
    private Button action, forget;
    private EditText invite;
    private final Runnable poll = new Runnable() {
        @Override
        public void run() {
            refresh();
            main.postDelayed(this, 500);
        }
    };
    private final ConnectivityManager.NetworkCallback watch = new ConnectivityManager.NetworkCallback() {
        @Override
        public void onLinkPropertiesChanged(Network n, LinkProperties links) {
            if (n.equals(approved) && !links.equals(approvedLinks))
                reset();
        }
        @Override
        public void onLost(Network n) {
            if (n.equals(approved))
                reset();
        }
        @Override
        public void onAvailable(Network n) {
            if (!n.equals(approved))
                reset();
        }
        @Override
        public void onCapabilitiesChanged(Network n, NetworkCapabilities c) {
            if (!Host.safe(c))
                reset();
        }
    };
    private boolean bound() {
        return new File(root, "edge.json").isFile();
    }
    private void reset() {
        approved = null;
        approvedLinks = null;
        consent.setChecked(false);
    }
    private void refresh() {
        Network n = Host.ready(this);
        boolean busy = TransferService.busy, running = TransferService.owner != null;
        boolean bound = bound();
        if (n == null || !n.equals(approved) || approvedLinks == null
            || !approvedLinks.equals(cm.getLinkProperties(n)) || busy)
            reset();
        status.setText(TransferService.message.isEmpty() ? (bound ? "设备已绑定" : "等待绑定设备")
                                                         : TransferService.message);
        network.setText(
            n == null ? "请检查电源、温度及非计费 Wi-Fi" : "Wi-Fi 已验证   ·   已接电   ·   温度正常");
        invite.setVisibility(bound ? View.GONE : View.VISIBLE);
        loadTerms.setVisibility(!bound && terms == null ? View.VISIBLE : View.GONE);
        loadTerms.setEnabled(!busy && n != null);
        consent.setVisibility(bound && !lab ? View.GONE : View.VISIBLE);
        action.setVisibility(bound && !lab ? View.GONE : View.VISIBLE);
        consent.setEnabled(n != null && !busy && (bound || terms != null));
        action.setText(running ? "立即停止" : bound ? "开始隔离转发" : "确认绑定本机");
        action.setEnabled(running || (!busy && approved != null && consent.isChecked()));
        forget.setVisibility(bound && !busy ? View.VISIBLE : View.GONE);
    }
    private void requestTerms() {
        Network n = Host.ready(this);
        if (n == null || TransferService.busy || !cm.bindProcessToNetwork(n))
            return;
        TransferService.busy = true;
        TransferService.message = "读取协议中";
        refresh();
        new Thread(() -> {
            String result = Host.terms(origin, Host.ca(this));
            main.post(() -> {
                cm.bindProcessToNetwork(null);
                TransferService.busy = false;
                TransferService.message = "读取失败，请重试";
                if (result == null || !n.equals(Host.ready(this)))
                    return;
                try {
                    org.json.JSONObject obj = new org.json.JSONObject(result);
                    versions.setText("设备协议 " + obj.getString("agreement_version") + " · 服务条款 "
                        + obj.getString("terms_version"));
                    terms = result;
                    TransferService.message = "";
                } catch (org.json.JSONException ignored) {
                }
            });
        }, "terms").start();
    }
    private void act() {
        if (TransferService.owner != null) {
            TransferService.owner.end("手动停止");
            return;
        }
        Network n = Host.ready(this);
        if (n == null || !n.equals(approved) || approvedLinks == null
            || !approvedLinks.equals(cm.getLinkProperties(n)) || !consent.isChecked()
            || TransferService.busy) {
            reset();
            return;
        }
        LinkProperties snapshot = approvedLinks;
        reset();
        if (bound()) {
            if (!lab)
                return;
            if (!getSystemService(NotificationManager.class).areNotificationsEnabled()) {
                requestPermissions(new String[] {android.Manifest.permission.POST_NOTIFICATIONS}, 1);
                return;
            }
            startForegroundService(new Intent(this, TransferService.class)
                                       .setAction("start")
                                       .putExtra("links", snapshot)
                                       .putExtra("wifi", n.getNetworkHandle()));
            return;
        }
        if (terms == null)
            return;
        String code = invite.getText().toString().trim();
        if (!code.matches("inv-[0-9a-fA-F]{36}")) {
            invite.setError("请输入本机专属邀请码");
            return;
        }
        if (!cm.bindProcessToNetwork(n)) {
            TransferService.message = "无法锁定 Wi-Fi";
            return;
        }
        TransferService.busy = true;
        TransferService.message = "正在绑定";
        invite.setText("");
        refresh();
        new Thread(() -> {
            boolean ok = Host.enroll(root, code, Host.ca(this), origin, terms, lab);
            main.post(() -> {
                cm.bindProcessToNetwork(null);
                TransferService.busy = false;
                TransferService.message = ok ? "设备已绑定" : "绑定失败，请重新读取协议并核对绑定码";
                if (!ok) {
                    terms = null;
                    versions.setText("");
                }
            });
        }, "join").start();
    }
    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }
    private TextView text(LinearLayout page, String content, int size, int color) {
        TextView t = new TextView(this);
        t.setText(content);
        t.setTextSize(size);
        t.setTextColor(color);
        t.setPadding(0, dp(9), 0, dp(9));
        page.addView(t);
        return t;
    }
    @Override
    public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        cm = getSystemService(ConnectivityManager.class);
        lab = getPackageName().equals("org.mewedge.standby.lab");
        origin = Host.asset(this, "origin");
        if ((lab && !Build.HARDWARE.equals("ranchu")) || !Host.initialize(getApplicationContext())) {
            finish();
            return;
        }
        root = Host.directory(this);
        int ink = 0xff103b37, green = 0xff00775c;
        ScrollView view = new ScrollView(this);
        view.setBackgroundColor(0xfff2f6f5);
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setPadding(dp(22), dp(48), dp(22), dp(42));
        view.addView(page);
        text(page, lab ? "MewEdge   /   Android 联调" : "MewEdge   /   设备绑定", 17, green)
            .setTypeface(null, 1);
        status = text(page, "", 24, ink);
        status.setTypeface(null, 1);
        network = text(page, "", 14, green);
        text(page, "本机标识   ·   在门户选择 Android 设备获取绑定码", 14, ink);
        String id = Host.identity(root);
        if (id == null) {
            finish();
            return;
        }
        TextView key = text(page, id, 14, ink);
        key.setTextIsSelectable(true);
        invite = new EditText(this);
        invite.setHint("本机专属邀请码");
        invite.setSingleLine();
        invite.setInputType(0x81);
        invite.setSaveEnabled(false);
        invite.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        page.addView(invite);
        text(page, origin, 13, ink);
        text(page,
            lab ? "仅连接模拟器固定测试源站。后台运行最多 15 分钟，切换网络即停止。无调度和积分。"
                : "只绑定本人设备，不启动转发，不参与调度或积分结算。",
            14, ink);
        versions = text(page, "", 13, green);
        loadTerms = new Button(this);
        loadTerms.setText("读取绑定协议版本");
        loadTerms.setOnClickListener(v -> requestTerms());
        page.addView(loadTerms);
        consent = new CheckBox(this);
        consent.setSaveEnabled(false);
        consent.setTextColor(ink);
        consent.setText("我拥有本机及当前 Wi-Fi 的使用权限，同意所示版本的设备协议与服务条款");
        consent.setOnClickListener(v -> {
            approved = consent.isChecked() ? Host.ready(this) : null;
            approvedLinks = approved == null ? null : cm.getLinkProperties(approved);
            refresh();
        });
        page.addView(consent);
        action = new Button(this);
        action.setOnClickListener(v -> act());
        page.addView(action);
        action.setBackgroundTintList(android.content.res.ColorStateList.valueOf(green));
        action.setTextColor(Color.WHITE);
        forget = new Button(this);
        forget.setText("清除本机绑定");
        page.addView(forget);
        forget.setOnClickListener(v
            -> new AlertDialog.Builder(this)
                   .setMessage("本地凭据将清除，服务端授权需在门户另行撤销。")
                   .setNegativeButton("取消", null)
                   .setPositiveButton("清除",
                       (d, which) -> {
                           if (TransferService.busy)
                               return;
                           reset();
                           for (String file : new String[] {"edge.json", "admission", "edge.key"}) {
                               File f = new File(root, file);
                               if (f.exists() && !f.delete()) {
                                   TransferService.message = "清除失败";
                                   return;
                               }
                           }
                           TransferService.message = "";
                           recreate();
                       })
                   .show());
        setContentView(view);
    }
    @Override
    public void onResume() {
        super.onResume();
        cm.registerDefaultNetworkCallback(watch, main);
        poll.run();
    }
    @Override
    public void onPause() {
        main.removeCallbacks(poll);
        cm.unregisterNetworkCallback(watch);
        reset();
        super.onPause();
    }
}
