package org.mewedge.standby;

import android.app.*;
import android.content.*;
import android.graphics.Color;
import android.net.*;
import android.os.*;
import android.view.*;
import android.widget.*;

/** Signed binding on a dedicated origin. Only isolated transport builds declare a relay service. */
public final class LabActivity extends Activity {
    private final Handler main = new Handler(Looper.getMainLooper());
    private String origin, terms;
    private boolean lab;
    private TextView versions;
    private Button loadTerms;
    private Network approved;
    private LinkProperties approvedLinks;
    private ConnectivityManager cm;
    private CheckBox consent;
    private TextView key;
    private TextView status, network;
    private Button action, forget, copyId;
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
        return Device.state.equals("bound");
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
        boolean fresh = Device.state.equals("new"), pending = Device.state.equals("pending"),
                locked = Device.state.equals("locked");
        String prompt = bound ? "设备已绑定"
            : pending         ? "绑定待确认"
            : fresh           ? "等待绑定设备"
                              : "注销待确认，转发已禁用";
        status.setText(locked                       ? "设备密钥不可用，请在门户撤销旧设备"
                : TransferService.message.isEmpty() ? prompt
                                                    : TransferService.message);
        if (!Device.id.contentEquals(key.getText()))
            key.setText(Device.id);
        network.setText(
            n == null ? "请检查电源、温度及非计费 Wi-Fi" : "Wi-Fi 已验证   ·   已接电   ·   温度正常");
        copyId.setVisibility(!lab && fresh && !Device.id.isEmpty() ? View.VISIBLE : View.GONE);
        invite.setVisibility(fresh ? View.VISIBLE : View.GONE);
        loadTerms.setVisibility(fresh && terms == null ? View.VISIBLE : View.GONE);
        loadTerms.setEnabled(!busy && n != null);
        boolean show = fresh || pending || (bound && lab);
        consent.setVisibility(show && !pending ? View.VISIBLE : View.GONE);
        action.setVisibility(show ? View.VISIBLE : View.GONE);
        consent.setEnabled(n != null && !busy && (bound || terms != null));
        action.setText(running ? "立即停止"
                : pending      ? "恢复绑定"
                : bound        ? "开始隔离转发"
                               : "确认绑定本机");
        action.setEnabled(
            running || (!busy && n != null && (pending || (approved != null && consent.isChecked()))));
        action.setAlpha(action.isEnabled() ? 1f : 0.45f);
        forget.setVisibility(!busy && (bound || locked || pending || Device.state.equals("revoking"))
                ? View.VISIBLE
                : View.GONE);
        forget.setText(locked ? "清除不可用的本地数据"
                : pending     ? "放弃恢复绑定"
                : bound       ? "注销本机"
                              : "重试注销");
    }
    private void change(Network n, String command, String code) {
        if (TransferService.busy)
            return;
        if (n == null || !n.equals(Host.ready(this)) || !cm.bindProcessToNetwork(n)) {
            if (command.equals("unregister")) {
                reset();
                try {
                    Device.queueWithdrawal(new Vault(this));
                    TransferService.message = "注销待确认，转发已禁用。请接电并连接非计费 Wi-Fi 后重试";
                } catch (Exception e) {
                    TransferService.message = "注销未完成，请在门户撤销";
                }
                Device.refresh(this);
                refresh();
                return;
            }
            TransferService.message = "请连接可用的非计费 Wi-Fi 并检查电源";
            return;
        }
        reset();
        TransferService.busy = true;
        TransferService.message = "正在确认设备状态";
        invite.setText("");
        String accepted = terms;
        refresh();
        new Thread(() -> {
            String result = Device.change(getApplicationContext(), command, code, accepted, lab);
            main.post(() -> {
                cm.bindProcessToNetwork(null);
                Device.refresh(this);
                TransferService.busy = false;
                TransferService.message = result;
                if (Device.state.equals("new")) {
                    terms = null;
                    versions.setText("");
                }
                refresh();
            });
        }, "device").start();
    }
    private void withdraw() {
        if (TransferService.busy)
            return;
        String state = Device.state;
        boolean pending = state.equals("pending");
        boolean localOnly = pending || state.equals("locked");
        new AlertDialog.Builder(this)
            .setMessage(pending
                    ? "请先在门户确认未绑定或已撤销。清除本地凭据后无法恢复旧绑定，也不会撤销服务端授权。"
                    : localOnly ? "无法使用本机密钥。清除后请务必在门户撤销旧设备。"
                                : "确认停止本机贡献并撤销服务端授权？注销后再次绑定需新绑定码。")
            .setNegativeButton("取消", null)
            .setPositiveButton(localOnly ? "仅清除本地" : "确认注销",
                (d, w) -> {
                    if (TransferService.busy || !state.equals(Device.state))
                        return;
                    if (!localOnly) {
                        change(Host.ready(this), "unregister", "");
                        return;
                    }
                    try {
                        new Vault(this).erase();
                        TransferService.message = "本地已清除，请在门户撤销旧设备";
                        recreate();
                    } catch (Exception e) {
                        TransferService.message = "清除失败";
                    }
                })
            .show();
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
        if (Device.state.equals("pending")) {
            change(n, "recover", "");
            return;
        }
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
            try {
                startForegroundService(new Intent(this, TransferService.class)
                                           .setAction("start")
                                           .putExtra("links", snapshot)
                                           .putExtra("wifi", n.getNetworkHandle()));
            } catch (IllegalStateException | SecurityException e) {
                TransferService.message = "请回到前台并检查系统限制";
            }
            return;
        }
        if (terms == null)
            return;
        String code = invite.getText().toString().trim();
        if (!code.matches("inv-[0-9a-fA-F]{36}")) {
            invite.setError("请输入本机专属邀请码");
            return;
        }
        change(n, "bind", code);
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
        boolean emulator = getPackageName().equals("org.mewedge.standby.lab");
        boolean trial = getPackageName().equals("org.mewedge.standby.trial");
        lab = emulator || trial;
        origin = Host.asset(this, "origin");
        if ((emulator && !Build.HARDWARE.equals("ranchu"))
            || (trial && (Build.HARDWARE.equals("ranchu") || !origin.equals("https://127.0.0.1:19467")))
            || !Host.initialize(getApplicationContext())) {
            finish();
            return;
        }
        if (!TransferService.busy) {
            Device.refresh(this);
            if (lab && bound() && TransferService.interrupted(this))
                TransferService.message = "设备已绑定 · 上次转发中断，请重新确认";
        }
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
        key = text(page, Device.id, 14, ink);
        key.setTextIsSelectable(true);
        copyId = new Button(this);
        copyId.setText("复制本机标识");
        copyId.setOnClickListener(v -> {
            if (Device.state.equals("new") && Device.id.matches("[0-9a-f]{64}"))
                getSystemService(ClipboardManager.class)
                    .setPrimaryClip(ClipData.newPlainText("本机公开标识", Device.id));
        });
        page.addView(copyId);
        invite = new EditText(this);
        invite.setHint("本机专属邀请码");
        invite.setSingleLine();
        invite.setInputType(0x81);
        invite.setSaveEnabled(false);
        invite.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        page.addView(invite);
        text(page, origin, 13, ink);
        text(page,
            trial ? "仅通过当前 Wi-Fi 连接专用网关，转发至固定回环测试源站。最长 15 分钟，可随时停止。无调度和积分。"
                : emulator ? "仅连接模拟器固定测试源站。后台运行最多 15 分钟，切换网络即停止。无调度和积分。"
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
        page.addView(forget);
        forget.setOnClickListener(v -> withdraw());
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
