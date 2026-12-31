package org.mewedge.standby;

import android.app.*;
import android.content.*;
import android.net.*;
import android.os.*;

/** One explicitly started test transfer. Keep the process pinned until Rust drops its runtime. */
public final class TransferService extends Service {
    static boolean busy;
    static String message = "";
    static TransferService owner;
    static final Session gate = new Session();
    private final Handler main = new Handler(Looper.getMainLooper());
    private ConnectivityManager cm;
    private PowerManager power;
    private Network wifi;
    private long deadline;
    private boolean registered, stopped, established;
    private final BroadcastReceiver battery = new BroadcastReceiver() {
        @Override
        public void onReceive(Context c, Intent i) {
            if (!Host.powered(i))
                end("已断电");
        }
    };
    private final PowerManager.OnThermalStatusChangedListener heat = level -> {
        if (level >= PowerManager.THERMAL_STATUS_MODERATE)
            end("等待降温");
    };
    private final ConnectivityManager.NetworkCallback watch = new ConnectivityManager.NetworkCallback() {
        @Override
        public void onAvailable(Network n) {
            if (!n.equals(wifi))
                end("网络已切换");
        }
        @Override
        public void onLinkPropertiesChanged(Network n, LinkProperties links) {
            if (!gate.check(n.getNetworkHandle(), wifi.equals(n), links))
                end("Wi-Fi 链路变化");
        }
        @Override
        public void onBlockedStatusChanged(Network n, boolean blocked) {
            if (n.equals(wifi) && blocked)
                end("系统限制网络访问");
        }
        @Override
        public void onLosing(Network n, int ms) {
            if (n.equals(wifi))
                end("Wi-Fi 即将断开");
        }
        @Override
        public void onLost(Network n) {
            if (n.equals(wifi))
                end("Wi-Fi 已断开");
        }
        @Override
        public void onCapabilitiesChanged(Network n, NetworkCapabilities c) {
            if (!n.equals(wifi) || !Host.safe(c))
                end("网络条件变化");
        }
    };
    private final Runnable check = new Runnable() {
        @Override
        public void run() {
            if (stopped)
                return;
            if (SystemClock.elapsedRealtime() >= deadline) {
                end("已达到演练时限");
                return;
            }
            if (!allowed()) {
                end("系统限制或通知关闭");
                return;
            }
            Network now = Host.ready(TransferService.this);
            if (!gate.check(now == null ? 0 : now.getNetworkHandle(),
                    wifi.equals(cm.getBoundNetworkForProcess()), cm.getLinkProperties(wifi))) {
                end("待机条件变化");
                return;
            }
            int status = Host.status();
            established |= status == Host.RUNNING;
            // An explicit hold on an established transport is not a connection loss.
            if (!gate.track(SystemClock.elapsedRealtime(), established && status != Host.CONNECTING)) {
                end(status == Host.HELD ? "授权等待超时，请核对门户暂停状态" : "网关连接超时，请检查网络");
                return;
            }
            message = status == Host.RUNNING ? "转发服务运行中"
                : status == Host.HELD        ? (established ? "已暂停转发" : "等待转发授权")
                                             : "正在连接网关";
            main.postDelayed(this, 500);
        }
    };
    private boolean allowed() {
        NotificationManager nm = getSystemService(NotificationManager.class);
        NotificationChannel channel = nm.getNotificationChannel("transfer");
        return nm.areNotificationsEnabled() && channel != null
            && channel.getImportance() != NotificationManager.IMPORTANCE_NONE
            && !getSystemService(ActivityManager.class).isBackgroundRestricted() && !power.isPowerSaveMode()
            && !power.isDeviceIdleMode();
    }
    private Notification notification() {
        NotificationManager nm = getSystemService(NotificationManager.class);
        nm.createNotificationChannel(
            new NotificationChannel("transfer", "隔离转发", NotificationManager.IMPORTANCE_LOW));
        PendingIntent stop = PendingIntent.getService(this, 1,
            new Intent(this, TransferService.class).setAction("stop"), PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(this, "transfer")
            .setSmallIcon(android.R.drawable.stat_sys_upload)
            .setContentTitle("MewEdge · 隔离转发")
            .setContentText("仅限已确认的 Wi-Fi，最长 15 分钟")
            .setOngoing(true)
            .setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
            .addAction(new Notification.Action.Builder(null, "立即停止", stop).build())
            .build();
    }
    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null || !"start".equals(intent.getAction())) {
            end("手动停止");
            stopSelf();
            return START_NOT_STICKY;
        }
        if (owner != null)
            return START_NOT_STICKY;

        wifi = Host.ready(this);
        cm = getSystemService(ConnectivityManager.class);
        power = getSystemService(PowerManager.class);
        Notification notice = notification();
        LinkProperties links = intent.getParcelableExtra("links", LinkProperties.class);
        if (!Host.initialize(getApplicationContext()) || busy || wifi == null || links == null
            || !links.equals(cm.getLinkProperties(wifi))
            || wifi.getNetworkHandle() != intent.getLongExtra("wifi", 0) || !allowed()) {
            message = "请重新确认当前网络和通知授权";
            stopSelf();
            return START_NOT_STICKY;
        }
        try {
            startForeground(51, notice);
        } catch (IllegalStateException | SecurityException e) {
            message = "系统不允许前台运行";
            stopSelf();
            return START_NOT_STICKY;
        }
        if (!cm.bindProcessToNetwork(wifi)
            || !gate.begin(wifi.getNetworkHandle(), wifi.equals(cm.getBoundNetworkForProcess()),
                links.equals(cm.getLinkProperties(wifi)), links)
            || !Device.prepare(this)) {
            gate.finished();
            cm.bindProcessToNetwork(null);
            message = "无法启动，请核对绑定";
            stopSelf();
            return START_NOT_STICKY;
        }
        busy = true;
        owner = this;
        message = "正在连接网关";
        cm.registerDefaultNetworkCallback(watch, main);
        power.addThermalStatusListener(getMainExecutor(), heat);
        registerReceiver(battery, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
        registered = true;
        deadline = SystemClock.elapsedRealtime() + 900000;
        check.run();
        main.postDelayed(() -> end("已达到演练时限"), 900000);
        new Thread(() -> {
            try {
                Host.run();
            } finally {
                main.post(this::finished);
            }
        }, "mewedge").start();
        return START_NOT_STICKY;
    }
    void end(String reason) {
        if (stopped || owner != this)
            return;
        stopped = true;
        gate.check(0, false, null);
        Host.stop();
        message = reason + " · 已停止";
        main.removeCallbacksAndMessages(null);
        if (registered) {
            registered = false;
            cm.unregisterNetworkCallback(watch);
            unregisterReceiver(battery);
            power.removeThermalStatusListener(heat);
        }
        stopForeground(STOP_FOREGROUND_REMOVE);
    }
    private void finished() {
        end("会话结束");
        cm.bindProcessToNetwork(null);
        gate.finished();
        owner = null;
        busy = false;
        stopSelf();
    }
    @Override
    public void onTimeout(int id) {
        end("已超时");
        stopSelf();
    }
    @Override
    public void onDestroy() {
        end("服务结束");
        super.onDestroy();
    }
    @Override
    public IBinder onBind(Intent i) {
        return null;
    }
}
