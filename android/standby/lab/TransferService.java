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
    // This marker records an incomplete shutdown, never permission to restart.
    static boolean interrupted(Context app) {
        return app.getSharedPreferences("transfer", MODE_PRIVATE).getBoolean("in_progress", false);
    }
    private boolean mark(boolean running) {
        return getSharedPreferences("transfer", MODE_PRIVATE)
            .edit()
            .putBoolean("in_progress", running)
            .commit();
    }
    private final BroadcastReceiver battery = new BroadcastReceiver() {
        @Override
        public void onReceive(Context c, Intent i) {
            if (!Intent.ACTION_BATTERY_CHANGED.equals(i.getAction())) {
                checkSystem();
                return;
            }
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
            if (!checkSystem())
                return;
            if (!notificationsAllowed()) {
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
    private final ActivityManager.MemoryInfo memory = new ActivityManager.MemoryInfo();
    private long nextMemoryCheck;
    private boolean lowMemory() {
        long now = SystemClock.elapsedRealtime();
        if (now >= nextMemoryCheck) {
            getSystemService(ActivityManager.class).getMemoryInfo(memory);
            nextMemoryCheck = now + 5000;
        }
        return memory.lowMemory;
    }
    private boolean restricted() {
        return power.isPowerSaveMode() || getSystemService(ActivityManager.class).isBackgroundRestricted();
    }
    private boolean checkSystem() {
        if (stopped || owner != this)
            return false;
        boolean idle = power.isDeviceIdleMode(), light = power.isDeviceLightIdleMode();
        boolean low = lowMemory();
        if (gate.systemReady(idle, light, restricted(), low))
            return true;
        end(low ? "系统内存紧张" : idle || light ? "系统进入休眠" : "系统限制后台运行");
        return false;
    }
    private boolean notificationsAllowed() {
        NotificationManager nm = getSystemService(NotificationManager.class);
        NotificationChannel channel = nm.getNotificationChannel("transfer");
        return nm.areNotificationsEnabled() && channel != null
            && channel.getImportance() != NotificationManager.IMPORTANCE_NONE;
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
        if (lowMemory()) {
            message = "系统内存紧张，请稍后再试";
            stopSelf();
            return START_NOT_STICKY;
        }
        if (!Host.initialize(getApplicationContext()) || busy || wifi == null || links == null
            || !links.equals(cm.getLinkProperties(wifi))
            || wifi.getNetworkHandle() != intent.getLongExtra("wifi", 0) || !notificationsAllowed()
            || restricted() || power.isDeviceIdleMode() || power.isDeviceLightIdleMode()) {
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
            || !mark(true) || !Device.prepare(this)) {
            mark(false);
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
        IntentFilter changes = new IntentFilter(Intent.ACTION_BATTERY_CHANGED);
        changes.addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED);
        changes.addAction(PowerManager.ACTION_DEVICE_LIGHT_IDLE_MODE_CHANGED);
        changes.addAction(PowerManager.ACTION_POWER_SAVE_MODE_CHANGED);
        registerReceiver(battery, changes, RECEIVER_NOT_EXPORTED);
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
        mark(false);
        owner = null;
        busy = false;
        stopSelf();
    }
    @SuppressWarnings("deprecation")
    @Override
    public void onTrimMemory(int level) {
        super.onTrimMemory(level);
        // UI_HIDDEN is an ordinary HOME action, not an instruction to stop.
        // RUNNING_CRITICAL can be injected by the test shell. Recent systems
        // need not deliver it, so lowMemory() is checked independently.
        if (level == TRIM_MEMORY_RUNNING_CRITICAL || level >= TRIM_MEMORY_BACKGROUND)
            end("系统内存紧张");
    }
    @Override
    public void onTimeout(int id, int type) {
        onTimeout(id);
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
