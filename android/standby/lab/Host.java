package org.mewedge.standby;

import android.content.*;
import android.net.*;
import android.os.*;
import java.io.*;
import java.nio.charset.StandardCharsets;

final class Host {
    static {
        System.loadLibrary("meow_android_host");
    }
    static native boolean initialize(Context application);
    static native String identity(byte[] seed);
    static native boolean prepare(String dir, String ca, byte[] seed, String profile);
    static native String terms(String origin, String ca);
    static native String exchange(byte[] seed, String origin, String ca, String params, boolean lab);
    static final int CONNECTING = 0, HELD = 1, RUNNING = 2;
    static native int status();
    static native void run();
    static native void stop();
    static String directory(Context app) {
        return app.getDir("standby", Context.MODE_PRIVATE).getAbsolutePath();
    }
    static String ca(Context app) {
        return asset(app, "controller.pem");
    }
    static String asset(Context app, String file) {
        try (InputStream in = app.getAssets().open(file)) {
            return new String(in.readAllBytes(), StandardCharsets.US_ASCII);
        } catch (IOException e) {
            return "";
        }
    }
    static boolean safe(NetworkCapabilities c) {
        return c != null && c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
            && !c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
            && c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            && c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            && c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN);
    }
    static boolean powered(Intent i) {
        if (i == null)
            return false;
        int status = i.getIntExtra(BatteryManager.EXTRA_STATUS, -1);
        return i.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) > 0
            && (status == BatteryManager.BATTERY_STATUS_CHARGING
                || status == BatteryManager.BATTERY_STATUS_FULL);
    }
    static Network ready(Context app) {
        ConnectivityManager cm = app.getSystemService(ConnectivityManager.class);
        Network n = cm.getActiveNetwork();
        int heat = app.getSystemService(PowerManager.class).getCurrentThermalStatus();
        return n != null && safe(cm.getNetworkCapabilities(n)) && !cm.isActiveNetworkMetered()
                && powered(app.registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED)))
                && heat >= 0 && heat < PowerManager.THERMAL_STATUS_MODERATE
            ? n
            : null;
    }
}
