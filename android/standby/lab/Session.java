package org.mewedge.standby;

/** All transitions on the main thread. Stopping never grants a new generation. */
final class Session {
    private long wifi;
    private boolean draining;
    boolean begin(long handle, boolean bound, boolean authorized) {
        if (wifi != 0 || draining || handle == 0 || !bound || !authorized)
            return false;
        wifi = handle;
        return true;
    }
    boolean check(long current, boolean ready) {
        if (wifi == 0)
            return false;
        if (current == wifi && ready)
            return true;
        draining = true;
        wifi = 0;
        return false;
    }
    void finished() {
        wifi = 0;
        draining = false;
    }
}
