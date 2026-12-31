package org.mewedge.standby;

/** All transitions on the main thread. Stopping never grants a new generation. */
final class Session {
    private long wifi;
    private Object links;
    private boolean draining;
    boolean begin(long handle, boolean bound, boolean authorized, Object snapshot) {
        if (wifi != 0 || draining || handle == 0 || !bound || !authorized || snapshot == null)
            return false;
        wifi = handle;
        links = snapshot;
        return true;
    }
    boolean check(long current, boolean ready, Object currentLinks) {
        if (wifi == 0)
            return false;
        if (current == wifi && ready && links.equals(currentLinks))
            return true;
        draining = true;
        wifi = 0;
        links = null;
        return false;
    }
    void finished() {
        wifi = 0;
        links = null;
        draining = false;
    }
}
