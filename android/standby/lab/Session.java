package org.mewedge.standby;

/** All transitions on the main thread. Stopping never grants a new generation. */
final class Session {
    private long wifi;
    private Object links;
    private boolean draining;
    private long waitingSince = -1;

    // The foreground notification alone does not establish a usable session.
    boolean track(long now, boolean ready) {
        if (wifi == 0)
            return false;
        if (waitingSince >= 0 && now - waitingSince >= 25000)
            return check(0, false, null);
        if (ready)
            waitingSince = -1;
        else if (waitingSince < 0)
            waitingSince = now;
        return true;
    }
    boolean begin(long handle, boolean bound, boolean authorized, Object snapshot) {
        if (wifi != 0 || draining || handle == 0 || !bound || !authorized || snapshot == null)
            return false;
        wifi = handle;
        links = snapshot;
        return true;
    }
    boolean systemReady(boolean idle, boolean lightIdle, boolean restricted, boolean lowMemory) {
        if (idle || lightIdle || restricted || lowMemory)
            return check(0, false, null);
        return wifi != 0;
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
        waitingSince = -1;
    }
}
