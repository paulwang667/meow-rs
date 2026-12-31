package org.mewedge.standby;

/** Local rehearsal only. A broken condition consumes the manual confirmation. */
final class Readiness {
    private long confirmedNetwork;

    boolean arm(long network, boolean charging, boolean wifi, boolean cool, boolean consent) {
        confirmedNetwork = network;
        return observe(network, charging, wifi, cool, consent);
    }

    boolean observe(long network, boolean charging, boolean wifi, boolean cool, boolean consent) {
        if (network == 0 || network != confirmedNetwork || !charging || !wifi || !cool || !consent) {
            stop();
        }
        return confirmedNetwork != 0;
    }

    void stop() {
        confirmedNetwork = 0;
    }
}
