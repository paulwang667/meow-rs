package org.mewedge.standby;

public final class ReadinessTest {
    public static void main(String[] args) {
        Readiness gate = new Readiness();
        // No enrollment, traffic or permissions carried across network epochs.
        assert !gate.arm(7, false, true, true, true);
        assert !gate.arm(7, true, false, true, true);
        assert !gate.arm(7, true, true, false, true);
        assert !gate.arm(7, true, true, true, false);
        assert gate.arm(7, true, true, true, true);
        assert gate.observe(7, true, true, true, true);
        assert !gate.observe(8, true, true, true, true);
        assert !gate.observe(7, true, true, true, true);
        for (int i = 0; i < 4; i++) {
            assert gate.arm(7, true, true, true, true);
            assert !gate.observe(7, i != 0, i != 1, i != 2, i != 3);
            assert !gate.observe(7, true, true, true, true);
        }
        assert gate.arm(9, true, true, true, true);
        gate.stop();
        assert !gate.observe(9, true, true, true, true);
        assert !gate.arm(0, true, true, true, true);
        System.out.println("PASS deny on network epoch change, charge, thermal, consent, metering, stop");
    }
}
