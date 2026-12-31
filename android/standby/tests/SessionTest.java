package org.mewedge.standby;
public class SessionTest {
    public static void main(String[] args) {
        Session s = new Session();
        assert !s.begin(0, true, true);
        assert !s.begin(7, false, true);
        assert !s.begin(7, true, false);
        assert s.begin(7, true, true);
        assert !s.begin(8, true, true);
        assert s.check(7, true);
        assert !s.check(8, true);
        assert !s.check(7, true);
        assert !s.begin(8, true, true);
        s.finished();
        assert s.begin(8, true, true);
        assert !s.check(8, false);
        assert !s.check(8, true);
        System.out.println("PASS bound device, explicit start, network change and stop latch");
    }
}
