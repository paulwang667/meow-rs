package org.mewedge.standby;
public class SessionTest {
    public static void main(String[] args) {
        Session s = new Session();
        assert !s.begin(0, true, true, "link-A");
        assert !s.begin(7, false, true, "link-A");
        assert !s.begin(7, true, false, "link-A");
        assert s.begin(7, true, true, "link-A");
        assert !s.begin(8, true, true, "link-A");
        assert s.check(7, true, "link-A");
        assert !s.check(8, true, "link-A");
        assert !s.check(7, true, "link-A");
        assert !s.begin(8, true, true, "link-A");
        s.finished();
        assert s.begin(8, true, true, "link-A");
        assert !s.check(8, false, "link-A");
        assert !s.check(8, true, "link-A");
        s.finished();
        assert !s.begin(8, true, true, null);
        assert s.begin(8, true, true, "link-A");
        assert !s.check(8, true, "link-B");
        assert !s.check(8, true, "link-A");
        System.out.println("PASS bound device, explicit start, network change and stop latch");
    }
}
