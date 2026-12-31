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
        s.finished();
        assert s.begin(7, true, true, "A");
        assert s.track(100, false);
        assert s.track(25099, false);
        assert !s.track(25100, false);
        assert !s.track(25101, true);
        s.finished();
        assert s.begin(7, true, true, "A");
        assert s.track(30000, false);
        assert s.track(31000, true);
        assert s.track(80000, false);
        assert s.track(90000, true);
        assert s.track(120000, false);
        assert !s.track(145000, true);
        System.out.println("PASS bound device, explicit start, network change and stop latch");
    }
}
