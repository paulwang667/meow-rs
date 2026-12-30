import unittest
from unittest.mock import patch
import probe


class ProbeTest(unittest.TestCase):
    def test_only_challenge_uses_device_specific_pilot_token(self):
        calls = []

        def send(site, action, family, body, key=None):
            calls.append((site, action, family, body, key))
            return dict(cp="one", www="two") if action == "challenge" else {"accepted": True}

        with patch.object(probe, "post", send):
            probe.run(dict(gateway="g", identity="e", token="secret", family=4), False)
        self.assertEqual([r[0] for r in calls], ["cp", "cp", "www"])
        self.assertEqual([r[4] for r in calls], ["secret", None, None])
        self.assertEqual([r[3]["ticket"] for r in calls[1:]], ["one", "two"])

    def test_no_follow_up_when_cooling_down(self):
        with patch.object(probe, "post", return_value={"reason":"cooldown"}) as request:
            probe.run(dict(gateway="g", identity="e", token="secret", family=4), False)
        self.assertEqual(request.call_count, 1)
