import unittest
from report import summarize, WEEK


class ReportTest(unittest.TestCase):
    def test_never_release_early_or_through_observation_gap(self):
        event = dict(at=100, input_fresh=True, directory_error=False, v1_unchanged=True,
                     wal_unchanged=True, rows={}, start=100, end=100+WEEK)
        self.assertEqual(summarize([event], 115)["state"], "OBSERVING")
        self.assertEqual(summarize([event], 100+WEEK)["state"], "HOLD")
        series = [dict(event, at=i, rows={k: dict(evidence=str(i//300), v1=False,
                       country="SG", candidate=False, credit=False, dispatch=False,
                       reasons=["hold"]) for k in "ab"}) for i in range(100, 100+WEEK, 30)]
        self.assertEqual(summarize(series, 100+WEEK)["state"], "REVIEW")
        series[1]["v1_unchanged"] = False
        self.assertEqual(summarize(series, 100+WEEK)["state"], "HOLD")

    def test_credit_or_missing_data_blocks_review(self):
        event = dict(at=100, input_fresh=True, directory_error=False, v1_unchanged=True,
                     wal_unchanged=True, rows={"a":dict(dispatch=False,credit=True,candidate=True,
                     reasons=[],v1=True,country="SG",evidence="x")},start=100,end=100+WEEK)
        self.assertEqual(summarize([event], 120)["state"], "HOLD")

    def test_stream_counts_only_in_window_and_fails_closed_without_input(self):
        event = dict(at=100, input_fresh=True, directory_error=False, v1_unchanged=True,
                     wal_unchanged=True, rows={}, start=100, end=100+WEEK)
        result = summarize(iter([event,dict(event,at=101+WEEK)]),100+WEEK)
        self.assertEqual(result["samples"], 1)
        self.assertEqual(summarize(iter([]), 100)["state"], "HOLD")
