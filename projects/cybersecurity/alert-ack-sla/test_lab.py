from datetime import datetime
import base64
import json
import unittest
from lab import run


def event(event, stamp, alert_id="A", severity="critical"):
    return dict(event=event, timestamp=stamp, alert_id=alert_id, severity=severity)


def payload(*rows, **options):
    return {"text": "\n".join(map(json.dumps, rows)), "files": [], "options": {"as_of": "2026-01-01T00:10:00Z", **options}}


class SLA(unittest.TestCase):
    def test_unsorted_and_exact_boundary_timezone(self):
        out = run(payload(event("ack", "2026-01-01T05:35:00+05:30"), event("open", "2026-01-01T00:00:00Z")))
        self.assertEqual(out["alert_counts"]["on_time"], 1)
        self.assertEqual(out["alerts"][0]["elapsed_seconds"], 300)

    def test_late_unknown_early_and_future(self):
        out = run(payload(event("open", "2026-01-01T00:01:00Z"),
                          event("ack", "2026-01-01T00:00:00Z"),
                          event("ack", "2026-01-01T00:07:00Z"),
                          event("ack", "2026-01-01T00:07:00Z", "other"),
                          event("ack", "2026-01-01T00:11:00Z")))
        self.assertEqual(out["alerts"][0]["status"], "late")
        for name in ("unmatched_ack_events", "ack_events_before_open", "events_after_cutoff"):
            self.assertEqual(out[name], 1)

    def test_open_censored_and_denominator(self):
        out = run(payload(event("open", "2026-01-01T00:04:00Z"), event("open", "2026-01-01T00:09:00Z", "B")))
        self.assertEqual([r["status"] for r in out["alerts"]], ["open_overdue", "open_within_target"])
        self.assertTrue(all(r["right_censored"] for r in out["alerts"]))
        self.assertEqual(out["on_time_fraction_among_decided"], 0)

    def test_duplicate_conflict_and_missing_timezone(self):
        p = event("open", "2026-01-01T00:00:00Z")
        with self.assertRaisesRegex(ValueError, "conflicts"):
            run(payload(p, event("open", "2026-01-01T00:02:00Z")))
        with self.assertRaisesRegex(ValueError, "timezone"):
            run(payload(event("open", "2026-01-01T00:00:00")))
        self.assertEqual(len(run(payload(p, p))["alerts"]), 1)

    def test_accepts_file_and_rejects_bad_base64(self):
        p = payload(event("open", "2026-01-01T00:00:00Z"))
        p["files"] = [{"name": "alert.jsonl", "base64": base64.b64encode(p.pop("text").encode()).decode()}]
        p["text"] = ""
        self.assertEqual(len(run(p)["alerts"]), 1)
        p["files"][0]["base64"] = "$$$"
        with self.assertRaisesRegex(ValueError, "UTF-8"):
            run(p)
