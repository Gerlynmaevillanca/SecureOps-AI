"""Tests for the offline AI engine + dynamic endpoints."""
import json
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import testutil  # noqa: F401  (shared temp DB — import before app)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analysis import local_ai
from analysis.rules import run_all
from collectors.collector import normalize
import app as appmod


class TestLocalAI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raw = json.loads((Path(appmod.BASE) / "sample_data" / "audit_sample.json")
                         .read_text(encoding="utf-8-sig"))
        cls.findings = run_all(normalize(raw))

    def test_narrative_is_dynamic(self):
        text = local_ai.narrative(self.findings, "WIN-SRV2019-LAB")
        self.assertIn("WIN-SRV2019-LAB", text)          # host from data, not hardcoded
        self.assertIn("victim", text)                    # real account from evidence
        self.assertIn("T1110", text)                     # MITRE mapping present

    def test_empty_findings(self):
        t = local_ai.narrative([], "clean-host")
        self.assertIn("No security issues", t)

    def test_trend_delta(self):
        self.assertIn("previous audit", local_ai.narrative(self.findings, "h", 50))
        self.assertIn("rose", local_ai.narrative(self.findings, "h", 10))

    def test_correlations_fire(self):
        corr = local_ai.correlations(self.findings)
        self.assertTrue(any("lockout" in c for c in corr))

    def test_brief_shape(self):
        b = local_ai.brief(self.findings, "h")
        for k in ("narrative", "correlations", "priorities", "techniques"):
            self.assertIn(k, b)
        self.assertLessEqual(len(b["priorities"]), 3)


class TestDynamicEndpoints(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        appmod.app.config["TESTING"] = True
        testutil.ready(appmod)  # shared schema + at least one audit
        cls.client = appmod.app.test_client()

    def test_ai_brief_endpoint(self):
        r = self.client.get("/api/ai-brief")
        self.assertEqual(r.status_code, 200)
        d = r.get_json()
        self.assertIn("narrative", d)
        self.assertTrue(d["narrative"])

    def test_dashboard_has_ai_panel(self):
        h = self.client.get("/").get_data(as_text=True)
        self.assertIn("AI analysis", h)
        self.assertIn("Run live collection", h)

    def test_collect_runs_or_reports_cleanly(self):
        # On Windows this actually runs the collector; elsewhere must fail gracefully.
        r = self.client.post("/api/collect")
        d = r.get_json()
        if os.name == "nt":
            self.assertEqual(r.status_code, 200, d)
            self.assertTrue(d["ok"])
            self.assertGreaterEqual(d["findings_count"], 0)
        else:
            self.assertEqual(r.status_code, 501)

    def test_prev_score_no_crash(self):
        audits = self.client.get("/api/history").get_json()
        if len(audits) >= 2:
            aid = audits[-1]["id"]
            self.assertIsNotNone(appmod._prev_score(audits[0]["id"]))


if __name__ == "__main__":
    unittest.main()
