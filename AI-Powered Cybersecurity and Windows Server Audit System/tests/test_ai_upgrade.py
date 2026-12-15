"""Tests for the AI upgrade pack: attack path, executive summary, AI chat."""
import json
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import testutil  # noqa: F401  (shared temp DB — import before app)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analysis import ai_chat, llm_client, local_ai, risk_scoring
from analysis.rules import run_all
from collectors.collector import normalize
import app as appmod


def _sample_findings():
    raw = json.loads((Path(appmod.BASE) / "sample_data" / "audit_sample.json")
                     .read_text(encoding="utf-8-sig"))
    return run_all(normalize(raw))


class TestAttackPath(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.findings = _sample_findings()

    def test_steps_cover_kill_chain_in_order(self):
        ap = local_ai.attack_path(self.findings)
        self.assertGreaterEqual(len(ap["steps"]), 5)
        stages = ap["stages"]
        self.assertEqual(stages[0], "Initial access")
        self.assertIn("Credential access", stages)
        self.assertIn("Privilege escalation", stages)
        self.assertLess(stages.index("Credential access"),
                        stages.index("Privilege escalation"))

    def test_steps_quote_evidence_and_technique(self):
        for s in local_ai.attack_path(self.findings)["steps"]:
            self.assertTrue(s["evidence"], s)
            self.assertTrue(s["technique"].startswith("T"), s)
            self.assertIn(s["stage"], ("Initial access", "Defense evasion",
                                       "Credential access", "Persistence",
                                       "Privilege escalation"))

    def test_viable_chain(self):
        ap = local_ai.attack_path(self.findings)
        self.assertTrue(ap["viable"])
        self.assertIn("Viable attack path", ap["narrative"])

    def test_empty_findings(self):
        ap = local_ai.attack_path([])
        self.assertEqual(ap["steps"], [])
        self.assertFalse(ap["viable"])
        self.assertTrue(ap["narrative"])

    def test_single_stage_is_partial(self):
        only = [f for f in self.findings if f.get("check_id") == "failed_logins"]
        ap = local_ai.attack_path(only)
        self.assertFalse(ap["viable"])
        self.assertIn("Partial chain", ap["narrative"])


class TestExecSummary(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.findings = _sample_findings()

    def test_exec_is_board_level(self):
        t = local_ai.exec_summary(self.findings, "WIN-SRV2019-LAB")
        self.assertIn("WIN-SRV2019-LAB", t)
        self.assertIn("/100", t)
        self.assertIn("Management action", t)
        self.assertIn("nothing was changed automatically", t)
        # 2-4 sentences, not a jargon dump
        self.assertLess(len(t), 600)

    def test_exec_trend(self):
        score, _ = risk_scoring.overall_score(self.findings)
        t = local_ai.exec_summary(self.findings, "h", score - 10)
        self.assertIn("rose 10 points", t)
        t2 = local_ai.exec_summary(self.findings, "h", score + 5)
        self.assertIn("fell 5 points", t2)

    def test_exec_clean_host(self):
        t = local_ai.exec_summary([], "CLEAN-VM")
        self.assertIn("passed all eight checks", t)

    def test_brief_carries_exec_and_attack_path(self):
        b = local_ai.brief(self.findings, "WIN-SRV2019-LAB")
        self.assertIn("exec", b)
        self.assertIn("attack_path", b)
        self.assertTrue(b["attack_path"]["steps"])
        self.assertIn("/100", b["exec"])


class TestChatOffline(unittest.TestCase):
    """Offline intent engine: grounded answers, no network."""

    @classmethod
    def setUpClass(cls):
        cls.findings = _sample_findings()
        score, level = risk_scoring.overall_score(cls.findings)
        cls.ctx = {"findings": cls.findings, "host": "WIN-SRV2019-LAB",
                   "score": score, "level": level,
                   "counts": risk_scoring.categorize(cls.findings),
                   "prev_score": None}

    def setUp(self):
        self._mode = os.environ.get("AI_MODE")
        os.environ["AI_MODE"] = "offline"   # deterministic: no LLM in tests
        llm_client.reset()

    def tearDown(self):
        if self._mode is None:
            os.environ.pop("AI_MODE", None)
        else:
            os.environ["AI_MODE"] = self._mode
        llm_client.reset()

    def _ask(self, q):
        r = ai_chat.answer(q, self.ctx)
        self.assertIn(r["source"], ("offline", "llm"))
        self.assertTrue(r["answer"])
        self.assertEqual(r["source"], "offline")  # forced offline mode
        return r

    def test_fix_first_quotes_remediation(self):
        r = self._ask("What should I fix first?")
        self.assertEqual(r["intent"], "fix_first")
        self.assertIn("administrator approval", r["answer"])
        self.assertIn("score", r["answer"])

    def test_firewall_question(self):
        r = self._ask("Is the firewall disabled?")
        self.assertEqual(r["intent"], "firewall")
        self.assertIn("irewall", r["answer"])

    def test_brute_force_question(self):
        r = self._ask("Any brute-force attempts?")
        self.assertEqual(r["intent"], "brute")
        self.assertTrue("4625" in r["answer"] or "victim" in r["answer"]
                        or "No brute-force" in r["answer"])

    def test_risk_score_question(self):
        r = self._ask("Explain the risk score")
        self.assertEqual(r["intent"], "score")
        self.assertIn("/100", r["answer"])

    def test_attack_path_question(self):
        r = self._ask("Show the attack path")
        self.assertEqual(r["intent"], "attack_path")
        self.assertIn("kill-chain", r["answer"])

    def test_ip_question_finds_source(self):
        r = self._ask("Which source IPs are in the log?")
        self.assertEqual(r["intent"], "ip")
        self.assertIn("203.0.113.44", r["answer"])

    def test_unknown_question_still_helps(self):
        r = self._ask("zzz qqq wibble")
        self.assertEqual(r["intent"], "default")
        self.assertIn("Try:", r["answer"])

    def test_suggestions_present(self):
        r = ai_chat.answer("hi", self.ctx)
        self.assertEqual(len(r["suggestions"]), len(ai_chat.SUGGESTIONS))

    def test_clean_host_answers(self):
        ctx = {"findings": [], "host": "CLEAN-VM", "score": 0, "level": "Low",
               "counts": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0},
               "prev_score": None}
        for q in ("What should I fix first?", "Is the firewall disabled?",
                  "Any brute-force attempts?", "Show the attack path"):
            r = ai_chat.answer(q, ctx)
            self.assertTrue(r["answer"], q)
            self.assertEqual(r["source"], "offline", q)

    def test_trend_question_without_history(self):
        r = self._ask("How did the risk change since last time?")
        self.assertEqual(r["intent"], "trend")
        self.assertIn("no previous audit", r["answer"].lower())


class TestChatEndpoint(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        appmod.app.config["TESTING"] = True
        testutil.ready(appmod)
        cls.client = appmod.app.test_client()

    def setUp(self):
        self._mode = os.environ.get("AI_MODE")
        os.environ["AI_MODE"] = "offline"
        llm_client.reset()

    def tearDown(self):
        if self._mode is None:
            os.environ.pop("AI_MODE", None)
        else:
            os.environ["AI_MODE"] = self._mode
        llm_client.reset()

    def test_chat_answers_question(self):
        r = self.client.post("/api/ai-chat",
                             json={"question": "what should I fix first"})
        self.assertEqual(r.status_code, 200)
        d = r.get_json()
        self.assertTrue(d["answer"])
        self.assertEqual(d["source"], "offline")
        self.assertIn("intent", d)

    def test_chat_requires_question(self):
        r = self.client.post("/api/ai-chat", json={})
        self.assertEqual(r.status_code, 400)

    def test_dashboard_has_chat_and_attack_path(self):
        h = self.client.get("/").get_data(as_text=True)
        self.assertIn("Ask the AI about this audit", h)
        self.assertIn("chatform", h)
        self.assertIn("Simulated attack path", h)
        self.assertIn("atkstep", h)

    def test_report_has_exec_summary(self):
        h = self.client.get("/report").get_data(as_text=True)
        self.assertIn("Executive summary", h)
        self.assertIn("/100", h)

    def test_ai_brief_carries_new_keys(self):
        d = self.client.get("/api/ai-brief").get_json()
        self.assertIn("attack_path", d)
        self.assertIn("exec", d)
        self.assertTrue(d["attack_path"]["steps"])


if __name__ == "__main__":
    unittest.main()
