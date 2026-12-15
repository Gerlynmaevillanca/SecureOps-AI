"""Unit tests for SecureOps AI detection rules. Stdlib only: python -m unittest."""
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from collectors.collector import normalize, _parse_time
from analysis import rules
from analysis.risk_scoring import overall_score, categorize


def ev(eid, minutes_ago, account="u", ip="1.2.3.4", lt="2"):
    return {"event_id": eid,
            "time": (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).isoformat(),
            "account": account, "source_ip": ip, "logon_type": lt}


class TestCollector(unittest.TestCase):
    def test_ps_date_format(self):
        self.assertIsNotNone(_parse_time("/Date(1791907200000)/"))
        self.assertIsNotNone(_parse_time({"DateTime": "Wednesday, 14 October 2026 12:00:00 am"}))

    def test_naive_datetimes_become_aware(self):
        # mixed naive/aware timestamps must never break arithmetic (bug: TypeError)
        dt = _parse_time("2026-10-15 09:33:44")
        self.assertIsNotNone(dt and dt.tzinfo)
        aware = datetime.now(timezone.utc)
        self.assertIsInstance(aware - dt, timedelta)

    def test_us_locale_datetime(self):
        # Get-LocalUser LastLogon often renders locale-style on the collector host
        self.assertIsNotNone(_parse_time("10/12/2026 3:04:05 PM"))

    def test_normalize_keeps_updates(self):
        a = normalize({"hostname": "h", "events": [], "missing_updates": "KB1", "pending_updates": 2})
        self.assertEqual(a["pending_updates"], 2)


class TestRules(unittest.TestCase):
    def base(self, **kw):
        a = {"hostname": "t", "os": {}, "hotfixes": [], "firewall": [{"Name": "X", "Enabled": "True"}],
             "password_policy": {"min_length": 12, "max_age": 30, "lockout_threshold": 5, "raw": ""},
             "users": [], "groups": [], "events": [], "missing_updates": None, "pending_updates": None}
        a.update(kw)
        return normalize(a)

    def test_brute_force_fires(self):
        a = self.base(events=[ev(4625, m, "victim", "9.9.9.9") for m in range(0, 20, 2)])
        r = rules.check_failed_logins(a)
        self.assertIsNotNone(r)
        self.assertIn("victim", r["title"])

    def test_brute_force_quiet(self):
        a = self.base(events=[ev(4625, 100, "victim")] )
        self.assertIsNone(rules.check_failed_logins(a))

    def test_firewall_disabled(self):
        a = self.base(firewall=[{"Name": "Public", "Enabled": "False"}])
        r = rules.check_firewall(a)
        self.assertIsNotNone(r)
        self.assertEqual(r["severity"], "High")

    def test_weak_password(self):
        a = self.base(password_policy={"min_length": 6, "max_age": 60, "lockout_threshold": 0, "raw": "Never"})
        self.assertIsNotNone(rules.check_password_policy(a))

    def test_inactive_users(self):
        old = (datetime.now(timezone.utc) - timedelta(days=90)).isoformat()
        a = self.base(users=[{"Name": "ghost", "Enabled": True, "LastLogon": old}])
        self.assertIsNotNone(rules.check_inactive_users(a))

    def test_unusual_hours(self):
        odd = datetime.now(timezone.utc).replace(hour=3, minute=0)
        a = self.base(events=[{"event_id": 4624, "time": odd.isoformat(), "account": "adm",
                               "source_ip": "x", "logon_type": "10"}])
        self.assertIsNotNone(rules.check_unusual_hours(a))

    def test_privileges(self):
        a = self.base(groups=[{"group": "Administrators", "members": [f"u{i}" for i in range(6)]}])
        self.assertIsNotNone(rules.check_privileges(a))

    def test_missing_updates(self):
        a = self.base(pending_updates=3)
        self.assertIsNotNone(rules.check_missing_updates(a))

    def test_missing_updates_fires_from_missing_key(self):
        # regression: normalize() always sets pending_updates (often None), so the
        # old .get(key, default) never fell back to missing_updates
        a = self.base(pending_updates=None, missing_updates="KB5036896")
        self.assertIsNotNone(rules.check_missing_updates(a))
        b = self.base(pending_updates=None, missing_updates=None)
        self.assertIsNone(rules.check_missing_updates(b))

    def test_build_compared_numerically(self):
        # bug: lexicographic compare missed old builds like "9999"
        old = self.base(os={"BuildNumber": "9999"})
        self.assertIsNotNone(rules.check_outdated_system(old))
        new = self.base(os={"BuildNumber": "26200"})
        self.assertIsNone(rules.check_outdated_system(new))

    def test_hotfix_dict_dates_parsed(self):
        # bug: real collector sends InstalledOn as {"value": "/Date(...)/", ...} -> skipped
        ancient = {"HotFixID": "KB1", "InstalledOn": {"value": "/Date(1000000000000)/",
                   "DateTime": "Sunday, 09 September 2001 1:46:40 am"}}
        a = self.base(hotfixes=[ancient])
        r = rules.check_outdated_system(a)
        self.assertIsNotNone(r)
        self.assertIn("hotfix", r["details"])

    def test_inactive_ps_date_formats_no_crash(self):
        # bug: fromisoformat-only parsing crashed/misflagged real collector dates
        users = [{"Name": "a", "Enabled": True, "LastLogon": "/Date(1000000000000)/"},
                 {"Name": "b", "Enabled": True, "LastLogon": "10/12/2020 3:04:05 PM"},
                 {"Name": "c", "Enabled": True,
                  "LastLogon": (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()}]
        a = self.base(users=users)
        r = rules.check_inactive_users(a)
        self.assertIsNotNone(r)
        self.assertIn("2 inactive", r["title"])  # a and b stale, c fresh
        self.assertNotIn("Check error", r["title"])

    def test_sample_scores_critical(self):
        import json
        p = Path(__file__).resolve().parent.parent / "sample_data" / "audit_sample.json"
        raw = json.loads(p.read_text(encoding="utf-8-sig"))
        findings = rules.run_all(normalize(raw))
        self.assertEqual(len(findings), 8)
        score, level = overall_score(findings)
        self.assertEqual(level, "Critical")
        self.assertGreaterEqual(score, 70)
        self.assertEqual(sum(categorize(findings).values()), 8)


if __name__ == "__main__":
    unittest.main()
