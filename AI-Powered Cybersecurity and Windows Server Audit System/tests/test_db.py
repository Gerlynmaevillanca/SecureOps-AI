"""DB backend tests: default SQLite, sqlite URL override, bad URL rejection."""
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import database


class TestBackendSwitch(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.pop("DATABASE_URL", None)

    def tearDown(self):
        if self._old is None:
            os.environ.pop("DATABASE_URL", None)
        else:
            os.environ["DATABASE_URL"] = self._old

    def test_default_is_sqlite(self):
        self.assertEqual(database._backend(), "sqlite")

    def test_sqlite_url(self):
        os.environ["DATABASE_URL"] = "sqlite:///C:/tmp/t.db"
        self.assertEqual(database._backend(), "sqlite")
        self.assertIn("t.db", database._sqlite_path())

    def test_bad_url_rejected(self):
        os.environ["DATABASE_URL"] = "mysql://x"
        with self.assertRaises(ValueError):
            database._backend()

    def test_roundtrip_temp_sqlite(self):
        import tempfile
        tmp = tempfile.mktemp(suffix=".db")
        os.environ["DATABASE_URL"] = "sqlite:///" + tmp
        database.init_db()
        aid = database.save_audit("testhost", {"hostname": "testhost"})
        database.save_findings(aid, [{"check_id": "x", "title": "t", "severity": "Low",
                                      "score": 1, "details": "d", "remediation": "r", "ai_summary": "s"}])
        self.assertEqual(len(database.findings_for_audit(aid)), 1)
        self.assertEqual(database.set_status(database.findings_for_audit(aid)[0]["id"], "acked"), 1)
        self.assertEqual(database.list_audits()[0]["acked"], 1)
        os.remove(tmp)


if __name__ == "__main__":
    unittest.main()
