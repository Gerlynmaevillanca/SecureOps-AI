"""App-level tests via Flask test client on an isolated temp SQLite DB."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import testutil  # noqa: F401  (shared temp DB — import before app)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import app as appmod


class TestApp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        appmod.app.config["TESTING"] = True
        testutil.ready(appmod)  # shared schema + at least one audit
        cls.client = appmod.app.test_client()

    def test_pages_ok(self):
        for url in ["/", "/report", "/compare?a=1&b=1", "/export.csv",
                    "/api/summary", "/api/history", "/api/host", "/api/events"]:
            r = self.client.get(url)
            self.assertEqual(r.status_code, 200, url)

    def test_stale_audit_id_never_ingests(self):
        before = len(self.client.get("/api/history").get_json())
        self.assertEqual(self.client.get("/?audit_id=999999").status_code, 200)
        self.assertEqual(self.client.get("/api/findings?audit_id=999999").status_code, 200)
        self.assertTrue(self.client.get("/api/findings?audit_id=999999").get_json())
        after = len(self.client.get("/api/history").get_json())
        self.assertEqual(before, after)

    def test_ack_404_unknown(self):
        r = self.client.post("/api/ack/999999", json={"status": "acked"})
        self.assertEqual(r.status_code, 404)

    def test_ack_roundtrip(self):
        fid = self.client.get("/api/findings").get_json()[0]["id"]
        self.assertEqual(self.client.post(f"/api/ack/{fid}", json={"status": "acked"}).status_code, 200)
        self.assertEqual(self.client.post(f"/api/ack/{fid}", json={"status": "bogus"}).status_code, 400)
        self.assertEqual(self.client.post(f"/api/ack/{fid}", json={"status": "open"}).status_code, 200)

    def test_upload_and_oversize_rejected(self):
        import io as _io
        sample = Path(appmod.BASE, "sample_data", "audit_sample.json").read_bytes()
        r = self.client.post("/upload", data={"file": (_io.BytesIO(sample), "a.json")},
                             content_type="multipart/form-data")
        self.assertEqual(r.status_code, 302)
        big = b"x" * (11 * 1024 * 1024)
        r = self.client.post("/api/ingest", data=big, content_type="application/json")
        self.assertEqual(r.status_code, 413)

    def _upload(self, content, filename):
        import io as _io
        return self.client.post("/upload",
                                data={"file": (_io.BytesIO(content), filename)},
                                content_type="multipart/form-data")

    def test_upload_ps1_script_rejected_with_guidance(self):
        """Uploading the collector script itself must explain how to run it."""
        ps1 = Path(appmod.BASE, "collectors", "Collect-SecureOpsAudit.ps1").read_bytes()
        r = self._upload(ps1, "Collect-SecureOpsAudit.ps1")
        self.assertEqual(r.status_code, 400)
        body = r.get_data(as_text=True)
        self.assertIn("collector script", body)
        self.assertIn("audit.json", body)

    def test_upload_empty_file_rejected(self):
        r = self._upload(b"", "empty.json")
        self.assertEqual(r.status_code, 400)
        self.assertIn("empty", r.get_data(as_text=True).lower())

    def test_upload_binary_or_html_rejected(self):
        r = self._upload(b"%PDF-1.4\n%stub", "report.pdf")
        self.assertEqual(r.status_code, 400)
        self.assertIn("not a JSON file", r.get_data(as_text=True))
        r = self._upload(b"<!DOCTYPE html><html><body>hi", "page.txt")
        self.assertEqual(r.status_code, 400)
        self.assertIn("not a JSON file", r.get_data(as_text=True))

    def test_upload_json_wrong_shape_rejected(self):
        r = self._upload(b'{"foo": 1, "bar": 2}', "wrong.json")
        self.assertEqual(r.status_code, 400)
        self.assertIn("hostname", r.get_data(as_text=True))

    def test_upload_malformed_json_rejected(self):
        r = self._upload(b'{"hostname": "x", broken', "broken.json")
        self.assertEqual(r.status_code, 400)
        self.assertIn("not valid JSON", r.get_data(as_text=True))

    def test_upload_api_wrapper_shape_accepted(self):
        import io as _io
        sample = Path(appmod.BASE, "sample_data", "audit_sample.json").read_bytes()
        import json as _json
        wrapped = _json.dumps({"audit": _json.loads(sample)}).encode()
        r = self._upload(wrapped, "wrapped.json")
        self.assertEqual(r.status_code, 302)


if __name__ == "__main__":
    unittest.main()
