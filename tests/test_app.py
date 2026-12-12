import io, json, tempfile, unittest
from memoryscope.app import create_app
from memoryscope.analysis.engine import analyze
from memoryscope.analysis.rules import edit_distance_is_one, is_external
from memoryscope.analysis.ioc import decode_powershell
from memoryscope.demo import demo_raw
from memoryscope.volatility_runner import normalize, parse_json_output

H = {"X-MemoryScope": "1"}


class T(unittest.TestCase):
    def setUp(self):
        self.app = create_app(tempfile.mkdtemp())
        self.c = self.app.test_client()

    def test_rules(self):
        r = analyze(normalize(demo_raw()))
        rules = {f["rule"] for f in r["findings"]}
        for x in ("PROC-HIDDEN", "PROC-LOOKALIKE", "PROC-OFFICE", "CMD-ENC", "CMD-SHADOW", "MEM-INJECT"):
            self.assertIn(x, rules)
        self.assertEqual(r["risk"]["level"], "Critique")

    def test_helpers(self):
        self.assertTrue(edit_distance_is_one("svch0st.exe", "svchost.exe"))
        self.assertFalse(edit_distance_is_one("a.exe", "a.exe"))
        self.assertTrue(is_external("8.8.8.8"))
        self.assertFalse(is_external("192.168.1.1"))
        self.assertIn("DownloadString", decode_powershell(
            "powershell -enc " + __import__("base64").b64encode("IEX DownloadString('x')".encode("utf-16-le")).decode()))
        self.assertEqual(parse_json_output('msg [x\n[{"a":1}]'), [{"a": 1}])

    def test_demo_and_reports(self):
        d = self.c.post("/api/demo", headers=H).get_json()
        a = d["analysis_id"]
        for fmt, magic in (("pdf", b"%PDF"), ("html", b"<!doctype"), ("json", b"{"), ("csv", b"\xef\xbb\xbf")):
            r = self.c.get(f"/api/analyses/{a}/report.{fmt}")
            self.assertEqual(r.status_code, 200, fmt)
            self.assertTrue(r.data.startswith(magic), fmt)
        ctx = self.c.get(f"/api/analyses/{a}").get_json()
        fid = ctx["results"]["findings"][0]["id"]
        self.assertEqual(self.c.post(f"/api/analyses/{a}/triage", headers=H,
                         json={"finding_id": fid, "status": "confirme", "note": "ok"}).status_code, 200)
        self.assertTrue(self.c.get("/api/audit").get_json()["integrity"]["valid"])

    def test_security(self):
        self.assertEqual(self.c.post("/api/demo").status_code, 403)
        self.assertEqual(self.c.get("/api/status", headers={"Host": "evil.com"}).status_code, 403)

    def test_import(self):
        cid = self.c.post("/api/cases", headers=H, json={"name": "t"}).get_json()["id"]
        raw = demo_raw()
        files = [(io.BytesIO(json.dumps(raw[k]).encode()), f"{k}.json") for k in ("pslist", "netscan")]
        r = self.c.post(f"/api/cases/{cid}/import", headers=H, data={"files": files},
                        content_type="multipart/form-data")
        self.assertEqual(r.status_code, 201, r.data)
        bad = self.c.post(f"/api/cases/{cid}/import", headers=H,
                          data={"files": [(io.BytesIO(b"nope"), "x.json")]}, content_type="multipart/form-data")
        self.assertEqual(bad.status_code, 400)

    def test_evidence_validation(self):
        cid = self.c.post("/api/cases", headers=H, json={"name": "t"}).get_json()["id"]
        self.assertEqual(self.c.post(f"/api/cases/{cid}/evidence", headers=H, json={"path": "/nope.raw"}).status_code, 400)
        f = tempfile.NamedTemporaryFile(suffix=".raw", delete=False); f.write(b"abc"); f.close()
        r = self.c.post(f"/api/cases/{cid}/evidence", headers=H, json={"path": f.name})
        self.assertEqual(r.status_code, 201)


if __name__ == "__main__":
    unittest.main()


class FsTest(unittest.TestCase):
    def test_browse(self):
        import os, tempfile
        from pathlib import Path
        root = Path(tempfile.mkdtemp())
        (root / "sub").mkdir()
        (root / "a.raw").write_bytes(b"x" * 10)
        (root / "note.txt").write_text("t")
        c = create_app(tempfile.mkdtemp()).test_client()
        self.assertEqual(c.get("/api/fs").status_code, 403)
        d = c.get(f"/api/fs?path={root}", headers=H).get_json()
        names = [e["name"] for e in d["entries"]]
        self.assertEqual(names, ["sub", "a.raw"])
        d = c.get(f"/api/fs?path={root}&all=1", headers=H).get_json()
        self.assertIn("note.txt", [e["name"] for e in d["entries"]])
        self.assertEqual(c.get("/api/fs?path=/nonexistent_zz", headers=H).status_code, 400)
        cid = c.post("/api/cases", headers=H, json={"name": "t"}).get_json()["id"]
        weird = root / "disk.xyz"; weird.write_bytes(b"abc")
        self.assertEqual(c.post(f"/api/cases/{cid}/evidence", headers=H, json={"path": str(weird)}).status_code, 400)
        self.assertEqual(c.post(f"/api/cases/{cid}/evidence", headers=H,
                                json={"path": str(weird), "any_extension": True}).status_code, 201)
