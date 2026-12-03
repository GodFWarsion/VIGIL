"""Run:  python -m unittest tests.test_core -v      (no internet or API keys needed)"""
import os
import tempfile
import unittest
from unittest import mock

os.environ["DB_PATH"] = os.path.join(tempfile.mkdtemp(), "test.db")

from app import service                      # noqa: E402
from app.db import init_db                    # noqa: E402
from app.normalize import defang, parse       # noqa: E402
from app.report import build_pdf              # noqa: E402
from app.verdict import decide                # noqa: E402

TF_C2 = {"status": "listed", "matches": [{"matched_on": "ip:port", "ioc": "1.2.3.4:443", "ioc_type": "ip:port",
         "threat_type": "botnet_cc", "malware": "Cobalt Strike", "confidence": 80, "first_seen": "2026-11-01 00:00:00 UTC",
         "link": "https://threatfox.abuse.ch/ioc/1/", "tags": []}]}
NOT = {"status": "not_listed"}
VT_CLEAN = {"status": "found", "stats": {"malicious": 0, "suspicious": 0, "harmless": 60, "undetected": 10}, "total_engines": 70}
VT_BAD = {"status": "found", "stats": {"malicious": 12, "suspicious": 1, "harmless": 5, "undetected": 50}, "total_engines": 68,
          "flagged_engines": [{"engine": "X", "category": "malicious", "result": "phishing"}], "phishing_engines": 6,
          "vendor_categories": {"Forcepoint": "phishing"}}


class Normalize(unittest.TestCase):
    def test_canonical_and_refang(self):
        p = parse("HXXP://Evil[.]COM:80/a?z=1&a=2#frag")
        self.assertEqual(p["canonical"], "http://evil.com/a?a=2&z=1")
        self.assertIn("hxxp", defang(p["canonical"]))

    def test_rejects_garbage(self):
        for bad in ("", "not a url", "javascript:alert(1)", "http://nodot"):
            with self.assertRaises(ValueError):
                parse(bad)

    def test_ip(self):
        self.assertTrue(parse("1.2.3.4:8080/x")["is_ip"])


class Verdict(unittest.TestCase):
    def test_c2(self):
        v = decide({"threatfox": TF_C2, "urlhaus": NOT, "virustotal": VT_CLEAN}, "1.2.3.4", True)
        self.assertEqual((v["label"], v["category"]), ("malicious", "c2"))

    def test_phishing_from_vt(self):
        v = decide({"threatfox": NOT, "urlhaus": NOT, "virustotal": VT_BAD}, "login-bank.example", False)
        self.assertEqual((v["label"], v["category"]), ("malicious", "phishing"))

    def test_false_positive_on_shared_host(self):
        uh = {"status": "listed", "url_status": "online", "payload_count": 1}
        v = decide({"threatfox": NOT, "urlhaus": uh, "virustotal": VT_CLEAN}, "x.github.io", False)
        self.assertEqual(v["label"], "possible_false_positive")

    def test_unknown_when_nothing_known(self):
        v = decide({"threatfox": NOT, "urlhaus": NOT, "virustotal": {"status": "not_found"}}, "a.example", False)
        self.assertEqual(v["label"], "unknown")


class Storage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        init_db()

    def _patch(self, vt):
        return mock.patch.multiple(
            "app.service", gather=lambda p: {"urlhaus": NOT, "threatfox": NOT, "virustotal": vt})

    def test_store_cache_rescan_change_and_pdf(self):
        with self._patch(VT_CLEAN):
            a = service.scan("http://change.example/x")
            self.assertEqual(a["verdict"]["label"], "no_detections")
            b = service.scan("hxxp://change[.]example/x")        # same URL, defanged -> served from storage
            self.assertTrue(b["from_cache"])
        with self._patch(VT_BAD):
            c = service.scan("http://change.example/x", refresh=True)
        self.assertEqual(c["verdict"]["label"], "malicious")
        self.assertTrue(any("Verdict" in x for x in c["changes"]))
        self.assertEqual(len(service.history("http://change.example/x")), 2)
        self.assertEqual(service.list_urls(q="change.example")["total"], 1)
        pdf = build_pdf(c, service.history(c["url"]))
        self.assertTrue(pdf.startswith(b"%PDF"))

    def test_vt_outage_keeps_old_data(self):
        with self._patch(VT_BAD):
            service.scan("http://outage.example/", refresh=True)
        with self._patch({"status": "rate_limited", "note": "limit"}):
            r = service.scan("http://outage.example/", refresh=True)
        self.assertTrue(r["sources"]["virustotal"]["carried_over"])
        self.assertEqual(r["verdict"]["label"], "malicious")


class IpSourcesAndVerdict(unittest.TestCase):
    def test_host_only_listing_with_clean_vt_is_low_risk(self):
        uh = {"status": "not_listed", "host": {"url_count": 6, "online_urls": 0, "blacklists": {}}}
        v = decide({"urlhaus": uh, "threatfox": NOT, "virustotal": VT_CLEAN}, "example.com", False)
        self.assertEqual(v["label"], "low_risk")
        self.assertEqual(v["category"], "none")

    def test_greynoise_riot_makes_benign(self):
        gn = {"status": "observed", "riot": True, "noise": False, "classification": "benign", "name": "Google Public DNS"}
        v = decide({"urlhaus": NOT, "threatfox": NOT, "virustotal": VT_CLEAN, "greynoise": gn}, "8.8.8.8", True)
        self.assertEqual(v["label"], "benign")

    def test_abuseipdb_high_score_is_flagged(self):
        ab = {"status": "found", "confidence": 100, "total_reports": 50, "distinct_users": 20, "top_categories": ["Port scan (30)"]}
        v = decide({"urlhaus": NOT, "threatfox": NOT, "virustotal": {"status": "not_found"}, "abuseipdb": ab}, "5.6.7.8", True)
        self.assertEqual((v["label"], v["category"]), ("suspicious", "abusive_ip"))

    def test_source_parsers(self):
        from app.sources import abuseipdb, greynoise
        resp = mock.Mock(status_code=200)
        resp.raise_for_status = lambda: None
        resp.json.return_value = {"data": {"abuseConfidenceScore": 88, "totalReports": 5, "numDistinctUsers": 3,
                                           "isWhitelisted": None, "reports": [{"categories": [14, 15]}, {"categories": [14]}]}}
        with mock.patch.object(abuseipdb, "ABUSEIPDB_API_KEY", "k"), mock.patch.object(abuseipdb, "httpx") as h:
            h.get.return_value = resp
            out = abuseipdb.lookup("5.6.7.8")
        self.assertEqual(out["confidence"], 88)
        self.assertEqual(out["top_categories"][0], "Port scan (2)")
        resp2 = mock.Mock(status_code=404)
        with mock.patch.object(greynoise, "GREYNOISE_API_KEY", "k"), mock.patch.object(greynoise, "httpx") as h:
            h.get.return_value = resp2
            self.assertEqual(greynoise.lookup("5.6.7.8")["status"], "not_observed")


class GraphAndExport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        init_db()

    def test_graph_links_same_host_and_family_and_xlsx(self):
        tf = {"status": "listed", "matches": [{"matched_on": "url", "ioc": "x", "threat_type": "payload_delivery",
              "malware": "Mozi", "confidence": 90, "link": "https://threatfox.abuse.ch/ioc/9/"}]}
        def fake(p):
            return {"urlhaus": NOT, "threatfox": tf, "virustotal": VT_CLEAN}
        with mock.patch("app.service.gather", fake):
            service.scan("http://graph.example/a")
            service.scan("http://graph.example/b")
        g = service.graph("http://graph.example/a")
        kinds = {n["kind"] for n in g["nodes"]}
        self.assertTrue({"url", "host", "family"} <= kinds)
        self.assertTrue(any(n["url"] == "http://graph.example/b" for n in g["nodes"]))
        from app.export_xlsx import build_xlsx
        rows, hist = service.export_detailed()
        data = build_xlsx(rows, hist)
        self.assertTrue(data.startswith(b"PK"))


if __name__ == "__main__":
    unittest.main()
