import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
from measure import aggregate, classify  # noqa: E402
from render import svg, table  # noqa: E402

PAGE = {"status": 200, "tls": "TLSv1.3", "host": "example.com", "headers": {
    "strict-transport-security": "max-age=31536000", "content-security-policy": "default-src 'self'"}}


class Classify(unittest.TestCase):
    def test_strong(self):
        r = classify(["v=DMARC1; p=reject; rua=mailto:x@example.com"], ["v=spf1 -all"], PAGE, (200, {"content-type": "text/plain; charset=utf-8"}))
        self.assertTrue(all(r.values()), r)

    def test_weak(self):
        page = {**PAGE, "tls": "TLSv1.2", "headers": {"strict-transport-security": "max-age=0"}}
        r = classify(["v=DMARC1; p=none"], [], page, (200, {"content-type": "text/html"}))
        self.assertTrue(r["dmarc_any"])
        for k in ["dmarc_reject", "spf", "hsts", "csp", "tls13", "security_txt"]:
            self.assertFalse(r[k], k)

    def test_no_web(self):
        r = classify([], [], None, None)
        self.assertEqual(set(k for k, v in r.items() if v), set())

    def test_dmarc_policy_parsing(self):
        self.assertTrue(classify(["v=DMARC1;p=REJECT"], [], None, None)["dmarc_reject"])
        self.assertFalse(classify(["v=DMARC1; sp=reject; p=quarantine"], [], None, None)["dmarc_reject"])


class Aggregate(unittest.TestCase):
    def test_shares(self):
        strong = classify(["v=DMARC1; p=reject"], ["v=spf1 -all"], PAGE, (200, {"content-type": "text/plain"}))
        none = classify([], [], None, None)
        a = aggregate([strong, none])
        self.assertEqual(a["domains"], 2)
        self.assertEqual(a["https_answering"], 1)
        self.assertEqual(a["dmarc_reject"], 50.0)
        self.assertEqual(a["hsts"], 100.0)  # share of HTTPS sites only

    def test_only_aggregates(self):
        a = aggregate([classify([], [], None, None)])
        self.assertNotIn("example.com", repr(a))


class Render(unittest.TestCase):
    ROW = {"date": "2026-12-09", "domains": "1000", "https_answering": "900", "dmarc_any": "70.0", "dmarc_reject": "30.0",
           "spf": "80.0", "https": "90.0", "hsts": "50.0", "csp": "40.0", "tls13": "85.0", "security_txt": "20.0"}

    def test_svg(self):
        s = svg([self.ROW, {**self.ROW, "date": "2026-12-10"}])
        self.assertTrue(s.startswith("<svg"))
        self.assertIn("DMARC p=reject 30.0%", s)

    def test_table(self):
        self.assertIn("| DMARC policy p=reject | 30.0% |", table(self.ROW))


if __name__ == "__main__":
    unittest.main()
