import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import sitewatch_check as sc


class NormalizeUrl(unittest.TestCase):
    def test_adds_https(self):
        self.assertEqual(sc.normalize_url("example.com"), "https://example.com/")

    def test_rejects_credentials(self):
        with self.assertRaises(ValueError):
            sc.normalize_url("https://user:pass@example.com/")

    def test_rejects_non_http(self):
        with self.assertRaises(ValueError):
            sc.normalize_url("ftp://example.com/")


class PrivateHosts(unittest.TestCase):
    def test_loopback_literal(self):
        self.assertTrue(sc.host_is_private("127.0.0.1"))

    def test_metadata_literal(self):
        self.assertTrue(sc.host_is_private("169.254.169.254"))

    def test_public_literal(self):
        self.assertFalse(sc.host_is_private("8.8.8.8"))

    def test_rfc1918_literals(self):
        for ip in ("10.0.0.5", "172.16.0.5", "192.168.1.5"):
            self.assertTrue(sc.host_is_private(ip), ip)

    def test_fake_ip_proxy_range_allowed(self):
        # 198.18.0.0/15 is handed out by fake-IP proxies for public hosts;
        # blocking it would break the tool for everyone behind such a proxy.
        self.assertFalse(sc.host_is_private("198.18.220.104"))


class HashAndTitle(unittest.TestCase):
    def test_hash_ignores_scripts_and_whitespace(self):
        a = "<html><head><title>Hi</title><script>var t=1;</script></head><body>Hello   world</body></html>"
        b = "<html><head><title>Hi</title><script>var t=999;</script></head><body>hello world</body></html>"
        self.assertEqual(sc.normalized_hash(a), sc.normalized_hash(b))

    def test_hash_detects_text_change(self):
        self.assertNotEqual(sc.normalized_hash("<p>Price $10</p>"),
                            sc.normalized_hash("<p>Price $99</p>"))

    def test_title(self):
        self.assertEqual(sc.extract_title("<title>  My   Site </title>"), "My Site")
        self.assertIsNone(sc.extract_title("<p>no title</p>"))


class HeaderScore(unittest.TestCase):
    def test_score(self):
        s = sc.header_score({"Content-Security-Policy": "x", "X-Frame-Options": "DENY"})
        self.assertEqual(s["score"], "2/5")
        self.assertIn("strict-transport-security", s["missing"])


if __name__ == "__main__":
    unittest.main()
