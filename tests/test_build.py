import ipaddress
import unittest

from build import compact_rules, covers, encoded_ip, encoded_site, fields, normalize, site_matches


class RoutingTests(unittest.TestCase):
    def test_normalization_and_validation(self):
        self.assertEqual(normalize("domain", "Москва.РФ."), ("domain", "xn--80adxhks.xn--p1ai"))
        for host in ("*.example.org", "http://example.org", "ru", "1.2.3.4", "a..example.org"):
            with self.subTest(host=host), self.assertRaises(ValueError):
                normalize("domain", host)

    def test_compaction_preserves_higher_priority_exact_exception(self):
        parent = ("domain", "example.org")
        exception = ("full", "ads.example.org")
        rules, counts = compact_rules([parent, parent, exception], {exception})
        self.assertEqual(rules, {parent})
        self.assertEqual((counts["duplicates"], counts["shadowed"]), (1, 1))

    def test_coverage_stops_at_label_boundaries(self):
        rules = {("domain", "example.org")}
        self.assertTrue(covers(rules, ("full", "a.example.org")))
        self.assertFalse(covers(rules, ("full", "notexample.org")))
        self.assertFalse(site_matches(("full", "example.org"), "a.example.org"))

    def test_binary_contract(self):
        site, = list(fields(encoded_site("proxy", {("domain", "example.org")})))
        code, domain = list(fields(site[1]))
        self.assertEqual(code, (1, b"VALLTRON-PROXY"))
        self.assertEqual(dict(fields(domain[1])), {1: 2, 2: b"example.org"})
        ip, = list(fields(encoded_ip("direct", [ipaddress.ip_network("fc00::/7")])))
        code, cidr = list(fields(ip[1]))
        self.assertEqual(code, (1, b"VALLTRON-DIRECT"))
        self.assertEqual(dict(fields(cidr[1])), {1: ipaddress.ip_address("fc00::").packed, 2: 7})

    def test_malformed_binary_rejected(self):
        for data in (b"\x80", b"\x0a\x04\x00", b"\x0f"):
            with self.subTest(data=data), self.assertRaises(ValueError):
                list(fields(data))


if __name__ == "__main__":
    unittest.main()
