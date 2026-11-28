import unittest

from ajustar_adguard import adjust, FILTERS


class AjustarTest(unittest.TestCase):
    def base(self):
        return {"dns": {"trusted_proxies": ["127.0.0.0/8"]}, "tls": {"enabled": False}, "querylog": {"enabled": True},
                "filters": [{"enabled": True, "url": FILTERS[0][1], "name": "x", "id": 1},
                            {"enabled": False, "url": "https://otra", "name": "y", "id": 2}], "user_rules": []}

    def test_privacidad_y_doh(self):
        c = adjust(self.base())
        self.assertFalse(c["querylog"]["enabled"])
        self.assertTrue(c["dns"]["anonymize_client_ip"])
        self.assertTrue(c["tls"]["allow_unencrypted_doh"])

    def test_doh_en_adguard_1(self):
        b = self.base()
        b["http"] = {"doh": {"insecure_enabled": False}}
        c = adjust(b)
        self.assertTrue(c["http"]["doh"]["insecure_enabled"])
        self.assertNotIn("allow_unencrypted_doh", c["tls"])

    def test_listas_sin_duplicar_y_repetible(self):
        c = adjust(adjust(self.base()))
        urls = [f["url"] for f in c["filters"]]
        self.assertEqual(len(urls), len(set(urls)))
        for _, u in FILTERS:
            self.assertIn(u, urls)
        self.assertEqual(len({f["id"] for f in c["filters"]}), len(c["filters"]))
        self.assertEqual(1, c["user_rules"].count("||fundingchoicesmessages.google.com^"))
        self.assertFalse(next(f for f in c["filters"] if f["url"] == "https://otra")["enabled"])


if __name__ == "__main__":
    unittest.main()
