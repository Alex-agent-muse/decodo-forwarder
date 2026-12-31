"""Wildcard-city tests: Paris is only the default example.

Changing DECODO_CITY alone must move country, timezone, region anchor
and session name together; rotated-IP region checks then measure
distance from the new city, not from Paris.
"""
import importlib.util
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location(
    "decodo_forwarder", os.path.join(ROOT, "decodo_forwarder.py"))
fwd_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fwd_mod)


def load_cfg(env_lines):
    with tempfile.NamedTemporaryFile(
            "w", suffix=".env", delete=False) as f:
        f.write("DECODO_USER=testuser\nDECODO_PASS=testpass\n"
                "LOCAL_PROXY_TOKEN=Ab3dEf7hJk9mNp2qRs5tUv8wXy1zA4cE6gH8jK0m\n")
        f.write(env_lines)
        path = f.name
    old = fwd_mod.ENV_PATH
    fwd_mod.ENV_PATH = path
    try:
        return fwd_mod.load_config()
    finally:
        fwd_mod.ENV_PATH = old
        os.unlink(path)


def geo(city, country_code, lat, lon, tz):
    return {"status": "success", "query": "203.0.113.1", "city": city,
            "regionName": "", "country": country_code,
            "countryCode": country_code, "lat": lat, "lon": lon,
            "timezone": tz}


class WildcardCityTest(unittest.TestCase):
    def test_default_is_paris_example(self):
        cfg = load_cfg("")
        self.assertEqual(
            (cfg["city"], cfg["country"], cfg["tz"], cfg["session"]),
            ("paris", "fr", "Europe/Paris", "bridgeparis1"))

    def test_city_only_switch_to_san_francisco(self):
        cfg = load_cfg("DECODO_CITY=san_francisco\n")
        self.assertEqual(cfg["country"], "us")
        self.assertEqual(cfg["tz"], "America/Los_Angeles")
        self.assertEqual(cfg["anchor"], (37.7749, -122.4194))
        self.assertEqual(cfg["session"], "bridgesanfrancisco1")
        self.assertIn("-country-us-city-san_francisco", cfg["user_prefix"])

    def test_inconsistent_country_refused(self):
        with self.assertRaises(SystemExit):
            load_cfg("DECODO_CITY=san_francisco\nDECODO_COUNTRY=fr\n")

    def test_inconsistent_tz_refused(self):
        with self.assertRaises(SystemExit):
            load_cfg("DECODO_CITY=san_francisco\nDECODO_TZ=Europe/Paris\n")

    def test_unknown_city_needs_full_config(self):
        with self.assertRaises(SystemExit):
            load_cfg("DECODO_CITY=atlantis\n")
        cfg = load_cfg(
            "DECODO_CITY=atlantis\nDECODO_COUNTRY=us\n"
            "DECODO_TZ=America/New_York\nDECODO_LAT=33.7\nDECODO_LON=-84.4\n")
        self.assertEqual(cfg["anchor"], (33.7, -84.4))

    def _validator(self, cfg):
        fwd = object.__new__(fwd_mod.Forwarder)
        fwd.cfg = cfg
        return fwd

    def test_region_check_follows_san_francisco(self):
        fwd = self._validator(load_cfg("DECODO_CITY=san_francisco\n"))
        oakland = geo("Oakland", "US", 37.8044, -122.2712,
                      "America/Los_Angeles")
        ok, why, dist = fwd.validate_geo(oakland)
        self.assertTrue(ok, why)
        self.assertLess(dist, 20)
        # Los Angeles: same country/tz, too far from the SF anchor
        la = geo("Los Angeles", "US", 34.0522, -118.2437,
                 "America/Los_Angeles")
        ok, why, dist = fwd.validate_geo(la)
        self.assertFalse(ok)
        self.assertGreater(dist, 150)
        # Paris IP under SF config: rejected, Paris is not hard-coded
        paris = geo("Paris", "FR", 48.8566, 2.3522, "Europe/Paris")
        ok, why, _ = fwd.validate_geo(paris)
        self.assertFalse(ok)

    def test_region_check_paris_config(self):
        fwd = self._validator(load_cfg(""))
        versailles = geo("Versailles", "FR", 48.8014, 2.1301,
                         "Europe/Paris")
        self.assertTrue(fwd.validate_geo(versailles)[0])
        lyon = geo("Lyon", "FR", 45.7640, 4.8357, "Europe/Paris")
        self.assertFalse(fwd.validate_geo(lyon)[0])


if __name__ == "__main__":
    unittest.main()
