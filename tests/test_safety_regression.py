"""Safety regression tests (mock only, no real proxy/network).

Covers the PR #1 review blockers: validation/use race, trailing-dot
bypass, transient geo failure burning sessions, validated TTL,
timezone-sync failure fail-closed, proxy-header stripping, status
merge, credential-file permissions, tz path validation.
"""
import base64
import importlib.util
import json
import os
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location(
    "decodo_forwarder", os.path.join(ROOT, "decodo_forwarder.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def make_fwd(cfg_extra=None):
    cfg = {"user_prefix": "user-x-country-fr-city-paris",
           "fixed_user": None, "pw": "pw", "country": "fr",
           "city": "paris", "tz": "Europe/Paris",
           "session": "bridgeparis1", "anchor": (48.8566, 2.3522),
           "max_distance_km": 150.0, "egress": ("127.0.0.1", 3128)}
    if cfg_extra:
        cfg.update(cfg_extra)
    fwd = object.__new__(m.Forwarder)
    with mock.patch.object(m, "load_session_generation", return_value=1):
        fwd.init_state(cfg)
    return fwd


PARIS_GEO = {"status": "success", "query": "203.0.113.9",
             "city": "Paris", "regionName": "", "country": "France",
             "countryCode": "FR", "lat": 48.8566, "lon": 2.3522,
             "timezone": "Europe/Paris"}


class HostNormalizationTest(unittest.TestCase):
    def test_trailing_dot_and_case(self):
        self.assertTrue(m.is_anthropic("api.anthropic.com."))
        self.assertTrue(m.is_anthropic("API.Anthropic.COM"))
        self.assertFalse(m.is_anthropic("evilanthropic.com"))
        self.assertFalse(m.is_anthropic("anthropic.com.evil.com"))

    def test_authority_validation(self):
        host, port, auth = m.parse_authority("API.Anthropic.com.:443")
        self.assertEqual((host, port), ("api.anthropic.com", 443))
        for bad in ["api.anthropic.com", "a b:443", "a:0", "a:99999",
                    "a:443/x", "a\r\nInjected: 1:443"]:
            with self.assertRaises(ValueError):
                m.parse_authority(bad)

    def test_status_code_strict(self):
        self.assertEqual(m.parse_status_code(b"HTTP/1.1 200 OK"), 200)
        self.assertEqual(
            m.parse_status_code(b"HTTP/1.1 502 Bad 200"), 502)
        self.assertIsNone(m.parse_status_code(b"garbage"))


class ValidationRaceTest(unittest.TestCase):
    def test_auth_uses_validated_snapshot(self):
        fwd = make_fwd()
        fwd.egress_geo = lambda: dict(PARIS_GEO)
        with mock.patch.object(m, "sync_system_tz", return_value=True), \
                mock.patch.object(m, "save_session_generation"):
            gen = fwd.ensure_region_valid()
            self.assertEqual(gen, 1)
            # another thread rotates after validation
            fwd.rotate_session(1, "test")
            self.assertEqual(fwd.generation, 2)
            # snapshot auth still names the validated session
            decoded = base64.b64decode(fwd.auth_header(gen)).decode()
            self.assertIn("session_iplock-bridgeparis1-", decoded)
            self.assertNotIn("-g2", decoded)
            # rotated generation is NOT validated
            self.assertFalse(fwd._validated_fresh(2))

    def test_validated_ttl_expiry(self):
        fwd = make_fwd()
        fwd.validated_generation = 1
        fwd.validated_at = m.time.monotonic() - m.VALIDATION_TTL_SEC - 1
        self.assertFalse(fwd._validated_fresh(1))

    def test_transient_geo_failure_does_not_rotate(self):
        fwd = make_fwd()

        def boom():
            raise m.GeoTransientError("rate limited")
        fwd.egress_geo = boom
        with mock.patch.object(m, "save_session_generation"):
            with self.assertRaises(ConnectionError):
                fwd.ensure_region_valid()
        self.assertEqual(fwd.generation, 1)  # good session not burned

    def test_ineligible_geo_rotates_within_budget(self):
        fwd = make_fwd()
        bad = dict(PARIS_GEO, countryCode="DE", city="Berlin",
                   lat=52.52, lon=13.405, timezone="Europe/Berlin")
        fwd.egress_geo = lambda: dict(bad)
        with mock.patch.object(m, "sync_system_tz", return_value=True), \
                mock.patch.object(m, "save_session_generation"):
            with self.assertRaises(ConnectionError):
                fwd.ensure_region_valid()
        # tried at most MAX_SESSION_TRIES sessions, no extra rotation
        self.assertEqual(fwd.generation, m.MAX_SESSION_TRIES)

    def test_tz_sync_failure_not_validated(self):
        fwd = make_fwd()
        fwd.egress_geo = lambda: dict(PARIS_GEO)
        with mock.patch.object(m, "sync_system_tz", return_value=False):
            with self.assertRaises(ConnectionError):
                fwd.ensure_region_valid()
        self.assertIsNone(fwd.validated_generation)


class GeoValidationTest(unittest.TestCase):
    def test_nan_rejected(self):
        fwd = make_fwd()
        ok, why, _ = fwd.validate_geo(dict(PARIS_GEO, lat=float("nan")))
        self.assertFalse(ok)

    def test_tz_alias_accepted(self):
        fwd = make_fwd({"tz": "Asia/Kolkata", "country": "in",
                        "anchor": (22.5726, 88.3639)})
        geo = dict(PARIS_GEO, countryCode="IN", lat=22.5726,
                   lon=88.3639, timezone="Asia/Calcutta")
        self.assertTrue(fwd.validate_geo(geo)[0])


class ConfigSafetyTest(unittest.TestCase):
    def _load(self, lines, mode=0o600):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".env", delete=False) as f:
            f.write(lines)
            path = f.name
        os.chmod(path, mode)
        old = m.ENV_PATH
        m.ENV_PATH = path
        try:
            return m.load_config()
        finally:
            m.ENV_PATH = old
            os.unlink(path)

    def test_env_permissions_enforced(self):
        with self.assertRaises(SystemExit):
            self._load("DECODO_USER=u\nDECODO_PASS=p\n", mode=0o644)

    def test_missing_credentials_clean_exit(self):
        with self.assertRaises(SystemExit):
            self._load("DECODO_CITY=paris\n")

    def test_inline_comment_and_city_normalization(self):
        cfg = self._load(
            "DECODO_USER=u\nDECODO_PASS=p\n"
            "DECODO_CITY=San Francisco  # switch city\n")
        self.assertEqual(cfg["city"], "san_francisco")
        self.assertEqual(cfg["country"], "us")

    def test_fixed_targeting_conflict_refused(self):
        with self.assertRaises(SystemExit):
            self._load(
                "DECODO_USER=user-x-country-us-city-new_york\n"
                "DECODO_PASS=p\nDECODO_CITY=paris\n")

    def test_targeting_parse_no_substring(self):
        t = m.parse_targeting("user-x-country-usa-city-parisxxx")
        self.assertEqual(t["country"], "usa")
        self.assertEqual(t["city"], "parisxxx")

    def test_valid_tz_rejects_paths(self):
        self.assertFalse(m.valid_tz("/etc/passwd"))
        self.assertFalse(m.valid_tz("../../etc/passwd"))
        self.assertFalse(m.valid_tz("zone.tab"))
        self.assertTrue(m.valid_tz("Europe/Paris"))


class StatusMergeTest(unittest.TestCase):
    def test_write_status_preserves_region_fields(self):
        with tempfile.TemporaryDirectory() as d:
            old = m.STATUS_PATH
            m.STATUS_PATH = os.path.join(d, "status.json")
            try:
                m.write_status({"region_ok": True, "geo_ip": "1.2.3.4"})
                m.write_status({"tz_ok": True})
                data = json.load(open(m.STATUS_PATH))
                self.assertEqual(data["geo_ip"], "1.2.3.4")
                self.assertTrue(data["region_ok"])
            finally:
                m.STATUS_PATH = old


class HandleSafetyTest(unittest.TestCase):
    def _run_handle(self, request, upstream_result=None):
        fwd = make_fwd()
        sent = []

        class FakeSock:
            def __init__(self):
                self.closed = False

            def settimeout(self, t):
                pass

            def sendall(self, data):
                sent.append(data)

            def close(self):
                self.closed = True

        client = FakeSock()
        up = FakeSock()
        with mock.patch.object(m, "read_head",
                               return_value=(request, b"")), \
                mock.patch.object(
                    m.Forwarder, "upstream",
                    return_value=upstream_result or (up, b"")), \
                mock.patch.object(m.Forwarder, "relay",
                                  return_value=None):
            fwd.handle(client)
        return sent, client, up

    def test_origin_form_rejected_400(self):
        sent, _, _ = self._run_handle(b"GET /path HTTP/1.1\r\nHost: x")
        self.assertIn(b"400", sent[0])

    def test_proxy_headers_stripped(self):
        captured = {}

        def fake_upstream(self, target):
            return self._up, b""
        fwd = make_fwd()

        class FakeSock:
            def settimeout(self, t):
                pass

            def sendall(self, data):
                captured.setdefault("sent", []).append(data)

            def close(self):
                pass
        client, up = FakeSock(), FakeSock()
        fwd._up = up
        req = (b"GET http://example.com/a HTTP/1.1\r\nHost: example.com"
               b"\r\nProxy-Authorization: Basic c2VjcmV0"
               b"\r\nProxy-Connection: keep-alive")
        with mock.patch.object(m, "read_head", return_value=(req, b"")), \
                mock.patch.object(m.Forwarder, "upstream", fake_upstream), \
                mock.patch.object(m.Forwarder, "relay",
                                  return_value=None):
            fwd.handle(client)
        forwarded = b"".join(captured["sent"])
        self.assertNotIn(b"Proxy-Authorization", forwarded)
        self.assertNotIn(b"c2VjcmV0", forwarded)


if __name__ == "__main__":
    unittest.main()
