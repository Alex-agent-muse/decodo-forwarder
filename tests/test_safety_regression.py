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
import socket
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location(
    "decodo_forwarder", os.path.join(ROOT, "decodo_forwarder.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


TEST_TOKEN = "Ab3dEf7hJk9mNp2qRs5tUv8wXy1zA4cE6gH8jK0m"


def make_fwd(cfg_extra=None):
    cfg = {"user_prefix": "user-x-country-fr-city-paris",
           "fixed_user": None, "pw": "pw", "country": "fr",
           "city": "paris", "tz": "Europe/Paris",
           "session": "bridgeparis1", "anchor": (48.8566, 2.3522),
           "max_distance_km": 150.0, "egress": ("127.0.0.1", 3128),
           "egress_tls": False, "gateway": ("gate.decodo.com", 7000),
           "gateway_tls_servername": "gate.decodo.com",
           "local_auth_token": TEST_TOKEN, "max_connections": 4}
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


LOCAL_AUTH = (b"Proxy-Authorization: Basic "
              + base64.b64encode(b"local:" + TEST_TOKEN.encode()))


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
        with mock.patch.object(m, "sync_process_tz", return_value=True), \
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
        with mock.patch.object(m, "sync_process_tz", return_value=True), \
                mock.patch.object(m, "save_session_generation"):
            with self.assertRaises(ConnectionError):
                fwd.ensure_region_valid()
        # tried at most MAX_SESSION_TRIES sessions, no extra rotation
        self.assertEqual(fwd.generation, m.MAX_SESSION_TRIES)

    def test_tz_sync_failure_not_validated(self):
        fwd = make_fwd()
        fwd.egress_geo = lambda: dict(PARIS_GEO)
        with mock.patch.object(m, "sync_process_tz", return_value=False):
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
        if "LOCAL_PROXY_TOKEN" not in lines:
            lines += "LOCAL_PROXY_TOKEN=" + TEST_TOKEN + "\n"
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

    def test_env_symlink_refused(self):
        # stat/read TOCTOU: open with O_NOFOLLOW + fstat on same fd
        with tempfile.TemporaryDirectory() as d:
            real = os.path.join(d, "real.env")
            link = os.path.join(d, "link.env")
            with open(real, "w") as f:
                f.write("DECODO_USER=u\nDECODO_PASS=p\n")
            os.chmod(real, 0o600)
            os.symlink(real, link)
            old = m.ENV_PATH
            m.ENV_PATH = link
            try:
                with self.assertRaises(SystemExit):
                    m.load_config()
            finally:
                m.ENV_PATH = old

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
    def test_write_status_drops_stale_region_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            old = m.STATUS_PATH
            m.STATUS_PATH = os.path.join(d, "status.json")
            try:
                m.write_status({"region_ok": True, "geo_ip": "1.2.3.4",
                                "city": "paris", "ok": True})
                m.write_status({"tz_ok": True})
                data = json.load(open(m.STATUS_PATH))
                # stale evidence must not be carried over as current
                self.assertNotIn("geo_ip", data)
                self.assertNotIn("region_ok", data)
                self.assertNotIn("ok", data)
                self.assertEqual(data["city"], "paris")  # non-volatile kept
            finally:
                m.STATUS_PATH = old

    def test_write_status_non_object_old_file(self):
        with tempfile.TemporaryDirectory() as d:
            old = m.STATUS_PATH
            m.STATUS_PATH = os.path.join(d, "status.json")
            try:
                with open(m.STATUS_PATH, "w") as f:
                    f.write('["not", "an", "object"]')
                m.write_status({"tz_ok": True})
                self.assertTrue(json.load(open(m.STATUS_PATH))["tz_ok"])
            finally:
                m.STATUS_PATH = old


class FakeSock:
    """Scripted socket: recv returns queued chunks, then b''."""

    def __init__(self, incoming=()):
        self.incoming = list(incoming)
        self.sent = []
        self.closed = False

    def settimeout(self, t):
        pass

    def recv(self, n):
        if not self.incoming:
            return b""
        chunk = self.incoming.pop(0)
        if len(chunk) > n:
            self.incoming.insert(0, chunk[n:])
            return chunk[:n]
        return chunk

    def sendall(self, data):
        self.sent.append(data)

    def shutdown(self, how):
        pass

    def close(self):
        self.closed = True


class HandleSafetyTest(unittest.TestCase):
    def _run_http(self, client_chunks, upstream_chunks):
        fwd = make_fwd()
        client = FakeSock(client_chunks)
        up = FakeSock(upstream_chunks)
        with mock.patch.object(m.Forwarder, "upstream",
                               return_value=(up, b"")):
            head, rest = m.read_head(client)
            fwd.handle_http(client, head, rest)
        return client, up

    def test_origin_form_rejected_400(self):
        client, up = self._run_http(
            [b"GET /path HTTP/1.1\r\nHost: x\r\n" + LOCAL_AUTH
             + b"\r\n\r\n"], [])
        self.assertIn(b"400", b"".join(client.sent))
        self.assertEqual(up.sent, [])

    def test_proxy_headers_stripped_every_request(self):
        # two keep-alive requests, both carrying proxy/hop headers,
        # incl. a Connection-named header on the second request
        req1 = (b"GET http://example.com/a HTTP/1.1\r\nHost: example.com"
                b"\r\n" + LOCAL_AUTH +
                b"\r\nProxy-Connection: keep-alive\r\n\r\n")
        req2 = (b"POST http://example.com/b HTTP/1.1\r\nHost: example.com"
                b"\r\n" + LOCAL_AUTH +
                b"\r\nConnection: X-Hop, keep-alive"
                b"\r\nX-Hop: hop-value"
                b"\r\nContent-Length: 3\r\n\r\nabc")
        resp = (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                b"Proxy-Authenticate: Basic realm=x\r\n\r\nok")
        client, up = self._run_http([req1 + req2], [resp, resp])
        forwarded = b"".join(up.sent)
        self.assertNotIn(b"Proxy-Authorization", forwarded)
        self.assertNotIn(base64.b64encode(b"local:" + TEST_TOKEN.encode()),
                         forwarded)
        self.assertNotIn(b"X-Hop", forwarded)
        self.assertNotIn(b"hop-value", forwarded)
        self.assertIn(b"GET /a HTTP/1.1", forwarded)
        self.assertIn(b"POST /b HTTP/1.1", forwarded)
        self.assertIn(b"abc", forwarded)
        # response proxy header stripped too
        self.assertNotIn(b"Proxy-Authenticate", b"".join(client.sent))

    def test_chunked_body_and_trailer_stripped(self):
        req = (b"POST http://example.com/c HTTP/1.1\r\nHost: example.com"
               b"\r\n" + LOCAL_AUTH +
               b"\r\nTransfer-Encoding: chunked\r\n\r\n"
               b"3\r\nabc\r\n0\r\nProxy-Authorization: Basic eA==\r\n"
               b"X-Trailer: keep\r\n\r\n")
        resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
        client, up = self._run_http([req], [resp])
        forwarded = b"".join(up.sent)
        self.assertIn(b"abc", forwarded)
        self.assertNotIn(b"Proxy-Authorization", forwarded)
        self.assertIn(b"X-Trailer: keep", forwarded)

    def test_smuggling_framing_rejected(self):
        for bad in [
                b"POST http://example.com/ HTTP/1.1\r\nHost: e\r\n"
                b"Content-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
                b"POST http://example.com/ HTTP/1.1\r\nHost: e\r\n"
                b"Content-Length: 3\r\nContent-Length: 4\r\n\r\n",
                b"GET http://example.com/ HTTP/1.1\r\nHost: e\r\n"
                b" folded\r\n\r\n",
                b"GET http://example.com/ HTTP/1.1\r\nHost : e\r\n\r\n"]:
            client, up = self._run_http([bad], [])
            self.assertIn(b"400", b"".join(client.sent), bad)
            self.assertEqual(up.sent, [], bad)


class TlsEgressTest(unittest.TestCase):
    def test_basic_only_after_tls_wrap(self):
        fwd = make_fwd()
        fwd.validated_generation = 1
        fwd.validated_at = m.time.monotonic()
        order = []
        plain = FakeSock([b"HTTP/1.1 200 OK\r\n\r\n"])
        tls_sock = FakeSock([b"HTTP/1.1 200 OK\r\n\r\n"])

        def fake_connect_via(proxy, target, timeout=20,
                             proxy_tls_servername=None):
            order.append(("connect_via", target))
            return plain, b""

        def fake_tls_wrap(sock, servername, timeout=20):
            order.append(("tls", servername))
            self.assertEqual(plain.sent, [])  # nothing sent pre-TLS
            return tls_sock
        with mock.patch.object(m, "connect_via", fake_connect_via), \
                mock.patch.object(m, "tls_wrap", fake_tls_wrap):
            s, _ = fwd.decodo_connect("api.anthropic.com:443")
        self.assertEqual(order[0][0], "connect_via")
        self.assertEqual(order[1], ("tls", "gate.decodo.com"))
        sent = b"".join(tls_sock.sent)
        self.assertIn(b"Proxy-Authorization: Basic ", sent)
        self.assertEqual(plain.sent, [])

    def test_tls_failure_sends_no_basic(self):
        fwd = make_fwd()
        fwd.validated_generation = 1
        fwd.validated_at = m.time.monotonic()
        plain = FakeSock()
        with mock.patch.object(
                m, "connect_via", return_value=(plain, b"")), \
                mock.patch.object(
                    m, "tls_wrap",
                    side_effect=m.ssl.SSLError("cert verify failed")):
            with self.assertRaises(m.ssl.SSLError):
                fwd.decodo_connect("api.anthropic.com:443")
        self.assertEqual(plain.sent, [])  # fail-closed, no plaintext Basic

    def test_connect_via_has_no_auth_parameter(self):
        import inspect
        self.assertNotIn("auth", inspect.signature(m.connect_via).parameters)

    def test_config_rejects_plaintext_egress_and_tls_off(self):
        load = ConfigSafetyTest()._load
        base = "DECODO_USER=u\nDECODO_PASS=p\n"
        with self.assertRaises(SystemExit):
            load(base + "EGRESS_PROXY=203.0.113.1:3128\n")
        with self.assertRaises(SystemExit):
            load(base + "EGRESS_PROXY=http://127.0.0.1:3128\n")
        with self.assertRaises(SystemExit):
            load(base + "DECODO_GATEWAY_TLS=off\n")
        with self.assertRaises(SystemExit):
            load(base + "DECODO_ALLOW_PLAINTEXT_BASIC=1\n")
        cfg = load(base + "EGRESS_PROXY=https://proxy.example.com:8443\n")
        self.assertTrue(cfg["egress_tls"])
        cfg = load(base + "EGRESS_PROXY=127.0.0.1:3128\n")
        self.assertFalse(cfg["egress_tls"])


class ProcessTzTest(unittest.TestCase):
    def test_apply_process_tz_only_touches_environ(self):
        old = os.environ.get("TZ")
        try:
            self.assertTrue(m.apply_process_tz("Europe/Paris"))
            self.assertEqual(os.environ["TZ"], "Europe/Paris")
            self.assertEqual(m.process_tz(), "Europe/Paris")
            self.assertFalse(m.apply_process_tz("../../etc/passwd"))
        finally:
            if old is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = old
            if hasattr(m.time, "tzset"):
                m.time.tzset()

    def test_no_global_tz_mutation_code(self):
        src = open(os.path.join(ROOT, "decodo_forwarder.py")).read()
        for banned in ("timedatectl", "set_system_tz", "subprocess",
                       "os.symlink", 'open("/etc/timezone", "w")'):
            self.assertNotIn(banned, src)

    def test_sync_ok_requires_explicit_region_ok(self):
        with tempfile.TemporaryDirectory() as d:
            old = m.STATUS_PATH
            m.STATUS_PATH = os.path.join(d, "status.json")
            try:
                with mock.patch.object(m, "apply_process_tz",
                                       return_value=True), \
                        mock.patch.object(m, "process_tz",
                                          return_value="Europe/Paris"):
                    m.sync_process_tz("Europe/Paris", "t", {})
                    self.assertFalse(json.load(open(m.STATUS_PATH))["ok"])
                    m.sync_process_tz("Europe/Paris", "t",
                                      {"region_ok": True})
                    self.assertTrue(json.load(open(m.STATUS_PATH))["ok"])
                    m.sync_process_tz("Europe/Paris", "t",
                                      {"region_ok": None})
                    self.assertFalse(json.load(open(m.STATUS_PATH))["ok"])
            finally:
                m.STATUS_PATH = old


class GuardValidatedOrderTest(unittest.TestCase):
    def test_guard_tz_failure_does_not_refresh_validated(self):
        fwd = make_fwd()
        fwd.validated_generation = 1
        fwd.validated_at = m.time.monotonic() - 1000
        fwd.egress_geo = lambda: dict(PARIS_GEO)
        with mock.patch.object(m, "sync_process_tz", return_value=False):
            fwd.tz_guard_once(check_geo=True)
        self.assertIsNone(fwd.validated_generation)

    def test_guard_success_refreshes_after_sync(self):
        fwd = make_fwd()
        fwd.egress_geo = lambda: dict(PARIS_GEO)
        with mock.patch.object(m, "sync_process_tz", return_value=True):
            fwd.tz_guard_once(check_geo=True)
        self.assertEqual(fwd.validated_generation, 1)
        self.assertTrue(fwd._validated_fresh(1))

    def test_guard_rotated_during_geo_discards_evidence(self):
        fwd = make_fwd()

        def geo_and_rotate():
            with mock.patch.object(m, "save_session_generation"):
                fwd.rotate_session(1, "test")
            return dict(PARIS_GEO)
        fwd.egress_geo = geo_and_rotate
        seen = {}
        with mock.patch.object(
                m, "sync_process_tz",
                side_effect=lambda tz, r, extra=None: seen.update(extra or {})
                or True):
            fwd.tz_guard_once(check_geo=True)
        self.assertIsNone(seen["region_ok"])
        self.assertIsNone(fwd.validated_generation)


class NonObjectJsonTest(unittest.TestCase):
    def test_session_state_non_object(self):
        with tempfile.TemporaryDirectory() as d:
            old = m.SESSION_STATE_PATH
            m.SESSION_STATE_PATH = os.path.join(d, "s.json")
            try:
                for payload in ('[1,2]', '"x"', '42', 'null'):
                    with open(m.SESSION_STATE_PATH, "w") as f:
                        f.write(payload)
                    self.assertEqual(
                        m.load_session_generation("bridgeparis1"), 1)
            finally:
                m.SESSION_STATE_PATH = old


class HeaderBoundaryTest(unittest.TestCase):
    def test_read_head_requires_terminator_eof(self):
        # incomplete 200 at EOF must not be accepted
        sock = FakeSock([b"HTTP/1.1 200 OK\r\nX: y"])
        with self.assertRaises(ConnectionError):
            m.read_head(sock)

    def test_read_head_limit_without_terminator(self):
        sock = FakeSock([b"HTTP/1.1 200 OK\r\nX: " + b"a" * 20000])
        with self.assertRaises(ConnectionError):
            m.read_head(sock)

    def test_read_head_bare_lf_not_terminator(self):
        sock = FakeSock([b"HTTP/1.1 200 OK\n\n"])
        with self.assertRaises(ConnectionError):
            m.read_head(sock)

    def test_read_head_exact_limit_terminated_ok(self):
        head = b"HTTP/1.1 200 OK\r\nX: " + b"a" * 100
        sock = FakeSock([head + b"\r\n\r\nREST"])
        got, rest = m.read_head(sock)
        self.assertEqual(got, head)
        self.assertEqual(rest, b"REST")

    def test_buffered_reader_limit_boundary(self):
        r = m.BufferedReader(FakeSock([b"a" * 100]), b"")
        with self.assertRaises(ValueError):
            r.read_until(b"\r\n\r\n", limit=64)
        r = m.BufferedReader(FakeSock([]), b"GET / HTTP/1.1\r\n\r\n")
        self.assertEqual(r.read_until(b"\r\n\r\n", limit=64),
                         b"GET / HTTP/1.1")

    def test_header_count_and_line_limits(self):
        many = b"GET http://e/ HTTP/1.1" + b"".join(
            b"\r\nX-H%d: v" % i for i in range(m.MAX_HEADER_COUNT + 1))
        with self.assertRaises(ValueError):
            m.parse_headers(many)
        long_line = b"GET http://e/ HTTP/1.1\r\nX: " + b"a" * 9000
        with self.assertRaises(ValueError):
            m.parse_headers(long_line)

    def test_bare_lf_and_control_rejected(self):
        with self.assertRaises(ValueError):
            m.parse_headers(b"GET http://e/ HTTP/1.1\r\nX: a\nb")
        with self.assertRaises(ValueError):
            m.parse_headers(b"GET http://e/ HTTP/1.1\r\nX: a\x01b")

    def test_request_line_strict(self):
        for bad in [b"GET  http://e/ HTTP/1.1", b"GET http://e/ HTTP/2",
                    b"GET http://e/", b"GET\thttp://e/ HTTP/1.1"]:
            with self.assertRaises(ValueError):
                m.parse_request_line(bad)
        self.assertEqual(
            m.parse_request_line(b"CONNECT e:443 HTTP/1.1")[:2],
            ("CONNECT", "e:443"))

    def test_status_line_strict(self):
        self.assertIsNone(m.parse_status_code(b"HTTP/1.1 2000 OK"))
        self.assertIsNone(m.parse_status_code(b"HTTP/1.1 20 OK"))
        self.assertIsNone(m.parse_status_code(b"HTTP/9.9 200 OK"))

    def test_chunk_boundary_validated(self):
        reader = m.BufferedReader(FakeSock([]), b"3\r\nabcXX0\r\n\r\n")
        with self.assertRaises(ValueError):
            m.forward_body(reader, FakeSock(), None, True)
        reader = m.BufferedReader(FakeSock([]), b"zz\r\nabc\r\n")
        with self.assertRaises(ValueError):
            m.forward_body(reader, FakeSock(), None, True)
        reader = m.BufferedReader(
            FakeSock([]), b"3\r\nabc\r\n0\r\n" + b"X-T: v\r\n" * 101
            + b"\r\n")
        with self.assertRaises(ValueError):
            m.forward_body(reader, FakeSock(), None, True)

    def test_content_length_strict(self):
        for bad in ["+3", "3 ", "0x3", "99999999999999999999"]:
            headers = [("content-length", b"", bad.strip())]
            if bad == "3 ":
                continue  # value strip is transport-level, ok
            with self.assertRaises(ValueError):
                m.header_framing(headers)


class CallerAuthTest(unittest.TestCase):
    def test_basic_and_bearer(self):
        fwd = make_fwd()
        basic = base64.b64encode(b"local:" + TEST_TOKEN.encode()).decode()
        self.assertTrue(fwd.caller_authorized(
            [("proxy-authorization", b"", f"Basic {basic}")]))
        self.assertTrue(fwd.caller_authorized(
            [("proxy-authorization", b"", "Bearer " + TEST_TOKEN)]))
        self.assertFalse(fwd.caller_authorized([]))
        self.assertFalse(fwd.caller_authorized(
            [("proxy-authorization", b"", "Bearer wrong")]))
        wrong_user = base64.b64encode(b"root:" + TEST_TOKEN.encode()).decode()
        self.assertFalse(fwd.caller_authorized(
            [("proxy-authorization", b"", f"Basic {wrong_user}")]))
        self.assertFalse(fwd.caller_authorized(
            [("proxy-authorization", b"", "Basic !!!notb64!!!")]))
        self.assertFalse(fwd.caller_authorized(
            [("proxy-authorization", b"", "Bearer " + TEST_TOKEN),
             ("proxy-authorization", b"", "Bearer " + TEST_TOKEN)]))

    def test_unauthenticated_http_407_no_upstream(self):
        fwd = make_fwd()
        client = FakeSock([b"GET http://example.com/ HTTP/1.1\r\n"
                           b"Host: example.com\r\n\r\n"])
        up = FakeSock()
        with mock.patch.object(m.Forwarder, "upstream",
                               return_value=(up, b"")) as up_mock:
            head, rest = m.read_head(client)
            fwd.handle_http(client, head, rest)
        self.assertIn(b"407", b"".join(client.sent))
        up_mock.assert_not_called()

    def test_unauthenticated_connect_407(self):
        fwd = make_fwd()
        client = FakeSock([b"CONNECT example.com:443 HTTP/1.1\r\n"
                           b"Host: example.com:443\r\n\r\n"])
        with mock.patch.object(m.Forwarder, "upstream") as up_mock:
            fwd.handle(client)
        self.assertIn(b"407", b"".join(client.sent))
        up_mock.assert_not_called()

    def test_config_requires_local_token(self):
        load = ConfigSafetyTest()._load
        with tempfile.NamedTemporaryFile(
                "w", suffix=".env", delete=False) as f:
            f.write("DECODO_USER=u\nDECODO_PASS=p\n")
            path = f.name
        os.chmod(path, 0o600)
        old = m.ENV_PATH
        m.ENV_PATH = path
        try:
            with self.assertRaises(SystemExit):
                m.load_config()
        finally:
            m.ENV_PATH = old
            os.unlink(path)
        with self.assertRaises(SystemExit):
            load("DECODO_USER=u\nDECODO_PASS=p\n"
                 "LOCAL_PROXY_TOKEN=short\n")
        cfg = load("DECODO_USER=u\nDECODO_PASS=p\n"
                   "DECODO_MAX_CONNECTIONS=999\n".replace(
                       "999", "8"))
        self.assertEqual(cfg["max_connections"], 8)
        with self.assertRaises(SystemExit):
            load("DECODO_USER=u\nDECODO_PASS=p\n"
                 "DECODO_MAX_CONNECTIONS=0\n")

    def test_connection_cap_semaphore(self):
        fwd = make_fwd({"max_connections": 2})
        self.assertTrue(fwd._conn_slots.acquire(blocking=False))
        self.assertTrue(fwd._conn_slots.acquire(blocking=False))
        self.assertFalse(fwd._conn_slots.acquire(blocking=False))
        fwd._conn_slots.release()
        self.assertTrue(fwd._conn_slots.acquire(blocking=False))


class RelayDeadlineTest(unittest.TestCase):
    """Residual (1): relay must not disable timeouts / block forever."""

    class RelaySock:
        def __init__(self, recv_data=None, send_block=False):
            self.recv_data = recv_data
            self.send_block = send_block
            self.timeouts = []
            self.closed = False
            self.sent = b""

        def settimeout(self, t):
            self.timeouts.append(t)

        def recv(self, n):
            return self.recv_data if self.recv_data is not None else b"x"

        def send(self, data):
            if self.send_block:
                # peer never reads: block for the full socket timeout,
                # then raise like a real timed-out send
                t = self.timeouts[-1]
                assert t is not None, "send with timeout disabled"
                time.sleep(t)
                raise socket.timeout("send timed out")
            self.sent += bytes(data)
            return len(data)

        def shutdown(self, how):
            pass

        def close(self):
            self.closed = True

    def test_trickle_cannot_outlive_hard_deadline(self):
        a = self.RelaySock()          # always readable, 1 byte each time
        b = self.RelaySock(recv_data=b"")
        select_timeouts = []

        def fake_select(rlist, wlist, xlist, timeout):
            select_timeouts.append(timeout)
            return ([a], [], [])
        start = time.monotonic()
        with mock.patch.object(m.select, "select", fake_select):
            m.Forwarder.relay(a, b, max_seconds=0.3, idle_seconds=60)
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 2.0)
        self.assertTrue(a.closed and b.closed)
        for t in a.timeouts + b.timeouts + select_timeouts:
            self.assertIsNotNone(t)               # never disabled
            self.assertLessEqual(t, 0.3 + 0.05)   # bounded by deadline

    def test_blocked_send_bounded_by_deadline_and_slot_released(self):
        a = self.RelaySock(recv_data=b"data")
        b = self.RelaySock(recv_data=b"", send_block=True)
        start = time.monotonic()
        with mock.patch.object(m.select, "select",
                               lambda r, w, x, t: ([a], [], [])):
            m.Forwarder.relay(a, b, max_seconds=0.3, idle_seconds=60)
        self.assertLess(time.monotonic() - start, 2.0)
        self.assertTrue(a.closed and b.closed)
        self.assertTrue(all(t is not None and t <= 0.35
                            for t in b.timeouts))

    def test_idle_relay_closes(self):
        a, b = socket.socketpair()
        start = time.monotonic()
        m.Forwarder.relay(a, b, max_seconds=30, idle_seconds=0.2)
        self.assertLess(time.monotonic() - start, 5.0)
        self.assertEqual(a.fileno(), -1)
        self.assertEqual(b.fileno(), -1)

    def test_connection_slot_released_after_handle(self):
        fwd = make_fwd({"max_connections": 1})
        self.assertTrue(fwd._conn_slots.acquire(blocking=False))
        fwd._handle_capped(FakeSock([]))  # EOF head -> error path
        self.assertTrue(fwd._conn_slots.acquire(blocking=False))


class LocalTokenStrengthTest(unittest.TestCase):
    """Residual (2): non-ASCII / weak LOCAL_PROXY_TOKEN."""

    WEAK = ["t" * 40,                 # length without strength
            "ab" * 20,                # short period
            "0123456789" * 4,         # repeated sequence
            "0123456789abcdef" * 2,   # period-16 repeat
            "\u00e9" * 40,            # non-ASCII
            TEST_TOKEN[:20] + " " + TEST_TOKEN[20:],  # whitespace
            "short"]

    def test_weak_tokens_rejected_at_config_and_init(self):
        load = ConfigSafetyTest()._load
        for weak in self.WEAK:
            with self.assertRaises(SystemExit, msg=repr(weak)):
                load("DECODO_USER=u\nDECODO_PASS=p\n"
                     f"LOCAL_PROXY_TOKEN={weak}\n")
            with self.assertRaises(ValueError, msg=repr(weak)):
                make_fwd({"local_auth_token": weak})

    def test_strong_tokens_accepted(self):
        self.assertIsNone(m.local_token_error(TEST_TOKEN))
        self.assertIsNone(m.local_token_error(
            "9f2c41a8b7e03d5c6a91f4b28e7d0c53a6f19b84"))  # hex
        self.assertIsNone(m.local_token_error(
            "dGVzdC10b2tlbi1mb3ItdGVzdHMtb25seS0xMjM0NTY="))  # base64

    def test_non_ascii_presented_credential_rejected_not_raised(self):
        fwd = make_fwd()
        self.assertFalse(fwd.caller_authorized(
            [("proxy-authorization", b"", "Bearer " + "\u00e9" * 40)]))
        basic = base64.b64encode(
            ("local:" + "\u00e9" * 40).encode("utf-8")).decode()
        self.assertFalse(fwd.caller_authorized(
            [("proxy-authorization", b"", f"Basic {basic}")]))
        # and the real token still works both ways
        self.assertTrue(fwd.caller_authorized(
            [("proxy-authorization", b"", "Bearer " + TEST_TOKEN)]))


class PartialResponseBoundaryTest(unittest.TestCase):
    """Residual (3): no 502 appended after a partial HTTP response."""

    REQ = (b"GET http://example.com/a HTTP/1.1\r\nHost: example.com"
           b"\r\n" + LOCAL_AUTH + b"\r\n\r\n")

    def _run_handle(self, client_chunks, up=None, up_error=None):
        fwd = make_fwd()
        client = FakeSock(client_chunks)
        patcher = mock.patch.object(
            m.Forwarder, "upstream",
            side_effect=up_error) if up_error else mock.patch.object(
            m.Forwarder, "upstream", return_value=(up, b""))
        with patcher:
            fwd.handle(client)
        return b"".join(client.sent)

    def test_partial_body_then_eof_no_trailing_502(self):
        up = FakeSock([b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n"
                       b"\r\nabc"])  # then EOF mid-body
        sent = self._run_handle([self.REQ], up=up)
        self.assertIn(b"200 OK", sent)
        # response head already sent (body chunk buffered, then EOF):
        # connection must close as-is, no second response appended
        self.assertTrue(sent.endswith(b"\r\n\r\n"))
        self.assertNotIn(b"502", sent)

    def test_malformed_chunk_after_head_no_trailing_502(self):
        up = FakeSock([b"HTTP/1.1 200 OK\r\n"
                       b"Transfer-Encoding: chunked\r\n\r\nzz\r\n"])
        sent = self._run_handle([self.REQ], up=up)
        self.assertIn(b"200 OK", sent)
        self.assertNotIn(b"502", sent)

    def test_second_request_partial_no_trailing_502(self):
        resp1 = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
        resp2 = (b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n"
                 b"\r\nabc")
        up = FakeSock([resp1, resp2])
        sent = self._run_handle([self.REQ + self.REQ], up=up)
        self.assertEqual(sent.count(b"HTTP/1.1 200"), 2)
        self.assertNotIn(b"502", sent)

    def test_failure_before_any_response_still_502(self):
        sent = self._run_handle(
            [self.REQ], up_error=ConnectionError("upstream down"))
        self.assertEqual(sent.count(b"502 Bad Gateway"), 1)
        self.assertNotIn(b"200", sent)

    def test_invalid_upstream_head_still_502(self):
        up = FakeSock([b"garbage\r\n\r\n"])
        sent = self._run_handle([self.REQ], up=up)
        self.assertEqual(sent.count(b"502 Bad Gateway"), 1)


if __name__ == "__main__":

    unittest.main()
