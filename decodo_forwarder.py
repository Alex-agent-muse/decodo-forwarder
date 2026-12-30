#!/usr/bin/env python3
"""Local proxy: Anthropic hosts -> Decodo residential,
everything else -> egress proxy. Credential file: decodo.env next to this
script (0600) with DECODO_USER / DECODO_PASS (base user, no targeting).
Listen 127.0.0.1:18080. Fail-closed for Anthropic hosts (no silent fallback).

规则（用户 2026-12-30）：VM 系统时区必须跟随 Claude 出口家宽 IP 的位置时区。
指定城市是通配配置，不是写死的巴黎：只改 DECODO_CITY（如 paris ->
san_francisco），国家、时区、区域校验锚点、session 名全部自动跟随
新城市（us / America/Los_Angeles / 旧金山锚点），轮换 IP 的区域
检测随之变成新城市附近；系统时区随之切换，不允许只换 IP 不换时区。
显式给了与已知城市不一致的 DECODO_COUNTRY / DECODO_TZ 时拒绝启动。
本脚本实现校验与自动同步（纯脚本自动化，零 token）：
  - 换 IP 马上换时区，不等周期：session 轮换成功后立即经新出口查
    实际 IP 地理时区并同步系统时区（用户 2026-12-30 补充）。
  - 启动时立即查一次实际 IP 并同步；每 30 分钟只做检测确认
    （经家宽出口查 geo + 系统时区复核），发现不一致当场二次确认、
    立即切换，不等下一个周期。VM 重启把 /etc/localtime 重置回
    Etc/UTC 时靠启动/周期校验拉回。
  - 每次校验结果写脚本目录下 tz-sync-status.json（可见记录）。
  - 手工校验：--check-tz [--geo]（一致 exit 0，不一致 exit 1）；
    手工同步：--sync-tz。
家宽位置配置（decodo.env；城市是通配，巴黎只是缺省示例）：
  DECODO_CITY=paris            # 改成 san_francisco 即整体切旧金山
  DECODO_COUNTRY / DECODO_TZ   # 可选，缺省按城市派生；与已知城市
                               # 不一致时拒绝启动
  DECODO_SESSION               # 可选，缺省按城市派生 bridge<city>1
  EGRESS_PROXY=host:port       # 可选，非 Anthropic 流量的出口代理
城市不在内置表内时须同时给 DECODO_COUNTRY / DECODO_TZ /
DECODO_LAT / DECODO_LON，否则拒绝启动（不猜）。

区域范围规则（用户 2026-12-30）：轮换出的 IP 必须确认在指定区域
或附近，不能太远。每个新 session（启动首个、502 轮换后的、周期
检测发现 IP 变化的）在承载 Anthropic 流量之前，先经该 session
出口查实际 IP 地理位置并校验，全部满足才放行：
  - 国家代码 == DECODO_COUNTRY；
  - 与指定城市锚点的直线距离 <= DECODO_MAX_DISTANCE_KM
    （缺省 150km，覆盖指定城市及周边；锚点见 CITY_ANCHOR，
    未知城市须在 decodo.env 给 DECODO_LAT / DECODO_LON，
    否则拒绝启动，不猜位置）；
  - 实际 IP 时区 == DECODO_TZ。
任一不满足（或地理查询确认不了）就丢弃该 session、轮换下一个
再校验，最多试 5 个 session；仍不合格则 fail-closed 报错，
绝不让 Anthropic 流量走区域外/未确认的 IP，更不回落机房 IP。
校验结果（距离、城市、国家）写进 tz-sync-status.json。

session_iplock 语义（Decodo 官方）：锁定 IP 下线后不自动换 IP，
CONNECT 直接 502 "session has ended"，整个 sessionduration 内都如此。
2026-12-30 实测：锁定 IP 下线后全线 502，换新 session 名立刻恢复。
因此本脚本在 Decodo 返回 502 时自动
轮换 session 名（generation+1，持久化到 decodo-session.json）并重试，
最多 3 次；仍失败才 fail-closed 报错，绝不回落到机房 IP。
"""
import os, socket, base64, threading, select, sys, json, time, subprocess, math
from urllib.parse import urlsplit

DEFAULT_EGRESS = ("127.0.0.1", 3128)  # decodo.env 的 EGRESS_PROXY 可覆盖
GATEWAY = "gate.decodo.com:7000"
ANTHROPIC_SUFFIXES = (".anthropic.com", ".claude.ai", ".claude.com")
ANTHROPIC_HOSTS = {"anthropic.com", "claude.ai", "claude.com", "api.anthropic.com"}
# 配置/状态文件默认在脚本所在目录（systemd 下 HOME 可能不是用户目录，
# 不能用 ~）；DECODO_OPS_DIR 环境变量可覆盖
OPS_DIR = os.environ.get("DECODO_OPS_DIR") or os.path.dirname(
    os.path.abspath(__file__))
ENV_PATH = os.environ.get("DECODO_ENV_FILE") or OPS_DIR + "/decodo.env"
STATUS_PATH = OPS_DIR + "/tz-sync-status.json"
SESSION_STATE_PATH = OPS_DIR + "/decodo-session.json"
CITY_TZ = {
    "paris": "Europe/Paris",
    "san_francisco": "America/Los_Angeles",
    "sanfrancisco": "America/Los_Angeles",
    "los_angeles": "America/Los_Angeles",
    "new_york": "America/New_York",
    "london": "Europe/London",
    "tokyo": "Asia/Tokyo",
    "singapore": "Asia/Singapore",
    "hong_kong": "Asia/Hong_Kong",
    "sydney": "Australia/Sydney",
}
# 已知城市的国家代码；只改 DECODO_CITY 时国家自动跟随
CITY_COUNTRY = {
    "paris": "fr",
    "san_francisco": "us",
    "sanfrancisco": "us",
    "los_angeles": "us",
    "new_york": "us",
    "london": "gb",
    "tokyo": "jp",
    "singapore": "sg",
    "hong_kong": "hk",
    "sydney": "au",
}
# 指定城市锚点坐标（区域校验的圆心）；未知城市用 DECODO_LAT/LON 覆盖
CITY_ANCHOR = {
    "paris": (48.8566, 2.3522),
    "san_francisco": (37.7749, -122.4194),
    "sanfrancisco": (37.7749, -122.4194),
    "los_angeles": (34.0522, -118.2437),
    "new_york": (40.7128, -74.0060),
    "london": (51.5074, -0.1278),
    "tokyo": (35.6762, 139.6503),
    "singapore": (1.3521, 103.8198),
    "hong_kong": (22.3193, 114.1694),
    "sydney": (-33.8688, 151.2093),
}
DEFAULT_MAX_DISTANCE_KM = 150.0
MAX_SESSION_TRIES = 5  # 区域校验最多轮换试几个 session，仍不合格 fail-closed

def haversine_km(lat1, lon1, lat2, lon2):
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))

def log(msg):
    print(f"[tz-sync] {msg}", file=sys.stderr, flush=True)

def load_env():
    env = {}
    with open(ENV_PATH) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip().strip('"').strip("'")
    return env

def load_config():
    env = load_env()
    # 城市是通配：只改 DECODO_CITY，国家/时区/锚点/session 全跟随。
    # 巴黎只是缺省示例，不是写死的检测区域。
    city = env.get("DECODO_CITY", "paris").strip().lower()
    country = env.get("DECODO_COUNTRY", "").strip().lower() \
        or CITY_COUNTRY.get(city, "")
    if not country:
        raise SystemExit(
            f"DECODO_CITY={city} 不在 CITY_COUNTRY 表内且未设 "
            "DECODO_COUNTRY，拒绝启动：区域校验须知指定国家，不猜。")
    if city in CITY_COUNTRY and country != CITY_COUNTRY[city]:
        raise SystemExit(
            f"DECODO_COUNTRY={country} 与 DECODO_CITY={city} 的国家 "
            f"{CITY_COUNTRY[city]} 不一致，拒绝启动：换城市时国家应"
            "自动跟随，显式配置不能自相矛盾。")
    tz = env.get("DECODO_TZ", "").strip() or CITY_TZ.get(city, "")
    if not tz:
        raise SystemExit(
            f"DECODO_CITY={city} 不在 CITY_TZ 表内且未设 DECODO_TZ，"
            "拒绝启动：系统时区必须跟随家宽 IP 时区，不猜。")
    if city in CITY_TZ and tz != CITY_TZ[city]:
        raise SystemExit(
            f"DECODO_TZ={tz} 与 DECODO_CITY={city} 的时区 "
            f"{CITY_TZ[city]} 不一致，拒绝启动：换城市时时区应"
            "自动跟随，显式配置不能自相矛盾。")
    if not valid_tz(tz):
        raise SystemExit(f"DECODO_TZ={tz} 不是有效的 IANA 时区，拒绝启动。")
    egress = DEFAULT_EGRESS
    egress_s = env.get("EGRESS_PROXY", "").strip()
    if egress_s:
        host, _, port_s = egress_s.rpartition(":")
        try:
            egress = (host, int(port_s))
            if not host or not (0 < egress[1] < 65536):
                raise ValueError
        except ValueError:
            raise SystemExit(
                f"EGRESS_PROXY={egress_s} 不是 host:port，拒绝启动。")
    session = env.get("DECODO_SESSION", "").strip() or \
        f"bridge{city.replace('_', '')}1"
    # 区域校验锚点与半径：轮换 IP 必须在指定区域或附近，不能太远
    anchor = CITY_ANCHOR.get(city)
    lat_s, lon_s = env.get("DECODO_LAT", "").strip(), \
        env.get("DECODO_LON", "").strip()
    if lat_s or lon_s:
        try:
            anchor = (float(lat_s), float(lon_s))
        except ValueError:
            raise SystemExit("DECODO_LAT/DECODO_LON 必须是数字坐标，拒绝启动。")
    if not anchor or not (-90 <= anchor[0] <= 90 and -180 <= anchor[1] <= 180):
        raise SystemExit(
            f"DECODO_CITY={city} 不在 CITY_ANCHOR 表内且未给有效的 "
            "DECODO_LAT/DECODO_LON，拒绝启动：轮换 IP 须校验区域范围，不猜位置。")
    try:
        max_distance_km = float(env.get("DECODO_MAX_DISTANCE_KM", "")
                                or DEFAULT_MAX_DISTANCE_KM)
    except ValueError:
        raise SystemExit("DECODO_MAX_DISTANCE_KM 必须是数字，拒绝启动。")
    if not (0 < max_distance_km <= 2000):
        raise SystemExit(
            f"DECODO_MAX_DISTANCE_KM={max_distance_km} 不合理（须 0-2000），拒绝启动。")
    user, pw = env["DECODO_USER"], env["DECODO_PASS"]
    # Decodo username targeting syntax:
    # user-<name>-country-<cc>-city-<city>-session_iplock-<s>-sessionduration-1440
    # If dashboard user already contains targeting, use as-is (no rotation);
    # warn if that fixed targeting disagrees with the configured city,
    # because region validation follows the config, not the fixed user.
    fixed_user = None
    if "country-" in user:
        fixed_user = user
        if f"country-{country}" not in user or f"city-{city}" not in user:
            log(f"WARNING DECODO_USER 已含固定 targeting 且与配置 "
                f"{country}/{city} 不符；区域校验按配置走，"
                "出口大概率过不了校验并 fail-closed。")
    else:
        if not user.startswith("user-"):
            user = f"user-{user}"
        user = f"{user}-country-{country}-city-{city}"
    return {"user_prefix": user, "fixed_user": fixed_user, "pw": pw,
            "country": country, "city": city, "tz": tz, "session": session,
            "anchor": anchor, "max_distance_km": max_distance_km,
            "egress": egress}

def load_session_generation(base_session):
    """读持久化的 session generation；文件缺失/损坏/基名不符时从 1 开始
    （基名不符说明配置换了城市/session，旧 generation 不再适用）。"""
    try:
        with open(SESSION_STATE_PATH) as f:
            state = json.load(f)
        if state.get("base_session") == base_session:
            return max(1, int(state.get("generation", 1)))
    except Exception:
        pass
    return 1

def save_session_generation(base_session, generation):
    try:
        tmp = SESSION_STATE_PATH + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"base_session": base_session,
                       "generation": generation,
                       "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}, f)
        os.rename(tmp, SESSION_STATE_PATH)
    except OSError as e:
        log(f"ERROR 写 session 状态失败（重启后可能回到旧 session）：{e}")

def valid_tz(tz):
    return bool(tz) and ".." not in tz and \
        os.path.isfile(os.path.join("/usr/share/zoneinfo", tz))

def system_tz():
    """当前系统时区名；读不到返回 ''。"""
    try:
        target = os.readlink("/etc/localtime")
        marker = "zoneinfo/"
        if marker in target:
            return target.split(marker, 1)[1]
    except OSError:
        pass
    try:
        with open("/etc/timezone") as f:
            return f.read().strip()
    except OSError:
        return ""

def set_system_tz(tz):
    """设置系统时区，成功返回 True。先 timedatectl，失败再改 symlink。"""
    try:
        r = subprocess.run(["timedatectl", "set-timezone", tz],
                           capture_output=True, text=True, timeout=15)
        if r.returncode == 0 and system_tz() == tz:
            return True
        log(f"timedatectl set-timezone {tz} rc={r.returncode} "
            f"{r.stderr.strip()[:200]}，改走 symlink")
    except Exception as e:
        log(f"timedatectl 不可用（{e}），改走 symlink")
    try:
        tmp = "/etc/.localtime.tmp"
        try:
            os.unlink(tmp)
        except OSError:
            pass
        os.symlink(os.path.join("/usr/share/zoneinfo", tz), tmp)
        os.rename(tmp, "/etc/localtime")
        with open("/etc/timezone", "w") as f:
            f.write(tz + "\n")
    except OSError as e:
        log(f"ERROR 设置系统时区失败：{e}")
        return False
    return system_tz() == tz

def write_status(status):
    status = dict(status, checked_at=time.strftime("%Y-%m-%dT%H:%M:%S%z"))
    try:
        tmp = STATUS_PATH + ".tmp"
        with open(tmp, "w") as f:
            json.dump(status, f, ensure_ascii=False, indent=1)
        os.rename(tmp, STATUS_PATH)
    except OSError as e:
        log(f"ERROR 写状态文件失败：{e}")

def sync_system_tz(expected_tz, reason, extra=None):
    """确保系统时区 == expected_tz；幂等。返回是否一致。"""
    before = system_tz()
    ok = before == expected_tz
    if not ok:
        log(f"系统时区 {before or '(未知)'} != 家宽时区 {expected_tz}"
            f"（{reason}），自动修正")
        ok = set_system_tz(expected_tz)
    after = system_tz()
    ok = ok and after == expected_tz
    if ok:
        log(f"系统时区 {after} 与家宽时区一致（{reason}）")
    else:
        log(f"ERROR 系统时区仍为 {after or '(未知)'}，应为 {expected_tz}"
            f"（{reason}）；需人工处理，见 {STATUS_PATH}")
    write_status(dict(expected_tz=expected_tz, system_tz=after,
                      ok=ok, reason=reason, **(extra or {})))
    return ok

def read_head(s):
    resp = b""
    while b"\r\n\r\n" not in resp and len(resp) < 16384:
        c = s.recv(4096)
        if not c:
            break
        resp += c
    head, _, rest = resp.partition(b"\r\n\r\n")
    return head, rest

def connect_via(proxy, target, auth=None, timeout=20):
    s = socket.create_connection(proxy, timeout=timeout)
    req = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
    if auth:
        req += f"Proxy-Authorization: Basic {auth}\r\n"
    s.sendall((req + "\r\n").encode())
    head, rest = read_head(s)
    if b" 200" not in head.split(b"\r\n")[0]:
        s.close()
        raise ConnectionError(head.split(b"\r\n")[0].decode(errors="replace"))
    return s, rest

def is_anthropic(host):
    host = (host or "").lower()
    return host in ANTHROPIC_HOSTS or host.endswith(ANTHROPIC_SUFFIXES)

class Forwarder:
    def init_state(self, cfg):
        self.cfg = cfg
        self.expected_tz = cfg["tz"]
        self.session_lock = threading.Lock()
        self.tz_lock = threading.Lock()
        self.validation_lock = threading.Lock()
        self.last_geo_ip = None
        self.validated_generation = None  # 已通过区域校验的 session generation
        self.generation = load_session_generation(cfg["session"])

    def __init__(self, port=18080):
        self.init_state(load_config())
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", port))
        self.srv.listen(50)
        self.port = port

    def current_session(self):
        # generation 1 用基名本身（兼容历史 session），之后加 -g<N> 后缀
        if self.generation <= 1:
            return self.cfg["session"]
        return f"{self.cfg['session']}-g{self.generation}"

    def auth_header(self):
        if self.cfg["fixed_user"]:
            user = self.cfg["fixed_user"]
        else:
            user = (f"{self.cfg['user_prefix']}"
                    f"-session_iplock-{self.current_session()}"
                    f"-sessionduration-1440")
        return base64.b64encode(
            f"{user}:{self.cfg['pw']}".encode()).decode()

    def rotate_session(self, failed_generation, reason):
        """轮换 session 名（502 自愈 / 区域校验不合格）。并发下只轮换一次。
        轮换后新 IP 未确认区域前不放行 Anthropic 流量。"""
        with self.session_lock:
            if self.generation != failed_generation:
                return  # 已被其他线程轮换过
            self.generation += 1
            if self.validated_generation == failed_generation:
                self.validated_generation = None
            save_session_generation(self.cfg["session"], self.generation)
            log(f"session 轮换到 {self.current_session()}（{reason}）")

    def validate_geo(self, geo):
        """区域校验：国家、距指定城市锚点距离、时区三项全满足才合格。
        返回 (ok, reason, distance_km)。geo 缺字段按不合格处理。"""
        if not geo:
            return False, "地理查询无结果，无法确认区域", None
        try:
            distance = haversine_km(self.cfg["anchor"][0],
                                    self.cfg["anchor"][1],
                                    float(geo["lat"]), float(geo["lon"]))
        except (KeyError, TypeError, ValueError):
            return False, "地理结果缺坐标，无法确认区域", None
        where = (f"{geo.get('city')}, {geo.get('regionName')}, "
                 f"{geo.get('country')} ({geo.get('query')})")
        if (geo.get("countryCode") or "").lower() != self.cfg["country"]:
            return False, (f"国家 {geo.get('countryCode')} != 指定 "
                           f"{self.cfg['country']}：{where}"), distance
        if distance > self.cfg["max_distance_km"]:
            return False, (f"距指定城市 {self.cfg['city']} {distance:.0f}km "
                           f"> 上限 {self.cfg['max_distance_km']:.0f}km：{where}"), distance
        if geo.get("timezone") != self.cfg["tz"]:
            return False, (f"时区 {geo.get('timezone')} != 指定 "
                           f"{self.cfg['tz']}：{where}"), distance
        return True, (f"{where}，距 {self.cfg['city']} {distance:.0f}km "
                      f"（上限 {self.cfg['max_distance_km']:.0f}km）"), distance

    def ensure_region_valid(self):
        """放行 Anthropic 流量前确认当前 session 的出口 IP 在指定区域
        或附近。已校验过的 generation 直接放行；不合格就轮换 session
        再校验，最多试 MAX_SESSION_TRIES 个；仍不合格 fail-closed。
        校验通过同时同步系统时区（换 IP 马上换时区）。"""
        if self.validated_generation == self.generation:
            return
        with self.validation_lock:
            if self.validated_generation == self.generation:
                return
            last_reason = "未校验"
            for _ in range(MAX_SESSION_TRIES):
                generation = self.generation
                geo = self.egress_geo()
                ok, reason, distance = self.validate_geo(geo)
                extra = {"city": self.cfg["city"],
                         "country": self.cfg["country"],
                         "session": self.current_session(),
                         "region_ok": ok,
                         "region_reason": reason,
                         "max_distance_km": self.cfg["max_distance_km"]}
                if geo:
                    extra.update(geo_tz=geo.get("timezone"),
                                 geo_city=geo.get("city"),
                                 geo_country=geo.get("country"),
                                 geo_ip=geo.get("query"))
                if distance is not None:
                    extra["geo_distance_km"] = round(distance, 1)
                if ok:
                    self.validated_generation = generation
                    self.last_geo_ip = geo.get("query")
                    log(f"区域校验通过：{reason}")
                    sync_system_tz(self.expected_tz, "区域校验/换IP即时同步",
                                   extra)
                    return
                last_reason = reason
                log(f"WARNING 区域校验不合格，丢弃该 IP：{reason}")
                sync_system_tz(self.expected_tz, "区域校验不合格", extra)
                if self.cfg["fixed_user"]:
                    break  # 固定 targeting 无法轮换，只能 fail-closed
                self.rotate_session(generation, f"区域不合格：{reason}")
            raise ConnectionError(
                f"家宽出口区域校验失败（{last_reason}），"
                "fail-closed：不让 Anthropic 流量走区域外/未确认 IP")

    def decodo_connect(self, target, validate=True):
        """经 VM 出口 -> Decodo 网关 CONNECT 到 target。
        validate=True（Anthropic 流量）时先确认当前 session 出口 IP
        在指定区域或附近；地理查询本身走 validate=False 避免递归。
        iplock 锁定 IP 下线时 Decodo 返回 502 且不换 IP：
        自动轮换 session 名重试（新 session 重试前先过区域校验），
        最多 3 次，仍失败 fail-closed。"""
        last_error = None
        for attempt in range(3):
            if validate:
                self.ensure_region_valid()
            generation = self.generation
            s, _ = connect_via(self.cfg["egress"], GATEWAY)
            req = (f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
                   f"Proxy-Authorization: Basic {self.auth_header()}\r\n\r\n")
            s.sendall(req.encode())
            head, rest = read_head(s)
            status = head.split(b"\r\n")[0].decode(errors="replace")
            if b" 200" in head.split(b"\r\n")[0]:
                return s, rest
            s.close()
            last_error = ConnectionError("decodo: " + status)
            if " 502" in status and not self.cfg["fixed_user"] \
                    and attempt < 2:
                self.rotate_session(generation, f"Decodo 502：{status}")
                continue
            raise last_error
        raise last_error

    def upstream(self, target):
        host = target.rsplit(":", 1)[0].strip("[]")
        if is_anthropic(host):
            return self.decodo_connect(target)
        return connect_via(self.cfg["egress"], target)

    def egress_geo(self):
        """经家宽出口查实际 IP 地理信息；失败返回 None（暂时性，不改状态）。"""
        try:
            s, rest = self.decodo_connect("ip-api.com:80", validate=False)
            s.settimeout(15)
            s.sendall(b"GET /json/?fields=status,query,country,countryCode,"
                      b"regionName,city,lat,lon,timezone "
                      b"HTTP/1.1\r\nHost: ip-api.com\r\n"
                      b"Connection: close\r\n\r\n")
            data = rest
            while len(data) < 65536:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
            s.close()
            body = data.partition(b"\r\n\r\n")[2]
            geo = json.loads(body.decode(errors="replace"))
            if geo.get("status") == "success" and valid_tz(geo.get("timezone", "")):
                return geo
            log(f"家宽 IP 地理查询返回异常：{str(geo)[:200]}")
        except Exception as e:
            log(f"家宽 IP 地理查询失败（暂时性，保留现状下轮重试）：{e}")
        return None

    def tz_guard_once(self, check_geo, reason="周期检测确认"):
        """周期检测确认（每 30 分钟）：复核系统时区 + 出口 IP 区域。
        IP 变化或漂出指定区域时当场作废当前 session 的区域校验，
        立即轮换到区域内的 IP 并同步时区，不等下一周期；
        地理查询失败（暂时性）保留现状，下轮再确认。"""
        with self.tz_lock:
            extra = {"city": self.cfg["city"],
                     "country": self.cfg["country"],
                     "session": self.current_session(),
                     "max_distance_km": self.cfg["max_distance_km"]}
            if check_geo:
                geo = self.egress_geo()
                if geo:
                    ok, why, distance = self.validate_geo(geo)
                    extra.update(geo_tz=geo.get("timezone"),
                                 geo_city=geo.get("city"),
                                 geo_country=geo.get("country"),
                                 geo_ip=geo.get("query"),
                                 region_ok=ok, region_reason=why)
                    if distance is not None:
                        extra["geo_distance_km"] = round(distance, 1)
                    if self.last_geo_ip and \
                            geo.get("query") != self.last_geo_ip:
                        extra["ip_changed"] = True
                        log(f"家宽出口 IP 已变化：{self.last_geo_ip} -> "
                            f"{geo.get('query')}（{geo.get('city')}, "
                            f"{geo.get('country')}），立即复核区域与时区")
                    if ok:
                        self.validated_generation = self.generation
                        self.last_geo_ip = geo.get("query")
                    else:
                        # 漂出指定区域：不迁就实际位置改时区，
                        # 当场轮换回区域内（ensure 内含校验+时区同步）
                        log(f"WARNING 出口 IP 区域不合格（{why}），"
                            "立即轮换回指定区域")
                        self.validated_generation = None
                        try:
                            self.ensure_region_valid()
                        except ConnectionError as e:
                            log(f"ERROR {e}；Anthropic 流量将 fail-closed，"
                                "周期检测继续重试")
                        return
            sync_system_tz(self.expected_tz, reason, extra)

    def tz_guard_loop(self):
        # 启动立即查一次实际 IP 并同步；之后每 30 分钟只做检测确认，
        # 发现不一致在 tz_guard_once 内当场确认并立即切换。
        while True:
            try:
                self.tz_guard_once(check_geo=True, reason="周期检测确认")
            except Exception as e:
                log(f"ERROR tz guard 异常（下轮重试）：{e}")
            time.sleep(1800)

    def handle(self, client):
        try:
            client.settimeout(30)
            head, rest = read_head(client)
            parts = head.split(b"\r\n")[0].decode(errors="replace").split()
            if len(parts) < 2:
                client.close(); return
            method, target = parts[0].upper(), parts[1]
            if method == "CONNECT":
                up, urest = self.upstream(target)
                client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if urest: client.sendall(urest)
                if rest: up.sendall(rest)
            else:
                u = urlsplit(target)
                up, urest = self.upstream(f"{u.hostname}:{u.port or 80}")
                path = u.path or "/"
                if u.query: path += "?" + u.query
                lines = head.split(b"\r\n")
                lines[0] = f"{method} {path} HTTP/1.1".encode()
                up.sendall(b"\r\n".join(lines) + b"\r\n\r\n" + rest)
                if urest: client.sendall(urest)
            self.relay(client, up)
        except Exception as e:
            print(f"handle error: {e}", file=sys.stderr, flush=True)
            try: client.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            except Exception: pass
            try: client.close()
            except Exception: pass

    @staticmethod
    def relay(a, b):
        a.settimeout(None); b.settimeout(None)
        while True:
            r, _, _ = select.select([a, b], [], [], 300)
            if not r: break
            for s in r:
                try: data = s.recv(65536)
                except Exception: data = b""
                if not data:
                    for x in (a, b):
                        try: x.close()
                        except Exception: pass
                    return
                try: (b if s is a else a).sendall(data)
                except Exception: return

    def serve(self):
        sync_system_tz(self.expected_tz, "启动校验",
                       {"city": self.cfg["city"],
                        "country": self.cfg["country"]})
        threading.Thread(target=self.tz_guard_loop, daemon=True).start()
        print(f"decodo-forwarder listening 127.0.0.1:{self.port} "
              f"(residential {self.cfg['country']}/{self.cfg['city']}, "
              f"tz {self.expected_tz})", flush=True)
        while True:
            client, _ = self.srv.accept()
            threading.Thread(target=self.handle, args=(client,), daemon=True).start()

def cli_check(with_geo):
    cfg = load_config()
    result = {"expected_tz": cfg["tz"], "system_tz": system_tz(),
              "city": cfg["city"], "country": cfg["country"],
              "max_distance_km": cfg["max_distance_km"]}
    result["ok"] = result["system_tz"] == cfg["tz"]
    if with_geo:
        # 不绑端口，只借 Forwarder 的出口查询逻辑（含 502 session 轮换）
        fwd = object.__new__(Forwarder)
        fwd.init_state(cfg)
        geo = fwd.egress_geo()
        result["session"] = fwd.current_session()
        result["geo"] = geo
        if geo:
            region_ok, why, distance = fwd.validate_geo(geo)
            result["region_ok"] = region_ok
            result["region_reason"] = why
            result["geo_distance_km"] = \
                round(distance, 1) if distance is not None else None
            result["geo_ok"] = geo["timezone"] == cfg["tz"]
            result["ok"] = result["ok"] and result["geo_ok"] and region_ok
        else:
            result["geo_ok"] = None
            result["region_ok"] = None
    print(json.dumps(result, ensure_ascii=False, indent=1))
    return 0 if result["ok"] else 1

if __name__ == "__main__":
    args = sys.argv[1:]
    if "--check-tz" in args:
        sys.exit(cli_check(with_geo="--geo" in args))
    if "--sync-tz" in args:
        cfg = load_config()
        ok = sync_system_tz(cfg["tz"], "手工同步",
                            {"city": cfg["city"], "country": cfg["country"]})
        sys.exit(0 if ok else 1)
    Forwarder(int(args[0]) if args else 18080).serve()
