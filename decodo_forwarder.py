#!/usr/bin/env python3
"""Local proxy: Anthropic hosts -> Decodo residential,
everything else -> egress proxy. Credential file: decodo.env next to this
script (0600) with DECODO_USER / DECODO_PASS (base user, no targeting).
Listen 127.0.0.1:18080. Fail-closed for Anthropic hosts (no silent fallback).

规则（用户 2026-12-30）：本进程时区（TZ 环境变量）必须跟随 Claude 出口家宽 IP 的位置时区。
指定城市是通配配置，不是写死的巴黎：只改 DECODO_CITY（如 paris ->
san_francisco），国家、时区、区域校验锚点、session 名全部自动跟随
新城市（us / America/Los_Angeles / 旧金山锚点），轮换 IP 的区域
检测随之变成新城市附近；进程时区随之切换，不允许只换 IP 不换时区；绝不修改全局系统时区。
显式给了与已知城市不一致的 DECODO_COUNTRY / DECODO_TZ 时拒绝启动。
本脚本实现校验与自动同步（纯脚本自动化，零 token）：
  - 换 IP 马上换时区，不等周期：session 轮换成功后立即经新出口查
    实际 IP 地理时区并同步进程时区（用户 2026-12-30 补充）。
  - 启动时立即查一次实际 IP 并同步；每 30 分钟只做检测确认
    （经家宽出口查 geo + 进程时区复核），发现不一致当场二次确认、
    立即切换，不等下一个周期。进程重启时靠启动/周期校验重新设置本进程 TZ。
  - 每次校验结果写脚本目录下 tz-sync-status.json（可见记录）。
  - 手工校验：--check-tz [--geo]（一致 exit 0，不一致 exit 1）；
    手工同步：--sync-tz。
家宽位置配置（decodo.env；城市是通配，巴黎只是缺省示例）：
  DECODO_CITY=paris            # 改成 san_francisco 即整体切旧金山
  DECODO_COUNTRY / DECODO_TZ   # 可选，缺省按城市派生；与已知城市
                               # 不一致时拒绝启动
  DECODO_SESSION               # 可选，缺省按城市派生 bridge<city>1
  EGRESS_PROXY=host:port       # 可选出口代理；非回环地址必须写
                               # https://host:port（TLS 到出口代理），
                               # 明文出口只允许回环
  DECODO_GATEWAY=host:port     # 可选，网关必须支持 TLS；Basic 认证
                               # 只在 TLS 隧道内发送，无明文回落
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
区域真不合格就丢弃该 session、轮换下一个再校验，整个操作
（含 502 轮换）共用统一预算最多试 5 个 session；geo 查询暂时
失败（网络/限流）不轮换、不烧好 session，但同样 fail-closed。
validated 标记有 600 秒 TTL，过期重新查 geo。校验返回
generation 快照，认证头按快照生成，防校验-使用竞态。
校验结果（距离、城市、国家）写进 tz-sync-status.json。

session_iplock 语义（Decodo 官方）：锁定 IP 下线后不自动换 IP，
CONNECT 直接 502 "session has ended"，整个 sessionduration 内都如此。
2026-12-30 实测：锁定 IP 下线后全线 502，换新 session 名立刻恢复。
因此本脚本在 Decodo 返回 502 时自动
轮换 session 名（generation+1，持久化到 decodo-session.json）并重试，
共 3 次 CONNECT 尝试（不是首次+3 次重试）；仍失败 fail-closed，
绝不回落到机房 IP。geo 数据源走 HTTPS（ipapi.co）。
安全边界：Decodo 网关 CONNECT 的 Basic 认证只在到网关的 TLS
连接内发送；网关不支持 TLS / 证书校验失败即 fail-closed，绝不
明文发送 Basic。非回环 egress 必须用 https://（TLS 到出口代理）。
时区只设置本进程 TZ 环境变量并 tzset()，不修改 /etc/localtime
或任何全局系统状态，不影响同宿主其他应用。
"""
import os, socket, base64, threading, select, sys, json, time, math
import binascii, hmac
import ipaddress
from datetime import datetime
from zoneinfo import ZoneInfo
import re, ssl, stat, tempfile
from urllib.parse import urlsplit

DEFAULT_EGRESS = ("127.0.0.1", 3128)  # decodo.env 的 EGRESS_PROXY 可覆盖
DEFAULT_GATEWAY = ("gate.decodo.com", 7000)  # 必须支持 TLS，无明文回落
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
VALIDATION_TTL_SEC = 600  # validated 标记时效，过期必须重新查 geo
VALIDATION_FAILURE_COOLDOWN_SEC = 20  # 校验失败负缓存，避免每连接打爆 geo
# HTTP 消息边界硬上限（请求/响应/CONNECT 头统一适用，超限即拒绝，
# 不把未终止的头块当完整消息接受）
MAX_HEAD_BYTES = 16384
MAX_HEADER_LINE_BYTES = 8192
MAX_HEADER_COUNT = 100
MAX_START_LINE_BYTES = 8192
MAX_CHUNK_LINE_BYTES = 8192
MAX_TRAILER_COUNT = 100
MAX_REQUESTS_PER_CONNECTION = 100
DEFAULT_MAX_CONNECTIONS = 64
MAX_CONNECTION_SECONDS = 3600  # CONNECT relay 硬截止（总时长）
RELAY_IDLE_SECONDS = 300  # relay 无数据空闲上限（先到者关连接）
# 本地 token 强度：长度不等于强度。只接受 ASCII token 字符集
# （hex/base64/base64url 均可），且须有足够多不同字符、不是短
# 周期重复串；非 ASCII 一律拒绝启动（也避免 compare_digest 对
# 非 ASCII str 抛 TypeError 把认证失败变成 502）。
LOCAL_TOKEN_MIN_LEN = 32
LOCAL_TOKEN_MIN_DISTINCT = 12
_LOCAL_TOKEN_RE = re.compile(r"^[A-Za-z0-9._~+/=-]+$")


def local_token_error(token):
    """校验 LOCAL_PROXY_TOKEN 强度，合格返回 None，否则返回原因。
    拒绝：过短、非 ASCII/空白/非法字符、不同字符太少（如全同一
    字符）、短周期重复串（如 ababab…、0123456789 循环）。"""
    if not isinstance(token, str) or len(token) < LOCAL_TOKEN_MIN_LEN:
        return f"须 >={LOCAL_TOKEN_MIN_LEN} 字符"
    if not _LOCAL_TOKEN_RE.match(token):
        return "须为 ASCII token 字符（字母/数字/._~+/=-），无空白"
    if len(set(token)) < LOCAL_TOKEN_MIN_DISTINCT:
        return (f"不同字符须 >={LOCAL_TOKEN_MIN_DISTINCT} 个"
                "（长度不等于强度，请用随机生成的 token）")
    for period in range(1, 17):
        unit = token[:period]
        if (unit * (len(token) // period + 1))[:len(token)] == token:
            return "不得是短周期重复串（请用随机生成的 token）"
    return None
GEO_HOST = "ipapi.co"  # HTTPS geo 数据源（受认证传输，不用明文 HTTP）
TZ_ALIASES = {"Asia/Calcutta": "Asia/Kolkata",
              "Europe/Kiev": "Europe/Kyiv"}
CITY_ALIASES = {"sanfrancisco": "san_francisco"}
TARGETING_KEYS = {"country", "city", "state", "zip", "asn", "session",
                  "session_iplock", "sessionduration"}


class GeoTransientError(ConnectionError):
    """geo 查询暂时失败（网络/限流/数据源异常）：不是区域不合格，
    不得据此轮换 session 烧掉好 IP，但仍 fail-closed 不放行。"""


class SessionDeadError(ConnectionError):
    """当前 session 的 CONNECT 返回 502（iplock IP 下线）：可轮换。"""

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
    # 先 open 后 fstat 同一 fd，消除 stat/read 之间的 TOCTOU 换文件竞态；
    # O_NOFOLLOW 拒绝符号链接凭据文件。
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(ENV_PATH, flags)
    except OSError:
        raise SystemExit(
            f"凭据文件不存在或为符号链接：{ENV_PATH}（须含 "
            "DECODO_USER/DECODO_PASS，权限 0600），拒绝启动。")
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise SystemExit(f"凭据路径不是普通文件：{ENV_PATH}，拒绝启动。")
    if stat.S_IMODE(st.st_mode) & 0o077:
        os.close(fd)
        raise SystemExit(
            f"凭据文件权限过宽：{ENV_PATH} 是 "
            f"{oct(stat.S_IMODE(st.st_mode))}，须 chmod 600 后再启动。")
    if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
        os.close(fd)
        raise SystemExit(
            f"凭据文件属主与运行用户不一致：{ENV_PATH}，拒绝启动。")
    with os.fdopen(fd) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip()
                # 行尾注释：非凭据值去掉 " #..."；密码/用户名原样保留
                if k not in ("DECODO_USER", "DECODO_PASS", "LOCAL_PROXY_TOKEN"):
                    v = re.split(r"\s+#", v, maxsplit=1)[0].strip()
                env[k] = v.strip('"').strip("'")
    return env

def parse_targeting(user):
    """按 '-' 切键值对解析 Decodo 用户名 targeting，避免子串误判
    （country-us 不应匹配 country-usa，city-paris 不应匹配 city-parisxxx）。
    返回 {key: value}，无 targeting 返回 {}。"""
    parts = user.split("-")
    out = {}
    i = 0
    while i < len(parts) - 1:
        if parts[i] in TARGETING_KEYS:
            out[parts[i]] = parts[i + 1]
            i += 2
        else:
            i += 1
    return out


def atomic_write_json(path, obj):
    """唯一临时名 + fsync + os.replace，防并发踩踏与崩溃半写。"""
    directory = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(
        dir=directory, prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(obj, f, ensure_ascii=False, indent=1)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        dfd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def is_loopback_host(host):
    host = (host or "").strip().lower().rstrip(".")
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False

def load_config():
    env = load_env()
    # 城市是通配：只改 DECODO_CITY，国家/时区/锚点/session 全跟随。
    # 巴黎只是缺省示例，不是写死的检测区域。
    city = env.get("DECODO_CITY", "").strip().lower() or "paris"
    city = re.sub(r"[\s-]+", "_", city)
    city = CITY_ALIASES.get(city, city)
    if not re.fullmatch(r"[a-z_]+", city):
        raise SystemExit(
            f"DECODO_CITY={city!r} 不合法（只允许小写字母和下划线，"
            "空格/连字符会规范化为下划线），拒绝启动。")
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
            "拒绝启动：进程时区必须跟随家宽 IP 时区，不猜。")
    if city in CITY_TZ and tz != CITY_TZ[city]:
        raise SystemExit(
            f"DECODO_TZ={tz} 与 DECODO_CITY={city} 的时区 "
            f"{CITY_TZ[city]} 不一致，拒绝启动：换城市时时区应"
            "自动跟随，显式配置不能自相矛盾。")
    if not valid_tz(tz):
        raise SystemExit(f"DECODO_TZ={tz} 不是有效的 IANA 时区，拒绝启动。")
    # 明文 Basic 已禁用：任何试图关闭网关 TLS 的配置一律拒绝启动。
    for key in ("DECODO_GATEWAY_TLS", "DECODO_ALLOW_PLAINTEXT_BASIC",
                "DECODO_ALLOW_PLAINTEXT"):
        val = env.get(key, "").strip().lower()
        truthy = val in ("1", "true", "yes", "on", "required")
        # GATEWAY_TLS=off 拒绝；ALLOW_PLAINTEXT*=1 同样拒绝
        bad = (key == "DECODO_GATEWAY_TLS" and val and not truthy) or \
            (key != "DECODO_GATEWAY_TLS" and truthy)
        if bad:
            raise SystemExit(
                f"{key}={val} 试图允许明文认证，拒绝启动：Basic 只在 "
                "TLS 内发送，无明文回落。")
    egress = DEFAULT_EGRESS
    egress_tls = False
    egress_s = env.get("EGRESS_PROXY", "").strip()
    if egress_s:
        scheme, sep, rest = egress_s.partition("://")
        if sep:
            if scheme.lower() not in ("https",):
                raise SystemExit(
                    f"EGRESS_PROXY scheme {scheme!r} 不允许，拒绝启动："
                    "非回环出口必须 https://（TLS），明文只允许回环 "
                    "host:port。")
            egress_tls = True
            egress_s = rest
        if "@" in egress_s or "/" in egress_s:
            raise SystemExit(
                "EGRESS_PROXY 不得含凭据或路径，拒绝启动。")
        try:
            if egress_s.startswith("["):
                host, _, rest = egress_s[1:].partition("]")
                if not rest.startswith(":"):
                    raise ValueError
                egress = (host, int(rest[1:]))
            else:
                host, _, port_s = egress_s.rpartition(":")
                egress = (host, int(port_s))
            if not egress[0] or not (0 < egress[1] < 65536):
                raise ValueError
        except ValueError:
            raise SystemExit(
                f"EGRESS_PROXY={egress_s} 不是 host:port"
                "（IPv6 用 [::1]:3128，非回环加 https:// 前缀），拒绝启动。")
        if not egress_tls and not is_loopback_host(egress[0]):
            raise SystemExit(
                f"EGRESS_PROXY={egress[0]}:{egress[1]} 是非回环明文出口，"
                "拒绝启动：请写 https://host:port（TLS 到出口代理），"
                "明文出口只允许回环地址。")
    gateway = DEFAULT_GATEWAY
    gateway_s = env.get("DECODO_GATEWAY", "").strip()
    if gateway_s:
        if "://" in gateway_s or "@" in gateway_s or "/" in gateway_s:
            raise SystemExit(
                "DECODO_GATEWAY 须为 host:port（TLS 强制开启），拒绝启动。")
        try:
            if gateway_s.startswith("["):
                host, _, rest = gateway_s[1:].partition("]")
                if not rest.startswith(":"):
                    raise ValueError
                gateway = (host, int(rest[1:]))
            else:
                host, _, port_s = gateway_s.rpartition(":")
                gateway = (host, int(port_s))
            if not gateway[0] or not (0 < gateway[1] < 65536):
                raise ValueError
        except ValueError:
            raise SystemExit(
                f"DECODO_GATEWAY={gateway_s} 不是 host:port，拒绝启动。")
    gateway_tls_servername = env.get(
        "DECODO_GATEWAY_TLS_SERVERNAME", "").strip() or gateway[0]
    if is_loopback_host(gateway_tls_servername) and \
            not env.get("DECODO_GATEWAY_TLS_SERVERNAME", "").strip():
        # 回环网关也必须 TLS 且证书名可校验，不猜
        raise SystemExit(
            "DECODO_GATEWAY 为回环地址时必须显式给 "
            "DECODO_GATEWAY_TLS_SERVERNAME 以校验 TLS 证书，拒绝启动。")
    session = env.get("DECODO_SESSION", "").strip() or \
        f"bridge{city.replace('_', '')}1"
    if not re.fullmatch(r"[A-Za-z0-9]+", session):
        raise SystemExit(
            "DECODO_SESSION 只允许字母和数字（连字符会破坏 Decodo "
            "用户名分隔语法），拒绝启动。")
    # 区域校验锚点与半径：轮换 IP 必须在指定区域或附近，不能太远
    anchor = CITY_ANCHOR.get(city)
    lat_s, lon_s = env.get("DECODO_LAT", "").strip(), \
        env.get("DECODO_LON", "").strip()
    if bool(lat_s) != bool(lon_s):
        raise SystemExit(
            "DECODO_LAT 与 DECODO_LON 必须同时给出，拒绝启动。")
    if lat_s and lon_s:
        try:
            anchor = (float(lat_s), float(lon_s))
        except ValueError:
            raise SystemExit("DECODO_LAT/DECODO_LON 必须是数字坐标，拒绝启动。")
        if not all(math.isfinite(x) for x in anchor):
            raise SystemExit("DECODO_LAT/DECODO_LON 必须是有限数字，拒绝启动。")
        known = CITY_ANCHOR.get(city)
        if known and haversine_km(known[0], known[1],
                                  anchor[0], anchor[1]) > 50:
            log(f"WARNING 显式锚点距已知城市 {city} 超过 50km，"
                "区域校验将按显式锚点走，请确认不是配错城市。")
    if not anchor or not (-90 <= anchor[0] <= 90 and -180 <= anchor[1] <= 180):
        raise SystemExit(
            f"DECODO_CITY={city} 不在 CITY_ANCHOR 表内且未给有效的 "
            "DECODO_LAT/DECODO_LON，拒绝启动：轮换 IP 须校验区域范围，不猜位置。")
    try:
        max_distance_km = float(env.get("DECODO_MAX_DISTANCE_KM", "")
                                or DEFAULT_MAX_DISTANCE_KM)
    except ValueError:
        raise SystemExit("DECODO_MAX_DISTANCE_KM 必须是数字，拒绝启动。")
    if not math.isfinite(max_distance_km) \
            or not (0 < max_distance_km <= 2000):
        raise SystemExit(
            f"DECODO_MAX_DISTANCE_KM={max_distance_km} 不合理（须 0-2000），拒绝启动。")
    if max_distance_km > 500:
        log(f"WARNING DECODO_MAX_DISTANCE_KM={max_distance_km} 远大于"
            "缺省 150km，区域范围实际已放宽到大区级别。")
    # 本地监听调用方认证：回环 != 已授权，同机任意用户/进程都能连
    # 127.0.0.1。强制 LOCAL_PROXY_TOKEN（强度见 local_token_error：
    # >=32 个 ASCII token 字符、不同字符足够多、非重复串，存 0600
    # 的 decodo.env），客户端以 Proxy-Authorization: Basic
    # base64("local:<token>") 或 Bearer <token> 出示；无/弱 token
    # 拒绝启动，不提供免认证模式。
    local_token = env.get("LOCAL_PROXY_TOKEN", "")
    token_err = local_token_error(local_token)
    if token_err:
        raise SystemExit(
            f"decodo.env 缺 LOCAL_PROXY_TOKEN 或不合格（{token_err}）："
            "本地监听必须认证调用方，回环地址本身不构成授权，拒绝启动。")
    try:
        max_connections = int(env.get("DECODO_MAX_CONNECTIONS", "")
                              or DEFAULT_MAX_CONNECTIONS)
    except ValueError:
        raise SystemExit("DECODO_MAX_CONNECTIONS 必须是整数，拒绝启动。")
    if not (1 <= max_connections <= 256):
        raise SystemExit(
            f"DECODO_MAX_CONNECTIONS={max_connections} 不合理（须 1-256），"
            "拒绝启动。")
    user = env.get("DECODO_USER", "").strip()
    pw = env.get("DECODO_PASS", "")
    if not user or not pw:
        raise SystemExit(
            "decodo.env 缺 DECODO_USER 或 DECODO_PASS，拒绝启动。")
    # Decodo username targeting syntax:
    # user-<name>-country-<cc>-city-<city>-session_iplock-<s>-sessionduration-1440
    # If dashboard user already contains targeting, use as-is (no rotation);
    # warn if that fixed targeting disagrees with the configured city,
    # because region validation follows the config, not the fixed user.
    fixed_user = None
    targeting = parse_targeting(user)
    if targeting:
        fixed_user = user
        # 固定 targeting 与配置矛盾一律拒绝启动，不再只警告；
        # 固定用户名不能轮换，锁定 IP 下线整个 duration 都会 502。
        if targeting.get("country", country) != country \
                or targeting.get("city", city) != city:
            raise SystemExit(
                "DECODO_USER 已含固定 targeting 且与配置 "
                f"{country}/{city} 不符，拒绝启动：请去掉 targeting "
                "只留基础用户名，或改配置与之完全一致。")
        log("WARNING DECODO_USER 含固定 targeting：session 无法轮换，"
            "锁定 IP 下线后将持续 502 直到 sessionduration 到期。")
    else:
        if not user.startswith("user-"):
            user = f"user-{user}"
        user = f"{user}-country-{country}-city-{city}"
    return {"user_prefix": user, "fixed_user": fixed_user, "pw": pw,
            "country": country, "city": city, "tz": tz, "session": session,
            "anchor": anchor, "max_distance_km": max_distance_km,
            "egress": egress, "egress_tls": egress_tls,
            "gateway": gateway,
            "gateway_tls_servername": gateway_tls_servername,
            "local_auth_token": local_token,
            "max_connections": max_connections}

def load_session_generation(base_session):
    """读持久化的 session generation；文件缺失/损坏/基名不符时从 1 开始
    （基名不符说明配置换了城市/session，旧 generation 不再适用）。"""
    try:
        with open(SESSION_STATE_PATH) as f:
            state = json.load(f)
    except FileNotFoundError:
        return 1
    except Exception as e:
        # 损坏与不存在必须区分：无声回 generation 1 会复用死 session
        log(f"ERROR session 状态文件损坏（{e}），回退 generation 1；"
            "若该 session 已死，502 自愈会再轮换。")
        return 1
    if not isinstance(state, dict):
        log("ERROR session 状态文件不是 JSON 对象，回退 generation 1。")
        return 1
    if state.get("base_session") == base_session:
        try:
            return max(1, int(state.get("generation", 1)))
        except (TypeError, ValueError):
            log("ERROR session 状态 generation 非法，回退 1。")
            return 1
    log("session 基名已变更（换城市/session），generation 从 1 开始。")
    return 1

def save_session_generation(base_session, generation):
    try:
        atomic_write_json(SESSION_STATE_PATH,
                          {"base_session": base_session,
                           "generation": generation,
                           "updated_at": time.strftime(
                               "%Y-%m-%dT%H:%M:%S%z")})
    except OSError as e:
        log(f"ERROR 写 session 状态失败（重启后可能回到旧 session）：{e}")

def valid_tz(tz):
    """只接受合法 IANA zone 标识：拒绝对路径、..、zone.tab 等非 zone
    文件；realpath 必须落在 zoneinfo 目录内。"""
    if not tz or tz.startswith("/") or ".." in tz:
        return False
    if not re.fullmatch(r"[A-Za-z_+-]+(/[A-Za-z0-9_+-]+){0,2}", tz):
        return False
    if tz in ("zone.tab", "zone1979.tab", "tzdata.zi", "leapseconds",
              "localtime", "posixrules"):
        return False
    base = os.path.realpath("/usr/share/zoneinfo")
    path = os.path.realpath(os.path.join(base, tz))
    return path.startswith(base + os.sep) and os.path.isfile(path)


def canonical_tz(tz):
    return TZ_ALIASES.get(tz or "", tz or "")

def system_tz():
    """当前系统时区名（只读信息，绝不修改）；读不到返回 ''。"""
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

def process_tz():
    """本进程当前 TZ（规范化别名）；未设置返回 ''。"""
    return canonical_tz(os.environ.get("TZ", "").strip().lstrip(":"))

def apply_process_tz(tz):
    """只设置本进程时区：TZ 环境变量 + tzset()，不触碰任何全局
    系统状态。校验本地 UTC 偏移与目标 IANA 时区当前偏移一致。"""
    if not valid_tz(tz):
        log(f"ERROR 拒绝把非法时区 {tz!r} 设为进程时区。")
        return False
    os.environ["TZ"] = tz
    if hasattr(time, "tzset"):
        time.tzset()
    try:
        local_off = datetime.now().astimezone().utcoffset()
        want_off = datetime.now(ZoneInfo(tz)).utcoffset()
    except Exception as e:
        log(f"ERROR 进程时区校验失败：{e}")
        return False
    return process_tz() == canonical_tz(tz) and local_off == want_off

_status_lock = threading.Lock()


# 易过期证据字段：新状态未显式提供时不得沿用旧值冒充当前证据
VOLATILE_STATUS_KEYS = {
    "ok", "tz_ok", "region_ok", "region_reason", "region_checked_at",
    "geo_tz", "geo_city", "geo_country", "geo_ip", "geo_distance_km",
    "ip_changed", "checked_at", "session", "generation",
}

def write_status(status):
    """合并写非易过期字段；区域/geo 证据只保留本次显式提供的值，
    陈旧证据不沿用（region_ok 缺省即未确认，绝不默认 True）。"""
    with _status_lock:
        merged = {}
        try:
            with open(STATUS_PATH) as f:
                old = json.load(f)
            if isinstance(old, dict):
                merged = {k: v for k, v in old.items()
                          if k not in VOLATILE_STATUS_KEYS}
        except (OSError, ValueError):
            pass
        merged.update(status)
        merged["checked_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        if "region_ok" in status:
            merged["region_checked_at"] = merged["checked_at"]
        try:
            atomic_write_json(STATUS_PATH, merged)
        except OSError as e:
            log(f"ERROR 写状态文件失败：{e}")

def sync_process_tz(expected_tz, reason, extra=None):
    """确保本进程时区 == expected_tz（只改本进程，不改系统）；幂等。
    返回进程时区是否一致。整体 ok 要求 region_ok 显式为 True，
    未确认（None/缺失）一律 ok=False。"""
    before = process_tz()
    ok = before == canonical_tz(expected_tz)
    if not ok:
        log(f"进程时区 {before or '(未设置)'} != 家宽时区 {expected_tz}"
            f"（{reason}），自动修正（仅本进程）")
        ok = apply_process_tz(expected_tz)
    after = process_tz()
    ok = ok and after == canonical_tz(expected_tz)
    if ok:
        log(f"进程时区 {after} 与家宽时区一致（{reason}）")
    else:
        log(f"ERROR 进程时区仍为 {after or '(未设置)'}，应为 {expected_tz}"
            f"（{reason}）；见 {STATUS_PATH}")
    extra = extra or {}
    overall_ok = ok and extra.get("region_ok") is True
    write_status(dict(expected_tz=expected_tz, process_tz=after,
                      system_tz=system_tz(), tz_ok=ok, ok=overall_ok,
                      reason=reason, **extra))
    return ok

def read_head(s, total_timeout=20, limit=MAX_HEAD_BYTES):
    """读完整头块：必须以 CRLFCRLF 终止且总长 <= limit。
    EOF/超限/裸 LF 未终止一律抛 ConnectionError，绝不把未终止的
    头块（含看似 200 的状态行）当完整消息接受。"""
    resp = b""
    deadline = time.monotonic() + total_timeout
    while True:
        idx = resp.find(b"\r\n\r\n")
        if idx >= 0:
            if idx + 4 > limit:
                raise ConnectionError("响应头超过上限，拒绝接受")
            return resp[:idx], resp[idx + 4:]
        if len(resp) >= limit:
            raise ConnectionError("响应头超过上限或未终止，拒绝接受")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("读响应头总超时")
        s.settimeout(remaining)
        # 只读到上限+1，避免无界缓冲；恰达上限仍无终止符即拒绝
        c = s.recv(min(4096, limit + 1 - len(resp)))
        if not c:
            raise ConnectionError("连接在头块终止前关闭，拒绝接受未终止头")
        resp += c

def parse_status_code(head):
    """严格解析状态行：HTTP/1.0|1.1 SP 三位数字 [SP reason]。
    子串匹配会误判（如 'HTTP/1.1 502 200'），格式不符返回 None。"""
    line = head.split(b"\r\n")[0]
    m = re.fullmatch(rb"HTTP/1\.[01] ([0-9]{3})(?: [^\r\n]*)?", line)
    if not m:
        return None
    code = int(m.group(1))
    return code if 100 <= code <= 599 else None


def validate_head_block(head):
    """头块统一边界校验：总长、起始行长、裸 CR/LF、控制字符。
    head 不含终止 CRLFCRLF。"""
    if len(head) + 4 > MAX_HEAD_BYTES:
        raise ValueError("头块超过上限")
    if b"\n" in head.replace(b"\r\n", b"") or \
            b"\r" in head.replace(b"\r\n", b""):
        raise ValueError("头块含裸 CR/LF")
    lines = head.split(b"\r\n")
    if not lines or not lines[0] or len(lines[0]) > MAX_START_LINE_BYTES:
        raise ValueError("起始行缺失或过长")
    if len(lines) - 1 > MAX_HEADER_COUNT:
        raise ValueError("头数量超过上限")
    for ln in lines:
        if len(ln) > MAX_HEADER_LINE_BYTES:
            raise ValueError("单行头超过上限")
        if any(b < 0x20 and b != 0x09 or b == 0x7f for b in ln):
            raise ValueError("头含控制字符")
    return lines


def parse_request_line(head):
    """严格请求行：METHOD SP target SP HTTP/1.0|1.1，单空格分隔。"""
    line = validate_head_block(head)[0]
    m = re.fullmatch(rb"([!#$%&'*+\-.^_`|~0-9A-Za-z]+) ([^ \t]+) "
                     rb"(HTTP/1\.[01])", line)
    if not m:
        raise ValueError("请求行非法")
    return (m.group(1).decode("latin-1").upper(),
            m.group(2).decode("latin-1"),
            m.group(3).decode("latin-1"))

def normalize_host(host):
    host = (host or "").strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host


def parse_authority(target):
    """校验 CONNECT authority：host:port，无空格/CR/LF，端口合法。
    返回 (host_normalized, port, authority_for_connect)。"""
    if not target or any(c in target for c in " \t\r\n/"):
        raise ValueError(f"非法 CONNECT target：{target!r}")
    if target.startswith("["):
        host, _, rest = target[1:].partition("]")
        if not rest.startswith(":"):
            raise ValueError(f"CONNECT target 缺端口：{target!r}")
        port_s = rest[1:]
        authority = f"[{host}]:{port_s}"
    else:
        host, sep, port_s = target.rpartition(":")
        if not sep or not host:
            raise ValueError(f"CONNECT target 缺端口：{target!r}")
        authority = f"{normalize_host(host)}:{port_s}"
    try:
        port = int(port_s)
    except ValueError:
        raise ValueError(f"CONNECT 端口非法：{target!r}")
    if not (0 < port < 65536):
        raise ValueError(f"CONNECT 端口越界：{target!r}")
    return normalize_host(host), port, authority


def tls_wrap(sock, servername, timeout=20):
    """把已连接 socket 包成校验过的 TLS（证书+主机名必验）。
    失败抛异常，调用方必须 fail-closed，绝不回落明文。"""
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    sock.settimeout(timeout)
    return ctx.wrap_socket(sock, server_hostname=servername)

def connect_via(proxy, target, timeout=20, proxy_tls_servername=None):
    """经出口代理 CONNECT 到 target。proxy_tls_servername 非空时先
    TLS 到出口代理再发 CONNECT。本函数不发送任何认证头——Basic
    只允许在到网关的 TLS 内发送（见 decodo_connect）。"""
    s = socket.create_connection(proxy, timeout=timeout)
    try:
        if proxy_tls_servername:
            s = tls_wrap(s, proxy_tls_servername, timeout=timeout)
        req = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
        s.sendall((req + "\r\n").encode())
        head, rest = read_head(s, total_timeout=timeout)
        parse_headers(head)
        if parse_status_code(head) != 200:
            raise ConnectionError(
                head.split(b"\r\n")[0].decode(errors="replace"))
        return s, rest
    except BaseException:
        s.close()
        raise

def is_anthropic(host):
    host = normalize_host(host)
    return host in ANTHROPIC_HOSTS or host.endswith(ANTHROPIC_SUFFIXES)

HOP_BY_HOP_HEADERS = {
    "connection", "proxy-connection", "proxy-authorization",
    "proxy-authenticate", "keep-alive", "te", "trailer", "trailers",
    "transfer-encoding", "upgrade",
}
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


class BufferedReader:
    """带初始缓冲的 socket 读器：pipelined 数据不丢失、逐请求解析。
    read_until 的 limit 是分隔符前内容上限：恰达上限未见分隔符、
    或分隔符落在上限之外，一律拒绝（不接受未终止/超限头块）。"""

    def __init__(self, sock, initial=b""):
        self.sock = sock
        self.buf = bytearray(initial)

    def _fill(self, max_bytes=65536):
        chunk = self.sock.recv(max_bytes)
        if not chunk:
            raise EOFError("连接已关闭")
        self.buf += chunk

    def read_until(self, sep, limit=MAX_HEAD_BYTES):
        # limit 含分隔符在内的总上限（与 read_head 一致）
        deadline = time.monotonic() + 30
        while True:
            idx = self.buf.find(sep)
            if idx >= 0:
                if idx + len(sep) > limit:
                    raise ValueError("头过大")
                out = bytes(self.buf[:idx])
                del self.buf[:idx + len(sep)]
                return out
            if len(self.buf) >= limit:
                raise ValueError("头过大或未终止")
            if time.monotonic() > deadline:
                raise TimeoutError("读头总超时")
            self._fill(min(65536, limit + 1 - len(self.buf)))

    def read_exact(self, n):
        if n < 0:
            raise ValueError("负长度")
        while len(self.buf) < n:
            self._fill(min(65536, n - len(self.buf)))
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def read_some(self, n):
        if self.buf:
            out = bytes(self.buf[:n])
            del self.buf[:n]
            return out
        return self.sock.recv(n)

    def read_line(self, limit=MAX_CHUNK_LINE_BYTES):
        return self.read_until(b"\r\n", limit=limit + 2)

def parse_headers(head):
    """解析头块。统一边界：validate_head_block（总长/行长/数量/
    裸 CR/LF/控制字符）+ 拒绝折行、无冒号行、冒号前空格、
    值内控制字符。空行不允许出现在头块内部。"""
    lines = validate_head_block(head)
    headers = []
    for ln in lines[1:]:
        if not ln:
            raise ValueError("头块内部空行")
        if ln[:1] in (b" ", b"\t"):
            raise ValueError("折行头不接受")
        name, sep, value = ln.partition(b":")
        if not sep:
            raise ValueError("头行缺冒号")
        name_s = name.decode("latin-1")
        if not _HEADER_NAME_RE.match(name_s):
            raise ValueError(f"非法头名：{name_s!r}")
        value_s = value.decode("latin-1").strip(" \t")
        if any(ord(c) < 0x20 and c != "\t" or ord(c) == 0x7f
               for c in value_s):
            raise ValueError("头值含控制字符")
        headers.append((name_s.lower(), ln, value_s))
    return headers

def header_framing(headers):
    """校验并返回 (content_length|None, chunked)。CL 与 TE 并存、
    多个不一致 CL、非 chunked TE 一律拒绝（防走私）。"""
    cls = [v for n, _, v in headers if n == "content-length"]
    tes = [v for n, _, v in headers if n == "transfer-encoding"]
    if cls and tes:
        raise ValueError("Content-Length 与 Transfer-Encoding 并存")
    if tes:
        tokens = [t.strip().lower() for v in tes
                  for t in v.split(",") if t.strip()]
        if tokens != ["chunked"]:
            raise ValueError(f"不支持的 Transfer-Encoding：{tes}")
        return None, True
    if cls:
        values = set()
        for v in cls:
            for part in v.split(","):
                part = part.strip()
                if not re.fullmatch(r"[0-9]{1,19}", part):
                    raise ValueError(f"非法 Content-Length：{v!r}")
                values.add(int(part))
        if len(values) != 1:
            raise ValueError("多个不一致的 Content-Length")
        return values.pop(), False
    return None, False


def sanitize_headers(headers):
    """剥离代理头与逐跳头（含 Connection 头点名的头），返回保留的
    原始行列表。每一请求/响应都走这里，keep-alive 后续请求同样。"""
    drop = set(HOP_BY_HOP_HEADERS)
    for name, _, value in headers:
        if name in ("connection", "proxy-connection"):
            drop.update(t.strip().lower() for t in value.split(",")
                        if t.strip())
    return [ln for name, ln, _ in headers
            if name not in drop and name not in ("host", "content-length",
                                                 "expect")]


def forward_body(reader, writer, content_length, chunked,
                 until_eof=False):
    """按 framing 转发 body。返回 True 表示连接可复用（keep-alive），
    False 表示 body 以 EOF 定界、连接不可复用。"""
    if chunked:
        while True:
            size_line = reader.read_line()
            size_s = size_line.split(b";", 1)[0].strip()
            if not re.fullmatch(rb"[0-9A-Fa-f]{1,16}", size_s):
                raise ValueError(f"非法 chunk 大小：{size_line!r}")
            size = int(size_s, 16)
            writer.sendall(size_line + b"\r\n")
            if size == 0:
                # trailers 同样剥离代理/逐跳头
                trailers = []
                while True:
                    ln = reader.read_line()
                    if not ln:
                        break
                    trailers.append(ln)
                    if len(trailers) > MAX_TRAILER_COUNT:
                        raise ValueError("trailer 数量超过上限")
                if trailers:
                    parsed = parse_headers(b"X\r\n" + b"\r\n".join(trailers))
                    for ln in sanitize_headers(parsed):
                        writer.sendall(ln + b"\r\n")
                writer.sendall(b"\r\n")
                return True
            remaining = size
            while remaining > 0:
                data = reader.read_exact(min(remaining, 65536))
                writer.sendall(data)
                remaining -= len(data)
            if reader.read_exact(2) != b"\r\n":
                raise ValueError("chunk 数据后缺 CRLF，消息边界非法")
            writer.sendall(b"\r\n")
    if content_length is not None:
        remaining = content_length
        while remaining > 0:
            data = reader.read_exact(min(remaining, 65536))
            writer.sendall(data)
            remaining -= len(data)
        return True
    if until_eof:
        while True:
            try:
                data = reader.read_some(65536)
            except (EOFError, OSError):
                return False
            if not data:
                return False
            writer.sendall(data)
    return True


class Forwarder:
    def init_state(self, cfg):
        self.cfg = cfg
        self.expected_tz = cfg["tz"]
        self.session_lock = threading.Lock()
        self.tz_lock = threading.Lock()
        self.validation_lock = threading.Lock()
        self.last_geo_ip = None
        self.validated_generation = None  # 已通过区域校验的 session generation
        self.validated_at = 0.0  # monotonic，TTL 过期须重查
        self.validation_failed_at = 0.0
        self.validation_failure_reason = None
        self.generation = load_session_generation(cfg["session"])
        token = cfg.get("local_auth_token") or ""
        token_err = local_token_error(token)
        if token_err:
            raise ValueError(
                f"local_auth_token 缺失或不合格（{token_err}）："
                "本地监听必须认证调用方")
        self.local_auth_token = token
        self.max_connections = int(
            cfg.get("max_connections") or DEFAULT_MAX_CONNECTIONS)
        if not (1 <= self.max_connections <= 256):
            raise ValueError("max_connections 须 1-256")
        self._conn_slots = threading.BoundedSemaphore(
            self.max_connections)

    def __init__(self, port=18080):
        self.init_state(load_config())
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", port))
        self.srv.listen(self.max_connections)
        self.port = port

    def caller_authorized(self, headers):
        """本地调用方认证：恰一个 Proxy-Authorization，Basic
        base64("local:<token>") 或 Bearer <token>，常数时间比较。
        回环来源不构成授权，未认证一律拒绝（407）。"""
        values = [v for n, _, v in headers
                  if n == "proxy-authorization"]
        if len(values) != 1:
            return False
        scheme, _, cred = values[0].partition(" ")
        cred = cred.strip()
        # 一律按 bytes 比较：compare_digest 对含非 ASCII 的 str 抛
        # TypeError，那会把认证失败变成外层 502 而非干净拒绝（407）。
        # presented 的非 ASCII 凭据直接判不通过，绝不抛异常。
        expected = self.local_auth_token.encode("ascii")
        if scheme.lower() == "bearer":
            return hmac.compare_digest(
                cred.encode("utf-8", "surrogatepass"), expected)
        if scheme.lower() != "basic" or not cred:
            return False
        try:
            decoded = base64.b64decode(cred, validate=True)
        except (binascii.Error, ValueError):
            return False
        user, sep, password = decoded.partition(b":")
        return bool(sep) and user == b"local" and hmac.compare_digest(
            password, expected)

    @staticmethod
    def _send_407(client):
        client.sendall(
            b"HTTP/1.1 407 Proxy Authentication Required\r\n"
            b'Proxy-Authenticate: Basic realm="decodo-forwarder"\r\n'
            b"Content-Length: 0\r\nConnection: close\r\n\r\n")

    def session_name(self, generation):
        # generation 1 用基名本身（兼容历史 session），之后加 -g<N> 后缀
        if generation <= 1:
            return self.cfg["session"]
        return f"{self.cfg['session']}-g{generation}"

    def current_session(self):
        return self.session_name(self.generation)

    def auth_header(self, generation=None):
        if self.cfg["fixed_user"]:
            user = self.cfg["fixed_user"]
        else:
            if generation is None:
                generation = self.generation
            user = (f"{self.cfg['user_prefix']}"
                    f"-session_iplock-{self.session_name(generation)}"
                    f"-sessionduration-1440")
        return base64.b64encode(
            f"{user}:{self.cfg['pw']}".encode()).decode()

    def _validated_fresh(self, generation):
        return self.validated_generation == generation and \
            time.monotonic() - self.validated_at < VALIDATION_TTL_SEC

    def rotate_session(self, failed_generation, reason):
        """轮换 session 名（502 自愈 / 区域校验不合格）。并发下只轮换一次。
        轮换后新 IP 未确认区域前不放行 Anthropic 流量。"""
        with self.session_lock:
            if self.generation != failed_generation:
                return  # 已被其他线程轮换过
            self.generation += 1
            if self.validated_generation == failed_generation:
                self.validated_generation = None
                self.validated_at = 0.0
            save_session_generation(self.cfg["session"], self.generation)
            log(f"session 轮换到 {self.current_session()}（{reason}）")

    def validate_geo(self, geo):
        """区域校验：国家、距指定城市锚点距离、时区三项全满足才合格。
        返回 (ok, reason, distance_km)。geo 缺字段按不合格处理。"""
        if not geo:
            return False, "地理查询无结果，无法确认区域", None
        try:
            lat, lon = float(geo["lat"]), float(geo["lon"])
            if not (math.isfinite(lat) and math.isfinite(lon)
                    and -90 <= lat <= 90 and -180 <= lon <= 180):
                return False, "地理坐标非法（NaN/越界），无法确认区域", None
            distance = haversine_km(self.cfg["anchor"][0],
                                    self.cfg["anchor"][1], lat, lon)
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
        if canonical_tz(geo.get("timezone")) != canonical_tz(self.cfg["tz"]):
            return False, (f"时区 {geo.get('timezone')} != 指定 "
                           f"{self.cfg['tz']}：{where}"), distance
        return True, (f"{where}，距 {self.cfg['city']} {distance:.0f}km "
                      f"（上限 {self.cfg['max_distance_km']:.0f}km）"), distance

    def ensure_region_valid(self, budget=None):
        """放行 Anthropic 流量前确认当前 session 出口 IP 在指定区域。
        返回已校验的 generation 快照，调用方必须用该快照生成认证头，
        不得校验后再读 current（校验-使用竞态）。
        - validated 有 TTL，过期重查；
        - geo 暂时失败：fail-closed 但不轮换（不烧好 session）；
        - 区域真不合格 / session 已死(502)：轮换再校验；
        - budget 是统一会话预算 dict {"sessions": n}，嵌套轮换共用，
          整个操作最多试 MAX_SESSION_TRIES 个 session；
        - 时区同步失败不放行、不置 validated。"""
        if budget is None:
            budget = {"sessions": MAX_SESSION_TRIES}
        with self.session_lock:
            generation = self.generation
        if self._validated_fresh(generation):
            return generation
        # 负缓存：刚失败过就别每连接重打 geo（guard 周期会重试）
        if self.validation_failure_reason and \
                time.monotonic() - self.validation_failed_at \
                < VALIDATION_FAILURE_COOLDOWN_SEC:
            raise ConnectionError(
                f"家宽出口区域校验失败（冷却中："
                f"{self.validation_failure_reason}），fail-closed")
        with self.validation_lock:
            with self.session_lock:
                generation = self.generation
            if self._validated_fresh(generation):
                return generation
            last_reason = "未校验"
            while budget["sessions"] > 0:
                budget["sessions"] -= 1
                with self.session_lock:
                    generation = self.generation
                try:
                    geo = self.egress_geo()
                except GeoTransientError as e:
                    last_reason = f"地理查询暂时失败：{e}"
                    log(f"WARNING {last_reason}；不轮换 session，"
                        "fail-closed 等下轮重试")
                    self._note_validation_failure(last_reason)
                    raise ConnectionError(
                        f"家宽出口区域无法确认（{last_reason}），"
                        "fail-closed：不让 Anthropic 流量走未确认 IP")
                except SessionDeadError as e:
                    last_reason = f"session 已失效：{e}"
                    log(f"WARNING {last_reason}，轮换 session")
                    if self.cfg["fixed_user"] or budget["sessions"] <= 0:
                        break
                    self.rotate_session(generation, last_reason)
                    continue
                with self.session_lock:
                    if self.generation != generation:
                        continue  # geo 期间已轮换，旧证据作废，校验新 session
                ok, reason, distance = self.validate_geo(geo)
                extra = {"city": self.cfg["city"],
                         "country": self.cfg["country"],
                         "session": self.session_name(generation),
                         "generation": generation,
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
                    # 时区同步是硬要求：失败不放行、不置 validated
                    if not sync_process_tz(
                            self.expected_tz, "区域校验/换IP即时同步",
                            extra):
                        last_reason = "进程时区同步失败"
                        self._note_validation_failure(last_reason)
                        raise ConnectionError(
                            "进程时区与家宽出口时区不一致且同步失败，"
                            "fail-closed：不放行 Anthropic 流量")
                    with self.session_lock:
                        still_current = self.generation == generation
                        if still_current:
                            self.validated_generation = generation
                            self.validated_at = time.monotonic()
                    if not still_current:
                        continue  # 校验期间被轮换，校验新 generation
                    self.last_geo_ip = geo.get("query")
                    self.validation_failure_reason = None
                    log(f"区域校验通过：{reason}")
                    return generation
                last_reason = reason
                log(f"WARNING 区域校验不合格，丢弃该 IP：{reason}")
                sync_process_tz(self.expected_tz, "区域校验不合格", extra)
                if self.cfg["fixed_user"] or budget["sessions"] <= 0:
                    break
                self.rotate_session(generation, f"区域不合格：{reason}")
            self._note_validation_failure(last_reason)
            raise ConnectionError(
                f"家宽出口区域校验失败（{last_reason}），"
                "fail-closed：不让 Anthropic 流量走区域外/未确认 IP")

    def _note_validation_failure(self, reason):
        self.validation_failed_at = time.monotonic()
        self.validation_failure_reason = reason

    def decodo_connect(self, target, validate=True, max_attempts=3,
                       rotate_on_502=True, budget=None):
        """经 VM 出口 -> Decodo 网关 CONNECT 到 target。
        validate=True（Anthropic 流量）时先确认 session 出口区域，
        并用校验返回的 generation 快照生成认证头（防竞态）。
        共 max_attempts 次 CONNECT 尝试（不是首次+重试次数）；
        502 且允许轮换时换 session 并重新校验，校验与连接共用
        同一会话预算；仍失败 fail-closed，绝不回落机房 IP。
        validate=False（geo 查询）时 502 抛 SessionDeadError，
        由调用方决定是否轮换，避免嵌套轮换烧 session。"""
        if budget is None:
            budget = {"sessions": MAX_SESSION_TRIES}
        last_error = None
        for attempt in range(max_attempts):
            generation = None
            if validate:
                generation = self.ensure_region_valid(budget)
            else:
                with self.session_lock:
                    generation = self.generation
            s = None
            try:
                gateway = self.cfg.get("gateway", DEFAULT_GATEWAY)
                s, _ = connect_via(
                    self.cfg["egress"],
                    f"{gateway[0]}:{gateway[1]}",
                    proxy_tls_servername=self.cfg["egress"][0]
                    if self.cfg.get("egress_tls") else None)
                # Basic 只在到网关的 TLS 内发送：先 TLS 握手+证书校验，
                # 失败即 fail-closed，认证头一个字节都不发明文。
                s = tls_wrap(
                    s, self.cfg.get("gateway_tls_servername")
                    or gateway[0])
                # 发送前复核：快照仍是已校验 generation 才发认证头
                if validate and not self._validated_fresh(generation):
                    s.close()
                    continue
                req = (f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
                       f"Proxy-Authorization: Basic "
                       f"{self.auth_header(generation)}\r\n\r\n")
                s.sendall(req.encode())
                head, rest = read_head(s)
                parse_headers(head)
            except BaseException:
                if s is not None:
                    s.close()
                raise
            code = parse_status_code(head)
            status = head.split(b"\r\n")[0].decode(errors="replace")
            if code == 200:
                return s, rest
            s.close()
            last_error = ConnectionError("decodo: " + status)
            if code == 502:
                if not validate:
                    raise SessionDeadError(status)
                if rotate_on_502 and not self.cfg["fixed_user"] \
                        and attempt < max_attempts - 1 \
                        and budget["sessions"] > 0:
                    self.rotate_session(generation,
                                        f"Decodo 502：{status}")
                    continue
            raise last_error
        raise last_error or ConnectionError("decodo CONNECT 失败")

    def upstream(self, target):
        host, port, authority = parse_authority(target)
        if is_anthropic(host):
            return self.decodo_connect(authority)
        return connect_via(
            self.cfg["egress"], authority,
            proxy_tls_servername=self.cfg["egress"][0]
            if self.cfg.get("egress_tls") else None)

    def egress_geo(self):
        """经家宽出口用 HTTPS 查实际 IP 地理信息（受认证数据源）。
        成功返回规范化 geo dict；暂时失败抛 GeoTransientError；
        session 已死抛 SessionDeadError。只读：不轮换、不写状态。"""
        s = None
        try:
            s, rest = self.decodo_connect(
                f"{GEO_HOST}:443", validate=False, max_attempts=1)
            ctx = ssl.create_default_context()
            s = ctx.wrap_socket(s, server_hostname=GEO_HOST)
            s.settimeout(15)
            s.sendall(f"GET /json/ HTTP/1.1\r\nHost: {GEO_HOST}\r\n"
                      "Accept: application/json\r\n"
                      "Connection: close\r\n\r\n".encode())
            data = rest
            deadline = time.monotonic() + 15
            while len(data) < 65536:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("geo 查询总超时")
                s.settimeout(remaining)
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
            head, sep, body = data.partition(b"\r\n\r\n")
            if not sep or len(head) + 4 > MAX_HEAD_BYTES:
                raise GeoTransientError("geo 响应头未终止或超过上限")
            validate_head_block(head)
            code = parse_status_code(head)
            if code != 200:
                raise GeoTransientError(f"geo 数据源 HTTP {code}")
            raw = json.loads(body.decode(errors="replace"))
            if not isinstance(raw, dict):
                raise GeoTransientError(
                    f"geo 返回非 JSON 对象：{str(raw)[:200]}")
            geo = {"status": "success" if not raw.get("error") else "fail",
                   "query": raw.get("ip"),
                   "country": raw.get("country_name"),
                   "countryCode": raw.get("country_code"),
                   "regionName": raw.get("region"),
                   "city": raw.get("city"),
                   "lat": raw.get("latitude"),
                   "lon": raw.get("longitude"),
                   "timezone": raw.get("timezone")}
            if geo["status"] == "success" and geo["query"] \
                    and valid_tz(geo.get("timezone") or ""):
                return geo
            raise GeoTransientError(f"geo 返回异常：{str(raw)[:200]}")
        except (GeoTransientError, SessionDeadError):
            raise
        except Exception as e:
            raise GeoTransientError(str(e))
        finally:
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass

    def tz_guard_once(self, check_geo, reason="周期检测确认"):
        """周期检测确认（每 30 分钟）：复核进程时区 + 出口 IP 区域。
        顺序硬要求：先同步进程时区且成功、且 generation 未轮换，
        才标 validated；时区同步失败清 validated 且不刷新。
        geo 查询前快照 generation，返回后已轮换则证据作废
        （region_ok=None），不拿旧 session 证据冒充新 session。
        地理暂时失败保留现状、状态 region_ok=None 不冒充通过。"""
        with self.tz_lock:
            with self.session_lock:
                generation = self.generation
            extra = {"city": self.cfg["city"],
                     "country": self.cfg["country"],
                     "session": self.session_name(generation),
                     "generation": generation,
                     "max_distance_km": self.cfg["max_distance_km"]}
            if check_geo:
                try:
                    geo = self.egress_geo()
                except (GeoTransientError, SessionDeadError) as e:
                    log(f"WARNING 周期 geo 查询失败（{e}），保留现状下轮重试")
                    extra.update(region_ok=None,
                                 region_reason=f"geo 查询失败：{e}")
                    sync_process_tz(self.expected_tz, reason, extra)
                    return
                with self.session_lock:
                    rotated = self.generation != generation
                if rotated:
                    log("WARNING geo 查询期间 session 已轮换，"
                        "旧证据作废，下轮重新校验")
                    extra.update(
                        region_ok=None,
                        region_reason="geo 查询期间 session 已轮换，证据作废")
                    sync_process_tz(self.expected_tz, reason, extra)
                    return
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
                    # 先同步时区，成功后才刷新 validated；失败清标记
                    if not sync_process_tz(self.expected_tz, reason, extra):
                        with self.session_lock:
                            if self.validated_generation == generation:
                                self.validated_generation = None
                                self.validated_at = 0.0
                        self._note_validation_failure("进程时区同步失败")
                        log("ERROR 周期时区同步失败，已清 validated，"
                            "Anthropic 流量 fail-closed")
                        return
                    with self.session_lock:
                        if self.generation == generation:
                            self.validated_generation = generation
                            self.validated_at = time.monotonic()
                            self.last_geo_ip = geo.get("query")
                            self.validation_failure_reason = None
                    return
                log(f"WARNING 出口 IP 区域不合格（{why}），"
                    "立即轮换回指定区域")
                with self.session_lock:
                    if self.validated_generation == generation:
                        self.validated_generation = None
                        self.validated_at = 0.0
                self.validation_failure_reason = None
                try:
                    self.ensure_region_valid()
                except ConnectionError as e:
                    log(f"ERROR {e}；Anthropic 流量将 fail-closed，"
                        "周期检测继续重试")
                return
            sync_process_tz(self.expected_tz, reason, extra)

    def tz_guard_loop(self):
        # 启动立即查一次实际 IP 并同步；之后每 30 分钟只做检测确认，
        # 发现不一致在 tz_guard_once 内当场确认并立即切换。
        while True:
            try:
                self.tz_guard_once(check_geo=True, reason="周期检测确认")
            except Exception as e:
                log(f"ERROR tz guard 异常（下轮重试）：{e}")
            time.sleep(1800)

    def handle_http(self, client, first_head, first_rest, progress=None):
        """明文 HTTP 逐请求处理：连接上每一请求（含 keep-alive /
        pipelined 后续请求）都重新解析并剥离代理/逐跳头，绝不
        原样 relay 客户端字节。"""
        reader = BufferedReader(client, first_rest)
        head = first_head
        request_count = 0
        up = None
        up_reader = None
        up_authority = None
        if progress is None:
            progress = {}

        def send_client(data):
            # 标记本请求响应已开始：一旦写出任何响应字节，后续异常
            # 只能关连接，绝不能再追加一个 502 破坏消息边界。
            progress["response_started"] = True
            client.sendall(data)

        try:
            while True:
                # 新请求头已在手、本请求尚未写任何响应字节：此后
                # 异常时外层可安全回 502 作为本请求的响应。
                progress["response_started"] = False
                request_count += 1
                if request_count > MAX_REQUESTS_PER_CONNECTION:
                    send_client(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                    return
                try:
                    method, target, _version = parse_request_line(head)
                    headers = parse_headers(head)
                    content_length, chunked = header_framing(headers)
                except ValueError:
                    send_client(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                    return
                if not self.caller_authorized(headers):
                    progress["response_started"] = True
                    self._send_407(client)
                    return
                if any(n == "upgrade" for n, _, _ in headers):
                    send_client(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                    return
                u = urlsplit(target)
                if u.scheme not in ("http", "https") or not u.hostname \
                        or u.username or u.password:
                    send_client(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                    return
                try:
                    port = u.port or (443 if u.scheme == "https" else 80)
                except ValueError:
                    send_client(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                    return
                host = normalize_host(u.hostname)
                authority = f"[{host}]:{port}" if ":" in host \
                    else f"{host}:{port}"
                if up is None or authority != up_authority:
                    if up is not None:
                        up.close()
                    up, urest = self.upstream(authority)
                    up_reader = BufferedReader(up, urest)
                    up_authority = authority
                path = u.path or "/"
                if u.query:
                    path += "?" + u.query
                client_close = any(
                    n in ("connection", "proxy-connection")
                    and "close" in [t.strip().lower()
                                    for t in v.split(",")]
                    for n, _, v in headers)
                out = [f"{method} {path} HTTP/1.1".encode(),
                       f"Host: {authority}".encode()]
                out += sanitize_headers(headers)
                if chunked:
                    out.append(b"Transfer-Encoding: chunked")
                elif content_length is not None:
                    out.append(
                        f"Content-Length: {content_length}".encode())
                out.append(b"Connection: keep-alive")
                up.sendall(b"\r\n".join(out) + b"\r\n\r\n")
                forward_body(reader, up, content_length, chunked)
                # 响应：跳过 1xx（101 已在请求侧拒绝 Upgrade），数量有上限
                interim = 0
                while True:
                    interim += 1
                    if interim > 10:
                        raise ConnectionError("上游 1xx 响应过多")
                    resp_head = up_reader.read_until(
                        b"\r\n\r\n", limit=MAX_HEAD_BYTES)
                    status = parse_status_code(resp_head)
                    if status is None:
                        raise ConnectionError("上游响应状态行非法")
                    if 100 <= status < 200:
                        continue
                    break
                resp_headers = parse_headers(resp_head)
                r_cl, r_chunked = header_framing(resp_headers)
                up_close = any(
                    n == "connection"
                    and "close" in [t.strip().lower()
                                    for t in v.split(",")]
                    for n, _, v in resp_headers)
                no_body = method == "HEAD" or status in (204, 304) \
                    or 100 <= status < 200
                status_line = resp_head.split(b"\r\n")[0]
                out = [status_line] + sanitize_headers(resp_headers)
                if not no_body and r_chunked:
                    out.append(b"Transfer-Encoding: chunked")
                elif not no_body and r_cl is not None:
                    out.append(f"Content-Length: {r_cl}".encode())
                reusable = not client_close and not up_close
                out.append(b"Connection: keep-alive" if reusable
                           else b"Connection: close")
                send_client(b"\r\n".join(out) + b"\r\n\r\n")
                if no_body:
                    body_reusable = True
                else:
                    body_reusable = forward_body(
                        up_reader, client, r_cl, r_chunked,
                        until_eof=(r_cl is None and not r_chunked))
                if not reusable or not body_reusable:
                    return
                # 下一请求：从同一 reader 读，重新走全部校验/剥离
                client.settimeout(30)
                try:
                    head = reader.read_until(
                        b"\r\n\r\n", limit=MAX_HEAD_BYTES)
                except EOFError:
                    return
                except (ValueError, TimeoutError):
                    send_client(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                    return
        finally:
            if up is not None:
                try:
                    up.close()
                except Exception:
                    pass

    def handle(self, client):
        up = None
        # progress/response_started：本请求是否已向客户端写出任何
        # 响应字节。已写出（含部分响应）后异常只能关连接，绝不
        # 追加 502——那会把第二个响应拼进第一个响应体，破坏边界。
        progress = {"response_started": False}
        try:
            client.settimeout(30)
            head, rest = read_head(client, total_timeout=30)
            try:
                method, target, _version = parse_request_line(head)
                headers = parse_headers(head)
                content_length, chunked = header_framing(headers)
            except ValueError:
                progress["response_started"] = True
                client.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                return
            if not self.caller_authorized(headers):
                progress["response_started"] = True
                self._send_407(client)
                return
            if method == "CONNECT":
                if chunked or content_length not in (None, 0):
                    progress["response_started"] = True
                    client.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                    return
                try:
                    parse_authority(target)
                except ValueError:
                    progress["response_started"] = True
                    client.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                    return
                up, urest = self.upstream(target)
                progress["response_started"] = True
                client.sendall(
                    b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if urest:
                    client.sendall(urest)
                if rest:
                    up.sendall(rest)
            else:
                self.handle_http(client, head, rest, progress)
                return
            self.relay(client, up)
        except Exception as e:
            log(f"handle error: {e}")
            if not progress["response_started"]:
                # 本请求尚无任何响应字节：502 是合法的唯一响应。
                try:
                    client.settimeout(5)
                    client.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                except Exception:
                    pass
        finally:
            for s_ in (client, up):
                if s_ is not None:
                    try:
                        s_.close()
                    except Exception:
                        pass

    @staticmethod
    def relay(a, b, max_seconds=None, idle_seconds=None):
        """双向 relay，硬截止 + 空闲上限，绝不无限阻塞。

        每个阻塞操作（select/recv/send）的 timeout 都不超过距硬
        截止的剩余时间，send 逐块复核截止；对端不读导致 send
        阻塞、或数据细水长流，都不能越过 max_seconds。任一方向
        EOF/超时/异常即关两端返回，连接槽位随 _handle_capped
        的 finally 释放。"""
        if max_seconds is None:
            max_seconds = MAX_CONNECTION_SECONDS
        if idle_seconds is None:
            idle_seconds = RELAY_IDLE_SECONDS
        deadline = time.monotonic() + max_seconds
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                r, _, _ = select.select(
                    [a, b], [], [], min(idle_seconds, remaining))
                if not r:
                    break  # 空闲超时或已达硬截止
                for s in r:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return
                    s.settimeout(min(remaining, idle_seconds))
                    try:
                        data = s.recv(65536)
                    except Exception:
                        return
                    peer = b if s is a else a
                    if not data:
                        try:
                            peer.shutdown(socket.SHUT_WR)
                        except Exception:
                            pass
                        return
                    view = memoryview(data)
                    while view:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            return
                        peer.settimeout(min(remaining, idle_seconds))
                        try:
                            sent = peer.send(view)
                        except Exception:
                            return
                        if sent <= 0:
                            return
                        view = view[sent:]
        except Exception:
            pass
        finally:
            for x in (a, b):
                try:
                    x.close()
                except Exception:
                    pass

    def _handle_capped(self, client):
        try:
            self.handle(client)
        finally:
            self._conn_slots.release()

    def serve(self):
        sync_process_tz(self.expected_tz, "启动校验",
                       {"city": self.cfg["city"],
                        "country": self.cfg["country"]})
        threading.Thread(target=self.tz_guard_loop, daemon=True).start()
        print(f"decodo-forwarder listening 127.0.0.1:{self.port} "
              f"(residential {self.cfg['country']}/{self.cfg['city']}, "
              f"tz {self.expected_tz})", flush=True)
        while True:
            try:
                client, _ = self.srv.accept()
            except OSError as e:
                log(f"ERROR accept 失败（{e}），短暂退避后继续")
                time.sleep(0.5)
                continue
            if not self._conn_slots.acquire(blocking=False):
                try:
                    client.sendall(
                        b"HTTP/1.1 503 Service Unavailable\r\n"
                        b"Content-Length: 0\r\nConnection: close\r\n\r\n")
                except OSError:
                    pass
                client.close()
                continue
            threading.Thread(target=self._handle_capped,
                             args=(client,), daemon=True).start()

def cli_check(with_geo):
    cfg = load_config()
    # 只查本进程 TZ（环境变量）；system_tz 仅作只读信息，不参与判定，
    # 本工具从不修改全局系统时区。
    result = {"expected_tz": cfg["tz"], "process_tz": process_tz(),
              "system_tz": system_tz(),
              "city": cfg["city"], "country": cfg["country"],
              "max_distance_km": cfg["max_distance_km"]}
    result["ok"] = result["process_tz"] == canonical_tz(cfg["tz"])
    if with_geo:
        # 只读诊断：不绑端口、不轮换 session、不写任何状态文件
        fwd = object.__new__(Forwarder)
        fwd.init_state(cfg)
        result["session"] = fwd.current_session()
        try:
            geo = fwd.egress_geo()
        except (GeoTransientError, SessionDeadError) as e:
            geo = None
            result["geo_error"] = str(e)
        result["geo"] = geo
        if geo:
            region_ok, why, distance = fwd.validate_geo(geo)
            result["region_ok"] = region_ok
            result["region_reason"] = why
            result["geo_distance_km"] = \
                round(distance, 1) if distance is not None else None
            result["geo_ok"] = canonical_tz(geo["timezone"]) == \
                canonical_tz(cfg["tz"])
            result["ok"] = result["ok"] and result["geo_ok"] and region_ok
        else:
            result["geo_ok"] = None
            result["region_ok"] = None
            result["ok"] = False  # 未确认不得 exit 0
    print(json.dumps(result, ensure_ascii=False, indent=1))
    return 0 if result["ok"] else 1

if __name__ == "__main__":
    args = sys.argv[1:]
    if "--check-tz" in args:
        sys.exit(cli_check(with_geo="--geo" in args))
    if "--sync-tz" in args:
        cfg = load_config()
        # 只设置本进程 TZ（进程退出即失效）；forwarder 启动时会自动设置
        ok = sync_process_tz(cfg["tz"], "手工同步（仅本进程）",
                            {"city": cfg["city"], "country": cfg["country"]})
        sys.exit(0 if ok else 1)
    Forwarder(int(args[0]) if args else 18080).serve()
