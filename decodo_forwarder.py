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
已知残余风险：Decodo 网关 CONNECT 的 Basic 认证经本地 egress
明文发送（网关不支持 TLS 时无法避免，egress 应为可信本地代理）；
改系统时区是全局操作，影响同宿主其他应用，部署前须确认授权。
"""
import os, socket, base64, threading, select, sys, json, time, subprocess, math
import re, ssl, stat, tempfile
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
VALIDATION_TTL_SEC = 600  # validated 标记时效，过期必须重新查 geo
VALIDATION_FAILURE_COOLDOWN_SEC = 20  # 校验失败负缓存，避免每连接打爆 geo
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
    try:
        st = os.stat(ENV_PATH)
    except OSError:
        raise SystemExit(
            f"凭据文件不存在：{ENV_PATH}（须含 DECODO_USER/DECODO_PASS，"
            "权限 0600），拒绝启动。")
    if not stat.S_ISREG(st.st_mode):
        raise SystemExit(f"凭据路径不是普通文件：{ENV_PATH}，拒绝启动。")
    if stat.S_IMODE(st.st_mode) & 0o077:
        raise SystemExit(
            f"凭据文件权限过宽：{ENV_PATH} 是 "
            f"{oct(stat.S_IMODE(st.st_mode))}，须 chmod 600 后再启动。")
    if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
        raise SystemExit(
            f"凭据文件属主与运行用户不一致：{ENV_PATH}，拒绝启动。")
    with open(ENV_PATH) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip()
                # 行尾注释：非凭据值去掉 " #..."；密码/用户名原样保留
                if k not in ("DECODO_USER", "DECODO_PASS"):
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
                "（IPv6 用 [::1]:3128），拒绝启动。")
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
            "egress": egress}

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
    if not valid_tz(tz):
        log(f"ERROR 拒绝把非法时区 {tz!r} 写入系统。")
        return False
    tmp = f"/etc/.localtime.tmp-{os.getpid()}-{threading.get_ident()}"
    try:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        os.symlink(os.path.join("/usr/share/zoneinfo", tz), tmp)
        os.replace(tmp, "/etc/localtime")
    except OSError as e:
        log(f"ERROR 设置系统时区失败：{e}")
        return False
    try:
        fd, ttmp = tempfile.mkstemp(dir="/etc", prefix=".timezone.tmp-")
        with os.fdopen(fd, "w") as f:
            f.write(tz + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(ttmp, "/etc/timezone")
    except OSError as e:
        # symlink 已改但 /etc/timezone 没写上：部分状态，如实报失败
        log(f"ERROR /etc/localtime 已切到 {tz} 但写 /etc/timezone "
            f"失败（部分状态）：{e}")
        return False
    if hasattr(time, "tzset"):
        time.tzset()
    return system_tz() == tz

_status_lock = threading.Lock()


def write_status(status):
    """合并写：保留既有字段（如 region_*），不整文件覆盖抹掉证据。"""
    with _status_lock:
        merged = {}
        try:
            with open(STATUS_PATH) as f:
                old = json.load(f)
            if isinstance(old, dict):
                merged = old
        except (OSError, ValueError):
            pass
        merged.update(status)
        merged["checked_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        try:
            atomic_write_json(STATUS_PATH, merged)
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
    extra = extra or {}
    # ok 不能只代表时区：区域未确认/不合格时整体 ok 必须为 False
    overall_ok = ok and extra.get("region_ok", True) is True
    write_status(dict(expected_tz=expected_tz, system_tz=after,
                      tz_ok=ok, ok=overall_ok, reason=reason, **extra))
    return ok

def read_head(s, total_timeout=20):
    resp = b""
    deadline = time.monotonic() + total_timeout
    while b"\r\n\r\n" not in resp and len(resp) < 16384:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("读响应头总超时")
        s.settimeout(remaining)
        c = s.recv(4096)
        if not c:
            break
        resp += c
    head, _, rest = resp.partition(b"\r\n\r\n")
    return head, rest


def parse_status_code(head):
    """严格解析状态行第二字段，子串匹配会误判（如 'HTTP/1.1 502 200'）。"""
    parts = head.split(b"\r\n")[0].split()
    if len(parts) >= 2 and parts[0].startswith(b"HTTP/"):
        try:
            return int(parts[1])
        except ValueError:
            return None
    return None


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


def connect_via(proxy, target, auth=None, timeout=20):
    s = socket.create_connection(proxy, timeout=timeout)
    try:
        req = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
        if auth:
            req += f"Proxy-Authorization: Basic {auth}\r\n"
        s.sendall((req + "\r\n").encode())
        head, rest = read_head(s, total_timeout=timeout)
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

    def __init__(self, port=18080):
        self.init_state(load_config())
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", port))
        self.srv.listen(50)
        self.port = port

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
                ok, reason, distance = self.validate_geo(geo)
                extra = {"city": self.cfg["city"],
                         "country": self.cfg["country"],
                         "session": self.session_name(generation),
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
                    if not sync_system_tz(
                            self.expected_tz, "区域校验/换IP即时同步",
                            extra):
                        last_reason = "系统时区同步失败"
                        self._note_validation_failure(last_reason)
                        raise ConnectionError(
                            "系统时区与家宽出口时区不一致且同步失败，"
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
                sync_system_tz(self.expected_tz, "区域校验不合格", extra)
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
                s, _ = connect_via(self.cfg["egress"], GATEWAY)
                # 发送前复核：快照仍是已校验 generation 才发认证头
                if validate and not self._validated_fresh(generation):
                    s.close()
                    continue
                req = (f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
                       f"Proxy-Authorization: Basic "
                       f"{self.auth_header(generation)}\r\n\r\n")
                s.sendall(req.encode())
                head, rest = read_head(s)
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
        return connect_via(self.cfg["egress"], authority)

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
            head, _, body = data.partition(b"\r\n\r\n")
            code = parse_status_code(head)
            if code != 200:
                raise GeoTransientError(f"geo 数据源 HTTP {code}")
            raw = json.loads(body.decode(errors="replace"))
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
        """周期检测确认（每 30 分钟）：复核系统时区 + 出口 IP 区域。
        geo 查询前快照 generation，返回后确认未轮换才标 validated；
        地理暂时失败保留现状、状态 region_ok=None 不冒充通过。"""
        with self.tz_lock:
            with self.session_lock:
                generation = self.generation
            extra = {"city": self.cfg["city"],
                     "country": self.cfg["country"],
                     "session": self.session_name(generation),
                     "max_distance_km": self.cfg["max_distance_km"]}
            if check_geo:
                try:
                    geo = self.egress_geo()
                except (GeoTransientError, SessionDeadError) as e:
                    log(f"WARNING 周期 geo 查询失败（{e}），保留现状下轮重试")
                    extra.update(region_ok=None,
                                 region_reason=f"geo 查询失败：{e}")
                    sync_system_tz(self.expected_tz, reason, extra)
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
                    with self.session_lock:
                        if self.generation == generation:
                            self.validated_generation = generation
                            self.validated_at = time.monotonic()
                            self.last_geo_ip = geo.get("query")
                else:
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
        up = None
        responded = False
        try:
            client.settimeout(30)
            head, rest = read_head(client, total_timeout=30)
            parts = head.split(b"\r\n")[0].decode(errors="replace").split()
            if len(parts) < 2:
                client.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                return
            method, target = parts[0].upper(), parts[1]
            if method == "CONNECT":
                try:
                    parse_authority(target)
                except ValueError:
                    client.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                    return
                up, urest = self.upstream(target)
                client.sendall(
                    b"HTTP/1.1 200 Connection Established\r\n\r\n")
                responded = True
                if urest:
                    client.sendall(urest)
                if rest:
                    up.sendall(rest)
            else:
                u = urlsplit(target)
                if u.scheme not in ("http", "https") or not u.hostname:
                    # origin-form /path 等不转发，回 400
                    client.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                    return
                host = normalize_host(u.hostname)
                port = u.port or (443 if u.scheme == "https" else 80)
                up, urest = self.upstream(f"{host}:{port}")
                path = u.path or "/"
                if u.query:
                    path += "?" + u.query
                lines = head.split(b"\r\n")
                lines[0] = f"{method} {path} HTTP/1.1".encode()
                # 去掉代理相关头，防 Proxy-Authorization 透传泄漏
                lines = [lines[0]] + [
                    ln for ln in lines[1:]
                    if not ln.lower().startswith(
                        (b"proxy-authorization:", b"proxy-connection:"))]
                up.sendall(b"\r\n".join(lines) + b"\r\n\r\n" + rest)
                responded = True
                if urest:
                    client.sendall(urest)
            self.relay(client, up)
        except Exception as e:
            log(f"handle error: {e}")
            if not responded:
                try:
                    client.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                except Exception:
                    pass
        finally:
            for s in (client, up):
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass

    @staticmethod
    def relay(a, b):
        a.settimeout(None)
        b.settimeout(None)
        try:
            while True:
                r, _, _ = select.select([a, b], [], [], 300)
                if not r:
                    break
                for s in r:
                    try:
                        data = s.recv(65536)
                    except Exception:
                        data = b""
                    peer = b if s is a else a
                    if not data:
                        try:
                            peer.shutdown(socket.SHUT_WR)
                        except Exception:
                            pass
                        return
                    peer.sendall(data)
        except Exception:
            pass
        finally:
            for x in (a, b):
                try:
                    x.close()
                except Exception:
                    pass

    def serve(self):
        sync_system_tz(self.expected_tz, "启动校验",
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
            threading.Thread(target=self.handle, args=(client,),
                             daemon=True).start()

def cli_check(with_geo):
    cfg = load_config()
    result = {"expected_tz": cfg["tz"], "system_tz": system_tz(),
              "city": cfg["city"], "country": cfg["country"],
              "max_distance_km": cfg["max_distance_km"]}
    result["ok"] = result["system_tz"] == cfg["tz"]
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
        ok = sync_system_tz(cfg["tz"], "手工同步",
                            {"city": cfg["city"], "country": cfg["country"]})
        sys.exit(0 if ok else 1)
    Forwarder(int(args[0]) if args else 18080).serve()
