# decodo-forwarder

Local HTTP CONNECT proxy that routes Anthropic hosts
(`*.anthropic.com`, `*.claude.ai`, `*.claude.com`) through a Decodo
residential exit in one configured city, and everything else through a
plain egress proxy. Fail-closed: Anthropic traffic never falls back to
the datacenter IP.

## Why

- **Process timezone follows the residential exit.** The forwarder
  sets only its own `TZ` environment variable (plus `tzset()`) to the
  timezone of the residential IP Claude egresses from; it never
  modifies `/etc/localtime` or any global system state, so other apps
  on the host are unaffected. On IP rotation the timezone is
  re-checked and synced immediately; a 30-minute script-only guard
  (zero model tokens) keeps confirming it. The guard refreshes the
  validated marker only after a successful timezone sync, and stale
  region evidence is never carried over in the status file.
- **Rotated IPs must stay in the configured region.** Every new
  session is geo-checked through its own exit (HTTPS geo source)
  before it may carry Anthropic traffic: country must match, distance
  from the configured city anchor must be within
  `DECODO_MAX_DISTANCE_KM` (default 150 km), and the IP timezone must
  match. Ineligible IPs rotate to the next session under one shared
  budget (max 5 sessions per operation, including 502 rotations);
  transient geo failures fail closed *without* rotating, so a rate
  limit cannot burn good sessions. Validation results expire after
  600 s and are bound to the exact session generation that was
  checked. Timezone-sync failure also fails closed.
- **`session_iplock` self-healing.** A locked IP that goes offline makes
  Decodo return 502 for the whole session duration instead of rotating.
  The forwarder rotates the session name automatically and retries.

## The city is a wildcard

Paris is only the default example — nothing is hard-coded to Paris.
Change one line and country, timezone, region anchor and session name
all follow:

```ini
# decodo.env (next to the script, mode 0600)
DECODO_USER=<base user, no targeting params>
DECODO_PASS=<password>
DECODO_CITY=san_francisco
```

That yields `country-us`, `America/Los_Angeles`, a San Francisco region
anchor (rotated IPs are checked for distance from San Francisco, not
Paris) and session `bridgesanfrancisco1`. Explicit `DECODO_COUNTRY` /
`DECODO_TZ` values that contradict a known city are refused at startup.
Unknown cities must supply `DECODO_COUNTRY`, `DECODO_TZ`,
`DECODO_LAT` and `DECODO_LON` — the script never guesses.

Built-in cities: paris, san_francisco, los_angeles, new_york, london,
tokyo, singapore, hong_kong, sydney.

Other options: `DECODO_SESSION`, `DECODO_MAX_DISTANCE_KM`,
`EGRESS_PROXY` (default `127.0.0.1:3128`; plaintext egress is allowed
only on loopback — a non-loopback egress must be written
`https://host:port` so the hop to the egress proxy itself is TLS),
`DECODO_GATEWAY=host:port` (default `gate.decodo.com:7000`, must
support TLS) and `DECODO_GATEWAY_TLS_SERVERNAME`.

## Run

```sh
python3 decodo_forwarder.py 18080
python3 decodo_forwarder.py --check-tz [--geo]  # exit 0 = consistent
python3 decodo_forwarder.py --sync-tz
```

State (`tz-sync-status.json`, `decodo-session.json`) is written next to
the script; `DECODO_OPS_DIR` / `DECODO_ENV_FILE` override locations.
Run it under systemd with `Restart=always` so process-timezone sync
and region checks recover automatically after a restart. Note
`--sync-tz` only sets the timezone of that short-lived process; the
forwarder applies it to itself at startup and on every validation.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

## License

MIT

## Security notes / config contract

- `decodo.env` must be a regular file, mode `0600`, owned by the
  running user; symlinks are refused (`O_NOFOLLOW`, checks run on the
  opened fd, so there is no stat/read race). Missing file or missing
  `DECODO_USER`/`DECODO_PASS` exits cleanly without a traceback.
- **Basic auth is never sent in plaintext.** The gateway CONNECT
  (with `Proxy-Authorization: Basic`) happens only inside a
  certificate-verified TLS connection to the gateway; if the gateway
  does not support TLS or verification fails, the forwarder fails
  closed and sends no credentials. Config that tries to disable this
  (`DECODO_GATEWAY_TLS=off`, `DECODO_ALLOW_PLAINTEXT_BASIC=1`, a
  plaintext non-loopback `EGRESS_PROXY`) is refused at startup.
- Plain-HTTP proxying parses every request on a connection
  (including keep-alive/pipelined follow-ups) and strips proxy and
  hop-by-hop headers — including headers named by `Connection` and
  chunk trailers — before forwarding; ambiguous framing
  (Content-Length + Transfer-Encoding, conflicting lengths, folded
  headers) is rejected.
- Inline comments (`KEY=value  # note`) are stripped for non-credential
  keys only; credential values are never truncated.
- City names are normalized (`San Francisco`, `san-francisco`,
  `sanfrancisco` all become `san_francisco`); session names must be
  alphanumeric. A `DECODO_USER` that already contains targeting must
  match the configured country/city exactly or startup is refused;
  fixed targeting cannot rotate, so a dead locked IP stays 502 until
  the session duration expires.
- `--check-tz --geo` is read-only: it never rotates sessions or writes
  state, and exits 1 when geo cannot be confirmed.
- Residual risks, stated plainly: a loopback plaintext egress hop
  still sees CONNECT target metadata (never the Basic credentials,
  which are inside TLS to the gateway), and the process timezone
  only affects this process and children it spawns. Deploy only
  where you are authorized, with a real region and within the
  services' terms.
