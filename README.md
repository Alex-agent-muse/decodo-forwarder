# decodo-forwarder

Local HTTP CONNECT proxy that routes Anthropic hosts
(`*.anthropic.com`, `*.claude.ai`, `*.claude.com`) through a Decodo
residential exit in one configured city, and everything else through a
plain egress proxy. Fail-closed: Anthropic traffic never falls back to
the datacenter IP.

## Why

- **System timezone follows the residential exit.** The VM system
  timezone must match the timezone of the residential IP Claude egresses
  from. On IP rotation the timezone is re-checked and synced
  immediately; a 30-minute script-only guard (zero model tokens) keeps
  confirming it.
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
`EGRESS_PROXY=host:port` (non-Anthropic egress, default `127.0.0.1:3128`).

## Run

```sh
python3 decodo_forwarder.py 18080
python3 decodo_forwarder.py --check-tz [--geo]  # exit 0 = consistent
python3 decodo_forwarder.py --sync-tz
```

State (`tz-sync-status.json`, `decodo-session.json`) is written next to
the script; `DECODO_OPS_DIR` / `DECODO_ENV_FILE` override locations.
Run it under systemd with `Restart=always` so timezone sync and region
checks recover automatically after a VM reboot.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

## License

MIT

## Security notes / config contract

- `decodo.env` must be a regular file, mode `0600`, owned by the
  running user; anything else is refused at startup. Missing file or
  missing `DECODO_USER`/`DECODO_PASS` exits cleanly without a traceback.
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
- Residual risks, stated plainly: the Decodo gateway CONNECT uses
  Basic auth over the local egress proxy (keep that egress trusted and
  local), and timezone sync modifies global system state
  (`/etc/localtime`), affecting other apps on the host. Deploy only
  where you are authorized to do both, with a real region and within
  the services' terms.
