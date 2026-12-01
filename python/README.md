# bot-signal (Python server port)

A Python port of bot-signal's **server-side** detection (`src/server.ts` and `src/server/`): IP list checks (datacenter ranges, AbuseIPDB 30-day IPs, iCloud Private Relay), request header consistency checks, TLS (JA3/JA4) checks, GeoIP timezone and Accept-Language checks, and the weighted signal / score / confidence model. The browser-side detection (instant and behavioral) isn't ported: it runs in the browser.

Ported from upstream commit [`a201364`](https://github.com/okasi/bot-signal/commit/a20136484a7ab91e7b6f6f29386e7fc5fe594659) (2026-11-30, npm version 2.0.18), also recorded as `bot_signal.UPSTREAM_COMMIT`. `tests/parity_vectors.json` records the last upstream commit that changed `src/` (`lastSrcCommit`).

Python 3.12+, typed (`mypy --strict`), frozen attrs classes. Dependencies: `attrs`, `maxminddb` (Apache-2.0), `tzdata`; `litestar` optionally.

## Install

From the fork, pinned to a commit:

```sh
uv add "bot-signal @ git+https://github.com/cloud-in-a-bottle/bot-signal@<commit>#subdirectory=python"
# with the Litestar helper:
uv add "bot-signal[litestar] @ git+https://github.com/cloud-in-a-bottle/bot-signal@<commit>#subdirectory=python"
```

The IP lists come with it (see [IP data](#ip-data)). The GeoIP database doesn't: see [GeoIP](#geoip).

## Usage

```python
from bot_signal import ServerClientContext, ServerDetectorOptions, detect_server_client_async, preload_ip_lists

preload_ip_lists()  # at startup: parses the IP lists (~1s), so the first request doesn't

result = await detect_server_client_async(
    ServerClientContext(
        client_ip="203.0.113.9",
        user_agent="Mozilla/5.0 ...",
        accept_language="en-US,en;q=0.9",
        client_timezone="Europe/Berlin",  # from a client beacon, if you have one
    ),
    ServerDetectorOptions(),
)
result.is_legit_client  # suspicion_score < score_threshold (0.5)
result.suspicion_score  # 1 - prod(1 - weight) over the triggered signals
result.signals  # every signal: id (upstream's, eg "datacenter-browser-mismatch"), triggered, weight, confidence
result.automation  # best-effort attribution: kind (CURL, PYTHON, BROWSER_AUTOMATION, ...), evidence
result.context  # the enriched context: is_datacenter_ip, datacenter_provider, is_abuse_listed_ip, ip_country, ...
```

`detect_server_client` scores a context you've filled in yourself (no IP list or GeoIP lookups); `detect_server_client_async` first fills it from `client_ip` (`enrich_server_context`). The async one is async only to mirror upstream's API: after `preload_ip_lists`, it does no I/O and takes microseconds.

From a plain header mapping (names matched case-insensitively):

```python
from bot_signal import server_client_context_from_headers

context = server_client_context_from_headers(headers, client_ip=trusted_client_ip, client_timezone=None)
```

Beacon-reported fields (`client_user_agent`, `client_language`, `client_languages`, `client_platform`) aren't headers; add them with `attr.evolve(context, ...)`.

### Litestar

```python
from litestar import Request, get

from bot_signal import detect_server_client_async
from bot_signal.server.litestar import server_client_context_from_request


@get("/")
async def index(request: Request) -> str:
    result = await detect_server_client_async(server_client_context_from_request(request))
    ...
```

`server_client_context_from_request` reads the client IP from `client_ip_header`, by default `fly-client-ip`, and raises if it's missing. Use a header your proxy always overwrites: behind Fly.io's proxy, `Fly-Client-IP` is; `X-Forwarded-For` keeps whatever the client sent on its left, and `X-Real-IP` and `Forwarded` pass through untouched. Pass `client_ip_header=None` to use the socket peer (no proxy, eg local development).

### Behind Fly.io's proxy

- Client IP: `Fly-Client-IP` (above).
- TLS fingerprint: unavailable. Fly terminates TLS at its edge and forwards no JA3/JA4. Leave `tls_fingerprint` unset and `require_tls_fingerprint` off (its default): then `known-suspicious-tls`, `tls-user-agent-mismatch` and `missing-tls-fingerprint` never trigger. Turning `require_tls_fingerprint` on there would flag every browser.
- `Sec-Fetch-*`, `Sec-CH-UA*`, `Accept-Language` and `User-Agent` pass through intact, so the header checks work. `require_browser_headers` (off by default) is safe to turn on as far as the proxy goes.
- `crawler_verification_status` must come from infrastructure that verified the crawler (Web Bot Auth, reverse DNS, published ranges); Fly doesn't provide one.
- Upstream has no header-order or HTTP-version signals, so neither Fly's header reordering nor its HTTP/1.1 to the app (the client's protocol survives in `Via`, eg `2 fly.io`) affects the port.

## IP data

The lists are upstream's own `data/*.csv` (at the repo root), which upstream refreshes weekly (`.github/workflows/update-ip-data.yml`): `datacenter_ip_ranges.csv` (client9/ipcat), `abuse_ip_db_30d_ips.csv` (AbuseIPDB via borestad/blocklist-abuseipdb), `icloud_private_relay_ip_ranges.csv` (Apple). The port doesn't copy them:

- In a checkout (development, tests, editable installs), `get_default_ip_data_dir()` walks up from the package to the repo's `data/`.
- When building a wheel, hatchling copies `../data` into the package as `bot_signal/data/` (`[tool.hatch.build.targets.wheel.force-include]` in `pyproject.toml`), and the same lookup finds it there. So a wheel carries the data as of the commit it was built from: to pick up new data, sync the fork and bump the pinned commit. The wheel must be built straight from a full checkout (`uv build --wheel`; git installs do this): an sdist of `python/` doesn't include `../data`, so building a wheel from it (eg plain `uv build`) fails.
- `ServerDetectorOptions(data_dir=...)` points at another directory with the same three files.

Loading parses ~455k rows once (about 1s, ~55MB); lookups are binary searches (a few µs). A missing data file, or lists that are all empty, raise instead of matching nothing.

## GeoIP

Upstream bundles `doc999tor-fast-geoip`, an npm package with MaxMind's GeoLite2 City data (~160MB, IPv4 only). Python has no equivalent package that bundles the data, so the port reads a MaxMind-format (`.mmdb`) City database that you supply, with `maxminddb`:

```python
from pathlib import Path

from bot_signal import GeoIpDatabase, ServerDetectorOptions

geoip = GeoIpDatabase.open([Path("geolite2-city-ipv4.mmdb"), Path("geolite2-city-ipv6.mmdb")])
options = ServerDetectorOptions(geoip_database=geoip)
```

Without `geoip_database`, there's no GeoIP lookup (upstream's `lookupGeo: false`), so `timezone-mismatch` and `accept-language-geo-mismatch` only trigger if you set `ip_timezone` / `ip_country` yourself.

Databases that work (they need a timezone per network, which rules out DB-IP's free City Lite):

- [sapics/ip-location-db](https://github.com/sapics/ip-location-db)'s `geolite2-city-ipv4.mmdb` (~27MB) and `geolite2-city-ipv6.mmdb`: GeoLite2 City repackaged, no account needed, updated twice a week. `https://github.com/sapics/ip-location-db/releases/download/latest/geolite2-city-ipv4.mmdb`.
- MaxMind's own `GeoLite2-City.mmdb` (~60MB, IPv4 and IPv6 in one file), which needs a free MaxMind account and license key (eg via `geoipupdate`).

Both are GeoLite2 data, the same as upstream's, under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) and MaxMind's GeoLite2 EULA (attribution required). `GeoIpDatabase` reads either layout, and raises on a record layout it doesn't recognize. Unlike upstream's, it also looks up IPv6 addresses when the database has them.

## Differences from upstream

Names are upstream's in snake_case (`detectServerClientAsync` is `detect_server_client_async`, `isMissingBrowserHeaders` is `is_missing_browser_headers`); `ServerClientContext` fields likewise (`secChUa` is `sec_ch_ua`). Signal ids are upstream's strings. Enums' values are their names (`UserAgentFamily.CHROME_HEADLESS`, upstream's `"chrome-headless"`); human-readable evidence keeps upstream's spelling (`"User-Agent claims chrome-headless"`). Lists are tuples.

Deliberate differences:

- GeoIP: a caller-supplied database instead of a bundled one (above). `lookup_client_ip_geo` returns None for an invalid or unknown IP like upstream's, but doesn't swallow other errors.
- Missing IP data raises (upstream warns once and matches nothing). `get_default_ip_data_dir` raises when it finds no data (upstream falls back to a guessed path).
- `KNOWN_SUSPICIOUS_TLS_FINGERPRINTS` is an (empty, like upstream's) tuple rather than a mutable array; pass your own via `suspicious_tls_fingerprints` / `suspicious_tls_fingerprint_entries`.
- `is_accept_language_geo_mismatch` reads the region subtag of each language tag with a small parser of Unicode BCP 47 locale identifiers (`intl_locale.py`), where upstream uses `new Intl.Locale(tag).region`. It accepts and rejects the same tags, but doesn't canonicalize deprecated aliases the way Intl.Locale does: `de-DD` gives `DD` (Intl.Locale: `DE`), and `cnr` gives no region (Intl.Locale: `sr-ME`). These don't occur in browsers' Accept-Language.
- Timezone offsets come from `zoneinfo` (the system's tz database, else the `tzdata` package), where upstream uses `Intl.DateTimeFormat` (Node's ICU). Zone names are case-sensitive here (Intl accepts `america/new_york`), and the two tz databases can be different releases, which matters for zones whose rules change often (eg `Africa/Casablanca`).
- JavaScript semantics that differ from Python's are reproduced where inputs could hit them: `trim()` and regex `\s` whitespace (`js_compat.py`), `$` matching only at the end (Python's `\Z`), ASCII-only `\d` and `\b`, `Number()` parsing of CIDR prefixes.
- Python-only additions: `server_client_context_from_headers`, `bot_signal.server.litestar`.

## Layout

Each module mirrors an upstream file, and notes which:

| Python | Upstream |
|---|---|
| `bot_signal/__init__.py` (public API) | `src/server.ts`, `src/server/index.ts` |
| `bot_signal/server/types.py`, `confidence.py` | `src/server/types.ts` (plus `EnrichedServerContext` from `enrich.ts`) |
| `bot_signal/server/analysis.py` | `src/server/analysis.ts` |
| `bot_signal/server/scoring.py` | `src/server/scoring.ts` |
| `bot_signal/server/enrich.py` | `src/server/enrich.ts` |
| `bot_signal/server/ip_lists.py` | `src/server/ipLists.ts` |
| `bot_signal/server/geoip.py` | `src/server/geoip.ts` |
| `bot_signal/server/timezone.py`, `intl_locale.py` | `src/server/timezone.ts` |
| `bot_signal/server/tls.py` | `src/server/tls.ts` |
| `bot_signal/user_agent.py` | `src/userAgent.ts` |
| `bot_signal/automation.py` | `src/automation.ts` |
| `tests/test_server.py` | `test/server.test.ts` (test for test, same inputs and expectations) |
| `tests/test_geoip.py` | `test/geoip.test.ts` (with small generated databases instead of mocks) |

## Tests and parity with upstream

```sh
cd python
uv sync
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest
```

`tests/parity_vectors.json` holds ~1400 input/output pairs produced by running upstream's TypeScript (`scripts/generate_parity_vectors.ts`): user agents, header combinations, Accept-Language parsing, locale tags, IP parsing, IP list matching against fixture CSVs, TLS matching, timezone offsets, and full `detectServerClient` / `detectServerClientAsync` results. `tests/test_parity_vectors.py` checks the port gives the same outputs, scores included, exactly. To regenerate them (Node 22+), from the repo root:

```sh
npm ci --ignore-scripts
npx tsx python/scripts/generate_parity_vectors.ts
```

`tests/test_bundled_data.py` loads the real `data/*.csv` and checks the counts against upstream's `data/manifest.json`.

CI (`.github/workflows/python-server.yml`) runs on changes to `python/`, `data/` or `src/`: the checks above, a wheel build, and a job that regenerates the vectors and fails if they changed, ie if upstream's code changed in a way the port hasn't been checked against.

## Syncing with upstream

```sh
git remote add upstream https://github.com/okasi/bot-signal  # once
git fetch upstream
git checkout -b sync-upstream origin/main
git merge upstream/main
```

- Data-only changes (the weekly `chore: weekly IP blocklist update` commits) need nothing else: the port reads the new CSVs.
- Then see what changed on the server side: `git diff <previous upstream commit> upstream/main -- src/server src/server.ts src/userAgent.ts src/automation.ts test/server.test.ts test/geoip.test.ts`. Port it into the matching module (see [Layout](#layout)), and new or changed tests into `tests/test_server.py` / `tests/test_geoip.py`.
- Regenerate the parity vectors; if the generator doesn't cover new functions or inputs, extend it. Run the checks.
- Update `UPSTREAM_COMMIT` in `src/bot_signal/__init__.py` and the commit at the top of this README.

Upstream's other workflows (npm publish on push to `main`, Pages, weekly data update) are upstream's; the fork doesn't need them to run.
