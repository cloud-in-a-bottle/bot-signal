# bot-signal (Python server port)

A Python port of bot-signal's **server-side** detection (`src/server.ts` and `src/server/`), plus our own additions on top of it. The browser-side detection (instant and behavioral) isn't ported: it runs in the browser.

The package has two layers:

- **`bot_signal`** (re-exporting `bot_signal.server`, `bot_signal.user_agent`, `bot_signal.automation`): the port. It covers IP list checks (datacenter ranges, AbuseIPDB 30-day IPs, iCloud Private Relay), request header consistency checks, TLS (JA3/JA4) checks, GeoIP timezone and Accept-Language checks, and the weighted signal / score / confidence model. Each module mirrors an upstream file, and its results match upstream's exactly (see [Tests and parity](#tests-and-parity-with-upstream)).
- **`bot_signal.extended`**: our additions, kept out of the mirrored modules so upstream changes stay cheap to port. They add a maintained network type classification (datacenter, VPN, Tor, iCloud Private Relay, residential), header signals for headless browsers, a gentler AbuseIPDB verdict, a GeoIP database download, and Litestar helpers. Each behavior change is an option of `detect_request`, and `ExtendedDetectorOptions.upstream()` turns them all off.

Ported from upstream commit [`a201364`](https://github.com/okasi/bot-signal/commit/a20136484a7ab91e7b6f6f29386e7fc5fe594659) (2026-11-30, npm version 2.0.18), also recorded as `bot_signal.UPSTREAM_COMMIT`. `tests/parity_vectors.json` records the last upstream commit that changed `src/` (`lastSrcCommit`).

Python 3.12+, typed (`mypy --strict`), frozen attrs classes. Dependencies: `attrs`, `maxminddb` (Apache-2.0), `tzdata`; `litestar` optionally.

## Install

From the fork, pinned to a commit:

```sh
uv add "bot-signal[litestar] @ git+https://github.com/cloud-in-a-bottle/bot-signal@<commit>#subdirectory=python"
```

The IP lists come with it (see [IP data](#ip-data)). The GeoIP databases are too big for git; download them when building your image (see [GeoIP](#geoip)):

```sh
python -m bot_signal.extended.geoip_release /app/geoip   # the pinned default release, checked against pinned sha256s
```

## Usage

With Litestar behind Fly.io's proxy:

```python
from pathlib import Path

from litestar import Request, get

from bot_signal import ServerDetectorOptions, preload_ip_lists
from bot_signal.extended.detect import ExtendedDetectorOptions, detect_request
from bot_signal.extended.geoip_release import open_geoip_directory
from bot_signal.extended.litestar import request_extras_from_request, server_client_context_from_request
from bot_signal.extended.network_type import get_network_type_checker

# At startup: parse the lists (a couple of seconds) and open the GeoIP databases.
preload_ip_lists()
get_network_type_checker()
OPTIONS = ExtendedDetectorOptions(
    server=ServerDetectorOptions(geoip_database=open_geoip_directory(Path("/app/geoip")))
)


@get("/")
async def index(request: Request) -> str:
    assessment = detect_request(
        server_client_context_from_request(request), request_extras_from_request(request), OPTIONS
    )
    assessment.network  # NetworkMatch(network_type=NetworkType.DATACENTER, provider="hetzner"), or None
    result = assessment.result
    result.is_legit_client  # suspicion_score < score_threshold (0.5)
    result.suspicion_score  # 1 - prod(1 - weight) over the triggered signals
    result.signals  # every signal: id (eg "datacenter-browser-mismatch"), triggered, weight, confidence
    result.automation  # best-effort attribution: kind (CURL, PYTHON, BROWSER_AUTOMATION, ...), evidence
    result.context  # the enriched context: is_datacenter_ip, datacenter_provider, is_abuse_listed_ip, ip_country, ...
    ...
```

`detect_request` is synchronous: after the lists are loaded it does no I/O and takes microseconds.

- `server_client_context_from_request` reads the client IP from `client_ip_header`, by default `fly-client-ip`, and raises if it's missing. Use a header your proxy always overwrites. Behind Fly.io's proxy, `Fly-Client-IP` is one. `X-Forwarded-For` isn't: it keeps whatever the client sent on its left. `X-Real-IP` and `Forwarded` pass through untouched. Pass `client_ip_header=None` to use the socket peer (no proxy, eg local development).
- `request_extras_from_request` reads the client's HTTP version from the proxy's `Via` entry (`2 fly.io`, `1.1 fly.io`) and the scheme from `X-Forwarded-Proto`, and raises if they're missing. Pass `via_proxy=None, forwarded_proto_header=None` to use the request's own version and scheme.
- Without Litestar, `bot_signal.extended.headers.server_client_context_from_headers(headers, client_ip=...)` builds the context from a header mapping. Matching is case-insensitive, and the first of any duplicates wins. Build `RequestExtras` yourself.
- Beacon-reported fields (`client_user_agent`, `client_language`, `client_languages`, `client_platform`, `client_timezone`) aren't headers: add them with `attr.evolve(context, ...)`.

Upstream's API is also there, unchanged: `bot_signal.detect_server_client_async(context, options)` enriches and scores like upstream's, and `detect_server_client` scores a context you've filled in yourself. `detect_request(context, extras, ExtendedDetectorOptions.upstream(server=options))` gives the same result.

## Our additions

### Options

`ExtendedDetectorOptions`:

| Option | Default | Upstream's behavior (`ExtendedDetectorOptions.upstream()`) |
|---|---|---|
| `server` | `ServerDetectorOptions()` | the same: upstream's options, including `geoip_database` |
| `use_network_types` | on: classify the IP with our lists, and use them for `is_datacenter_ip` / `datacenter-browser-mismatch` | off: upstream's ipcat list |
| `network_type_checker` | None: the bundled lists | (unused) |
| `use_request_signals` | on: add the four signals below | off |
| `abuse_listed_ip_weight` | 0.45 | 0.6 (`UPSTREAM_ABUSE_LISTED_IP_WEIGHT`) |

### Network type

`bot_signal.extended.network_type.get_network_type(ip)` returns a `NetworkMatch(network_type, provider)` for an IPv4 or IPv6 address (None if it isn't one). It checks, in this order:

- `ICLOUD_PRIVATE_RELAY`: from upstream's Apple list. These are real Safari users.
- `TOR`: Tor exits.
- `VPN`: Mullvad and Proton VPN only. Most commercial VPNs run in datacenters and come out as `DATACENTER`.
- `DATACENTER`: cloud, hosting and colocation networks.
- `RESIDENTIAL`: none of the above. That means residential and mobile ISPs, but also businesses, universities, and anything the lists miss.

There's no `MOBILE`. I found no free, redistributable source that tells mobile networks apart. ipverse files carriers like T-Mobile under `isp`, and PeeringDB has no mobile type (and restricts bulk redistribution). IP2Location LITE's usage type covers proxies only, and the other lists are tiny or unmaintained.

With `use_network_types`, `detect_request` sets `is_datacenter_ip` from this classification before upstream's enrichment, which keeps fields that are already set. So upstream's `datacenter-browser-mismatch` signal (weight 0.35) runs on our lists instead of upstream's archived ipcat list, and `datacenter_provider` is ours. The data is in `src/bot_signal/extended/data/network_ranges.csv` (about 77k disjoint ranges, 5MB), built by `scripts/build_network_ranges.py` from:

| Source | License | Used for |
|---|---|---|
| [ipverse/as-metadata](https://github.com/ipverse/as-metadata) (`as.json`) | CC0 1.0 | ASNs whose category is `hosting` |
| [ipverse/as-ip-blocks](https://github.com/ipverse/as-ip-blocks) | CC0 1.0 | those ASNs' announced IPv4 and IPv6 prefixes |
| [rezmoss/cloud-provider-ip-addresses](https://github.com/rezmoss/cloud-provider-ip-addresses) | CC0 1.0 | official ranges of ~60 cloud and hosting providers and crawlers, plus Mullvad (VPN) and Tor exits |
| [lord-alfred/ipranges](https://github.com/lord-alfred/ipranges) | CC0 1.0 | Proton VPN |

ipverse's `hosting` category is a heuristic. Its transit and access-provider ASNs include ISPs with real users (eg Vodafone Spain, regional fibre ISPs). So the script only counts hosting ASNs whose role is `stub`, `content_network` or unknown. It adds an allowlist of big clouds (AWS, Google, Microsoft, OVH, Hetzner, DigitalOcean, Linode, Vultr, M247, Datacamp), and leaves out Cloudflare's and Apple's ASNs (WARP and Private Relay users).

From rezmoss it leaves out Apple's relay, Zscaler (corporate proxies) and Google's general ranges (which include Google One VPN). Where ranges overlap, Tor beats VPN, VPN beats datacenter, and official provider ranges beat ASN-derived ones. I rejected two other sources: X4BNet/lists_vpn has no license file, and ipapi.is's hosting lists are commercial.

`.github/workflows/python-network-ranges.yml` rebuilds the file weekly and commits it to `main` (only that file). Scheduled workflows only run on the default branch, so it starts after this is merged.

### Request signals

Added by `use_request_signals`. Not in upstream. I measured them against headless and headed Playwright Chromium behind Fly's proxy.

| ID | Weight | Confidence | Triggers on |
|---|---|---|---|
| `automation-client-hints-brand` | 0.90 | high | `sec-ch-ua` names a `Headless` brand, eg `"HeadlessChrome";v="156"`. New headless Chromium sends it even when its User-Agent is overridden. Like upstream's `bot-user-agent`, it's a definitive marker, and it sets `automation.kind` to `BROWSER_AUTOMATION` if nothing else did. |
| `missing-client-hints` | 0.55 | medium | A Chromium-family User-Agent (Chrome, Edge, HeadlessChrome) over HTTPS without `sec-ch-ua`, which Chromium 89+ always sends to secure origins: a script claiming to be Chrome. Android WebView (`; wv)`) is exempt, since in-app browsers may omit it. Needs `RequestExtras.is_secure`. A `sec-ch-ua` naming a different major version than the User-Agent is upstream's `client-hints-mismatch` (0.65). |
| `missing-accept-language` | 0.45 | medium | A browser User-Agent without `Accept-Language`. Browsers always send it; headless Chromium doesn't. Below the threshold alone, like upstream's `timezone-mismatch`. |
| `http1-browser` | 0.20 | low | A browser User-Agent over HTTP/1.x at the proxy's edge, where browsers use HTTP/2 when offered (Fly offers it). Corporate proxies and antivirus can downgrade real browsers, so it's weak. Needs `RequestExtras.http_version`. |

A headless Chromium hitting the site triggers `bot-user-agent`, `automation-client-hints-brand` and `missing-accept-language`. A headed Chromium, Firefox or Safari triggers none.

### AbuseIPDB

Upstream weighs `abuse-listed-ip` 0.6, so one listing alone makes `is_legit_client` false. Shared and CGNAT addresses (mobile carriers, some ISPs) get listed for their neighbours' traffic. Our default weight is `abuse_listed_ip_weight=0.45`, below the 0.5 threshold, so a listing only decides together with another signal. The signal stays in the result with the weight used. `abuse_listed_ip_weight=UPSTREAM_ABUSE_LISTED_IP_WEIGHT` restores upstream's.

## Behind Fly.io's proxy

- Client IP: `Fly-Client-IP` (above).
- TLS fingerprint: unavailable. Fly terminates TLS at its edge and forwards no JA3/JA4. Leave `tls_fingerprint` unset and `require_tls_fingerprint` off (its default): then `known-suspicious-tls`, `tls-user-agent-mismatch` and `missing-tls-fingerprint` never trigger. Turning `require_tls_fingerprint` on there would flag every browser.
- `Sec-Fetch-*`, `Sec-CH-UA*`, `Accept-Language` and `User-Agent` pass through intact, so the header checks work. `require_browser_headers` (off by default) is safe to turn on as far as the proxy goes.
- The app always gets HTTP/1.1; the client's version is in `Via` (`2 fly.io`), which `request_extras_from_request` reads. Header order isn't used: neither upstream nor we have header-order signals.
- `crawler_verification_status` must come from infrastructure that verified the crawler (Web Bot Auth, reverse DNS, published ranges); Fly doesn't provide one.

## IP data

Upstream's lists are its own `data/*.csv` (at the repo root), which upstream refreshes weekly: `datacenter_ip_ranges.csv` (client9/ipcat, archived since 2023), `abuse_ip_db_30d_ips.csv` (AbuseIPDB via borestad/blocklist-abuseipdb), and `icloud_private_relay_ip_ranges.csv` (Apple). The port reads them without copying:

- In a checkout (development, tests, editable installs), `get_default_ip_data_dir()` walks up from the package to the repo's `data/`.
- When building a wheel, hatchling copies `../data` into the package as `bot_signal/data/` (`[tool.hatch.build.targets.wheel.force-include]` in `pyproject.toml`), and the same lookup finds it there.
  - A wheel carries the data as of the commit it was built from. To pick up new data, sync the fork and bump the pinned commit.
  - The wheel must be built straight from a full checkout (`uv build --wheel`; git installs do this). An sdist of `python/` doesn't include `../data`, so building a wheel from it (eg plain `uv build`) fails.
- `ServerDetectorOptions(data_dir=...)` points at another directory with the same three files.

Our network ranges are package data (`bot_signal/extended/data/`), so they're in every install.

Loading upstream's lists parses ~455k rows (about 1s, ~55MB), and ours ~77k (about 1s); lookups are binary searches (a few µs). A missing data file, or lists that are all empty, raise instead of matching nothing.

## GeoIP

Upstream bundles `doc999tor-fast-geoip`, an npm package with MaxMind's GeoLite2 City data (~160MB, IPv4 only). The port reads MaxMind-format (`.mmdb`) City databases with `maxminddb`, and the fork publishes them:

- `.github/workflows/python-geoip-release.yml` runs weekly. It downloads [sapics/ip-location-db](https://github.com/sapics/ip-location-db)'s current `geolite2-city-ipv4.mmdb` (~27MB) and `geolite2-city-ipv6.mmdb` (~17MB), and checks them (`scripts/build_geoip_release.py`): they must be built in the last 3 weeks, be big enough, and look up well-known addresses to the right country with a timezone. It then publishes them, with `SHA256SUMS` and `ATTRIBUTION.txt`, as a release `geoip-YYYY-MM-DD` on the fork (not marked latest).
- `python -m bot_signal.extended.geoip_release DESTINATION [--tag TAG]` (or `download_geoip_release`) downloads a release's databases and verifies their sha256. The default release, `DEFAULT_GEOIP_RELEASE` (currently [`geoip-2026-12-01`](https://github.com/cloud-in-a-bottle/bot-signal/releases/tag/geoip-2026-12-01)), is checked against hashes pinned in the package. Another tag is checked against that release's `SHA256SUMS`, which only guards against corruption; pass `expected_sha256` for more. To move the default, update `DEFAULT_GEOIP_RELEASE` and `DEFAULT_GEOIP_SHA256` from the new release's `SHA256SUMS`.
- `open_geoip_directory(DESTINATION)` opens them as a `GeoIpDatabase` for `ServerDetectorOptions(geoip_database=...)`.

Without `geoip_database`, there's no GeoIP lookup (upstream's `lookupGeo: false`), so `timezone-mismatch` and `accept-language-geo-mismatch` only trigger if you set `ip_timezone` / `ip_country` yourself.

The data is GeoLite2, the same as upstream's, licensed [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) and subject to MaxMind's [GeoLite2 EULA](https://www.maxmind.com/en/geolite2/eula). Attribution is required wherever the data is used or shown: "This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com". DB-IP's free City Lite would avoid the EULA, but has no timezones.

Why releases on the fork rather than downloading from sapics at build time: sapics only publishes `latest`, so a build couldn't pin or verify what it gets. sapics' npm packages (`@ip-location-db/geolite2-city-mmdb`) are versioned and immutable too, and would work without a workflow, but they'd add an npm download to a Python build. `GeoIpDatabase` also reads MaxMind's own `GeoLite2-City.mmdb` (needs a free account and license key) and raises on a record layout it doesn't recognize. Unlike upstream's, it looks up IPv6 addresses too.

## Browser bundle

For the client-side beacon, apps can download upstream's browser bundle (`dist/browser.global.js`: the IIFE build that defines the `BotSignal` global) instead of vendoring it:

- `.github/workflows/python-browser-release.yml` builds it from the fork's TypeScript (`npm ci`, `npm run build`). It publishes `browser.global.js`, `SHA256SUMS` and upstream's MIT `LICENSE` as a release tagged `browser-<upstream version>-<fork commit>`.
  - It runs on manual dispatch, and on pushes to `main` that change `package.json` when that version has no release yet, ie when a sync brings in a new upstream version.
- `python -m bot_signal.extended.browser_release DESTINATION_FILE [--tag TAG] [--sha256 HEX]` (or `download_browser_bundle`) downloads it and verifies its sha256.
  - The default release is checked against the hash pinned in the package. Another tag is checked against `--sha256`, else against that release's `SHA256SUMS` (which only guards against corruption).
- The pinned default is `DEFAULT_BROWSER_RELEASE` = [`browser-2.0.18-a201364`](https://github.com/cloud-in-a-bottle/bot-signal/releases/tag/browser-2.0.18-a201364), with `DEFAULT_BROWSER_SHA256`. It was built from upstream's 2.0.18 commit and is byte-identical to npm's `bot-signal@2.0.18` `dist/browser.global.js`.
- `DEFAULT_BROWSER_UPSTREAM_VERSION` (`"2.0.18"`) is the upstream version it was built from; the bundle reports its own as `BotSignal.VERSION`.
- To move the default after a new release, update the three constants from its tag and `SHA256SUMS`.

## Browser check specs

`bot_signal.extended.client_checks` describes what the browser bundle reports, for a server that parses a beacon's results:

- `INSTANT_CHECKS`, `INSTANT_ASYNC_CHECKS` and `BEHAVIORAL_CHECKS`: tuples of `ClientCheckSpec(id, layer, weight, confidence, description)`.
  - `layer` is a `ClientCheckLayer`: `INSTANT` for `detectInstantClient`'s checks, `INSTANT_ASYNC` for the ones only `detectInstantClientAsync` adds, and `BEHAVIORAL` for `createBehavioralClientDetector`'s.
  - `confidence` is the server's `ConfidenceLevel`.
  - `CLIENT_CHECKS` lists them all and `CLIENT_CHECKS_BY_ID` maps id to spec; ids are upstream's, eg `isWebDriver`, `synthetic-events`.
- `BEHAVIORAL_SAMPLE_COUNT_NAMES`: the fields of a behavioral result's `sampleCounts` (`mouseMoves`, ..., `syntheticEvents`).
- `CLIENT_CHECKS_UPSTREAM_VERSION`: the upstream version they were generated from. A test checks it equals `browser_release.DEFAULT_BROWSER_UPSTREAM_VERSION`, the pinned bundle's.
- Ours: `AUTOMATION_ONLY_CHECKS`, the checks only an automated browser triggers.
  - Instant: `isWebDriver`, `isPlaywright`, `isPuppeteer`, `isChromeDriver`, `isSelenium`, `isPhantomJS`, `isNightmare`, `isDomAutomation`, `isHeadless`, `isSuspiciousWebDriverDescriptor`, `isErrorStackAutomation`.
  - Async: `isWebDriverInWorker`.
  - These detect frameworks' own artifacts. Checks that privacy extensions, in-app browsers, UA switchers, VMs or open DevTools also trip are left out, even when upstream weighs them highly (eg `isNativeFunctionTampered` 0.8, `isIframeInconsistent` 0.8, `isEngineInconsistent` 0.8, `isAutomationArtifacts`, `isCdpDetected`).
- Ours: `SYNTHETIC_EVENTS_CHECK` (`synthetic-events`), untrusted pointer or keyboard events. It's kept apart from the above because a page's own scripts and extensions (eg password managers) dispatch events too.

`client_checks_generated.py` is generated, not written by hand. `scripts/dump_client_checks.mjs` loads the built bundle (`dist/browser.global.js`) in Node and calls its real functions:

- `buildInstantSignals`, through a proxy that records which checks it reads, in order.
- each async check on its own, to read its spec.
- `buildBehavioralSignals` and `analyzeBehavioralSamples`.

`scripts/generate_client_checks.py` renders the result as Python. CI rebuilds the bundle, regenerates the file and fails on any diff. To regenerate, from the repo root:

```sh
npm ci --ignore-scripts && npm run build
(cd python && uv run python scripts/generate_client_checks.py ../dist/browser.global.js)
```

There are no types for the results the browser functions return: an instant or behavioral signal is a spec plus `triggered` and `score`, so they'd duplicate `ClientCheckSpec`.

## Differences from upstream (in the port)

Names are upstream's in snake_case: `detectServerClientAsync` is `detect_server_client_async`, `isMissingBrowserHeaders` is `is_missing_browser_headers`, and `ServerClientContext` fields follow suit (`secChUa` is `sec_ch_ua`). Signal ids are upstream's strings. Enums' values are their names (`UserAgentFamily.CHROME_HEADLESS` is upstream's `"chrome-headless"`), but human-readable evidence keeps upstream's spelling (`"User-Agent claims chrome-headless"`). Lists are tuples.

Deliberate differences:

- GeoIP: a caller-supplied database instead of a bundled one (above). `lookup_client_ip_geo` returns None for an invalid or unknown IP like upstream's, but doesn't swallow other errors.
- Missing IP data raises; upstream warns once and matches nothing. `get_default_ip_data_dir` raises when it finds no data; upstream falls back to a guessed path.
- `KNOWN_SUSPICIOUS_TLS_FINGERPRINTS` is a tuple (empty, like upstream's) rather than a mutable array. Pass your own via `suspicious_tls_fingerprints` / `suspicious_tls_fingerprint_entries`.
- `is_accept_language_geo_mismatch` reads each tag's region subtag with a small parser of Unicode BCP 47 locale identifiers (`intl_locale.py`), where upstream uses `new Intl.Locale(tag).region`. It accepts and rejects the same tags, but doesn't canonicalize deprecated aliases the way Intl.Locale does: `de-DD` gives `DD` (Intl.Locale: `DE`), and `cnr` gives no region (Intl.Locale: `sr-ME`). These don't occur in browsers' Accept-Language.
- Timezone offsets come from `zoneinfo` (the system's tz database, else the `tzdata` package), where upstream uses `Intl.DateTimeFormat` (Node's ICU). Zone names are case-sensitive here (Intl accepts `america/new_york`). The two tz databases can also be different releases, which matters for zones whose rules change often (eg `Africa/Casablanca`).
- JavaScript semantics that differ from Python's are reproduced where inputs could hit them: `trim()` and regex `\s` whitespace (`js_compat.py`), `$` matching only at the end (Python's `\Z`), ASCII-only `\d` and `\b`, and `Number()` parsing of CIDR prefixes.

## Layout

The port's modules each mirror an upstream file, and note which:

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

Ours, in `bot_signal/extended/`: `detect.py` (`detect_request` and its options), `network_type.py` (+ `data/network_ranges.csv`), `request_signals.py`, `geoip_release.py`, `browser_release.py`, `release_assets.py`, `client_checks.py` (+ `client_check_types.py`, generated `client_checks_generated.py`), `headers.py`, `litestar.py`. Scripts: `scripts/build_network_ranges.py`, `scripts/build_geoip_release.py`, `scripts/generate_parity_vectors.ts`, `scripts/dump_client_checks.mjs` + `scripts/generate_client_checks.py`.

## Tests and parity with upstream

```sh
cd python
uv sync
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest
```

`tests/parity_vectors.json` holds ~1400 input/output pairs produced by running upstream's TypeScript (`scripts/generate_parity_vectors.ts`). They cover:

- user agents, header combinations, Accept-Language parsing and locale tags
- IP parsing, and IP list matching against fixture CSVs
- TLS matching and timezone offsets
- full `detectServerClient` / `detectServerClientAsync` results

`tests/test_parity_vectors.py` checks that the port gives the same outputs, scores included, exactly. It also checks that `detect_request` in upstream mode (`ExtendedDetectorOptions.upstream()`) gives the same results as upstream for every detection vector. To regenerate the vectors (Node 22+), from the repo root:

```sh
npm ci --ignore-scripts
npx tsx python/scripts/generate_parity_vectors.ts
```

`tests/test_bundled_data.py` loads the real data: it checks upstream's counts against `data/manifest.json`, and our network ranges against a few known addresses.

## Workflows

The fork runs:

- upstream's `ci.yml`, and Dependabot.
- `python-server.yml`: on changes to `python/`, `data/` or `src/`. It runs the checks above and a wheel build. A second job regenerates the vectors and the client check specs and fails if they changed, ie if upstream's code changed in a way the port hasn't been checked against.
- `python-network-ranges.yml` (weekly, commits our network ranges to `main`).
- `python-geoip-release.yml` (weekly, publishes a GeoIP release).
- `python-browser-release.yml`: on a new upstream version or by hand, publishes a browser bundle release.

The fork deletes upstream's `publish.yml` (npm release on every push to `main`: it would push version commits and tags to the fork's `main`), `pages.yml` and `update-ip-data.yml` (we get upstream's data by syncing). GitHub can't disable a workflow that has never run, so deleting them was the only option.

## Syncing with upstream

```sh
git remote add upstream https://github.com/okasi/bot-signal  # once
git fetch upstream
git checkout -b sync-upstream origin/main
git merge upstream/main
```

- Keep `.github/workflows/publish.yml`, `pages.yml` and `update-ip-data.yml` deleted. If upstream changed them, the merge stops with a modify/delete conflict: `git rm` them.
- Data-only changes (the weekly `chore: weekly IP blocklist update` commits) need nothing else: the port reads the new CSVs.
- Then see what changed on the server side: `git diff <previous upstream commit> upstream/main -- src/server src/server.ts src/userAgent.ts src/automation.ts test/server.test.ts test/geoip.test.ts`. Port it into the matching module (see [Layout](#layout)), and new or changed tests into `tests/test_server.py` / `tests/test_geoip.py`. `bot_signal/extended/` only uses the port's public functions, so it rarely needs changes. If upstream adds or renames signals, check `detect.py` (it reweights `abuse-listed-ip` by id).
- Regenerate the parity vectors and the client check specs; if the vector generator doesn't cover new functions or inputs, extend it. Review `AUTOMATION_ONLY_CHECKS` against any new browser checks. Run the checks.
- Update `UPSTREAM_COMMIT` in `src/bot_signal/__init__.py` and the commit at the top of this README.
