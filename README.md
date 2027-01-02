<div align="center">

<img src="https://www.cerberauth.com/logos/cache-detective.png" height="150" alt="cache-detective logo">

# cache-detective

**A CLI that analyzes live URLs for HTTP cacheability, live cache state, CDN behavior, and cache-related security issues.**

[![Join Discord](https://img.shields.io/discord/1242773130137833493?label=Discord&style=for-the-badge)](https://www.cerberauth.com/community)
[![Build](https://img.shields.io/github/actions/workflow/status/cerberauth/cache-detective/ci.yml?branch=main&label=build&style=for-the-badge)](https://github.com/cerberauth/cache-detective/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/cerberauth/cache-detective?sort=semver&style=for-the-badge)](https://github.com/cerberauth/cache-detective/releases)
[![Coverage](https://img.shields.io/codecov/c/gh/cerberauth/cache-detective?style=for-the-badge)](https://codecov.io/gh/cerberauth/cache-detective)
[![GoDoc](https://img.shields.io/badge/godoc-reference-5272B4.svg?style=for-the-badge)](https://godoc.org/github.com/cerberauth/cache-detective)
[![Stars](https://img.shields.io/github/stars/cerberauth/cache-detective?style=for-the-badge)](https://github.com/cerberauth/cache-detective)
[![License](https://img.shields.io/github/license/cerberauth/cache-detective?style=for-the-badge)](https://github.com/cerberauth/cache-detective/blob/main/LICENSE)

</div>

---

`cache-detective` analyzes already-deployed, live applications/URLs to determine:

- Whether a response **is cacheable** per HTTP semantics (RFC 9111) and CDN-specific behavior
- Whether a response **is actually being cached** (live HIT/MISS/STALE state)
- How the fronting CDN/reverse proxy **behaves** with respect to cache keys, `Vary` handling, and cache-related security issues (poisoning / deception surface)

> **Disclaimer:** The `--aggressive` cache poisoning / cache deception probes are intended for authorised security testing, penetration testing, and educational purposes only. Never test systems you do not own or have explicit written permission to test.

---

## Features

| Feature | Flag |
|---------|:---:|
| Single-URL, list-file, sitemap, `.har`, or same-origin crawl input | ✓ |
| Cache-Control/Expires/Pragma/Vary parsing (RFC 9111) | ✓ |
| Authenticated-but-cacheable misconfiguration detection (RFC 9111 §3.5), severity escalation on PII/token/`Set-Cookie` exposure | ✓ |
| Cacheable `Set-Cookie` responses (session / CSRF material a shared cache would replay) | ✓ |
| Credentials missing from the cache key (credential-less request served the authenticated response) | ✓ |
| Live HIT/MISS/STALE/EXPIRED/BYPASS state detection | ✓ |
| Cache-based information disclosure sweep (live-HIT responses carrying session markers; PII/token-bearing JSON missing OWASP WSTG-ATHN-06's no-store/no-cache guidance) | ✓ |
| CDN/reverse-proxy fingerprinting (CNAME + Server/Via) | ✓ |
| Declared vs. observed cache-key (`Vary`) analysis | ✓ |
| Wordlist-driven unkeyed-input mining (headers, cookies, query parameters), custom wordlist support | `--aggressive` |
| Unkeyed-input exploitation impact (reflected XSS, open redirect, DOM-based poisoning, script-import hijack via host-controlling headers) | `--aggressive` |
| Cache deception (path confusion / static-extension / delimiter) probing | `--aggressive` |
| Delimiter & path-normalization discrepancy mapping (origin-only and cache-only delimiters, dot-segment traversal, cache-side normalization order) | `--aggressive` |
| Delimiter-based cache deception (confirmed origin-only delimiters + static-looking suffix, encoded and unencoded forms) | `--aggressive` |
| Web cache entanglement (fat GET request bodies, `;`-cloaked query parameters) | `--aggressive` |
| Static-directory path-traversal cache deception (plain, encoded, and nested-encoded `../`) | `--aggressive` |
| Cache-key path collision (cache normalizes `../` before keying, origin routes the raw path) | `--aggressive` |
| Cache-key explosion (unbounded distinct cache entries per query value) | `--aggressive` |
| URL-parser discrepancy poisoning (dot-segment key normalization, encoded-backslash spelling, origin/cache-only-delimiter composites — "cache what/where") | `--aggressive` |
| Error-response caching probing | `--aggressive` |
| Response splitting probing | `--aggressive` |
| Cache-Poisoned Denial of Service (CPDoS: header oversize, method override, meta-character) probing | `--aggressive` |
| (Optional) Request smuggling / desync probing (CL.TE/TE.CL/TE.TE timing, HTTP/2-downgrade and client-side-desync preconditions) | `--aggressive --enable-smuggling` |
| Conditional-request (304) validation, flapping `ETag` detection, redirect caching | ✓ |
| stale-while-revalidate behavior confirmation (RFC 5861) | ✓ |
| stale-if-error behavior confirmation (RFC 5861) | `--aggressive` |
| JSON output + drift detection between two scans (`diff`), with a severity threshold for CI (`--fail-on`) | ✓ |
| Header-assertion gates for CI (`assert`): e.g. static assets `immutable`, login pages `no-store` | ✓ |
| Per-finding remediation guidance (add the input to the cache key, strip it at the edge, `no-store, private`, fix `Vary`, disable fat GET, align cache/origin URL parsing) in every report format except SARIF | ✓ |

---

## Supported CDNs & servers

Live cache-state detection ([§2](#architecture)) and CDN fingerprinting ([§3](#architecture)) read from one extensible signature table, [`cache/cdn/registry.go`](./cache/cdn/registry.go). Each entry knows the header that carries that CDN's own HIT/MISS verdict, and what to match against `Server`/`Via`/CNAME to identify it:

| CDN / server | Cache-status header | Server/Via fingerprint | CNAME apex |
|---|---|---|---|
| Cloudflare | `CF-Cache-Status` | `cloudflare` | `cloudflare.net` |
| Fastly | `X-Cache` | `fastly` (Server), `varnish` (Via) | `fastly.net`, `fastlylb.net` |
| Akamai | `X-Cache` | `akamaighost` | `akamaiedge.net`, `akamaitechnologies.com`, `akamai.net` |
| Amazon CloudFront | `X-Cache` | `cloudfront` (Via) | `cloudfront.net` |
| Varnish | `X-Cache` | `varnish` (Via) | — |
| Vercel | `X-Vercel-Cache` | `vercel` | `vercel-dns.com`, `vercel.app` |
| Netlify | `X-Nf-Request-Id` (presence only — Netlify emits no HIT/MISS verdict, see fallback below) | `netlify` | `netlify.app`, `netlifyglobalcdn.com` |
| Pantheon | `X-Cache` | `pantheon` | `pantheonsite.io` |
| Google Cloud CDN | — (no client-visible verdict; see fallback below) | `google frontend` (Server), `google` (Via) | — |
| Azure Front Door | `X-Cache` | — | `azurefd.net`, `azureedge.net` |
| Nginx (`proxy_cache`) | `X-Cache-Status` | `nginx` | — |
| KeyCDN | `X-Cache` | `keycdn-engine` | `kxcdn.com` |
| Bunny CDN | `CDN-Cache` | `bunnycdn` | `b-cdn.net` |

Several entries share `X-Cache` with different value vocabularies (e.g. Fastly's `hit`/`miss`/`pass` vs. Akamai's `TCP_HIT`/`TCP_MISS`/...) — `Detect` disambiguates by fingerprinting the CDN from `Server`/`Via` (or CNAME) *first*, then reads that CDN's own header, rather than guessing from the header value alone.

Each entry also documents, as data rather than code: **known static-asset extensions** it caches by default (fed into the cache-deception check's, see [Features](#features), path-confusion probes), a **cache-key normalization note** (query-string/delimiter handling relative to `Vary`), and **known disclosed quirks/CVEs** (e.g. the [CPDoS](https://cpdos.org/) 2019 cross-CDN disclosure, Cloudflare's default error-response TTL, the 2026 Pingora smuggling/cache-poisoning CVEs).

### Fallback for everything else

A server or CDN not in the table above isn't a dead end — cache-detective falls back through three layers, from most to least specific, and every check that reports a state records which layer produced it:

1. **Generic header conventions** — an unrecognized `Server-Timing: cdn-cache; desc=HIT` header (a convention several CDNs are converging on), or a bare `X-Cache: HIT`/`MISS` from a reverse proxy that isn't in the registry.
2. **Timing/Age heuristic** ([§2](#architecture), `cache/checks/livestate`) — when no header gives an explicit verdict at all: a non-decreasing `Age` header across the `--requests` samples, or a repeat request answered meaningfully faster than the first, both suggest *something* is caching the response, even anonymously. This is flagged as a best-effort inference (`TimingHeuristic`/"no explicit cache-status header" in the report), never presented as equivalent to a header-based verdict.
3. **No signal** — if none of the above apply, the resource is reported as `UNKNOWN` rather than guessed.

**Missing your CDN or server?** [Open an issue](https://github.com/cerberauth/cache-detective/issues/new) with the `Server`/`Via`/cache-status headers and CNAME chain it emits — adding a new entry to `Registry` is a data change, not a code change, so most requests are a small PR.

---

## Installation

### Using `go install`:

```sh
go install github.com/cerberauth/cache-detective@latest
```

Requires Go 1.24 or later.

### Using Homebrew:

```sh
brew install cerberauth/tap/cache-detective
```

### Using Docker:

```sh
docker run --rm ghcr.io/cerberauth/cache-detective scan --url https://example.com/
```

See [Docker](#docker) below for volume mounts, Compose, and CI usage.

### From source:

```sh
git clone https://github.com/cerberauth/cache-detective.git
cd cache-detective
go build -o cache-detective .
```

Verify the installation:

```sh
cache-detective --version
```

---

## Docker

Images are published on every release. The entrypoint is the `cache-detective` binary, so any CLI command works after the image name:

```sh
docker run --rm ghcr.io/cerberauth/cache-detective scan --url https://example.com/
```

Also available at `cerberauth/cache-detective` on Docker Hub.

Commands that read a local file (`--list`, `--har`) need that file inside the container. Mount the containing directory as a volume and reference the in-container path:

```sh
docker run --rm -v "$(pwd)":/data ghcr.io/cerberauth/cache-detective \
  scan --list /data/urls.txt
```

When probing a server running in another container, join its network:

```sh
docker run --rm --network container:api ghcr.io/cerberauth/cache-detective \
  scan --url http://localhost:8080/
```

See the [Docker guide](https://www.cerberauth.com/docs/cache-detective/docker/) for Compose usage and building the dev image from source.

---

## CLI Usage

```
cache-detective [command] [flags]

Commands:
  scan      Analyze cacheability and live cache behavior for one or more URLs
  diff      Compare two JSON scans to detect cache-config drift
  assert    Check that responses carry the expected caching headers
  catalog   Browse the checks and findings offline
```

The resource list for `scan` is resolved from exactly one of `--url`, `--list`, `--sitemap`, or `--har`; add `--crawl` to treat `--url` as the start page of a same-origin crawl.

### scan

Probes one or more URLs to determine:

- whether each response is cacheable per HTTP semantics (RFC 9111)
- whether it is actually being cached (live HIT/MISS/STALE state)
- how the fronting CDN/reverse proxy identifies itself and handles the cache key (`Vary`, query strings, cookies, custom headers)

```sh
cache-detective scan (--url <url> [--crawl] | --list <file> | --sitemap <url> | --har <file>) [flags]
```

| Flag | Description |
|------|-------------|
| `--url` | Single target URL to scan |
| `--list` | Path to a newline-delimited list of URLs |
| `--sitemap` | URL of a sitemap.xml to scan (sitemap indexes and `.xml.gz` are followed/decompressed) |
| `--har` | Path to a `.har` file to import GET/HEAD requests from (each replayed with its recorded method) |
| `--crawl` | Crawl same-origin links starting from `--url` instead of scanning it alone |
| `--path-prefix` | Restrict `--crawl` (and `--sitemap`) to URLs under this path prefix |
| `--har-replay-headers` | Replay each `--har` entry's recorded request headers and cookies (including any session tokens in the capture); `--header`/`--cookie`/`--bearer` override them by name. Off by default |
| `--crawl-delay` | Delay between page fetches during `--crawl` (default `0`) |
| `--max-pages` | Maximum pages to discover with `--crawl` (default `50`) |
| `--respect-robots` | Honor `robots.txt` Disallow rules for `"*"` during `--crawl` (default `true`) |
| `--method` | HTTP method to test (default `GET`) |
| `--header` | Custom request header `Name=Value` (repeatable) |
| `--cookie` | Cookie `name=value` to send with every request (repeatable) |
| `--bearer` | Bearer token for authenticated cache testing |
| `--auth-profiles` | Path to a JSON file mapping target origin (`scheme://host[:port]`) to per-origin headers/cookies/bearer, overriding `--header`/`--cookie`/`--bearer` for matching resources |
| `--max-retries` | Maximum retry attempts per probe request on transient failures (default `0`, no retries) |
| `--retry-delay` | Base delay between retry attempts, grows with backoff and honors `Retry-After` (default `500ms`) |
| `--requests` | Probe requests issued per resource for live cache-state detection (default `3`) |
| `--interval` | Delay between consecutive probe requests to the same resource (default `500ms`) |
| `--timeout` | Per-request timeout (default `15s`) |
| `--aggressive` | Enable cache poisoning/deception probing — opt-in since a positive result means the check just demonstrated it can plant content in a shared cache other users may be served |
| `--max-aggressive-requests` | Hard cap on extra probe requests per resource for `--aggressive` checks (and the read-only vary-key check); the cache-key-explosion check needs at least `21` (default `10`) |
| `--cache-buster-mode` | How `--aggressive` checks isolate poison/confirm requests from the resource's real cache entry: `query`, `header`, or `both` (default `query`) |
| `--cache-buster-param` | Query parameter name used in `query`/`both` cache-buster mode (default `cd_cachebuster`) |
| `--cache-buster-header` | Request header name used in `header`/`both` cache-buster mode (default `X-Cache-Detective-Buster`) |
| `--unkeyed-wordlist` | Path to a newline-delimited wordlist of extra candidate names to supplement the bundled header/cookie/query-parameter unkeyed-input mining wordlists |
| `--enable-smuggling` | Additionally enable the request-smuggling/desync probe (requires `--aggressive` too) — higher blast-radius than the rest of §5, so it stays off by default even under `--aggressive` |
| `--rate-limit` | Maximum probe requests per second across all concurrent resources (default `0` = unlimited) |
| `--max-concurrency` | Maximum concurrent checks (default: number of CPUs) |
| `--max-resource-concurrency` | Maximum concurrent resources per check (default: number of CPUs) |
| `--format` | Terminal display format |
| `--no-color` | Disable ANSI colors in terminal output |
| `--quiet` | Suppress terminal display of the report |
| `--output` | File path to additionally write the report to |
| `--output-format` | Format for `--output` (default `json`) |
| `--show-all-findings` | Show every finding on stdout, not just vulnerable ones |
| `--min-confidence` | Least confidence of the findings shown in the terminal: `tentative`, `firm` (default) or `confirmed`. Files and `--report-url` always get every finding |
| `--report-url` | HTTP endpoint to POST the report to |
| `--report-header` | Additional HTTP headers for the report transport (`key=value`, repeatable) |
| `--report-format` | Format for `--report-url` (default `json`) |

A finding resting on a comparison has its decisive request sent a second time, so a transient response is not reported; when it cannot be repeated, it is at most `firm`. Findings carry the request and response proving them, and the one they were compared to, as evidence. Credential headers, cookies and the values of `--header` are masked, and response bodies holding another user's data are withheld.

Every finding in the report carries its severity, its description and a `remediation` telling how to fix that type of finding.

Each observed finding also carries a `confidence`: `confirmed` (observed and verified, or a plain fact of the response), `firm` (strong signal, not verified) or `tentative` (heuristic, or a legitimate site could answer the same). `tentative` findings are hidden from the terminal by default, which says how many.

```sh
# Single URL
cache-detective scan --url https://example.com/

# A list file, a sitemap, or a .har import
cache-detective scan --list urls.txt
cache-detective scan --sitemap https://example.com/sitemap.xml
cache-detective scan --har session.har
cache-detective scan --har session.har --har-replay-headers   # also replay recorded headers/cookies

# Same-origin crawl
cache-detective scan --url https://example.com/ --crawl --path-prefix /blog

# Authenticated cache testing
cache-detective scan --url https://example.com/account --bearer $TOKEN

# Per-target auth profiles: different credentials for different hosts in a
# single list/sitemap/crawl run (see auth-profiles.json below)
cache-detective scan --list urls.txt --auth-profiles auth-profiles.json

# Cache poisoning / cache deception probing (opt-in, see "Safety model" below)
cache-detective scan --url https://example.com/ --aggressive

# JSON output for CI, and drift detection between two scans over time
cache-detective scan --url https://example.com/ --output-format json --output before.json
cache-detective scan --url https://example.com/ --output-format json --output after.json
cache-detective diff before.json after.json
```

Exits `1` when any check fails.

`--auth-profiles` is a JSON file mapping each target's origin to its own credentials, for scans that span multiple hosts:

```json
{
  "https://api.example.com": {
    "bearer": "eyJhbGciOi...",
    "headers": { "X-Api-Version": ["2"] }
  },
  "https://admin.example.com": {
    "cookies": { "session": "abc123" }
  }
}
```

A resource whose origin has no matching entry falls back to `--header`/`--cookie`/`--bearer`.

---

### diff

Compares two scans (each produced via `cache-detective scan --output-format json --output <file>`) over time, reporting findings that newly appeared, disappeared, or changed severity between the two — cache-config drift detection.

```sh
cache-detective diff <before.json> <after.json>
```

```sh
cache-detective diff before.json after.json
```

Only findings that were observed are compared; the finding types a scan tested and found clean are ignored. A finding without a CVSS severity uses the severity its check reported.

| Flag | Description |
|------|-------------|
| `--fail-on` | Exit `1` when a finding appears, or rises in severity, at or above this level: `none`, `info`, `low`, `medium`, `high` or `critical` (default `info`, so any new finding fails) |
| `--min-confidence` | Least confidence of a finding that fails the command: `tentative`, `firm` (default) or `confirmed`. A finding without one always counts |

```sh
# Fail the build only on new high or critical findings
cache-detective diff --fail-on high before.json after.json
```

A finding that disappears or drops in severity never fails the command.

### assert

Fetches the URLs of a rules file and checks their response headers, to gate a CI build on caching rules such as "static assets must be `immutable`" and "login pages must be `no-store`". Redirects are not followed, so a rule checks the response of its own URL.

```yaml
base_url: https://example.com        # optional, prefix for relative urls
rules:
  - name: static assets are immutable
    url: /static/app.js
    status: 200                       # optional
    expect:
      Cache-Control:
        contains: [immutable, max-age=31536000]
  - name: login is never cached
    url: /login
    expect:
      Cache-Control: {contains: [no-store]}
      Set-Cookie: {absent: true}
```

A header expectation can set `equals`, `contains` (case-insensitive, all of them), `matches` (a regular expression) and `absent`; they all have to hold.

```sh
cache-detective assert --rules rules.yaml
cache-detective assert --rules rules.yaml --base-url https://staging.example.com --bearer "$TOKEN"
```

| Flag | Description |
|------|-------------|
| `--rules` | Path to the YAML rules file (required) |
| `--base-url` | Prefix for relative rule URLs, overriding `base_url` of the rules file |
| `--header` | Custom request header `Name=Value` (repeatable) |
| `--cookie` | Cookie `name=value` to send with every request (repeatable) |
| `--bearer` | Bearer token to send with every request |
| `--timeout` | Per-request timeout (default `15s`) |

Exits `1` when a rule fails or its URL cannot be fetched.

### catalog

Browse the checks `scan` runs and the findings they report (severity, CVSS 4.0 vector, CWE, CAPEC, OWASP, implications, dependencies) without network access. On a terminal it opens an interactive browser (`tab` switches tabs, `/` filters, `1`-`9` follow links, `b` goes back).

```sh
cache-detective catalog
cache-detective catalog findings --severity critical
cache-detective catalog checks --cwe CWE-444 --json
cache-detective catalog show web-cache-deception
```

---

## Safety model

`cache-detective`'s exploitation-confirmation checks (§5: poisoning, deception, CPDoS) actively demonstrate that a shared cache can be made to serve planted or erroneous content to other users — a positive result is, by construction, proof the check could just as easily have affected a real visitor. The safety model below is what keeps that demonstration bounded and opt-in rather than something that happens by default against a target the operator just pointed the tool at.

1. **Opt-in via `--aggressive`.** Every exploitation-confirmation check — unkeyed-input mining, web cache entanglement, cache deception (path-confusion, path-traversal, delimiter-based), cache-key collision and explosion, error-response caching, response splitting, and CPDoS (header oversize / method override / meta-character) — is a no-op unless `--aggressive` is set. Stale-if-error confirmation (§9) is gated the same way, since confirming it means asking the origin to simulate a failure. Every other check (cacheability analysis, live cache-state detection, CDN fingerprinting, `Vary`/cache-key analysis, consistency, stale-while-revalidate) runs unconditionally, since none of them write anything a shared cache could later serve to someone else.
2. **Hard caps even with `--aggressive` set.** `--max-aggressive-requests` (default `10`) hard-caps the extra probe requests any one aggressive check issues per resource, regardless of what the check itself would otherwise attempt — a misconfigured or runaway check can't turn into a flood against a live target. It applies on top of `--aggressive`, not instead of it.
3. **`robots.txt` and rate-limit courtesy.** `--respect-robots` (on by default for `--crawl`) honors `robots.txt` `Disallow` rules for `"*"` when the resource list itself is discovered by crawling, rather than supplied explicitly via `--url`/`--list`/`--sitemap`/`--har`. `--rate-limit` caps requests/second across every concurrent resource and check — including aggressive ones, since it wraps the shared `probe.Probe` client every check sends through.
4. **Cache-buster isolation by default, aggressive or not.** Every check that writes attacker-controlled content or an error response *back through* the resource's own URL (unkeyed-input mining, error-response caching, response splitting, CPDoS) runs its poison-then-confirm request pair against a **cache-buster**-isolated URL/header instead of the resource's plain canonical one — a fresh random token per attempt, generated by `checkbase.NewCacheBusterProbe` (`cache/checkbase/cachebuster.go`) and reused for both the poisoning request and its confirmation. That's Param Miner's "always add a cache-buster" approach: it lets these checks confirm a shared cache actually replays what they just planted, without ever poisoning the entry a real visitor's plain request to that URL would read from. This isolation is unconditional — it isn't itself gated by `--aggressive`, since it's what makes running those checks at all survivable for the target's other users. If a target's cache strips one buster form (e.g. normalizes/drops unknown query params), `--cache-buster-mode header` (or `both`) switches it to a request header instead; `--cache-buster-param`/`--cache-buster-header` rename the query param/header itself. The handful of checks that deliberately probe the resource's *real* canonical cache entry — cache deception's static-extension/traversal/delimiter variants, and cache-key explosion — do so by design (confirming the deception/explosion means observing the actual entry it produces) and isolate themselves a different way: a random, never-requested path or param value for key-collision/explosion, and a same-origin, non-canonical detour path for deception, so no other visitor's existing entry is touched either way.
5. **Documented everywhere a user would look.** `cache-detective scan --help` states the opt-in, the cap, and the buster behavior in the command's own `Long` description (not just the flag help strings), and the disclaimer at the top of this README calls out that these probes are for authorized testing only.

The request-smuggling/desync module (`cache/checks/smuggling`) is gated a second time, behind `--enable-smuggling` *on top of* `--aggressive`: even a confirmed finding there only demonstrates a hung connection via timing, not a clean poison/confirm exchange like the rest of §5, so it stays off by default even under `--aggressive`. Every raw connection it opens carries its own bounded read deadline, so a hang can never stall the scan (or hold a connection open) past that window.

---

## Architecture

Each numbered section below is one `harnessx.Check` (or a small family of them), living in its own `cache/checks/<name>` package with its own `check.go` (harnessx wiring) + a pure-logic file + `httptest.Server`-backed tests:

| § | Package | What it does |
|---|---------|--------------|
| 1 | `cache/checks/cacheability` | Cache-Control/Expires/Pragma/Vary parsing, RFC 9111 status/method defaults, conflicting-directive and missing-validator findings, plus a split-out `AuthCheck` implementing RFC 9111 §3.5 — an authenticated (`Authorization`/cookie) response is flagged as cacheable-by-a-shared-cache unless it carries `must-revalidate`, `public`, or `s-maxage`; severity escalates from `high` to `critical` (`Observation.Metadata["severity"]`) when the response body/headers carry PII, tokens, or `Set-Cookie` |
| 2 | `cache/checks/livestate` | Multi-request HIT/MISS/STALE/EXPIRED/BYPASS detection via the CDN registry, with a timing/Age heuristic fallback |
| 3 | `cache/checks/fingerprint` | CNAME chain resolution + Server/Via matching (via the CDN registry) + multi-tier cache evidence |
| 4 | `cache/checks/varykey` | Declared-`Vary` vs. observed cache-key inclusion for Accept-Encoding/Accept-Language/User-Agent/a custom header |
| 5 | `cache/checks/security` | Unkeyed-input mining (headers / cookies / query parameters, wordlist-driven), unkeyed-input exploitation impact (reflected XSS, open redirect, DOM-based poisoning, script-import hijack for the host-controlling headers), cache deception (path confusion / static-extension / delimiter), delimiter & path-normalization discrepancy mapping (baseline/suffix/insert probe for origin-only path delimiters, the reverse cache-only probe, and encoded/plain dot-segment traversal with a measured cache-side normalization order, recorded per-origin in `cdn.DiscoveredQuirks`), URL-parser discrepancy poisoning (plain and encoded-backslash dot-segment key normalization, plus the origin-only/cache-only-delimiter composites built on the mapper's confirmed quirks), delimiter-based cache deception (reuses that per-origin `cdn.DiscoveredQuirks` record to probe only *confirmed* origin-only delimiters, in both encoded and unencoded form, instead of a blind guess list), error-response caching, response splitting, CPDoS (header oversize / method override / meta-character) — all `--aggressive`-gated |
| 5 (optional) | `cache/checks/smuggling` | Request smuggling / desync: CL.TE/TE.CL/TE.TE differential timing probes over fresh raw TCP/TLS connections, plus HTTP/2-downgrade and client-side-desync (CSD) precondition advisories — gated behind `--aggressive` *and* `--enable-smuggling` together, since even a true positive here only demonstrates a hung connection, not a clean poison/confirm exchange |
| 6 | `cache/checks/consistency` | Conditional-request (304) validation, redirect caching |
| 7 | `cache/crawl` | URL list / sitemap / `.har` import / same-origin crawl with scope + `robots.txt` courtesy, resolved **before** the engine runs |
| 8 | `cache/geo` | `Provider` interface + `NoopProvider` for future multi-region probing — no real geo backend ships in v1 |
| 9 | `cache/checks/staleserving` | Confirms declared `stale-while-revalidate`/`stale-if-error` (RFC 5861) are actually honored by the fronting cache — `stale-if-error` confirmation is `--aggressive`-gated, since it means simulating an origin failure |
| 10 | `cache/checks/disclosure` | Cache-based information disclosure sweep: pure analysis of §1's and §2's own results (no extra requests) — a resource actually observed as a live cache HIT while carrying Set-Cookie/CSRF/session markers, and a PII/token-bearing JSON response missing OWASP WSTG-ATHN-06's no-store/no-cache guidance regardless of authentication state |
| — | `cache/cdn` | The extensible CDN signature table (Cloudflare, Fastly, Akamai, CloudFront, Varnish, Vercel, Netlify, Pantheon, Google Cloud CDN, Azure Front Door, Nginx, KeyCDN, Bunny CDN, ...) every detection/fingerprint check reads from, plus known static-extension lists, cache-key normalization notes, and disclosed quirks/CVEs per entry; also the concurrency-safe `DiscoveredQuirks` store of per-target delimiter/normalization behavior the §5 mapper records at scan time |
| — | `cache/checkbase` | Shared `ProbeCtx` (the scan-wide config every check reads from `Target.Data`), request-building helpers, the cache-buster framework (`NewCacheBusterProbe`), and `DiscoveryCheck` |
| — | `cache/probe.go` | `BuildChecks`/`CheckDefs`/`ScanAll` — wires every check into one `harnessx.Engine.Run` |

`stale-if-error` confirmation (§9) only demonstrates anything against an origin/fixture that honors its simulated-failure probe header (`X-Cache-Detective-Simulate-Error`) — cache-detective has no way to force a real 5xx, timeout, or DNS failure out of an arbitrary origin it doesn't control. Against everything else, the result stays inconclusive rather than a guessed verdict; see the `staleserving` package doc comment and `testdata/fixtureserver`'s `/stale` endpoint for the one case it's exercised against.

IP range (ASN/CIDR) matching from §3 is deliberately **not implemented** in v1 — it needs a maintained, licensable dataset. The `Result` shape it would populate is defined now (`fingerprint.Result.IPRangeLookupAvailable`) so a real backend drops in later without reshaping the check.

### Design notes

cache-detective's job is inherently multi-URL (a single URL, a list, a sitemap, a crawl), which shapes a few decisions worth calling out:

- **Every check is `harnessx.ScopePerResource`**, fed by `checkbase.DiscoveryCheck` publishing the resolved URL list as `harnessx.Resource`s. Concurrent multi-URL probing and rate limiting come for free from harnessx's existing per-resource concurrency (`Check.Concurrency` / `WithMaxResourceConcurrency`) rather than a bespoke worker pool.
- **Resolving the resource list (§7) happens before `Engine.Run`**, in the `cache/crawl` package, instead of as a `harnessx.Check` — this keeps the dependency graph flat (every check just depends on `discovery`) and keeps crawl-specific courtesy concerns (`robots.txt`, scope rules) in one place instead of re-solved inside the check DAG.
- **Each check declares the findings it reports**, defined once in `findings/` with their CVSS 4.0 vector, CWE, CAPEC and OWASP, and documented on the CerberAuth vulnerability catalog. A check that reports several (`cache.smuggling_desync`, `cache.vary_key`, `cache.info_disclosure`) names the finding of each observation, and advisory notes are reported as informational observations that never count as a finding. `Observation.Metadata["severity"]` still carries an advisory severity hint for tooling that reads it directly.

---

### Embedding the checks

`cache.Checks()` is cache-detective's [harnessx check pack](https://www.cerberauth.com/docs/harnessx/guides/check-packs/): `cache.*` IDs, an internal `cache.discovery`, findings reported as observations, and every request built through the `ProbeCtx` (its `Probe`, credentials and optional `NewRequest` factory). Register it in another harnessx engine with `harnessx/embed`, building the pack context with `cache.NewProbeCtx`:

```go
pack, _ := embed.Select(cache.Checks(), checkbase.CheckIDAuthCacheable)
checks, err := embed.Checks(pack, embed.Options{
    Scope:  harnessx.ScopeGlobal,
    Prefix: "proxy.",
    Context: func(context.Context, harnessx.Target, *harnessx.Resource) (any, error) {
        return cache.NewProbeCtx(checkbase.ProbeCtx{Probe: p, BearerToken: token}), nil
    },
})
```

A host that owns its resources (a `ScopePerResource` host engine) sets `checkbase.ResourceRequest` as `harnessx.Resource.Data`: that resource's method, headers, cookies and body then replace the scan-wide `ProbeCtx` values for every probe of it, and `cache.discovery` is not needed. Checks are tagged `passive` (read-only) or `aggressive` (can pollute a shared cache; gated by `ProbeCtx.Aggressive`), so a host selects either set by tag. The un-prefixed IDs used before the pack contract (`authenticated-cacheable`, `cache-deception`, …) still resolve through `cache.ResolveCheckID`.

## Testing

`go test ./...` — every check package has `httptest.Server`-backed tests, plus pure-logic unit tests for the parsing/analysis functions that don't need a live server.

## What's stubbed vs. solid

Per the project's phased build-out, §1 (cacheability) and §2 (live-state) are the most thoroughly tested; §3–§7 are real, working implementations with test coverage but narrower scope than a mature tool would eventually want (e.g. `varykey` tests four dimensions, not every conceivable header; `crawl`'s HTML link extraction is a regex, not a full parser). §8 (geo) is an interface + no-op only, by design — see above.

## Known limitations

- **Findings carry no per-instance URL/parameter.** reportx's `Finding.URL`/`Finding.Parameter` fields (used by `diff` to identify "the same finding" across two scans) aren't populated by any check yet — the resource a finding came from is only in its Description/Evidence text. Two findings with the same title from the same check against the same resource (e.g. cache deception firing for more than one probed path suffix) are therefore indistinguishable to `diff` today; it only tracks presence and severity per title, not per instance.
- **The cache-buster only isolates poison/confirm pairs to the extent the fronting cache's key includes the buster form used.** A CDN configured to strip query strings (or unrecognized headers) from its cache key entirely will still key a busted request the same as the plain resource URL — the same limitation Param Miner's own cache-buster has. `--cache-buster-mode both` reduces, but doesn't eliminate, that risk; there's no form guaranteed to survive every cache-key normalization policy.
- **The §5 security checks are gated inside `Run`, not via `harnessx.SkipDecision`.** A gated-off check returns a skipped result, so its findings are reported as not tested in the scan coverage rather than as tested clean, and the report lists no entry for it.
- **A resource that answers `429` or `503` can't be analyzed.** `harnessx/probe` retries those statuses and, once retries run out, returns an error instead of the response (`net/http` then discards the response that came with it), so no check ever sees the status, headers, or body. That includes the "heuristically cached `503`" case: the live-state check's non-cacheable-status finding works for statuses like `500`, but a persistent `503` is invisible to it. Fixing this means giving the checks a client that doesn't swallow those statuses, at the cost of the probe's rate-limit compliance.
- **Cache-key collision and key-explosion are narrower than their names.** Key collision needs a static route that answers `2xx` for an arbitrary filename (an origin whose static handler 404s on unknown files can't be probed); key explosion needs `--max-aggressive-requests` of at least `21` and a readable cache-status header.

---

## Telemetry

The CLI collects anonymous usage data to help improve the tool: which command ran, the names (never the values) of the flags used and of those left at their default, how the command exited and how long it took, the CLI version, OS and architecture, and basic resource usage, how often a command was mistyped (never what you typed), whether it crashed (never the crash message), plus a few counts that never contain your input: how many URLs each scan covers and where they came from (`--url`, `--list`, `--sitemap`, `--har` or `--crawl`), the outcome of each check (passed, vulnerable, skipped or error, with the check's name and severity, how long it took, how many requests it sent, the kind of error when it is a timeout or a cancellation, and which findings it tested and found) and how many findings each scan reports by severity. Interactive runs also include a random install and session identifier, the shell and terminal emulator you run it in (from a fixed list) and whether its output is piped; runs in CI are fully anonymous. URLs, headers, cookies, responses and evidence are never collected. You can opt out of telemetry by passing the `--sqa-opt-out` flag, or by setting `DO_NOT_TRACK=1` (or `ARGVIO_DISABLED=1`).

## License

MIT © [CerberAuth](https://www.cerberauth.com/) — see [LICENSE](https://github.com/cerberauth/cache-detective/blob/main/LICENSE) for details.
