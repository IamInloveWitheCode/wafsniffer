# wafsniffer

Enterprise-grade WAF/CDN reconnaissance tool. Correlates findings across
four independent layers — HTTP signatures, DNS/CNAME, TLS certificate,
and active TLS fingerprinting (JARM/JA3S) — into a single weighted
confidence score and risk assessment, rather than trusting any one signal
alone.

![wafsniffer HTML report](docs/report-light.png)

*Example HTML report (`-o report.html`) built from illustrative results for
`example.com` hosts — open [`docs/sample-report.html`](docs/sample-report.html)
to try the filters, search and dark mode.*

**New here?** Read the [user guide](docs/GUIDE.md): install, a safe local
demo with a pretend WAF, a step-by-step walkthrough of an `example.com`
scan (with the HTTP responses the tool sees), and how to read every part
of the result.

## Install

Requires Node.js 20.19 or newer. Nmap is optional (used by `--nmap` when installed).

```bash
npm install
npm link   # optional: installs the global `wafsniffer` command
```

## Usage

```bash
wafsniffer https://example.com
wafsniffer https://example.com -a -v --delay 500
wafsniffer https://a.com https://b.com --threads 4
wafsniffer 10.0.0.0/28 --i-have-permission                    # CIDR sweep (capped, gated)
wafsniffer https://example.com --headers "X-Api-Key: abc" --cookie "session=xyz"
wafsniffer https://example.com -o report.html                 # executive HTML report
wafsniffer https://example.com --nmap --ports 80,443,8000-8100 # + port/service scan
wafsniffer https://example.com --passive                      # look, don't test: no attack probes
wafsniffer --list                                             # 175 detectable WAFs and platforms
```

Every scan requires authorization confirmation first (interactive prompt,
or `--i-have-permission` for CI/non-interactive use) — this tool sends
active probes and raw non-standard TLS handshakes, the same category of
tooling as nmap/sqlmap/wafw00f. `--passive` sends neither (see below), but
still asks: even one request is only for systems you may look at.

### Key options

| Flag | Description |
|---|---|
| `-a, --findall` | Keep probing after the first WAF match |
| `-t, --test <WAF>` | Test only the named WAF: an exact name, or every signature whose name contains the text (the list is printed) |
| `-o, --output <file>` | `.txt` / `.json` / `.csv` / `.html`, or `-` for stdout. The format comes from the extension — `-o json` is rejected with a hint to use `-o report.json` |
| `--nmap` | Also run a port/service scan on each target (Nmap if installed, otherwise a built-in TCP connect check) |
| `--ports <ports>` | Ports for `--nmap`: list and/or ranges, e.g. `80,443,8000-8100`; `-` = all ports. Default `80,443,8080,8443,21,22` |
| `--nmap-args <args>` | Extra Nmap arguments, **allowlisted** (see Port scanning), comma- or space-separated, e.g. `"-sV,-T4"` (ignored by the built-in fallback) |
| `-T, --timing <0-5>` | Timing template (Paranoid → Insane), default 3 |
| `--headers <h>` | Custom header `"Name: Value"` (repeatable) |
| `--cookie <c>` | Raw Cookie header, for scanning behind a login wall |
| `--bearer <token>` | Adds `Authorization: Bearer <token>` |
| `--threads <n>` | Concurrent targets, 1–64 (default from `-T`: 5 at the default level 3; `-T 0`/`-T 1` = 1, sequential) |
| `--asn` | Look up which network (ASN) owns each IP via Team Cymru's DNS service — **sends the IPs to a third party**, see below |
| `--asn-db <file>` | Same, fully offline, from a local iptoasn.com `ip2asn-v4.tsv(.gz)` file |
| `--mail-intel` | Look up the domain's MX and SPF records and report **origin hints** (read-only DNS; see below) |
| `--http-only` | Skip DNS/TLS-cert/JARM layer (faster, HTTP signatures only) |
| `--passive` | Look, don't test: one normal request per target plus DNS and the TLS certificate. **No attack probes, no JARM/JA3S.** Whether the site *blocks* attacks is then not tested, and reports say so ("No signature (passive)"). Can't be combined with `--nmap` (v2.17.0) |
| `--signatures <file>` | Use a custom `signatures.json` instead of the bundled dataset. Every regex is compiled and tested against adversarial input first; slow (ReDoS-prone) patterns are refused |
| `--i-have-permission` | Skip the interactive authorization prompt |
| `--allow-internal` | Allow host names that resolve to private/internal addresses (your own network). Private IPs typed directly and `localhost` never need it |
| `--fail-on <level>` | CI mode: exit with code **2** if any target's risk is at or above `medium`, `high` or `critical` (see CI usage). `low` is refused (every reachable site is at least Low), and so is `--http-only` (risk is not assessed without the DNS/TLS checks) — v2.18.0 |
| `--proxy <url>` | HTTP/HTTPS proxy (not SOCKS) — covers the HTTP requests and the AWS/Google IP-range downloads; DNS, TLS and JARM connect directly, see below |
| `-r, --noredirect` | Don't follow 3xx redirects |
| `--delay <ms>` | Delay between requests to the same target, 0–60000 (applies with any `--threads`; default from `-T`) |
| `--timeout <seconds>` | Per-request time limit, 1–300, including connecting and the TLS handshake (default from `-T`) |
| `-l, --list` | List all detectable WAFs |

## Architecture

```
src/
  cli.js                    argument parsing, ethics gate, orchestration entry point
  orchestrator.js           ties all 4 layers together for one target -> unified result
  detector.js               HTTP layer: passive signatures + multi-vector active probing
  probes.js                 probe payloads across query/header/cookie/POST-body/JSON vectors
  diff.js                   response diffing (hash + length + structural) beyond status codes
  signatures.js / signatures.json    175 signatures (wafw00f-derived plus wafsniffer's own), externalized + versioned (see below)
  discrepancyEngine.js      Correlation & Discrepancy Engine (cross-layer rules)
  vendors.js                maps each layer's provider names onto one vendor key, so layers can be compared
  scorer.js                 weighted confidence % + risk categorization
  explain.js                per-layer evidence states + plain-language confidence explanation
  scannerPipeline.js        concurrency pool, target normalisation + CIDR expansion with safety caps
  netGuard.js               classifies addresses (loopback / private / link-local / cloud metadata) for the redirect guard
  site.js                   "same site" comparison (registrable domain, via tldts)
  entryPoint.js             "is this file being run directly?" check that works on Windows too
  ipv4.js / ipv6.js         address parsing and CIDR matching
  version.js                reads the version from package.json
  config/timing.js          -T timing templates (threads, delay, timeouts)
  exporters.js              JSON / CSV / executive-summary formatting
  config.js                 custom headers/cookie/bearer -> request options
  ethics.js                 authorization confirmation gate
  logger.js                 colored logging + global crash handler -> crash.log
  banner.js                 ASCII banner
  output.js                 terminal text rendering + output-file dispatch
  output/html.js            executive HTML report generator — the only HTML generator; every
                            target-controlled value is HTML-escaped (SVG charts, light/dark mode, port findings)
  output/svgCharts.js       self-contained SVG chart rendering (donut + bar charts, no CDN/library dependency)
  intel/
    dns.js                  CNAME chain + IP-range provider matching (primary network signal)
    providerRanges.js       CIDR matching (embedded snapshots + dynamic-fetch-with-cache)
    tlsCert.js              TLS certificate issuer/SAN inspection (Node's tls module)
    mailIntel.js            --mail-intel coordinator: picks the domain, shared DNS cache + budgets
    mx.js / spf.js          MX collection; bounded SPF (RFC 7208) parsing and resolution
    mailProviders.js        known email services (Google Workspace, Microsoft 365, ...) by domain suffix
    originHints.js          correlates mail infrastructure with CDN/WAF evidence -> origin hints
    dnsCache.js             per-scan DNS cache; keeps "absent" vs "failed" apart; query/time budgets
    asn.js                  optional IP -> ASN lookup (Team Cymru DNS or offline iptoasn DB) + edge/cloud/other classification
    reasons.js              shared wording for detection reasons
    jarmIntel.js            JARM/JA3S orchestration + reference-database lookup
    jarmReferenceDatabase.js        known-malicious/C2 JARM hashes (small, honestly sourced)
    nmapScanner.js          optional port scan: Nmap via execFile (argument array, XML output)
                            with a built-in Node TCP connect fallback when Nmap isn't installed
    fingerprint/            standalone JARM/JA3S implementation (raw-socket TLS)
test/
  jest/                     Jest regression + integration tests (signatures, scoring, discrepancy,
                            utilities, rate-limit backoff, and a real-local-server integration suite)
  fingerprint/              node:test suite validating the JARM/JA3S port against reference values

.github/
  workflows/ci.yml          lint, full test suite, benchmark and audit — Linux + Windows, Node 20/22/24/26
  dependabot.yml            weekly npm + GitHub Actions dependency update checks
SECURITY.md                 vulnerability disclosure policy
docs/                       user guide (GUIDE.md), sample HTML report + screenshots
examples/                   local demo site with a pretend WAF + a custom signature file
bench/                      detection benchmark: simulated sites with known truth, real-target mode
LICENSE                     MIT license (with a note on the BSD-3-Clause parts)
THIRD_PARTY_LICENSES.md     full wafw00f and JARM license texts
CONTRIBUTING.md             setup, conventions, and how to update the signature dataset

```

## The four layers, and why each exists

1. **HTTP** (`detector.js`) — passive header/cookie/body signature matching
   (175 entries: wafw00f's real plugin logic, plus wafsniffer's own Netlify, AWS WAF, Akamai CDN and Cloudflare WAF entries) plus active
   multi-vector probing (query string, headers, cookies, POST body, JSON
   body) with response diffing to catch silent interventions that never
   return a "loud" 403. Every probe is compared with a clean "twin" request
   in the **same place** — the same query parameter, header, cookie, or
   method and content type, with a harmless value — fetched *before* the
   probe (GET probes too since v2.18.0: an application that answers 403 to
   any unknown parameter or foreign Referer is no longer called a WAF). On
   pages that change on every load, the clean twin is fetched again, and
   differences that two clean requests already show are treated as noise.
   If that clean request fails (e.g. 405 because the endpoint
   doesn't take POST, or 429 rate limiting even after one wait), the probe
   is **not sent** and is listed under **Skipped**, in plain words, rather
   than compared with the GET page (v2.17.0). The HTTP verdict is one of:
   - **detected** — a named WAF signature matched
   - **generic** — no signature, but **at least two different probes** got
     block status codes (403/406/419/501/999) that a clean request of the
     same kind didn't
   - **inconclusive** — only response *differences*, or just **one** blocked
     probe — things dynamic content, input validation, backend errors or
     the application's own access rules can also cause; reported, not
     called a WAF. HTTP 429 (rate limiting) never counts as blocking
   - **none** — nothing observed

   Response bodies are read up to **2 MB** each; the rest is discarded, so a
   huge or endless response can't exhaust memory.

   **Redirects** are followed hop by hop (at most 10). If a target you scan
   is public and redirects to an **internal** address — localhost, a
   private network, link-local / cloud metadata (`169.254.169.254`), CGNAT,
   unique-local IPv6 — the redirect is **not followed** and the scan says
   so: a scanned site must not be able to point your probes into your own
   network.

   **Which targets count as internal (v2.16.0).** Private IP addresses you
   type yourself (`10.0.0.5`, `http://192.168.1.10`) and `localhost` are
   scanned normally. A **host name** is treated more carefully, because its
   owner controls what it resolves to:
   - resolves only to public addresses → scanned, guard on;
   - the lookup fails or returns nothing → guard stays **on** (checked again
     when connecting);
   - resolves to **any** private address (only private, or mixed public and
     private) → **refused**, unless you add `--allow-internal`. Use that flag
     for your own intranet names; it only affects the target's own name, so
     a public target still can't redirect you inside.

   Before v2.16.0 a single private answer, or a failed lookup, switched the
   guard off for the whole scan. With `--allow-internal`, a name answering
   with *mixed* public and private addresses is scanned unprotected, and a
   warning says so.

   **Not just HTTP (v2.16.1).** For public targets the TLS certificate check
   and the JARM/JA3S handshakes resolve through the same guard, and `--nmap`
   scans an address the guard has already checked (pinned), instead of
   letting nmap resolve the name again. So a DNS answer that switches to a
   private address mid-scan can't aim any of them inside your network.
   Since v2.14.0 this is enforced **at connect time**: every connection for a
   public target resolves its hostname inside the HTTP client and refuses to
   connect if any address is internal, so DNS rebinding can't slip between a
   check and the connection, and nothing is cached. Addresses are compared as
   numbers, so IPv4 written inside IPv6 in any notation (`::ffff:7f00:1`,
   NAT64, 6to4…) is recognised. Unresolvable destinations fail closed.
   *Limit:* with `--proxy` the proxy connects for us, so hops are checked just
   before the request instead (still uncached and fail-closed), and the
   proxy's own DNS answer could differ.
   When a redirect goes to a different origin (another host, port or
   scheme), **everything you supplied** — `--cookie`, `--bearer` and every
   `--headers` header, since custom headers like `X-Api-Key` are often
   secrets — is dropped; only User-Agent, Accept, Accept-Language,
   Accept-Encoding and Content-Type go on. If the first request ended on
   another origin, the probes are sent there without them too, and the
   result says so (v2.16.2; before, probes after such a redirect carried your
   credentials). POST becomes GET on 303 (and 301/302), as in browsers.

   **Where probes go (v2.15.0).** Attack probes are sent to the URL the
   normal request *ended up on* after redirects, so they don't re-run the
   redirect chain (which would turn POST probes into empty GETs). They are
   **never sent to another site**: if the target redirects to a different
   registrable domain (or a different IP), no probes are sent at all and the
   result says so; a single probe that gets redirected to another site is not
   followed. The DNS/TLS/JARM/mail layers analyse the same host the HTTP
   layer ended on (same site only), shown as "Host analysed" when it differs
   from the target — e.g. `example.com` → `www.example.com`.
2. **DNS/CNAME** (`intel/dns.js`) — resolves the CNAME chain and A records,
   matching against known CDN/WAF CNAME suffixes and IP ranges. This is the
   **primary** transport-layer signal (40% of confidence weight) because
   CNAME assignment is something the site owner explicitly configured —
   far more stable than IP ranges or HTTP headers.
3. **TLS certificate** (`intel/tlsCert.js`) — inspects the certificate
   issuer via a real, completed TLS handshake (Node's `tls` module), on
   the target URL's own port for `https://host:8443`, and 443 for
   `https://host` and `http://host` (for the latter, an assumption that the
   same site also serves HTTPS). For `http://host:8080`-style targets the
   TLS layer is **not checked**, since 443 is usually a different service
   there. JARM/JA3S uses the same port. Issuers are classed as **strong** (a provider's own CA, e.g.
   "Cloudflare Inc ECC CA-3", Amazon/ACM) or **weak** (general public CAs
   that also issue for unrelated sites, e.g. Google Trust Services). Only
   strong matches count as evidence; weak ones are shown for context.
4. **JARM/JA3S** (`intel/jarmIntel.js` + `intel/fingerprint/`) — active raw
   TLS handshake fingerprinting. A faithful, byte-verified port of
   Salesforce's reference `jarm.py` (confirmed to produce byte-for-byte
   identical output against the real Python tool during development). Used
   for (a) matching a small, honestly-sourced database of known
   malicious/C2 TLS fingerprints, and (b) as a corroborating signal — **not**
   for asserting CDN vendor identity, since CDN JARM values aren't reliably
   published or stable (see `jarmReferenceDatabase.js` for the full
   reasoning).
5. **Port / service scan** (`intel/nmapScanner.js`, opt-in with `--nmap`) —
   open ports and, with Nmap, service names/versions. Not part of the
   confidence score; reported alongside it.

## CI usage — `--fail-on`

Run wafsniffer in a pipeline against **your own** sites and fail the build
when a scan finds a risk at or above a level you choose:

```bash
wafsniffer https://www.example.com --i-have-permission --fail-on high -o wafsniffer.json
```

| Exit code | Meaning |
|---|---|
| `0` | Scan finished; no target reached the `--fail-on` level (or `--fail-on` not used) |
| `1` | Tool problem: invalid options, the output file couldn't be written, or **no** target could be scanned |
| `2` | Scan finished and at least one target is at or above the `--fail-on` risk level |

- The threshold is inclusive: `--fail-on high` fails on High **and** Critical.
- `--fail-on low` is refused (every reachable site is at least Low), and so
  is `--fail-on` with `--http-only`: without the DNS/TLS checks, risk is
  reported as **Not assessed** (v2.18.0).
- Failed scans (unreachable targets) have no risk and don't count toward
  `--fail-on`; if *every* target fails, the exit code is 1, so a broken run
  never passes silently. A tool problem (1) takes precedence over a breach (2).
- The terminal names each target that crossed the threshold, and JSON output
  records it in `scan_meta.fail_on` / `scan_meta.fail_on_breached`.
- Risk comes from the correlation findings (e.g. `POTENTIAL_ORIGIN_EXPOSURE`
  → Medium, or High with ASN evidence; `VENDOR_MISMATCH` → Medium), not from
  WAF-detection confidence.

GitHub Actions example:

```yaml
name: waf-check
on:
  schedule: [{ cron: '17 6 * * 1' }]   # weekly
  workflow_dispatch:
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { repository: <you>/wafsniffer }
      - uses: actions/setup-node@v4
        with: { node-version: 22 }
      - run: npm ci
      - run: node src/cli.js https://www.example.com --i-have-permission --fail-on high -o wafsniffer.json
      - uses: actions/upload-artifact@v4
        if: always()                      # keep the report even when the check fails
        with: { name: wafsniffer-report, path: wafsniffer.json }
```

Only point this at sites you own or are authorized to test — scheduled
scans of third-party sites are still unauthorized scans.

## Network ownership (ASN) — `--asn` / `--asn-db`

Optional. Looks up which network (Autonomous System) owns each resolved IP —
e.g. `AS13335 CLOUDFLARENET` vs `AS24940 HETZNER-AS`. This is strong
evidence for or against a real CDN/WAF edge, and it's what makes an origin
leak concrete: *"the site claims Cloudflare, but its IP belongs to a hosting
provider."*

| Source | Flag | Privacy |
|---|---|---|
| [Team Cymru IP-to-ASN](https://www.team-cymru.com/ip-asn-mapping) (free DNS service) | `--asn` | Sends the resolved IPs, aggregated to /24, **to Team Cymru** via DNS. Off by default; don't use it where the target list is confidential. |
| [iptoasn.com](https://iptoasn.com/) `ip2asn-v4.tsv.gz` (public domain, PDDL v1.0; updated hourly) | `--asn-db <file>` | Fully offline — nothing leaves the machine. Download the file yourself; it isn't bundled. |

Networks are classified conservatively:
- **CDN/WAF edge** — networks used only for edges (Cloudflare, Akamai,
  Fastly, Imperva/Incapsula, Sucuri). Counted as edge evidence, in the same
  confidence category as IP ranges. This also gives Akamai and Imperva a
  network-level signal, which they don't have from published IP ranges.
- **Cloud — ambiguous** — Amazon, Google, Microsoft, and Linode ("Akamai
  Connected Cloud", AS63949 — rentable servers, not Akamai's CDN; v2.16.2). Their ASNs carry CDN
  edges *and* ordinary customer servers (an EC2 origin and CloudFront share
  AS16509), so a match proves nothing either way. Shown, never counted.
- **Not a CDN/WAF network** — everything else. Named in origin-leak findings.

ASN appears in the terminal output (`ASN    :` line), CSV (`asn`,
`asn_edge_providers`), JSON (`dns.asn`) and the HTML report (network
panel, under each target in the table, and searchable).

## Mail intelligence & origin hints — `--mail-intel`

Optional. Sites behind a CDN sometimes leak their real (origin) server
through mail records: a self-hosted `mail.example.com`, or an SPF `ip4:`
entry pointing at the same machine. `--mail-intel` collects the domain's
**MX** and **SPF** records (read-only DNS — nothing is sent to the target)
and correlates them with the site's CDN/WAF evidence.

**Origin hints are hints, never conclusions.**
- Confirming an origin would mean requesting the website from the candidate
  IP — active bypass testing that wafsniffer deliberately does not do. Every
  terminal, HTML and JSON result says *"confirmed origin exposure: No"*
  (CSV has no such column: it lists hints only).
- Hints **never change WAF-detection confidence**. A *moderate* hint adds
  one *medium* finding (`POTENTIAL_ORIGIN_INFRASTRUCTURE`, risk Medium); a
  *low* hint is informational. Never critical.
- Only meaningful when the site **is** behind a CDN/WAF edge; otherwise its
  own IP already is the origin, and the status is *not applicable*.
- When lookups failed or the SPF policy was only partly evaluated and
  nothing was found, the status is **incomplete** (v2.16.0), not *none*:
  *none* means everything was checked. *unknown* means both lookups failed.

How a candidate is scored (1–2 points = **low**, 3 points = **moderate**):
- +1 a mail host or SPF sender that is **neither** inside a CDN/WAF edge
  network **nor** a known email service — Google Workspace, Microsoft 365,
  Proofpoint, Mimecast, SendGrid, Amazon SES and ~20 more
  (`src/intel/mailProviders.js`) are labelled *third-party mail* and skipped;
- +1 named under the site's own domain (`mail.example.com`, `a:relay.example.com`);
- +1 owned by a hosting/ISP network (needs `--asn`/`--asn-db`; Amazon,
  Google and Microsoft count as ambiguous).
- The same IP in MX and SPF is **one** candidate with two sources. SPF
  ranges wider than one host are capped at *low*; ranges wider than /24
  (IPv4) or /48 (IPv6) are skipped.
- **Mail evidence alone never reaches *high*** (v2.14.0). A self-hosted mail
  server on a hosting network is common and may have nothing to do with the
  website. *High* is reserved for evidence from outside mail records
  pointing at the same host, which wafsniffer doesn't collect yet — so it is
  currently unreachable, deliberately. *Moderate* adds one medium finding;
  *low* is informational.
- IPv6 candidates are checked against CDN ranges (Cloudflare, Fastly,
  CloudFront, Google), but their network owner can't be (ASN lookup is
  IPv4-only), so they are capped at *low*.

SPF handling is bounded and transparent: `ip4`, `ip6`, `a`, `mx`, `include`
and `redirect` are evaluated; `exists`, `ptr` and macros are recorded but not
evaluated (result marked *partial*); known email services' includes are not
expanded. Limits: 10 DNS-querying terms and 2 void lookups (RFC 7208 §4.6.4),
10 MX hosts, include-loop detection, depth 10 — plus a backstop of **150 DNS
queries and 20 s per target**, so a hostile record can't stall a scan. Mail
records are looked up on the host, then once on its **registrable domain**
from the Public Suffix List (`www.api.example.com` → `example.com`,
`www.example.co.uk` → `example.co.uk`; private entries are respected, so
`blog.user.github.io` → `user.github.io`, never `github.io`). An MX host whose
A or AAAA lookup failed while the other succeeded is marked *incomplete*.

### Network requests each option makes

| Option | Requests | To whom |
|---|---|---|
| *(default)* | HTTP baseline + up to 10 probes, DNS (CNAME/A/AAAA), one TLS handshake, 10 JARM handshakes (+1 JA3S handshake only if JARM gets no answer) | the target; your DNS resolver |
| *(default)* | AWS and Google published IP-range lists, plus Google Cloud's customer list to subtract from Google's (once per run) | ip-ranges.amazonaws.com, gstatic.com |
| `--http-only` | HTTP baseline + probes only | the target |
| `--passive` | HTTP baseline only, DNS (CNAME/A/AAAA), one TLS handshake — no probes, no JARM/JA3S | the target; your DNS resolver |
| `--asn` | DNS TXT lookups per /24 and per ASN | **Team Cymru** (third party) via your resolver |
| `--asn-db <file>` | none (local file) | — |
| `--mail-intel` | DNS MX/TXT/A/AAAA lookups for the domain, its mail hosts and SPF includes (≤150 per target) | your DNS resolver / the domains' nameservers |
| `--nmap` | TCP port scan | the target |
| `--proxy` | routes the HTTP requests and the AWS/Google IP-range downloads (v2.18.0) | your proxy |

## Evidence states (explainable confidence)

Every result now says, for each confidence category (CNAME, TLS certificate,
IP range / network, HTTP, Blocking observed), which of these applies — in the terminal
(`Evidence:` line), JSON (`confidenceExplanation`), CSV (`evidence_states`)
and the HTML report:

| State | Meaning |
|---|---|
| matched | checked, points to a CDN/WAF |
| partial | weaker evidence (blocking with no vendor named; inconclusive differences) |
| no match | checked successfully, nothing found |
| not applicable | can't exist for this target (no CNAME on an apex domain) |
| not checked | skipped (`--http-only`, `--passive`, a plain-HTTP port, an opt-in lookup not enabled; for *Blocking observed*: no probe was sent or compared) |
| failed (unknown) | the lookup or connection failed — **not** evidence of absence |

Before v2.10.0 a failed TLS connection and a certificate from an unrelated
CA looked identical. The same distinction applies to mail records: *none
published*, *null MX*, and *lookup failed* are separate statuses.

## Port scanning (`--nmap`)

- **Nmap when available.** Runs `nmap -p <ports> [--nmap-args] -oX - <host>`
  through `execFile` with an argument array (no shell, so no command
  injection from targets or ports), and parses the XML with
  `fast-xml-parser`. Only open ports are kept.
- **Built-in fallback.** If the `nmap` binary isn't on `PATH`, the tool
  prints a warning and runs a plain TCP connect check over the same
  `--ports` list using Node's `net` module. It reports open ports only — no
  service or version detection — and is capped at 1024 ports (use Nmap for
  bigger ranges).
- `--ports` is validated before any scanning starts (`99999`, `90-80`,
  `80;rm` etc. are rejected).
- `--nmap-args` is **allowlisted**: only flags that change *how* the one
  authorized target is scanned are accepted — `-sT -sS -sV -sU -Pn -n -R -F
  -O --open --reason --version-light --version-all --osscan-guess -T0…-T5`
  and `--version-intensity --top-ports --max-retries --min-rate --max-rate
  --min/max-parallelism --host-timeout --scan-delay --max-scan-delay
  --min/max/initial-rtt-timeout` with a validated value. Refused: extra
  targets (a bare `10.0.0.0/8`, `-iL`, `-iR` — they would bypass the
  authorization gate), output/resume flags (`-oN`, `-oA`, `--append-output`…),
  NSE scripts (`--script`, `-sC`, `-A`) and anything that loads files.
- Runs in parallel with the DNS/TLS/JARM layer and still runs with
  `--http-only`. Covered by the authorization gate like every other scan.
- Results appear in the terminal (`Ports  :` line), the HTML report (port
  badges per target), CSV (`portscan_engine`, `portscan_ip`, `open_ports`)
  and JSON (`nmapScan`).

## Correlation & Discrepancy Engine

Rather than four independent scanners, `discrepancyEngine.js` cross-checks
them against each other — including whether they agree on **which vendor**
it is. `vendors.js` maps each layer's wording ("Cloudflare (Cloudflare
Inc.)", "Cloudflare", "AWS CloudFront / ACM", "Kona SiteDefender (Akamai)")
onto one vendor key. A WAF with a key is one whose edge footprint (CNAME
suffix, IP range or certificate issuer) this tool can see; appliances and
plugins (ModSecurity, F5 BIG-IP, FortiWeb, Wordfence, ...) have none.

- **`POTENTIAL_ORIGIN_EXPOSURE`** (v2.16.0; was `CRITICAL_ORIGIN_LEAK`) —
  HTTP layer names a WAF vendor whose edge this tool can see, but neither
  DNS (CNAME/IP/ASN) nor a strong TLS certificate match shows any edge. The
  site *may* be reachable without passing through its WAF. This is absence
  of evidence and is **never verified** (wafsniffer doesn't connect to the
  origin), so it is never Critical: **Medium** by default, **High** only
  when `--asn`/`--asn-db` shows every resolved IP belongs to an ordinary
  hosting/ISP network. Common innocent causes: providers without published
  IP ranges, custom certificates, apex domains without a CNAME. Not raised
  for WAFs that normally run on regional load balancers with no visible
  edge — AWS WAF on an ELB/ALB, Azure Application Gateway, Google Cloud
  Armor (v2.16.2); those get `NO_EDGE_FOOTPRINT` instead.

Every finding carries `basis` (what kind of evidence it is), `alternatives`
(other explanations) and `verify` (what to check by hand). JSON includes all
three; the HTML report shows them under "Other explanations & what to
check"; for Medium and worse, the terminal prints `alternatives` and
`verify` (as "Could also be:" and "Check:").
- **`VENDOR_MISMATCH`** (medium) — HTTP names one vendor, transport evidence
  points to a different one. Often a layered setup, but worth checking.
- **`ORIGIN_CERTIFICATE_SERVED`** (medium, v2.16.2) — the server presented a
  CDN's origin-only certificate (e.g. Cloudflare Origin CA). The CDN edge
  never shows it, so this connection reached the origin directly.
- **`NO_EDGE_FOOTPRINT`** (info) — an appliance/plugin WAF with no edge
  signal. That's expected, so it is **not** reported as a bypass.
- **`RANGE_DATA_UNAVAILABLE`** (info, v2.18.0) — the AWS/Google IP list
  could not be downloaded this run, so the site's addresses weren't checked
  against it; replaces a false `POTENTIAL_ORIGIN_EXPOSURE` in that case.
- **`TRANSPORT_UNCHECKED`** (info, v2.18.0) — a WAF was named over HTTP, but
  the DNS lookup failed, so nothing could be compared.
- **`LAYERED_PROTECTION`** (info) — an appliance/plugin WAF, with a CDN
  visible at the transport layer (WAF most likely sits behind the CDN).
- **`HIDDEN_CDN`** — transport layer shows known CDN infrastructure, but no
  WAF signature matched at the HTTP layer (passive CDN, or an
  unrecognized WAF ruleset).
- **`TLS_BEHAVIORAL_ANOMALY`** — TLS cert matches a known CDN, but active
  TLS fingerprinting got no usable response (anti-scan behavior, or an
  unusual edge config).
- **`KNOWN_MALICIOUS_TLS_PROFILE`** — JARM hash matches the reference
  database (e.g. a default Cobalt Strike team server).
- **`CONSISTENT_WAF_DEPLOYMENT`** — HTTP and transport agree on the same
  vendor; the "good news" case.

With `--http-only`, DNS/TLS are never checked, so the absence-based rules
(origin leak, no edge footprint, mismatch) are not applied at all.

## Confidence & risk scoring

`scorer.js` implements the specified weighted matrix, with two categories
using **partial credit** based on evidence strength rather than a flat yes/no:

| Signal | Weight | Partial credit? |
|---|---|---|
| CNAME match | 40% | No — binary (a domain's CNAME either points at a known provider's own domain or it doesn't) |
| TLS certificate match | 35% | No — binary (strong issuer match only, see below) |
| IP range match | 15% | No — binary |
| HTTP evidence | 10% | **Yes** — full weight for a named signature, half for blocking with no vendor named, a quarter for response differences only |

**Observed blocking (v2.13.0).** That matrix measures evidence of a CDN/WAF
*edge*. A WAF running on the server itself (a hosting provider's firewall,
ModSecurity, an appliance) has no edge, so a site that blocked several
attack probes used to score under 10% — read as "probably no WAF", which
was wrong. Blocking is now scored as its own line of evidence:

| Observed | Score |
|---|---|
| A vendor's block page matched on a probe response | 90% |
| 2 different probes blocked (403/406/419/501/999) while normal requests passed | 55% |
| 3 / 4 / 5+ different probes blocked | 65% / 75% / 85% |
| 1 blocked probe, or response differences only | 0% (inconclusive) |

The final confidence is the **stronger** of the two lines (not their sum).
The breakdown and evidence list show which one decided it ("Blocking
observed"), and a header claim alone — the origin-leak case — still scores
low, because nothing was seen being blocked.

**Design correction from an earlier pass:** the TLS category used to be
"TLS cert **or JARM** match" — bundling a JARM reference-database hit into
the same signal as a certificate-issuer match. That was a category error:
`jarmReferenceDatabase.js` only contains known **malicious/C2** fingerprints,
so a match there is a security *risk* finding, not corroboration that a
legitimate CDN/WAF vendor is present. It already correctly feeds `risk` via
`KNOWN_MALICIOUS_TLS_PROFILE` — it no longer also inflates `confidence`.
The TLS confidence category is now issuer-match-only.

**CNAME not applicable.** If DNS resolved the host but there is no CNAME at
all (apex domains, plain A records), the CNAME category is dropped and the
other weights are rescaled to 100%, instead of capping the site at 60%. A
CNAME that exists but points somewhere unknown still scores 0.

**Generic CAs don't count.** A Google Trust Services certificate used to
score the full 35% as a "TLS match", even for a Cloudflare site — e.g. an
earlier scan of a Cloudflare-fronted test site scored 60%. Only strong issuer matches count now;
the same scan scores 42% ((15 + 10) / 60).

Confidence and risk are **independent axes** — you can be highly confident
a WAF exists at the HTTP layer (high %) while simultaneously flagging a
possible bypass (`POTENTIAL_ORIGIN_EXPOSURE`).

**HTTP-only mode** (`--http-only`): DNS/TLS/IP aren't checked, so the edge
score can't exceed the HTTP weight, but observed blocking is scored on its
own (up to 90%). The explanation says what that means: confidence reflects
HTTP evidence only and doesn't show whether a CDN is in front.

## CIDR / range scanning safety

- CIDR blocks are **refused** unless authorization is confirmed
  (interactive prompt or `--i-have-permission`) — enforced inside
  `scannerPipeline.js` itself, not just the CLI layer.
- Hard-capped at 1024 expanded hosts per block (a `/16` is rejected outright
  — split into smaller blocks or explicit runs).
- Addresses are validated strictly: every octet 0-255, no leading zeros,
  prefix 0-32. (Before v2.7.0, `999.999.999.999/30` silently expanded to
  real, unrelated addresses.)
- Duplicate targets (including hosts in overlapping blocks) are scanned once.
- `--threads 1` (set by `-T 0`/`-T 1`, or explicitly) is fully sequential — the stealth mode.
  `--delay` applies with any `--threads` value: it is the pause before each
  request within a target's scan (v2.18.1: this paragraph used to say
  otherwise).

## Proxy support — current scope

`--proxy` accepts **HTTP/HTTPS proxy URLs only** (e.g. `http://127.0.0.1:8080`).
`socks://`/`socks5://` is rejected with a clear error at startup — the
project previously claimed SOCKS support here, but the pinned `undici`
version's `ProxyAgent` doesn't actually support it (confirmed directly:
constructing it with a `socks5://` URL throws `Invalid URL protocol`).
Rather than silently crash on that (which it used to do — see CHANGELOG),
invalid protocols are now caught at CLI startup with a specific message.

**Scope.** A valid `http://`/`https://` proxy covers the HTTP requests in
`detector.js` (passive signature checks + active multi-vector probing) and,
since v2.18.0, the AWS/Google IP-range downloads. It does **not** cover:
- DNS resolution (`intel/dns.js`)
- TLS certificate inspection (`intel/tlsCert.js`)
- JARM/JA3S active fingerprinting (`intel/fingerprint/`, raw TCP sockets)
- Port scanning (`--nmap`, `intel/nmapScanner.js`)

Those always connect directly to the target, regardless of `--proxy`.

## Rate-limit-adaptive backoff

A 429 response mid-scan parses Retry-After
(both delay-seconds and HTTP-date formats,
per RFC 9110 §10.2.3) and waits that long before continuing,
capped at 30s. Repeated occurrences escalate an exponential
fallback backoff.

A 429 on a **normal** comparison request (v2.17.0) means the site is
rate-limiting this client, not reacting to a payload: the tool waits
(Retry-After, or 2 s), asks once more, and if it is still 429 skips the
related probes and counts it toward the early stop below. The report then
suggests re-running slower (`-T 1` or `--delay 3000`).

Active probing also stops early, instead of sleeping or timing out through
every remaining probe, when:
- the target returns **3 rate-limit (429) responses in a row**, or
- **3 probes in a row fail at the network level** (connection reset or
  timeout) while normal requests work — typical of a WAF that drops or
  tarpits suspicious requests. This is reported as an inconclusive reason.

DNS lookups use a 3-second timeout with 2 tries, so a broken nameserver
can't stall a scan.

## Testing

```bash
npm test                   # Jest (unit + integration) + node:test (JARM/JA3S)
npm run test:coverage      # the same, with Jest coverage and its minimum (as in CI)
npm run test:fingerprint   # just the JARM/JA3S port validation
npm run audit              # known vulnerabilities in runtime dependencies
```

CI runs lint, the tests with a **coverage floor** (statements 79 %, branches
72 %, functions 82 %, lines 80 %; measured ~83 % lines in v2.14.0) and the
dependency audit on Linux and Windows with Node 20/22/24/26, on every push and weekly. The JARM code is
covered by the node:test suite and left out of Jest's coverage numbers.
`test/fixtures/tls/` holds a throwaway self-signed certificate used only to
test certificate inspection against a real local TLS server.

567 Jest tests + 9 node:test tests, all passing as of v2.18.2 (Node 20.19+), including
a CI-safe integration suite (test/jest/integration.test.js) that spins up
a real local HTTP server per test and exercises the full scanTarget()
pipeline.

## Honesty notes (things this tool does NOT claim)

- **No fabricated JARM hash database.** Only 2 entries (documented,
  multi-source-cited Cobalt Strike default fingerprints) — CDN vendor
  JARM values are not reliably published/stable, so none are included.
  CDN identification relies on DNS/TLS-cert evidence instead.
- **IP range snapshots drift.** Cloudflare/Fastly ranges are embedded and
  dated, and so are three hosting platforms (v2.17.0): Vercel (its
  networks registered at ARIN — partly announced through Amazon's AS16509,
  so an ASN lookup alone reads them as "Amazon cloud"), Netlify's and
  GitHub Pages' documented apex addresses; AWS/Google ranges are fetched live with graceful fallback. Treat
  matches as a signal, not a permanent ground truth. "Google" means Google's
  own services: Google Cloud customer ranges (`cloud.json`) are subtracted,
  as Google advises, so a server rented on Google Cloud isn't counted as an
  edge (v2.15.2). A Cloud Armor / Cloud CDN load balancer is in customer
  ranges too, so it is identified by CNAME/HTTP evidence, not by IP.
- **Akamai, Azure, and Imperva/Incapsula have NO IP-range matching at
  all** — investigated and deliberately excluded, not an oversight. Akamai
  publishes no official public range list (only third-party scrapes or an
  authenticated customer-only API); Azure's official data requires
  scraping a rotating download page with no stable API; Imperva's requires
  authenticated account access. Adding any of these would mean either
  fabricating authority for unverified data or depending on a fragile
  scraper — both against how this project handles data elsewhere. All
  three are still detectable via CNAME-suffix matching. See the top of
  `intel/providerRanges.js` for the full reasoning. With `--asn`/`--asn-db`,
  Akamai and Imperva are also recognised by their network (ASN).
- **`--signatures` custom dataset applies to the active scan** (not just
  `--list`/`--test` name resolution).
- **`--proxy` doesn't do what you might assume.** See the dedicated
  "Proxy support — current scope" section above — HTTP-layer only, no
  SOCKS (despite an earlier version of this README claiming otherwise).

## Attributions & Acknowledgments

### Directly derived from (code/data extracted or ported)

| Project | What was taken | License | How |
|---|---|---|---|
| [EnableSecurity/wafw00f](https://github.com/EnableSecurity/wafw00f) | 172 WAF signature rules (`src/signatures.json`) — which headers/cookies/body patterns/status codes identify each vendor | BSD-3-Clause | Programmatically extracted from the real Python plugin source (AST-parsed, not hand-copied), preserving the original AND/OR detection logic and priority order. See `src/signatures.js`'s header comment for the extraction approach. |
| [salesforce/jarm](https://github.com/salesforce/jarm) | The JARM active TLS fingerprinting algorithm (`src/intel/fingerprint/`) — cipher suite lists, extension byte layout, probe definitions, hash formula | BSD-3-Clause | Ported to Node.js from the reference `jarm.py`, with every cipher/extension byte constant extracted programmatically from the source (not hand-typed) to guarantee fidelity. Verified during development by running the actual Python tool against live hosts and diffing output byte-for-byte against this port — identical results. |

Both are open-source, permissively licensed, and used exactly as their
licenses allow — their copyright notices and full BSD-3-Clause texts are in
[`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md), and every derived file
carries a notice pointing there. No other code was copied from any other
project.

### Everything else in this project is original

The CLI, orchestrator, multi-vector active probing engine, response-diffing
logic, DNS/CNAME intelligence layer, TLS certificate inspection, the
Correlation & Discrepancy Engine, the weighted confidence/risk scorer, the
concurrency pipeline with CIDR safety caps, the ethics gate, all exporters
(JSON/CSV/HTML with SVG charts), and the full test suite were designed and
written for this project — none of it exists in wafw00f, JARM, or any other
referenced project.

### npm package dependencies (installed, not modified/copied)

| Package | Used for | License | Author |
|---|---|---|---|
| [commander](https://github.com/tj/commander.js) | CLI argument parsing | MIT | TJ Holowaychuk & contributors |
| [chalk](https://github.com/chalk/chalk) | terminal colours | MIT | Sindre Sorhus |
| [figlet](https://github.com/patorjk/figlet.js) | ASCII banner | MIT | Patrick Gillespie |
| [undici](https://github.com/nodejs/undici) | HTTP proxy agent | MIT | Node.js contributors |
| [fast-xml-parser](https://github.com/NaturalIntelligence/fast-xml-parser) | parsing Nmap's XML output (added in v2.6.0) | MIT | Amit Gupta (NaturalIntelligence) |
| [tldts](https://github.com/remusao/tldts) | registrable domain via the Public Suffix List, for `--mail-intel` (added in v2.14.0) | MIT (bundled PSL data: MPL-2.0) | Thomas Parisot, Rémi Berson |

Dev: jest, eslint, @eslint/js (all MIT).

### Contributions log

| Version | Who | What |
|---|---|---|
| 2.6.0 | Project maintainer | Fixed the broken Nmap integration, the unescaped HTML report and the `--ports` option; added the built-in TCP fallback, `vendors.js`, vendor-agreement rules, strong/weak TLS issuer classes and CNAME rescaling; tests and docs. All new code is original — the only third-party addition is the `fast-xml-parser` npm dependency listed above. See `CHANGELOG.md` 2.6.0. |
| 2.7.0 | Project maintainer | Fixes from an external code review (POST baseline fallback, CIDR validation, TLS port, inconclusive verdict, IP-range prefix validation, 2 MB response cap) plus a performance/reliability audit (early stops, DNS timeout, proxy-agent reuse, `-T 0` bug, caching). All original code; no new dependencies. See `CHANGELOG.md` 2.7.0. |
| 2.8.0 | Project maintainer | Rebuilt HTML report (key findings, verdicts, confidence breakdown, sortable/filterable table, collapsible details, CSP), sample report and screenshots in `docs/`. All original code; no new dependencies. See `CHANGELOG.md` 2.8.0. |
| 2.9.0 | Project maintainer | Optional ASN lookup (`--asn`, `--asn-db`) wired into the correlation engine, scoring and all outputs; IP-literal DNS fix; SNI fix. Original code; no new dependencies. Uses (does not bundle) Team Cymru's IP-to-ASN DNS service and the iptoasn.com public-domain data format. See `CHANGELOG.md` 2.9.0. |
| 2.10.0 | Project maintainer — Following an external review's plan (trimmed) | `--mail-intel` (MX, bounded SPF, provider-aware origin hints), per-layer evidence states and confidence explanations, DNS query/time budgets, reporting in all four formats. Original code; no new dependencies; mail-provider suffixes are the providers' own documented domains. See `CHANGELOG.md` 2.10.0. |
| 2.11.0 | Project maintainer — Verifying and fixing an external code review | `--nmap-args` allowlist, ReDoS fixes (3 bundled wafw00f-derived patterns rewritten; custom files checked in a killable worker), redirect guard + credential stripping, stricter Generic WAF rule, CSP script hash, strict CLI options and other fixes. Original code; no new dependencies. See `CHANGELOG.md` 2.11.0. |
| 2.12.0 | Project maintainer | `--fail-on` CI mode with documented exit codes, GitHub Actions example. Original code; no new dependencies. See `CHANGELOG.md` 2.12.0. |
| 2.13.0 | Project maintainer | "Observed blocking" as a separate line of confidence evidence for on-server WAFs. Original code; no new dependencies. See `CHANGELOG.md` 2.13.0. |
| 2.14.0 | Project maintainer — Verifying and fixing an external review | Redirect guard rebuilt (connect-time check, numeric IPv6 incl. embedded IPv4), IPv6 provider ranges, conservative origin-hint levels, registrable-domain detection, partial-resolution states, failed-CNAME fix, DNS/TLS tests, coverage floor, dependency audit (undici updated). Original code; new dependency `tldts` listed above. See `CHANGELOG.md` 2.14.0. |
| 2.14.1 | Project maintainer | HTTP layer uses undici's own `fetch` (fixes "fetch failed" with newer Node); clearer network errors. See `CHANGELOG.md` 2.14.1. |
| 2.15.0 | Project maintainer | Bug-hunt round: retry regression, `--timeout` covers connecting, network layers follow same-site redirects (false origin-leak fix), probes never sent to another site, target validation. See `CHANGELOG.md` 2.15.0. |
| 2.15.1 | Project maintainer | User guide (`docs/GUIDE.md`) with an `example.com` walkthrough, local demo site (`examples/`), two output clean-ups. Original content. See `CHANGELOG.md` 2.15.1. |
| 2.15.2 | Project maintainer | Google Cloud customer ranges no longer count as a Google edge; two CNAME patterns removed; custom-signature validation; stable ReDoS limit; Generic WAF counted correctly in summaries; CSV verdict column; guide section on every layer. See `CHANGELOG.md` 2.15.2. |
| 2.16.0 | Project maintainer — Verifying and fixing an external review | Initial-target DNS guard (`--allow-internal`), graded `POTENTIAL_ORIGIN_EXPOSURE` (never Critical unverified), HTTP-only explanation, incomplete origin-hint status, per-finding alternatives/verify, detection benchmark (`bench/`). Original code. See `CHANGELOG.md` 2.16.0. |
| 2.16.1 | Project maintainer | Re-evaluation of 2.16.0: TLS/JARM/JA3S and nmap now go through the redirect guard, Windows `npm run bench` fix, ASN coverage for High, print opens all sections, nmap IPv6 fix. Original code. See `CHANGELOG.md` 2.16.1. |
| 2.16.2 | Project maintainer — Verifying and fixing an independent review by three reviewers | False-positive rules (signature context, block re-check), credential leak after cross-origin redirects, JSON memory bomb, ReDoS inputs, output injection, CLI entry point/prompt/delay fixes, benchmark 51 cases, sample-report generator. Original code. See `CHANGELOG.md` 2.16.2. |
| 2.17.0 | Project maintainer — From the maintainer's own test scans | Vercel / Netlify / GitHub Pages edge detection, 429 back-off and "Skipped" probes, https→http hint, `--passive` mode. Original code. **Data from other parties (facts, not code):** Vercel's network list from ARIN's public registry (RDAP); Netlify's and GitHub Pages' apex addresses and CNAME names, and the `server`/`x-vercel-id`/`x-nf-request-id` headers, from those vendors' own documentation — listed in `THIRD_PARTY_LICENSES.md`. Dev-only dependency overrides (`glob`, `minimatch`) for an npm advisory. See `CHANGELOG.md` 2.17.0. |
| 2.17.1 | Project maintainer — From the maintainer's own test reports | Report wording: passive-mode limitation, JARM on plain-HTTP targets, "only on a site you are allowed to test" next to `-a` advice. Original code. See `CHANGELOG.md` 2.17.1. |
| 2.18.0 | Project maintainer — Fixing a second independent review by three reviewers | Detection: clean twins for GET probes, block pages need new vendor text, noise re-check for changing pages, validated + exact certificate issuers, "CDN/edge identified" verdict, unavailable range data and failed DNS no longer raise exposure findings, harder benchmark (84 cases + 9 cross-layer cases). Security: nested-repetition ReDoS refusal, sanitized signature text, passive = 1 request, no probes when the page is rate-limited, bounded JSON parsing, CIDR expansion after the prompt, proxy for range downloads. CLI/outputs: risk "Not assessed" with `--http-only`, `--fail-on` checks, quoted targets refused, `-o -.json`, unsupported extensions refused, text limits, `NO_COLOR`, Windows in CI. Original code; Vercel /16 registrations re-checked in ARIN's public registry. See `CHANGELOG.md` 2.18.0. |
| 2.18.1 | Project maintainer — Fixing a third independent review (detection and outputs) | Detection: probe matches need new evidence, platform headers need two blocked probes, text-only rules on the normal page only with block statuses, CDN fingerprints no longer stop probing, 429-on-attacks / limiter-twin / non-repeating blocks not counted, AWS WAF / Akamai / Azure Front Door re-arranged, status rules for DenyALL / WebKnight reachable, edge-specific cross-layer findings, IP-literal range gaps, localhost as loopback. Outputs/CLI: edge label and counts apart, n/a averages, credential-over-http warning, `--list -o` refused, `-x.txt` is a file, passive disclaimer, docs corrected. Original code; signature re-arrangements listed in `THIRD_PARTY_LICENSES.md`. See `CHANGELOG.md` 2.18.1. |
| 2.18.2 | Project maintainer — Fixing a fourth independent review (detection) | Every block verified with back-to-back repeats of the probe and its clean twin (alternating/token-bucket limiters, flaky backends); vendor text on same-status responses must replace the page and repeat; rejected blocks give no confidence; a CDN fingerprint is never the WAF (Generic WAF behind it, edge platforms listed apart, inconclusive kept); Cloudflare/ArvanCloud/Azion headers are platforms and a new Cloudflare WAF entry names Cloudflare's block page; AWS WAF, Wallarm and SecureSphere no longer raise false exposure findings; benchmark with repeated random scenarios, edge-aware scoring and 12 new cases. Original code; the Cloudflare WAF block-page entry is wafsniffer's own (listed in `THIRD_PARTY_LICENSES.md`). See `CHANGELOG.md` 2.18.2. |

### Executive HTML report features
`-o report.html` writes one self-contained file (no CDN, fonts or
libraries; a strict Content-Security-Policy blocks all network access) with:

- **Key findings** — critical, high and medium issues first, in plain
  language, linked to the target they're about.
- **Verdict badges** — WAF detected / Generic WAF/IPS / CDN/edge identified /
  Inconclusive / No WAF found / No signature (passive) / Scan failed.
- **Confidence breakdown** — a stacked bar per target showing how much came
  from CNAME, TLS certificate, IP range and HTTP evidence.
- **Results table** — sortable columns, a search box (targets, WAFs, IPs,
  CNAMEs, providers, certificate issuers, finding codes) and filters
  (Needs attention / WAF found / Inconclusive / Failed). Click a row to jump
  to its details.
- **Collapsible detail cards**, worst first; critical/high ones open by
  default. Copy buttons for IPs and JARM hashes.
- Charts for risk, verdicts and vendors; light/dark mode (follows the
  system setting, remembered per browser); a print/PDF layout that expands
  every card.
- Works without JavaScript and stays fast at the 1024-target CIDR cap.

Every value that comes from a scanned target is HTML-escaped, including
attribute values.

## Signature rules (how matches are counted)

**When a rule group may count (v2.16.2).** Many inherited patterns used to
fire on ordinary pages (a blog post mentioning a vendor, a load balancer's
cookie, an application's own error page). Now:

- groups with a `status` or `blocked` condition describe a **block**, so they
  count only on a probe that was blocked compared with a clean request;
- groups made only of page text (`body`, `reason`) describe a **block or
  error page**: on the normal page they count only if it is an error page
  (status 400 or above), on a probe only if it was blocked, or its response
  changed **and** the text is new — not also on the clean comparison page
  (v2.18.0: a footer naming a vendor plus a rotating widget used to give 90%);
- header and cookie groups are vendor fingerprints and count anywhere.

**Since v2.18.1** a probe match must bring **new evidence**: conditions other
than status that are on neither the clean twin nor the extra clean samples.
A platform header (Envoy, Varnish, OpenResty, `Via: 1.1 google`…) that is on
every response names that platform only after at least two blocked probes,
never after one application 403. Text-only groups on the normal page count
only with typical block statuses (400, 403, 406, 419, 501, 503, 999), so a
404 page with "Safeline Logistics" in its footer is not SafeLine. A 429 on
attacks only, a blocked probe whose clean twin is blocked too (a rate
limiter), and a block that does not repeat when the probe is re-sent (one
bad backend behind a balancer) are not counted as WAF blocks.

A match on a probe counts as "block page seen" (worth 90%) only when that
probe was really blocked, or vendor page text that the clean page doesn't
have appeared on a changed response. A header that merely shows up on a
probe response does not.

**Platform fingerprints (v2.18.0).** Signatures with `"kind": "edge"` (CDNs,
hosting platforms, load balancers, caches, proxies — Netlify, Fastly,
CloudFront, Varnish, Envoy…) identify the platform, not an active WAF. If
only those match and nothing is blocked, the verdict is **edge**
("CDN/edge identified"; "blocking not tested" with `--passive`); with
blocking or a block page it is **detected**. Since v2.18.1 a CDN fingerprint
no longer stops the probes, so a WAF behind CloudFront or Fastly is still
tested, and the cross-layer findings for an edge verdict are CDN findings
(`CDN_CONFIRMED`, `EDGE_NOT_CORROBORATED`, `EDGE_NOT_VERIFIABLE`), never WAF
findings. AWS WAF, Akamai and Azure Front Door are now separate entries.

**Since v2.18.2** a CDN or hosting fingerprint is never reported as the WAF:
blocking behind Fastly or CloudFront is a **Generic WAF**, with the platform
listed apart ("CDN/edge : Fastly (platform, not the WAF)"), and one blocked
probe behind a CDN stays *inconclusive*. Only a platform's **own** block rule
(OpenResty + 403, Envoy + blocked, on at least two verified blocks) or its
block page names it. Cloudflare, ArvanCloud and Azion headers are on every
response through those CDNs, so they are platform fingerprints too;
**Cloudflare WAF** is named from Cloudflare's block page on a blocked probe or
the `cf-mitigated` challenge header.

**Every block is verified** (v2.18.2): the same probe is sent twice more, back
to back, then its clean twin twice. Only "blocked, blocked, passed, passed"
counts; a limiter that rejects every second request, a token bucket or one
bad backend behind a balancer can't produce that. Vendor text on a probe
answered with the same status as its clean twin (a 200 block page) must
replace the page (few words in common with at least three clean responses)
and appear again on two repeats of the probe — a rotating "partners" box
naming Barracuda does neither.

**Not detected by design:** a WAF answering attacks with 429 (reported
*inconclusive*), a bare 400/503 with no vendor text, an **unknown** block page
served with status 200 (on any page, stable or changing — only known vendor
block pages are recognised with status 200), and a WAF that **redirects**
attacks (302 to a block page on its own or another site): an application
redirecting bad input to an error or login page looks the same — see
[`bench/README.md`](bench/README.md).

## Detection benchmark

`npm run bench` scans simulated local sites with **known ground truth**
(no network): look-alikes without a WAF (rate limiting, CSRF protection,
hotlink protection, strict APIs, an app's own "Access denied" page, common
web stacks) and WAFs that block in different ways. It prints true/false
positives and negatives, precision, recall and false-positive rate, and it
runs in the test suite, so a new false positive fails the build. Current
result (v2.18.2): 92 cases, **0 false positives**, 4 documented misses
(recall 71.4% with them counted), plus 18 cross-layer cases that all pass.
Scenarios with random behaviour (flaky backends, token buckets, rotating
text, changing pages) are run several times each (`--repeat N` for more).
The second independent review added changing and echoing pages and
applications that reject unknown input; 2.17.1 gave 5 false positives on
such pages. (An independent
review in v2.16.2 added 18 harder look-alike cases — application error
pages, request-count bans, load-balancer cookies, proxy headers, pages
*mentioning* vendors. The previous version produced 16 false positives on
them; the "0 false positives" claimed for 33 cases only held because those
cases were missing.)
`node bench/run.js --targets my-targets.json --i-have-permission` measures
the same on your own labelled, authorized targets. Details:
[`bench/README.md`](bench/README.md).

## Ethical / legal note

This tool performs active reconnaissance: probes designed to trigger WAF
rules, raw non-standard TLS handshakes, and optional multi-host scanning.
Only run it against systems you own or are explicitly authorized to test.

## License

wafsniffer is released under the [MIT License](LICENSE). The wafw00f-derived
signature data (`src/signatures.json`) and the JARM-derived fingerprinting
code (`src/intel/fingerprint/`) remain under their original BSD-3-Clause
licenses — see [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md).
