# Changelog

## 2.18.2 (fourth independent review: detection)

Changes made by Claude (Anthropic AI assistant) at the project owner's request, fixing all ten findings of a fresh detection reviewer on 2.18.1 (rated 6/10). Original code; no new dependencies. Regression tests: `test/jest/v2182Fixes.test.js` (19 tests); the benchmark grew from 84 to 92 cases and from 14 to 18 cross-layer cases, and random scenarios now run several times.

- **R-01 (high).** A limiter rejecting every second request (or a token bucket) answering 403 was a Generic WAF at 85%: the re-checks (twin, then probe) fell in step with it. Every block is now verified by sending the probe twice more back to back, then its clean twin twice back to back; only "blocked, blocked, passed, passed" counts.
- **R-02 (high).** A rotating box that sometimes names Barracuda, SafeLine or Sophos was that vendor's WAF at 90% (40/40 scans). Extra clean samples of a changing page are now kept; vendor text on a probe answered with the same status as its clean twin must be absent from at least three clean responses, the page must be **replaced** (few words in common with them), and the text must appear again on two repeats of the probe. Known 200 block pages (F5 ASM) are still found.
- **R-03 (high).** Blocks rejected as inconsistent no longer raise confidence (they are not listed as blocked probes, and the blocking evidence is 0); the reason names the probes.
- **R-04 (medium).** A WAF behind a CDN was credited to the CDN ("detected: Fastly"). CDN/hosting fingerprints are kept apart (`edge` field): blocking behind Fastly or CloudFront is a **Generic WAF**, with "CDN/edge : Fastly (platform, not the WAF)" in the text report and "behind Fastly (CDN/edge)" in the HTML; the blocking reasons are always shown, and `CDN_CONFIRMED` says that an unnamed WAF behind the CDN blocked probes. A platform's own block rule (OpenResty + 403, Envoy + blocked) still names it.
- **R-05 (medium).** Every counted block is re-checked (was: the first three, once each); a random-403 backend gave a Generic WAF in 1–4% of scans, now 0 in the repeated benchmark.
- **R-06 (medium).** `AWS WAF (Amazon)` and Wallarm can run without an edge; Imperva SecureSphere (on premises) is not the Incapsula edge — no false `POTENTIAL_ORIGIN_EXPOSURE`.
- **R-07 (medium).** A CDN fingerprint no longer hides inconclusive evidence: one blocked probe or a ban behind Fastly stays *inconclusive*, with its reasons.
- **R-08 (low).** Cloudflare, ArvanCloud and Azion headers (on every response through those CDNs) are platform fingerprints (`kind: "edge"`), so a Cloudflare site is probed like any other; a new **Cloudflare WAF (Cloudflare Inc.)** entry names Cloudflare's WAF from its block page on a blocked probe or the `cf-mitigated` challenge header.
- **R-09 (low, documented).** README and `bench/README.md` now say that unknown 200 block pages are missed on any page, and that WAFs redirecting attacks are not detected (an application redirecting bad input looks the same).
- **R-10 (low).** Benchmark: a result naming only CDN platforms is a miss; `expectVerdict`; `repeat` per scenario and `--repeat N`; new cases (alternating limiter, token bucket, flaky backend, rotating vendor text, Cloudflare CDN only, WAF behind Fastly, Cloudflare block page; cross-layer AWS WAF on ALB, SecureSphere, Wallarm, Generic WAF behind CloudFront).

## 2.18.1 (third independent review: detection and outputs)

Changes made by Claude (Anthropic AI assistant) at the project owner's request, fixing the findings of a third review by fresh reviewer agents on 2.18.0 (detection 16 findings, outputs/CLI/docs 23 findings). Original code; no new dependencies. Regression tests: `test/jest/v2181Fixes.test.js` (36 tests); cross-layer benchmark cases grew from 9 to 14.

**Detection**
- **D-01 (high).** A platform header that is on every response (Envoy, Varnish, OpenResty, `Via: 1.1 google`) plus one application 403 used to name that platform as the WAF. A probe match must now bring **new evidence** (conditions other than status that are on neither the clean twin nor the extra clean samples); a platform-only match names the vendor only after at least two blocked probes, and never when the run was a client ban or the blocks did not repeat.
- **D-02 (high).** Vendor text that is on the clean page (a footer naming Sophos or Barracuda) no longer counts on a blocked probe either.
- **D-03 (high).** The noise re-check hid real changes: a known 200 block page (F5 ASM) on a page with a rotating widget was missed. Whether the response changed is now decided before noise filtering for block-page text.
- **D-04 (high).** A CDN fingerprint (CloudFront, Fastly, Netlify…) found on the normal page stopped the probes, so a WAF behind it was never tested. Only a non-edge passive hit skips probing, and the early stop ignores edge fingerprints.
- **D-05 / D-06.** Signature classes fixed: new **AWS WAF (Amazon)** entry (the `X-Blocked-By-WAF` rule moved out of AWS ELB); `xVarnish-WAF` is a WAF; `AkamaiGHost` is now **Akamai CDN** (edge) instead of Kona SiteDefender; Azure Front Door and Vercel are edge; Citrix NetScaler, ExpressionEngine and Barracuda load-balancer cookies count only with a block.
- **D-07.** Status rules other than 403/406/419/501/999 (DenyALL's 200 "Condition Intercepted", WebKnight's 404 "Hack Not Found"…) can now match when the probe's status changed.
- **D-08.** An F5 ASM block page no longer also matches Instart DX.
- **D-09.** `POTENTIAL_ORIGIN_EXPOSURE` is High on "other" ASNs only for vendors whose own networks can be checked by address; for the rest (DDoS-Guard on plain A records…) the new info finding `EDGE_NOT_VERIFIABLE` is given.
- **D-10.** An edge verdict gets CDN findings (`CDN_CONFIRMED`, `EDGE_NOT_CORROBORATED`, `RANGE_DATA_UNAVAILABLE`, `VENDOR_MISMATCH`), never WAF findings such as `CONSISTENT_WAF_DEPLOYMENT` or `HIDDEN_CDN`.
- **D-11.** IP-literal targets report unavailable range lists (`ipRangesUnavailable`); internal IP literals download nothing.
- **D-12.** A 429 only on attack-looking requests (the clean twin passes) is reported *inconclusive* with that reason, not as a plain rate limit.
- **D-13.** Text-only groups on the normal page count only with block statuses (400, 403, 406, 419, 501, 503, 999): a 404 page naming "Safeline Logistics" is not SafeLine.
- **D-14.** A blocked probe whose clean twin is also blocked is a limiter (`limiterBlocks`), not a WAF block; the first three blocks are re-sent, and a block that does not repeat (one bad backend behind a balancer) is reported as flaky, never as a Generic WAF.
- **D-15 (documented).** WAFs answering with a bare 400/503, a 429 on attacks, and an unknown 200 block page on a changing page are documented as not detected by design (README, `bench/README.md`).
- **D-16.** Benchmark: five new cross-layer cases; regression tests for changing pages, CDN + WAF, limiters and round-robin backends.

**Outputs, CLI and docs**
- **O-01 / O-02.** Edge results: no WAF findings; Vercel is edge like Netlify.
- **O-03.** README: the `--delay` paragraph is corrected. **O-12 / O-13 / O-20:** proxy scope, CI matrix, architecture list and typo corrected.
- **O-04.** A warning when `--cookie`, `--bearer` or `--header` values would go unencrypted to a public `http://` target (bare host names are scanned as http).
- **O-05.** The HTML key findings box says when cross-layer checks were not run (`--http-only`).
- **O-06.** Edge results are labelled "CDN/edge" everywhere and counted apart (`edge_vendor_distribution`; `vendor_distribution` holds WAFs only); with `--passive` the label is "CDN/EDGE IDENTIFIED (blocking not tested)".
- **O-07.** Passive HTTP evidence: "no signature on the normal page (blocking not tested)".
- **O-08.** The mail limitation line is printed only when mail intelligence really ran.
- **O-09.** Average confidence is `n/a` / "—" / `null` when no target succeeded.
- **O-10 / O-11 / O-21.** GUIDE: findings table completed, demo output blocks updated, CSV notes for passive results and normalised targets.
- **O-14.** Real-world benchmark: `"edge:<vendor>"` expectations.
- **O-15.** `localhost` and `*.localhost` are loopback (127.0.0.1) without a DNS query.
- **O-16.** The passive disclaimer reflects `--http-only` and `--asn`.
- **O-17.** Only `-o -` and `-o -.<ext>` mean stdout; `-o -x.txt` is a file.
- **O-18.** `--list` with `-o` is refused. **O-19:** "1 entry".
- **O-22.** The sample report includes a CDN/edge target.
- **O-23 (open).** `repository`/`homepage`/`bugs` fields are not added: no public repository URL is known.

## 2.18.0 (second independent three-reviewer audit)

Changes made by Claude (Anthropic AI assistant) at the project owner's request, fixing every finding of a second review by three fresh reviewer agents (security 8/10, outputs/CLI/docs 7/10, detection 6/10 on 2.17.1). Original code; no new runtime dependencies. Regression tests: `test/jest/v2180Fixes.test.js` (36 tests); the benchmark grew from 51 to 84 cases plus 9 cross-layer cases.

**Detection**
- **D-01 (high).** A normal page that mentions a vendor ("Barracuda Networks", a `<!-- event id:` comment) and changes a little on every load was reported as that WAF at 90% with nothing blocked. Page-text rules on a probe that merely changed now count only when the text is **new** (not also on the clean comparison page), and only then as a block page.
- **D-02 (high).** GET probes (query, User-Agent, Referer, X-Forwarded-For, Cookie) were compared with the plain page, so an application answering 403 to *any* unknown parameter or foreign Referer was "Generic WAF" at 65–75%. Every probe now has a **clean twin** in the same place with a harmless value; if the twin already fails, the probes are skipped (not sent).
- **D-03.** TLS issuers counted as edge evidence only when the certificate **validates** and the issuer organisation is the CA's exact name. A self-signed "Cloudflare" certificate used to give 58%.
- **D-04.** If the AWS/Google IP list could not be downloaded, the IP evidence said "no match" and could raise a false `POTENTIAL_ORIGIN_EXPOSURE`. It now says "failed (partly checked)" and gives `RANGE_DATA_UNAVAILABLE` (info).
- **D-05.** No absence-of-evidence findings when DNS failed; `TRANSPORT_UNCHECKED` (info) instead.
- **D-06.** A probe answered 429 is rate limiting, not a changed response: not compared, not matched.
- **D-07.** "Blocking observed" says "probes were sent but their connections failed" when they were reset, instead of "skipped".
- **D-08.** New verdict **edge** ("CDN/edge identified"): CDN, hosting, load-balancer and proxy signatures carry `"kind": "edge"` (21 entries, e.g. Netlify, Fastly, CloudFront, Varnish, Envoy). Alone and without blocking they no longer say "WAF detected". JSON summary: `cdn_edge_identified`.
- **D-09 / S-03.** `--passive` really sends one request (no retries).
- **D-10.** Benchmark: 33 new look-alikes (every normal site with a rotating widget, echoing pages, 403/406 strict apps, hotlink protection, a rate limiter) and 9 cross-layer cases; the headline now counts the documented limitations as misses.
- **D-11.** Pages that change on every load no longer end "inconclusive" by default: the clean twin is fetched again (at most twice per kind), and differences two clean requests already show are noise.
- **D-12.** Amazon SES is matched by SES host names only (EC2 host names are servers, not SES).
- **D-13.** Netlify CNAME: `*.netlify.app` and `apex-loadbalancer.netlify.com` only.
- Re-checked: Vercel's 143.13.0.0/16 (VERCEL-13) and 155.121.0.0/16 (VERCEL-14) are each one ARIN registration to Vercel, Inc with no reassignments.

**Security**
- **S-01 (medium).** A custom signature file could slip a catastrophic regex past the ReDoS check (`^(kv|k|v)+z` froze the tool on a 68-byte header). A repeated group that itself repeats or has alternatives is now refused outright, and the timing inputs include each group's own multi-character units.
- **S-02.** Signature names, `_meta` text and `--test`/`--signatures` values are printed without terminal control sequences.
- **S-04.** If the normal page already answers 429, no attack probes are sent.
- **S-05.** The https→http hint appears only when the first connection got no answer (not when a later redirect hop failed), and warns that `--cookie`/`--bearer`/`--header` values would travel unencrypted.
- **S-06.** JSON deeper than 64 levels or larger than 512 KB is not parsed for diffing (a 2 MB `[[[…` cost ~170 MB per response).
- **S-07.** CIDR blocks are validated before the authorization prompt but expanded only after it.
- **S-08.** With `--proxy`, the AWS/Google IP-range downloads go through the proxy, and the warning says so.
- **S-09.** CI runs on Linux and Windows with Node 20/22/24/26 and runs the benchmark; the existing Dependabot configuration already keeps actions and npm dependencies current. (Node 20 reached end of life in April 2026; it stays supported while `engines` allows it.)

**Outputs / CLI / docs**
- **O-01.** With `--http-only`, risk is **Not assessed** (the checks it is based on were skipped), and `--fail-on` with `--http-only` is refused.
- **O-02.** `--fail-on low` is refused: every reachable site is at least Low, so it could never pass.
- **O-03.** HTTP-only reports say "not checked (--http-only)" for CNAME, IPs, edge evidence, certificate and JARM; `jarm_method` is `not_checked`.
- **O-04.** Targets wrapped in quotes (Windows cmd.exe) and host names with invalid characters are refused with a clear message.
- **O-05.** Loopback/private targets no longer trigger the AWS/Google downloads.
- **O-06 / O-07 / O-08.** The HTML stat card is labelled "WAF found (named + generic)"; passive mode gets a header note and its own authorization text.
- **O-09.** `-o -.json`, `-o -.csv`, `-o -.html` write that format to stdout; with any `-o -…`, banner and logs go to stderr.
- **O-10 / O-11.** Unsupported output extensions, and `--ports`/`--nmap-args` without `--nmap`, are refused.
- **O-12.** The text report prints the limitations (`Limit :` lines).
- **O-13 – O-21.** Troubleshooting for self-signed certificates (`NODE_EXTRA_CA_CERTS`), quoted targets and bare host names; CSV column reference; stale numbers and versions fixed (GUIDE examples now say `2.x.y`); SECURITY.md describes a private reporting route; `NO_COLOR` honoured; non-terminal runs say why no question was asked; `scripts/make-sample-report.js --help`.
- Tests that relied on servers reacting to the *parameter name* `waf_probe` now react to the payload, as a real WAF does.

## 2.17.1 (report wording)

Changes made by Claude (Anthropic AI assistant) at the project owner's request, from the owner's own test reports. Report text only; detection results are unchanged. Original code. Regression tests: `test/jest/v2171Fixes.test.js` (8 tests).

- **Passive-mode limitation contradicted the verdict.** It said '"No WAF found" here only means…' even when the report said *WAF detected*. It now names the evidence that identified the provider ("identified from IP range / network, HTTP; whether it actually blocks attacks was not tested"), or, when nothing was found, uses the badge's own words ("No signature").
- **JARM on a plain `http://` target said "no response"**, as if it had been tried and failed. It is never run there (no TLS); the report now says "not run (plain HTTP, no TLS)". JSON/CSV `jarm_method` is `no_tls` for such targets (was `none`); `none` still means "tried, no answer".
- **Advice to send probes now says where it is allowed.** The "what to check" text of `CONSISTENT_WAF_DEPLOYMENT` and `HIDDEN_CDN`, and the "probes not sent" reason, add "only on a site you are allowed to test" to `-a`, so a report never nudges anyone toward probing a site they don't own.

## 2.17.0 (from the owner's real test runs)

Changes made by Claude (Anthropic AI assistant) at the project owner's request, after the owner's own scans of real sites showed gaps. Original code; no new runtime dependencies. Regression tests: `test/jest/v2170Fixes.test.js` (27 tests).

**Hosting-platform edges (the main gap)**
- A site on **Vercel** was reported as "no layer pointed to a CDN/WAF". Vercel's addresses are partly announced through Amazon's AS16509, so an ASN lookup reads them as "Amazon cloud", and the tool only knew Vercel's block page and its old `cname.vercel-dns.com` name. Now:
  - Vercel's networks (VERCEL-01 to VERCEL-14, registered to "Vercel, Inc" at ARIN, checked in ARIN RDAP on 2026-11-27) are an embedded IP range. A /29 inside VERCEL-05 that ARIN assigns to another organisation is left out.
  - Vercel's newer per-project CNAME names (`<id>.vercel-dns-017.com`) match.
  - The Vercel signature also matches `server: Vercel` and `x-vercel-id` (documented by Vercel).
- Same check for other platforms:
  - **Netlify:** new signature (`server: Netlify`, `x-nf-request-id`), CNAME names `*.netlify.app` / `apex-loadbalancer.netlify.com`, and its documented apex address 75.2.60.5.
  - **GitHub Pages:** CNAME `*.github.io` and GitHub's documented apex addresses (IPv4 and IPv6), counted as Fastly, which serves GitHub Pages. Before, an apex GitHub Pages site (Fastly headers, addresses not in Fastly's public list) could get a false `POTENTIAL_ORIGIN_EXPOSURE`.
  - Not added yet: Fly.io and Render. No vendor-published address list or CNAME rule for a CDN/WAF layer was verified for them, and guessing would add false matches.
- Vercel and Netlify headers come from the platform's own edge, and such sites have no separate origin to reach around it. A missing range match for them is a data gap, so it gives `NO_EDGE_FOOTPRINT` (info), never `POTENTIAL_ORIGIN_EXPOSURE`.

**Probing**
- **429 on a normal request:** the clean comparison request is now retried once after waiting (Retry-After, or 2 s), and a repeated 429 counts toward the early stop. Before, the tool carried on with the attack probes.
- **Probes without a usable comparison are no longer sent at all** (they could not show blocking anyway), and are reported under **"Skipped"** instead of "Inconclusive", in plain words: 405 = "the page does not accept this kind of request", 429 = "the site rate-limited a normal request; re-run slower", 403/419 = CSRF/login/blocked.
- The rate-limit early-stop note now says it is rate limiting of this client, not proof of a WAF.
- **"Blocking observed: no probe was blocked"** was shown even when no probe had been sent (a vendor signature on the normal page stops probing unless `-a`). It now says "not checked" with the reason; the same when every probe was skipped.

**New: `--passive`** ("look, don't test")
- One normal request per target plus DNS and the TLS certificate. No attack probes, no JARM/JA3S handshakes (about ten unusual TLS connections). Refused with `--nmap`; `-a` has no effect.
- Reports say "No signature (passive)" instead of "No WAF found", "Blocking observed: not checked", and a limitation line. CSV gets a new last column, `probes_sent`.
- A skipped JARM run (`method: skipped`) does not trigger `TLS_BEHAVIORAL_ANOMALY`.

**Other**
- An `https://` target that gets no answer on port 443 (timeout or refused) now says "If the site only serves plain HTTP, try http://…". Not shown with an explicit port, or for TLS/DNS errors.
- The HTTP-only limitation no longer lists "Blocking observed" as a skipped network layer.
- Development dependencies only: a new advisory in `glob`/`minimatch` (used by Jest's coverage) is fixed with npm `overrides`; `npm audit` reports 0 again. Runtime dependencies were not affected.

## 2.16.2 (independent review)

Changes made by Claude (Anthropic AI assistant) at the project owner's request, after three fresh reviewer agents (security, detection logic, outputs/CLI) reviewed v2.16.1 seeing only the code. All 39 reported findings were reproduced before fixing; one (D-13) was declined as a design choice. Their reports and a per-finding verdict are kept outside the repository. Original code; no new dependencies. Regression tests: `test/jest/v2162Fixes.test.js`, `test/jest/v2162Security.test.js`, and 18 new benchmark cases.

**False positives (the main finding)**
- Many inherited wafw00f rules fired on ordinary sites: a "Security Alert" heading, a page mentioning Barracuda or a link to ucloud.cn, `Via: 1.1 google`, Envoy/Varnish headers, an AWS ALB or F5 LTM cookie, a LiteSpeed footer, an F5 "TS" pattern inside another cookie's value, an ASP.NET error page, Tomcat's 400 page (RFC wording), "Server: openresty" on a login wall answering 403. New rules: status and `blocked` groups count only on a blocked probe; page-text groups only on error pages or blocked/changed probes; header/cookie groups anywhere. A handful of rules were removed or restricted (listed in THIRD_PARTY_LICENSES.md).
- "Block page seen" (90%) now needs a probe that was really blocked, or the vendor's page text on a changed response — a header that merely appears on a probe response no longer counts.
- A site that bans every client after N requests was called a "Generic WAF" at 75%. After probing, one clean request is re-sent: if it is blocked too, blocking alone is no longer called a WAF (reported as inconclusive, with the reason).
- The offline benchmark grew from 33 to 51 cases with these look-alikes. v2.16.1 gave **16 false positives** on them; this version gives 0. The earlier "0 false positives" only held because these cases were missing.

**Security**
- **Credentials leaked after a cross-origin redirect (regression from my 2.15.0 change).** The redirect dropped `--cookie`/`--bearer`, but every probe then went to the new origin with them. Now probes go there without them, and the result says so.
- **Custom headers (`X-Api-Key`...) followed redirects to other origins.** On any cross-origin hop only User-Agent, Accept, Accept-Language, Accept-Encoding and Content-Type are kept.
- A 2 MB deeply nested JSON response could exhaust memory (4 GB+) while diffing. The structure walk is now bounded.
- The ReDoS check for custom signature files missed shapes like `(b+)+$`; inputs are now also built from each pattern's own characters.
- Line breaks in a TLS certificate subject could fake report lines ("Result : NO WAF DETECTED"); terminal fields are now single-line, C1 control characters removed.
- Header/cookie/bearer values with control characters were echoed in errors and reports; refused without echoing. The `--proxy` password is never printed.
- A host name starting with "-" could reach nmap as an option; refused (DNS labels can't start with "-"). `--nmap-args __proto__` is refused instead of crashing.
- Hardening: unparseable addresses count as internal (fail closed); Azure's platform address 168.63.129.16 is internal.

**Detection accuracy**
- Amazon (ACM) and Azure certificates no longer count as CDN-edge evidence (they're on load balancers and app services too). A Cloudflare Origin CA certificate is no longer counted as Cloudflare; it raises the new `ORIGIN_CERTIFICATE_SERVED` (medium) finding.
- AWS WAF on an ELB/ALB, Azure Application Gateway and Google Cloud Armor no longer get `POTENTIAL_ORIGIN_EXPOSURE` without edge evidence (they run without a visible edge); `NO_EDGE_FOOTPRINT` instead.
- Linode ("Akamai Connected Cloud", AS63949) is cloud hosting, not Akamai's CDN edge.
- Connections reset only on attacks → *inconclusive* (was *none*).
- A baseline timeout is retried once (was never; still at most twice, so dead hosts stay fast).
- Explanations: a matched CNAME stays "matched" when resolving its addresses fails; cross-site HTTP results are "not applicable"; skipped POST probes say what the clean request got (405, 403/CSRF...) instead of always "may not accept POST".
- SPF (RFC 7208): timeouts are no longer void lookups; `exists` counts toward the 10-lookup limit; a `redirect=` target's `all` is kept; out-of-range prefixes (`/99`) are invalid.

**Command line and outputs**
- `node src/cli` (without `.js`) silently did nothing and exited 0 — in CI, `--fail-on` then "passed" without scanning. Shared entry-point check, also for `bench/run.js`.
- Ctrl+C / Ctrl+D at the authorization prompt exited 0 without a word; now "not confirmed", exit 1. The prompt and disclaimer go to stderr.
- `--delay` (and `-T 0`–`2`) was ignored with more than one thread, so `-T 2` "Polite" never waited. The delay now always spaces out requests to each target.
- An installed nmap that failed was silent; now a warning, and reports say "port scan failed".
- `http://h` and `http://h/` were scanned twice; `https:/host` became a host named "https"; `-t` silently picked the first partial match (now: exact match or all matches, listed; symbols-only matches nothing).
- JSON `signature_meta` now describes the custom `--signatures` set; files with a UTF-8 BOM (PowerShell 5.1) load; CSV files start with a BOM so Excel on Windows shows "—" correctly.
- Signature, `-t`, `--asn-db`, header and IP-range errors are reported before the "yes" prompt.
- crash.log messages only claim the file was written when it was; summary lines are sanitized; the HTML table is already sorted by risk without JavaScript.
- `package.json` has a `files` list (tests and test keys are no longer packaged).
- New `scripts/make-sample-report.js`: `docs/sample-report.html` (stale since 2.14.0, still showing `CRITICAL_ORIGIN_LEAK`) is regenerated through the real correlation code (`correlateLayers`, now exported).

**Docs:** README, GUIDE, SECURITY, bench README, THIRD_PARTY_LICENSES. Fixed: GUIDE said the finding was renamed in 2.16.1 (my search-and-replace error; it was 2.16.0), GUIDE links labelled 6.x pointed to 7.x, README overstated what the terminal and CSV show.

Test count: 394 → 441 Jest tests (+ 9 node:test); benchmark 33 → 51 cases.

## 2.16.1 (re-evaluation of 2.16.0)

Changes made by Claude (Anthropic AI assistant) at the project owner's request: re-check the 2.16.0 fixes for new problems and harden further. Original code; no new dependencies. Regression tests added to `test/jest/v2160Fixes.test.js`.

**Gaps next to the guard fix**
- **TLS certificate check and JARM/JA3S handshakes bypassed the redirect guard.** They connect with raw sockets and used the system resolver directly, so a public name whose DNS switched to a private address mid-scan (rebinding) could aim up to 12 TLS handshakes inside your network. For public targets they now resolve through the guard. (Present since these layers were added; found while reviewing 2.16.0.)
- **`--nmap` resolved the name itself**, with the same rebinding window. It now scans an address the guard has already checked (pinned).
- **`--allow-internal` with a name that answers both public and private addresses** turned protection off silently; it now prints a warning.

**Problems in 2.16.0 itself**
- **`npm run bench` printed nothing on Windows**: its "run directly?" check compared against a hand-built `file://` path. Now uses `pathToFileURL`, like the CLI.
- **`POTENTIAL_ORIGIN_EXPOSURE` could reach High on partial data**: if one IP's ASN lookup failed, the others alone decided. High now needs every IPv4 address covered.
- **Printed/PDF reports showed the new "Other explanations & what to check" sections collapsed** (printing only opened the target cards). Printing now opens every collapsible section.
- Real-world benchmark mode now validates URLs like the CLI and accepts `--allow-internal`.

**Older bug found on the way**
- **`--nmap` on IPv6 targets failed**: the address was passed in URL form (`[2001:db8::1]`) and without nmap's `-6` flag.

Test count: 388 → 394 Jest tests (+ 9 node:test).

## 2.16.0 (hardening and accuracy release)

Changes made by Claude (Anthropic AI assistant) at the project owner's request, after verifying an external review of v2.15.2 against the code. Every issue below was confirmed before fixing. Original code; no new dependencies. Regression tests: `test/jest/v2160Fixes.test.js`, `test/jest/benchmark.test.js`.

**Security: initial-target guard (was the highest-priority issue)**
- A host name whose DNS answers included **any** private address, or whose lookup **failed**, switched the redirect guard off for the whole scan. So a name answering with one public and one private address got no protection, and its redirects could reach cloud metadata or your router. Now: failed or empty lookups keep the guard on (checked again at connect time); host names resolving to any private address are refused unless the new `--allow-internal` flag is given. Private IPs you type and `localhost` are unchanged. `--allow-internal` only covers the target's own name: a public target still can't redirect into your network.

**Accuracy**
- **`CRITICAL_ORIGIN_LEAK` is now `POTENTIAL_ORIGIN_EXPOSURE`, and never Critical.** It rests on *missing* evidence (no CDN seen in DNS/TLS), which can also be a gap in provider data, and the origin is never actually checked. Medium by default; High only when ASN data shows every resolved IP belongs to an ordinary hosting/ISP network. The message says "Not verified" and suggests `--asn` when it wasn't used. With `--fail-on high`, this finding alone no longer fails a build unless the ASN evidence is there.
- **HTTP-only explanation was wrong** (my mistake from v2.13.0): it said confidence "can be at most 10%" next to results of up to 90% from observed blocking. It now says confidence reflects HTTP evidence only and doesn't show whether a CDN is in front.
- **Origin hints keep incomplete evidence visible.** A failed MX lookup next to an absent SPF record, a partly evaluated SPF policy, or an unresolvable self-hosted MX host used to give *none* ("checked, nothing there"). Now *incomplete*, with the reason listed; results also carry `complete: true/false`.

**Evidence quality**
- Every finding now has `basis` (what kind of evidence it is), `alternatives` (other explanations) and `verify` (what to check by hand). Shown in JSON, in the HTML report ("Other explanations & what to check"), and in the terminal for Medium and worse.

**Detection benchmark (new)**
- `npm run bench`: simulated local sites with known ground truth — 19 behaviour scenarios (look-alikes such as rate limiting, CSRF protection, hotlink protection, strict APIs; WAFs blocking in different ways) and 14 ordinary pages from common web stacks. Reports TP/FP/TN/FN, precision, recall and false-positive rate. Current result: 33 cases, **0 false positives**, 2 documented misses (a WAF blocking only one probe type; a block page served with status 200). It runs in the test suite, so a new false positive fails the build.
- `node bench/run.js --targets file.json --i-have-permission`: the same metrics on your own labelled, authorized targets (failed scans are reported separately, not counted as misses). See `bench/README.md`.

**Docs**: README (guard rules, `--allow-internal`, finding rename and grading, HTTP-only, origin-hint statuses, benchmark), SECURITY.md, user guide.

Test count: 368 → 388 Jest tests (+ 9 node:test).

## 2.15.2 (fixes found while documenting every layer)

Changes made by Claude (Anthropic AI assistant) at the project owner's request: re-check the code against the user guide, and document each feature. Original code and content; no new dependencies. Regression tests in `test/jest/v2152Fixes.test.js`.

**Detection data**
- **Google Cloud servers were counted as a "Google" CDN edge.** The Google IP list used (`goog.json`) includes the ranges Google Cloud customers rent. As Google advises, the customer list (`cloud.json`) is now subtracted; if it can't be downloaded, Google ranges aren't used at all. A Cloud Armor / Cloud CDN load balancer sits in customer ranges too, so it is now identified by CNAME/HTTP evidence only.
- **Two CNAME patterns counted direct servers as edges:** `.trafficmanager.net` (Azure Traffic Manager only answers DNS; visitors still connect straight to the server) and `.googleusercontent.com` (also the host name of plain Google Cloud VMs). Removed. Both could add 40 points of false edge evidence and hide an origin-leak finding.

**Custom signatures**
- **Malformed rules loaded silently.** A misspelled type (`"headers"`), a missing field, or a status code written as text (`"403"`) was accepted and simply never matched — and a header rule without `regex` matched the literal text "undefined". Each type's required fields are now checked, with a clear error.
- **The ReDoS check could let a slow pattern through.** One known-slow pattern measured 117–186 ms against a 100 ms limit, so on a fast moment it passed (this was also an intermittent test failure). The limit is now 25 ms; every bundled pattern takes about 1 ms.

**Reports**
- **"Generic WAF" was counted as "no WAF"** in the summary (terminal summary line, HTML "WAF detected" card, `no_waf_detected`). Now counted as protected; the summary also gives `generic_waf_detected` and `inconclusive`.
- **CSV had no verdict column**, so *generic* and *none* looked identical. Added `verdict` (`detected` / `generic` / `inconclusive` / `none` / `failed`) and `analysed_host`, at the end so existing column positions don't move.

**Documentation**
- `docs/GUIDE.md`: new section 6, "How each part works": HTTP fingerprinting, multi-vector probing, DNS/CNAME, TLS/JARM/JA3S, ASN, origin hints, explainable confidence, reporting, security safeguards.
- README corrections: a *moderate* origin hint (not *high*) adds the medium finding, as the code has done since 2.14.0; JA3S runs only when JARM gets no answer.

Test count: 355 → 368 Jest tests (+ 9 node:test).

## 2.15.1 (documentation)

Changes made by Claude (Anthropic AI assistant) at the project owner's request. Original content; no new dependencies.

- **New user guide, `docs/GUIDE.md`:** install, first scan, a step-by-step walkthrough of an `example.com` scan with the (fake, clearly labelled) HTTP responses the tool sees and how they become the result, how to read verdicts, confidence, risk, evidence states and every findings code, output formats, common tasks, writing a custom signature, troubleshooting.
- **New `examples/`:** `demo-server.js`, a local site (127.0.0.1 only) with an invented WAF, "DemoShield", that blocks attack-looking requests; `demo-signatures.json`, a custom signature for it. The guide's demo output is real output from these.
- Found while writing the guide: a blocked probe was listed twice in the reasons (once as blocked, once as "changed the response"); now once. For IP-address targets the CNAME evidence now says "target is an IP address" instead of "apex or plain A record".

Test count: 353 → 355 Jest tests (+ 9 node:test).

## 2.15.0 (bug-hunt round)

Changes made by Claude (Anthropic AI assistant) at the project owner's request ("re-check the project for more bugs"). Original code; no new dependencies (`tldts`, already used since 2.14.0, now also decides "same site"). Each fix has a regression test (`test/jest/v2150Fixes.test.js`, `test/jest/v2150Orchestrator.test.js`).

**Bugs I introduced earlier, now fixed**
- **Retries on transient errors had stopped working (2.14.1).** The clearer error messages wrapped the original error one level deeper, so a connection reset/timeout on the baseline request was no longer recognised and not retried. The whole cause chain is now checked.
- **`--timeout` didn't cover connecting.** undici's own 10-second connect/TLS-handshake timeout applied regardless (this is what the `UND_ERR_CONNECT_TIMEOUT … 10000ms` in a real run came from). The connect timeout now follows `--timeout` — for direct, guarded and `--proxy` connections.

**Detection correctness**
- **False "origin leak" after a redirect.** When `example.com` redirected to `www.example.com`, the HTTP layer analysed `www` (often the CDN host) but DNS/TLS/JARM/mail checked the apex, which could raise a false `CRITICAL_ORIGIN_LEAK` and a *Critical* risk. The network layers now analyse the host the HTTP layer actually ended on (same site only); results show "Host analysed" when it differs.
- **Probes now go where the baseline ended up.** They used to be sent to the original URL and re-run the redirect chain each time — a 301/302 turns POST into GET and drops the payload, so POST/JSON probes silently tested nothing.
- **"Blocking observed" was over-claimed with `-a`.** A signature that already matched the normal page (e.g. a CDN header on every response) also counted as a block page seen on a probe. Only signatures *not* on the baseline count now.

**Safety**
- **Attack probes are never sent to another site.** If the target redirects to a different site (different registrable domain, or a different IP), no probes are sent there and the result says so; HTTP and network layers are then not compared (new info flag `CROSS_SITE_REDIRECT`). A single probe redirected to another site is not followed either (the redirect itself is used as the response).

**Input handling**
- Targets are validated before anything is sent: surrounding spaces are trimmed (`"10.0.0.0/24 "` used to bypass CIDR handling), only `http://`/`https://` are accepted (`ftp://x` became `http://ftp://x`), bare IPv6 addresses are bracketed, URLs with a user name/password are rejected (without echoing the password), fragments dropped, host names lower-cased so duplicates are caught.
- Option errors (`--timeout 0`, bad headers, bad targets) are reported before the authorization prompt, not after it.
- `--delay` given together with more than one thread was silently ignored; it now prints a warning (use `--threads 1`).

Test count: 321 → 353 Jest tests (+ 9 node:test). Coverage: lines 82.9 %.

## 2.14.1 (fix: "fetch failed" on public targets with newer Node versions)

Change made by Claude (Anthropic AI assistant) at the project owner's request, after a real scan of a public test site failed with a bare "fetch failed".

- **The HTTP layer now uses `fetch` from the bundled `undici` package** instead of Node's built-in `fetch`. v2.14.0's redirect guard passes an undici `Agent` to every request for a public target; Node's built-in fetch bundles its *own* undici, whose major version depends on the Node release (Node 23+/24 ship undici 7, the project uses 6). Mixing the two majors makes requests fail. Most likely cause of the report; previously only `--proxy` was exposed to this. A regression test now runs a scan with the global `fetch` disabled.
- **Network errors show their cause** ("fetch failed — ECONNREFUSED: …", "fetch failed — bad port") instead of a bare "fetch failed".

Test count: 319 → 321 Jest tests (+ 9 node:test).

## 2.14.0 (hardening release)

Changes made by Claude (Anthropic AI assistant) at the project owner's request, after verifying each point of an external review against the code, plus a quality pass. All new code is original; one new dependency (`tldts`, MIT).

**Security**
- **Redirect guard bypass fixed (my v2.11.0 code).** IPv4-mapped IPv6 in hex form (`::ffff:7f00:1`, `::ffff:a9fe:a9fe`) was classified as external — and Node's URL parser rewrites the dotted form `[::ffff:169.254.169.254]` into exactly that hex form, so *any* mapped redirect got through. Addresses are now parsed to numbers (new `src/ipv6.js`) and IPv4 embedded in any notation is decoded first: mapped, compatible, translated (SIIT), NAT64 (`64:ff9b::/96`), 6to4. Multicast, site-local, discard and local NAT64 ranges added.
- **DNS rebinding closed.** The guard now runs *at connect time* inside the HTTP client (an undici `Agent` with a validating `lookup`): no gap between check and connection, no cache, mixed public/private answers blocked, unresolvable names fail closed. IP-literal hops are checked directly. With `--proxy` (the proxy connects for us) hops are pre-checked, uncached and fail-closed — documented limit.
- **Dependency audit:** `undici` 6.27.0 had known high-severity advisories (incl. a TLS validation bypass in `Agent`); updated to 6.29.1 and the minimum raised to `^6.29.1`. Dev-only tooling updated where non-breaking; one moderate advisory remains in Jest's `glob` (test-time only; fixing needs a breaking Jest upgrade).

**Detection and intelligence**
- IPv6 provider ranges: Cloudflare and Fastly embedded (verified from their official lists, 2026-11-24), AWS CloudFront and Google IPv6 prefixes from the dynamic lists. IPv6 mail candidates are now checked against them.
- **Origin hints are more conservative:** 1–2 points = low, 3 = moderate; mail evidence alone never reaches *high*. *Moderate* now carries the medium finding. IPv6 candidates are capped at low (owner can't be checked), with corrected limitation messages (enabling `--asn` doesn't help IPv6).
- Mail fallback domain uses the Public Suffix List (`tldts`): `www.api.example.com` → `example.com` (was `api.example.com`); private entries respected.
- MX hosts and SPF `a`/`mx` terms: a failed A or AAAA lookup is reported (`partial`, `v4Status`/`v6Status`) even when the other family resolved.
- **Found in the quality pass:** a *failed* CNAME lookup (timeout, SERVFAIL) was treated as "no CNAME", which marked CNAME "not applicable" and rescaled confidence. It is now reported as failed. IPv6-only sites were reported as DNS failures; A and AAAA are now resolved in parallel, and IPv6 literal targets skip DNS like IPv4 ones.

**Quality**
- New tests for the two least-tested layers: DNS (simulated resolver: chains, loops, hop limit, failures, IPv6) and TLS certificate inspection against a real local TLS server (throwaway test certificate in `test/fixtures/tls/`).
- Coverage: `npm run test:coverage` with a floor enforced in CI (lines ≥ 80 %; measured 82.8 %). `npm run audit` for runtime dependencies. CI now also runs weekly and with read-only permissions.

Test count: 299 → 319 Jest tests (+ 9 node:test).

## 2.13.0 (confidence for on-server WAFs)

Changes made by Claude (Anthropic AI assistant) at the project owner's request, after a real-world scan of a site behind a hosting provider's server-side WAF: three different attack probes were blocked, yet confidence was 8%. Original code; no new dependencies.

- **Observed blocking is now its own line of confidence evidence** (`scorer.behaviourScore`): a vendor's block page seen on a probe response 90%; 2 different blocked probes 55%; 3/4/5+ → 65/75/85%; one blocked probe or response differences only 0%. The final confidence is the stronger of this and the existing edge (CNAME/TLS/IP/HTTP) score — not their sum. Example: the case above now scores 65%.
- New `behaviour` entry in `confidenceBreakdown` (the uplift above the edge score) and a "Blocking observed" evidence line in every output; the explanation says plainly when blocking was seen without any CDN/WAF edge ("likely an on-server or hosting-provider WAF").
- The detector now reports `activeConfirmed` — WAFs whose block page matched on a probe response, as opposed to passively on the baseline.
- Unchanged on purpose: a passive header claim alone (the origin-leak case) still scores low; risk is still computed independently of confidence; every score from earlier versions without blocked probes is identical.

Test count: 294 → 299 Jest tests (+ 9 node:test).

## 2.12.0 (CI exit codes)

Changes made by Claude (Anthropic AI assistant) at the project owner's request. Original code; no new dependencies.

- **New `--fail-on <low|medium|high|critical>`**: exit code **2** when at least one scanned target's risk is at or above the level (inclusive). The breaching targets are named in the terminal and listed in JSON `scan_meta.fail_on_breached`.
- **Exit codes documented**: 0 = finished, below threshold; 1 = tool problem (invalid options, output not written, no target could be scanned) — takes precedence; 2 = threshold reached. Failed scans don't count toward `--fail-on`.
- An invalid level is rejected before any scanning.
- README: "CI usage" section with a GitHub Actions example that keeps the JSON report as an artifact even when the check fails.

Test count: 287 → 294 Jest tests (+ 9 node:test), including real CLI runs checking exit codes 0, 1 and 2.

## 2.11.0 (security review fixes)

Changes made by Claude (Anthropic AI assistant) at the project owner's request, after checking each point of an external (Gemini) code review against the code. All new code is original; no new dependencies.

**High**
- **`--nmap-args` is now allowlisted.** Arguments were passed to Nmap unchecked (no shell, but any flag). Worse than reported: `-iR`/`-iL` or a bare `10.0.0.0/8` made Nmap scan hosts outside the authorization gate; `-oN <file>` etc. wrote files; `--script` ran NSE scripts. Only scan-tuning flags with validated values are accepted now, re-checked inside the scanner too. Comma- or space-separated.
- **ReDoS in the bundled signatures.** Three wafw00f-derived header regexes backtracked quadratically: `(.*)?powercdn.com(.*)?` took ~270 ms on a 4 KB input (seconds on a full 16 KB header set, per response). Rewritten into equivalent linear forms (`powercdn.com`, ` \w+\.cloudfront\.net \(Cloudfront\)`, `airee\.cloud`; behaviour checked on real header values). A test now times every bundled pattern against adversarial input.
- **Custom `--signatures` files are validated:** every regex must compile (error names the signature), is at most 500 characters, and is timed against 16 KB adversarial inputs in a **worker thread** — slow patterns are refused, and exponential ones (which would never finish) are killed after 3 s instead of hanging the tool.
- **Redirect guard.** Redirects are now followed hop by hop (max 10). A public target redirecting to an internal address (loopback, RFC 1918, link-local/cloud metadata, CGNAT, unique-local/link-local IPv6) is not followed. Internal targets the user names are still scanned (internal pentests). Also: Cookie/Authorization headers are dropped on cross-origin redirects, and POST becomes GET on 303/301/302.

**Medium**
- HTML report no longer crashes on an ASN entry with an unknown `kind`.
- **"Generic WAF/IPS" now needs at least two different blocked probes.** One blocked probe is "inconclusive" (the application's own 403 can cause it). HTTP 429 no longer counts as blocking — it's rate limiting. The reason lists which probes were blocked with which status.
- `http://host:8080`-style targets: TLS/JARM are "not checked" instead of borrowing port 443's evidence from what is usually a different service.
- Strict numeric options: `--timeout` 1–300 s, `--delay` 0–60000 ms, `--threads` 1–64, `-T` 0–5; values like `10abc` are errors instead of being coerced.

**Low**
- Entry-point detection compares real paths (works through `npm link` symlinks; importing the module from another `cli.js` no longer runs the CLI).
- `--proxy` is parsed as a URL; `--test <WAF>` is checked against the signature list before scanning.
- The built-in port check's DNS lookup has a 5 s timeout.
- HTML report CSP: `script-src` now allows only the report's own script by SHA-256 hash instead of `'unsafe-inline'` (verified in Chrome: the report works, an injected script is blocked).
- Proxy connection pools are closed at the end of a run.

**Checked and not changed** (see the reply/README for reasons): passive match skipping active probes without `-a` (by design, like wafw00f); `HIDDEN_CDN` with appliance WAFs (claim incorrect — regression test added); `--i-have-permission` scope binding (a confirmation step, not a security boundary); per-slot delay in `runPool` (documented: sequential mode); 3xx/204 as clean baselines (legitimate); regex cache "unbounded" (bounded by the signature file); key-findings cap at 50 (shows "…and N more").

Test count: 260 → 287 Jest tests (+ 9 node:test).

## 2.10.0 (mail intelligence, origin hints, explainable evidence)

Changes made by Claude (Anthropic AI assistant) at the project owner's request, building a trimmed version of an external review's v3.0 plan. All new code is original; no new dependencies.

**New: `--mail-intel`** (opt-in, one flag)
- `mx.js`: MX collection with priorities, A + AAAA resolution, de-duplication, null MX (RFC 7505), at most 10 hosts; "none published", "null MX" and "lookup failed" are distinct statuses.
- `spf.js`: bounded RFC 7208 analysis — `ip4`, `ip6`, `a`, `mx`, `include`, `redirect` evaluated (with dual-CIDR and qualifiers preserved); `exists`, `ptr` and macros recorded but not evaluated (result marked partial); 10-lookup and 2-void-lookup limits, include/redirect loop detection, depth limit; multiple SPF records flagged as invalid.
- `mailProviders.js`: ~25 hosted email services recognised by their documented MX/SPF domains. Their SPF includes are labelled "third-party mail" instead of being expanded (which would add thousands of irrelevant ranges and burn the lookup budget).
- `originHints.js`: correlates mail hosts/senders with the site's CDN/WAF evidence. Candidates are de-duplicated (MX + SPF for one IP = one candidate, several sources), CDN-edge and email-service infrastructure is excluded, and strength comes from being self-managed, named under the site's domain, and owned by a hosting network (with `--asn`/`--asn-db`). Status: not applicable / unknown / none / low / moderate / high. `confirmedOriginExposure` is always false.
- New finding `POTENTIAL_ORIGIN_INFRASTRUCTURE`: medium for a HIGH hint, informational otherwise; never critical; never changes WAF confidence (tested end-to-end).
- Mail records are looked up on the host, then once on its parent domain, never on a public suffix like `co.uk`. IP targets: not applicable. `--http-only`: not checked.

**New: evidence states for every confidence category** (`explain.js`)
- matched / partial / no match / not applicable / not checked / failed (unknown), with a reason, plus a one-sentence summary and limitations. Fixes the old ambiguity where a failed TLS connection and an unrelated certificate looked the same.

**Reporting**
- Terminal: `Why` and `Evidence` lines; `Mail`, `MX`, `SPF`, third-party mail and `Origin hints` lines, always saying "confirmed origin exposure: NO".
- JSON: `confidenceExplanation`, `mailIntel`, `originHints` (existing fields unchanged).
- CSV: `evidence_states`, `mail_domain`, `mx_*`, `spf_*`, `third_party_mail`, `origin_hint_*` columns (formula-injection protection kept).
- HTML: per-layer evidence list in each card; an "Infrastructure & origin hints" section (MX table, SPF record and networks, third-party mail, candidates with reasons, exclusions, limitations); "Origin hints" filter; searchable mail hosts/networks/providers. All DNS-derived text is escaped; CSP unchanged.

**Review pass (performance)**
- A hostile SPF record (10 `mx` terms × 12 hosts) caused 232 DNS queries made one after another — minutes per target with real timeouts. Now: MX hosts within an `mx` term resolve in parallel, and a per-target backstop of 150 queries and 20 s marks the result partial instead of stalling. Measured: 5.6 s → 0.8 s on the hostile case; a non-responding DNS server ends after the time budget.
- Fixed the detail cards overflowing on phone-width screens when the MX table was wide.

Test count: 209 → 260 Jest tests (+ 9 node:test), all DNS simulated (no live DNS in tests).

## 2.9.0 (network ownership / ASN)

Changes made by Claude (Anthropic AI assistant) at the project owner's request. All new code is original; no new dependencies. No third-party data is bundled.

**New: `--asn` and `--asn-db <file>`** (both opt-in)
- Look up which network (ASN) owns each resolved IP, via Team Cymru's free DNS service (`--asn`; sends IPs aggregated to /24 to Team Cymru — a warning is printed) or fully offline from iptoasn.com's public-domain `ip2asn-v4.tsv(.gz)` (`--asn-db`; binary search, plain or gzipped). Parsers follow the formats documented by both services.
- Networks are classified as **CDN/WAF edge** (Cloudflare, Akamai, Fastly, Imperva/Incapsula, Sucuri — by ASN number or registered name), **cloud — ambiguous** (Amazon, Google, Microsoft: their ASNs carry both CDN edges and customer servers, so they are never counted), or **not a CDN/WAF network**.
- Edge ASNs count as transport-layer evidence (same confidence category as IP ranges), so they can corroborate a WAF — including Akamai and Imperva, which have no published IP ranges.
- `CRITICAL_ORIGIN_LEAK` now names the network that actually owns the IP (e.g. "belong to AS24940 HETZNER-AS (DE) — not a dedicated CDN/WAF edge network").
- Shown in the terminal (`ASN    :` line), CSV (`asn`, `asn_edge_providers`), JSON (`dns.asn`, `dns.asnProviderMatches`) and the HTML report (network panel with a classification badge, a line under each target in the results table, searchable by number or name; the header shows the ASN source).
- Lookups are cached per /24 and per ASN; a failing lookup never breaks a scan.

**Bugs found while building it**
- **IP-literal targets (every host of a CIDR scan) got no DNS-layer data at all.** The IP was "resolved" as if it were a hostname, which always failed, so IP-range matching never ran for IP targets. The address is now used directly.
- The TLS certificate check sent an IP address as the TLS server name (SNI), which RFC 6066 forbids and Node warns about; no SNI is sent for IP targets now.

Test count: 193 → 209 Jest tests (+ 9 node:test). Verified end-to-end with a real CLI run against a local server and an offline ASN file. (The Team Cymru path is tested against its documented response format with a mocked resolver; this build environment has no outside DNS.)

## 2.8.0 (rebuilt HTML report)

Changes made by Claude (Anthropic AI assistant) at the project owner's request. All new code is original; no new dependencies.

**What the old report got wrong**
- It didn't show the v2.7.0 verdicts: "inconclusive" and "no WAF" both read "None detected".
- The confidence score was shown without saying where it came from.
- The "Confidence Score by Target" chart had overlapping hostname labels, a 100% bar that overflowed the chart, and gridlines spilling into the next panel.
- The risk donut silently left out failed scans, so its total didn't match "Targets scanned".
- Findings had no severity colour and sat under the port list without a heading; a CRITICAL_ORIGIN_LEAK looked the same as an "ok" note.
- Nothing could be sorted, filtered or searched, and every detail card was expanded — unusable for a CIDR scan.
- A quarter of the overview was an ASCII-art banner.

**New report**
- Key findings section (critical → medium, plain language, linked to targets), five stat cards including "Need attention" and "Failed scans".
- Verdict badges, severity-coloured findings, and a per-target confidence breakdown bar (CNAME / TLS cert / IP range / HTTP; CNAME shown as n/a when not applicable).
- Results table with sortable columns, search across targets, WAFs, IPs, CNAMEs, providers, issuers and finding codes, and filter chips. Clicking a row opens its detail card.
- Collapsible detail cards, worst first; up to 20 critical/high cards open by default. Copy buttons for IPs and JARM hashes. Non-default TLS ports and generic CAs are labelled.
- Charts: risk (now including failed scans), verdicts, and vendors (company suffix dropped so labels fit). The broken confidence chart was replaced by the per-row bars.
- Dark mode follows the system setting and is remembered; print/PDF expands every card and uses a print palette; responsive down to phone width.
- Security: strict Content-Security-Policy (`default-src 'none'`) and `no-referrer`, so the report can't load or send anything over the network. All scan data is escaped, attributes included; the inline script only reads data attributes and never builds HTML from scan data.
- Works without JavaScript (everything is rendered server-side).
- `docs/sample-report.html` and screenshots added; the README now shows the report.

**Verified** in headless Chrome: filters, search, sorting, row click, theme persistence, copy, print-to-PDF, phone width with no horizontal scroll, no console or CSP errors. A 1,024-target report loads in under a second; search and sort take ~120 ms.

Test count: 181 → 193 Jest tests (+ 9 node:test).

## 2.7.0 (detection accuracy, input validation, and a performance/reliability pass)

Changes made by Claude (Anthropic AI assistant) at the project owner's request, addressing an external code review plus a follow-up audit. All new code is original; no new third-party code or dependencies.

**Detection accuracy**
- **POST/JSON probes are no longer compared against the GET page.** When the clean same-method request failed or returned an error (e.g. 405 on a GET-only endpoint), `getCleanBaseline()` fell back to the GET baseline, so the method change itself could be reported as WAF blocking. Those probes are now marked *inconclusive* and excluded from blocking/diff detection (signature matching still applies).
- The clean baseline is now fetched **before** the suspicious probe, so a stateful WAF reaction to the probe can't contaminate its own comparison baseline. It also respects `--delay` now.
- **New `inconclusive` verdict.** Response differences alone no longer produce "Generic WAF/IPS"; that label now requires actual blocking (a block status code a clean same-kind request didn't get). Confidence credit for HTTP evidence is graded signature 100% / blocking 50% / differences only 25%.
- Fixed: blocking WITHOUT a body diff used to earn 0% HTTP confidence (only diffs were checked).

**Network intelligence and validation**
- **Strict IPv4/CIDR validation** (new `src/ipv4.js`). `999.999.999.999/30` used to pass and silently expand to real, unrelated addresses (`231.231.231.229-230`) — a typo could scan someone else's hosts. Octets must be 0-255 with no leading zeros, prefixes 0-32.
- `ipInCidr()` (provider IP ranges) uses the same strict parser; an invalid prefix like `/40` is "no match" instead of being coerced by bit shifts.
- **TLS certificate and JARM/JA3S now use the URL's port** (`https://host:8443` → 8443). Both were hard-coded to 443. Non-default ports are shown in the output.

**Resource limits and loops**
- **Response bodies are capped at 2 MB** (streamed, then the connection is cancelled). `res.text()` used to read any size into memory; an endless response now finishes in about a second.
- **Active probing stops early** after 3 consecutive 429 responses, or 3 consecutive network-level probe failures (WAFs that drop or tarpit suspicious requests). Previously every remaining probe would sleep through back-off or wait out the full timeout.
- **One proxy agent per proxy URL.** A new `ProxyAgent` (and connection pool) was created for every single request and never closed.
- **DNS lookups have a 3 s timeout, 2 tries.** The default resolver could retry an unresponsive nameserver for a long time, across up to 10 CNAME hops.
- **Provider IP ranges are parsed once** and cached, instead of re-parsing thousands of AWS prefixes for every IP of every target. Both dynamic range sources are fetched in parallel.
- **Response fingerprints are cached** in `diff.js`: the baseline body was re-hashed and re-scanned for every probe (measured: 10 probes against a 1.6 MB page went from ~1.5 s to ~1.0 s).

**Other bugs found in the audit**
- **`-T 0` (Paranoid) was silently treated as `-T 3` (Normal)** — `parseInt(level) || 3` with 0 being falsy — so the stealthiest setting ran 5 threads with no delay.
- The timing profiles' `retries` setting was never used; it now controls baseline retries.
- Duplicate targets (or hosts in overlapping CIDR blocks) were scanned twice; now de-duplicated.
- The crash handlers said "the scan was stopped" but let the process keep running in an unknown state; they now exit.
- `--verbose` printed colour codes even with `--no-colors`.
- The CLI exited 0 when every target failed; it now exits 1 so scripts/CI notice.

Test count: 163 → 181 Jest tests (+ 9 node:test), including real local-server tests for the POST/405 case, an endless response, 429 and connection-drop early stops.

## 2.6.0 (Nmap integration repaired, HTML report XSS fixed, vendor-aware correlation)

Changes made by Claude (Anthropic AI assistant) at the project owner's request. All new code is original; the only third-party addition is the `fast-xml-parser` npm dependency (MIT, Amit Gupta) — see README "Attributions".

**Broken builds fixed**
- **The CLI didn't start at all.** `cli.js` and `orchestrator.js` imported `./nmapScanner.js`, which doesn't exist (the module is `intel/nmapScanner.js`). That module in turn imported `./logger.js` (should be `../logger.js`) and `fast-xml-parser`, which wasn't in `package.json`. All three fixed; `fast-xml-parser` added as a dependency.
- **Lint was failing with 7 errors** (undefined `setInterval`/`clearInterval`, unused assignments, unjustified control-character regexes). Now clean.
- **Tests were failing** (CSV header test out of date, one suite crashing on the missing dependency). All green.
- **CI couldn't pass on Node 18**: ESLint 10 requires Node ≥ 20.19. CI matrix is now Node 20/22/24 and `engines` is `>=20.19.0`.

**Security**
- **Stored XSS in the HTML report.** `-o report.html` was rendered by `toHtml()` in `exporters.js`, which inserted target-controlled values (HTTP header values in detection reasons, TLS issuer, CNAMEs, target URL) into the page **without any escaping** — a scanned server could put `<script>` in its `Server` header and it would run when the report was opened. The properly escaped generator in `output/html.js` was only used as a fallback if `toHtml()` threw. `toHtml()` is removed; `output/html.js` is now the only HTML generator, and it gained the per-target detection-reasons list (escaped). `toHtml()` also rendered no charts (it called chart functions that don't exist) and printed `undefined` for every finding (it read `d.description` instead of `d.message`).
- Terminal output now also sanitizes WAF names and discrepancy messages.

**Nmap / port scanning**
- `--ports` never worked: commander stored `--ports, --port <ports>` under `opts.port`, so the CLI always read `undefined`. Now a single `--ports <ports>` option, validated up front (`99999`, `90-80`, `80;rm` are rejected).
- Nmap ran from two different code paths (CLI and orchestrator). Now one path, in the orchestrator, running in parallel with DNS/TLS/JARM.
- Added the built-in TCP connect fallback the README already promised (used when `nmap` isn't installed; open ports only, capped at 1024 ports).
- Only open ports are kept from Nmap output; single-host/single-port XML now parses as arrays.
- CSV/HTML/text now read the real result shape (`nmapScan`) — the CSV previously read a non-existent `r.nmap` and was always empty. CSV columns are now `portscan_engine, portscan_ip, open_ports`.
- Removed `src/nmapIntegration.js` (`discoverWebTargetsViaNmap`), which nothing called.

**Detection logic**
- **TLS issuers split into strong/weak.** Google Trust Services (and the generic "Microsoft Corporation" issuer) are general public CAs; they no longer count as a 35% "TLS match" or as transport corroboration. Shown as `generic CA (not counted)` instead.
- **Vendor agreement.** New `vendors.js` maps every layer's provider names to one key. `CONSISTENT_WAF_DEPLOYMENT` now requires the SAME vendor on both layers; a different vendor raises new `VENDOR_MISMATCH` (medium).
- **No more false origin-leak alarms for appliances.** `CRITICAL_ORIGIN_LEAK` only fires for WAF vendors whose edge this tool can see. Appliances/plugins (ModSecurity, F5, FortiWeb, Wordfence…) now get `NO_EDGE_FOOTPRINT` or `LAYERED_PROTECTION` (info).
- **`--http-only` no longer reports CRITICAL_ORIGIN_LEAK** — DNS/TLS weren't checked, so "no edge found" proved nothing.
- **CNAME not applicable → rescale.** Hosts with no CNAME at all (apex/A record) are scored over the remaining 60% of weight instead of being capped at 60%.

**Name and licensing**
- One name everywhere: **wafsniffer** (npm package, command, banner, HTML report, JSON `scan_meta.tool`, User-Agent). New `src/version.js` is the single source of name + version.
- Added `LICENSE` (MIT). The project said MIT but had no license file, which on GitHub means "all rights reserved".
- Added `THIRD_PARTY_LICENSES.md` with the full BSD-3-Clause texts and copyright notices of wafw00f (signature data) and Salesforce JARM (fingerprinting port), as those licenses require. Notices were also added to `src/signatures.json`, `jarm_constants.json` and every file in `src/intel/fingerprint/`.

**Smaller fixes**
- `-o json` / `-o csv` (a format name instead of a file name) is rejected with a hint, instead of silently writing a text report to a file called `json`.
- Banner and HTML report read the version from `package.json` (both hardcoded `1.0.0`).
- Removed scan output of third-party sites from the repo (`json`, `csv`, `report.html`) and added a `.gitignore`.
- `scorer.js` had its header comment twice (the first copy outdated); README usage block had broken markdown links, a wrong `-p` flag, wrong default ports, and stale test counts; all corrected.
- Test count: 108 → 163 Jest tests (+ 9 node:test).

## 2.5.0 (fix #8: --proxy crash, false SOCKS claim, and undisclosed HTTP-layer-only scope)
- **Fixed a real crash, more serious than the original finding's scope suggested:** while investigating "--proxy only covers the HTTP layer, undisclosed in README," discovered that `--proxy socks5://...` didn't just silently bypass extra layers — it **crashed the entire scan**. `new ProxyAgent(proxy)` (from `undici`) throws on any non-`http(s)` protocol, and that construction call sat OUTSIDE the try/catch block that normally handles network errors, so the exception propagated all the way to the global crash handler and got misattributed as an "unexpected internal error," polluting `crash.log` for what's really just an unsupported protocol.
- **Fixed the false advertising:** the README and `--help` text claimed "HTTP/HTTPS/SOCKS proxy" support. Verified empirically against the actually-installed `undici@6.27.0` that SOCKS is not supported at all (confirmed via direct construction test, and cross-checked that SOCKS5 support only exists in a much newer major undici version this project doesn't use). Rather than attempt to add real SOCKS support without any way to stand up and genuinely verify it end-to-end in this environment (no SOCKS server available to test against — and this project's standing practice has been "verify empirically or don't ship it"), corrected the documentation to match reality and added early CLI-level validation with a specific, clear error for unsupported protocols.
- **Fixed the original disclosure gap:** added a dedicated "Proxy support — current scope" README section, and a runtime warning printed at scan start whenever `--proxy` is set (and `--http-only` isn't), stating plainly that DNS/TLS-cert/JARM all bypass it.
- **Found and fixed a NEW bug introduced by the crash fix itself, caught only because I checked for new issues afterward:** the early-return path added for a bad `--proxy` value skipped the `finally { clearTimeout(timer) }` block in `httpRequest()`, leaking the request-timeout timer on every invalid-proxy attempt — the same dangling-timer bug class fixed once before in `providerRanges.js`, reintroduced by this very fix. Caught via Jest's `--detectOpenHandles`, which I ran specifically because I'd never actually checked for this class of issue in the Jest suite before (prior validation passes only grepped for pass/fail counts, which wouldn't surface it). Fixed by wrapping the entire function body in one outer `try/finally` instead of a `finally` scoped only to the later fetch-specific block. Re-verified with `--detectOpenHandles` across the *entire* Jest suite (not just the one file) — clean, zero open handles anywhere.
- Test count: 131 → 132 Jest tests.

## 2.4.0 (fixes: _meta surfaced + count validated)
- **Fixed:** `signatures.json`'s `_meta` block (dataset version, source, format docs) was parsed into memory and then completely discarded — `loadSignatures()` only ever returned `parsed.signatures`. Added `loadSignaturesWithMeta()` (returns `{ signatures, meta }` together) and a `SIGNATURE_META` export; `loadSignatures()` remains as a backward-compatible wrapper returning just the array. `--list` now shows the dataset version and source alongside the WAF count, for both the bundled dataset and any custom `--signatures` file that has its own `_meta` block.
- **Fixed:** `_meta.count` was a completely unenforced invariant — nothing validated it against the actual entry count, so a hand-edited `signatures.json` (per `CONTRIBUTING.md`'s own instructions) could silently drift. Added `validateMetaCount()`, which throws a clear, specific error identifying the mismatch. Verified directly: a deliberately drifted `_meta.count: 999` on a 172-entry file is now rejected with `"_meta.count says 999, but the file actually contains 172 signature(s)"`, while a `_meta` block with no `count` field at all (or a correct one) loads without issue.
  - **Note for `--signatures` custom-dataset users:** this validation is retroactive — an existing custom file whose `_meta.count` (if present) doesn't match its real entry count will now fail to load where it previously loaded silently. Fix by correcting the count or removing the field.
- **New finding surfaced by this fix (added to the list, not yet fixed):** `SIGNATURE_META` is now shown in `--list`, but the JSON export's `scan_meta` block still doesn't include it — arguably the place dataset-version provenance matters most for an audit trail, especially with custom signature sets in play.
- Test count: 124 → 131 Jest tests.

## 2.3.0 (fixes #8 and #9: ANSI-injection sanitization + dynamic-range fetch coalescing)
- **Fixed:** DNS values (CNAME chain, resolved IPs) and the TLS certificate issuer string — genuinely target-influenced data — were printed to the terminal with no sanitization against ANSI/terminal-control-sequence injection. Added `sanitizeForTerminal()` in `output.js`, applied to every field in `renderText()` that originates from the scanned target rather than our own fixed/trusted lists (`target`, `reason`, DNS values, TLS issuer). Verified with a real crafted escape sequence (`\u001b[2J\u001b[?25l`, clear-screen + hide-cursor) — confirmed stripped from both the sanitizer directly and the full `renderText()` output. Also stress-tested the new regex against several adversarial input shapes (up to 150K chars) designed to trigger catastrophic backtracking — all completed in single-digit milliseconds, no ReDoS risk found.
- **Fixed:** `providerRanges.js`'s dynamic IP-range fetch (AWS CloudFront / Google) cached the *resolved value* only after a fetch completed, so concurrent calls under `--threads > 1` could each miss the cache at nearly the same time and fire duplicate requests to the same endpoint. Fixed by caching the in-flight *promise* itself, synchronously, before any `await` — the standard request-coalescing pattern. Verified directly: 5 concurrent `matchProvidersByIp()` calls (each checking both dynamic providers) now produce exactly 2 real `fetch()` calls instead of up to 10.
- **Process note:** lint caught 8 real issues in this round's own new code (control-character regex flags needing justified disable comments, and a `global` vs `globalThis` portability issue in a new test) — all fixed before considering the work done; flagging this because it's a good example of why running the full validation pass after a change matters, not just eyeballing the diff.
- Test count: 118 → 124 Jest tests.

## 2.2.4 (fix: explicit --timeout 0 / --threads 0 silently ignored)
- **Fixed:** `parseInt(x, 10) || defaultValue` treats a validly-parsed `0` the same as invalid/missing input, since `0` is falsy in JS. `--timeout 0` was silently replaced with the 15s default instead of being honored (floored to a 1s minimum) — the most visible case, since timeout's floor (1s) differs meaningfully from its default (15s). `--threads 0`/`--delay 0` had the same underlying bug but no *observable* behavior difference, since their floors happen to equal their defaults (1 and 0 respectively) — fixed anyway for correctness and to prevent the same bug from resurfacing invisibly if those defaults ever change.
  - Added `parseIntOption(value, defaultValue, min)`, which correctly distinguishes "not a valid number" (`NaN`, uses default) from "a valid number that happens to be falsy" (uses it, then applies the floor).
  - Verified with real timing: `--timeout 0 --http-only` now completes in ~600ms (consistent with an aggressive 1s-per-request timeout), not the old silent 15s-per-request behavior.
  - Checked for the same anti-pattern elsewhere in the codebase (`grep` sweep for `parseInt(...) ||` and similar `x || fallback` patterns) — found two other `||`-based fallbacks (`output.js`'s DNS-line visibility check, `scannerPipeline.js`'s zero-target slot count) but both are semantically correct as written, not the same bug.
- Test count: 114 → 118 Jest tests.

## 2.2.3 (Node 18/20 compatibility fix)
- **Fixed (real compatibility break, confirmed via multiple sources — could not test on an actual Node 18/20 runtime in this sandbox, which only has Node 22 available):** `src/intel/fingerprint/lists.js` and `extensions.js` loaded `jarm_constants.json` via `import ... with { type: 'json' }`, which requires Node.js 22+ and is not supported at all on Node 18/20 (not even via the older `assert` syntax). Since these files sit in the hard import chain from `cli.js` all the way down, this would have prevented the entire tool from starting on Node 18/20, directly contradicting `package.json`'s `"engines": ">=18.0.0"` claim and the CI matrix's `[18.x, 20.x, 22.x]`.
  - Fixed by switching to `fs.readFileSync` + `JSON.parse` (works identically since Node's earliest ES module support), and consolidated to a single canonical loader in `lists.js` — `extensions.js` now imports `FIXED_EXTENSIONS` from there instead of independently re-reading the same JSON file.
  - Verified the fix didn't alter any actual data: re-ran a live JARM scan against `www.npmjs.com` post-fix and confirmed the fingerprint is byte-for-byte identical to the value validated earlier in development.
  - Added a regression test (`test/fingerprint/unit.test.mjs`) asserting `FIXED_EXTENSIONS` loads correctly with valid hex values.
  - **Known follow-up, not yet fixed:** the original standalone `tls-fingerprint` module (delivered as a separate zip earlier, before being copied into this project) still has the old broken syntax and was never patched — if that separate artifact is still in use anywhere, it retains this bug.
- Test count: 114 → 114 Jest tests (unchanged), node:test fingerprint suite 8 → 9.

## 2.2.2 (double-check pass — security hardening + error-handling fixes)
- **Fixed (real HTML injection gap):** WAF names in the HTML report's target-results table were the one unescaped interpolation point in `output/html.js` — every other field (target URL, TLS issuer, DNS values, discrepancy messages) was already consistently escaped, this one was missed. Low real-world risk today (names come from the trusted bundled dataset), but a genuine gap if a custom `--signatures` file is ever used, and inconsistent with the rest of the file's escaping discipline. Fixed; added a regression test with a deliberately malicious WAF name (`<script>...`) proving it renders as literal text.
- **Fixed (real CSV/formula-injection gap, OWASP-documented risk class):** `exporters.js`'s CSV output had zero defense against a cell value starting with `=`, `+`, `-`, or `@` being interpreted as a live formula by Excel/Google Sheets when opened — directly relevant since this exporter's whole purpose is "spreadsheet analysis." Fixed by prefixing such values with a single quote (standard mitigation); added tests covering all four trigger characters plus a check that ordinary values containing (but not starting with) those characters are left untouched.
- **Fixed (real UX/error-handling bug, found twice, same root cause):** a bad `-o` output path (nonexistent directory) — and separately, a bad `--signatures` path under `--list` — were both falling through to the global crash handler, printing a scary "A fatal error stopped the tool" message and polluting `crash.log`, for what are ordinary, anticipatable user mistakes. Worse, the `-o` case silently lost the actual scan results. Added `writeResultsSafely()` (catches the write error, reports it clearly, falls back to printing results to stdout so nothing is lost, returns a distinct non-crash exit code) and wrapped the `--list --signatures` path in the same try/catch pattern already used by the main scan path. `writeResults` is no longer exported — `writeResultsSafely` is a strict superset with no reason for external callers to want the throwing version.
- **Added:** dedicated test file for `exporters.js` (`toJson`/`toCsv`/`toExecutiveSummary`), which previously had zero direct test coverage of any kind despite being a core part of the tool's output.
- **Audit methodology used this pass:** cross-file dead-export check (as before), plus a new within-file unused-import sweep (independent script, not just relying on ESLint), plus a manual security-focused review of every place target/user-derived data gets embedded into HTML or CSV output — this is what caught the two injection-class findings above, which the existing test suite's structural checks wouldn't have caught on their own.
- Test count: 97 → 114 Jest tests (test suites 10 → 11).

## 2.2.1 (bug-hunting pass)
- **Fixed (real false-positive bug):** the "clean same-method baseline" cache in `activeDetect()` treated ANY response as usable — including a transient 429/500 on the clean-baseline fetch itself — and cached it permanently as the comparison point for that probe vector. Reproduced directly: a fixture where the clean-baseline fetch specifically got a transient 500 (while every real probe behaved normally) produced false-positive "significant diff" findings on all 3 affected probes. Fixed by only accepting the clean-fetch result if its status is actually < 400, falling back to the GET baseline otherwise. Verified the fix works AND that the original code would have failed this exact test (temporarily reverted, reproduced the bug, restored the fix).
- **Fixed (real bug):** `consecutive429WithoutRetryAfter` (the rate-limit backoff escalation counter added in 2.2.0) never reset after a successful, non-429 probe response — only when a `Retry-After` header happened to be present on a *later* 429. A `429 -> 200 -> 429` sequence would incorrectly treat the second 429 as the second consecutive occurrence (doubling the backoff) even though a request succeeded in between. Fixed to reset on any non-429 response; added a timing-based regression test.
- **Fixed (real bug, reproduced with exact timing):** `fetchDynamicRanges()` in `intel/providerRanges.js` only cleared its abort-controller timeout on the success path. Any network-level `fetch()` throw (DNS failure, connection refused) before a response was returned left the timer dangling for the full timeout (default 5s), adding a real ~5s delay to process exit. Reproduced directly against a closed local port (confirmed ~5058ms hang), fixed with `try/finally`.
- **Fixed (test-gap, safety-critical):** `ethics.js` — the authorization confirmation gate — had ZERO test coverage, including its actual interactive "type yes to confirm" path. Refactored to accept injectable input/output streams (rather than hardcoded `process.stdin`/`stdout`) so the real interactive flow could be tested with a `PassThrough` stream instead of requiring a real TTY. Added 8 tests covering the flag-bypass path, the refuse-without-a-tty path, and the interactive path itself (yes/no/empty/case-insensitivity/whitespace/non-substring-match).
- **Fixed (dead/misleading code):** `cli.js` referenced `opts.i_have_permission` as a fallback alongside `opts.iHavePermission` — verified empirically that commander only ever populates the camelCase form, so the snake_case reference was always `undefined`, silently masked by `??`. Removed.
- **Fixed (stale/inaccurate comment):** a comment in `detector.js` claimed the two JSON probes share one cached clean baseline; they don't (and correctly shouldn't — different JSON body shapes can legitimately get different validation responses even with no WAF present). Comment corrected to describe actual, correct behavior instead of a design that was never implemented.
- Test count: 87 → 97 Jest tests (test suites 9 → 10).

## 2.2.0 (Tier 2 pass)
- **Added:** rate-limit-adaptive backoff — a `429` response now parses and honors `Retry-After` (delay-seconds and HTTP-date formats, capped at 30s), with escalating exponential fallback for repeated un-headered `429`s. Applied to both the baseline request (bounded retry) and active probing (spaces out remaining probes).
- **Added:** `SECURITY.md` (vulnerability disclosure policy, scope, supported versions) and `CONTRIBUTING.md` (setup, conventions, signature-dataset update process).
- **Added:** `.github/dependabot.yml` (weekly npm + GitHub Actions dependency checks).
- **Investigated and documented (not silently skipped):** Akamai, Azure, and Imperva/Incapsula IP-range matching. All three were researched and deliberately excluded — Akamai has no official public range list at all (only third-party scrapes or an authenticated customer-only API), Azure's official data requires scraping a rotating download page with no stable API, Imperva's requires authenticated account access. Adding any would mean fabricating authority for unverified data, against how this project handles data elsewhere. Documented in full in `intel/providerRanges.js` and the README's honesty notes; all three remain detectable via CNAME-suffix matching.
- **Fixed:** an orphaned/split comment fragment in `detector.js` left over from an earlier edit (dangling second line of a two-line comment with no first line).
- **Fixed:** a falsy-zero bug in the new rate-limit logging — `Retry-After: 0` (a valid, if unusual, value) was being logged as "no Retry-After header" due to a bare truthy check on a number that can legitimately be zero. Caught before merge by writing the log-message assertion into the regression test itself.
- Test count: 77 → 87 Jest tests (test suites 8 → 9), covering the new backoff logic with real timing-based integration tests (not just mocked calls) against a local 429-returning server.

## 2.1.0 (Tier 1 reliability pass)
- **Added:** CI-safe integration test suite (`test/jest/integration.test.js`) — spins up real local HTTP servers to exercise the full `scanTarget()` pipeline (passive signatures, active multi-vector probing, clean-baseline diffing, `--test <WAF>` mode, connection-refused handling) deterministically, with zero dependency on live internet targets.
- **Improved:** confidence scoring now gives partial credit for HTTP-layer evidence (full weight for a named signature match, half weight for a generic unattributed diff) instead of a flat boolean.
- **Fixed (design correction):** the TLS confidence category no longer includes JARM reference-database matches — that was a category error (JARM's reference DB is malicious/C2-only, so a match is a risk signal, not vendor corroboration; it already correctly feeds `risk` via `KNOWN_MALICIOUS_TLS_PROFILE`). TLS confidence is now issuer-match-only.
- **Fixed:** `printResultSummary()` in `cli.js` silently omitted confidence/risk for the "generic WAF" verdict while showing it for "detected"/"none" — now consistent across all three.
- **Fixed:** `cli.js` ran its entire `main()` unconditionally at module load, meaning simply *importing* any exported helper (for testing) would trigger a live CLI run against `process.argv`. Added a standard entry-point guard so the module is now safely importable.
- **Fixed:** removed the unused `cli-table3` dependency (installed, never actually imported anywhere).
- **Dead-code audit:** found 4 exported symbols with zero internal usage (`renderText`, `JARM_REFERENCE_DATABASE`, `RANGES_SNAPSHOT_DATE`, `EMBEDDED_RANGES`) — each now either has direct regression tests validating its structure, or is genuinely wired into the tool (the IP-range snapshot date is now disclosed in the HTML report footer whenever a scan relied on it).
- Test count: 35 → 76 Jest tests (test suites 5 → 8).

## 2.0.0
- Multi-layer architecture: HTTP signatures + DNS/CNAME + TLS certificate + JARM/JA3S active TLS fingerprinting.
- Correlation & Discrepancy Engine (`discrepancyEngine.js`) — cross-layer rules (origin leak, hidden CDN, TLS anomaly, known-malicious match).
- Weighted confidence scoring + 4-level risk categorization (`scorer.js`).
- Multi-vector active probing (query/header/cookie/POST-body/JSON) + response diffing beyond status codes.
- Externalized, versioned `signatures.json` (172 WAFs, extracted from wafw00f's real plugin logic).
- Concurrency pipeline (`--threads`) with CIDR block support, hard-capped at 1024 hosts, gated behind explicit authorization.
- Custom headers/cookie/bearer-token support (`--headers`, `--cookie`, `--bearer`) for scanning behind login walls.
- Structured exporters: JSON telemetry, flat CSV, executive HTML report.
- Ethics/authorization confirmation gate (interactive prompt or `--i-have-permission`).
- Test suite: 35 Jest tests + 8 node:test tests (JARM/JA3S validated against the real Python reference implementation).
- ESLint + GitHub Actions CI (Node 18/20/22 matrix).
- **Fixed:** version mismatch between `package.json` and the CLI's own `--version` output.
- **Fixed:** transient network errors (ECONNRESET/ETIMEDOUT) on the baseline request now retry with exponential backoff instead of failing the whole scan immediately.
- **Fixed:** an IPv6 CIDR block now fails with a clear, explicit error instead of being silently mis-parsed as a plain hostname.

## 1.0.0
- Initial release: wafw00f-inspired CLI, 172-signature passive/active HTTP detection, ASCII banner, crash handler, text/JSON/CSV output.
