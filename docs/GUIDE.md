# wafsniffer user guide

This guide explains what wafsniffer does, how to run it, and how to read
what it tells you. It walks through one complete example step by step:
a scan of **example.com**, including the HTTP responses the tool sees and
how it turns them into a result.

The [README](../README.md) is the technical reference (every option, every
layer, the scoring rules in full). Start here if you are new to the tool.

**Contents**

1. [What wafsniffer does](#1-what-wafsniffer-does)
2. [Install](#2-install)
3. [Your first scan](#3-your-first-scan)
4. [Try it safely: the demo site](#4-try-it-safely-the-demo-site)
5. [Worked example: scanning example.com, step by step](#5-worked-example-scanning-examplecom-step-by-step)
6. [How each part works](#6-how-each-part-works) — [HTTP fingerprinting](#61-http-waf-fingerprinting) · [active probing](#62-multi-vector-active-probing) · [DNS/CNAME](#63-dns--cname-intelligence) · [TLS/JARM/JA3S](#64-tls--jarm--ja3s) · [ASN](#65-asn-intelligence-optional) · [origin hints](#66-origin-hint-correlation-optional---mail-intel) · [explainable confidence](#67-explainable-confidence) · [reports](#68-html--json--csv-reporting) · [safeguards](#69-security-safeguards)
7. [Reading the results](#7-reading-the-results)
8. [Reports and output files](#8-reports-and-output-files)
9. [Common tasks](#9-common-tasks)
10. [Writing your own signature](#10-writing-your-own-signature)
11. [Troubleshooting](#11-troubleshooting)
12. [Use it legally](#12-use-it-legally)

---

## 1. What wafsniffer does

A **WAF** (Web Application Firewall) sits in front of a website and blocks
requests that look like attacks. Some WAFs run on a CDN in front of the
site (for example a cloud edge network), others run on the web server
itself (a hosting provider's firewall, a server module, a plugin).

wafsniffer answers three questions about a website you are allowed to test:

| Question | How it is answered |
|---|---|
| **Is there a WAF?** | It sends a normal request, then a few harmless requests that *look like* attacks, and compares the answers. |
| **Which one?** | It matches the responses against 175 known WAF and CDN signatures (headers, cookies, block-page text). |
| **Is it set up consistently?** | It checks DNS, the TLS certificate, IP ranges and the TLS handshake, and compares them with what the HTTP layer saw. A site that *says* it's behind a CDN but whose DNS points straight to a server may be bypassable. |

Every result comes with a **confidence** (how sure the tool is that a WAF
is there), a **risk** level (how worrying the setup looks) and a plain
explanation of the evidence behind both.

> The "attack-looking" requests are inert strings such as `1' OR '1'='1`
> or `<script>alert(1)</script>`. They exploit nothing; they only trigger a
> WAF's pattern rules. They will still show up in the target's security
> logs, which is why you need permission (see [section 12](#12-use-it-legally)).

---

## 2. Install

You need **Node.js 20.19 or newer** ([nodejs.org](https://nodejs.org)).
Nmap is optional (only used by `--nmap`).

```bash
# in the project folder
npm install
node src/cli.js --version        # prints the version, e.g. 2.x.y
```

Optional: `npm link` installs a global `wafsniffer` command, so you can type
`wafsniffer …` instead of `node src/cli.js …`. The examples below use
`node src/cli.js`, which always works.

**Windows (PowerShell):** the commands are the same. Use double quotes
around values that contain spaces, e.g. `--headers "X-Api-Key: abc"`.

**Windows (cmd.exe):** don't put single quotes around URLs — cmd passes
them through literally, and the tool refuses a quoted target. `#` is not a
comment in cmd either, so leave the comments in the examples out.

---

## 3. Your first scan

```bash
node src/cli.js https://www.your-site.example
```

The tool first asks you to confirm that you are authorized to scan the
target. Type `yes` to continue. In scripts, add `--i-have-permission`
instead.

A few useful variations:

```bash
node src/cli.js https://www.your-site.example -v                 # show every request it makes
node src/cli.js https://www.your-site.example -o report.html     # save a visual HTML report
node src/cli.js https://www.your-site.example --http-only        # HTTP checks only (fastest)
node src/cli.js https://www.your-site.example -T 2               # slower, politer scan
node src/cli.js https://www.your-site.example --passive          # look only: no attack-looking requests
```

---

## 4. Try it safely: the demo site

The project includes a small local website with a **pretend WAF called
"DemoShield"**, so you can see the tool working without scanning anyone
else's site. DemoShield is invented for this demo; it does not exist.

**Terminal 1** — start the demo site:

```bash
node examples/demo-server.js
```

```
Demo site with a fake WAF ("DemoShield") listening on http://127.0.0.1:8080
```

**Terminal 2** — scan it:

```bash
node src/cli.js http://127.0.0.1:8080 --i-have-permission
```

Real output:

```
[!] http://127.0.0.1:8080 -> Several probes were blocked, no specific vendor matched (Generic WAF/IPS) (confidence 85%, risk Low).

Target : http://127.0.0.1:8080
Result : GENERIC WAF/IPS
Baseline HTTP status: 200
Confidence: 85%    Risk: Low
Why    : 85% — attack probes were blocked, so something filters traffic; no CDN/WAF edge was seen (likely an on-server or hosting-provider WAF).
Evidence: CNAME not applicable · TLS certificate not checked · IP range / network no match · HTTP partial · Blocking observed matched
Limit  : Network ownership (ASN) was not checked; enable --asn or --asn-db.
Reasons:
  - [Generic WAF] 10 probes got block status codes that a clean request of the same kind did not: SQLi-like (query string) → 403, XSS-like (query string) → 403, Path-traversal-like (query string) → 403, SQLi-like (User-Agent) → 403, XSS-like (Referer) → 403, Path-traversal-like (X-Forwarded-For) → 403, SQLi-like (Cookie) → 403, Cmd-injection-like (POST form body) → 403, XSS-like (JSON body) → 403, SQLi-like (JSON body) → 403
DNS    : CNAME (none) | IPs 127.0.0.1
------------------------------------------------------------
```

The tool saw all 10 attack-looking requests blocked while normal requests
worked, so it is confident **something** filters traffic (85%). It can't
name the product, because DemoShield isn't in the bundled signature list.

Terminal 1 shows the same thing from the website's side:

```
[demo] allowed GET /
[demo] BLOCKED GET /?waf_probe=1%27%20OR%20%271%27%3D%271 (rule: sqli, incident 1001)
[demo] BLOCKED GET /?waf_probe=%3Cscript%3Ealert(1)%3C%2Fscript%3E (rule: xss, incident 1002)
...
```

Now teach the tool what DemoShield looks like. The file
`examples/demo-signatures.json` describes it (see
[section 10](#10-writing-your-own-signature)):

```bash
node src/cli.js http://127.0.0.1:8080 --i-have-permission --signatures examples/demo-signatures.json
```

```
[+] http://127.0.0.1:8080 -> WAF detected: DemoShield (example WAF) (confidence 90%, risk Low)

Target : http://127.0.0.1:8080
Result : WAF DETECTED
WAF(s) : DemoShield (example WAF)
Baseline HTTP status: 200
Confidence: 90%    Risk: Low
Why    : 90% — evidence from HTTP, Blocking observed.
Evidence: CNAME not applicable · TLS certificate not checked · IP range / network no match · HTTP matched · Blocking observed matched
Limit  : Network ownership (ASN) was not checked; enable --asn or --asn-db.
Reasons:
  - [DemoShield (example WAF)] [Active Probe: SQLi-like (query string)]
  - [DemoShield (example WAF)] Matched header "x-demoshield-incident" (value: "1014")
DNS    : CNAME (none) | IPs 127.0.0.1
  [NO_EDGE_FOOTPRINT] HTTP layer identified DemoShield (example WAF). No edge/CDN signal was found, which is expected for an on-premise appliance or plugin (or a cloud WAF whose footprint isn't in this tool's dataset) — not evidence of a bypass on its own.
```

This time it names the WAF, because it recognised DemoShield's block page
on the very first attack-looking request. Press `Ctrl+C` in terminal 1 to
stop the demo site.

---

## 5. Worked example: scanning example.com, step by step

This section follows one scan from start to finish. The scenario:

- You run `node src/cli.js https://example.com`.
- `example.com` redirects to `www.example.com`.
- `www.example.com` is protected by DemoShield, running on the web server
  itself (no CDN in front).

> **About this example.** `example.com` is a domain reserved for
> documentation, and DemoShield is invented. The HTTP responses below are
> **fake**, written for this guide; the IP address `203.0.113.10` is a
> documentation address and the TLS/JARM values are made up. The final
> output was produced by wafsniffer's real scoring, correlation and
> output code from these values, with the HTTP evidence taken from a real
> scan of the demo site in [section 4](#4-try-it-safely-the-demo-site).

### Step 1 — the normal request (baseline)

wafsniffer first makes one ordinary request, like a browser would, and
follows redirects.

```http
GET / HTTP/1.1
Host: example.com
User-Agent: Mozilla/5.0 (...) Chrome/124.0 Safari/537.36 wafsniffer/2.x.y
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8
```

```http
HTTP/1.1 301 Moved Permanently
Location: https://www.example.com/
```

`www.example.com` is the same site (same registrable domain), so the
redirect is followed:

```http
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Server: nginx

<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Example Domain</title></head>
<body>
  <h1>Example Domain</h1>
  <p>Welcome to the example shop.</p>
</body>
</html>
```

This response is the **baseline**: what the site looks like to a normal
visitor. From now on, everything is compared with it, and all further
requests go to `https://www.example.com/` (where the site ended up).

> If `example.com` had redirected to a **different** site (say
> `example.net`), wafsniffer would stop here: it never sends
> attack-looking requests to a site you didn't name.

### Step 2 — the passive check

The baseline is checked against all 175 signatures: is there a WAF
cookie, a vendor header, a known text in the page? Here, nothing matches
(`Server: nginx` is a web server, not a WAF). Many WAFs stay invisible
until they block something, so the tool moves on.

### Step 3 — the attack-looking requests (probes)

wafsniffer now sends up to 10 requests, each putting one harmless
attack-looking string into a different part of the request, because WAFs
often only inspect some parts:

| Probe | Where the string goes |
|---|---|
| SQLi-like | query string, User-Agent header, Cookie, JSON body |
| XSS-like | query string, Referer header, JSON body |
| Path-traversal-like | query string, X-Forwarded-For header |
| Command-injection-like | form (POST) body |

The first probe:

```http
GET /?waf_probe=1%27%20OR%20%271%27%3D%271 HTTP/1.1
Host: www.example.com
```

The fake response from DemoShield:

```http
HTTP/1.1 403 Forbidden
Content-Type: text/html; charset=utf-8
X-DemoShield-Incident: 1001

<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Request blocked | DemoShield</title></head>
<body>
  <h1>Access denied</h1>
  <p>Your request was blocked by <strong>DemoShield Web Application Firewall</strong>
     because it matched a security rule.</p>
  <p>Incident ID: 1001</p>
</body>
</html>
```

Two things count here:

1. **The request was blocked.** The normal page gave `200`; the same page
   with an attack-looking parameter gave `403`.
2. **The block page names its vendor.** With the DemoShield signature
   loaded, the header `X-DemoShield-Incident` matches. That is the
   strongest kind of HTTP evidence: a vendor's block page seen *in
   response to an attack*. Because the WAF is now identified, the
   remaining probes are skipped (use `-a` to keep going and find
   everything).

How a block is decided, so normal site behaviour isn't mistaken for a WAF:

- Only `403`, `406`, `419`, `501` and `999` count as "blocked". `429`
  (rate limiting) does not; the tool slows down instead.
- Every probe is compared with a **clean twin**: the same request with a
  harmless value in the same place (`?waf_probe=probe-baseline-check`, a
  harmless User-Agent, Referer, X-Forwarded-For or cookie, or a clean
  POST/JSON body). An application that rejects *any* unknown parameter or
  foreign Referer is therefore not mistaken for a WAF (v2.18.0). If the
  clean twin already fails (403, 405, or 429 even after waiting), those
  probes are **not sent** and are listed under **Skipped** in plain words.
  Skipped counts neither for nor against a WAF.
- On pages that change on every load (rotating widgets, ads, timestamps),
  the clean twin is fetched again; differences that two clean requests
  already show are treated as noise, not as a reaction to the probe.
- Without a named vendor, at least **two different** probes must be
  blocked before the result says "Generic WAF". One blocked probe could be
  the application itself.

### Step 4 — the network layers

Because the HTTP answers came from `www.example.com`, the network checks
run on that host too:

| Layer | What it found (fake values) | Meaning |
|---|---|---|
| DNS / CNAME | no CNAME; A record `203.0.113.10` | Not pointed at a CDN by name. CNAME is *not applicable* (the host has none), so it is left out of the score instead of counting against it. |
| IP range | `203.0.113.10` is in no known CDN/WAF range | Traffic goes straight to a server, not through a CDN edge. |
| TLS certificate | issued by Let's Encrypt | A general-purpose certificate authority, used by millions of sites; says nothing about a WAF. |
| TLS handshake (JARM) | a fingerprint, not in the reference list of known-malicious servers | Nothing unusual. |

### Step 5 — correlation and scoring

**Do the layers agree?** The HTTP layer found a WAF that has no CDN
footprint, and the network layers found no CDN. That is consistent with a
WAF running on the server, so the only finding is informational:
`NO_EDGE_FOOTPRINT`, risk **Low**.

Had the HTTP layer found a *CDN-based* WAF (say, a vendor that always sits
on its own edge network) while DNS pointed straight at a hosting server,
the finding would be `POTENTIAL_ORIGIN_EXPOSURE`, risk **Medium** (or
**High** if `--asn` showed the IP belongs to a hosting company): the site
*might* be reachable without going through its WAF. It is never Critical,
because wafsniffer doesn't connect to the origin to prove it, and missing
evidence can also just be a gap in the tool's provider data.

**How sure is it?** Confidence is the higher of two scores:

- *Edge score* (is there a CDN/WAF edge?): CNAME is not applicable, so
  the weights become TLS 35, IP 15, HTTP 10 out of 60. Only HTTP matched:
  10 / 60 ≈ **17%**.
- *Behaviour score* (was blocking seen?): a vendor's block page on an
  attack-looking request = **90%**.

Final confidence: **90%**.

### Step 6 — what you see

```
Target : https://example.com
Result : WAF DETECTED
WAF(s) : DemoShield (example WAF)
Baseline HTTP status: 200
Confidence: 90%    Risk: Low
Why    : 90% — evidence from HTTP, Blocking observed.
Evidence: CNAME not applicable · TLS certificate no match · IP range / network no match · HTTP matched · Blocking observed matched
Limit  : Network ownership (ASN) was not checked; enable --asn or --asn-db.
Reasons:
  - [DemoShield (example WAF)] [Active Probe: SQLi-like (query string)]
  - [DemoShield (example WAF)] Matched header "x-demoshield-incident" (value: "1001")
Host   : www.example.com (DNS/TLS checked on the redirect destination)
DNS    : CNAME (none) | IPs 203.0.113.10
TLS    : Issuer: C=US, O=Let's Encrypt, CN=R11 | Subject: CN=www.example.com | Proto/Cipher: TLSv1.3/TLS_AES_256_GCM_SHA384 | SANs: www.example.com, example.com
JARM   : 3fd3fd0003fd3fd21c3fd3fd3fd3fd2b66a312d81ed1efa0f55830f7490cb2
  [NO_EDGE_FOOTPRINT] HTTP layer identified DemoShield (example WAF). No edge/CDN signal was found, which is expected for an on-premise appliance or plugin (or a cloud WAF whose footprint isn't in this tool's dataset) — not evidence of a bypass on its own.
------------------------------------------------------------
```

Line by line:

| Line | Meaning |
|---|---|
| `Result` | The verdict: `WAF DETECTED`, `GENERIC WAF/IPS`, `CDN/EDGE IDENTIFIED (no WAF blocking seen)`, `INCONCLUSIVE (weak evidence only)`, `NO WAF DETECTED` or, with `--passive`, `NO SIGNATURE …` (see [7.1](#71-the-verdict)). |
| `WAF(s)` | The named product(s). |
| `Baseline HTTP status` | Status of the normal request, after redirects. |
| `Confidence` / `Risk` | How sure, and how worrying (see [7.2](#72-confidence-and-risk)). |
| `Why` | One sentence saying what decided the confidence. |
| `Evidence` | The state of each kind of evidence (see [7.3](#73-evidence-states)). |
| `Reasons` | Exactly what matched, and on which request. `[Active Probe: …]` means it was seen on an attack-looking request. |
| `Host` | Shown only when the network checks ran on a different host than you typed (after a same-site redirect). |
| `DNS` / `TLS` / `JARM` | Raw findings from the network layers. |
| `[CODE] …` | Findings from comparing the layers (see [7.4](#74-findings-codes)). |

The same result in JSON (`-o result.json`), shortened:

```json
{
  "scan_meta": { "tool": "wafsniffer", "version": "2.x.y", "target_count": 1 },
  "results": [
    {
      "target": "https://example.com",
      "ok": true,
      "analysedHost": "www.example.com",
      "http": {
        "verdict": "detected",
        "wafs": ["DemoShield (example WAF)"],
        "activeConfirmed": ["DemoShield (example WAF)"],
        "baselineStatus": 200,
        "finalUrl": "https://www.example.com/"
      },
      "dns": { "cnameChain": [], "resolvedIps": ["203.0.113.10"] },
      "confidence": 90,
      "risk": "Low",
      "discrepancies": [{ "code": "NO_EDGE_FOOTPRINT", "severity": "info", "message": "…" }],
      "confidenceExplanation": {
        "summary": "90% — evidence from HTTP, Blocking observed.",
        "evidence": [
          { "label": "CNAME", "state": "not_applicable" },
          { "label": "TLS certificate", "state": "no_match" },
          { "label": "IP range / network", "state": "no_match" },
          { "label": "HTTP", "state": "matched", "contribution": 16.7 },
          { "label": "Blocking observed", "state": "matched", "contribution": 73.3 }
        ]
      }
    }
  ]
}
```

---

## 6. How each part works

Section 5 showed one scan end to end. This section takes each part of the
tool in turn: what it does, why it is there, where you see its result, and
what it can't tell you.

### 6.1 HTTP WAF fingerprinting

**What it does.** Compares HTTP responses with **175 WAF and CDN signatures**
(`src/signatures.json`, derived from the wafw00f project, BSD-3-Clause). A
signature is a set of rules about a response header, a `Set-Cookie` line,
the page text, the status text or the status code. A WAF matches if **any
one** of its rule groups matches completely (see
[section 10](#10-writing-your-own-signature) for the format).

**When.** On the normal page first ("passive"). If nothing matches, the
same signatures are checked on every probe response, because many WAFs
only reveal themselves on their block page ("active").

**Not every match counts everywhere (v2.16.2).** Page-text rules only count
on an error page or a blocked probe (a blog post that mentions a vendor is
not a WAF) — or on a changed probe response where the text is **new**, not
also on the clean page (v2.18.0); status rules and rules for plain
infrastructure (load balancers, caches, proxies) only on a probe that was
really blocked. CDN, hosting and proxy fingerprints (`"kind": "edge"`)
give the verdict **CDN/edge identified** unless blocking is seen. See
[section 10](#10-writing-your-own-signature).

**Where you see it.** `WAF(s)` and `Reasons` in the terminal; `http.wafs`
and `http.activeConfirmed` in JSON. `[Active Probe: …]` in a reason means
the match was on a block page, which is the strongest evidence.

**Limits.** Products not in the list show up as *Generic WAF/IPS*. A header
can be copied or forwarded, so a passive match alone is weaker than a block
page; the cross-layer checks (6.6, 6.7) exist partly for this reason.
`-t <name>` checks only the named product (an exact name, or every product whose name contains the text); `--list` shows all names.

### 6.2 Multi-vector active probing

**What it does.** Sends up to **10 requests with harmless attack-looking
text**, each in a different place, because many WAFs inspect only some
parts of a request:

| Where | Probes |
|---|---|
| Query string | SQL-injection-like, XSS-like, path-traversal-like |
| Headers | SQL-injection-like `User-Agent`, XSS-like `Referer`, traversal-like `X-Forwarded-For` |
| Cookie | SQL-injection-like |
| Body | command-injection-like form POST; XSS-like and SQL-injection-like JSON |

**How a block is judged.** A probe counts as blocked when it gets 403,
406, 419, 501 or 999 and its **clean twin** (same place, harmless value)
didn't. The clean twin is sent *before* the probe (so a WAF that bans you after the probe can't spoil the
comparison). Two different blocked probes are needed for *Generic WAF*.

**Being polite.** Probes stop as soon as a WAF is named (unless `-a`).
`429 Too Many Requests` is never counted as a block; the tool waits (and
honours `Retry-After`), and stops probing after 3 in a row. A 429 on a
*normal* comparison request gets one more try after waiting; if it is
still 429, the related probes are skipped. After 3 probes in a row fail at
the network level, it stops too. `--delay` and `-T` slow everything down,
and `--passive` sends no probes at all (section 9).

**"Blocking observed: not checked".** Shown when no probe was compared:
a vendor signature already matched the normal page (so probing stopped —
use `-a` to probe anyway), `--passive` was used, or every probe was
skipped. It is not the same as "no probe was blocked".

**Where you see it.** `Reasons` (which probes were blocked, with status
codes); `-v` prints each request as it is sent.

### 6.3 DNS / CNAME intelligence

**What it does.** Follows the host's **CNAME chain** (up to 10 steps) and
resolves its IPv4 and IPv6 addresses. A CNAME pointing to a CDN's own
domain (for example `….cloudfront.net` or `….cdn.cloudflare.net`) is
strong evidence: the site owner set it up deliberately. 21 providers are
recognised. The addresses are then checked against **published CDN IP
ranges**: Cloudflare and Fastly (built in, dated), AWS CloudFront and
Google (downloaded once per run).

**Hosting platforms (v2.17.0).** Vercel, Netlify and GitHub Pages serve
every site through their own edge network, so they count as edge
evidence too:

| Platform | Recognised by |
|---|---|
| Vercel | its networks registered at ARIN (built in); CNAME `cname.vercel-dns.com` or `<id>.vercel-dns-017.com`; headers `server: Vercel`, `x-vercel-id` |
| Netlify | CNAME `<site>.netlify.app` / `apex-loadbalancer.netlify.com`; its apex address 75.2.60.5; headers `server: Netlify`, `x-nf-request-id` |
| GitHub Pages | CNAME `<user>.github.io`; GitHub's four documented apex addresses (IPv4 and IPv6). Counted as Fastly, which serves GitHub Pages |

Part of Vercel's address space is announced through Amazon's network
(AS16509), so `--asn` alone would say "Amazon cloud"; the built-in range
is what identifies it. A Vercel or Netlify site has no separate origin
server behind the platform, so a missing range match there never raises
`POTENTIAL_ORIGIN_EXPOSURE`.

**Why it matters.** It can identify a CDN even when the HTTP layer sees
nothing, and it is the main way to spot a site that *claims* a CDN but
whose DNS points straight at a server (see 6.7).

**Where you see it.** `DNS :` line; the `CNAME` and `IP range` evidence;
`dns.*` in JSON.

**Limits.** A host with no CNAME at all (most apex domains) makes CNAME
*not applicable*, and it is left out of the score instead of counting
against the site. Some providers don't publish IP ranges (Akamai, Azure,
Imperva), so for them only CNAME, TLS or ASN evidence works. "Google" IP
ranges mean Google's own services: ranges rented by Google Cloud customers
are excluded, because an ordinary server there isn't an edge.

### 6.4 TLS / JARM / JA3S

Three separate checks on the HTTPS connection:

| Check | What it does | What it is used for |
|---|---|---|
| **Certificate** | One normal TLS connection; reads issuer, subject, names (SANs), protocol and cipher. | An issuer that only issues for one CDN's edge (Cloudflare, Akamai, Fastly, Sucuri, Imperva) counts as evidence — only if the certificate **validates** and the issuer's organisation is that CA's exact name (v2.18.0: a self-signed certificate that merely says "Cloudflare" is shown as "does not validate" and not counted). General-purpose and cloud-wide issuers (Let's Encrypt, Google Trust Services, Amazon/ACM, Microsoft Azure) are shown but **not** counted: they also issue to ordinary servers and load balancers. A CDN's **origin** certificate (e.g. Cloudflare Origin CA) is the opposite of edge evidence: the edge never shows it, so seeing it means the connection reached the origin server directly (`ORIGIN_CERTIFICATE_SERVED`). |
| **JARM** | 10 deliberately unusual TLS handshakes; the server's 10 answers are combined into one 62-character fingerprint of how its TLS stack behaves. | Compared with a small list of known **malicious server** fingerprints (currently 2 documented Cobalt Strike defaults). A match is a security risk finding, not WAF evidence. |
| **JA3S** | One handshake, fingerprinting the server's answer. | Used only when JARM gets no answer, so you still get a fingerprint. |

**Where you see it.** `TLS :` and `JARM :` lines; `tlsCert` and
`jarmIntel` in JSON.

**Limits.** No CDN JARM list is included: those fingerprints change and
aren't reliably published, so guessing them would produce false matches.
For plain `http://` targets on a custom port (e.g. `http://host:8080`) the
TLS checks are skipped and marked *not checked*, since port 443 may be a
different service. The JARM implementation is a port of Salesforce's
(BSD-3-Clause).

### 6.5 ASN intelligence (optional)

**What it does.** Looks up which **network** (Autonomous System) owns each
IP address, e.g. a CDN's own network versus a hosting company. This is
what makes an origin-leak finding concrete: "the site shows a CDN's
headers, but its IP belongs to a hosting provider".

| Option | Source | Privacy |
|---|---|---|
| `--asn-db <file>` | A local copy of the free iptoasn.com database (`ip2asn-v4.tsv.gz`, download it yourself). | Nothing leaves your machine. |
| `--asn` | Team Cymru's free DNS service. | Sends the IPs (grouped to /24) to a third party. Don't use it for confidential target lists. |

Networks are sorted into three kinds:

- **CDN/WAF edge** (Cloudflare, Akamai, Fastly, Imperva, Sucuri): counted
  as edge evidence.
- **Cloud, ambiguous** (Amazon, Google, Microsoft): their networks carry
  both CDN edges and ordinary customer servers, so they are shown but
  never counted either way.
- **Other** (hosting companies, ISPs): named in origin-leak findings.

**Where you see it.** `ASN :` line; `dns.asn` in JSON; `asn` columns in
CSV. **Limit:** IPv4 only.

### 6.6 Origin-hint correlation (optional, `--mail-intel`)

**The idea.** A site behind a CDN hides its real server (the *origin*).
Its **mail records** sometimes give it away: a self-hosted
`mail.example.com`, or an SPF entry listing the server's own IP.
`--mail-intel` reads the domain's **MX** and **SPF** records (plain DNS;
nothing is sent to the site) and looks for such hosts.

**How a candidate scores** (1–2 points = *low*, 3 = *moderate*):

- +1 not inside a CDN network and not a known email service (Google
  Workspace, Microsoft 365, Proofpoint, SendGrid and ~20 more are skipped);
- +1 named under the site's own domain;
- +1 on a hosting/ISP network (needs `--asn` or `--asn-db`).

**Ground rules.**

- These are **hints, never proof**. Confirming one would mean requesting
  the website directly from that IP, which wafsniffer deliberately doesn't
  do. The terminal, HTML and JSON outputs say "confirmed origin exposure: No".
- Hints never change confidence. A *moderate* hint adds one medium
  finding (`POTENTIAL_ORIGIN_INFRASTRUCTURE`); *low* is informational. Mail
  evidence alone never reaches *high*.
- Only meaningful when the site is behind a CDN; otherwise its own IP
  already is the origin.
- Statuses: *none* (everything checked, nothing found), *incomplete*
  (nothing found, but some lookups failed or the SPF policy was only partly
  evaluated), *unknown* (both lookups failed), *low* / *moderate*, *not
  applicable*.
- Bounded: SPF lookups follow the standard's limits, with a backstop of
  150 DNS queries and 20 seconds per target.

### 6.7 Explainable confidence

Every result explains itself, so you never have to trust a bare number.

**Confidence** is the higher of two scores:

| Score | Built from |
|---|---|
| Edge score | CNAME 40%, TLS certificate 35%, IP range / ASN 15%, HTTP 10% (named WAF = full, blocking without a name = half, response differences = a quarter). Categories that can't apply are left out and the rest rescaled. |
| Behaviour score | Block page of a named WAF on a probe 90%; 2 / 3 / 4 / 5+ different blocked probes 55 / 65 / 75 / 85%; one blocked probe or differences only 0%. |

**Risk** comes from comparing the layers (the findings codes in
[7.4](#74-findings-codes)), for example:

- the HTTP layer and DNS/TLS name the same vendor → `CONSISTENT_WAF_DEPLOYMENT` (good);
- HTTP shows a CDN-based WAF but DNS/TLS show no CDN → `POTENTIAL_ORIGIN_EXPOSURE` (the site *may* be reachable around its WAF; unverified, so Medium, or High with ASN evidence);
- the two name different vendors → `VENDOR_MISMATCH`.

**Where you see it.** The `Why` sentence, the `Evidence` line (one state
per category, see [7.3](#73-evidence-states)), and in JSON
`confidenceBreakdown` (each category's share) and `confidenceExplanation`
(states, details and *limitations*, such as "ASN was not checked").

**Every finding also explains itself:** what kind of evidence it rests on
(`basis`), what else could cause it (`alternatives`) and what to check by
hand (`verify`). In the terminal, Medium and worse findings print
`Could also be:` and `Check:` lines; the HTML report has an "Other
explanations & what to check" section under each finding.

**HTTP-only mode** (`--http-only`) skips DNS/TLS/IP, so confidence then
reflects HTTP evidence only. It can still be high (blocking seen: up to
90%), but it says nothing about whether a CDN is in front, and no
cross-layer findings are made.

### 6.8 HTML / JSON / CSV reporting

| Format | Best for | Contents |
|---|---|---|
| **Terminal** | Reading one scan | Verdict, confidence, risk, why, evidence, reasons, network findings. |
| **HTML** (`-o report.html`) | Sharing with people | One self-contained file: key findings first, verdict badges, a confidence breakdown bar per target, a sortable, searchable and filterable results table, detail cards (worst first), charts for risk, verdicts and vendors, copy buttons, light/dark mode, a print/PDF layout. Works offline and without JavaScript. |
| **JSON** (`-o results.json`) | Scripts, other tools, archiving | Everything: per-layer raw data, findings, breakdown, explanation; `scan_meta` with tool version, signature set and `--fail-on` outcome. |
| **CSV** (`-o results.csv`) | Spreadsheets | One row per target: verdict, WAFs, confidence, risk, findings codes, providers per layer, certificate issuer, JARM, ASN, evidence states, mail and origin-hint columns, open ports, and the host analysed. |
| **Text** (`-o results.txt`) | Plain logs | The terminal output without colours, including the `Limit :` lines. |

Only `.txt`, `.json`, `.csv` and `.html` are accepted (v2.18.0). To send a
report to **stdout**, use `-o -` (text), `-o -.json`, `-o -.csv` or
`-o -.html`; the banner and progress lines then go to stderr, so the report
can be piped: `node src/cli.js https://example.com -o -.json > results.json`.

With several targets, the terminal also prints a one-line summary (how
many are protected, failed, critical).

**CSV columns.** One row per target. Newer columns are only ever added at
the end, so existing positions don't move. The main ones:

| Column | Values |
|---|---|
| `target`, `ok`, `analysed_host` | the target as scanned (normalised: `example.com` becomes `http://example.com`); whether it could be scanned; the host actually analysed (differs after a redirect) |
| `verdict` | `detected`, `generic`, `edge`, `inconclusive`, `none`, `failed`. With `--passive`, `none` means "no signature on the normal page" (blocking not tested) — `probes_sent` is then `false`, and the HTML shows *No signature (passive)* |
| `wafs` | vendor names, `\|`-separated |
| `confidence`, `risk` | 0–100; `Low` / `Medium` / `High` / `Critical`, or `Not assessed` with `--http-only` |
| `discrepancy_codes` | finding codes, `\|`-separated |
| `jarm_method` | `jarm`, `ja3s` (fingerprint taken), `none` (tried, no answer), `skipped` (`--passive`), `no_tls` (plain HTTP target), `not_checked` (`--http-only`) |
| `evidence_states` | `category=state` pairs, `\|`-separated, e.g. `cname=matched\|tlsCert=no_match` |
| `probes_sent` | `true` / `false` — whether attack-looking probes were sent at all |

The other columns (providers per layer, certificate issuer, ASN, mail and
origin-hint data, open ports) are named after what they hold.

### 6.9 Security safeguards

wafsniffer is a security tool, so it is built not to cause harm itself:

**Protecting the sites you scan, and you**

- **Authorization gate.** Every scan asks you to type `yes` to confirm you
  are allowed to scan (or `--i-have-permission` in scripts). Ranges
  (CIDR) are refused without it and capped at **1024 addresses**.
- **Probes stay on the site you named.** If a site redirects to a
  different site, no attack-looking requests are sent there.
- **No traffic into your own network.** If a public site redirects to a
  private address (`localhost`, `192.168.x.x`, cloud metadata
  `169.254.169.254`…), the redirect is refused. This is checked when the
  connection is made, so DNS tricks can't get around it.
- **Host names can't smuggle you inside.** A host name that resolves to
  *any* private address is refused unless you add `--allow-internal` (for
  your own intranet names). If its DNS lookup fails, protection stays on.
  Private IP addresses you type yourself, and `localhost`, are allowed.
  The same protection covers the TLS checks, the JARM/JA3S handshakes and
  `--nmap`, not only the HTTP requests.
- **Your credentials stay put.** On a redirect to another origin, everything
  you supplied (`--cookie`, `--bearer`, every `--headers` header) is dropped,
  and probes sent there afterwards go without it too. URLs containing
  `user:password@` are refused, and the `--proxy` password is never printed.
- **Gentle by default.** Rate-limit back-off, early stops, timing
  profiles, `--delay`.

**Protecting the tool from hostile sites**

- Responses are read up to **2 MB**; the rest is discarded.
- Every regex in a custom signature file is timed against tricky input
  in a separate worker that can be killed; slow ones (a "ReDoS" risk) are
  refused, and malformed rules are rejected with a clear message.
- Everything a site sends is escaped before display: terminal control
  characters are removed, HTML output is escaped and the report has a
  strict Content-Security-Policy, and CSV cells that could run as
  spreadsheet formulas are neutralised.
- `--nmap` runs Nmap without a shell, and `--nmap-args` only accepts an
  allowlist of options.
- DNS lookups have time limits, and mail lookups have query and time budgets.

**Being honest about data leaving your machine**

- By default the tool contacts only the target, your DNS resolver, and
  the AWS/Google IP-range lists. `--asn` (Team Cymru) is the only option
  that sends your targets' IPs to a third party, and it says so when used.
- `--proxy` covers the HTTP requests only; DNS, TLS and JARM connect
  directly. The tool warns about this.

**Known limits** are listed in the README ("Honesty notes").

---

## 7. Reading the results

### 7.1 The verdict

| Verdict | Means | Typical next step |
|---|---|---|
| **WAF DETECTED** | A known WAF signature matched. | Check the `Reasons` to see whether it matched on a normal page or on a block page. |
| **GENERIC WAF/IPS** | At least two different attack-looking requests were blocked, but no product was recognised. | Often an on-server or hosting-provider WAF. Run with `-v` to see the blocked requests. |
| **CDN/EDGE IDENTIFIED (no WAF blocking seen)** | Only a CDN, hosting platform, load balancer or proxy was recognised (Netlify, Fastly, CloudFront, Varnish…), and nothing was blocked. The platform is known; an active WAF is not (v2.18.0). | If blocking matters, test it with permission (`-a -v`), or ask the site owner whether WAF rules are on. |
| **INCONCLUSIVE (weak evidence only)** | Something changed (one blocked request, different pages, connections reset on attacks, or a clean request blocked afterwards too), but not enough to call it a WAF. | Re-run with `-a -v`; dynamic pages and form validation can cause this. |
| **NO WAF DETECTED** | Nothing was blocked and nothing matched. | Not proof there is no WAF: some only block real attacks, or block after many requests. |
| **NO SIGNATURE (passive mode: blocking not tested)** | `--passive`: the normal page showed no vendor signature. Blocking was never tested. | Run without `--passive` (with permission) to test blocking. |

### 7.2 Confidence and risk

They measure different things:

- **Confidence (0–100%)**: how sure the tool is that a WAF/CDN protects the
  site. It is the higher of an *edge score* (CNAME 40, TLS certificate 35,
  IP range 15, HTTP 10) and a *behaviour score* (block page on a probe 90;
  2 / 3 / 4 / 5+ blocked probes 55 / 65 / 75 / 85).
- **Risk (Low / Medium / High / Critical)**: how worrying the *setup*
  looks, from the cross-layer findings below. A site can be 95% "has a
  WAF" and still High risk, if the WAF looks bypassable.

### 7.3 Evidence states

| State | Means |
|---|---|
| matched | Checked, and it points to a CDN/WAF. |
| partial | Weaker evidence (blocking without a vendor name). |
| no match | Checked successfully; nothing found. |
| not applicable | Can't exist for this target (no CNAME on a plain A record or an IP address). |
| not checked | Skipped (`--http-only`, `--passive`, a plain-HTTP port, an optional lookup not enabled, or — for *Blocking observed* — no probe was sent or compared). |
| failed | The lookup or connection failed. This is **not** evidence that nothing is there. |

### 7.4 Findings codes

| Code | Risk | Means |
|---|---|---|
| `CONSISTENT_WAF_DEPLOYMENT` | Low | HTTP and network layers agree on the same vendor. The good case. |
| `NO_EDGE_FOOTPRINT` | Low | A WAF without a CDN was found, and no CDN is in front. Normal for on-server WAFs. |
| `LAYERED_PROTECTION` | Low | An on-server WAF behind a CDN. |
| `CDN_CONFIRMED` | Low | Only a CDN / hosting platform was recognised over HTTP (verdict *CDN/edge identified*), and DNS/IP/certificate agree. No active WAF was identified (v2.18.1). |
| `EDGE_NOT_CORROBORATED` | Low | HTTP headers name a CDN / hosting platform, but DNS/IP/certificate show no footprint of it (e.g. apex A records). Not a bypass on its own (v2.18.1). |
| `EDGE_NOT_VERIFIABLE` | Low | A WAF/CDN was named, but this tool knows that provider only by CNAME and the host has none, so its edge can't be checked (v2.18.1). |
| `RANGE_DATA_UNAVAILABLE` | Low | The AWS/Google IP list could not be downloaded this run, so the addresses weren't checked against it (v2.18.0). |
| `TRANSPORT_UNCHECKED` | Low | A WAF was named over HTTP, but the DNS lookup failed, so the layers couldn't be compared (v2.18.0). |
| `HIDDEN_CDN` | Low | A CDN was found in DNS/TLS, but no WAF answered at the HTTP layer. |
| `CROSS_SITE_REDIRECT` | Low | The target redirects to another site; HTTP and network results were not compared. |
| `POTENTIAL_ORIGIN_INFRASTRUCTURE` | Low / Medium | `--mail-intel` only: mail records point to servers outside the CDN. A hint to check, not a confirmed leak. |
| `VENDOR_MISMATCH` | Medium | HTTP says one vendor, the network layers another. Possibly layered services. |
| `TLS_BEHAVIORAL_ANOMALY` | Medium | The certificate matches a CDN, but the TLS fingerprint got no answer. |
| `POTENTIAL_ORIGIN_EXPOSURE` | Medium / High | HTTP shows a CDN-based WAF, but DNS/TLS show no CDN: the server *may* be reachable directly, around the WAF. Not verified. High only when ASN data shows every IP belongs to a hosting/ISP network and the tool knows that vendor's edge addresses. For vendors known only by CNAME, an A-record site gives `EDGE_NOT_VERIFIABLE` instead (v2.18.1). (Called `CRITICAL_ORIGIN_LEAK` before v2.16.0.) |
| `ORIGIN_CERTIFICATE_SERVED` | Medium | The server showed a CDN's origin-only certificate (e.g. Cloudflare Origin CA): this connection reached the origin directly, not the CDN edge. |
| `KNOWN_MALICIOUS_TLS_PROFILE` | High (usually) | The TLS fingerprint matches a known malicious/command-and-control server profile. |

---

## 8. Reports and output files

`-o <file>` picks the format from the file extension:

| Command | You get |
|---|---|
| `-o report.html` | A visual report to open in a browser: summary, charts, filters, search, light/dark mode. See [`sample-report.html`](sample-report.html). |
| `-o results.json` | Everything, for scripts and other tools. |
| `-o results.csv` | One row per target, for spreadsheets (the `verdict` column tells *generic* apart from *none*). |
| `-o results.txt` | The same text as the terminal, without colours. |
| `-o -` | Text to standard output. |

With `-o`, the terminal shows a one-line summary per target; the details
are in the file.

---

## 9. Common tasks

**Look, don't test (`--passive`)**

One normal request per site, plus DNS and the TLS certificate. No
attack-looking requests and no JARM/JA3S handshakes, so the site sees what
looks like one ordinary visit. It still finds a CDN/WAF by its CNAME, IP
range, certificate or headers, but it can't tell whether the site
*blocks* attacks, and the report says so. Useful for a first look, for
sites you are allowed to look at but not to test, or for many sites at once.

```bash
node src/cli.js https://example.com --passive -o first-look.html
```

`--passive` can't be combined with `--nmap` (a port scan isn't passive).

**Several sites at once**

```bash
node src/cli.js https://a.example https://b.example --threads 2
```

**A site behind a login** (pass your session; credentials are never sent to
another site after a redirect)

```bash
node src/cli.js https://app.example --cookie "session=abc123"
node src/cli.js https://api.example --bearer eyJhbGciOi...
node src/cli.js https://api.example --headers "X-Api-Key: abc"
```

**A quiet, slow scan** (one site at a time, pause between requests)

```bash
node src/cli.js https://www.example.com -T 1
node src/cli.js https://www.example.com --delay 2000
```

**Find every WAF, not just the first** and **see each request**

```bash
node src/cli.js https://www.example.com -a -v
```

**Check for a single product** (names from `--list`)

```bash
node src/cli.js --list
node src/cli.js https://www.example.com -t cloudflare     # part of the name is enough
```

**More network evidence**

```bash
node src/cli.js https://www.example.com --asn-db ip2asn-v4.tsv.gz   # who owns the IP (offline)
node src/cli.js https://www.example.com --asn                      # same, via Team Cymru (sends IPs to them)
node src/cli.js https://www.example.com --mail-intel               # MX/SPF origin hints
node src/cli.js https://www.example.com --nmap --ports 80,443,8443 # open ports
```

**In a CI pipeline** (exit code 2 when risk is High or worse)

```bash
node src/cli.js https://www.example.com --i-have-permission --fail-on high -o wafsniffer.json
```

Exit codes: `0` fine, `1` the tool couldn't run or no target could be
scanned, `2` the `--fail-on` level was reached. A full GitHub Actions
example is in the README ("CI usage").

**Your own internal host names**

```bash
node src/cli.js http://intranet.corp.example --allow-internal
```

**Measure accuracy** (simulated sites; or your own labelled targets, see `bench/README.md`)

```bash
npm run bench
```

**A range of your own servers** (at most 1024 addresses per range)

```bash
node src/cli.js 10.0.0.0/28 --i-have-permission
```

---

## 10. Writing your own signature

If the tool says **GENERIC WAF/IPS** for a product you know, you can teach
it the product's fingerprint. Here is the demo file,
`examples/demo-signatures.json`:

```json
{
  "_meta": { "version": "1.0.0", "count": 1, "source": "Example only" },
  "signatures": [
    {
      "name": "DemoShield (example WAF)",
      "groups": [
        [{ "type": "header", "name": "x-demoshield-incident", "regex": "^\\d+$" }],
        [{ "type": "body", "regex": "blocked by <strong>DemoShield" }]
      ]
    }
  ]
}
```

How to read it: the WAF matches if **any one group** matches, and a group
matches if **all** of its conditions match. Here, either the header *or*
the block-page text is enough.

| Condition | Checks |
|---|---|
| `{ "type": "header", "name": "…", "regex": "…" }` | A response header. `name` may itself be a regex. |
| `{ "type": "cookie", "regex": "…" }` | Any `Set-Cookie` line. |
| `{ "type": "body", "regex": "…" }` | The page text. |
| `{ "type": "reason", "regex": "…" }` | The status text (e.g. `Forbidden`). |
| `{ "type": "status", "code": 403 }` | The status code. Counts only on a probe that was **blocked** compared with a clean request. |
| `{ "type": "blocked" }` | True only on a probe response that was blocked. Add it to rules for things that aren't WAFs on their own (a load balancer's cookie, a proxy's header), so they only count on a block. |

**When a rule counts.** Groups with `status` or `blocked` count only on a
blocked probe. Groups made only of `body`/`reason` count on the normal page
only if it is an error page (status 400+), and on a probe only if it was
blocked, or its response changed and the text is not also on the clean
page. Header and cookie groups count anywhere.
That's why the DemoShield example above works: its header appears on block
pages only, and its text only on a 403.

**`"kind"` (optional, v2.18.0).** `"waf"` (default) or `"edge"`. Use
`"edge"` for a CDN, hosting platform, load balancer or proxy: a match alone
then gives *CDN/edge identified*, not *WAF detected*.

Regexes are case-insensitive. Every pattern in a custom file is checked
when it is loaded: a repeated group that itself repeats or has
alternatives (`(a+)+`, `(x|xy)*`) is refused outright, and every pattern is
timed against tricky input; slow ones are refused too (catastrophic
backtracking could freeze the scan).

Use the file with `--signatures your-file.json`. It **replaces** the
bundled list for that run. To add a signature permanently, put it in
`src/signatures.json` and update `_meta.count` (see `CONTRIBUTING.md`).

Tip: run `-v` against the site first. The verbose log shows which
requests were blocked, and the block page often has a distinctive header
or sentence to match.

---

## 11. Troubleshooting

| Message | Cause and fix |
|---|---|
| `Could not reach target (fetch failed — ENOTFOUND …)` | The host name doesn't resolve. Check the spelling. |
| `… ECONNREFUSED …` | Nothing listens on that port. Check `http` vs `https` and the port. |
| `… Request timed out` | The site is slow or drops the connection. Try `--timeout 30`. |
| `… nothing answered on HTTPS (port 443). If the site only serves plain HTTP, try http://…` | Many small and test sites have no HTTPS at all. Open the `http://` address in a browser; if it works, scan that. |
| `Skipped` reasons (405 / 429) | Not an error. 405: the page doesn't accept that kind of request, normal for static pages. 429: the site is rate-limiting you; re-run later with `-T 1` or `--delay 3000`. |
| `… UND_ERR_CONNECT_TIMEOUT …` | Couldn't connect within `--timeout`. The site may be down or blocking your IP. |
| `Redirect … to internal address … was not followed` | A public site tried to redirect the scan into a private network (e.g. `localhost`). That is refused on purpose. Scan the internal host directly if you are allowed to. |
| `… resolves to both public and private addresses …` / `… private address(es) only …` | A host name points into a private network, so it isn't scanned. If it's your own network and you're authorized, add `--allow-internal`, or scan the IP address directly. |
| `Target redirects to another site (…)` | Attack-looking requests are not sent to sites you didn't name. Scan the destination directly if you are allowed to. |
| `Invalid target: …` | Only `http://` and `https://` URLs, host names and IP addresses are accepted. Remove any `user:password@` from the URL and use `--headers` or `--cookie`. A bare host name (`example.com`) is scanned as `http://example.com` — type `https://` if you mean HTTPS. |
| `… is wrapped in quotes …` | Windows `cmd.exe` passes quotes through literally. Type the URL without quotes (`node src/cli.js https://example.com`), or use double quotes only around values with spaces. |
| `… self-signed certificate …` / `DEPTH_ZERO_SELF_SIGNED_CERT` / `UNABLE_TO_VERIFY_LEAF_SIGNATURE` | The site's certificate isn't trusted (a staging or intranet site with its own CA). Give Node your CA: `NODE_EXTRA_CA_CERTS=ca.pem node src/cli.js …` (PowerShell: `$env:NODE_EXTRA_CA_CERTS="ca.pem"`). Certificate checking is not switched off. |
| `Risk: Not assessed` | You used `--http-only`: the DNS/TLS checks that risk is based on were skipped. |
| `--fail-on low would fail on every reachable site` | Use `medium`, `high` or `critical`. |
| `unsupported file type` | Use `.txt`, `.json`, `.csv` or `.html` for `-o`.|
| Result is `INCONCLUSIVE` | Re-run with `-a -v` and look at which requests changed. |
| Colours look broken (old Windows terminals) | Add `--no-colors`. |
| `An unexpected error occurred` | Details are in `crash.log` in the current folder. Please report it (without private data). |

---

## 12. Use it legally

Only scan sites you own or have **written permission** to test. The
attack-looking requests are harmless, but they are designed to trigger
security systems, and unauthorized scanning can break a site's terms of
service or the law where you live. A bug bounty programme's scope page,
a penetration-test contract, or your own site all count as permission;
"it's public" does not.

Public test sites made for this purpose, such as the ones provided by
security vendors for practising, are a good place to learn. The demo site
in [section 4](#4-try-it-safely-the-demo-site) needs no permission at all.
