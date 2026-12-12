# Detection benchmark

Measures how often wafsniffer is right: **true/false positives and
negatives, precision, recall, false-positive rate and accuracy**.

## 1. Offline benchmark (safe, no network)

```bash
npm run bench
npm run bench -- --json bench-results.json   # also save the results
```

Starts small local websites with **known ground truth** (`scenarios.js`)
and scans each one:

- **Behaviour scenarios**: sites without a WAF that still behave in ways a
  WAF might be confused with (rate limiting, CSRF protection that blocks
  every POST, hotlink protection, an API that rejects unknown parameters,
  an application that crashes on a quote, random page content), and WAFs
  that block in different ways (all request parts, only headers, only the
  query string, only bodies, 406 instead of 403, a ban after the first
  attack, a redirect to a block page, a recognisable vendor block page).
- **Normal-site corpus**: ordinary pages with the headers of common stacks
  (nginx, Apache, IIS/ASP.NET, Express, PHP, WordPress, Django, Rails,
  Laravel, Tomcat, Caddy), an application's own "Access denied" page and a
  blog post *about* WAFs. Any WAF verdict here is a false positive.

It is also part of the test suite (`test/jest/benchmark.test.js`): a false
positive, or a miss that isn't a documented limitation, fails the build.

**Documented limitations** (they are reported, and excluded from the
"excluding limitations" line):

| Scenario | Why it's missed |
|---|---|
| `waf-sqli-only` | Only one probe is blocked. One blocked request can be the application itself, so it is reported as *inconclusive*, not as a WAF. |
| `waf-200-blockpage` | The block page is served with status 200 and matches no known signature, so only *inconclusive* is possible. |
| `waf-ban-after-attack` | After the first attack, every request is blocked, clean ones too. From outside that looks exactly like a site that bans after N requests (`request-count-ban`), so it is *inconclusive*. |
| `ips-resets-attacks` | Connections reset on attacks look like network trouble, so they are *inconclusive*, never a WAF. |

**Also not detected by design (v2.18.1, not in the offline set):** a WAF
that answers attacks with **429** (reported *inconclusive* with the reason
"429 only on attack-looking requests" — it may be a WAF or a strict rate
limiter); a WAF that answers with a bare **400** or **503** and no vendor
text (applications and overloaded servers give the same answers, so these
statuses count only together with a vendor signature); an **unknown** block
page served with status 200 (stable or changing page — `waf-200-blockpage`);
and a WAF that **redirects** attacks (302 to a block page on the same or
another site), which looks like an application redirecting bad input.

**Look-alikes added after an independent review (v2.16.2):** a
request-count ban, ASP.NET- and Java-style error pages, a login wall on an
OpenResty server, a proxy header only on POST responses, a cache's error
page, and ordinary pages with load-balancer cookies, proxy/cache headers,
a "Security Alert" heading or vendor names in the text. The previous
version gave 16 false positives on these; this one gives 0.

**Look-alikes added after the second review (v2.18.0)** (group
`look-alike`): every ordinary site again with a rotating widget, pages
that echo the input (some with vendor names on them), applications that
answer 403/406 to any unknown parameter or foreign Referer, and a plain
rate limiter — 33 cases, all with truth *none*. Version 2.17.1 gave 5
false positives on look-alikes like these; 2.18.0 gives 0.

**Look-alikes and cases added after the fourth review (v2.18.2):** a limiter
rejecting every second request with 403, a token bucket answering 403, one
random-403 backend behind a balancer, a rotating box that sometimes names
Barracuda / SafeLine / Sophos, a Cloudflare CDN-only site, an unbranded WAF
behind Fastly (must be a **Generic** WAF, not "Fastly"), and Cloudflare's
block page (must be **Cloudflare WAF**). 2.18.1 gave a Generic WAF on the
limiter and a named vendor at 90% on the rotating box.

**Repeated runs (v2.18.2).** Scenarios with random behaviour carry a
`repeat` count (the changing-page look-alikes 3, the token bucket 5, the
flaky backend and the rotating box 10); the row keeps the worst outcome and
shows "[n/N runs right]". `npm run bench -- --repeat 5` multiplies every
count, to measure rare false positives.

**Scoring (v2.18.2).** A "detected" result whose only names are CDN/hosting
platforms counts as a miss (the WAF was credited to the CDN); a scenario may
also require a verdict (`expectVerdict: 'generic'`).

**Cross-layer cases (v2.18.0; 14 since v2.18.1, 18 since v2.18.2).** Synthetic DNS/TLS/HTTP combinations
are run through the correlation logic, each with findings that must or
must not appear: CloudFront with and without its IP list, a failed DNS
lookup, Cloudflare headers off Cloudflare, Vercel with and without its
range, Netlify, an apex GitHub Pages site, and a self-signed certificate
that claims to be Cloudflare's. Added in v2.18.1: an F5 block page with no
CDN, DDoS-Guard on plain A records (not verifiable by address), a StackPath
CNAME pointing elsewhere, a Fastly edge verdict that agrees with the
transport, and an IP-literal target whose range lists are unavailable.
Added in v2.18.2: AWS WAF on a regional load balancer, Imperva SecureSphere
on premises, self-hosted Wallarm (none of them an exposure), and a Generic
WAF behind CloudFront (CDN confirmed, never "CloudFront is the WAF").

**Headline numbers** count every case, the documented limitations
included (as misses); the "without the documented limitations" line is
for reference.

**What it does not measure:** how well real vendors are recognised. The
scenarios are invented (the vendor block page belongs to "ExampleShield",
which does not exist). Only real deployments can measure vendor accuracy;
that's the next mode.

## 2. Real-world benchmark (your authorized targets)

List sites you are **authorized to scan**, with the answer you expect:

```json
[
  { "url": "https://www.your-site.example", "expect": "Cloudflare" },
  { "url": "https://shop.your-site.example", "expect": "generic" },
  { "url": "https://staging.your-site.example", "expect": "none" }
]
```

`expect` is `none`, `generic` (something blocks, product unknown), part
of a vendor name as shown by `--list` (e.g. `Cloudflare`, `Imperva`), or
`edge:<name>` for a CDN / hosting platform you expect to be identified
without a WAF (e.g. `edge:Netlify`, `edge:Fastly`). A plain vendor name
expects a WAF verdict (`detected`); an `edge` verdict naming it counts as a
miss there, and as a hit for `edge:<name>` (v2.18.1).

```bash
node bench/run.js --targets my-targets.json --i-have-permission --json results.json
```

Add `--allow-internal` if the list includes your own internal host names.
URLs are validated the same way as on the command line.

It runs a full scan of each target (all layers, 0.5 s between requests)
and prints the same metrics, plus a line per expected label (how many were
correct, missed, or false alarms). Keep the file and the results private
if the targets are.

Good sources of ground truth: your own sites (you know what protects
them), staging copies with the WAF switched on and off, and a lab with an
open-source WAF (e.g. ModSecurity with the OWASP Core Rule Set) in front of
a test application.
