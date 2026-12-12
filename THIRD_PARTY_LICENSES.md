# Third-party licenses

wafsniffer is MIT-licensed (see `LICENSE`). It includes code and data
derived from the projects below. Those parts remain under their original
licenses and copyright, reproduced in full here as their licenses require.

| Project | What wafsniffer uses | Where | License |
|---|---|---|---|
| [EnableSecurity/wafw00f](https://github.com/EnableSecurity/wafw00f) | 172 WAF detection rules, extracted from wafw00f's plugin source | `src/signatures.json` | BSD-3-Clause |
| [salesforce/jarm](https://github.com/salesforce/jarm) | The JARM TLS fingerprinting algorithm, ported from `jarm.py` to Node.js, plus its cipher/extension constants | `src/intel/fingerprint/` | BSD-3-Clause |

Neither project's authors endorse or promote wafsniffer.

Modifications to the derived material: in v2.11.0 three wafw00f-derived
regexes (AireeCDN, Cloudfront and PowerCDN header rules) were rewritten
into equivalent forms that don't backtrack quadratically; see CHANGELOG.
In v2.16.2, after an independent review found false positives on ordinary
sites, the following wafw00f-derived rules were changed (see CHANGELOG):
- removed as too generic to identify a product: pkSecurity "Security.Alert";
  ASP.NET Generic's IIS detailed-error and generic runtime-error texts;
  Cloudbric's RFC 7231 description of status 400;
- restricted to blocked probe responses (a new `blocked` condition) because
  they identify infrastructure, not a WAF: Google Cloud App Armor
  `Via: 1.1 google`; every Envoy header; CacheWall's Varnish server,
  X-Varnish and "varnish cache server" rules; AWS Elastic Load Balancer's
  X-AMZ-ID, X-AMZ-Request-ID, ALB cookie and awselb server rules; BIG-IP
  LTM's persistence cookie and X-Cnection rules; LiteSpeed's footer texts;
- anchored to the cookie name: BIG-IP AppSec Manager's two TS-cookie regexes.
wafsniffer also changed WHEN rules may count (page-text and status rules
only on error pages / blocked probes); that logic is wafsniffer's own code.

Additions that are NOT from wafw00f (v2.17.0, wafsniffer's own rules, also
noted in the file's `_meta.wafsniffer_additions`): the `Netlify (Netlify)`
signature and two header groups of `Vercel WAF (Vercel)`. `_meta.count` is
now 173 (172 wafw00f-derived + Netlify).

v2.18.1 re-arrangements of wafw00f-derived groups (wafsniffer's own, see
`_meta.wafsniffer_additions`): the AWS WAF block-header group moved out of
"AWS Elastic Load Balancer" into a new "AWS WAF (Amazon)" entry; the
AkamaiGHost Server-header group of "Kona SiteDefender" (its only group)
became "Akamai CDN (Akamai)", kind edge; load-balancer and CMS cookies
(Citrix `NSC_`, Barracuda LB cookies, ExpressionEngine) now count only on
a blocked probe; the F5 block-page text copied into "Instart DX" was
removed. `_meta.count` is now 174.

v2.18.2 (wafsniffer's own): the wafw00f-derived "Cloudflare", "ArvanCloud"
and "Azion Edge Firewall" entries are marked `"kind": "edge"`; the new
"Cloudflare WAF (Cloudflare Inc.)" entry is not from wafw00f — it matches
Cloudflare's public block-page text together with the `cf-ray` header on a
blocked probe, or the `cf-mitigated` header. `_meta.count` is now 175.

v2.18.0: the optional `"kind"` field (`"edge"` on 21 CDN, hosting,
load-balancer and proxy entries) is wafsniffer's own classification, not
from wafw00f; see `_meta.kind_note`.

Facts (not code or copyrightable text) taken from public vendor and
registry sources in v2.17.0, recorded so they can be checked and refreshed:

| Data | Where in wafsniffer | Source |
|---|---|---|
| Vercel's IPv4 networks (VERCEL-01 … VERCEL-14, registrant "Vercel, Inc"), and the /29 assigned to another organisation that is excluded | `src/intel/providerRanges.js` | ARIN public registry (RDAP), checked 2026-11-27 |
| Vercel response headers `server: Vercel`, `x-vercel-id`; CNAME names | `src/signatures.json`, `src/intel/dns.js` | Vercel documentation (response/request headers) |
| Netlify apex address 75.2.60.5, CNAME names, `server: Netlify`, `x-nf-request-id` | `src/intel/providerRanges.js`, `src/intel/dns.js`, `src/signatures.json` | Netlify documentation and Netlify support guides |
| GitHub Pages apex addresses (IPv4/IPv6), `*.github.io` CNAME; Fastly serving GitHub Pages | `src/intel/providerRanges.js`, `src/intel/dns.js`, `src/vendors.js` | GitHub Docs; GitHub engineering blog |

Optional data sources used at run time but **not bundled** (wafsniffer
contains none of their data):

- `--asn-db` reads a file you download from [iptoasn.com](https://iptoasn.com/),
  published as public domain under the Open Data Commons PDDL v1.0.
- `--asn` queries [Team Cymru's free IP-to-ASN DNS service](https://www.team-cymru.com/ip-asn-mapping).

npm dependencies (commander, chalk, figlet, undici, fast-xml-parser, tldts;
dev: jest, eslint) are installed from npm, not copied into this repository,
and carry their own license files inside `node_modules/`. All are MIT.
`tldts` bundles data from the Public Suffix List (https://publicsuffix.org/),
which is licensed under the Mozilla Public License 2.0; wafsniffer uses it
unmodified through that package.

---

## wafw00f

```
Copyright (c) 2009-2026, WAFW00F Developers
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

* Redistributions of source code must retain the above copyright notice, this
  list of conditions and the following disclaimer.

* Redistributions in binary form must reproduce the above copyright notice,
  this list of conditions and the following disclaimer in the documentation
  and/or other materials provided with the distribution.

* Neither the name of the {organization} nor the names of its
  contributors may be used to endorse or promote products derived from
  this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

(The `{organization}` placeholder appears in wafw00f's own LICENSE file and
is reproduced unchanged.)

---

## JARM

```
Copyright (c) 2020, Salesforce.com, Inc.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

* Redistributions of source code must retain the above copyright notice, this
  list of conditions and the following disclaimer.

* Redistributions in binary form must reproduce the above copyright notice,
  this list of conditions and the following disclaimer in the documentation
  and/or other materials provided with the distribution.

* Neither the name of Salesforce.com nor the names of its contributors may be
  used to endorse or promote products derived from this software without
  specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```
