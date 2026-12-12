# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 2.x | ✅ |
| 1.x | ❌ |

Only the latest `2.x` release is actively maintained. Please upgrade before
reporting an issue against an older version.

## Reporting a vulnerability

If you find a security vulnerability in this tool itself (as opposed to a
vulnerability *detected by* this tool in a scanned target — that's a
different conversation, with the target's own maintainers), please report
it privately rather than opening a public GitHub issue.

- **Do not** open a public issue for security vulnerabilities.
- Report it privately to the maintainer. If the project is hosted on
  GitHub, use **Security → Report a vulnerability** (GitHub's private
  vulnerability reporting) on the repository page. If you got this copy
  another way, contact the person or organisation you got it from.
  Include:
  - A description of the vulnerability and its potential impact.
  - Steps to reproduce, including a minimal proof-of-concept if possible.
  - Any suggested remediation, if you have one.
- You should receive an acknowledgment within **5 business days**.
- We aim to provide a fix or mitigation timeline within **14 days** of
  confirming a valid report, depending on severity and complexity.

Please give us a reasonable window to address a confirmed issue before any
public disclosure. We're happy to credit reporters in the release notes
(with permission) once a fix ships.

## What counts as a security issue here

Given what this tool does, a few categories are specifically in scope:

- **Injection risks in the tool itself** — e.g. a crafted target response
  that could cause the signature-matching engine, response-diffing logic,
  or the raw TLS byte parser (`intel/fingerprint/`) to execute unintended
  code, hang indefinitely, or crash uncontrollably (a ReDoS in a signature
  regex would count here).
- **Credential/data handling** — anything that could leak `--headers`,
  `--cookie`, or `--bearer` values (used for scanning behind login walls)
  to somewhere they shouldn't go (e.g. into `crash.log`, into output files
  unexpectedly, or over the network to somewhere other than the target).
- **Authorization gate bypass** — any way to make the tool perform a scan,
  or expand a CIDR block, without the `ethics.js` confirmation gate firing.
- **Dependency vulnerabilities** — flagged automatically via Dependabot
  (see `.github/dependabot.yml`) and `npm audit`, but a report is still
  welcome if you find something before automated scanning does.

## What is NOT a security issue in this project

- "This tool successfully detected/bypassed a WAF" — that's the tool
  working as intended for authorized security testing, not a vulnerability
  in the tool itself.
- Findings about a *target site's* security posture from a scan you ran —
  report those to the target's own owner, not here.
- JARM/TLS fingerprint values changing over time as CDN vendors rotate
  their infrastructure — this is expected and documented in the README's
  "Honesty notes" section, not a bug.

## Data handling notes for users

- `--asn` sends the scanned targets' IP addresses (aggregated to /24) to
  Team Cymru's DNS service. Use `--asn-db` for a fully offline lookup when
  the target list is confidential.
- `--mail-intel` only makes DNS queries (MX/TXT/A/AAAA) through your
  configured resolver; nothing is sent to the target. It is bounded to 150
  queries and 20 seconds per target.
- See README → "Network requests each option makes" for the full list.
- Host names that resolve to any private/internal address are refused
  unless `--allow-internal` is given; failed lookups keep the guard on
  (v2.16.0). Private IPs typed directly and `localhost` are allowed.
- For public targets, the TLS certificate check, JARM/JA3S handshakes and
  `--nmap` go through the same guard as HTTP requests (v2.16.1).
- Redirects from a public target to an internal address (localhost, private
  networks, cloud metadata) are not followed — checked at connect time, so
  DNS rebinding can't bypass it (except via `--proxy`, see README).
- Nothing you supplied (`--cookie`, `--bearer`, any `--headers` header) is
  sent to a different origin after a redirect — neither on the redirect
  itself nor on the probes that follow (v2.16.2). Header values with control
  characters are refused without being echoed, and the `--proxy` password
  is never printed.
- Custom signature files are checked for catastrophic regexes with inputs
  built from each pattern's own characters, in a worker that is killed
  after 3 s (v2.16.2).
- Runtime dependencies are audited in CI (`npm run audit`) on every push and
  weekly.
- `--nmap-args` only accepts an allowlist of scan-tuning flags; extra
  targets, file input/output and NSE scripts are refused.
- Custom `--signatures` files are checked for slow (ReDoS-prone) regexes
  before use.
