# Contributing

## Setup

```bash
npm install
npm test    # 512 Jest tests + 9 node:test tests should all pass
npm run bench   # detection benchmark: must stay at 0 false positives
node scripts/make-sample-report.js   # regenerate docs/sample-report.html after output changes
npm run lint
```

## Project conventions

- **ES Modules only.** `"type": "module"` in `package.json` — no CommonJS
  (`require`/`module.exports`) anywhere in `src/`. Test files under
  `test/jest/` are also ESM; if you need a Jest global like `jest.spyOn`,
  import it explicitly from `@jest/globals` rather than assuming it's a
  bare global (it isn't, in this project's `--experimental-vm-modules`
  Jest configuration).
- **No hardcoded version strings.** `src/version.js` reads the version from
  `package.json` at runtime — don't reintroduce a second hardcoded copy
  (this drifted out of sync once already; see `CHANGELOG.md` 2.0.0/2.1.0).
- **Every exported function should have a test that actually calls it.**
  A recurring finding during development was exported-but-never-imported
  code (`renderText`, `JARM_REFERENCE_DATABASE`, etc.) — if you export
  something new, add a direct test for it in the same PR.
- **Prefer real fixtures over mocks for anything network-shaped.**
  `test/jest/integration.test.js` spins up a real local `http.createServer()`
  rather than mocking `fetch()` — this exercises the actual header-parsing,
  body-reading, and timing code paths, not just the call signature. Follow
  that pattern for new detector-layer tests.
- **Don't fabricate data.** This project deliberately keeps some datasets
  small rather than inventing plausible-looking values — see
  `intel/jarmReferenceDatabase.js` (2 entries, both cited) and
  `intel/providerRanges.js` (Akamai/Azure/Imperva intentionally excluded —
  see the comment there for why). If you add data (a new WAF signature, an
  IP range, a JARM reference value), cite a real, checkable source.

## Updating the WAF signature dataset

`src/signatures.json` was extracted programmatically from
[wafw00f](https://github.com/EnableSecurity/wafw00f)'s plugin source (see
`signatures.js`'s header comment). To refresh it against upstream changes:

1. Clone a fresh copy of `EnableSecurity/wafw00f`.
2. Re-run the AST-based extraction approach described in `signatures.js`
   (parse each plugin's `is_waf()` function, preserving the AND/OR group
   structure — a flat extraction will produce false positives on
   compound-condition signatures like LiteSpeed's status+header check).
3. Validate every extracted regex compiles as a JS `RegExp` before merging.
4. Run `npm test` — `test/jest/signatures.test.js` validates dataset
   structure (no duplicate names, every condition has a recognized type,
   etc.), and `test/jest/integration.test.js` exercises real matching
   against local fixtures.

## Adding a new WAF signature by hand

If you're adding a signature wafw00f doesn't have:

1. Add an entry to `src/signatures.json`'s `signatures` array, following
   the existing `{ name, groups: [[{ type, ... }]] }` shape.
2. Add at least one local-fixture integration test
   (`test/jest/integration.test.js`) that spins up a server matching your
   new signature's exact conditions, proving it actually fires.
3. If your signature requires multiple conditions together (an AND-group),
   also add a fixture proving it does NOT fire when only some of the
   conditions are met — this is the exact class of bug the AND/OR
   structure exists to prevent.

## Updating the mail-provider list

`src/intel/mailProviders.js` lists hosted email services by domain suffix
(MX hosts and SPF include domains). Only add a suffix that the provider
itself documents as its MX or SPF domain, and link that documentation in
your PR. Keep entries narrow (`_spf.example.com` rather than a whole
company domain) unless the provider documents the broader one.

## Pull requests

- Run `npm test && npm run lint` before opening a PR — CI runs both across
  Node 20/22/24 (see `.github/workflows/ci.yml`) and will fail the same way.
- If you touch `scorer.js`'s weights or `discrepancyEngine.js`'s rules,
  update the corresponding README sections in the same PR — they're
  written to explain *why* the current design is what it is, not just
  restate the code.
- For anything touching the raw TLS byte handling in `intel/fingerprint/`,
  cross-check against Salesforce's reference `jarm.py` if at all possible
  — that's how the original port was validated (byte-for-byte identical
  output on live hosts), and any future change should meet the same bar.

## Reporting bugs vs. security issues

Regular bugs: open a GitHub issue. Security vulnerabilities in the tool
itself: see `SECURITY.md` — please don't open a public issue for those.
