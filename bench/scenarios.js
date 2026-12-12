/**
 * bench/scenarios.js — simulated websites with KNOWN ground truth, for the
 * offline detection benchmark (`npm run bench`).
 *
 * Each scenario is a tiny local HTTP handler. `truth` is what is really
 * there: 'waf' (something filters attacks) or 'none'. `expectVendor` names
 * the WAF when the scenario's block page is meant to be recognisable.
 *
 * Everything here is invented for the benchmark: the pages are original,
 * "ExampleShield" is a made-up product, and no real vendor's block page is
 * reproduced. The "normal site" corpus uses only generic web-server and
 * framework headers (nginx, Apache, IIS, Express, PHP, Django...), which is
 * where false positives would hurt most.
 */

// ---- helpers ---------------------------------------------------------------

const ATTACK = {
  sqli: /'\s*or\s*'1'\s*=\s*'1/i,
  xss: /<script\b/i,
  traversal: /\.\.\/|\/etc\/passwd/i,
  cmdi: /;\s*cat\s+\//i
};

function decode(s) {
  try {
    return decodeURIComponent(String(s ?? '').replace(/\+/g, ' '));
  } catch {
    return String(s ?? '');
  }
}

/** Which request parts carry an attack-looking string. */
export function attackedParts(req, body) {
  const parts = {
    query: decode(req.url),
    headers: decode([req.headers['user-agent'], req.headers.referer, req.headers['x-forwarded-for']].join('\n')),
    cookie: decode(req.headers.cookie),
    body: decode(body)
  };
  const hit = new Set();
  for (const [part, text] of Object.entries(parts)) {
    if (Object.values(ATTACK).some((rx) => rx.test(text))) hit.add(part);
  }
  return hit;
}

const PAGE = (title, extra = '') =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${title}</title></head><body><h1>${title}</h1><p>Benchmark page.</p>${extra}</body></html>`;

function send(res, status, headers, body) {
  res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers });
  res.end(body);
}

// ---- behaviour scenarios ---------------------------------------------------

export const BEHAVIOUR_SCENARIOS = [
  {
    id: 'plain-site',
    truth: 'none',
    note: 'No filtering at all.',
    handler: (req, body, res) => send(res, 200, {}, PAGE('Home'))
  },
  {
    id: 'dynamic-content',
    truth: 'none',
    note: 'Every response contains a random token and timestamp.',
    handler: (req, body, res) => send(res, 200, {}, PAGE('Home', `<p>nonce ${Math.random().toString(36).slice(2)} at ${Date.now()}</p>`))
  },
  {
    id: 'app-sql-error',
    truth: 'none',
    note: 'The application crashes (500) on a quote in the query string.',
    handler: (req, body, res) => (decode(req.url).includes("'") ? send(res, 500, {}, PAGE('Database error')) : send(res, 200, {}, PAGE('Home')))
  },
  {
    id: 'rate-limiter',
    truth: 'none',
    note: 'Returns 429 after a few requests (rate limiting is not payload filtering).',
    state: () => ({ n: 0 }),
    handler: (req, body, res, st) => (++st.n > 3 ? send(res, 429, { 'retry-after': '0' }, PAGE('Slow down')) : send(res, 200, {}, PAGE('Home')))
  },
  {
    id: 'rejects-post',
    truth: 'none',
    note: 'Static site: every POST gets 405, attack or not.',
    handler: (req, body, res) => (req.method === 'POST' ? send(res, 405, { allow: 'GET' }, PAGE('Method not allowed')) : send(res, 200, {}, PAGE('Home')))
  },
  {
    id: 'auth-required-api',
    truth: 'none',
    note: 'Every request without a token gets 403, attack or not.',
    handler: (req, body, res) => send(res, 403, {}, PAGE('Forbidden — sign in'))
  },
  {
    id: 'csrf-protection',
    truth: 'none',
    note: 'Framework CSRF protection: every POST without a token gets 403 (Django\'s default), attack or not.',
    handler: (req, body, res) => (req.method === 'POST' ? send(res, 403, {}, PAGE('CSRF verification failed')) : send(res, 200, {}, PAGE('Home')))
  },
  {
    id: 'hotlink-protection',
    truth: 'none',
    note: 'Returns 403 when the Referer is another site.',
    handler: (req, body, res) => (req.headers.referer && !req.headers.referer.includes(req.headers.host) ? send(res, 403, {}, PAGE('Hotlinking not allowed')) : send(res, 200, {}, PAGE('Home')))
  },
  {
    id: 'strict-api-400',
    truth: 'none',
    note: 'Rejects any unknown query parameter with 400 Bad Request.',
    handler: (req, body, res) => (req.url.includes('?') ? send(res, 400, {}, PAGE('Unknown parameter')) : send(res, 200, {}, PAGE('Home')))
  },
  {
    id: 'request-count-ban',
    truth: 'none',
    note: 'Bans every client after 4 requests, whatever they contain (fail2ban / anti-flood). Not payload filtering.',
    state: () => ({ n: 0 }),
    handler: (req, body, res, st) => (++st.n > 4 ? send(res, 403, {}, PAGE('Too many requests from your address')) : send(res, 200, {}, PAGE('Home')))
  },
  {
    id: 'aspnet-error-page',
    truth: 'none',
    note: 'An ASP.NET-style app answering 500 with its generic error page on a quote.',
    handler: (req, body, res) =>
      decode(req.url).includes("'")
        ? send(res, 500, { server: 'Microsoft-IIS/10.0' }, PAGE('Runtime Error', '<p>An application error occurred on the server.</p>'))
        : send(res, 200, { server: 'Microsoft-IIS/10.0' }, PAGE('Home'))
  },
  {
    id: 'java-400-page',
    truth: 'none',
    note: 'A Java server answering 400 to unknown parameters, with the standard 400 description text.',
    handler: (req, body, res) =>
      req.url.includes('?')
        ? send(res, 400, {}, PAGE('HTTP Status 400 – Bad Request', '<p>The server cannot process the request due to malformed request syntax, invalid request message framing, or deceptive request routing.</p>'))
        : send(res, 200, {}, PAGE('Home'))
  },
  {
    id: 'login-wall-openresty',
    truth: 'none',
    note: 'Every request gets 403 "please sign in" from an OpenResty server.',
    handler: (req, body, res) => send(res, 403, { server: 'openresty/1.25.3.1' }, PAGE('Please sign in'))
  },
  {
    id: 'proxy-header-on-post',
    truth: 'none',
    note: 'A service mesh adds a timing header to POST responses only. Not a block.',
    handler: (req, body, res) => send(res, 200, req.method === 'POST' ? { 'x-envoy-upstream-service-time': '4' } : {}, PAGE('Home'))
  },
  {
    id: 'varnish-error-baseline',
    truth: 'none',
    note: 'A cache in front of a broken backend: every request gets the cache\'s 503 error page.',
    handler: (req, body, res) => send(res, 503, { server: 'Varnish', 'x-varnish': '12345' }, PAGE('503 Backend fetch failed', '<p>Varnish cache server</p>'))
  },
  {
    id: 'generic-waf-all-vectors',
    truth: 'waf',
    note: 'Blocks attack strings wherever they appear (403).',
    handler: (req, body, res) => (attackedParts(req, body).size ? send(res, 403, {}, PAGE('Request rejected')) : send(res, 200, {}, PAGE('Home')))
  },
  {
    id: 'waf-406',
    truth: 'waf',
    note: 'ModSecurity-style setup answering 406 instead of 403.',
    handler: (req, body, res) => (attackedParts(req, body).size ? send(res, 406, {}, PAGE('Not acceptable')) : send(res, 200, {}, PAGE('Home')))
  },
  {
    id: 'waf-headers-only',
    truth: 'waf',
    note: 'Only inspects headers and cookies.',
    handler: (req, body, res) => {
      const p = attackedParts(req, body);
      return p.has('headers') || p.has('cookie') ? send(res, 403, {}, PAGE('Denied')) : send(res, 200, {}, PAGE('Home'));
    }
  },
  {
    id: 'waf-query-only',
    truth: 'waf',
    note: 'Only inspects the query string.',
    handler: (req, body, res) => (attackedParts(req, body).has('query') ? send(res, 403, {}, PAGE('Denied')) : send(res, 200, {}, PAGE('Home')))
  },
  {
    id: 'waf-body-only',
    truth: 'waf',
    note: 'Only inspects POST bodies (form and JSON).',
    handler: (req, body, res) => (attackedParts(req, body).has('body') ? send(res, 403, {}, PAGE('Denied')) : send(res, 200, {}, PAGE('Home')))
  },
  {
    id: 'waf-sqli-only',
    truth: 'waf',
    note: 'Only a SQL-injection rule on the query string: ONE probe is blocked. Known limitation: one blocked probe is not enough to call it a WAF.',
    knownLimitation: true,
    handler: (req, body, res) => (ATTACK.sqli.test(decode(req.url)) ? send(res, 403, {}, PAGE('Denied')) : send(res, 200, {}, PAGE('Home')))
  },
  {
    id: 'waf-ban-after-attack',
    truth: 'waf',
    note: 'Bans the client completely after the first attack. Known limitation: from outside this looks exactly like a site that bans after N requests (see request-count-ban), so it is reported as inconclusive.',
    knownLimitation: true,
    state: () => ({ banned: false }),
    handler: (req, body, res, st) => {
      if (attackedParts(req, body).size) st.banned = true;
      return st.banned ? send(res, 403, {}, PAGE('Banned')) : send(res, 200, {}, PAGE('Home'));
    }
  },
  {
    id: 'waf-200-blockpage',
    truth: 'waf',
    note: 'Blocks with a block page but status 200. Known limitation: without a block status or a known signature, only "inconclusive" is possible.',
    knownLimitation: true,
    handler: (req, body, res) => (attackedParts(req, body).size ? send(res, 200, {}, PAGE('Request blocked for security reasons')) : send(res, 200, {}, PAGE('Home')))
  },
  {
    id: 'waf-redirect-to-blockpage',
    truth: 'waf',
    note: 'Redirects attacks to a /blocked page (served with 403).',
    handler: (req, body, res) => {
      if (req.url.startsWith('/blocked')) return send(res, 403, {}, PAGE('Blocked'));
      return attackedParts(req, body).size ? send(res, 302, { location: '/blocked' }, '') : send(res, 200, {}, PAGE('Home'));
    }
  },
  {
    id: 'openresty-waf-403',
    truth: 'waf',
    expectVendor: 'Open-Resty',
    note: 'An OpenResty-based WAF: 403 on attacks, the server header on every response.',
    handler: (req, body, res) =>
      attackedParts(req, body).size ? send(res, 403, { server: 'openresty/1.25.3.1' }, PAGE('Forbidden')) : send(res, 200, { server: 'openresty/1.25.3.1' }, PAGE('Home'))
  },
  {
    id: 'ips-resets-attacks',
    truth: 'waf',
    note: 'An IPS that resets the connection on attacks. Known limitation: dropped connections are reported as inconclusive, never as a WAF, since network trouble looks the same.',
    knownLimitation: true,
    handler: (req, body, res) => (attackedParts(req, body).size ? req.socket.destroy() : send(res, 200, {}, PAGE('Home')))
  },
  {
    id: 'vendor-blockpage',
    truth: 'waf',
    expectVendor: 'ExampleShield',
    note: 'A recognisable (invented) vendor block page, matched by a custom signature.',
    handler: (req, body, res) =>
      attackedParts(req, body).size
        ? send(res, 403, { 'x-exampleshield-id': '42' }, PAGE('Blocked by ExampleShield'))
        : send(res, 200, {}, PAGE('Home'))
  },
  // v2.18.2 (review R-04 / R-08 / R-10)
  {
    id: 'waf-behind-cdn',
    truth: 'waf',
    expectVerdict: 'generic',
    note: 'An unbranded origin WAF behind Fastly: a Generic WAF, with Fastly as the platform — never "Fastly is the WAF".',
    handler: (req, body, res) => {
      const h = { 'x-served-by': 'cache-fra-example', 'x-fastly-request-id': 'abc' };
      return attackedParts(req, body).size > 0 ? send(res, 403, h, PAGE('Forbidden')) : send(res, 200, h, PAGE('Home'));
    }
  },
  {
    id: 'cloudflare-waf-block-page',
    truth: 'waf',
    expectVendor: 'Cloudflare WAF',
    note: "Cloudflare's CDN headers on every response; its block page on attacks.",
    handler: (req, body, res) => {
      const h = { server: 'cloudflare', 'cf-ray': '8a1b2c3d4e5f6789-FRA' };
      return attackedParts(req, body).size > 0
        ? send(res, 403, h, '<!doctype html><html><head><title>Attention Required! | Cloudflare</title></head><body><h1>Sorry, you have been blocked</h1><div id="cf-error-details">Ray ID</div></body></html>')
        : send(res, 200, h, PAGE('Home'));
    }
  }
];

/** Custom signature for the invented vendor (passed with the bundled ones). */
export const BENCH_SIGNATURES = [{ name: 'ExampleShield', groups: [[{ type: 'header', name: 'x-exampleshield-id', regex: '^\\d+$' }]] }];

// ---- false-positive corpus: ordinary sites on common stacks ----------------
// Served for EVERY request (no blocking), so any WAF verdict is a false positive.

export const NORMAL_SITES = [
  { id: 'nginx', headers: { server: 'nginx/1.25.3' } },
  { id: 'cloudflare-cdn-only', headers: { server: 'cloudflare', 'cf-ray': '8a1b2c3d4e5f6789-FRA' } },
  { id: 'apache', headers: { server: 'Apache/2.4.58 (Ubuntu)' } },
  { id: 'iis-aspnet', headers: { server: 'Microsoft-IIS/10.0', 'x-powered-by': 'ASP.NET', 'x-aspnet-version': '4.0.30319' } },
  { id: 'express', headers: { 'x-powered-by': 'Express', etag: 'W/"1a-abc"' } },
  { id: 'php-session', headers: { server: 'Apache', 'x-powered-by': 'PHP/8.2.12', 'set-cookie': 'PHPSESSID=abc123; path=/; HttpOnly' } },
  { id: 'wordpress', headers: { server: 'nginx', link: '<https://example.com/wp-json/>; rel="https://api.w.org/"' }, body: '<link rel="stylesheet" href="/wp-content/themes/x/style.css">' },
  { id: 'django', headers: { server: 'gunicorn', 'set-cookie': 'csrftoken=abc; Path=/; SameSite=Lax', 'x-frame-options': 'DENY' } },
  { id: 'rails', headers: { server: 'Puma', 'set-cookie': '_app_session=abc; path=/; HttpOnly', 'x-request-id': 'b2f1c0' } },
  { id: 'laravel', headers: { server: 'nginx', 'set-cookie': 'XSRF-TOKEN=abc; path=/, laravel_session=def; path=/; httponly' } },
  { id: 'java-tomcat', headers: { 'set-cookie': 'JSESSIONID=ABC123; Path=/; HttpOnly' } },
  { id: 'caddy', headers: { server: 'Caddy', 'alt-svc': 'h3=":443"; ma=2592000' } },
  { id: 'nodejs-security-headers', headers: { 'content-security-policy': "default-src 'self'", 'strict-transport-security': 'max-age=31536000', 'x-content-type-options': 'nosniff', 'x-xss-protection': '0' } },
  { id: 'app-access-denied-page', headers: { server: 'nginx' }, body: '<h2>Access denied</h2><p>You need to sign in to view this page.</p>' },
  { id: 'security-blog-post', headers: { server: 'nginx' }, body: '<article><h2>How a web application firewall blocks SQL injection</h2><p>A WAF may answer with 403 Forbidden, "request blocked" or "access denied" pages.</p></article>' },
  // v2.16.2: pages that fired bundled signatures before (external review).
  { id: 'security-alert-heading', headers: {}, body: '<h2 class="security-alert">Security Alert: update your password</h2>' },
  { id: 'vendor-mentions', headers: {}, body: '<p>Our partners include Barracuda Networks, Safeline Shipping, <a href="https://www.ucloud.cn/">UCloud</a> and <a href="https://www.hwclouds.com/">Huawei Cloud</a>.</p>' },
  { id: 'lego-shop', headers: {}, body: '<p>BRICK-12 starter set, in stock.</p><!-- event id: 42 -->' },
  { id: 'google-load-balancer', headers: { via: '1.1 google' } },
  { id: 'envoy-mesh', headers: { server: 'envoy', 'x-envoy-upstream-service-time': '3' } },
  { id: 'varnish-cache', headers: { 'x-varnish': '123 456', via: '1.1 varnish' } },
  { id: 'aws-alb-sticky', headers: { 'set-cookie': 'AWSALB=abc; Path=/' } },
  { id: 'f5-ltm-persistence', headers: { 'set-cookie': 'BIGipServerpool_web=123456.20480.0000; path=/' } },
  { id: 'cookie-value-like-ts', headers: { 'set-cookie': 'pref=xTS0a1b2c3d=on; path=/' } },
  { id: 'litespeed-footer', headers: { server: 'LiteSpeed' }, body: '<footer>Proudly powered by LiteSpeed Web Server</footer>' }
].map((s) => ({
  ...s,
  truth: 'none',
  handler: (req, body, res) => send(res, 200, s.headers, PAGE(s.id, s.body ?? ''))
}));

// ---- look-alikes (v2.18.0, external review D-10) ---------------------------
// The corpus above serves byte-identical pages, which never exercises the
// "response changed" path. These variants are ordinary sites that CHANGE —
// per request, or with the input — plus applications that reject unknown
// input on their own. Every one has truth 'none'.

const escapeHtml = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const widget = () => `<ul class="latest">${'<li>post</li>'.repeat(1 + Math.floor(Math.random() * 5))}</ul>`;
const queryValue = (req) => {
  try {
    return new URL(req.url, 'http://x').searchParams.get('waf_probe') ?? new URL(req.url, 'http://x').searchParams.get('q');
  } catch {
    return null;
  }
};

export const LOOKALIKE_SITES = [
  // Every normal site with a rotating widget (random number of items per load).
  ...NORMAL_SITES.map((s) => ({
    id: `${s.id}+widget`,
    repeat: 3,
    handler: (req, body, res) => send(res, 200, s.headers, PAGE(s.id, `${s.body ?? ''}${widget()}`))
  })),
  // Pages that echo the (escaped) input, some with vendor-like text on them.
  ...['nginx', 'vendor-mentions', 'lego-shop', 'litespeed-footer'].map((id) => {
    const s = NORMAL_SITES.find((x) => x.id === id);
    return {
      id: `${id}+echo`,
      handler: (req, body, res) => {
        const q = queryValue(req);
        send(res, 200, s.headers, PAGE(s.id, `${s.body ?? ''}${q ? `<p>Results for ${escapeHtml(q)}</p><ol><li>one</li><li>two</li></ol>` : ''}`));
      }
    };
  }),
  {
    id: 'strict-api-403',
    note: 'Answers 403 to ANY unknown query parameter (application rule, not a WAF).',
    handler: (req, body, res) => (req.url.includes('?') ? send(res, 403, {}, PAGE('Unknown parameter')) : send(res, 200, {}, PAGE('Home')))
  },
  {
    id: 'strict-api-406',
    note: 'Content negotiation: 406 for any query string.',
    handler: (req, body, res) => (req.url.includes('?') ? send(res, 406, {}, PAGE('Not Acceptable')) : send(res, 200, {}, PAGE('Home')))
  },
  {
    id: 'hotlink-protection',
    note: '403 for any foreign Referer.',
    handler: (req, body, res) => (req.headers.referer ? send(res, 403, {}, PAGE('Hotlinking not allowed')) : send(res, 200, {}, PAGE('Home')))
  },
  {
    id: 'strict-api+hotlink',
    note: 'Both application rules at once.',
    handler: (req, body, res) =>
      req.url.includes('?') || req.headers.referer ? send(res, 403, {}, PAGE('Forbidden')) : send(res, 200, {}, PAGE('Home'))
  },
  // v2.18.2 (review R-01 / R-02 / R-05 / R-10): random or alternating shapes,
  // each run many times (`repeat`).
  {
    id: 'alternating-limiter-403',
    note: 'Rejects every second request with 403 (limit_req, no burst), attack or not.',
    state: () => ({ n: 0 }),
    handler: (req, body, res, st) => (++st.n % 2 === 0 ? send(res, 403, {}, PAGE('Too fast')) : send(res, 200, {}, PAGE('Home')))
  },
  {
    id: 'token-bucket-403',
    repeat: 5,
    note: 'Token bucket (1 token, refilled every 3 ms) answering 403 when empty.',
    state: () => ({ last: 0 }),
    handler: (req, body, res, st) => {
      const now = Date.now();
      if (now - st.last >= 3) {
        st.last = now;
        return send(res, 200, {}, PAGE('Home'));
      }
      return send(res, 403, {}, PAGE('Too fast'));
    }
  },
  {
    id: 'flaky-backend',
    repeat: 10,
    note: 'One of three backends behind a round-robin balancer answers 403 at random.',
    handler: (req, body, res) => (Math.random() < 1 / 3 ? send(res, 403, {}, PAGE('Forbidden')) : send(res, 200, {}, PAGE('Home')))
  },
  {
    id: 'rotating-vendor-text',
    repeat: 10,
    note: 'A rotating "spotlight" box that sometimes names Barracuda, SafeLine or Sophos; nothing is blocked.',
    handler: (req, body, res) => {
      const items = [
        '<p>Spotlight: our customer story with Barracuda Networks</p>',
        '<p>Spotlight: SafeLine shipping now delivers to 40 countries</p>',
        '<p>Spotlight: read the review on <a href="https://www.sophos.com/">www.sophos.com</a></p>',
        '<p>Spotlight: spring sale</p>',
        '<p>Spotlight: new office opening</p>',
        '<p>Spotlight: meet the team</p>'
      ];
      send(res, 200, { server: 'nginx' }, PAGE('Example News', `${items[Math.floor(Math.random() * items.length)]}${widget()}`));
    }
  },
  {
    id: 'rate-limiter',
    note: 'Plain rate limiting: 429 after a few requests.',
    state: () => ({ n: 0 }),
    handler: (req, body, res, st) => (++st.n > 4 ? send(res, 429, { 'retry-after': '0' }, PAGE('Too Many Requests')) : send(res, 200, {}, PAGE('Home')))
  }
].map((s) => ({ ...s, truth: 'none' }));

// ---- cross-layer cases (v2.18.0, external review D-10) ----------------------
// Synthetic DNS/TLS/HTTP layer data run through the correlation logic
// (correlateLayers), with findings that MUST or MUST NOT appear. Addresses are
// documentation addresses or vendor-published ones.

const noDns = { cnameChain: [], resolvedIps: ['192.0.2.10'], cnameProviderMatches: [], ipProviderMatches: [], asn: [], asnProviderMatches: [], ipRangesUnavailable: [] };
const letsEncrypt = { issuer: "C=US, O=Let's Encrypt, CN=R11", providerMatches: [], weakProviderMatches: [] };
const httpWith = (wafs, verdict = 'detected') => ({ ok: true, detected: wafs.length > 0, verdict, wafs, reasons: [], blockedProbes: [], activeConfirmed: [] });

export const CORRELATION_CASES = [
  {
    id: 'cloudfront-apex-list-ok',
    note: 'CDN-only HTTP result + matching IP: the CDN is confirmed, a WAF is not (v2.18.1, review D-10).',
    layers: { httpResult: httpWith(['Cloudfront (Amazon)'], 'edge'), dns: { ...noDns, resolvedIps: ['13.32.99.10'], ipProviderMatches: ['AWS CloudFront'] }, tlsCert: letsEncrypt },
    mustHave: ['CDN_CONFIRMED'],
    mustNotHave: ['POTENTIAL_ORIGIN_EXPOSURE', 'CONSISTENT_WAF_DEPLOYMENT']
  },
  {
    id: 'cloudfront-apex-list-unavailable',
    layers: { httpResult: httpWith(['Cloudfront (Amazon)']), dns: { ...noDns, resolvedIps: ['13.32.99.10'], ipRangesUnavailable: ['AWS CloudFront', 'Google'] }, tlsCert: letsEncrypt },
    mustHave: ['RANGE_DATA_UNAVAILABLE'],
    mustNotHave: ['POTENTIAL_ORIGIN_EXPOSURE']
  },
  {
    id: 'dns-failed',
    layers: { httpResult: httpWith(['Cloudflare (Cloudflare Inc.)']), dns: { ...noDns, resolvedIps: [], error: 'Could not resolve x.example (ETIMEOUT)' }, tlsCert: { ...letsEncrypt, issuer: null, error: 'TLS connection timed out' } },
    mustHave: ['TRANSPORT_UNCHECKED'],
    mustNotHave: ['POTENTIAL_ORIGIN_EXPOSURE', 'NO_EDGE_FOOTPRINT']
  },
  {
    id: 'cloudflare-header-not-on-cloudflare',
    layers: { httpResult: httpWith(['Cloudflare (Cloudflare Inc.)']), dns: noDns, tlsCert: letsEncrypt },
    mustHave: ['POTENTIAL_ORIGIN_EXPOSURE'],
    mustNotHave: []
  },
  {
    id: 'vercel-header-range-missing',
    layers: { httpResult: httpWith(['Vercel WAF (Vercel)'], 'edge'), dns: noDns, tlsCert: letsEncrypt },
    mustHave: ['EDGE_NOT_CORROBORATED'],
    mustNotHave: ['POTENTIAL_ORIGIN_EXPOSURE', 'NO_EDGE_FOOTPRINT']
  },
  {
    id: 'vercel-header-and-range',
    layers: { httpResult: httpWith(['Vercel WAF (Vercel)'], 'edge'), dns: { ...noDns, resolvedIps: ['216.150.1.65'], ipProviderMatches: ['Vercel'] }, tlsCert: letsEncrypt },
    mustHave: ['CDN_CONFIRMED'],
    mustNotHave: ['POTENTIAL_ORIGIN_EXPOSURE']
  },
  {
    id: 'netlify-header-no-range',
    layers: { httpResult: httpWith(['Netlify (Netlify)'], 'edge'), dns: noDns, tlsCert: letsEncrypt },
    mustHave: ['EDGE_NOT_CORROBORATED'],
    mustNotHave: ['POTENTIAL_ORIGIN_EXPOSURE', 'NO_EDGE_FOOTPRINT']
  },
  {
    id: 'github-pages-apex',
    layers: { httpResult: httpWith(['Fastly (Fastly CDN)'], 'edge'), dns: { ...noDns, resolvedIps: ['185.199.108.153'], ipProviderMatches: ['GitHub Pages (Fastly)'] }, tlsCert: letsEncrypt },
    mustHave: ['CDN_CONFIRMED'],
    mustNotHave: ['POTENTIAL_ORIGIN_EXPOSURE']
  },
  {
    id: 'self-signed-cloudflare-cert',
    note: 'Issuer text says Cloudflare, but the certificate does not validate (inspectCertificate result).',
    layers: {
      httpResult: httpWith([], 'none'),
      dns: noDns,
      tlsCert: { issuer: 'C=US, O=Cloudflare, Inc., CN=Cloudflare Inc ECC CA-3', providerMatches: [], weakProviderMatches: ['Cloudflare (certificate not trusted)'], untrusted: true, trusted: false }
    },
    mustHave: [],
    mustNotHave: ['HIDDEN_CDN'],
    maxConfidence: 0
  },
  // --- v2.18.1: cases from the third review (D-08, D-09, D-10, D-11) ---
  {
    id: 'f5-asm-block-page-no-cdn',
    note: 'F5 ASM is an appliance: no CDN expected, no exposure finding.',
    layers: { httpResult: httpWith(['BIG-IP AppSec Manager (F5 Networks)']), dns: noDns, tlsCert: letsEncrypt },
    mustHave: ['NO_EDGE_FOOTPRINT'],
    mustNotHave: ['POTENTIAL_ORIGIN_EXPOSURE']
  },
  {
    id: 'ddos-guard-a-record-with-asn',
    note: "DDoS-Guard is known here only by CNAME; an A-record site can't be checked.",
    layers: { httpResult: httpWith(['DDoS-GUARD (DDOS-GUARD CORP.)']), dns: { ...noDns, resolvedIps: ['203.0.113.40'], asn: [{ ip: '203.0.113.40', asn: 57724, name: 'DDOS-GUARD', kind: 'other' }] }, tlsCert: letsEncrypt },
    mustHave: ['EDGE_NOT_VERIFIABLE'],
    mustNotHave: ['POTENTIAL_ORIGIN_EXPOSURE']
  },
  {
    id: 'stackpath-cname-elsewhere',
    note: 'With a CNAME pointing to another provider, the absence of a StackPath name IS a signal.',
    layers: { httpResult: httpWith(['StackPath (StackPath)']), dns: { ...noDns, cnameChain: ['www.example.com', 'lb.example-hosting.net'] }, tlsCert: letsEncrypt },
    mustHave: ['POTENTIAL_ORIGIN_EXPOSURE'],
    mustNotHave: []
  },
  {
    id: 'cdn-edge-fastly-agree',
    layers: { httpResult: httpWith(['Fastly (Fastly CDN)'], 'edge'), dns: { ...noDns, resolvedIps: ['151.101.1.57'], ipProviderMatches: ['Fastly'] }, tlsCert: letsEncrypt },
    mustHave: ['CDN_CONFIRMED'],
    mustNotHave: ['CONSISTENT_WAF_DEPLOYMENT', 'HIDDEN_CDN', 'NO_EDGE_FOOTPRINT']
  },
  {
    id: 'ip-literal-list-unavailable',
    layers: { httpResult: httpWith(['Cloudfront (Amazon)']), dns: { ...noDns, resolvedIps: ['13.32.99.10'], ipLiteral: true, ipRangesUnavailable: ['AWS CloudFront'] }, tlsCert: letsEncrypt },
    mustHave: ['RANGE_DATA_UNAVAILABLE'],
    mustNotHave: ['POTENTIAL_ORIGIN_EXPOSURE']
  }
,
  // v2.18.2 (review R-06 / R-04)
  {
    id: 'aws-waf-on-alb',
    note: 'AWS WAF on a regional load balancer has no CDN edge; the IP is Amazon\'s own network.',
    layers: { httpResult: httpWith(['AWS WAF (Amazon)']), dns: { ...noDns, asn: [{ ip: '192.0.2.10', asn: 16509, name: 'AMAZON-02', kind: 'cloud' }] }, tlsCert: letsEncrypt },
    mustHave: ['NO_EDGE_FOOTPRINT'],
    mustNotHave: ['POTENTIAL_ORIGIN_EXPOSURE']
  },
  {
    id: 'imperva-securesphere-onprem',
    note: "Imperva's on-premises appliance is not the Incapsula edge.",
    layers: { httpResult: httpWith(['SecureSphere (Imperva Inc.)']), dns: noDns, tlsCert: letsEncrypt },
    mustHave: ['NO_EDGE_FOOTPRINT'],
    mustNotHave: ['POTENTIAL_ORIGIN_EXPOSURE']
  },
  {
    id: 'wallarm-self-hosted',
    layers: { httpResult: httpWith(['Wallarm (Wallarm Inc.)']), dns: noDns, tlsCert: letsEncrypt },
    mustHave: ['NO_EDGE_FOOTPRINT'],
    mustNotHave: ['POTENTIAL_ORIGIN_EXPOSURE']
  },
  {
    id: 'generic-waf-behind-cloudfront',
    note: 'Blocking behind CloudFront: the CDN is confirmed, the WAF stays generic (never "CloudFront is the WAF").',
    layers: {
      httpResult: { ...httpWith([], 'generic'), detected: false, edge: ['Cloudfront (Amazon)'], genericBlockSeen: true, blockedProbes: [{ probe: 'a', status: 403 }, { probe: 'b', status: 403 }] },
      dns: { ...noDns, resolvedIps: ['13.32.99.10'], ipProviderMatches: ['AWS CloudFront'] },
      tlsCert: letsEncrypt
    },
    mustHave: ['CDN_CONFIRMED'],
    mustNotHave: ['CONSISTENT_WAF_DEPLOYMENT', 'POTENTIAL_ORIGIN_EXPOSURE', 'HIDDEN_CDN']
  }
];
