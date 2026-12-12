/**
 * probes.js
 * ----------------------------------------------------------------------------
 * Multi-vector active probing: WAFs often only inspect specific parts of a
 * request. A WAF that ignores query strings might still block a malicious
 * User-Agent, a crafted Referer, a POST body, or a JSON payload. This module
 * defines probes across all of those vectors so detection isn't blind to
 * WAFs tuned only for a subset of them.
 *
 * All payloads are inert strings that merely LOOK like attack patterns to a
 * WAF's pattern-matching rules — nothing here is a functional exploit.
 * ----------------------------------------------------------------------------
 */

const SQLI_LIKE = "1' OR '1'='1";
const XSS_LIKE = '<script>alert(1)</script>';
const TRAVERSAL_LIKE = '../../../../etc/passwd';
const CMDI_LIKE = '; cat /etc/passwd';
// The harmless value every clean "twin" request carries in the same place.
const CLEAN = 'probe-baseline-check';

const withQuery = (url, value) => `${url}${url.includes('?') ? '&' : '?'}waf_probe=${encodeURIComponent(value)}`;
const withHeader = (name, value) => (url, init) => ({ url, init: { ...init, headers: { ...init.headers, [name]: value } } });
const withCookie = (value) => (url, init) => ({
  url,
  init: {
    ...init,
    headers: {
      ...init.headers,
      Cookie: `${init.headers?.Cookie ? init.headers.Cookie + '; ' : ''}session=${encodeURIComponent(value)}`
    }
  }
});
// v2.18.0 (external review D-02): GET probes now have a clean twin too — the
// same parameter / header / cookie with a harmless value. Before, they were
// compared with the plain page, so an application that answers 403 to ANY
// unknown query parameter or foreign Referer was reported as a WAF.
const queryTwin = { cleanKey: 'get-query', cleanApply: (url, init) => ({ url: withQuery(url, CLEAN), init }) };

/**
 * Each probe describes how to mutate a base fetch() options object.
 * `vector` is used for reporting which input type triggered a block.
 */
export const MULTI_VECTOR_PROBES = [
  {
    vector: 'query',
    label: 'SQLi-like (query string)',
    ...queryTwin,
    apply: (url, init) => ({ url: withQuery(url, SQLI_LIKE), init })
  },
  {
    vector: 'query',
    label: 'XSS-like (query string)',
    ...queryTwin,
    apply: (url, init) => ({ url: withQuery(url, XSS_LIKE), init })
  },
  {
    vector: 'query',
    label: 'Path-traversal-like (query string)',
    ...queryTwin,
    apply: (url, init) => ({ url: withQuery(url, TRAVERSAL_LIKE), init })
  },
  {
    vector: 'header',
    label: 'SQLi-like (User-Agent)',
    cleanKey: 'get-user-agent',
    cleanApply: withHeader('User-Agent', `Mozilla/5.0 ${CLEAN}`),
    apply: withHeader('User-Agent', `Mozilla/5.0 ${SQLI_LIKE}`)
  },
  {
    vector: 'header',
    label: 'XSS-like (Referer)',
    cleanKey: 'get-referer',
    // A foreign Referer too, so hotlink protection isn't mistaken for a WAF.
    cleanApply: withHeader('Referer', `https://example.com/${CLEAN}`),
    apply: withHeader('Referer', `https://example.com/${XSS_LIKE}`)
  },
  {
    vector: 'header',
    label: 'Path-traversal-like (X-Forwarded-For)',
    cleanKey: 'get-xff',
    cleanApply: withHeader('X-Forwarded-For', '127.0.0.1, 192.0.2.1'),
    apply: withHeader('X-Forwarded-For', `127.0.0.1, ${TRAVERSAL_LIKE}`)
  },
  {
    vector: 'cookie',
    label: 'SQLi-like (Cookie)',
    cleanKey: 'get-cookie',
    cleanApply: withCookie(CLEAN),
    apply: withCookie(SQLI_LIKE)
  },
  {
    vector: 'body',
    label: 'Cmd-injection-like (POST form body)',
    cleanKey: 'form-post',
    apply: (url, init) => ({
      url,
      init: {
        ...init,
        method: 'POST',
        headers: { ...init.headers, 'Content-Type': 'application/x-www-form-urlencoded' },
        body: `input=${encodeURIComponent(CMDI_LIKE)}`
      }
    }),
    // Same method/content-type, but an innocuous value — used as the
    // comparison baseline so a route simply behaving differently for POST
    // vs GET (e.g. 404/405 on a GET-only endpoint) isn't mistaken for the
    // WAF reacting to the malicious payload specifically.
    cleanApply: (url, init) => ({
      url,
      init: {
        ...init,
        method: 'POST',
        headers: { ...init.headers, 'Content-Type': 'application/x-www-form-urlencoded' },
        body: `input=${CLEAN}`
      }
    })
  },
  {
    vector: 'json',
    label: 'XSS-like (JSON body)',
    cleanKey: 'json-post-comment',
    apply: (url, init) => ({
      url,
      init: {
        ...init,
        method: 'POST',
        headers: { ...init.headers, 'Content-Type': 'application/json' },
        body: JSON.stringify({ comment: XSS_LIKE })
      }
    }),
    cleanApply: (url, init) => ({
      url,
      init: {
        ...init,
        method: 'POST',
        headers: { ...init.headers, 'Content-Type': 'application/json' },
        body: JSON.stringify({ comment: CLEAN })
      }
    })
  },
  {
    vector: 'json',
    label: 'SQLi-like (JSON body)',
    cleanKey: 'json-post-id',
    apply: (url, init) => ({
      url,
      init: {
        ...init,
        method: 'POST',
        headers: { ...init.headers, 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: SQLI_LIKE })
      }
    }),
    cleanApply: (url, init) => ({
      url,
      init: {
        ...init,
        method: 'POST',
        headers: { ...init.headers, 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: CLEAN })
      }
    })
  }
];
