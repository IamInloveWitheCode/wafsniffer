/**
 * "Same site" helpers (v2.15.0).
 *
 * Two hosts are the same site when they share a registrable domain
 * (example.com and www.example.com), using the Public Suffix List via tldts,
 * so a.github.io and b.github.io are DIFFERENT sites. IP literals and hosts
 * with no registrable domain (localhost, intranet names) only match
 * themselves.
 */
import { getDomain } from 'tldts';

function stripBrackets(host) {
  return String(host ?? '')
    .replace(/^\[(.*)\]$/, '$1')
    .toLowerCase()
    .replace(/\.$/, '');
}

/** Registrable domain of a host, or the host itself when there is none. */
export function siteOf(host) {
  const h = stripBrackets(host);
  return getDomain(h, { allowPrivateDomains: true }) ?? h;
}

/** True when both hosts (or URLs' hosts) belong to the same site. */
export function sameSite(a, b) {
  return siteOf(a) === siteOf(b);
}

/** Hostname of a URL string without IPv6 brackets. */
export function urlHost(u) {
  return new URL(u).hostname.replace(/^\[(.*)\]$/, '$1');
}
