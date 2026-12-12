/**
 * netGuard.js
 * ----------------------------------------------------------------------------
 * Recognises internal addresses (loopback, private, link-local / cloud
 * metadata, CGNAT, unique-local IPv6...) so the HTTP layer can refuse a
 * REDIRECT from a public target into the scanner's own network.
 *
 * Policy (see detector.js httpRequest):
 *   - Targets the user names are never blocked here — scanning an internal
 *     host you're authorized to test is a legitimate use.
 *   - But if a PUBLIC target answers with a redirect to an INTERNAL address,
 *     the redirect is not followed: otherwise any scanned site could point
 *     wafsniffer's attack-like probes at localhost, the LAN, or a cloud
 *     metadata service (169.254.169.254).
 * ----------------------------------------------------------------------------
 */
import net from 'node:net';
import dns from 'node:dns/promises';
import { parseIpv4, parseCidr } from './ipv4.js';
import { parseIpv6, parseCidr6, inCidr6, embeddedIpv4 } from './ipv6.js';

const INTERNAL_V4 = [
  '0.0.0.0/8', // "this network"
  '10.0.0.0/8', // RFC 1918
  '100.64.0.0/10', // carrier-grade NAT (RFC 6598)
  '127.0.0.0/8', // loopback
  '169.254.0.0/16', // link-local, incl. cloud metadata 169.254.169.254
  '168.63.129.16/32', // Azure platform endpoint (WireServer), reachable only from inside Azure (v2.16.2)
  '172.16.0.0/12', // RFC 1918
  '192.0.0.0/24', // IETF protocol assignments
  '192.168.0.0/16', // RFC 1918
  '198.18.0.0/15', // benchmarking
  '224.0.0.0/4', // multicast
  '240.0.0.0/4' // reserved, incl. broadcast
].map(parseCidr);

// IPv6 ranges that are internal in their own right.
const INTERNAL_V6 = [
  'fc00::/7', // unique-local
  'fe80::/10', // link-local
  'fec0::/10', // site-local (deprecated)
  'ff00::/8', // multicast
  '100::/64', // discard-only
  '64:ff9b:1::/48' // local-use NAT64
].map(parseCidr6);

/**
 * @returns {boolean} true for loopback/private/link-local/reserved IPv4 or
 * IPv6 — including IPv4 written inside IPv6 in ANY notation (mapped,
 * compatible, translated, NAT64, 6to4), which is decoded first.
 */
export function isInternalIp(ip) {
  // An IPv6 zone ("fe80::1%eth0") only exists for link-local addresses.
  const s = String(ip ?? '').trim().toLowerCase().replace(/%.*$/, '');
  const v4 = parseIpv4(s);
  if (v4 !== null) return INTERNAL_V4.some((r) => ((v4 & r.mask) >>> 0) === r.network);
  const v6 = parseIpv6(s);
  // FAIL-CLOSED (v2.16.2): an address that can't be parsed is never assumed
  // to be public.
  if (v6 === null) return true;
  const inner = embeddedIpv4(v6);
  if (inner !== null) return isInternalIp(inner);
  return INTERNAL_V6.some((r) => inCidr6(v6, r));
}

/**
 * Resolves a hostname (or takes an IP literal) and reports whether ANY of
 * its addresses is internal. FAIL-CLOSED (v2.14.0): if the name can't be
 * resolved, or resolution times out, the answer is "internal" — an unknown
 * destination is never treated as safe.
 * @param {string} host hostname or IP (IPv6 may be in [brackets])
 * @param {object} [opts]
 * @param {(host: string) => Promise<string[]>} [opts.lookup] injectable for tests
 */
export async function hostIsInternal(host, opts = {}) {
  const h = String(host ?? '').replace(/^\[(.*)\]$/, '$1').toLowerCase();
  if (h === 'localhost' || h.endsWith('.localhost')) return true;
  if (net.isIP(h)) return isInternalIp(h);
  try {
    const addrs = await (opts.lookup ?? resolveAll)(h);
    return addrs.length === 0 || addrs.some(isInternalIp);
  } catch {
    return true;
  }
}

/** All addresses for a name via the OS resolver, with a 5 s timeout (rejects on timeout). */
export function resolveAll(name, timeoutMs = 5000) {
  let timer;
  return Promise.race([
    dns.lookup(name, { all: true }).then((r) => r.map((x) => x.address)),
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(`DNS lookup for ${name} timed out`)), timeoutMs);
    })
  ]).finally(() => clearTimeout(timer));
}
