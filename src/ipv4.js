/**
 * ipv4.js
 * ----------------------------------------------------------------------------
 * Strict IPv4 / CIDR parsing shared by target expansion (scannerPipeline.js)
 * and provider IP-range matching (intel/providerRanges.js).
 *
 * Strict on purpose: "999.999.999.999/24" used to pass the old shape-only
 * check, and the bitwise maths then silently wrapped it into real, unrelated
 * addresses (231.231.231.x) — i.e. a typo could scan someone else's hosts.
 * Leading zeros ("010.0.0.1") are rejected too, since some tools read them
 * as octal.
 * ----------------------------------------------------------------------------
 */

const OCTET = '(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const IPV4_RE = new RegExp(`^${OCTET}\\.${OCTET}\\.${OCTET}\\.${OCTET}$`);

/**
 * @param {string} ip
 * @returns {number|null} the address as an unsigned 32-bit integer, or null if invalid
 */
export function parseIpv4(ip) {
  const m = IPV4_RE.exec(String(ip ?? '').trim());
  if (!m) return null;
  return ((Number(m[1]) << 24) | (Number(m[2]) << 16) | (Number(m[3]) << 8) | Number(m[4])) >>> 0;
}

/** Network mask for a prefix length 0-32. */
export function prefixMask(prefix) {
  return prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
}

/**
 * @param {string} cidr e.g. "10.0.0.0/24"
 * @returns {{ base: number, prefix: number, mask: number, network: number } | null}
 *   null if the address or prefix is invalid
 */
export function parseCidr(cidr) {
  const parts = String(cidr ?? '').trim().split('/');
  if (parts.length !== 2 || !/^\d{1,2}$/.test(parts[1])) return null;
  const prefix = Number(parts[1]);
  if (prefix > 32) return null;
  const base = parseIpv4(parts[0]);
  if (base === null) return null;
  const mask = prefixMask(prefix);
  return { base, prefix, mask, network: (base & mask) >>> 0 };
}

export function intToIpv4(n) {
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}
