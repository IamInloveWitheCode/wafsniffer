/**
 * ipv6.js
 * ----------------------------------------------------------------------------
 * Strict IPv6 parsing to a 128-bit BigInt, plus CIDR matching. Used by the
 * redirect guard (netGuard.js) and provider IP-range matching.
 *
 * Every textual form is normalised before any decision is made — "::",
 * leading zeros, a trailing dotted IPv4 part ("::ffff:127.0.0.1") — so
 * "::ffff:7f00:1" and "::ffff:127.0.0.1" are the same number. (Before
 * v2.14.0 the guard compared text, and Node's URL parser turns
 * "[::ffff:169.254.169.254]" into "[::ffff:a9fe:a9fe]", which slipped past.)
 * ----------------------------------------------------------------------------
 */
import net from 'node:net';
import { parseIpv4 } from './ipv4.js';

const ALL = (1n << 128n) - 1n;

/** @returns {bigint|null} */
export function parseIpv6(input) {
  let s = String(input ?? '').trim().toLowerCase();
  if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);
  if (!net.isIPv6(s) || s.includes('%')) return null; // zone ids ("fe80::1%eth0") are not accepted
  const dotted = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (dotted) {
    const v4 = parseIpv4(dotted[2]);
    if (v4 === null) return null;
    s = `${dotted[1]}${(v4 >>> 16).toString(16)}:${(v4 & 0xffff).toString(16)}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const groups = halves.length === 2 ? [...left, ...Array(8 - left.length - right.length).fill('0'), ...right] : left;
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  return groups.reduce((acc, g) => (acc << 16n) | BigInt(parseInt(g, 16)), 0n);
}

/** @returns {{ network: bigint, mask: bigint, prefix: number } | null} */
export function parseCidr6(cidr) {
  const parts = String(cidr ?? '').trim().split('/');
  if (parts.length !== 2 || !/^\d{1,3}$/.test(parts[1])) return null;
  const prefix = Number(parts[1]);
  if (prefix > 128) return null;
  const base = parseIpv6(parts[0]);
  if (base === null) return null;
  const mask = prefix === 0 ? 0n : ALL ^ ((1n << BigInt(128 - prefix)) - 1n);
  return { network: base & mask, mask, prefix };
}

export function inCidr6(addr, range) {
  return (addr & range.mask) === range.network;
}

/**
 * The IPv4 address embedded in an IPv6 address, for the forms that route to
 * (or are translated to) that IPv4 address; otherwise null.
 *   ::ffff:a.b.c.d        IPv4-mapped            ::ffff:0:0/96
 *   ::a.b.c.d             IPv4-compatible (old)  ::/96
 *   ::ffff:0:a.b.c.d      IPv4-translated (SIIT) ::ffff:0:0:0/96
 *   64:ff9b::a.b.c.d      NAT64 well-known       64:ff9b::/96
 *   2002:aabb:ccdd::      6to4                   2002::/16
 */
const EMBEDDED_V4 = [
  [parseCidr6('::ffff:0:0/96'), (n) => n & 0xffffffffn],
  [parseCidr6('::/96'), (n) => n & 0xffffffffn],
  [parseCidr6('::ffff:0:0:0/96'), (n) => n & 0xffffffffn],
  [parseCidr6('64:ff9b::/96'), (n) => n & 0xffffffffn],
  [parseCidr6('2002::/16'), (n) => (n >> 80n) & 0xffffffffn]
];

export function embeddedIpv4(addr) {
  for (const [range, extract] of EMBEDDED_V4) {
    if (inCidr6(addr, range)) {
      const v = Number(extract(addr));
      return [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255].join('.');
    }
  }
  return null;
}
