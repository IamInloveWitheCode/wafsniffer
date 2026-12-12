/**
 * scannerPipeline.js
 * ----------------------------------------------------------------------------
 * Concurrency pipeline for scanning multiple targets. Supports plain
 * hostnames/URLs and CIDR blocks (expanded to individual IPs).
 *
 * SAFETY LIMITS (deliberately hardcoded floors, not just documented advice):
 *   - MAX_CIDR_HOSTS caps how many addresses a single CIDR block can expand
 *     to, so a stray "/16" doesn't silently queue 65,536 targets.
 *   - CIDR/range scans REQUIRE the ethics confirmation gate (see ethics.js)
 *     to have passed before this module will expand a range at all — this
 *     is enforced here, not left to the CLI layer to remember.
 * ----------------------------------------------------------------------------
 */
import net from 'node:net';

import { parseCidr, intToIpv4 } from './ipv4.js';

const MAX_CIDR_HOSTS = 1024; // hard ceiling regardless of what the CIDR prefix implies

/**
 * Expands a CIDR block ("10.0.0.0/24") into individual host IP strings,
 * excluding network/broadcast addresses for prefixes < /31, and capped at
 * MAX_CIDR_HOSTS.
 * @throws if the block would exceed MAX_CIDR_HOSTS
 */
export function expandCidr(cidr, { checkOnly = false } = {}) {
  const parsed = parseCidr(cidr);
  if (!parsed) {
    const prefixStr = String(cidr).split('/')[1];
    const prefix = Number(prefixStr);
    if (!/^\d{1,2}$/.test(prefixStr ?? '') || prefix > 32) {
      throw new Error(`Invalid CIDR prefix in "${cidr}"`);
    }
    throw new Error(`Invalid IPv4 address in "${cidr}" — each of the four numbers must be 0-255 (no leading zeros).`);
  }
  const { prefix, network } = parsed;
  const hostBits = 32 - prefix;
  const total = 2 ** hostBits;
  const usable = prefix >= 31 ? total : Math.max(total - 2, 0);

  if (usable > MAX_CIDR_HOSTS) {
    throw new Error(
      `"${cidr}" expands to ${usable} hosts, which exceeds the safety cap of ${MAX_CIDR_HOSTS}. ` +
        `Use a smaller block (e.g. /22 or smaller), or split the scan into multiple explicit runs.`
    );
  }

  // v2.18.0 (S-07): validate size/format without building the host list.
  if (checkOnly) return [];
  const hosts = [];
  const start = prefix >= 31 ? 0 : 1;
  const end = prefix >= 31 ? total - 1 : total - 2;
  for (let i = start; i <= end; i++) {
    hosts.push(intToIpv4((network + i) >>> 0));
  }
  return hosts;
}

/**
 * Is this target string SHAPED like an IPv4 CIDR block (rather than a
 * hostname/URL)? Deliberately loose: "999.1.1.1/24" counts as CIDR-shaped so
 * it is routed to expandCidr() and rejected there with a clear error,
 * instead of being treated as a hostname. Use parseCidr() for validity.
 */
export function isCidr(target) {
  return /^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(target);
}

/**
 * Is this an IPv6 CIDR block? Detected explicitly so we can refuse clearly,
 * not silently mis-treat it as a hostname. Deliberately conservative: only
 * matches strings that are plausibly a full IPv6 address (hex groups
 * separated by colons, at least 2 colons) followed by a /prefix — NOT just
 * "contains a colon and a slash", which would wrongly match every
 * "https://..." URL.
 */
export function isIpv6Cidr(target) {
  const [addr, prefix] = target.split('/');
  if (prefix === undefined || !/^\d{1,3}$/.test(prefix)) return false;
  const colonCount = (addr.match(/:/g) ?? []).length;
  if (colonCount < 2) return false;
  return /^[0-9a-fA-F:]+$/.test(addr);
}

/**
 * Expands a mixed list of targets (hostnames, URLs, CIDR blocks) into a flat
 * list of individual scan targets, enforcing CIDR safety rules.
 * @param {string[]} targets
 * @param {object} opts
 * @param {boolean} opts.permissionConfirmed - required to be true if any CIDR block is present
 */
export function expandTargets(targets, opts = {}) {
  const { permissionConfirmed = false, checkOnly = false } = opts;
  const expanded = [];
  for (const rawTarget of targets) {
    // Trimmed (v2.15.0): "10.0.0.0/24 " used to skip CIDR handling entirely.
    const target = String(rawTarget ?? '').trim();
    if (!target) continue;
    if (isIpv6Cidr(target)) {
      throw new Error(
        `"${target}" looks like an IPv6 CIDR block — IPv6 range expansion isn't supported yet. ` +
          `Provide individual IPv6 hosts explicitly instead.`
      );
    }
    if (isCidr(target)) {
      if (checkOnly) {
        expandCidr(target, { checkOnly: true });
        continue;
      }
      if (!permissionConfirmed) {
        throw new Error(
          `Refusing to expand CIDR block "${target}" without explicit authorization confirmation. ` +
            `Re-run with --i-have-permission (see ethics.js) after confirming you're authorized to scan this range.`
        );
      }
      expanded.push(...expandCidr(target));
    } else {
      expanded.push(target);
    }
  }
  return expanded;
}

/**
 * Runs `worker(target)` over every target with bounded concurrency, using
 * Promise.allSettled semantics so one target's crash/rejection never aborts
 * the whole batch. Optional inter-task delay for stealth/politeness even
 * inside a single concurrency "slot".
 *
 * @param {string[]} targets
 * @param {(target: string) => Promise<any>} worker
 * @param {object} opts
 * @param {number} [opts.concurrency=1] number of targets in flight at once
 * @param {number} [opts.delayMs=0] delay before each task starts (per slot)
 * @param {(target: string, result: any, error: Error|null) => void} [opts.onResult] progress callback
 * @returns {Promise<Array<{target: string, status: 'fulfilled'|'rejected', value?: any, reason?: Error}>>}
 */
export async function runPool(targets, worker, opts = {}) {
  const { concurrency = 1, delayMs = 0, onResult } = opts;
  const results = new Array(targets.length);
  let nextIndex = 0;

  async function runSlot() {
    while (nextIndex < targets.length) {
      const i = nextIndex++;
      const target = targets[i];
      if (delayMs > 0 && i > 0) {
        await new Promise((r) => setTimeout(r, delayMs));
      }
      try {
        const value = await worker(target);
        results[i] = { target, status: 'fulfilled', value };
        onResult?.(target, value, null);
      } catch (error) {
        results[i] = { target, status: 'rejected', reason: error };
        onResult?.(target, null, error);
      }
    }
  }

  const slots = Array.from({ length: Math.max(1, Math.min(concurrency, targets.length || 1)) }, () => runSlot());
  await Promise.allSettled(slots);
  return results;
}

/**
 * Turns one user-supplied target into the URL that will be scanned
 * (v2.15.0). Accepts "example.com", "example.com:8443/path", "1.2.3.4",
 * "2001:db8::1", "[2001:db8::1]:8080" and http(s) URLs. Rejects other
 * schemes, URLs with embedded credentials (fetch refuses them, and they'd end
 * up in reports), and anything that isn't a valid URL with a host. The
 * fragment is dropped (it is never sent to a server).
 * @param {string} input
 * @returns {string}
 */
export function normalizeTarget(input) {
  const t = String(input ?? '').trim();
  if (!t) throw new Error('Empty target');
  // v2.18.0 (external review O-04): Windows cmd.exe passes quotes through
  // literally, so a copied 'https://site' arrived with its quotes and became
  // a DNS lookup for a host called "'http".
  if (/^['"`\u2018\u2019\u201c\u201d]|['"`\u2018\u2019\u201c\u201d]$/.test(t)) {
    throw new Error(`"${t}" is wrapped in quotes. In Windows cmd.exe use double quotes only where needed, or none: node src/cli.js https://example.com`);
  }
  let withScheme;
  // A mistyped scheme ("https:/host", "http:host") used to become a scan of
  // a host literally named "https" (v2.16.2).
  if (/^https?:(?!\/\/)/i.test(t) && !/^https?:\d+(\/|$)/i.test(t)) {
    throw new Error(`"${t}" looks like a mistyped URL — use http://host or https://host`);
  }
  if (/^https?:\/\//i.test(t)) withScheme = t;
  else if (/^[a-z][a-z0-9+.-]*:\/\//i.test(t)) {
    throw new Error(`Unsupported scheme in "${t}" — only http:// and https:// targets can be scanned`);
  } else if (t.startsWith('//')) withScheme = `http:${t}`;
  else if (net.isIPv6(t)) withScheme = `http://[${t}]`;
  else withScheme = `http://${t}`;

  let u;
  try {
    u = new URL(withScheme);
  } catch {
    throw new Error(`"${t}" is not a valid host name or URL`);
  }
  if (!u.hostname) throw new Error(`"${t}" has no host name`);
  // Only letters, digits, "-", "_" and "." (after punycode) in a DNS name; IP
  // literals are checked by URL itself.
  const bareHost = u.hostname.replace(/^\[(.*)\]$/, '$1');
  if (!net.isIP(bareHost) && !/^[a-z0-9_.-]+$/i.test(bareHost)) {
    throw new Error(`"${t}" is not a valid host name (it contains characters a host name can't have)`);
  }
  // DNS labels can't start or end with "-" (RFC 1123); such a "host" is at
  // best a typo and at worst an attempt to inject options into nmap (v2.16.2).
  if (!net.isIP(u.hostname.replace(/^\[(.*)\]$/, '$1')) && u.hostname.split('.').some((label) => label.startsWith('-') || label.endsWith('-'))) {
    throw new Error(`"${t}" is not a valid host name (a name part starts or ends with "-")`);
  }
  if (u.username || u.password) {
    throw new Error(
      `A target URL contains a user name/password (${u.protocol}//***@${u.host}). Remove it from the URL and pass credentials with --headers "Authorization: ..." or --cookie instead.`
    );
  }
  // Keep the user's form ("http://example.com", no forced trailing slash),
  // but with the scheme/host normalised (lower case, punycode) for de-duplication.
  // "http://h" and "http://h/" are the same page (v2.16.2: both were scanned).
  const rest = u.pathname === '/' && !u.search ? '' : `${u.pathname}${u.search}`;
  return `${u.protocol}//${u.host}${rest}`;
}
