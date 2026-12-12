/**
 * jarmReferenceDatabase.js
 * ----------------------------------------------------------------------------
 * A small, HONEST reference database of known JARM fingerprints.
 *
 * IMPORTANT — why this list is short: JARM values for major CDN/WAF vendors
 * (Cloudflare, Akamai, Fastly, etc.) are NOT reliably published anywhere,
 * because they vary per edge node/config and rotate over time — publishing
 * "the Cloudflare JARM" would be fabricating a value that doesn't reliably
 * exist. Rather than invent plausible-looking hashes, this database only
 * includes values that are well-documented and multi-source-corroborated:
 * default C2 framework fingerprints, which stay stable specifically BECAUSE
 * operators rarely customize them.
 *
 * Sources (cross-checked across independent write-ups):
 *   - Salesforce/Cobalt Strike's own blog: "A Red Teamer Plays with JARM"
 *     (cobaltstrike.com/blog/a-red-teamer-plays-with-jarm)
 *   - The DFIR Report, "Cobalt Strike, a Defender's Guide - Part 2" (2022)
 *   - Multiple independent threat-intel write-ups (Hive Security, T3l3m3ry)
 *     all reporting the identical value.
 *
 * For CDN/WAF vendor identification, this tool intentionally relies on the
 * DNS/CNAME + IP-range + TLS-certificate-issuer signals (see intel/dns.js,
 * intel/tlsCert.js) instead of JARM hash matching — those are independently
 * verifiable and don't require trusting an unverifiable hash list.
 *
 * JARM's role in THIS tool is narrower and better-supported by evidence:
 *   1. Flag matches against this small, well-sourced malicious/C2 list.
 *   2. Act as a "distinctiveness" signal — an unusual/unrecognized TLS
 *      stack behind a claimed major-vendor WAF is itself worth flagging,
 *      without asserting exactly which stock software it is.
 * ----------------------------------------------------------------------------
 */

export const JARM_REFERENCE_DATABASE = [
  {
    label: 'Cobalt Strike default team server (post-April 2021, Java TLS1.0/1.1 disabled)',
    jarm: '07d14d16d21d21d00042d41d00041de5fb3038104f457d92ba02e9311512c2',
    category: 'c2_framework',
    severity: 'critical',
    sources: [
      'https://www.cobaltstrike.com/blog/a-red-teamer-plays-with-jarm',
      'https://thedfirreport.com/2022/01/24/cobalt-strike-a-defenders-guide-part-2/'
    ],
    note: 'Also documented to be shared with plain Java/JDK 11 TLS servers in general (Burp Intruder, Oracle Peoplesoft) — a match is a strong lead, not proof, of Cobalt Strike specifically.'
  },
  {
    label: 'Cobalt Strike default team server (pre-April 2021, Java TLS1.0/1.1 enabled)',
    jarm: '07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1',
    category: 'c2_framework',
    severity: 'critical',
    sources: ['https://thedfirreport.com/2022/01/24/cobalt-strike-a-defenders-guide-part-2/'],
    note: 'Superseded by the value above after a JDK TLS1.0/1.1 deprecation change; kept for historical/legacy matching.'
  }
];

/** @param {string} jarmHash 62-char hex fingerprint */
export function lookupJarm(jarmHash) {
  return JARM_REFERENCE_DATABASE.find((entry) => entry.jarm === jarmHash) ?? null;
}
