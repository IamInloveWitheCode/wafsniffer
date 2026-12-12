/**
 * Derived from salesforce/jarm — Copyright (c) 2020, Salesforce.com, Inc.
 * All rights reserved. Licensed under BSD-3-Clause; see THIRD_PARTY_LICENSES.md.
 *
 * jarm.js
 * ----------------------------------------------------------------------------
 * Runs the full JARM active TLS server fingerprinting scan: sends 10
 * deliberately varied ClientHello probes to the target's TLS port,
 * sequentially, and fuzzy-hashes the aggregate server responses into the
 * standard 62-character JARM fingerprint.
 *
 * Probe definitions are copied field-for-field from jarm.py's main()
 * (the `tls1_2_forward`, `tls1_2_reverse`, ... arrays) — this ordering and
 * exact parameter combination is what makes the resulting hash comparable
 * against JARM's public database of known fingerprints (CDNs, WAFs, C2
 * frameworks, etc.), so it must match exactly.
 * ----------------------------------------------------------------------------
 */
import { buildClientHello } from './clientHello.js';
import { sendProbe } from './transport.js';
import { readServerHello } from './serverHelloParser.js';
import { jarmHash } from './jarmHash.js';

/**
 * @param {string} host destination_host in jarm.py — a bare hostname (used
 *   verbatim in the SNI extension and for the DNS/TCP connect)
 */
function buildProbes(host, port) {
  const base = (overrides) => ({ host, port, ...overrides });
  return [
    base({ version: 'TLS_1.2', cipherList: 'ALL', cipherOrder: 'FORWARD', grease: 'NO_GREASE', rareAlpn: false, supportedVersionsMode: '1.2_SUPPORT', extensionOrder: 'REVERSE' }),
    base({ version: 'TLS_1.2', cipherList: 'ALL', cipherOrder: 'REVERSE', grease: 'NO_GREASE', rareAlpn: false, supportedVersionsMode: '1.2_SUPPORT', extensionOrder: 'FORWARD' }),
    base({ version: 'TLS_1.2', cipherList: 'ALL', cipherOrder: 'TOP_HALF', grease: 'NO_GREASE', rareAlpn: false, supportedVersionsMode: 'NO_SUPPORT', extensionOrder: 'FORWARD' }),
    base({ version: 'TLS_1.2', cipherList: 'ALL', cipherOrder: 'BOTTOM_HALF', grease: 'NO_GREASE', rareAlpn: true, supportedVersionsMode: 'NO_SUPPORT', extensionOrder: 'FORWARD' }),
    base({ version: 'TLS_1.2', cipherList: 'ALL', cipherOrder: 'MIDDLE_OUT', grease: 'GREASE', rareAlpn: true, supportedVersionsMode: 'NO_SUPPORT', extensionOrder: 'REVERSE' }),
    base({ version: 'TLS_1.1', cipherList: 'ALL', cipherOrder: 'FORWARD', grease: 'NO_GREASE', rareAlpn: false, supportedVersionsMode: 'NO_SUPPORT', extensionOrder: 'FORWARD' }),
    base({ version: 'TLS_1.3', cipherList: 'ALL', cipherOrder: 'FORWARD', grease: 'NO_GREASE', rareAlpn: false, supportedVersionsMode: '1.3_SUPPORT', extensionOrder: 'REVERSE' }),
    base({ version: 'TLS_1.3', cipherList: 'ALL', cipherOrder: 'REVERSE', grease: 'NO_GREASE', rareAlpn: false, supportedVersionsMode: '1.3_SUPPORT', extensionOrder: 'FORWARD' }),
    base({ version: 'TLS_1.3', cipherList: 'NO1.3', cipherOrder: 'FORWARD', grease: 'NO_GREASE', rareAlpn: false, supportedVersionsMode: '1.3_SUPPORT', extensionOrder: 'FORWARD' }),
    base({ version: 'TLS_1.3', cipherList: 'ALL', cipherOrder: 'MIDDLE_OUT', grease: 'GREASE', rareAlpn: false, supportedVersionsMode: '1.3_SUPPORT', extensionOrder: 'REVERSE' })
  ];
}

/**
 * @param {string} host
 * @param {number} [port=443]
 * @param {object} [opts]
 * @param {number} [opts.timeoutMs=8000] per-probe socket timeout
 * @param {number} [opts.delayMs=0] delay between probes (politeness/stealth)
 * @param {boolean} [opts.verbose=false] include the raw pre-hash component string
 * @returns {Promise<{fingerprint: string, raw: string|null, timedOut: boolean, probes: number}>}
 */
export async function jarmScan(host, port = 443, opts = {}) {
  const { timeoutMs = 8000, delayMs = 0, verbose = false } = opts;
  const probes = buildProbes(host, port);
  const results = [];

  for (let i = 0; i < probes.length; i++) {
    if (delayMs > 0 && i > 0) {
      await new Promise((r) => setTimeout(r, delayMs));
    }
    const payload = buildClientHello(probes[i]);
    const { data, timedOut } = await sendProbe(host, port, payload, timeoutMs, opts.lookup);

    if (timedOut) {
      // jarm.py: a single timeout aborts the whole scan and yields the
      // all-blank "no response" fingerprint (all-zero hash).
      const jarmRaw = Array(10).fill('|||').join(',');
      return { fingerprint: jarmHash(jarmRaw), raw: verbose ? jarmRaw : null, timedOut: true, probes: i };
    }

    results.push(readServerHello(data ?? Buffer.alloc(0)));
  }

  const jarmRaw = results.join(',');
  return { fingerprint: jarmHash(jarmRaw), raw: verbose ? jarmRaw : null, timedOut: false, probes: probes.length };
}
