/**
 * Derived from salesforce/jarm — Copyright (c) 2020, Salesforce.com, Inc.
 * All rights reserved. Licensed under BSD-3-Clause; see THIRD_PARTY_LICENSES.md.
 *
 * ja3s.js
 * ----------------------------------------------------------------------------
 * JA3S (Trustwave SpiderLabs spec): fingerprints a single, realistic TLS
 * handshake's ServerHello — "TLSVersion,Cipher,Extensions" (decimal, comma/
 * hyphen separated) — MD5-hashed into a 32-hex-char fingerprint.
 *
 * Unlike JARM, this sends ONE normal-looking ClientHello (no GREASE, no
 * shuffled cipher/extension order — the kind of hello a real browser would
 * send) rather than 10 deliberately malformed variants. It's a lighter,
 * faster fallback: less discriminating than JARM for infrastructure
 * fingerprinting, but a useful quick signal or a fallback when a full
 * 10-probe scan is undesirable (slower / more probe traffic).
 *
 * Reuses the exact same raw ClientHello builder and ServerHello byte parser
 * as jarm.js — only the probe shape and output formatting differ.
 * ----------------------------------------------------------------------------
 */
import crypto from 'node:crypto';
import { buildClientHello } from './clientHello.js';
import { sendProbe } from './transport.js';
import { readServerHello } from './serverHelloParser.js';

/** A single, standard, non-malformed probe: forward order, no GREASE, TLS1.3 advertised. */
function buildStandardProbe(host, port) {
  return {
    host,
    port,
    version: 'TLS_1.2',
    cipherList: 'ALL',
    cipherOrder: 'FORWARD',
    grease: 'NO_GREASE',
    rareAlpn: false,
    supportedVersionsMode: '1.3_SUPPORT',
    extensionOrder: 'FORWARD'
  };
}

function hexToDecimal(hex4) {
  return parseInt(hex4, 16).toString(10);
}

/**
 * @param {string} host
 * @param {number} [port=443]
 * @param {object} [opts]
 * @param {number} [opts.timeoutMs=8000]
 * @returns {Promise<{fingerprint: string|null, raw: string|null, timedOut: boolean}>}
 */
export async function ja3sScan(host, port = 443, opts = {}) {
  const { timeoutMs = 8000 } = opts;
  const payload = buildClientHello(buildStandardProbe(host, port));
  const { data, timedOut } = await sendProbe(host, port, payload, timeoutMs, opts.lookup);

  if (timedOut) return { fingerprint: null, raw: null, timedOut: true };

  const parsed = readServerHello(data ?? Buffer.alloc(0));
  const [cipherHex, versionHex, , extPart] = parsed.split('|');

  if (!cipherHex || !versionHex) {
    // No usable ServerHello (connection refused, TLS alert, unparseable, etc.)
    return { fingerprint: null, raw: parsed, timedOut: false };
  }

  const versionDec = hexToDecimal(versionHex);
  const cipherDec = hexToDecimal(cipherHex);
  const extensionsDec = (extPart || '')
    .split('-')
    .filter(Boolean)
    .map(hexToDecimal)
    .join('-');

  const ja3sString = `${versionDec},${cipherDec},${extensionsDec}`;
  const fingerprint = crypto.createHash('md5').update(ja3sString, 'utf8').digest('hex');

  return { fingerprint, raw: ja3sString, timedOut: false };
}
