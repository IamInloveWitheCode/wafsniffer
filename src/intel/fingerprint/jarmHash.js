/**
 * Derived from salesforce/jarm — Copyright (c) 2020, Salesforce.com, Inc.
 * All rights reserved. Licensed under BSD-3-Clause; see THIRD_PARTY_LICENSES.md.
 *
 * jarmHash.js
 * ----------------------------------------------------------------------------
 * Faithful port of jarm.py's cipher_bytes(), version_byte(), and
 * jarm_hash() — the final "fuzzy hash" assembly step that turns 10 raw
 * probe results into the standard 62-character JARM fingerprint.
 * ----------------------------------------------------------------------------
 */
import crypto from 'node:crypto';
import { CIPHER_INDEX } from './lists.js';

/** 1-based index of `cipherHex` in the canonical CIPHER_INDEX table, as 2-hex-digit string. */
function cipherBytes(cipherHex) {
  if (cipherHex === '') return '00';
  const idx = CIPHER_INDEX.indexOf(cipherHex);
  const count = idx === -1 ? CIPHER_INDEX.length + 1 : idx + 1; // matches Python's 1-based counting
  const hex = count.toString(16);
  return hex.length < 2 ? '0' + hex : hex;
}

/** Single-char version code: a=SSLv3, b=TLS1.0, c=TLS1.1, d=TLS1.2, e=TLS1.3, 0=none/unknown. */
function versionByte(versionHex) {
  if (versionHex === '') return '0';
  const options = 'abcdef';
  const count = parseInt(versionHex[3], 10);
  return options[count] ?? '0';
}

/**
 * @param {string} jarmRaw comma-joined string of 10 probe results, each in
 *   the "cipher|version|alpn|ext-ext-ext" format produced by readServerHello
 * @returns {string} the 62-character JARM fingerprint
 */
export function jarmHash(jarmRaw) {
  if (jarmRaw === '|||,|||,|||,|||,|||,|||,|||,|||,|||,|||') {
    return '0'.repeat(62);
  }
  let fuzzyHash = '';
  let alpnsAndExt = '';
  for (const handshake of jarmRaw.split(',')) {
    const components = handshake.split('|');
    fuzzyHash += cipherBytes(components[0] ?? '');
    fuzzyHash += versionByte(components[1] ?? '');
    alpnsAndExt += (components[2] ?? '') + (components[3] ?? '');
  }
  const sha256 = crypto.createHash('sha256').update(alpnsAndExt, 'utf8').digest('hex');
  fuzzyHash += sha256.slice(0, 32);
  return fuzzyHash;
}
