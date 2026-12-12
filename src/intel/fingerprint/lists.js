/**
 * Derived from salesforce/jarm — Copyright (c) 2020, Salesforce.com, Inc.
 * All rights reserved. Licensed under BSD-3-Clause; see THIRD_PARTY_LICENSES.md.
 *
 * lists.js
 * ----------------------------------------------------------------------------
 * Builds the raw byte buffers for cipher suites and ALPN protocol lists used
 * in each JARM probe's ClientHello, using constants extracted verbatim from
 * Salesforce's reference jarm.py (see jarm_constants.json + the extraction
 * script that produced it — nothing here is hand-typed/guessed).
 *
 * This is the single canonical loader for jarm_constants.json — extensions.js
 * imports FIXED_EXTENSIONS from here rather than re-reading the JSON file
 * itself, avoiding duplicate loads of the same data.
 *
 * NOTE (fixed a real compatibility bug): this used to load the JSON via
 * `import constants from './jarm_constants.json' with { type: 'json' }` —
 * that import-attribute syntax requires Node.js 22+, silently breaking
 * this package (and everything that imports it, transitively the whole
 * CLI) on Node 18/20 despite package.json's engines field claiming
 * ">=18.0.0". Switched to fs.readFileSync + JSON.parse, which has worked
 * identically since Node's earliest ES module support.
 * ----------------------------------------------------------------------------
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const constants = JSON.parse(fs.readFileSync(path.join(__dirname, 'jarm_constants.json'), 'utf8'));

const { CIPHERS_ALL, CIPHERS_NO13, CIPHER_INDEX, ALPN_ALL, ALPN_RARE, GREASE_LIST, FIXED_EXTENSIONS } = constants;

export function chooseGrease() {
  const hex = GREASE_LIST[crypto.randomInt(GREASE_LIST.length)];
  return Buffer.from(hex, 'hex');
}

/** hex-string-array -> concatenated Buffer */
function hexListToBuffer(hexList) {
  return Buffer.concat(hexList.map((h) => Buffer.from(h, 'hex')));
}

export { CIPHERS_ALL, CIPHERS_NO13, CIPHER_INDEX, ALPN_ALL, ALPN_RARE, FIXED_EXTENSIONS };
export { hexListToBuffer };
