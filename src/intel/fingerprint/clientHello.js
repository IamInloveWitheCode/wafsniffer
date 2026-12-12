/**
 * Derived from salesforce/jarm — Copyright (c) 2020, Salesforce.com, Inc.
 * All rights reserved. Licensed under BSD-3-Clause; see THIRD_PARTY_LICENSES.md.
 *
 * clientHello.js
 * ----------------------------------------------------------------------------
 * Faithful port of jarm.py's packet_building() + get_ciphers(). Builds the
 * complete, raw TLS record (handshake layer + record layer) bytes for a
 * single JARM/JA3S probe, ready to write directly to a raw TCP socket.
 * ----------------------------------------------------------------------------
 */
import crypto from 'node:crypto';
import { reorder } from './reorder.js';
import { chooseGrease, CIPHERS_ALL, CIPHERS_NO13, hexListToBuffer } from './lists.js';
import { buildExtensions } from './extensions.js';

const VERSION_BYTES = {
  SSLv3: '0300',
  TLS_1: '0301',
  'TLS_1.1': '0302',
  'TLS_1.2': '0303',
  'TLS_1.3': '0303' // record/handshake layer always advertises 1.2 for 1.3 probes (real TLS1.3 behavior)
};

function u16(n) {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(n, 0);
  return b;
}

function getCiphers(details) {
  let list = details.cipherList === 'ALL' ? CIPHERS_ALL : CIPHERS_NO13;
  if (details.cipherOrder && details.cipherOrder !== 'FORWARD') {
    list = reorder(list, details.cipherOrder);
  } else {
    list = [...list];
  }
  let buf = hexListToBuffer(list);
  if (details.grease === 'GREASE') {
    buf = Buffer.concat([chooseGrease(), buf]);
  }
  return buf;
}

/**
 * @param {object} details JARM/JA3S probe definition, see jarm.js for the
 *   full field list and the 10 canonical JARM probes.
 * @returns {Buffer} raw bytes ready to send over a plain TCP socket
 */
export function buildClientHello(details) {
  const recordVersion = Buffer.from(
    details.version === 'TLS_1.3' ? '0301' : VERSION_BYTES[details.version],
    'hex'
  );
  const helloVersion = Buffer.from(VERSION_BYTES[details.version], 'hex');

  const random = crypto.randomBytes(32);
  const sessionId = crypto.randomBytes(32);
  const sessionIdLen = Buffer.from([sessionId.length]);

  const cipherBuf = getCiphers(details);
  const cipherLen = u16(cipherBuf.length);

  const compressionMethods = Buffer.from('00', 'hex'); // null compression only
  const cipherMethods = Buffer.from('01', 'hex'); // 1 compression method follows

  const extensions = buildExtensions(details);

  const clientHello = Buffer.concat([
    helloVersion,
    random,
    sessionIdLen,
    sessionId,
    cipherLen,
    cipherBuf,
    cipherMethods,
    compressionMethods,
    extensions
  ]);

  // Handshake layer: type(1)=ClientHello(0x01) + length(3)
  const innerLength = Buffer.concat([Buffer.from([0x00]), u16(clientHello.length)]);
  const handshake = Buffer.concat([Buffer.from([0x01]), innerLength, clientHello]);

  // Record layer: type(1)=Handshake(0x16) + version(2) + length(2)
  const outerLength = u16(handshake.length);
  return Buffer.concat([Buffer.from([0x16]), recordVersion, outerLength, handshake]);
}
