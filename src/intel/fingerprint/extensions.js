/**
 * Derived from salesforce/jarm — Copyright (c) 2020, Salesforce.com, Inc.
 * All rights reserved. Licensed under BSD-3-Clause; see THIRD_PARTY_LICENSES.md.
 *
 * extensions.js
 * ----------------------------------------------------------------------------
 * Faithful port of jarm.py's extension-assembly logic. Byte-for-byte fixed
 * constants (extended_master_secret, signature_algorithms, etc.) come from
 * jarm_constants.json, extracted verbatim from the reference source.
 * Length-prefixed fields are computed programmatically (as the Python does
 * via struct.pack/len()), not hardcoded, so they can never drift.
 * ----------------------------------------------------------------------------
 */
import crypto from 'node:crypto';
import { reorder } from './reorder.js';
import { chooseGrease, ALPN_ALL, ALPN_RARE, hexListToBuffer, FIXED_EXTENSIONS } from './lists.js';

const fixedBuf = (name) => Buffer.from(FIXED_EXTENSIONS[name], 'hex');

function u16(n) {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(n, 0);
  return b;
}
function u8(n) {
  return Buffer.from([n]);
}

/** SNI (server_name) extension */
function extensionServerName(host) {
  const hostBuf = Buffer.from(host, 'utf8');
  const inner = Buffer.concat([u8(0x00), u16(hostBuf.length), hostBuf]); // name_type=host_name(0)
  const listLen = u16(inner.length);
  const extBody = Buffer.concat([listLen, inner]);
  return Buffer.concat([Buffer.from('0000', 'hex'), u16(extBody.length), extBody]);
}

/** ALPN extension */
function appLayerProtoNegotiation(details) {
  const alpns = details.rareAlpn ? ALPN_RARE : ALPN_ALL;
  let list = alpns;
  if (details.alpnOrder && details.alpnOrder !== 'FORWARD') {
    list = reorder(alpns, details.alpnOrder);
  }
  const allAlpns = hexListToBuffer(list);
  const secondLen = u16(allAlpns.length);
  const firstLen = u16(allAlpns.length + 2);
  return Buffer.concat([Buffer.from('0010', 'hex'), firstLen, secondLen, allAlpns]);
}

/** key_share extension */
function keyShare(grease) {
  let shareExt = Buffer.alloc(0);
  if (grease) {
    shareExt = Buffer.concat([chooseGrease(), Buffer.from('000100', 'hex')]);
  }
  const group = Buffer.from('001d', 'hex'); // x25519
  const keyExchangeLen = Buffer.from('0020', 'hex'); // 32 bytes
  const keyExchange = crypto.randomBytes(32);
  shareExt = Buffer.concat([shareExt, group, keyExchangeLen, keyExchange]);
  const secondLen = u16(shareExt.length);
  const firstLen = u16(shareExt.length + 2);
  return Buffer.concat([Buffer.from('0033', 'hex'), firstLen, secondLen, shareExt]);
}

/** supported_versions extension */
function supportedVersions(details, grease) {
  const tls12Only = ['0301', '0302', '0303']; // TLS1.0/1.1/1.2
  const tls13Also = ['0301', '0302', '0303', '0304']; // + TLS1.3
  let tls = details.supportedVersionsMode === '1.2_SUPPORT' ? tls12Only : tls13Also;
  if (details.extensionOrder && details.extensionOrder !== 'FORWARD') {
    tls = reorder(tls, details.extensionOrder);
  }
  let versions = grease ? chooseGrease() : Buffer.alloc(0);
  versions = Buffer.concat([versions, hexListToBuffer(tls)]);
  const secondLen = u8(versions.length);
  const firstLen = u16(versions.length + 1);
  return Buffer.concat([Buffer.from('002b', 'hex'), firstLen, secondLen, versions]);
}

/**
 * Assembles the full extensions block for a ClientHello, per JARM probe
 * details. `details` fields used here:
 *   host, version, cipherList, cipherOrder, grease ('GREASE'|'NO_GREASE'),
 *   rareAlpn (bool), supportedVersionsMode, extensionOrder, alpnOrder
 */
export function buildExtensions(details) {
  const grease = details.grease === 'GREASE';
  let all = Buffer.alloc(0);

  if (grease) {
    all = Buffer.concat([all, chooseGrease(), Buffer.from('0000', 'hex')]);
  }
  all = Buffer.concat([
    all,
    extensionServerName(details.host),
    fixedBuf('extended_master_secret'),
    fixedBuf('max_fragment_length'),
    fixedBuf('renegotiation_info'),
    fixedBuf('supported_groups'),
    fixedBuf('ec_point_formats'),
    fixedBuf('session_ticket'),
    appLayerProtoNegotiation(details),
    fixedBuf('signature_algorithms'),
    keyShare(grease),
    fixedBuf('psk_key_exchange_modes')
  ]);

  // Supported_versions extension is only added for TLS1.3 probes, or
  // TLS1.2 probes explicitly marked as advertising it (mirrors jarm.py's
  // `if version == TLS_1.3 or supportedVersionsMode == '1.2_SUPPORT'`).
  if (details.version === 'TLS_1.3' || details.supportedVersionsMode === '1.2_SUPPORT') {
    all = Buffer.concat([all, supportedVersions(details, grease)]);
  }

  return Buffer.concat([u16(all.length), all]);
}
