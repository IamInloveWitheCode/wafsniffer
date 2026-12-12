/**
 * Derived from salesforce/jarm — Copyright (c) 2020, Salesforce.com, Inc.
 * All rights reserved. Licensed under BSD-3-Clause; see THIRD_PARTY_LICENSES.md.
 *
 * serverHelloParser.js
 * ----------------------------------------------------------------------------
 * Faithful port of jarm.py's read_packet(), extract_extension_info(), and
 * find_extension(). Parses the raw bytes of a TLS ServerHello record to pull
 * out exactly the fields JARM/JA3S need: selected cipher, selected version,
 * negotiated ALPN protocol, and the ordered list of extension type IDs.
 *
 * All byte offsets below are taken directly from jarm.py's indexing and are
 * NOT re-derived from a generic TLS parser — this intentionally mirrors the
 * reference implementation exactly, since JARM's hash values are only
 * meaningful if computed the same way as the tool everyone else uses.
 * ----------------------------------------------------------------------------
 */

const ALPN_EXT_TYPE = '0010';

/**
 * @param {Buffer} data raw bytes received from the socket (first chunk only)
 * @returns {string} pipe-delimited JARM component string: "cipher|version|alpn|ext1-ext2-..."
 *                    or "|||" if this isn't a usable ServerHello.
 */
export function readServerHello(data) {
  try {
    if (!data || data.length < 6) return '|||';

    // TLS Alert record (handshake failure, unsupported params, etc.)
    if (data[0] === 21) return '|||';

    // Handshake record (0x16) containing a ServerHello (handshake type 0x02)
    if (data[0] === 22 && data[5] === 2) {
      const serverHelloLength = data.readUInt16BE(3);
      const counter = data[43]; // session_id length echoed back by the server
      const selectedCipher = data.subarray(counter + 44, counter + 46);
      const version = data.subarray(9, 11);

      let jarm = selectedCipher.toString('hex') + '|' + version.toString('hex') + '|';
      jarm += extractExtensionInfo(data, counter, serverHelloLength);
      return jarm;
    }

    return '|||';
  } catch {
    return '|||';
  }
}

function extractExtensionInfo(data, counter, serverHelloLength) {
  try {
    if (data[counter + 47] === 11) return '|';
    const marker1 = data.subarray(counter + 50, counter + 53);
    const marker2 = data.subarray(82, 85);
    if (marker1.equals(Buffer.from('0eac0b', 'hex')) || marker2.equals(Buffer.from('0ff00b', 'hex'))) {
      return '|';
    }
    if (counter + 42 >= serverHelloLength) return '|';

    let count = 49 + counter;
    const length = data.readUInt16BE(counter + 47);
    const maximum = length + (count - 1);
    const types = [];
    const values = [];

    while (count < maximum) {
      types.push(data.subarray(count, count + 2));
      const extLength = data.readUInt16BE(count + 2);
      if (extLength === 0) {
        count += 4;
        values.push(Buffer.alloc(0));
      } else {
        values.push(data.subarray(count + 4, count + 4 + extLength));
        count += extLength + 4;
      }
    }

    let result = '';
    const alpn = findAlpnExtension(types, values);
    result += alpn;
    result += '|';

    result += types.map((t) => t.toString('hex')).join('-');
    return result;
  } catch {
    return '|';
  }
}

function findAlpnExtension(types, values) {
  for (let i = 0; i < types.length; i++) {
    if (types[i].toString('hex') === ALPN_EXT_TYPE) {
      // First 3 bytes of the ALPN extension value are length prefixes;
      // the actual protocol name string follows.
      return values[i].subarray(3).toString('utf8');
    }
  }
  return '';
}
