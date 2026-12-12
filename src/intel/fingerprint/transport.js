/**
 * Derived from salesforce/jarm — Copyright (c) 2020, Salesforce.com, Inc.
 * All rights reserved. Licensed under BSD-3-Clause; see THIRD_PARTY_LICENSES.md.
 *
 * transport.js
 * ----------------------------------------------------------------------------
 * Sends a pre-built raw ClientHello over a PLAIN TCP socket (no TLS
 * negotiation via Node's `tls` module — that would hide the exact bytes we
 * need to control) and returns the first chunk of the raw response, mirroring
 * jarm.py's send_packet() (single sock.recv() call, not a full handshake).
 *
 * SAFETY: this module only ever WRITES a ClientHello and READS the server's
 * response; it never completes a handshake or sends application data. It is
 * a read-only fingerprinting probe, functionally equivalent to what any TLS
 * client's opening flight looks like on the wire.
 * ----------------------------------------------------------------------------
 */
import net from 'node:net';

/**
 * @param {string} host
 * @param {number} port
 * @param {Buffer} payload
 * @param {number} timeoutMs
 * @param {Function} [lookup] dns.lookup-compatible resolver
 * @returns {Promise<{data: Buffer|null, timedOut: boolean, error?: Error, remoteAddress?: string}>}
 */
export function sendProbe(host, port, payload, timeoutMs = 8000, lookup = undefined) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;

    const finish = (result) => {
      if (settled) return;
      settled = true;

      // 1. Remove all event listeners so active closures don't hold references in memory
      socket.removeAllListeners();

      // 2. Disable socket timer
      socket.setTimeout(0);

      // 3. Destroy socket and unref from the Node.js event loop
      socket.destroy();
      if (typeof socket.unref === 'function') {
        socket.unref();
      }

      resolve(result);
    };

    socket.setTimeout(timeoutMs);

    socket.once('timeout', () => finish({ data: null, timedOut: true }));
    socket.once('error', (err) => finish({ data: null, timedOut: false, error: err }));

    // `lookup` (v2.16.1): the redirect guard's resolver for public targets,
    // so a rebinding DNS answer can't aim these handshakes inside.
    socket.connect({ port, host, ...(lookup ? { lookup } : {}) }, () => {
      socket.write(payload);
    });

    socket.once('data', (chunk) => {
      finish({ data: chunk, timedOut: false, remoteAddress: socket.remoteAddress });
    });

    socket.once('close', () => finish({ data: null, timedOut: false }));
  });
}