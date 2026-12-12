/**
 * jarmIntel.js
 * ----------------------------------------------------------------------------
 * Thin orchestration layer over the raw fingerprint module: runs JARM (with
 * JA3S as an automatic fallback if JARM times out / gets no response), and
 * cross-references the result against the honest reference database.
 * ----------------------------------------------------------------------------
 */
import { jarmScan } from './fingerprint/jarm.js';
import { ja3sScan } from './fingerprint/ja3s.js';
import { lookupJarm } from './jarmReferenceDatabase.js';

/**
 * @param {string} host
 * @param {number} [port=443]
 * @param {object} [opts]
 * @param {number} [opts.timeoutMs=8000]
 * @param {number} [opts.delayMs=0]
 * @returns {Promise<{
 *   method: 'jarm'|'ja3s'|'none',
 *   jarm: string|null,
 *   ja3s: string|null,
 *   referenceMatch: object|null,
 *   timedOut: boolean
 * }>}
 */
export async function runTlsFingerprint(host, port = 443, opts = {}) {
  const { timeoutMs = 8000, delayMs = 0, lookup } = opts;

  const jarmResult = await jarmScan(host, port, { timeoutMs, delayMs, lookup });

  if (!jarmResult.timedOut && jarmResult.fingerprint !== '0'.repeat(62)) {
    return {
      method: 'jarm',
      jarm: jarmResult.fingerprint,
      ja3s: null,
      referenceMatch: lookupJarm(jarmResult.fingerprint),
      timedOut: false
    };
  }

  // JARM timed out or got no usable response at all — fall back to the
  // lighter single-handshake JA3S probe, which is more tolerant of flaky
  // or heavily rate-limited targets.
  const ja3sResult = await ja3sScan(host, port, { timeoutMs, lookup });
  return {
    method: ja3sResult.fingerprint ? 'ja3s' : 'none',
    jarm: null,
    ja3s: ja3sResult.fingerprint,
    referenceMatch: null, // reference DB is JARM-only (JA3S values differ)
    timedOut: jarmResult.timedOut && ja3sResult.timedOut
  };
}
