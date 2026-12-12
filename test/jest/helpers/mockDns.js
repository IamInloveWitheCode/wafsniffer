/**
 * Simulated DNS for deterministic tests (no network).
 *
 * zone = {
 *   'example.com': { MX: [{ exchange, priority }], A: [...], AAAA: [...], TXT: ['v=spf1 ...'] },
 *   ...
 * }
 * errors = { 'example.com MX': 'ETIMEOUT' }   force a specific error code
 * A name not in the zone -> ENOTFOUND (NXDOMAIN); a missing record type -> ENODATA.
 * Every call is recorded in `calls`.
 */
export function mockResolver(zone, errors = {}) {
  const calls = [];
  const fail = (code) => {
    const e = new Error(code);
    e.code = code;
    return Promise.reject(e);
  };
  const lookup = (type) => (name) => {
    const n = String(name).toLowerCase().replace(/\.$/, '');
    calls.push(`${n} ${type}`);
    if (errors[`${n} ${type}`]) return fail(errors[`${n} ${type}`]);
    const entry = zone[n];
    if (!entry) return fail('ENOTFOUND');
    if (!entry[type]) return fail('ENODATA');
    if (type === 'TXT') return Promise.resolve(entry.TXT.map((t) => (Array.isArray(t) ? t : [t])));
    return Promise.resolve(entry[type]);
  };
  return {
    calls,
    resolveMx: lookup('MX'),
    resolve4: lookup('A'),
    resolve6: lookup('AAAA'),
    resolveTxt: lookup('TXT')
  };
}
