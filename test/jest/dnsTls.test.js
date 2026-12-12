import { beforeAll, afterAll } from '@jest/globals';
import tls from 'node:tls';
import net from 'node:net';
import fs from 'node:fs';
import { analyzeDns } from '../../src/intel/dns.js';
import { inspectCertificate } from '../../src/intel/tlsCert.js';

const err = (code) => Object.assign(new Error(code), { code });

/** zone: { name: { CNAME: 'x', A: [...], AAAA: [...] } }, errors: { 'name TYPE': 'CODE' } */
function resolver(zone, errors = {}) {
  const calls = [];
  const q = (type) => async (name) => {
    calls.push(`${name} ${type}`);
    if (errors[`${name} ${type}`]) throw err(errors[`${name} ${type}`]);
    const e = zone[name];
    if (!e) throw err('ENOTFOUND');
    if (type === 'CNAME') return e.CNAME ? [e.CNAME] : Promise.reject(err('ENODATA'));
    if (!e[type]) throw err('ENODATA');
    return e[type];
  };
  return { calls, resolveCname: q('CNAME'), resolve4: q('A'), resolve6: q('AAAA') };
}
const opts = (r) => ({ includeDynamicIpRanges: false, resolver: r });

describe('dns - CNAME chain and addresses', () => {
  test('walks a multi-hop chain and matches every hop', async () => {
    const r = resolver({
      'www.example.com': { CNAME: 'www.example.com.edgekey.net' },
      'www.example.com.edgekey.net': { CNAME: 'e1.a.akamaiedge.net' },
      'e1.a.akamaiedge.net': { A: ['23.45.67.89'], AAAA: ['2600:1400::1'] }
    });
    const d = await analyzeDns('www.example.com', opts(r));
    expect(d.cnameChain).toEqual(['www.example.com.edgekey.net', 'e1.a.akamaiedge.net']);
    expect(d.cnameProviderMatches).toEqual(['Akamai']);
    expect(d.resolvedIps).toEqual(['23.45.67.89', '2600:1400::1']);
    expect(d.error).toBeUndefined();
  });

  test('CNAME loops stop', async () => {
    const r = resolver({ 'a.example': { CNAME: 'b.example' }, 'b.example': { CNAME: 'a.example', A: ['192.0.2.1'] } });
    const d = await analyzeDns('a.example', opts(r));
    expect(d.cnameChain).toEqual(['b.example', 'a.example']);
  });

  test('chains longer than 10 hops are cut off', async () => {
    const zone = {};
    for (let i = 0; i < 15; i++) zone[`h${i}.example`] = { CNAME: `h${i + 1}.example`, A: ['192.0.2.1'] };
    const d = await analyzeDns('h0.example', opts(resolver(zone)));
    expect(d.cnameChain).toHaveLength(10);
  });

  test('REGRESSION: a FAILED CNAME lookup is reported as an error, not as "no CNAME"', async () => {
    const r = resolver({ 'example.com': { A: ['192.0.2.1'] } }, { 'example.com CNAME': 'ETIMEOUT' });
    const d = await analyzeDns('example.com', opts(r));
    expect(d.cnameChain).toEqual([]);
    expect(d.cnameError).toMatch(/ETIMEOUT/);
    const absent = await analyzeDns('example.com', opts(resolver({ 'example.com': { A: ['192.0.2.1'] } })));
    expect(absent.cnameError).toBeUndefined();
  });

  test('IPv6-only hosts resolve (no false DNS error)', async () => {
    const d = await analyzeDns('v6.example', opts(resolver({ 'v6.example': { AAAA: ['2606:4700::6810:1'] } })));
    expect(d.resolvedIps).toEqual(['2606:4700::6810:1']);
    expect(d.ipProviderMatches).toEqual(['Cloudflare']);
    expect(d.error).toBeUndefined();
  });

  test('no addresses at all -> error with the reason', async () => {
    const d = await analyzeDns('gone.example', opts(resolver({})));
    expect(d.error).toMatch(/Could not resolve gone\.example \(ENOTFOUND\)/);
  });

  test('IPv4 and IPv6 literals skip DNS entirely', async () => {
    const r = resolver({});
    expect((await analyzeDns('104.16.0.1', opts(r))).ipProviderMatches).toEqual(['Cloudflare']);
    expect((await analyzeDns('2a04:4e42::1', opts(r))).ipProviderMatches).toEqual(['Fastly']);
    expect(r.calls).toEqual([]);
  });
});

describe('tlsCert - against a real local TLS server', () => {
  const key = fs.readFileSync(new URL('../fixtures/tls/test-key.pem', import.meta.url));
  const cert = fs.readFileSync(new URL('../fixtures/tls/test-cert.pem', import.meta.url));
  let server;
  let port;
  beforeAll(async () => {
    server = tls.createServer({ key, cert }, (s) => s.end());
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    port = server.address().port;
  });
  afterAll(() => new Promise((r) => server.close(r)));

  test('reads issuer, subject, SANs and protocol; classifies the issuer', async () => {
    const r = await inspectCertificate('127.0.0.1', port, 3000);
    expect(r.issuer).toMatch(/O=Cloudflare, Inc\./);
    // v2.18.0 (external review D-03): this local certificate is self-signed,
    // so the "Cloudflare" issuer name is not trusted and not counted.
    expect(r.trusted).toBe(false);
    expect(r.providerMatches).toEqual([]);
    expect(r.weakProviderMatches).toEqual(['Cloudflare (certificate not trusted)']);
    expect(r.subjectAltNames.join(' ')).toMatch(/waf-test\.invalid/);
    expect(r.protocol).toMatch(/^TLSv1\.[23]$/);
    expect(r.error).toBeUndefined();
  });

  test('a port that is not TLS gives an error, not a false "no match"', async () => {
    const plain = net.createServer((s) => s.end('HTTP/1.1 400 Bad Request\r\n\r\n'));
    await new Promise((r) => plain.listen(0, '127.0.0.1', r));
    try {
      const r = await inspectCertificate('127.0.0.1', plain.address().port, 3000);
      expect(r.error).toBeTruthy();
      expect(r.providerMatches).toEqual([]);
    } finally {
      plain.close();
    }
  });

  test('a closed port errors quickly', async () => {
    const t = Date.now();
    const r = await inspectCertificate('127.0.0.1', 1, 3000);
    expect(r.error).toBeTruthy();
    expect(Date.now() - t).toBeLessThan(3000);
  });
});

import { buildEvidence } from '../../src/explain.js';
describe('explain - a failed CNAME lookup is "failed", not "not applicable"', () => {
  test('evidence state', () => {
    const items = buildEvidence({
      networkChecked: true,
      dns: { cnameChain: [], resolvedIps: ['192.0.2.1'], cnameProviderMatches: [], ipProviderMatches: [], cnameError: 'CNAME lookup for example.com failed (ETIMEOUT)' },
      dnsFailed: false,
      tlsCert: { issuer: 'O=X', providerMatches: [] },
      tlsFailed: false,
      http: { wafs: [] },
      signals: { cnameMatch: false, cnameApplicable: true, tlsCertMatch: false, ipRangeMatch: false, httpMatchStrength: 'none' },
      breakdown: { cname: 0, tlsCert: 0, ipRange: 0, http: 0, behaviour: 0 },
      asnEnabled: false
    });
    expect(items.find((i) => i.category === 'cname')).toMatchObject({ state: 'failed', detail: expect.stringMatching(/ETIMEOUT/) });
  });
});
