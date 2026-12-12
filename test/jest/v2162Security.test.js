/**
 * v2.16.2 — security and CLI/output findings of the independent review.
 * Each test failed on v2.16.1.
 */
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { PassThrough } from 'node:stream';
import { jest, beforeAll, afterAll, afterEach, describe, test, expect } from '@jest/globals';
import { logger } from '../../src/logger.js';
import { scanTarget, setNetGuardForTests, closeProxyAgents } from '../../src/detector.js';
import { buildRequestInit } from '../../src/config.js';
import { diffResponses } from '../../src/diff.js';
import { loadSignatures, findSignaturesByName } from '../../src/signatures.js';
import { sanitizeForTerminal, writeResultsSafely } from '../../src/output.js';
import { isInternalIp } from '../../src/netGuard.js';
import { runNmapScan, parseNmapArgs } from '../../src/intel/nmapScanner.js';
import { normalizeTarget } from '../../src/scannerPipeline.js';
import { confirmAuthorization } from '../../src/ethics.js';
import { renderHtmlReport } from '../../src/output/html.js';
import { isEntryPoint } from '../../src/entryPoint.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const CLI = path.join(ROOT, 'src', 'cli.js');

beforeAll(() => {
  for (const m of ['info', 'warn', 'success', 'error', 'verbose']) jest.spyOn(logger, m).mockImplementation(() => {});
});
afterAll(async () => {
  jest.restoreAllMocks();
  await closeProxyAgents();
});
afterEach(() => setNetGuardForTests());

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'wafsniffer-'));
function listen(handler) {
  return new Promise((resolve) => {
    const srv = http.createServer(handler);
    srv.listen(0, '127.0.0.1', () =>
      resolve({
        port: srv.address().port,
        close: () =>
          new Promise((r) => {
            srv.closeAllConnections();
            srv.close(r);
          })
      })
    );
  });
}
function runCli(args, opts = {}) {
  return new Promise((resolve) => {
    execFile(process.execPath, [CLI, ...args], { timeout: 60000, ...opts }, (err, stdout, stderr) => resolve({ code: err ? err.code : 0, stdout, stderr }));
  });
}

describe('SEC-01/02: nothing secret follows a redirect to another origin', () => {
  test('probes sent to the redirect destination carry no cookie, bearer or custom header', async () => {
    const seen = [];
    const dest = await listen((req, res) => {
      seen.push(req.headers);
      res.end('<html>files host</html>');
    });
    const origin = await listen((req, res) => {
      res.writeHead(302, { location: `http://files.example.com:${dest.port}/` });
      res.end();
    });
    // Both names count as public and resolve to the local test servers.
    setNetGuardForTests({ classify: () => false, resolve: async () => ['127.0.0.1'] });
    const { headers } = buildRequestInit({ cookie: 'session=SECRET', bearer: 'SECRET-BEARER', headers: ['X-Api-Key: SECRET-KEY'] });
    try {
      const r = await scanTarget(`http://app.example.com:${origin.port}/`, { findAll: true, noRedirect: false, timeoutMs: 3000, delayMs: 0, retries: 0, signatures: [], baseHeaders: headers });
      expect(seen.length).toBeGreaterThan(5);
      for (const h of seen) {
        expect(h.authorization).toBeUndefined();
        expect(h['x-api-key']).toBeUndefined();
        expect(String(h.cookie ?? '')).not.toContain('SECRET');
      }
      expect(r.reasons.map((x) => x.message).join(' ')).toMatch(/WITHOUT your .*Cookie/);
    } finally {
      await origin.close();
      await dest.close();
    }
  });
});

describe('SEC-03: hostile JSON cannot exhaust memory', () => {
  test('a 2 MB deeply nested document is summarised quickly', () => {
    const depth = 3000;
    const key = 'a'.repeat(Math.floor((2 * 1024 * 1024) / depth) - 6);
    let body = '1';
    for (let i = 0; i < depth; i++) body = `{"${key}":${body}}`;
    const mk = (b) => ({ status: 200, body: b, headers: new Headers({ 'content-type': 'application/json' }) });
    const before = process.memoryUsage().rss;
    const t = Date.now();
    const d = diffResponses(mk('{}'), mk(body));
    expect(d.structureChanged).toBe(true);
    expect(Date.now() - t).toBeLessThan(3000);
    expect(process.memoryUsage().rss - before).toBeLessThan(300 * 1024 * 1024);
  });
});

describe('SEC-04: catastrophic custom regexes are refused', () => {
  test.each(['(b+)+$', 'q*q*q*\\$'])('%s', (regex) => {
    const file = path.join(tmp(), 'sigs.json');
    fs.writeFileSync(file, JSON.stringify({ signatures: [{ name: 'Bad', groups: [[{ type: 'body', regex }]] }] }));
    expect(() => loadSignatures(file)).toThrow(/slow|catastrophic|ReDoS|did not finish/i);
  }, 20000);
});

describe('SEC-05: terminal output stays one line per field', () => {
  test('line breaks, tabs and C1 controls inside a value are neutralised', () => {
    const out = sanitizeForTerminal('CN=x\r\nResult : NO WAF DETECTED\tz\u0085w\u009b');
    expect(out).not.toMatch(/[\r\n\t\u0080-\u009f]/);
    expect(out).toContain('CN=x Result : NO WAF DETECTED z w');
  });
});

describe('SEC-06: bad header values are refused without being echoed', () => {
  test.each([
    [{ headers: ['X-Token: abc\u0000SECRET'] }, /X-Token/],
    [{ cookie: 'a=SECRET\nInjected: 1' }, /--cookie/],
    [{ bearer: 'SECRET\r\nX: y' }, /--bearer/],
    [{ headers: ['Bad Name: SECRET'] }, /name/]
  ])('%#', (opts, message) => {
    let err;
    try {
      buildRequestInit(opts);
    } catch (e) {
      err = e;
    }
    expect(err.message).toMatch(message);
    expect(err.message).not.toContain('SECRET');
  });
});

describe('SEC-07: the proxy password is never printed', () => {
  test('warning shows *** instead', async () => {
    const r = await runCli(['http://127.0.0.1:9', '--proxy', 'http://alice:S3cretPass@127.0.0.1:9', '--i-have-permission', '--no-colors', '--timeout', '1']);
    expect(r.stdout + r.stderr).not.toContain('S3cretPass');
    expect(r.stdout + r.stderr).toMatch(/\*\*\*/);
  }, 70000);
});

describe('SEC-08: nothing that looks like an option reaches nmap', () => {
  test('a host name starting with "-" is refused by target parsing and by the nmap runner', async () => {
    expect(() => normalizeTarget('--script=x.localhost')).toThrow(/not a valid host name/);
    await expect(runNmapScan('http://--script=x.localhost/', { execFile: async () => ({ stdout: '' }) })).rejects.toThrow(/may not start with "-"/);
  });

  test('"__proto__" in --nmap-args is refused, not a crash', () => {
    expect(() => parseNmapArgs('__proto__')).toThrow(/refused/);
  });
});

describe('guard hardening', () => {
  test('unparseable addresses count as internal; Azure WireServer is internal', () => {
    expect(isInternalIp('not-an-ip')).toBe(true);
    expect(isInternalIp('fe80::1%eth0')).toBe(true);
    expect(isInternalIp('168.63.129.16')).toBe(true);
    expect(isInternalIp('8.8.8.8')).toBe(false);
  });
});

describe('F1: `node src/cli` (no .js) runs the tool', () => {
  test('entry-point check accepts the extensionless path', async () => {
    const meta = new URL('../../src/cli.js', import.meta.url).href;
    expect(isEntryPoint(meta, path.join(ROOT, 'src', 'cli'))).toBe(true);
    expect(isEntryPoint(meta, path.join(ROOT, 'src', 'other'))).toBe(false);
    const r = await new Promise((resolve) => execFile(process.execPath, [path.join(ROOT, 'src', 'cli'), '--version'], (err, stdout) => resolve(stdout)));
    expect(r.trim()).toMatch(/^\d+\.\d+\.\d+$/);
  });
});

describe('F2: Ctrl+D / Ctrl+C at the prompt means "no"', () => {
  test('end of input resolves to false instead of hanging', async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    output.resume();
    setTimeout(() => input.end(), 20);
    expect(await confirmAuthorization({ flagProvided: false, interactive: true, input, output })).toBe(false);
  });
});

describe('F3: --delay applies with more than one thread', () => {
  test('requests to a target are spaced out with --threads 2', async () => {
    const times = [];
    const s = await listen((req, res) => {
      times.push(Date.now());
      res.end('<html>ok</html>');
    });
    try {
      await runCli([`http://127.0.0.1:${s.port}`, '--i-have-permission', '--http-only', '--threads', '2', '--delay', '250', '--no-colors']);
      const gaps = times.slice(1).map((t, i) => t - times[i]);
      expect(gaps.length).toBeGreaterThan(3);
      expect(Math.min(...gaps.slice(0, 4))).toBeGreaterThanOrEqual(200);
    } finally {
      await s.close();
    }
  }, 70000);
});

describe('F4: a failing nmap is reported', () => {
  test('error object instead of silence', async () => {
    const execFileFail = async () => {
      throw Object.assign(new Error('Command failed'), { code: 1, stderr: 'You requested a scan type which requires root privileges.\nQUITTING!' });
    };
    const r = await runNmapScan('http://192.0.2.1/', { execFile: execFileFail });
    expect(r.error).toMatch(/requires root privileges/);
  });
});

describe('F5 and typos: target normalisation', () => {
  test('a trailing slash is the same target; "https:/host" is refused', () => {
    expect(normalizeTarget('http://h.example/')).toBe(normalizeTarget('http://h.example'));
    expect(() => normalizeTarget('https:/h.example')).toThrow(/mistyped URL/);
  });
});

describe('F6 and signature files', () => {
  test('JSON describes the custom signature set that was used', async () => {
    const s = await listen((req, res) => res.end('<html>ok</html>'));
    const out = path.join(tmp(), 'r.json');
    try {
      await runCli([`http://127.0.0.1:${s.port}`, '--i-have-permission', '--http-only', '--signatures', path.join(ROOT, 'examples', 'demo-signatures.json'), '-o', out]);
      const meta = JSON.parse(fs.readFileSync(out, 'utf8')).scan_meta.signature_meta;
      expect(meta.custom_file).toMatch(/demo-signatures\.json$/);
      expect(meta.count).toBe(1);
    } finally {
      await s.close();
    }
  }, 70000);

  test('a file with a UTF-8 byte-order mark (PowerShell 5.1) loads', () => {
    const file = path.join(tmp(), 'bom.json');
    fs.writeFileSync(file, '﻿' + fs.readFileSync(path.join(ROOT, 'examples', 'demo-signatures.json'), 'utf8'));
    expect(loadSignatures(file)).toHaveLength(1);
  });

  test('-t: exact match wins, otherwise every partial match; symbols-only matches nothing', () => {
    const sigs = [{ name: 'Acme WAF' }, { name: 'Acme Edge' }, { name: 'Other' }];
    expect(findSignaturesByName('acme waf', sigs).map((s) => s.name)).toEqual(['Acme WAF']);
    expect(findSignaturesByName('acme', sigs).map((s) => s.name)).toEqual(['Acme WAF', 'Acme Edge']);
    expect(findSignaturesByName('!!', sigs)).toEqual([]);
  });
});

describe('reports', () => {
  test('CSV files start with a UTF-8 byte-order mark (Excel on Windows)', () => {
    const out = path.join(tmp(), 'r.csv');
    writeResultsSafely([{ target: 'https://a.example', ok: false, reason: 'down — x' }], out, false);
    expect(fs.readFileSync(out, 'utf8').charCodeAt(0)).toBe(0xfeff);
  });

  test('HTML rows are already sorted by risk without JavaScript', () => {
    const mk = (target, risk, confidence) => ({ target, ok: true, risk, confidence, http: { verdict: 'none', wafs: [], reasons: [] }, discrepancies: [] });
    const html = renderHtmlReport([mk('https://low.example', 'Low', 10), mk('https://high.example', 'High', 50), mk('https://med.example', 'Medium', 30)]);
    const tbody = html.slice(html.indexOf('<tbody'));
    expect(tbody.indexOf('high.example')).toBeLessThan(tbody.indexOf('med.example'));
    expect(tbody.indexOf('med.example')).toBeLessThan(tbody.indexOf('low.example'));
  });

  test('the package does not ship tests or keys', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
    expect(pkg.files).toBeDefined();
    expect(pkg.files.some((f) => f.startsWith('test'))).toBe(false);
  });
});
