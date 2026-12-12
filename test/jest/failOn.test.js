import { beforeAll, afterAll } from '@jest/globals';
import http from 'node:http';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { parseFailOn, targetsAtOrAbove, exitCodeFor } from '../../src/cli.js';

const CLI = fileURLToPath(new URL('../../src/cli.js', import.meta.url));

describe('--fail-on helpers', () => {
  test('parseFailOn accepts any case, rejects junk', () => {
    expect(parseFailOn('HIGH')).toBe('High');
    expect(parseFailOn(' critical ')).toBe('Critical');
    expect(parseFailOn('severe')).toBeNull();
    expect(parseFailOn('')).toBeNull();
  });

  test('targetsAtOrAbove: threshold is inclusive; failed scans never count', () => {
    const rs = [
      { target: 'a', ok: true, risk: 'Low' },
      { target: 'b', ok: true, risk: 'Medium' },
      { target: 'c', ok: true, risk: 'Critical' },
      { target: 'd', ok: false, reason: 'timeout' }
    ];
    expect(targetsAtOrAbove(rs, 'Medium').map((r) => r.target)).toEqual(['b', 'c']);
    expect(targetsAtOrAbove(rs, 'High').map((r) => r.target)).toEqual(['c']);
    expect(targetsAtOrAbove(rs, 'Low').map((r) => r.target)).toEqual(['a', 'b', 'c']);
  });

  test('exit codes: 0 clean, 2 breach, 1 tool problem (wins over a breach)', () => {
    expect(exitCodeFor({ wroteOk: true, allFailed: false, breached: false })).toBe(0);
    expect(exitCodeFor({ wroteOk: true, allFailed: false, breached: true })).toBe(2);
    expect(exitCodeFor({ wroteOk: false, allFailed: false, breached: true })).toBe(1);
    expect(exitCodeFor({ wroteOk: true, allFailed: true, breached: false })).toBe(1);
  });
});

describe('--fail-on through the real CLI', () => {
  let server;
  let url;
  beforeAll(async () => {
    // Claims Cloudflare in its headers, but 127.0.0.1 is no Cloudflare edge:
    // the correlation engine reports POTENTIAL_ORIGIN_EXPOSURE -> risk Medium
    // (v2.16.0: no longer Critical, since nothing verifies the origin).
    server = http.createServer((req, res) => {
      // v2.18.2: Cloudflare's CDN headers alone are "CDN/edge"; the challenge
      // header names Cloudflare's WAF.
      res.writeHead(200, { 'content-type': 'text/html', server: 'cloudflare', 'cf-ray': '8a1b2c3d4e5f6789-SJC', 'cf-mitigated': 'challenge' });
      res.end('<html>ok</html>');
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    url = `http://127.0.0.1:${server.address().port}`;
  });
  afterAll(() => new Promise((r) => server.close(r)));

  const run = (...args) =>
    new Promise((resolve) => {
      execFile(process.execPath, [CLI, url, '--i-have-permission', '--no-colors', '--timeout', '5', ...args], { timeout: 60000 }, (err, stdout, stderr) =>
        resolve({ code: err ? err.code : 0, out: stdout + stderr })
      );
    });

  test('without --fail-on: exit 0 even with a medium finding', async () => {
    expect((await run()).code).toBe(0);
  }, 70000);

  test('--fail-on medium: exit 2 and the breaching target is named', async () => {
    const r = await run('--fail-on', 'medium');
    expect(r.code).toBe(2);
    expect(r.out).toMatch(/--fail-on medium: 1 target\(s\) at or above Medium risk — http:\/\/127\.0\.0\.1:\d+ \(Medium\)/);
  }, 70000);

  test('--fail-on high: an unverified origin-exposure hint alone does not fail the build', async () => {
    expect((await run('--fail-on', 'high')).code).toBe(0);
  }, 70000);

  test('--fail-on with an invalid level: exit 1 before scanning', async () => {
    const r = await run('--fail-on', 'severe');
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/--fail-on must be one of: medium, high, critical/);
    expect(r.out).not.toMatch(/Scanning/);
  }, 70000);

  test('an unreachable target is exit 1 (tool problem), not 0 or 2', async () => {
    const r = await new Promise((resolve) => {
      execFile(process.execPath, [CLI, 'http://127.0.0.1:1', '--i-have-permission', '--no-colors', '--timeout', '2', '--fail-on', 'medium'], { timeout: 60000 }, (err) =>
        resolve(err ? err.code : 0)
      );
    });
    expect(r).toBe(1);
  }, 70000);
});
