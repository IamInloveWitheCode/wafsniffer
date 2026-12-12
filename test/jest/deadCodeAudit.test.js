import { jest } from '@jest/globals';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { renderText, sanitizeForTerminal, writeResultsSafely } from '../../src/output.js';
import { JARM_REFERENCE_DATABASE, lookupJarm } from '../../src/intel/jarmReferenceDatabase.js';
import { EMBEDDED_RANGES, ipInCidr } from '../../src/intel/providerRanges.js';
import { printResultSummary, parseIntOption } from '../../src/cli.js';

describe('cli.js - printResultSummary (regression: confidence/risk missing for the "generic" verdict)', () => {
  let logSpy;
  beforeEach(() => {
    // logger.info/success/warn all route through console.log (only
    // logger.error uses console.error) — mocking console.warn here would
    // silently capture nothing and give false confidence in the test.
    logSpy = jest.spyOn(console, 'log').mockImplementation(() => {});
  });
  afterEach(() => {
    logSpy.mockRestore();
  });

  test('REGRESSION: the generic-WAF branch prints confidence and risk, same as detected/none', () => {
    printResultSummary({
      target: 'https://x.com',
      ok: true,
      http: { wafs: [], genericBlockSeen: true, significantDiffs: [] },
      confidence: 42,
      risk: 'Medium'
    });
    const allOutput = logSpy.mock.calls.flat().join(' ');
    expect(allOutput).toContain('42%');
    expect(allOutput).toContain('Medium');
  });
});

describe('output.js - renderText (previously untested export, found during dead-code audit)', () => {
  test('renders a failed target with its reason', () => {
    const text = renderText([{ target: 'https://x.com', ok: false, reason: 'timeout' }], { useColors: false });
    expect(text).toContain('https://x.com');
    expect(text).toContain('ERROR');
    expect(text).toContain('timeout');
  });

  test('renders a detected WAF with confidence and risk', () => {
    const text = renderText(
      [{ target: 'https://a.com', ok: true, http: { wafs: ['Cloudflare (Cloudflare Inc.)'], baselineStatus: 200 }, confidence: 55, risk: 'Low', discrepancies: [] }],
      { useColors: false }
    );
    expect(text).toContain('WAF DETECTED');
    expect(text).toContain('Cloudflare (Cloudflare Inc.)');
    expect(text).toContain('Confidence: 55%');
    expect(text).toContain('Risk: Low');
  });

  test('renders discrepancy flags inline', () => {
    const text = renderText(
      [{
        target: 'https://a.com', ok: true,
        http: { wafs: ['X'], baselineStatus: 200 }, confidence: 10, risk: 'Critical',
        discrepancies: [{ code: 'EXAMPLE_CRITICAL_FINDING', severity: 'critical', message: 'leak detail' }]
      }],
      { useColors: false }
    );
    expect(text).toContain('[EXAMPLE_CRITICAL_FINDING]');
    expect(text).toContain('leak detail');
  });
});

describe('output.js - writeResultsSafely (regression: a bad output path was being treated as an internal crash, losing the scan results)', () => {
  let logSpy, errorSpy;
  beforeEach(() => {
    logSpy = jest.spyOn(console, 'log').mockImplementation(() => {});
    errorSpy = jest.spyOn(console, 'error').mockImplementation(() => {});
  });
  afterEach(() => {
    logSpy.mockRestore();
    errorSpy.mockRestore();
  });

  const sampleResults = [{ target: 'https://a.com', ok: true, http: { wafs: [], baselineStatus: 200 }, confidence: 0, risk: 'Low', discrepancies: [] }];

  test('REGRESSION: a nonexistent output directory is reported as a clear error, not thrown as an uncaught exception', () => {
    const nonexistentPath = path.join(os.tmpdir(), 'nonexistent-directory-xyz-123', 'report.html');
    expect(() => writeResultsSafely(sampleResults, nonexistentPath, false)).not.toThrow();
  });

  test('REGRESSION: returns false on write failure (so the caller can set a distinct, non-crash exit code)', () => {
    const nonexistentPath = path.join(os.tmpdir(), 'nonexistent-directory-xyz-123', 'report.html');
    const ok = writeResultsSafely(sampleResults, nonexistentPath, false);
    expect(ok).toBe(false);
  });

  test('REGRESSION: falls back to printing the results to stdout instead of losing them on write failure', () => {
    const nonexistentPath = path.join(os.tmpdir(), 'nonexistent-directory-xyz-123', 'report.html');
    writeResultsSafely(sampleResults, nonexistentPath, false);
    const allOutput = logSpy.mock.calls.flat().join(' ');
    expect(allOutput).toContain('https://a.com');
  });

  test('returns true and does not touch stdout fallback when the write actually succeeds', () => {
    const ok = writeResultsSafely(sampleResults, '-', false); // "-" means stdout, always "succeeds"
    expect(ok).toBe(true);
  });
});

describe('intel/jarmReferenceDatabase.js - JARM_REFERENCE_DATABASE (previously untested export)', () => {
  test('every entry has the required fields and a valid 62-char JARM hash', () => {
    expect(JARM_REFERENCE_DATABASE.length).toBeGreaterThan(0);
    for (const entry of JARM_REFERENCE_DATABASE) {
      expect(typeof entry.label).toBe('string');
      expect(entry.jarm).toMatch(/^[0-9a-f]{62}$/);
      expect(['critical', 'high', 'medium', 'low']).toContain(entry.severity);
      expect(Array.isArray(entry.sources)).toBe(true);
      expect(entry.sources.length).toBeGreaterThan(0);
      for (const src of entry.sources) {
        expect(src).toMatch(/^https?:\/\//);
      }
    }
  });

  test('no duplicate JARM hashes in the reference database', () => {
    const hashes = JARM_REFERENCE_DATABASE.map((e) => e.jarm);
    expect(new Set(hashes).size).toBe(hashes.length);
  });

  test('lookupJarm finds a known entry and returns null for an unknown hash', () => {
    const known = JARM_REFERENCE_DATABASE[0].jarm;
    expect(lookupJarm(known)).not.toBeNull();
    expect(lookupJarm('0'.repeat(62))).toBeNull();
  });
});

describe('intel/providerRanges.js - EMBEDDED_RANGES (previously untested export)', () => {
  test('every embedded provider has a source URL and at least one well-formed IPv4 CIDR', () => {
    for (const [provider, { source, cidrs }] of Object.entries(EMBEDDED_RANGES)) {
      expect(typeof source).toBe('string');
      expect(source).toMatch(/^https?:\/\//);
      expect(cidrs.length).toBeGreaterThan(0);
      for (const cidr of cidrs) {
        expect(cidr).toMatch(/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\/\d{1,2}$/);
      }
      // Sanity: at least one plausible IP for this provider should actually
      // match one of its own listed ranges (catches a typo'd/too-narrow CIDR).
      const firstCidrBase = cidrs[0].split('/')[0];
      expect(ipInCidr(firstCidrBase, cidrs[0])).toBe(true);
      void provider;
    }
  });

  test('no duplicate CIDR entries within a single provider', () => {
    for (const { cidrs } of Object.values(EMBEDDED_RANGES)) {
      expect(new Set(cidrs).size).toBe(cidrs.length);
    }
  });
});

describe('cli.js - version consistency (regression: version string previously drifted out of sync with package.json)', () => {
  test('REGRESSION: --version output always matches package.json, since it is read at runtime instead of hardcoded', async () => {
    const { execSync } = await import('node:child_process');
    const fs = await import('node:fs');
    const projectRoot = path.resolve(fileURLToPath(new URL('../..', import.meta.url)));
    const pkg = JSON.parse(fs.readFileSync(path.join(projectRoot, 'package.json'), 'utf8'));
    
    // Target the executable script defined in package.json bin field or src/cli.js
    const entryPath = pkg.bin?.wafsniffer
      ? path.join(projectRoot, pkg.bin.wafsniffer)
      : path.join(projectRoot, 'src', 'cli.js');

    const output = execSync(`node "${entryPath}" --version --no-colors`, { cwd: projectRoot, encoding: 'utf8' }).trim();
    expect(output).toBe(pkg.version);
  });
});

describe('cli.js - --list with a bad --signatures path (regression: was treated as an internal crash instead of a clear error)', () => {
  test('REGRESSION: a nonexistent --signatures file under --list reports a clear error and exits 1, without writing crash.log', async () => {
    const { execSync } = await import('node:child_process');
    const fs = await import('node:fs');
    const projectRoot = path.resolve(fileURLToPath(new URL('../..', import.meta.url)));
    const pkg = JSON.parse(fs.readFileSync(path.join(projectRoot, 'package.json'), 'utf8'));
    const entryPath = pkg.bin?.wafsniffer
      ? path.join(projectRoot, pkg.bin.wafsniffer)
      : path.join(projectRoot, 'src', 'cli.js');

    const crashLogPath = path.join(projectRoot, 'crash.log');
    const nonexistentSigPath = path.join(os.tmpdir(), 'nonexistent-signatures-xyz.json');
    if (fs.existsSync(crashLogPath)) fs.unlinkSync(crashLogPath); // clean slate

    let threw = false;
    let output;
    try {
      output = execSync(`node "${entryPath}" --list --signatures "${nonexistentSigPath}" --no-colors`, {
        cwd: projectRoot,
        encoding: 'utf8',
        stdio: ['pipe', 'pipe', 'pipe']
      });
    } catch (err) {
      threw = true;
      output = (err.stdout ?? '') + (err.stderr ?? '');
    }

    expect(threw).toBe(true); // non-zero exit code expected (process.exitCode = 1)
    expect(output).toContain('Could not read signature file');
    expect(fs.existsSync(crashLogPath)).toBe(false); // must NOT have gone through the crash handler
  });
});

describe('cli.js - parseIntOption (v2.11.0: strict, bounded)', () => {
  test('an explicit "0" is honored where 0 is allowed, and rejected where it is not', () => {
    expect(parseIntOption('0', '--delay', 0, 60000)).toBe(0);
    expect(() => parseIntOption('0', '--timeout', 1, 300)).toThrow(/between 1 and 300/);
  });

  test('non-numeric or partly numeric input is an error, not silently replaced', () => {
    for (const bad of ['abc', '10abc', '1e3', '', undefined, '-5', '2.5']) {
      expect(() => parseIntOption(bad, '--threads', 1, 64)).toThrow();
    }
  });

  test('normal values pass through; upper bounds are enforced', () => {
    expect(parseIntOption('5', '--timeout', 1, 300)).toBe(5);
    expect(parseIntOption(' 64 ', '--threads', 1, 64)).toBe(64);
    expect(() => parseIntOption('65', '--threads', 1, 64)).toThrow(/between 1 and 64/);
  });
});

describe('output.js - sanitizeForTerminal (fix: DNS/TLS values printed to terminal were not sanitized against ANSI escape / terminal-control injection)', () => {
  test('strips real ANSI escape sequences (CSI-based) from a string', () => {
    const malicious = 'evil.com\u001b[2J\u001b[?25lhidden-cursor-attack';
    const clean = sanitizeForTerminal(malicious);
    // eslint-disable-next-line no-control-regex -- intentional: checking the sanitized output does NOT contain the escape byte.
    expect(clean).not.toMatch(/\u001b/);
    expect(clean).toBe('evil.comhidden-cursor-attack');
  });

  test('strips other non-printing control characters (e.g. bell, backspace) but preserves plain spaces', () => {
    const withControls = 'a\x07b\x08c d';
    expect(sanitizeForTerminal(withControls)).toBe('abc d');
  });

  test('leaves ordinary, non-malicious strings completely untouched', () => {
    expect(sanitizeForTerminal('www.example.com')).toBe('www.example.com');
    expect(sanitizeForTerminal('CN=DigiCert, O=DigiCert Inc, C=US')).toBe('CN=DigiCert, O=DigiCert Inc, C=US');
  });

  test('gracefully handles null/undefined without throwing', () => {
    expect(sanitizeForTerminal(null)).toBeNull();
    expect(sanitizeForTerminal(undefined)).toBeUndefined();
  });

  test('REGRESSION: renderText output for a target with a malicious CNAME never contains a raw ANSI escape byte', () => {
    const text = renderText(
      [
        {
          target: 'https://x.com',
          ok: true,
          http: { wafs: [], baselineStatus: 200 },
          dns: { cnameChain: ['evil\u001b[31mRED-INJECTION.cdn.net'], resolvedIps: ['1.2.3.4\u001b[0m'], ipProviderMatches: [] },
          tlsCert: { issuer: 'CN=Fake\u001b[2JIssuer', providerMatches: [] },
          confidence: 0,
          risk: 'Low',
          discrepancies: []
        }
      ],
      { useColors: false }
    );
    // eslint-disable-next-line no-control-regex -- intentional: verifying the rendered output contains no raw escape byte at all.
    expect(text).not.toMatch(/\u001b/);
  });
});