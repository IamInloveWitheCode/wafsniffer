#!/usr/bin/env node
/**
 * bench/run.js — detection benchmark.
 *
 *   npm run bench                      offline: simulated sites with known truth (safe, no network)
 *   npm run bench -- --json out.json   also write the results as JSON
 *   npm run bench -- --repeat 5        run every scenario 5x (random ones 5x their own repeat)
 *   node bench/run.js --targets my-targets.json --i-have-permission [--allow-internal] [--json out.json]
 *                                      real-world: YOUR labelled, authorized targets
 *
 * Offline mode measures the DECISION LOGIC (when does blocking count as a
 * WAF, what is just the application) and false positives on ordinary pages.
 * It cannot measure how well real vendors are recognised — only real,
 * authorized deployments can, which is what --targets is for. See
 * bench/README.md.
 */
import http from 'node:http';
import fs from 'node:fs';
import { isEntryPoint } from '../src/entryPoint.js';
import { normalizeTarget } from '../src/scannerPipeline.js';
import { scanTarget, closeProxyAgents } from '../src/detector.js';
import { runFullScan, correlateLayers } from '../src/orchestrator.js';
import { WAF_SIGNATURES } from '../src/signatures.js';
import { logger } from '../src/logger.js';
import { BEHAVIOUR_SCENARIOS, NORMAL_SITES, LOOKALIKE_SITES, BENCH_SIGNATURES, CORRELATION_CASES } from './scenarios.js';

for (const m of ['info', 'warn', 'success', 'verbose']) logger[m] = () => {};

const args = process.argv.slice(2);
const argValue = (name) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};

function serve(scenario) {
  const state = scenario.state ? scenario.state() : {};
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => {
        if (body.length < 65536) body += c;
      });
      req.on('end', () => scenario.handler(req, body, res, state));
    });
    server.listen(0, '127.0.0.1', () => resolve({ url: `http://127.0.0.1:${server.address().port}`, close: () => new Promise((r) => server.close(r)) }));
  });
}

/** Outcome against ground truth; vendor must match when one is expected. */
export function outcomeOf({ truth, expectVendor, expectEdge = false, expectVerdict = null }, result) {
  // v2.18.1 (external review O-14): "edge:<vendor>" expects a CDN/hosting
  // identification; it is right when the verdict is edge and names it.
  if (expectEdge) {
    if (!result.ok) return 'ERR';
    const named = (result.wafs ?? []).some((w) => w.toLowerCase().includes(expectVendor.toLowerCase()));
    return ['edge', 'detected'].includes(result.verdict) && named ? 'TP' : 'FN';
  }
  if (!result.ok) return 'ERR'; // a failed scan proves nothing either way
  const flagged = result.ok && ['detected', 'generic'].includes(result.verdict);
  if (truth === 'none') return flagged ? 'FP' : 'TN';
  if (!flagged) return 'FN';
  // v2.18.2 (review R-10): a WAF credited to the CDN in front of it is a
  // miss — every name given is a CDN/hosting platform, not the WAF.
  const edge = new Set(result.edge ?? []);
  if (result.verdict === 'detected' && (result.wafs ?? []).length > 0 && (result.wafs ?? []).every((w) => edge.has(w))) return 'FN';
  if (expectVerdict && result.verdict !== expectVerdict) return 'FN';
  if (expectVendor && !(result.wafs ?? []).some((w) => w.toLowerCase().includes(expectVendor.toLowerCase()))) return 'FN';
  return 'TP';
}

export function metrics(rows) {
  const c = { TP: 0, FP: 0, TN: 0, FN: 0, ERR: 0 };
  for (const r of rows) c[r.outcome]++;
  const scored = rows.length - c.ERR;
  const ratio = (a, b) => (b === 0 ? null : Math.round((a / b) * 1000) / 10);
  return {
    ...c,
    total: rows.length,
    scored,
    precision: ratio(c.TP, c.TP + c.FP),
    recall: ratio(c.TP, c.TP + c.FN),
    falsePositiveRate: ratio(c.FP, c.FP + c.TN),
    accuracy: ratio(c.TP + c.TN, scored)
  };
}

const pct = (v) => (v === null ? 'n/a' : `${v}%`);

export async function runOffline({ repeat = 1 } = {}) {
  const signatures = [...WAF_SIGNATURES, ...BENCH_SIGNATURES];
  const rows = [];
  for (const group of [
    { name: 'behaviour', list: BEHAVIOUR_SCENARIOS },
    { name: 'normal-site', list: NORMAL_SITES },
    { name: 'look-alike', list: LOOKALIKE_SITES }
  ]) {
    for (const sc of group.list) {
      // v2.18.2 (review R-10): scenarios with random behaviour run `repeat`
      // times; the row keeps the WORST outcome and how many runs were wrong,
      // so a 1-in-20 false positive shows up.
      const runs = Math.max(1, (repeat ?? 1) * (sc.repeat ?? 1));
      let worst = null;
      let bad = 0;
      for (let i = 0; i < runs; i++) {
        const srv = await serve(sc);
        try {
          const r = await scanTarget(srv.url, { findAll: false, noRedirect: false, timeoutMs: 5000, delayMs: 0, retries: 0, signatures });
          const outcome = outcomeOf(sc, r);
          if (!['TP', 'TN'].includes(outcome)) bad++;
          if (!worst || (['TP', 'TN'].includes(worst.outcome) && !['TP', 'TN'].includes(outcome))) worst = { r, outcome };
        } finally {
          await srv.close();
        }
      }
      rows.push({
        group: group.name,
        id: sc.id,
        truth: sc.expectVendor ? `waf (${sc.expectVendor})` : sc.expectVerdict ? `waf (${sc.expectVerdict})` : sc.truth,
        verdict: worst.r.ok ? worst.r.verdict : 'failed',
        wafs: worst.r.wafs ?? [],
        outcome: worst.outcome,
        runs,
        badRuns: bad,
        knownLimitation: Boolean(sc.knownLimitation),
        note: sc.note ?? ''
      });
    }
  }
  return rows;
}

/**
 * Cross-layer cases (v2.18.0): synthetic DNS/TLS/HTTP data through the
 * correlation logic; each case lists findings that must / must not appear.
 */
export function runCorrelation() {
  return CORRELATION_CASES.map((c) => {
    const out = correlateLayers({ jarmIntel: { method: 'jarm', jarm: null, referenceMatch: null }, hostname: 'x.example', ...c.layers });
    const codes = out.discrepancies.map((d) => d.code);
    const problems = [
      ...c.mustHave.filter((code) => !codes.includes(code)).map((code) => `missing ${code}`),
      ...c.mustNotHave.filter((code) => codes.includes(code)).map((code) => `unexpected ${code}`),
      ...(c.maxConfidence !== undefined && out.confidence > c.maxConfidence ? [`confidence ${out.confidence}% > ${c.maxConfidence}%`] : [])
    ];
    return { id: c.id, codes, confidence: out.confidence, pass: problems.length === 0, problems };
  });
}

function printTable(rows) {
  const w = (s, n) => String(s).padEnd(n).slice(0, n);
  console.log(`${w('group', 12)} ${w('scenario', 26)} ${w('truth', 22)} ${w('verdict', 13)} ${w('outcome', 8)} wafs`);
  for (const r of rows) {
    const flag = r.knownLimitation && r.outcome !== 'TP' && r.outcome !== 'TN' ? ' (known limitation)' : '';
    const runs = r.runs > 1 ? ` [${r.runs - r.badRuns}/${r.runs} runs right]` : '';
    console.log(`${w(r.group, 12)} ${w(r.id, 26)} ${w(r.truth, 22)} ${w(r.verdict, 13)} ${w(r.outcome, 8)} ${r.wafs.join(', ')}${runs}${flag}`);
  }
}

function printMetrics(m, label) {
  console.log(
    `\n${label}: ${m.total} cases${m.ERR ? ` (${m.ERR} could not be scanned, not scored)` : ''} — TP ${m.TP}, TN ${m.TN}, FP ${m.FP}, FN ${m.FN} | precision ${pct(m.precision)}, recall ${pct(m.recall)}, false-positive rate ${pct(m.falsePositiveRate)}, accuracy ${pct(m.accuracy)}`
  );
}

// ---- real-world mode --------------------------------------------------------

async function runTargets(file) {
  const list = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (!Array.isArray(list) || !list.every((t) => typeof t?.url === 'string' && typeof t?.expect === 'string')) {
    throw new Error(`${file} must be a JSON array of { "url": "...", "expect": "none" | "generic" | "<vendor name>" | "edge:<CDN/hosting name>" }`);
  }
  // Same target validation as the CLI (schemes, credentials in URLs...).
  const targets = list.map((t) => ({ ...t, url: normalizeTarget(t.url) }));
  const allowInternal = args.includes('--allow-internal');
  const rows = [];
  for (const t of targets) {
    process.stderr.write(`scanning ${t.url} ...\n`);
    const r = await runFullScan(t.url, { findAll: false, noRedirect: false, timeoutMs: 15000, delayMs: 500, retries: 1, allowInternal });
    const http = r.ok ? r.http : { ok: false };
    const truth = t.expect.toLowerCase() === 'none' ? 'none' : 'waf';
    const expectEdge = /^edge:/i.test(t.expect);
    const expectVendor = ['none', 'generic'].includes(t.expect.toLowerCase()) ? null : t.expect.replace(/^edge:/i, '');
    rows.push({
      group: 'target',
      id: t.url,
      truth: t.expect,
      expected: t.expect,
      verdict: r.ok ? http.verdict : 'failed',
      wafs: r.ok ? http.wafs : [],
      confidence: r.confidence ?? null,
      outcome: outcomeOf({ truth, expectVendor, expectEdge }, r.ok ? { ok: true, verdict: http.verdict, wafs: http.wafs, edge: http.edge } : { ok: false }),
      error: r.ok ? null : r.reason
    });
  }
  return rows;
}

function perVendor(rows) {
  const by = new Map();
  for (const r of rows) {
    const key = r.expected;
    if (!by.has(key)) by.set(key, []);
    by.get(key).push(r);
  }
  console.log('\nPer expected label:');
  for (const [label, list] of by) {
    const m = metrics(list);
    console.log(`  ${label.padEnd(28)} ${list.length} target(s): correct ${m.TP + m.TN}, missed ${m.FN}, false alarms ${m.FP}${m.ERR ? `, not scanned ${m.ERR}` : ''}`);
  }
}

async function main() {
  const targets = argValue('--targets');
  const jsonOut = argValue('--json');
  let rows;
  if (targets) {
    if (!args.includes('--i-have-permission')) {
      console.error('Real-world benchmarking scans every listed target. Only list sites you are authorized to test, then add --i-have-permission.');
      process.exitCode = 1;
      return;
    }
    rows = await runTargets(targets);
    printTable(rows);
    printMetrics(metrics(rows), 'Real-world benchmark');
    perVendor(rows);
  } else {
    rows = await runOffline({ repeat: Number(argValue('--repeat') ?? 1) });
    printTable(rows);
    const corr = runCorrelation();
    console.log('\nCross-layer cases:');
    for (const c of corr) console.log(`  ${c.pass ? 'PASS' : 'FAIL'}  ${c.id.padEnd(36)} ${c.confidence}%  ${c.codes.join(', ')}${c.problems.length ? `  <- ${c.problems.join('; ')}` : ''}`);
    const counted = rows.filter((r) => !(r.knownLimitation && r.outcome === 'FN'));
    // The headline counts every case, documented limitations included
    // (v2.18.0, external review D-10).
    printMetrics(metrics(rows), 'Offline benchmark (headline: all cases, known limitations counted as misses)');
    printMetrics(metrics(counted), 'For reference, without the documented limitations');
    console.log(`Cross-layer cases: ${corr.filter((c) => c.pass).length}/${corr.length} pass`);
    const unexpected = [...counted.filter((r) => ['FP', 'FN', 'ERR'].includes(r.outcome)).map((r) => r.id), ...corr.filter((c) => !c.pass).map((c) => c.id)];
    if (unexpected.length) {
      console.log(`\nUNEXPECTED: ${unexpected.join(', ')}`);
      process.exitCode = 1;
    }
  }
  if (jsonOut) fs.writeFileSync(jsonOut, JSON.stringify({ generatedAt: new Date().toISOString(), rows, metrics: metrics(rows) }, null, 2));
  await closeProxyAgents();
}

// Run main() only when executed directly (shared check, also used by the CLI).
if (isEntryPoint(import.meta.url)) {
  main().catch((err) => {
    console.error(err.message);
    process.exitCode = 1;
  });
}
