#!/usr/bin/env node
/**
 * cli.js
 * ----------------------------------------------------------------------------
 * Entry point. Parses CLI arguments (commander), prints the banner, installs
 * crash handlers, confirms authorization (ethics gate), then drives the
 * multi-layer scan (HTTP + DNS + TLS cert + JARM/JA3S) across one or more
 * targets — with optional concurrency, CIDR block expansion, and an opt-in
 * port scan (Nmap, or a built-in TCP check when Nmap isn't installed).
 * ----------------------------------------------------------------------------
 */
import net from 'node:net';
import { isInternalIp } from './netGuard.js';
import { Command } from 'commander';
import { isEntryPoint } from './entryPoint.js';
import { printBanner } from './banner.js';
import { TOOL_NAME, VERSION } from './version.js';
import { installCrashHandlers, logger, CRASH_LOG_PATH } from './logger.js';
import { runFullScan } from './orchestrator.js';
import { listAllWafNames, loadSignaturesWithMeta, WAF_SIGNATURES, SIGNATURE_META, findSignaturesByName } from './signatures.js';
import { writeResultsSafely, sanitizeForTerminal } from './output.js';
import { buildRequestInit, collectRepeatable } from './config.js';
import { expandTargets, runPool, isCidr, normalizeTarget } from './scannerPipeline.js';
import { confirmAuthorization } from './ethics.js';
import { toExecutiveSummary } from './exporters.js';
import { getTimingConfig } from './config/timing.js';
import { RISK_LEVELS } from './scorer.js';
import { closeProxyAgents } from './detector.js';
import { DEFAULT_PORTS, parsePortSpec, parseNmapArgs } from './intel/nmapScanner.js';
import { createCymruLookup, loadAsnDatabase } from './intel/asn.js';
import { setRangeDownloadProxy } from './intel/providerRanges.js';

/**
 * Parses a numeric CLI option string, distinguishing "not a valid number"
 * from "a valid number that happens to be 0/falsy".
 * @param {string} value raw option string from commander
 * @param {number} defaultValue used only when `value` isn't a valid integer at all
 * @param {number} min floor applied to whatever value is used
 */
/**
 * Strict integer option parsing (v2.11.0). "10abc", "1e3", "" and values
 * outside [min, max] are errors instead of being silently coerced.
 * @throws {Error} with a message suitable for the user
 */
export function parseIntOption(value, name, min, max) {
  const str = String(value ?? '').trim();
  if (!/^\d+$/.test(str)) throw new Error(`${name} must be a whole number (got "${value}").`);
  const n = Number(str);
  if (n < min || n > max) throw new Error(`${name} must be between ${min} and ${max} (got ${n}).`);
  return n;
}

export const OPTION_LIMITS = {
  timeout: [1, 300], // seconds
  delay: [0, 60000], // milliseconds
  threads: [1, 64]
};

async function main() {
  installCrashHandlers();

  const program = new Command();

  program
    .name(TOOL_NAME)
    .description('Enterprise WAF/CDN reconnaissance: HTTP signatures + DNS/CNAME + TLS cert + JARM/JA3S fingerprinting, correlated and scored.')
    .argument('[targets...]', 'Target URL(s), hostname(s), or IPv4 CIDR block(s) (e.g. 10.0.0.0/28)')
    .option('-T, --timing <level>', 'Timing template (0=Paranoid, 1=Sneaky, 2=Polite, 3=Normal, 4=Aggressive, 5=Insane)', '3')
    .option('-v, --verbose', 'Enable verbose output', false)
    .option('-a, --findall', 'Find all matching WAFs instead of stopping at the first one', false)
    .option('-r, --noredirect', 'Do not follow redirections given by 3xx responses', false)
    .option('-t, --test <WAF>', 'Test for a specific WAF only (see --list for names)')
    .option('-o, --output <file>', 'Write the report to a .txt, .json, .csv or .html file ("-" = text on stdout; "-.json", "-.csv", "-.html" = that format on stdout, logs on stderr)')
    .option('-l, --list', 'List all detectable WAFs and exit', false)
    .option('--proxy <url>', 'HTTP/HTTPS proxy (not SOCKS). Covers HTTP requests and the AWS/Google IP-range downloads; DNS/TLS-cert/JARM connect directly. e.g. http://127.0.0.1:8080')
    .option('--nmap', 'Also run a port/service scan on each target (Nmap; built-in TCP check if Nmap is missing)', false)
    .option('--ports <ports>', `Port list/range for --nmap, e.g. "80,443" or "8000-8100" ("-" = all ports)`, DEFAULT_PORTS)
    .option('--nmap-args <args>', 'Extra Nmap arguments (allowlisted), comma- or space-separated, e.g. "-sV,-T4" (ignored by the built-in fallback)')
    .option('--timeout <seconds>', 'Set request timeout in seconds (overrides timing profile if specified)')
    .option('--delay <ms>', 'Delay between requests in milliseconds (overrides timing profile if specified)')
    .option('--no-colors', 'Disable ANSI colors in terminal output')
    .option('--headers <h>', 'Custom header "Name: Value" (repeatable)', collectRepeatable, [])
    .option('--cookie <c>', 'Raw Cookie header value, e.g. "session=abc; theme=dark"')
    .option('--bearer <token>', 'Bearer token — adds Authorization: Bearer <token>')
    .option('--threads <n>', 'Concurrent targets in flight (overrides timing profile if specified)')
    .option('--asn', 'Look up which network (ASN) owns each IP via Team Cymru DNS — sends the IPs to Team Cymru (third party)', false)
    .option('--asn-db <file>', 'Offline ASN lookup from a local iptoasn.com ip2asn-v4.tsv(.gz) file (nothing leaves this machine)')
    .option('--mail-intel', 'Look up the domain\'s MX and SPF records (read-only DNS) and report possible origin hints', false)
    .option('--http-only', 'Skip DNS/TLS-cert/JARM network intel layer (faster, HTTP signatures only)', false)
    .option('--passive', 'Look, don\'t test: one normal request per target plus DNS/TLS certificate, no attack probes, no JARM/JA3S (blocking is then not tested)', false)
    .option('--signatures <file>', 'Use a custom signatures.json instead of the bundled dataset')
    .option('--fail-on <level>', 'CI mode: exit with code 2 if any target\'s risk is at or above this level (medium, high, critical). Not with --http-only')
    .option('--i-have-permission', 'Skip the interactive authorization prompt (for CI/non-interactive use)', false)
    .option('--allow-internal', 'Allow scanning host names that resolve to private/internal addresses (your own network; private IPs typed directly are always allowed)', false)
    .version(VERSION, '-V, --version');

  program.parse(process.argv);
  const opts = program.opts();
  const rawTargets = program.args;

  // NO_COLOR (https://no-color.org) is honoured too (v2.18.0, O-17).
  const useColors = opts.colors !== false && !process.env.NO_COLOR;
  // O-17: only "-" and "-.<ext>" mean stdout; "-x.txt" is a file name.
  const reportToStdout = typeof opts.output === 'string' && (opts.output === '-' || opts.output.startsWith('-.'));
  logger.configure({ useColors, verbose: opts.verbose });
  logger.toStderr = reportToStdout;
  printBanner({ useColors, toStderr: reportToStdout });

  // Proxy URLs often carry a password: never print it (v2.16.2).
  const redactUrl = (u) => {
    try {
      const x = new URL(u);
      if (x.password) x.password = '***';
      if (x.username) x.username = x.username ? '***' : '';
      return x.href;
    } catch {
      return '(unparseable URL)';
    }
  };
  if (opts.proxy) {
    let proxyUrl = null;
    try {
      proxyUrl = new URL(opts.proxy);
    } catch {
      /* handled below */
    }
    if (!proxyUrl || !proxyUrl.hostname) {
      logger.error('Invalid --proxy URL — expected e.g. http://127.0.0.1:8080.');
      process.exitCode = 1;
      return;
    }
    if (proxyUrl.protocol !== 'http:' && proxyUrl.protocol !== 'https:') {
      logger.error(
        `Unsupported --proxy protocol in "${redactUrl(opts.proxy)}" — only http:// and https:// proxies are currently supported (not socks:/socks5:). See --help.`
      );
      process.exitCode = 1;
      return;
    }
  }

  let failOn = null;
  if (opts.failOn !== undefined) {
    failOn = parseFailOn(opts.failOn);
    // v2.18.0 (external review O-02): every scanned site is at least "Low",
    // so --fail-on low could never pass.
    if (String(opts.failOn).trim().toLowerCase() === 'low') {
      logger.error('--fail-on low would fail on every reachable site (Low is the lowest risk level). Use medium, high or critical.');
      process.exitCode = 1;
      return;
    }
    // v2.18.0 (O-01): --http-only skips the checks that risk is based on.
    if (failOn && opts.httpOnly) {
      logger.error('--fail-on can\'t be used with --http-only: risk is not assessed without the DNS/TLS checks. Drop --http-only.');
      process.exitCode = 1;
      return;
    }
    if (!failOn) {
      logger.error(`--fail-on must be one of: ${RISK_LEVELS.filter((l) => l !== 'Low').map((l) => l.toLowerCase()).join(', ')} (got "${sanitizeForTerminal(String(opts.failOn))}").`);
      process.exitCode = 1;
      return;
    }
  }

  if (!/^[0-5]$/.test(String(opts.timing).trim())) {
    logger.error(`-T/--timing must be 0-5 (got "${opts.timing}").`);
    process.exitCode = 1;
    return;
  }

  let nmapArgs = [];
  // A port scan is the opposite of "look, don't test" (v2.17.0).
  if (opts.passive && opts.nmap) {
    logger.error('--passive and --nmap can\'t be combined: a port scan is not passive. Drop one of them.');
    process.exitCode = 1;
    return;
  }
  if (opts.passive && opts.findall) {
    logger.warn('-a/--findall has no effect with --passive (it only changes how many attack probes are sent).');
  }
  // v2.18.0 (external review O-11): these used to be ignored silently.
  const givenOnCli = (name) => program.getOptionValueSource(name) === 'cli';
  if (!opts.nmap && (givenOnCli('ports') || givenOnCli('nmapArgs'))) {
    logger.error('--ports and --nmap-args only apply to the port scan. Add --nmap, or drop them.');
    process.exitCode = 1;
    return;
  }
  if (opts.nmap) {
    try {
      parsePortSpec(opts.ports);
    } catch (err) {
      logger.error(`Invalid --ports value: ${err.message}`);
      process.exitCode = 1;
      return;
    }
    try {
      nmapArgs = parseNmapArgs(opts.nmapArgs);
    } catch (err) {
      logger.error(err.message);
      process.exitCode = 1;
      return;
    }
  }

  const outputError = validateOutputPath(opts.output);
  if (outputError) {
    logger.error(outputError);
    process.exitCode = 1;
    return;
  }

  if (opts.list) {
    // O-18: the list is always printed as text.
    if (opts.output !== undefined) {
      logger.error('--list prints the signature list to the terminal; it can\'t be combined with -o/--output.');
      process.exitCode = 1;
      return;
    }
    let signatures, meta;
    try {
      if (opts.signatures) {
        ({ signatures, meta } = loadSignaturesWithMeta(opts.signatures));
      } else {
        signatures = WAF_SIGNATURES;
        meta = SIGNATURE_META;
      }
    } catch (err) {
      logger.error(err.message);
      process.exitCode = 1;
      return;
    }
    logger.info(`Detectable WAFs (${signatures.length}):`);
    if (meta) {
      // v2.18.0 (S-02): text from a (possibly custom) signature file is
      // printed without terminal control sequences.
      if (meta.version) logger.info(`Dataset version: ${sanitizeForTerminal(String(meta.version))}`);
      if (meta.source) logger.info(`Source: ${sanitizeForTerminal(String(meta.source))}`);
    }
    for (const name of listAllWafNames(signatures)) {
      console.log('  - ' + sanitizeForTerminal(String(name)));
    }
    return;
  }

  if (rawTargets.length === 0) {
    logger.error('No target(s) provided.');
    program.outputHelp();
    process.exitCode = 1;
    return;
  }

  // Options are validated BEFORE the authorization prompt (v2.15.0), so a
  // typo doesn't surface only after the user has confirmed.
  // Resolve timing profile defaults with explicit overrides supported
  const timingOpts = getTimingConfig(opts.timing);

  let timeoutMs, delayMs, threads;
  try {
    timeoutMs = opts.timeout !== undefined ? parseIntOption(opts.timeout, '--timeout', ...OPTION_LIMITS.timeout) * 1000 : timingOpts.timeout;
    delayMs = opts.delay !== undefined ? parseIntOption(opts.delay, '--delay', ...OPTION_LIMITS.delay) : timingOpts.delay;
    threads = opts.threads !== undefined ? parseIntOption(opts.threads, '--threads', ...OPTION_LIMITS.threads) : timingOpts.threads;
  } catch (err) {
    logger.error(err.message);
    process.exitCode = 1;
    return;
  }

  let baseHeaders;
  try {
    baseHeaders = buildRequestInit({ headers: opts.headers, cookie: opts.cookie, bearer: opts.bearer }).headers;
  } catch (err) {
    logger.error(err.message);
    process.exitCode = 1;
    return;
  }

  // Malformed targets are reported before the prompt too.
  const badRaw = [];
  for (const t of rawTargets) {
    const trimmed = String(t).trim();
    if (!trimmed || isCidr(trimmed) || /^[\d.:a-f]+\/\d+$/i.test(trimmed)) continue; // CIDR-like: expandTargets reports it
    try {
      normalizeTarget(trimmed);
    } catch (err) {
      badRaw.push(err.message);
    }
  }
  if (badRaw.length > 0) {
    for (const msg of badRaw) logger.error(`Invalid target: ${msg}`);
    process.exitCode = 1;
    return;
  }

  let signatures;
  let customSignatureMeta = null;
  try {
    if (opts.signatures) {
      const loaded = loadSignaturesWithMeta(opts.signatures);
      signatures = loaded.signatures;
      // JSON reports describe the set actually used (v2.16.2: they always
      // described the bundled 172-signature set).
      customSignatureMeta = { custom_file: opts.signatures, count: signatures.length, ...(loaded.meta ?? {}) };
    } else signatures = WAF_SIGNATURES;
  } catch (err) {
    logger.error(err.message);
    process.exitCode = 1;
    return;
  }

  if (opts.test) {
    const matches = findSignaturesByName(opts.test, signatures);
    if (matches.length === 0) {
      logger.error(`Unknown WAF name "${sanitizeForTerminal(String(opts.test))}" for --test. Use --list to see supported names.`);
      process.exitCode = 1;
      return;
    }
    // Every match is tested, and named (v2.16.2: the first partial match was
    // picked silently, so "-t f5" tested 1 of the F5 signatures).
    logger.info(`--test "${sanitizeForTerminal(String(opts.test))}" checks ${matches.length} signature(s): ${sanitizeForTerminal(matches.map((m) => m.name).join(', '))}`);
  }
  if (opts.signatures) {
    logger.info(`Using custom signature set: ${sanitizeForTerminal(String(opts.signatures))} (${signatures.length} ${signatures.length === 1 ? 'entry' : 'entries'})`);
  }

  let asnLookup = null;
  let asnSource = null;
  if (opts.asnDb || opts.asn) {
    if (opts.httpOnly) {
      logger.warn('--asn/--asn-db have no effect with --http-only (the DNS layer, which provides the IPs, is skipped).');
    } else if (opts.asnDb) {
      try {
        const db = loadAsnDatabase(opts.asnDb);
        asnLookup = db.lookup;
        asnSource = 'offline iptoasn database';
        logger.info(`Loaded ${db.size.toLocaleString('en-US')} IPv4 ASN ranges from ${opts.asnDb}.`);
      } catch (err) {
        logger.error(`Could not load --asn-db "${opts.asnDb}": ${err.message}`);
        process.exitCode = 1;
        return;
      }
    } else {
      asnLookup = createCymruLookup();
      asnSource = 'Team Cymru DNS';
      logger.warn('--asn sends the resolved IPs (aggregated to /24) to Team Cymru over DNS. Use --asn-db <file> for a fully offline lookup.');
    }
  }

  // CIDR size/format errors are reported before the prompt (v2.16.2), but
  // the ranges are only EXPANDED after it (v2.18.0, external review S-07).
  try {
    expandTargets(rawTargets, { checkOnly: true });
  } catch (err) {
    logger.error(`Target expansion failed: ${err.message}`);
    process.exitCode = 1;
    return;
  }

  const authorized = await confirmAuthorization({
    flagProvided: opts.iHavePermission,
    interactive: process.stdin.isTTY === true,
    passive: Boolean(opts.passive),
    httpOnly: Boolean(opts.httpOnly),
    asn: Boolean(opts.asn) && !opts.asnDb
  });

  if (!authorized) {
    logger.error(
      process.stdin.isTTY === true || opts.iHavePermission
        ? 'Authorization not confirmed. Re-run with --i-have-permission once you have confirmed you are authorized to scan these target(s).'
        : // v2.18.0 (O-18): say why no question was asked.
          'Authorization not confirmed: input is not a terminal, so the confirmation question could not be shown. Re-run with --i-have-permission once you have confirmed you are authorized to scan these target(s).'
    );
    process.exitCode = 1;
    return;
  }

  let targets;
  try {
    targets = expandTargets(rawTargets, { permissionConfirmed: true });
    if (rawTargets.some((t) => isCidr(String(t).trim()))) {
      logger.info(`Expanded target list to ${targets.length} host(s) after CIDR expansion.`);
    }
  } catch (err) {
    logger.error(`Target expansion failed: ${err.message}`);
    process.exitCode = 1;
    return;
  }


  if (targets.length === 0) {
    logger.error('No active web targets discovered or provided to scan.');
    process.exitCode = 1;
    return;
  }


  // Validated and de-duplicated: the same target listed twice (or a host
  // inside two overlapping CIDR blocks) is scanned once, not twice.
  const normalizedSet = new Set();
  const badTargets = [];
  for (const t of targets) {
    try {
      normalizedSet.add(normalizeTarget(t));
    } catch (err) {
      badTargets.push(err.message);
    }
  }
  if (badTargets.length > 0) {
    for (const msg of badTargets) logger.error(`Invalid target: ${msg}`);
    process.exitCode = 1;
    return;
  }
  const normalizedTargets = [...normalizedSet];

  // v2.18.1 (external review O-04): credentials sent to a plain-http target
  // travel unencrypted. A bare host name becomes http:// (documented), so
  // that is said explicitly — and loopback/private targets are exempt.
  const sendsCredentials = Boolean(opts.cookie || opts.bearer || (opts.headers ?? []).length);
  if (sendsCredentials) {
    const plain = normalizedTargets.filter((t) => t.startsWith('http://') && !isLocalTarget(t));
    if (plain.length) {
      const bare = rawTargets.filter((t) => !/^[a-z][a-z0-9+.-]*:\/\//i.test(String(t).trim()));
      logger.warn(
        `Your --cookie/--bearer/--headers values will be sent UNENCRYPTED to ${plain.length === 1 ? plain[0] : `${plain.length} plain-http targets`}` +
          (bare.length ? ' (a host name without "https://" is scanned over http://; type https:// to use TLS)' : '') +
          '. Only do that on a network you trust.'
      );
    }
  }


  if (opts.mailIntel && opts.httpOnly) {
    logger.warn('--mail-intel has no effect with --http-only (no DNS lookups are made in that mode).');
  }

  if (opts.proxy && !opts.httpOnly) {
    // The AWS/Google IP-range downloads go through the proxy too (v2.18.0, S-08).
    setRangeDownloadProxy(opts.proxy);
    logger.warn(
      `--proxy covers the HTTP requests and the AWS/Google IP-range downloads. DNS resolution, TLS certificate inspection${opts.passive ? '' : ', and JARM/JA3S fingerprinting'} still connect directly, bypassing ${redactUrl(opts.proxy)}.`
    );
  }

  const inFlight = Math.min(threads, normalizedTargets.length);
  if (inFlight > 1) {
    logger.info(`Scanning ${normalizedTargets.length} target(s) with concurrency=${inFlight} (Timing: ${timingOpts.name}) ...`);
  } else {
    logger.info(`Scanning ${normalizedTargets.length} target(s) sequentially (Timing: ${timingOpts.name}) ...`);
  }

  const scanOptions = {
    findAll: opts.findall,
    noRedirect: opts.noredirect,
    allowInternal: Boolean(opts.allowInternal),
    testWaf: opts.test,
    proxy: opts.proxy,
    timeoutMs,
    // The delay spaces out the requests sent to EACH target, so it applies
    // whatever --threads is (v2.16.2: it used to be switched off with more
    // than one thread, so -T 2 "Polite" never actually waited).
    delayMs,
    baseHeaders,
    skipNetworkIntel: opts.httpOnly,
    passive: Boolean(opts.passive),
    signatures,
    jarmTimeoutMs: Math.min(timeoutMs, 8000),
    retries: timingOpts.retries,
    asnLookup,
    mailIntel: opts.mailIntel,
    nmap: opts.nmap,
    nmapPorts: opts.ports,
    nmapArgs
  };

  // Blank separator lines are log output too: stderr when the report goes to stdout.
  const blankLine = () => (reportToStdout ? console.error() : console.log());
  blankLine();

  const poolResults = await runPool(
    normalizedTargets,
    async (url) => {
      const result = await runFullScan(url, scanOptions);
      printResultSummary(result);
      blankLine();

      return result;
    },
    { concurrency: threads, delayMs: threads === 1 ? delayMs : 0 }
  );

  const results = poolResults.map((r) => {
    if (r.status === 'fulfilled') return r.value;
    const written = logger.logCrash({ error: r.reason, kind: 'scanTargetError', target: r.target });
    logger.error(`Unexpected error scanning ${r.target}${written ? ` — see ${CRASH_LOG_PATH}` : ''}`);
    return { target: r.target, ok: false, reason: 'Unexpected internal error (see crash.log)' };
  });

  if (results.length > 1) {
    const summary = toExecutiveSummary(results);
    logger.info(
      `Summary: ${summary.targets_scanned} scanned, ${summary.waf_detected + summary.generic_waf_detected} WAF-protected` +
        (summary.generic_waf_detected ? ` (${summary.generic_waf_detected} without a named vendor)` : '') +
        (summary.cdn_edge_identified ? `, ${summary.cdn_edge_identified} CDN/edge only` : '') +
        ', ' +
        `${summary.scan_failures} failed, ${summary.critical_findings.length} critical finding(s), avg confidence ${summary.average_confidence_pct === null ? 'n/a' : `${summary.average_confidence_pct}%`}.`
    );
  }

  const breached = failOn ? targetsAtOrAbove(results, failOn) : [];
  const wroteOk = writeResultsSafely(results, opts.output, useColors, {
    tool: TOOL_NAME,
    threads,
    http_only: opts.httpOnly,
    passive: Boolean(opts.passive),
    asn_source: asnSource,
    mail_intel: opts.mailIntel && !opts.httpOnly,
    ...(customSignatureMeta ? { signature_meta: customSignatureMeta } : {}),
    ...(failOn ? { fail_on: failOn, fail_on_breached: breached.map((r) => r.target) } : {})
  });

  await closeProxyAgents();

  const allFailed = results.length > 0 && results.every((r) => !r.ok);
  if (failOn) {
    if (breached.length) {
      logger.error(
        `--fail-on ${failOn.toLowerCase()}: ${breached.length} target(s) at or above ${failOn} risk — ${breached.map((r) => `${r.target} (${r.risk})`).join(', ')}`
      );
    } else if (!allFailed) {
      logger.success(`--fail-on ${failOn.toLowerCase()}: no scanned target reached ${failOn} risk.`);
    }
  }
  process.exitCode = exitCodeFor({ wroteOk, allFailed, breached: breached.length > 0 });
}

/**
 * Exit codes (documented in README → "CI usage"):
 *   0  scan finished; no --fail-on threshold reached
 *   1  tool problem: bad options, output not written, or no target could be scanned
 *   2  scan finished and at least one target reached the --fail-on risk level
 * A tool problem (1) wins over a threshold breach (2): a run whose results
 * are missing or unreliable must not look like an ordinary policy failure.
 */
export function exitCodeFor({ wroteOk, allFailed, breached }) {
  if (!wroteOk || allFailed) return 1;
  return breached ? 2 : 0;
}

/** "HIGH" / "high" / "High" -> "High"; anything else -> null */
export function parseFailOn(value) {
  const v = String(value ?? '').trim().toLowerCase();
  return RISK_LEVELS.find((l) => l.toLowerCase() === v) ?? null;
}

/** Successfully scanned targets whose risk is at or above `level`. Failed scans have no risk and never count. */
export function targetsAtOrAbove(results, level) {
  const min = RISK_LEVELS.indexOf(level);
  return results.filter((r) => r.ok && RISK_LEVELS.indexOf(r.risk) >= min);
}

/**
 * Catches the easy mistake of `-o json` (which would write a plain-text
 * report to a file literally named "json") instead of `-o report.json`.
 * @returns {string|null} an error message, or null if the path is fine
 */
/** loopback / private target (credentials over http there don't cross the internet) */
function isLocalTarget(url) {
  try {
    const host = new URL(url).hostname.replace(/^\[(.*)\]$/, '$1');
    return host === 'localhost' || host.endsWith('.localhost') || (net.isIP(host) !== 0 && isInternalIp(host));
  } catch {
    return false;
  }
}

export function validateOutputPath(outputPath) {
  if (!outputPath || outputPath === '-') return null;
  const bare = outputPath.trim().toLowerCase();
  if (['json', 'csv', 'html', 'htm', 'txt', 'text'].includes(bare)) {
    const ext = bare === 'text' ? 'txt' : bare;
    return `--output "${outputPath}" looks like a format name, not a file name. Did you mean "-o report.${ext}"? (The format is chosen from the file extension.)`;
  }
  // v2.18.0 (external review O-10): "report.pdf" used to be written as text.
  if (!/\.(txt|json|csv|html?)$/i.test(bare)) {
    return `--output "${outputPath}": unsupported file type. Use .txt, .json, .csv or .html (or "-" / "-.json" / "-.csv" / "-.html" for stdout).`;
  }
  return null;
}

export function printResultSummary(result) {
  // Everything that came from a target, a signature file or the network is
  // sanitized here too (v2.16.2), like the full report.
  const t = (v) => sanitizeForTerminal(String(v ?? ''));
  const target = t(result.target);
  if (!result.ok) {
    logger.error(`${target} -> ${t(result.reason)}`);
    return;
  }
  const score = `confidence ${result.confidence}%, risk ${result.risk}`;
  const wafs = result.http?.wafs ?? [];
  if (result.http?.verdict === 'edge') {
    logger.info(`${target} -> CDN/edge identified: ${t(wafs.join(', '))} — ${result.http.probesSent === false ? 'blocking not tested' : 'no WAF blocking seen'} (${score}).`);
  } else if (wafs.length > 0) {
    logger.success(`${target} -> WAF detected: ${t(wafs.join(', '))} (${score})`);
  } else if (result.http?.verdict === 'generic') {
    logger.warn(`${target} -> Several probes were blocked, no specific vendor matched (Generic WAF/IPS) (${score}).`);
  } else if (result.http?.verdict === 'inconclusive') {
    logger.info(`${target} -> Inconclusive: weak evidence only (see the reasons) — could be the application itself (${score}).`);
  } else if (result.http?.passive) {
    logger.info(`${target} -> No vendor signature on the normal page (passive mode: blocking not tested) (${score}).`);
  } else {
    logger.info(`${target} -> No WAF detected (${score}).`);
  }
  for (const flag of result.discrepancies ?? []) {
    if (flag.severity === 'critical') logger.error(`  [${t(flag.code)}] ${t(flag.message)}`);
    else if (flag.severity === 'high' || flag.severity === 'medium') logger.warn(`  [${t(flag.code)}] ${t(flag.message)}`);
  }
}

// Run main() only when THIS file is the entry point. Comparing real paths
// handles the npm-link / bin symlink case; the old `.endsWith('cli.js')`
// check also fired when any other cli.js imported this module.
const isMainModule = isEntryPoint(import.meta.url);

if (isMainModule) {
  main().catch((err) => {
    const written = logger.logCrash({ error: err, kind: 'mainRejection' });
    logger.error(`A fatal error stopped the tool.${written ? ` See ${CRASH_LOG_PATH}` : ''}`);
    process.exitCode = 1;
  });
}