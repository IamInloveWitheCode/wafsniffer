/**
 * output.js
 * ----------------------------------------------------------------------------
 * Terminal text rendering + dispatch to the specialized exporters (JSON/CSV
 * in exporters.js, HTML in output/html.js) based on the output file's
 * extension. Writes to stdout ("-" or omitted) or to a file.
 * ----------------------------------------------------------------------------
 */
import fs from 'node:fs';
import chalk from 'chalk';
import { logger } from './logger.js';
import { toJson, toCsv, formatOpenPorts } from './exporters.js';
import { renderHtmlReport } from './output/html.js';
import { formatAsn } from './intel/asn.js';
import { STATE_LABELS } from './explain.js';
import { describeSources } from './intel/originHints.js';

const MX_STATUS = { found: 'found', absent: 'none published', null_mx: 'null MX (domain accepts no mail)', failed: 'lookup failed (unknown)' };
const SPF_STATUS = { found: 'found', absent: 'none published', multiple: 'INVALID — more than one SPF record', failed: 'lookup failed (unknown)' };
const HINT_STATUS = {
  none: 'NONE — no self-managed mail infrastructure outside the CDN',
  low: 'LOW',
  moderate: 'MODERATE',
  high: 'HIGH',
  unknown: 'UNKNOWN — mail lookups failed',
  incomplete: 'INCOMPLETE — nothing found in what could be checked, but some mail/SPF lookups failed or were only partly evaluated',
  not_applicable: 'not applicable — site is not behind a CDN/WAF edge'
};

/** Terminal lines for --mail-intel (MX, SPF, origin hints). Exported for tests. */
export function renderMailLines(r) {
  const lines = [];
  const m = r.mailIntel;
  if (!m) return lines;
  if (m.status !== 'checked') {
    const label = { failed: 'failed (unknown)', not_applicable: 'not applicable', not_checked: 'not checked' }[m.status] ?? m.status;
    lines.push(`Mail   : ${label} — ${m.reason}`);
    return lines;
  }
  const mxHosts = (m.mx.records ?? []).map(
    (x) =>
      `${x.exchange}${x.priority !== null ? ` (${x.priority})` : ''}${
        x.addresses.length ? ` -> ${x.addresses.join(', ')}` : x.addressStatus === 'failed' ? ' -> resolution failed' : ' -> no address'
      }${x.addressStatus === 'partial' ? ` [incomplete: ${x.v4Status === 'failed' ? 'IPv4' : 'IPv6'} lookup failed]` : ''}`
  );
  lines.push(`Mail   : domain ${m.domain}${m.triedDomains?.length > 1 ? ` (after trying ${m.triedDomains[0]})` : ''}`);
  lines.push(`  MX   : ${MX_STATUS[m.mx.status] ?? m.mx.status}${mxHosts.length ? ` — ${mxHosts.join(' | ')}` : ''}`);
  const spf = m.spf;
  const plus = (spf.networks ?? []).filter((n) => n.qualifier === '+').length;
  lines.push(
    `  SPF  : ${SPF_STATUS[spf.status] ?? spf.status}${spf.status === 'found' || spf.status === 'multiple' ? ` — ${plus} authorized network(s), ${spf.lookupCount} lookup(s)${spf.partial ? ', PARTIAL' : ''}${spf.allQualifier ? `, all=${spf.allQualifier}` : ''}` : ''}`
  );
  const third = r.originHints?.thirdPartyMail ?? [];
  if (third.length) lines.push(`  3rd-party mail: ${third.join(', ')}`);
  const h = r.originHints;
  if (h) {
    lines.push(`Origin hints: ${HINT_STATUS[h.status] ?? h.status}${['low', 'moderate', 'high'].includes(h.status) ? ` — ${h.candidates.length} candidate(s); confirmed origin exposure: NO` : ''}`);
    for (const c of h.candidates.slice(0, 5)) {
      lines.push(`  - ${c.target} [${c.strength}] via ${describeSources(c.sources)}${c.asn ? `; ${formatAsn(c.asn)}` : ''}`);
    }
    if (h.candidates.length > 5) lines.push(`  ... and ${h.candidates.length - 5} more (see JSON/HTML output)`);
  }
  return lines;
}

const RISK_COLOR = { Critical: chalk.bgRed.white.bold, High: chalk.red.bold, Medium: chalk.yellow, Low: chalk.green };

// Strips ANSI/CSI terminal escape sequences and other non-printing control
// characters (except plain space) from text before it's printed.
// eslint-disable-next-line no-control-regex -- matching control characters is the point
const ANSI_ESCAPE_RE = /[\u001B\u009B][[\]()#;?]*(?:\d{1,4}(?:;\d{0,4})*)?[\dA-PR-TZcf-ntqry=><~]/g;
// eslint-disable-next-line no-control-regex -- matching control characters is the point
const CONTROL_CHAR_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g;

// Every caller builds ONE line, so line breaks and tabs inside a value become
// spaces (v2.16.2, external review: a TLS certificate subject containing
// "\r\n" could add or overwrite report lines, e.g. a fake "Result : ...").
// 8-bit C1 control characters are removed too.
const LINE_BREAK_RE = /[\r\n\t\u2028\u2029\u0085]+/g;
const C1_CONTROL_RE = /[\u0080-\u009F]/g;
export function sanitizeForTerminal(str) {
  if (str === null || str === undefined) return str;
  return String(str).replace(ANSI_ESCAPE_RE, '').replace(LINE_BREAK_RE, ' ').replace(CONTROL_CHAR_RE, '').replace(C1_CONTROL_RE, '');
}

function verdictLabel(result, useColors) {
  if (!result.ok) return useColors ? chalk.red('ERROR') : 'ERROR';
  const wafs = result.http?.wafs ?? [];
  if (result.http?.verdict === 'edge') {
    // v2.18.1 (D-04): only claim "no blocking seen" when blocking was tested.
    const label = result.http.probesSent === false ? 'CDN/EDGE IDENTIFIED (blocking not tested)' : 'CDN/EDGE IDENTIFIED (no WAF blocking seen)';
    return useColors ? chalk.cyan(label) : label;
  }
  if (wafs.length > 0) return useColors ? chalk.green('WAF DETECTED') : 'WAF DETECTED';
  const v = result.http?.verdict ?? (result.http?.genericBlockSeen ? 'generic' : (result.http?.significantDiffs?.length ?? 0) > 0 ? 'inconclusive' : 'none');
  if (v === 'generic') {
    return useColors ? chalk.yellow('GENERIC WAF/IPS') : 'GENERIC WAF/IPS';
  }
  if (v === 'inconclusive') {
    return useColors ? chalk.gray('INCONCLUSIVE (weak evidence only)') : 'INCONCLUSIVE (weak evidence only)';
  }
  if (result.http?.passive) {
    const label = 'NO SIGNATURE (passive mode: blocking not tested)';
    return useColors ? chalk.gray(label) : label;
  }
  return useColors ? chalk.gray('NO WAF DETECTED') : 'NO WAF DETECTED';
}

export function renderText(results, { useColors = true } = {}) {
  const lines = [];
  for (const r of results) {
    lines.push(`Target : ${sanitizeForTerminal(r.target)}`);
    lines.push(`Result : ${verdictLabel(r, useColors)}`);
    if (!r.ok) {
      lines.push(`Reason : ${sanitizeForTerminal(r.reason)}`);
      lines.push('-'.repeat(60));
      continue;
    }
    const wafs = r.http?.wafs ?? [];
    // O-06: a CDN/hosting identification is not a WAF.
    if (wafs.length > 0) lines.push(`${r.http?.verdict === 'edge' ? 'CDN/edge' : 'WAF(s)'} : ${sanitizeForTerminal(wafs.join(', '))}`);
    // v2.18.2 (R-04): the CDN/hosting platform in front of a generic or
    // inconclusive result is shown apart, never as the WAF.
    const platforms = r.http?.verdict === 'edge' ? [] : (r.http?.edge ?? []).filter((n) => !wafs.includes(n));
    if (platforms.length > 0) lines.push(`CDN/edge : ${sanitizeForTerminal(platforms.join(', '))} (platform, not the WAF)`);
    lines.push(`Baseline HTTP status: ${r.http?.baselineStatus}`);

    if (r.confidence !== undefined) {
      const paint = useColors ? RISK_COLOR[r.risk] ?? ((s) => s) : (s) => s;
      lines.push(`Confidence: ${r.confidence}%    Risk: ${paint(r.risk ?? 'Unknown')}`);
    }
    if (r.confidenceExplanation) {
      lines.push(`Why    : ${sanitizeForTerminal(r.confidenceExplanation.summary)}`);
      lines.push(
        `Evidence: ${r.confidenceExplanation.evidence.map((e) => `${e.label} ${STATE_LABELS[e.state] ?? e.state}`).join(' · ')}`
      );
      // v2.18.0 (external review O-12): the limits shown in JSON/HTML too.
      for (const limit of r.confidenceExplanation.limitations ?? []) lines.push(`Limit  : ${sanitizeForTerminal(limit)}`);
    }

    // --- RENDER DETECTION REASONS IN TERMINAL ---
    const reasons = r.reasons ?? r.http?.reasons ?? [];
    if (reasons.length > 0) {
      lines.push('Reasons:');
      for (const rx of reasons) {
        lines.push(`  - [${sanitizeForTerminal(rx.category)}] ${sanitizeForTerminal(rx.message)}`);
      }
    }
    // ------------------------------------------

    try {
      const targetHost = new URL(r.target).hostname.replace(/^\[(.*)\]$/, '$1');
      if (r.analysedHost && r.analysedHost !== targetHost) {
        lines.push(`Host   : ${sanitizeForTerminal(r.analysedHost)} (DNS/TLS checked on the redirect destination)`);
      }
    } catch {
      /* ignore */
    }
    if (r.dns?.cnameChain?.length || r.dns?.resolvedIps?.length) {
      const cnamePart = sanitizeForTerminal(r.dns.cnameChain.join(' -> ')) || '(none)';
      const ipsPart = sanitizeForTerminal(r.dns.resolvedIps.join(', ')) || '(none)';
      lines.push(
        `DNS    : CNAME ${cnamePart} | IPs ${ipsPart}` +
          (r.dns.ipProviderMatches.length ? ` | IP-range match: ${r.dns.ipProviderMatches.join(', ')}` : '')
      );
    }

    if (r.dns?.asn?.length) {
      const KIND = { edge: 'CDN/WAF edge', cloud: 'cloud provider — ambiguous', other: 'not a CDN/WAF network' };
      const seen = new Map();
      for (const e of r.dns.asn) seen.set(e.asn, `${formatAsn(e)} [${KIND[e.kind]}]`);
      lines.push(`ASN    : ${sanitizeForTerminal([...seen.values()].join(' | '))}`);
    }

    // TLS Certificate & Connection details
    if (r.tlsCert) {
      const tlsParts = [];
      if (r.tlsPort && r.tlsPort !== 443) tlsParts.push(`port ${r.tlsPort}`);

      if (r.tlsCert.issuer) {
        tlsParts.push(`Issuer: ${sanitizeForTerminal(r.tlsCert.issuer)}`);
      }
      if (r.tlsCert.subject) {
        tlsParts.push(`Subject: ${sanitizeForTerminal(r.tlsCert.subject)}`);
      }
      if (r.tlsCert.protocol || r.tlsCert.cipher) {
        const protoCipher = [r.tlsCert.protocol, r.tlsCert.cipher].filter(Boolean).join('/');
        tlsParts.push(`Proto/Cipher: ${protoCipher}`);
      }
      if (r.tlsCert.subjectAltNames?.length) {
        const sans = Array.isArray(r.tlsCert.subjectAltNames)
          ? r.tlsCert.subjectAltNames.join(', ')
          : r.tlsCert.subjectAltNames;
        tlsParts.push(`SANs: ${sanitizeForTerminal(sans)}`);
      }
      if (r.tlsCert.providerMatches?.length) {
        tlsParts.push(`matches: ${r.tlsCert.providerMatches.join(', ')}`);
      }
      if (r.tlsCert.weakProviderMatches?.length) {
        tlsParts.push(`${r.tlsCert.untrusted ? 'certificate does not validate' : 'issuer proves no CDN edge'} (not counted): ${r.tlsCert.weakProviderMatches.join(', ')}`);
      }

      if (tlsParts.length > 0) {
        lines.push(`TLS    : ${tlsParts.join(' | ')}`);
      }
    }

    if (r.jarmIntel?.jarm) {
      lines.push(`JARM   : ${r.jarmIntel.jarm}${r.jarmIntel.referenceMatch ? ` | ${r.jarmIntel.referenceMatch.label}` : ''}`);
    } else if (r.jarmIntel?.ja3s) {
      lines.push(`JA3S   : ${r.jarmIntel.ja3s}`);
    }
    if (r.nmapScan?.error) {
      lines.push(`Ports  : port scan FAILED — ${sanitizeForTerminal(r.nmapScan.error)} [${sanitizeForTerminal(r.nmapScan.scanner ?? 'nmap')}]`);
    } else if (r.nmapScan) {
      const open = formatOpenPorts(r.nmapScan);
      lines.push(
        `Ports  : ${open.length ? sanitizeForTerminal(open.join(', ')) : '(no open ports found)'} [${sanitizeForTerminal(r.nmapScan.scanner ?? 'nmap')}]`
      );
    }
    for (const line of renderMailLines(r)) lines.push(sanitizeForTerminal(line));
    for (const flag of r.discrepancies ?? []) {
      const sevColor = { critical: chalk.bgRed.white, high: chalk.red, medium: chalk.yellow, info: chalk.cyan, ok: chalk.green };
      const paint = useColors ? sevColor[flag.severity] ?? ((s) => s) : (s) => s;
      lines.push(`  ${paint(`[${flag.code}]`)} ${sanitizeForTerminal(flag.message)}`);
      // Medium and worse also say what else it could be and what to check (v2.16.0).
      if (['medium', 'high', 'critical'].includes(flag.severity)) {
        if (flag.alternatives?.length) lines.push(`      Could also be: ${sanitizeForTerminal(flag.alternatives.join(' / '))}`);
        if (flag.verify?.length) lines.push(`      Check       : ${sanitizeForTerminal(flag.verify.join(' / '))}`);
      }
    }
    lines.push('-'.repeat(60));
  }
  return lines.join('\n');
}

/**
 * @param {Array} results
 * @param {string|null} outputPath  Null/undefined/'-' => stdout as text.
 * @param {boolean} useColors
 * @param {object} [meta] extra scan_meta fields for the JSON exporter
 */
function writeResults(results, outputPath, useColors, meta = {}) {
  if (!outputPath || outputPath === '-') {
    console.log(renderText(results, { useColors: useColors && (outputPath !== '-' || process.stdout.isTTY === true) }));
    return;
  }

  const lower = outputPath.toLowerCase();
  // v2.18.0 (external review O-09): "-o -.json" / "-.csv" / "-.html" write
  // that format to stdout (logs go to stderr, see logger.toStderr).
  const toStdout = lower.startsWith('-.');
  let content;
  if (lower.endsWith('.json')) {
    content = toJson(results, meta);
  } else if (lower.endsWith('.csv')) {
    // With a UTF-8 byte-order mark, so Excel on Windows reads "—" and accented
    // characters correctly (v2.16.2).
    content = '\uFEFF' + toCsv(results);
  } else if (lower.endsWith('.html') || lower.endsWith('.htm')) {
    content = renderHtmlReport(results, meta);
  } else {
    content = renderText(results, { useColors: false });
  }

  if (toStdout) {
    process.stdout.write((lower.endsWith('.csv') ? content.replace(/^\uFEFF/, '') : content) + '\n');
    return;
  }
  fs.writeFileSync(outputPath, content + '\n', 'utf8');
  logger.success(`Results written to ${outputPath}`);
}

/**
 * Wraps writeResults with error handling for a bad output path.
 * @returns {boolean} true if writing succeeded (or stdout was used deliberately)
 */
export function writeResultsSafely(results, outputPath, useColors, meta = {}) {
  try {
    writeResults(results, outputPath, useColors, meta);
    return true;
  } catch (err) {
    logger.error(`Could not write results to "${outputPath}": ${err.message}`);
    logger.warn('Falling back to printing results to stdout so they are not lost:');
    console.log(renderText(results, { useColors }));
    return false;
  }
}