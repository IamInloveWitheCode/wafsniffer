/**
 * html.js
 * ----------------------------------------------------------------------------
 * The executive HTML report — the only HTML generator in the project.
 *
 * One self-contained file: no CDN, no external fonts or libraries, so it
 * opens offline and can be emailed or attached to a ticket. A strict
 * Content-Security-Policy blocks every network request from the page.
 *
 * SECURITY: every value that can come from a scanned target (headers,
 * certificate fields, hostnames, reasons, port/service names...) goes
 * through escapeHtml() before it reaches the page — including attribute
 * values. The small inline script only reads data-* attributes and toggles
 * classes; it never builds HTML from scan data.
 *
 * Layout (v2.8.0):
 *   header · stat cards · key findings · charts (risk / verdicts / vendors)
 *   · sortable + filterable results table with confidence breakdown bars
 *   · collapsible per-target detail cards (critical/high open first)
 *   · footer. Works without JavaScript (everything is rendered server-side;
 *   JS only adds sort/filter/search/copy/theme) and prints cleanly.
 * ----------------------------------------------------------------------------
 */
import { createHash } from 'node:crypto';
import { toExecutiveSummary } from '../exporters.js';
import { renderDonutChart, renderLegend, renderHorizontalBarChart } from './svgCharts.js';
import { RANGES_SNAPSHOT_DATE, EMBEDDED_RANGES } from '../intel/providerRanges.js';
import { TOOL_NAME, VERSION } from '../version.js';
import { formatAsn } from '../intel/asn.js';
import { STATE_LABELS } from '../explain.js';
import { describeSources } from '../intel/originHints.js';
import { matchMailProvider } from '../intel/mailProviders.js';

function escapeHtml(str) {
  return String(str ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

const RISK_ORDER = { Critical: 4, High: 3, Medium: 2, Low: 1 };
const RISK_COLORS = { Critical: '#dc2626', High: '#f97316', Medium: '#eab308', Low: '#22c55e', 'Not assessed': '#cbd5e1', Failed: '#94a3b8' };
const SEVERITY_ORDER = { critical: 5, high: 4, medium: 3, info: 2, ok: 1 };

// What the JARM row says when there is no hash (v2.17.1).
const JARM_EMPTY = {
  skipped: 'not run (passive mode)',
  no_tls: 'not run (plain HTTP, no TLS)',
  not_checked: 'not checked (--http-only)'
};

const VERDICTS = {
  detected: { label: 'WAF detected', cls: 'v-detected', rank: 5 },
  generic: { label: 'Generic WAF/IPS', cls: 'v-generic', rank: 4 },
  // v2.18.0: a CDN / hosting / load-balancer fingerprint, no blocking seen.
  edge: { label: 'CDN/edge identified', cls: 'v-edge', rank: 3.5 },
  edge_untested: { label: 'CDN/edge identified (blocking not tested)', cls: 'v-edge', rank: 3.5 },
  inconclusive: { label: 'Inconclusive', cls: 'v-inconclusive', rank: 3 },
  none: { label: 'No WAF found', cls: 'v-none', rank: 2 },
  // --passive (v2.17.0): blocking was never tested, so "No WAF found" would claim too much.
  passive_none: { label: 'No signature (passive)', cls: 'v-none', rank: 2 },
  failed: { label: 'Scan failed', cls: 'v-failed', rank: 1 }
};

const BREAKDOWN_PARTS = [
  { key: 'cname', label: 'CNAME', color: '#6366f1' },
  { key: 'tlsCert', label: 'TLS cert', color: '#0ea5e9' },
  { key: 'ipRange', label: 'IP range', color: '#14b8a6' },
  { key: 'http', label: 'HTTP', color: '#f59e0b' },
  { key: 'behaviour', label: 'Blocking observed', color: '#e11d48' }
];

/** detected | generic | inconclusive | none | failed — also for results saved by older versions. */
export function verdictOf(r) {
  if (!r.ok) return 'failed';
  if (r.http?.verdict === 'none' && r.http?.passive) return 'passive_none';
  if (r.http?.verdict === 'edge' && r.http?.probesSent === false) return 'edge_untested';
  if (r.http?.verdict && VERDICTS[r.http.verdict]) return r.http.verdict;
  if ((r.http?.wafs ?? []).length > 0) return 'detected';
  if (r.http?.genericBlockSeen) return 'generic';
  if ((r.http?.significantDiffs?.length ?? 0) > 0) return 'inconclusive';
  return 'none';
}

function verdictBadge(v) {
  const d = VERDICTS[v];
  return `<span class="badge ${d.cls}">${escapeHtml(d.label)}</span>`;
}

function riskBadge(risk) {
  if (!risk) return '<span class="muted">—</span>';
  const cls = String(risk).toLowerCase().split(/\s+/)[0]; // "Not assessed" -> risk-not
  return `<span class="badge risk-${escapeHtml(cls)}">${escapeHtml(risk)}</span>`;
}

/** Basis / other explanations / what to check, for one finding (v2.16.0). */
function guidanceHtml(d) {
  const list = (items) => `<ul>${items.map((t) => `<li>${escapeHtml(t)}</li>`).join('')}</ul>`;
  const parts = [];
  if (d.basis) parts.push(`<p><strong>Evidence:</strong> ${escapeHtml(d.basis)}</p>`);
  if (d.alternatives?.length) parts.push(`<p><strong>Could also be:</strong></p>${list(d.alternatives)}`);
  if (d.verify?.length) parts.push(`<p><strong>What to check:</strong></p>${list(d.verify)}`);
  return parts.length ? `<details class="guidance"><summary>Other explanations &amp; what to check</summary>${parts.join('')}</details>` : '';
}

function severityBadge(sev) {
  return `<span class="badge sev-${escapeHtml(sev)}">${escapeHtml(sev)}</span>`;
}

function formatUtc(date) {
  return date.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}

function pct(share) {
  return Math.round((share ?? 0) * 1000) / 10;
}

/** Stacked bar showing which layers contributed to the confidence score. */
function confidenceBar(r) {
  const b = r.confidenceBreakdown;
  const conf = r.confidence ?? 0;
  if (!b) {
    return `<div class="cbar" title="${conf}%"><span style="width:${Math.min(100, conf)}%;background:#64748b"></span></div>`;
  }
  const segs = BREAKDOWN_PARTS.filter((p) => (b[p.key] ?? 0) > 0)
    .map((p) => `<span style="width:${pct(b[p.key])}%;background:${p.color}" title="${p.label}: +${pct(b[p.key])}%"></span>`)
    .join('');
  return `<div class="cbar" role="img" aria-label="Confidence ${conf} percent">${segs}</div>`;
}

/** Per-layer evidence states (v2.10.0); falls back to the plain legend for older results. */
function evidenceList(r) {
  const x = r.confidenceExplanation;
  if (!x) return breakdownLegend(r);
  const color = Object.fromEntries(BREAKDOWN_PARTS.map((p) => [p.key, p.color]));
  return `<p class="why">${escapeHtml(x.summary)}</p>
    <ul class="evidence">${x.evidence
      .map(
        (e) => `<li><i style="background:${color[e.category] ?? '#94a3b8'}"></i><span class="ev-label">${escapeHtml(e.label)}</span>
          <span class="state st-${escapeHtml(e.state)}">${escapeHtml(STATE_LABELS[e.state] ?? e.state)}</span>
          <span class="ev-detail">${escapeHtml(e.detail)}</span>
          <span class="ev-pts">${e.contribution ? `+${e.contribution}%` : ''}</span></li>`
      )
      .join('')}</ul>
    ${x.limitations?.length ? `<ul class="limits">${x.limitations.map((l) => `<li>${escapeHtml(l)}</li>`).join('')}</ul>` : ''}`;
}

const HINT_LABELS = {
  none: 'None',
  low: 'Low',
  moderate: 'Moderate',
  high: 'High',
  unknown: 'Unknown',
  incomplete: 'Incomplete',
  not_applicable: 'Not applicable'
};
const MAIL_STATUS = {
  found: 'found',
  absent: 'none published',
  null_mx: 'null MX — accepts no mail',
  multiple: 'invalid — more than one SPF record',
  failed: 'lookup failed (unknown)'
};

function renderMailSection(r) {
  const m = r.mailIntel;
  if (!m) return '';
  if (m.status !== 'checked') {
    return `<div class="infra"><h4>Infrastructure &amp; origin hints</h4><p class="muted">Mail records ${{ failed: 'could not be collected', not_applicable: 'not applicable', not_checked: 'not checked' }[m.status] ?? escapeHtml(m.status)}: ${escapeHtml(m.reason)}</p></div>`;
  }
  const mxRows = (m.mx.records ?? [])
    .map((x) => {
      const provider = matchMailProvider(x.exchange);
      const addr =
        (x.addresses.length ? escapeHtml(x.addresses.join(', ')) : `<span class="muted">${x.addressStatus === 'failed' ? 'resolution failed' : 'no address'}</span>`) +
        (x.addressStatus === 'partial' ? ` <span class="badge v-inconclusive" title="May be incomplete">${x.v4Status === 'failed' ? 'IPv4' : 'IPv6'} lookup failed</span>` : '');
      return `<tr><td class="mono">${escapeHtml(x.exchange)}</td><td>${escapeHtml(x.priority ?? '—')}</td><td class="mono">${addr}</td><td>${provider ? `<span class="badge tp">${escapeHtml(provider)}</span>` : ''}</td></tr>`;
    })
    .join('');
  const spf = m.spf;
  const authorized = (spf.networks ?? []).filter((n) => n.qualifier === '+');
  const h = r.originHints;

  const hintBlock = h
    ? `<div class="hint-head">Origin hint: <span class="badge hint-${escapeHtml(h.status)}">${escapeHtml(HINT_LABELS[h.status] ?? h.status)}</span>
        <span class="muted">Confirmed origin exposure: <b>No</b></span></div>
      ${
        h.candidates.length
          ? `<ul class="cands">${h.candidates
              .map(
                (c) => `<li><span class="badge hint-${escapeHtml(c.strength)}">${escapeHtml(c.strength)}</span> <code>${escapeHtml(c.target)}</code> ${copyButton(c.target)}
                  <div class="muted">via ${escapeHtml(describeSources(c.sources))}${c.asn ? ` · ${escapeHtml(formatAsn(c.asn))}` : ''}</div>
                  <div class="reasons-inline">${c.reasons.map((x) => escapeHtml(x)).join(' · ')}</div></li>`
              )
              .join('')}</ul>`
          : ''
      }
      ${h.excluded?.length ? `<p class="muted">Excluded: ${h.excluded.map((x) => `${escapeHtml(x.target)} (${escapeHtml(x.reason)})`).join(', ')}</p>` : ''}
      <ul class="limits">${h.limitations.map((l) => `<li>${escapeHtml(l)}</li>`).join('')}</ul>`
    : '';

  return `<div class="infra">
    <h4>Infrastructure &amp; origin hints <span class="muted">(mail domain ${escapeHtml(m.domain)})</span></h4>
    <div class="infra-grid">
      <div>
        <h5>MX — ${escapeHtml(MAIL_STATUS[m.mx.status] ?? m.mx.status)}</h5>
        ${mxRows ? `<table class="mini"><thead><tr><th>Host</th><th>Pri</th><th>Addresses</th><th></th></tr></thead><tbody>${mxRows}</tbody></table>` : ''}
        <h5>SPF — ${escapeHtml(MAIL_STATUS[spf.status] ?? spf.status)}${spf.partial ? ' <span class="badge v-inconclusive">partial</span>' : ''}</h5>
        ${spf.record ? `<code class="spf">${escapeHtml(spf.record)}</code>` : ''}
        ${
          spf.status === 'found' || spf.status === 'multiple'
            ? `<p class="muted">${authorized.length} authorized network(s) · ${spf.lookupCount} DNS lookup(s)${spf.allQualifier ? ` · default ${escapeHtml(spf.allQualifier)}all` : ''}</p>
               ${authorized.length ? `<div class="ports">${authorized.map((n) => `<span class="port" title="${escapeHtml(`${n.source} in ${n.domain}`)}">${escapeHtml(n.value)}</span>`).join('')}</div>` : ''}`
            : ''
        }
        ${h?.thirdPartyMail?.length ? `<p>Third-party mail: ${h.thirdPartyMail.map((p) => `<span class="badge tp">${escapeHtml(p)}</span>`).join(' ')}</p>` : ''}
        ${
          spf.warnings?.length || spf.errors?.length
            ? `<details class="mini-details"><summary>${spf.warnings.length + spf.errors.length} SPF note(s)</summary><ul class="limits">${[...spf.errors, ...spf.warnings].map((w) => `<li>${escapeHtml(w)}</li>`).join('')}</ul></details>`
            : ''
        }
      </div>
      <div>${hintBlock}</div>
    </div>
  </div>`;
}

function breakdownLegend(r) {
  const b = r.confidenceBreakdown;
  if (!b) return '';
  return `<div class="breakdown">${BREAKDOWN_PARTS.filter((p) => p.key in b).map((p) => {
    const v = b[p.key];
    const val = v === null || v === undefined ? 'n/a' : `+${pct(v)}%`;
    return `<span class="bd-item${v ? '' : ' bd-zero'}"><i style="background:${p.color}"></i>${p.label} <b>${val}</b></span>`;
  }).join('')}</div>`;
}

const ASN_KIND = {
  edge: { label: 'CDN/WAF edge', cls: 'asn-edge' },
  cloud: { label: 'cloud — ambiguous', cls: 'asn-cloud' },
  other: { label: 'not a CDN/WAF network', cls: 'asn-other' }
};

/** Unique ASNs for a result, in first-seen order. */
function uniqueAsns(r) {
  const seen = new Map();
  for (const e of r.dns?.asn ?? []) if (!seen.has(e.asn)) seen.set(e.asn, e);
  return [...seen.values()];
}

function copyButton(value) {
  return `<button type="button" class="copy" data-copy="${escapeHtml(value)}" title="Copy">copy</button>`;
}

// ---------------------------------------------------------------------------
// Sections
// ---------------------------------------------------------------------------

function renderStats(summary, results) {
  const failed = results.filter((r) => !r.ok).length;
  const issues = results.filter((r) => r.ok && RISK_ORDER[r.risk] >= RISK_ORDER.Medium).length;
  const cards = [
    { value: summary.targets_scanned, label: 'Targets scanned' },
    // v2.18.0 (O-06): labelled so it matches the Verdicts chart (named + generic).
    { value: summary.waf_detected + summary.generic_waf_detected, label: 'WAF found (named + generic)' },
    { value: issues, label: 'Need attention', tone: issues > 0 ? 'bad' : 'good' },
    { value: summary.average_confidence_pct === null ? '—' : `${summary.average_confidence_pct}%`, label: 'Avg. confidence' },
    { value: failed, label: 'Failed scans', tone: failed > 0 ? 'warn' : '' }
  ];
  return `<section class="stats">${cards
    .map((c) => `<div class="stat ${c.tone ? `stat-${c.tone}` : ''}"><div class="stat-value">${escapeHtml(c.value)}</div><div class="stat-label">${escapeHtml(c.label)}</div></div>`)
    .join('')}</section>`;
}

const KEY_FINDINGS_LIMIT = 50;

function renderKeyFindings(results, ids) {
  const items = [];
  results.forEach((r, i) => {
    if (!r.ok) return;
    for (const d of r.discrepancies ?? []) {
      if ((SEVERITY_ORDER[d.severity] ?? 0) >= SEVERITY_ORDER.medium) items.push({ r, i, d });
    }
  });
  items.sort((a, b) => (SEVERITY_ORDER[b.d.severity] ?? 0) - (SEVERITY_ORDER[a.d.severity] ?? 0));

  const failed = results.filter((r) => !r.ok).length;
  // O-05: with --http-only no cross-layer checks ran, so "consistent" would claim too much.
  const notAssessed = results.some((r) => r.ok && r.networkChecked === false);
  let body;
  if (items.length === 0) {
    const tail = failed ? '' : notAssessed ? ' Cross-layer checks were not run (--http-only).' : ' Every scanned target looks consistent.';
    body = `<p class="all-clear">No critical, high or medium findings.${tail}</p>`;
  } else {
    const shown = items.slice(0, KEY_FINDINGS_LIMIT);
    body = `<ul class="key-list">${shown
      .map(
        ({ r, i, d }) => `<li class="kf sev-border-${escapeHtml(d.severity)}">
          ${severityBadge(d.severity)}
          <a href="#${ids[i]}" class="kf-target">${escapeHtml(r.target)}</a>
          <code class="kf-code">${escapeHtml(d.code)}</code>
          <p>${escapeHtml(d.message)}</p>
        </li>`
      )
      .join('')}</ul>`;
    if (items.length > shown.length) {
      body += `<p class="muted">…and ${items.length - shown.length} more. Use the "Needs attention" filter below to see them all.</p>`;
    }
  }
  if (failed) {
    body += `<p class="muted">${failed} target${failed === 1 ? '' : 's'} could not be scanned — see "Failed" in the table.</p>`;
  }
  return `<section class="card"><h2>Key findings</h2>${body}</section>`;
}

function renderCharts(results, summary) {
  const failed = results.filter((r) => !r.ok).length;
  const riskSegments = ['Critical', 'High', 'Medium', 'Low', 'Not assessed']
    .filter((k) => k !== 'Not assessed' || summary.risk_distribution[k])
    .map((k) => ({ label: k, value: summary.risk_distribution[k] ?? 0, color: RISK_COLORS[k] }))
    .concat(failed ? [{ label: 'Failed', value: failed, color: RISK_COLORS.Failed }] : []);

  const verdictCounts = {};
  for (const r of results) {
    const v = verdictOf(r);
    verdictCounts[v] = (verdictCounts[v] ?? 0) + 1;
  }
  const verdictColors = { detected: '#2563eb', generic: '#7c3aed', inconclusive: '#eab308', none: '#64748b', edge: '#0891b2', edge_untested: '#67a8b8', passive_none: '#94a3b8', failed: '#94a3b8' };
  const verdictBars = Object.keys(VERDICTS)
    .filter((v) => verdictCounts[v])
    .map((v) => ({ label: VERDICTS[v].label, value: verdictCounts[v], color: verdictColors[v] }));

  const vendorBars = Object.entries(summary.vendor_distribution)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    // "Cloudflare (Cloudflare Inc.)" -> "Cloudflare": the company suffix made
    // long names overflow the label column. Full names are in the table.
    .map(([label, value]) => ({ label: label.replace(/\s*\([^)]*\)\s*$/, ''), value, color: '#0284c7' }));

  const chartOpts = { width: 380, labelWidth: 160, maxLabelChars: 22 };
  return `<section class="charts">
    <div class="card chart">
      <h3>Risk distribution</h3>
      <div class="donut-row">${renderDonutChart(riskSegments, { size: 150, strokeWidth: 24 })}${renderLegend(riskSegments)}</div>
    </div>
    <div class="card chart">
      <h3>Verdicts</h3>
      ${renderHorizontalBarChart(verdictBars, chartOpts)}
    </div>
    <div class="card chart">
      <h3>WAF vendors</h3>
      ${vendorBars.length ? renderHorizontalBarChart(vendorBars, chartOpts) : '<p class="muted">No WAF vendors identified.</p>'}
    </div>
  </section>`;
}

function renderTable(results, ids) {
  // Rows are written already sorted by risk (then confidence), matching the
  // "▼ Risk" header, so the table is right without JavaScript too (v2.16.2).
  const rankOf = (r) => (r.ok ? RISK_ORDER[r.risk] ?? 0 : -1);
  const confOf = (r) => (r.ok ? r.confidence ?? 0 : -1);
  const order = results.map((r, i) => i).sort((a, b) => rankOf(results[b]) - rankOf(results[a]) || confOf(results[b]) - confOf(results[a]));
  const rows = order
    .map((i) => {
      const r = results[i];
      const v = verdictOf(r);
      const platforms = r.http?.verdict === 'edge' ? [] : (r.http?.edge ?? []).filter((n) => !(r.http?.wafs ?? []).includes(n));
      const wafs = [...(r.http?.wafs ?? []), ...platforms.map((n) => `behind ${n} (CDN/edge)`)].join(', ');
      const flags = (r.discrepancies ?? []).filter((d) => (SEVERITY_ORDER[d.severity] ?? 0) >= SEVERITY_ORDER.medium);
      const search = [
        r.target,
        wafs,
        VERDICTS[v].label,
        r.risk ?? '',
        ...(r.discrepancies ?? []).map((d) => d.code),
        ...(r.dns?.cnameChain ?? []),
        ...(r.dns?.resolvedIps ?? []),
        ...(r.dns?.cnameProviderMatches ?? []),
        ...(r.dns?.ipProviderMatches ?? []),
        ...(r.tlsCert?.providerMatches ?? []),
        ...uniqueAsns(r).map((e) => `as${e.asn} ${e.name ?? ''} ${ASN_KIND[e.kind]?.label ?? ''}`),
        r.tlsCert?.issuer ?? '',
        ...(r.mailIntel?.mx?.records ?? []).flatMap((x) => [x.exchange, ...x.addresses]),
        ...(r.mailIntel?.spf?.networks ?? []).map((n) => n.value),
        ...(r.originHints?.thirdPartyMail ?? []),
        r.originHints ? `origin hint ${r.originHints.status}` : '',
        r.reason ?? ''
      ].join(' ').toLowerCase();
      const hint = ['low', 'moderate', 'high'].includes(r.originHints?.status) ? 'yes' : 'no';
      const riskRank = r.ok ? RISK_ORDER[r.risk] ?? 0 : -1;
      const group = !r.ok ? 'failed' : riskRank >= RISK_ORDER.Medium ? 'issues' : 'ok';
      return `<tr data-target="${escapeHtml(r.target.toLowerCase())}" data-verdict="${VERDICTS[v].rank}" data-vkey="${v}"
          data-conf="${r.ok ? r.confidence ?? 0 : -1}" data-risk="${riskRank}" data-group="${group}" data-hint="${hint}"
          data-search="${escapeHtml(search)}" data-href="#${ids[i]}">
        <td class="t-target"><a href="#${ids[i]}">${escapeHtml(r.target)}</a>${
          uniqueAsns(r).length ? `<div class="t-asn">${uniqueAsns(r).map((e) => `<span class="${ASN_KIND[e.kind]?.cls ?? ''}">${escapeHtml(`AS${e.asn}${e.name ? ` ${e.name}` : ''}`)}</span>`).join(', ')}</div>` : ''
        }</td>
        <td>${verdictBadge(v)}</td>
        <td class="t-wafs">${r.ok ? (wafs ? escapeHtml(wafs) : '<span class="muted">—</span>') : `<span class="err">${escapeHtml(r.reason)}</span>`}</td>
        <td class="t-conf">${r.ok ? `<div class="conf-cell"><b>${r.confidence ?? 0}%</b>${confidenceBar(r)}</div>` : '<span class="muted">—</span>'}</td>
        <td>${r.ok ? riskBadge(r.risk) : '<span class="muted">—</span>'}</td>
        <td class="t-flags">${flags.length ? flags.map((d) => `<span class="flag sev-${escapeHtml(d.severity)}">${escapeHtml(d.code)}</span>`).join(' ') : '<span class="muted">—</span>'}</td>
      </tr>`;
    })
    .join('');

  return `<section class="card">
    <div class="table-head">
      <h2>Results</h2>
      <div class="toolbar" role="toolbar">
        <input type="search" id="q" placeholder="Search targets, IPs, findings…" title="Searches targets, WAFs, IPs, CNAMEs, providers, certificate issuers and finding codes" aria-label="Search results">
        <div class="chips" role="group" aria-label="Filter results">
          <button type="button" class="chip active" data-filter="all">All</button>
          <button type="button" class="chip" data-filter="issues" title="Critical, high or medium risk">Needs attention</button>
          <button type="button" class="chip" data-filter="waf">WAF found</button>
          <button type="button" class="chip" data-filter="inconclusive">Inconclusive</button>
          <button type="button" class="chip" data-filter="hints" title="Targets with a low, moderate or high origin hint (--mail-intel)">Origin hints</button>
          <button type="button" class="chip" data-filter="failed">Failed</button>
        </div>
      </div>
    </div>
    <div class="table-wrap">
      <table id="results">
        <thead><tr>
          <th data-sort="target" scope="col">Target</th>
          <th data-sort="verdict" scope="col">Verdict</th>
          <th scope="col">WAF(s)</th>
          <th data-sort="conf" scope="col">Confidence</th>
          <th data-sort="risk" scope="col" aria-sort="descending">Risk</th>
          <th scope="col">Findings</th>
        </tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
    <p class="muted table-count" id="count" aria-live="polite">Showing ${results.length} of ${results.length}</p>
    <div class="cbar-legend">Confidence comes from: ${BREAKDOWN_PARTS.map((p) => `<span><i style="background:${p.color}"></i>${p.label}</span>`).join('')}</div>
  </section>`;
}

function kv(label, valueHtml) {
  return `<div class="kv"><dt>${escapeHtml(label)}</dt><dd>${valueHtml}</dd></div>`;
}

const OPEN_BY_DEFAULT_LIMIT = 20;

function renderDetail(r, id, openByDefault) {
  const v = verdictOf(r);
  if (!r.ok) {
    return `<details class="detail" id="${id}">
      <summary><span class="d-target">${escapeHtml(r.target)}</span>${verdictBadge(v)}</summary>
      <div class="d-body"><p class="err">${escapeHtml(r.reason)}</p></div>
    </details>`;
  }

  const cnames = (r.dns?.cnameChain ?? []).filter(Boolean);
  const ips = r.dns?.resolvedIps ?? [];
  const tls = r.tlsCert ?? {};
  const jarm = r.jarmIntel?.jarm ?? r.jarmIntel?.ja3s ?? null;
  const jarmLabel = r.jarmIntel?.jarm ? 'JARM' : r.jarmIntel?.ja3s ? 'JA3S' : 'JARM';

  let analysed = null;
  try {
    const targetHost = new URL(r.target).hostname.replace(/^\[(.*)\]$/, '$1');
    if (r.analysedHost && r.analysedHost !== targetHost) analysed = r.analysedHost;
  } catch {
    /* ignore */
  }
  // v2.18.0 (O-03): --http-only means these were never checked.
  const skipped = r.networkChecked === false;
  const none = skipped ? '<span class="muted">not checked (--http-only)</span>' : '<span class="muted">none</span>';
  const network = [
    ...(analysed ? [kv('Host analysed', `${escapeHtml(analysed)} <span class="muted">(after redirect)</span>`)] : []),
    kv('CNAME chain', cnames.length ? escapeHtml(cnames.join(' → ')) : none),
    kv('Resolved IPs', ips.length ? `${escapeHtml(ips.join(', '))} ${copyButton(ips.join(', '))}` : none),
    ...(uniqueAsns(r).length
      ? [kv('Network (ASN)', uniqueAsns(r).map((e) => `${escapeHtml(formatAsn(e))} <span class="badge ${(ASN_KIND[e.kind] ?? ASN_KIND.other).cls}">${escapeHtml((ASN_KIND[e.kind] ?? { label: 'unclassified' }).label)}</span>`).join('<br>'))]
      : []),
    kv('Edge evidence', [...(r.dns?.cnameProviderMatches ?? []).map((p) => `CNAME: ${p}`), ...(r.dns?.ipProviderMatches ?? []).map((p) => `IP range: ${p}`), ...(r.dns?.asnProviderMatches ?? []).map((p) => `ASN: ${p}`), ...(tls.providerMatches ?? []).map((p) => `TLS cert: ${p}`)].map(escapeHtml).join('<br>') || none),
    kv(`TLS certificate${r.tlsPort && r.tlsPort !== 443 ? ` (port ${r.tlsPort})` : ''}`, tls.issuer
      ? `${escapeHtml(tls.issuer)}${(tls.weakProviderMatches ?? []).length ? ` <span class="muted">(${tls.originCertificate ? 'origin-server certificate' : tls.untrusted ? 'certificate does not validate' : 'issuer proves no CDN edge'} — not counted)</span>` : ''}`
      : skipped ? none : '<span class="muted">not checked or unavailable</span>'),
    kv(jarmLabel, jarm ? `<code class="hash">${escapeHtml(jarm)}</code> ${copyButton(jarm)}` : `<span class="muted">${escapeHtml(JARM_EMPTY[r.jarmIntel?.method] ?? 'no response')}</span>`)
  ].join('');

  const reasons = r.http?.reasons ?? [];
  const reasonsHtml = reasons.length
    ? `<ul class="reasons">${reasons.map((x) => `<li><span class="r-cat">${escapeHtml(x.category)}</span> ${escapeHtml(x.message)}</li>`).join('')}</ul>`
    : '<p class="muted">No signature matched and no blocking was observed.</p>';

  const findings = [...(r.discrepancies ?? [])].sort((a, b) => (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0));
  const findingsHtml = findings.length
    ? `<ul class="findings">${findings
        .map((d) => `<li class="sev-border-${escapeHtml(d.severity)}">${severityBadge(d.severity)} <code>${escapeHtml(d.code)}</code><p>${escapeHtml(d.message)}</p>${guidanceHtml(d)}</li>`)
        .join('')}</ul>`
    : '<p class="muted">No cross-layer findings.</p>';

  let portsHtml = '';
  if (r.nmapScan?.error) {
    portsHtml = `<h4>Open ports <span class="muted">(${escapeHtml(r.nmapScan.scanner || 'nmap')})</span></h4><p class="muted">Port scan failed: ${escapeHtml(r.nmapScan.error)}</p>`;
  } else if (r.nmapScan) {
    const ports = r.nmapScan.hosts?.[0]?.ports ?? [];
    portsHtml = `<h4>Open ports <span class="muted">(${escapeHtml(r.nmapScan.scanner || 'nmap')})</span></h4>${
      ports.length
        ? `<div class="ports">${ports
            .map((p) => {
              const svc = p.service ? `${p.portid}/${p.service}` : `${p.portid}/tcp`;
              const ver = [p.product, p.version].filter(Boolean).join(' ') || p.extrainfo;
              return `<span class="port">${escapeHtml(svc)}${ver ? ` <small>${escapeHtml(ver)}</small>` : ''}</span>`;
            })
            .join('')}</div>`
        : '<p class="muted">No open ports found.</p>'
    }`;
  }

  return `<details class="detail risk-edge-${escapeHtml(String(r.risk).toLowerCase())}" id="${id}"${openByDefault ? ' open' : ''}>
    <summary>
      <span class="d-target">${escapeHtml(r.target)}</span>
      ${verdictBadge(v)} ${riskBadge(r.risk)}
      <span class="d-conf">${r.confidence ?? 0}%</span>
    </summary>
    <div class="d-body">
      <div class="d-grid">
        <div>
          <h4>Confidence ${r.confidence ?? 0}%</h4>
          ${confidenceBar(r)}
          ${evidenceList(r)}
          <h4>Findings</h4>
          ${findingsHtml}
          <h4>Detection reasons</h4>
          ${reasonsHtml}
        </div>
        <div>
          <h4>Network</h4>
          <dl class="kvs">${network}</dl>
          ${portsHtml}
        </div>
      </div>
      ${renderMailSection(r)}
    </div>
  </details>`;
}

function renderDetails(results, ids) {
  // Worst first: critical/high risk, then the rest, failed scans last.
  const order = results
    .map((r, i) => ({ r, i }))
    .sort((a, b) => (b.r.ok ? RISK_ORDER[b.r.risk] ?? 0 : -1) - (a.r.ok ? RISK_ORDER[a.r.risk] ?? 0 : -1));
  let opened = 0;
  const cards = order
    .map(({ r, i }) => {
      const open = r.ok && RISK_ORDER[r.risk] >= RISK_ORDER.High && opened < OPEN_BY_DEFAULT_LIMIT;
      if (open) opened++;
      return renderDetail(r, ids[i], open);
    })
    .join('');
  return `<section>
    <div class="details-head">
      <h2>Target details</h2>
      <div>
        <button type="button" class="btn" id="expand-all">Expand all</button>
        <button type="button" class="btn" id="collapse-all">Collapse all</button>
      </div>
    </div>
    ${cards}
  </section>`;
}

// ---------------------------------------------------------------------------
// Page
// ---------------------------------------------------------------------------

const CSS = `
:root{--bg:#f6f7fb;--card:#fff;--text:#0f172a;--muted:#64748b;--border:#e2e8f0;--soft:#f1f5f9;--accent:#2563eb;--accent2:#7c3aed;--shadow:0 1px 2px rgba(15,23,42,.06),0 4px 16px rgba(15,23,42,.04)}
html[data-theme=dark]{--bg:#0b1020;--card:#121a2e;--text:#e2e8f0;--muted:#94a3b8;--border:#24304a;--soft:#18223a;--accent:#60a5fa;--accent2:#a78bfa;--shadow:0 1px 2px rgba(0,0,0,.4)}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:1240px;margin:0 auto;padding:28px 20px 40px}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
code,.hash{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}
h1{margin:0;font-size:26px;letter-spacing:-.02em}
h1 .brand{background:linear-gradient(90deg,var(--accent),var(--accent2));-webkit-background-clip:text;background-clip:text;color:transparent}
h2{font-size:17px;margin:0 0 14px}h3{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:0 0 12px}
h4{font-size:13px;margin:18px 0 8px}h4:first-child{margin-top:0}
.muted{color:var(--muted)}.err{color:#dc2626}
header{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;flex-wrap:wrap;margin-bottom:22px}
.meta{color:var(--muted);font-size:13px;margin-top:6px}
.meta .note{display:inline-block;margin-left:6px;padding:1px 8px;border-radius:999px;background:var(--soft);border:1px solid var(--border)}
.actions{display:flex;gap:8px}
.btn{font:inherit;font-size:13px;padding:7px 12px;border-radius:8px;border:1px solid var(--border);background:var(--card);color:var(--text);cursor:pointer}
.btn:hover{border-color:var(--accent)}
.card{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:20px;box-shadow:var(--shadow);margin-bottom:18px}
.stats{display:grid;grid-template-columns:repeat(5,1fr);gap:14px;margin-bottom:18px}
.stat{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:16px 18px;box-shadow:var(--shadow);position:relative;overflow:hidden}
.stat:before{content:"";position:absolute;inset:0 0 auto 0;height:3px;background:linear-gradient(90deg,var(--accent),var(--accent2))}
.stat-bad:before{background:#dc2626}.stat-warn:before{background:#eab308}.stat-good:before{background:#22c55e}
.stat-value{font-size:28px;font-weight:700;letter-spacing:-.02em}.stat-bad .stat-value{color:#dc2626}
.stat-label{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}
.key-list,.findings,.reasons{list-style:none;margin:0;padding:0}
.kf,.findings li{border-left:4px solid var(--border);background:var(--soft);border-radius:8px;padding:10px 12px;margin-bottom:8px}
.kf p,.findings p{margin:6px 0 0;color:var(--muted)}
.findings .guidance{margin-top:6px;font-size:.9em}.findings .guidance summary{cursor:pointer;color:var(--muted)}.findings .guidance ul{margin:4px 0 4px 18px;padding:0}.findings .guidance li{border:0;background:none;padding:0;margin:2px 0}
.kf-target{font-weight:600;margin:0 6px}.kf-code{color:var(--muted)}
.all-clear{margin:0;padding:12px 14px;border-radius:8px;background:rgba(34,197,94,.1);color:#15803d}
html[data-theme=dark] .all-clear{color:#4ade80}
.sev-border-critical{border-left-color:#dc2626!important}.sev-border-high{border-left-color:#f97316!important}.sev-border-medium{border-left-color:#eab308!important}.sev-border-info{border-left-color:#0ea5e9!important}.sev-border-ok{border-left-color:#22c55e!important}
.charts{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin-bottom:18px}
.charts .card{margin:0}.chart svg{max-width:100%;height:auto}
.donut-row{display:flex;align-items:center;gap:16px;flex-wrap:wrap}
.legend{display:grid;gap:4px;font-size:13px}.legend-item{display:flex;align-items:center;gap:6px}
.dot{width:10px;height:10px;border-radius:3px;display:inline-block}
svg text{fill:var(--text)}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:600;white-space:nowrap;border:1px solid transparent}
.v-detected{background:rgba(37,99,235,.12);color:#1d4ed8;border-color:rgba(37,99,235,.25)}
.v-generic{background:rgba(124,58,237,.12);color:#6d28d9;border-color:rgba(124,58,237,.25)}
.v-edge{background:rgba(8,145,178,.12);color:#0e7490;border-color:rgba(8,145,178,.3)}
.v-inconclusive{background:rgba(234,179,8,.15);color:#a16207;border-color:rgba(234,179,8,.3)}
.v-none{background:var(--soft);color:var(--muted);border-color:var(--border)}
.v-failed{background:rgba(148,163,184,.15);color:var(--muted);border:1px dashed var(--muted)}
.risk-critical,.sev-critical{background:#dc2626;color:#fff}
.risk-high,.sev-high{background:rgba(249,115,22,.15);color:#c2410c;border-color:rgba(249,115,22,.35)}
.risk-medium,.sev-medium{background:rgba(234,179,8,.15);color:#a16207;border-color:rgba(234,179,8,.35)}
.risk-not{background:var(--soft);color:var(--muted);border-color:var(--border);border-style:dashed}
.risk-low,.sev-ok{background:rgba(34,197,94,.12);color:#15803d;border-color:rgba(34,197,94,.3)}
.sev-info{background:rgba(14,165,233,.12);color:#0369a1;border-color:rgba(14,165,233,.3)}
html[data-theme=dark] .v-detected{color:#93c5fd}html[data-theme=dark] .v-generic{color:#c4b5fd}html[data-theme=dark] .v-edge{color:#67e8f9}html[data-theme=dark] .v-inconclusive,html[data-theme=dark] .risk-medium,html[data-theme=dark] .sev-medium{color:#fde047}
html[data-theme=dark] .risk-high,html[data-theme=dark] .sev-high{color:#fdba74}html[data-theme=dark] .risk-low,html[data-theme=dark] .sev-ok{color:#86efac}html[data-theme=dark] .sev-info{color:#7dd3fc}
.flag{display:inline-block;font:11.5px ui-monospace,Menlo,Consolas,monospace;padding:1px 6px;border-radius:5px;margin:1px 0;border:1px solid transparent}
.table-head{display:flex;justify-content:space-between;align-items:flex-end;gap:12px;flex-wrap:wrap;margin-bottom:12px}
.table-head h2{margin:0}
.toolbar{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
#q{font:inherit;padding:7px 12px;border-radius:8px;border:1px solid var(--border);background:var(--soft);color:var(--text);min-width:240px}
.chips{display:flex;gap:6px;flex-wrap:wrap}
.chip{font:inherit;font-size:12.5px;padding:5px 11px;border-radius:999px;border:1px solid var(--border);background:var(--card);color:var(--text);cursor:pointer}
.chip.active{background:var(--accent);border-color:var(--accent);color:#fff}
.table-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse}
th{font-size:11.5px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);text-align:left;padding:9px 10px;border-bottom:1px solid var(--border);white-space:nowrap}
th[data-sort]{cursor:pointer;user-select:none}th[data-sort]:hover{color:var(--text)}
th[aria-sort=ascending]:after{content:" ▲"}th[aria-sort=descending]:after{content:" ▼"}
td{padding:10px;border-bottom:1px solid var(--border);vertical-align:middle}
tbody tr{cursor:pointer}tbody tr:hover{background:var(--soft)}
.t-target a{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px;color:var(--text);font-weight:600}
.t-wafs{max-width:260px}
.conf-cell{display:flex;align-items:center;gap:8px;min-width:150px}.conf-cell b{width:40px;text-align:right}
.cbar{flex:1;display:flex;height:8px;border-radius:999px;background:var(--soft);overflow:hidden;border:1px solid var(--border);min-width:90px}
.cbar span{height:100%}
.cbar-legend{font-size:12px;color:var(--muted);display:flex;gap:12px;flex-wrap:wrap;margin-top:6px}
.cbar-legend i,.bd-item i{display:inline-block;width:9px;height:9px;border-radius:2px;margin-right:4px;vertical-align:middle}
.table-count{margin:10px 0 0;font-size:12.5px}
.breakdown{display:flex;flex-wrap:wrap;gap:6px 14px;margin-top:8px;font-size:12.5px}.bd-zero{opacity:.5}
.details-head{display:flex;justify-content:space-between;align-items:center;margin:26px 0 12px}.details-head h2{margin:0}
.detail{background:var(--card);border:1px solid var(--border);border-left:4px solid var(--border);border-radius:12px;margin-bottom:10px;box-shadow:var(--shadow)}
.risk-edge-critical{border-left-color:#dc2626}.risk-edge-high{border-left-color:#f97316}.risk-edge-medium{border-left-color:#eab308}.risk-edge-low{border-left-color:#22c55e}
.detail:target{outline:2px solid var(--accent);outline-offset:2px}
summary{list-style:none;display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:13px 16px;cursor:pointer}
summary::-webkit-details-marker{display:none}
summary:before{content:"▸";color:var(--muted);transition:transform .15s}details[open] summary:before{transform:rotate(90deg)}
.d-target{font-family:ui-monospace,Menlo,Consolas,monospace;font-weight:600;margin-right:auto}
.d-conf{font-weight:700;min-width:44px;text-align:right}
.d-body{padding:4px 18px 18px;border-top:1px solid var(--border)}
.d-grid{display:grid;grid-template-columns:1.1fr 1fr;gap:24px;padding-top:14px}
.kvs{margin:0;display:grid;gap:8px}.kv{display:grid;grid-template-columns:130px 1fr;gap:10px}
.kv dt{color:var(--muted);font-size:12.5px}.kv dd{margin:0;word-break:break-word;font-size:13px}
.hash{background:var(--soft);padding:2px 6px;border-radius:5px;word-break:break-all}
.copy{font:11px system-ui,sans-serif;padding:1px 7px;border-radius:5px;border:1px solid var(--border);background:var(--card);color:var(--muted);cursor:pointer;margin-left:4px}
.copy:hover{color:var(--accent);border-color:var(--accent)}.copy.done{color:#16a34a;border-color:#16a34a}
.reasons li{padding:4px 0;font-size:13px}.r-cat{font-weight:600}
.ports{display:flex;flex-wrap:wrap;gap:6px}.port{font:12.5px ui-monospace,Menlo,Consolas,monospace;padding:3px 8px;border-radius:6px;background:var(--soft);border:1px solid var(--border)}.port small{color:var(--muted)}
footer{margin-top:30px;text-align:center;font-size:12px;color:var(--muted);line-height:1.7}
.t-asn{font-size:11.5px;color:var(--muted);margin-top:2px}
.t-asn .asn-other{color:#b45309}html[data-theme=dark] .t-asn .asn-other{color:#fbbf24}
.badge.asn-edge{background:rgba(37,99,235,.12);color:#1d4ed8;border-color:rgba(37,99,235,.25)}
.badge.asn-cloud{background:var(--soft);color:var(--muted);border-color:var(--border)}
.badge.asn-other{background:rgba(234,179,8,.15);color:#a16207;border-color:rgba(234,179,8,.3)}
.badge.asn-edge,.badge.asn-cloud,.badge.asn-other{font-size:11px;padding:1px 7px;margin-left:4px}
html[data-theme=dark] .badge.asn-edge{color:#93c5fd}html[data-theme=dark] .badge.asn-other{color:#fde047}
.why{margin:8px 0 6px;font-size:13px}
.evidence{list-style:none;margin:0 0 6px;padding:0;font-size:12.5px}
.evidence li{display:grid;grid-template-columns:12px 120px 112px 1fr 52px;gap:8px;align-items:center;padding:4px 0;border-bottom:1px dashed var(--border)}
.evidence i{width:9px;height:9px;border-radius:2px}.ev-label{font-weight:600}.ev-detail{color:var(--muted)}.ev-pts{text-align:right;font-weight:600}
.state{font-size:11px;font-weight:600;padding:1px 7px;border-radius:999px;text-align:center;border:1px solid var(--border);background:var(--soft);color:var(--muted)}
.st-matched{background:rgba(34,197,94,.12);color:#15803d;border-color:rgba(34,197,94,.3)}
.st-partial{background:rgba(234,179,8,.15);color:#a16207;border-color:rgba(234,179,8,.3)}
.st-failed{background:rgba(220,38,38,.1);color:#b91c1c;border-color:rgba(220,38,38,.3);border-style:dashed}
.st-not_checked,.st-not_applicable{border-style:dashed}
html[data-theme=dark] .st-matched{color:#86efac}html[data-theme=dark] .st-partial{color:#fde047}html[data-theme=dark] .st-failed{color:#fca5a5}
.limits{margin:4px 0 0;padding-left:18px;font-size:12px;color:var(--muted)}
.infra{margin-top:18px;padding-top:14px;border-top:1px solid var(--border)}
.infra-grid{display:grid;grid-template-columns:1fr 1fr;gap:24px}
.d-grid>div,.infra-grid>div{min-width:0}
.mini td{word-break:break-word}.mini .badge{white-space:normal}
h5{font-size:12.5px;margin:12px 0 6px}h5:first-child{margin-top:0}
.mini{width:100%;font-size:12.5px}.mini tbody tr{cursor:default}.mini tbody tr:hover{background:none}.mini th,.mini td{padding:4px 6px}.mono{font-family:ui-monospace,Menlo,Consolas,monospace}
.spf{display:block;background:var(--soft);padding:6px 8px;border-radius:6px;word-break:break-all;margin-bottom:6px}
.badge.tp{background:var(--soft);color:var(--muted);border-color:var(--border);font-size:11px}
.hint-head{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:8px;font-weight:600}
.hint-high{background:#ea580c;color:#fff}.hint-moderate{background:rgba(234,179,8,.18);color:#a16207;border-color:rgba(234,179,8,.35)}
.hint-low{background:rgba(14,165,233,.12);color:#0369a1;border-color:rgba(14,165,233,.3)}
.hint-none,.hint-not_applicable,.hint-unknown,.hint-incomplete{background:var(--soft);color:var(--muted);border-color:var(--border)}
html[data-theme=dark] .hint-moderate{color:#fde047}html[data-theme=dark] .hint-low{color:#7dd3fc}
.cands{list-style:none;margin:0;padding:0}.cands li{padding:8px 10px;margin-bottom:6px;border-radius:8px;background:var(--soft);font-size:13px}
.reasons-inline{font-size:12px;margin-top:3px}
.mini-details summary{padding:4px 0;font-size:12px;color:var(--muted)}.mini-details summary:before{content:""}
.hidden{display:none!important}
@media (max-width:1000px){.stats{grid-template-columns:repeat(2,1fr)}.charts{grid-template-columns:1fr}.d-grid,.infra-grid{grid-template-columns:1fr}.evidence li{grid-template-columns:12px 1fr auto;}.evidence .ev-detail{grid-column:2/4}.ev-pts{display:none}}
@media print{
  :root,html[data-theme=dark]{--bg:#fff;--card:#fff;--text:#000;--muted:#555;--border:#ccc;--soft:#f4f4f4;--shadow:none}
  .actions,.toolbar,.details-head .btn,.copy,.cbar-legend{display:none!important}
  .wrap{max-width:none;padding:0}.card,.detail,.stat{break-inside:avoid}
  .hidden{display:table-row!important}
  summary:before{display:none}
  *{-webkit-print-color-adjust:exact;print-color-adjust:exact}
}`;

// Inline script: progressive enhancement only. Reads data-* attributes and
// toggles classes/attributes; never inserts HTML built from scan data.
const SCRIPT = `
(function(){
  var root=document.documentElement;
  function store(k,v){try{if(v===undefined)return localStorage.getItem(k);localStorage.setItem(k,v);}catch(e){return null;}}
  var saved=store('wafsniffer-theme');
  var theme=saved||(window.matchMedia&&matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light');
  var tbtn=document.getElementById('theme');
  function applyTheme(t){root.setAttribute('data-theme',t);if(tbtn)tbtn.textContent=t==='dark'?'Light mode':'Dark mode';}
  applyTheme(theme);
  if(tbtn)tbtn.addEventListener('click',function(){theme=theme==='dark'?'light':'dark';applyTheme(theme);store('wafsniffer-theme',theme);});
  var pbtn=document.getElementById('print');if(pbtn)pbtn.addEventListener('click',function(){window.print();});

  var tbody=document.querySelector('#results tbody');
  var rows=tbody?Array.prototype.slice.call(tbody.rows):[];
  var q=document.getElementById('q'),count=document.getElementById('count');
  var filter='all';
  function matches(r){
    var g=r.getAttribute('data-group'),v=r.getAttribute('data-vkey');
    if(filter==='issues'&&g!=='issues')return false;
    if(filter==='failed'&&g!=='failed')return false;
    if(filter==='waf'&&v!=='detected'&&v!=='generic')return false;
    if(filter==='inconclusive'&&v!=='inconclusive')return false;
    if(filter==='hints'&&r.getAttribute('data-hint')!=='yes')return false;
    var term=(q&&q.value||'').trim().toLowerCase();
    return !term||r.getAttribute('data-search').indexOf(term)!==-1;
  }
  function refresh(){var n=0;rows.forEach(function(r){var ok=matches(r);r.classList.toggle('hidden',!ok);if(ok)n++;});if(count)count.textContent='Showing '+n+' of '+rows.length;}
  if(q)q.addEventListener('input',refresh);
  document.querySelectorAll('.chip').forEach(function(c){c.addEventListener('click',function(){
    document.querySelectorAll('.chip').forEach(function(x){x.classList.remove('active');});
    c.classList.add('active');filter=c.getAttribute('data-filter');refresh();});});

  var sortKey='risk',sortDir=-1;
  function sortRows(){
    var heads=document.querySelectorAll('th[data-sort]');
    heads.forEach(function(h){h.removeAttribute('aria-sort');if(h.getAttribute('data-sort')===sortKey)h.setAttribute('aria-sort',sortDir===1?'ascending':'descending');});
    rows.sort(function(a,b){
      var x=a.getAttribute('data-'+sortKey),y=b.getAttribute('data-'+sortKey);
      if(sortKey!=='target'){x=+x;y=+y;}
      if(x<y)return -sortDir;if(x>y)return sortDir;
      return +b.getAttribute('data-conf')-+a.getAttribute('data-conf');
    });
    rows.forEach(function(r){tbody.appendChild(r);});
  }
  document.querySelectorAll('th[data-sort]').forEach(function(h){h.addEventListener('click',function(){
    var k=h.getAttribute('data-sort');
    if(k===sortKey)sortDir=-sortDir;else{sortKey=k;sortDir=k==='target'?1:-1;}
    sortRows();});});
  if(tbody)sortRows();

  function openTarget(hash){var el=hash&&document.getElementById(hash.slice(1));if(el&&el.tagName==='DETAILS'){el.open=true;el.scrollIntoView({behavior:'smooth',block:'start'});}}
  rows.forEach(function(r){r.addEventListener('click',function(e){if(e.target.closest('a'))return;var h=r.getAttribute('data-href');history.replaceState(null,'',h);openTarget(h);});});
  document.querySelectorAll('a[href^="#t-"]').forEach(function(a){a.addEventListener('click',function(){setTimeout(function(){openTarget(a.getAttribute('href'));},0);});});
  if(location.hash)openTarget(location.hash);

  var all=document.querySelectorAll('details.detail');
  var ex=document.getElementById('expand-all'),co=document.getElementById('collapse-all');
  if(ex)ex.addEventListener('click',function(){all.forEach(function(d){d.open=true;});});
  if(co)co.addEventListener('click',function(){all.forEach(function(d){d.open=false;});});
  var before=[];
  var everything=document.querySelectorAll('details');
  window.addEventListener('beforeprint',function(){before=[];everything.forEach(function(d){before.push(d.open);d.open=true;});});
  window.addEventListener('afterprint',function(){everything.forEach(function(d,i){d.open=before[i];});});

  function fallbackCopy(t){var ta=document.createElement('textarea');ta.value=t;ta.style.position='fixed';ta.style.opacity='0';document.body.appendChild(ta);ta.select();try{document.execCommand('copy');}catch(e){}document.body.removeChild(ta);}
  document.querySelectorAll('.copy').forEach(function(b){b.addEventListener('click',function(e){
    e.stopPropagation();var t=b.getAttribute('data-copy');
    var done=function(){b.textContent='copied';b.classList.add('done');setTimeout(function(){b.textContent='copy';b.classList.remove('done');},1200);};
    if(navigator.clipboard&&window.isSecureContext){navigator.clipboard.writeText(t).then(done,function(){fallbackCopy(t);done();});}else{fallbackCopy(t);done();}
  });});
})();`;

// Only this exact script may run (v2.11.0: was 'unsafe-inline'). Even if
// some scan data ever escaped escapeHtml(), an injected <script> would be
// blocked by the browser. Styles keep 'unsafe-inline': the report needs
// inline style attributes for its bars, and CSS can't run code.
const SCRIPT_HASH = `sha256-${createHash('sha256').update(SCRIPT).digest('base64')}`;

export function renderHtmlReport(results, meta = {}) {
  const summary = toExecutiveSummary(results);
  const ids = results.map((_, i) => `t-${i + 1}`);
  const generated = formatUtc(new Date());
  const httpOnly = meta.http_only === true;
  const usedEmbeddedRanges = results.some((r) => r.ok && (r.dns?.ipProviderMatches ?? []).some((p) => Object.hasOwn(EMBEDDED_RANGES, p)));

  return `<!DOCTYPE html>
<html lang="en" data-theme="light">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src '${SCRIPT_HASH}'; img-src data:; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<meta name="generator" content="${TOOL_NAME} ${escapeHtml(VERSION)}">
<title>${TOOL_NAME} — WAF Detection Report</title>
<style>${CSS}</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1><span class="brand">${TOOL_NAME}</span> WAF Detection Report</h1>
      <div class="meta">Generated ${escapeHtml(generated)} · ${TOOL_NAME} v${escapeHtml(VERSION)} · ${results.length} target${results.length === 1 ? '' : 's'}${
        httpOnly ? '<span class="note">HTTP-only mode: DNS, TLS and JARM were not checked; risk not assessed</span>' : ''
      }${
        // v2.18.0 (external review O-07)
        meta.passive === true ? '<span class="note">Passive mode: one normal request per target, no attack probes — blocking not tested</span>' : ''
      }${meta.asn_source ? `<span class="note">ASN source: ${escapeHtml(meta.asn_source)}</span>` : ''}${
        meta.mail_intel ? '<span class="note">Mail intelligence (MX/SPF) on</span>' : ''
      }</div>
    </div>
    <div class="actions">
      <button type="button" class="btn" id="print">Print / PDF</button>
      <button type="button" class="btn" id="theme">Dark mode</button>
    </div>
  </header>

  ${renderStats(summary, results)}
  ${renderKeyFindings(results, ids)}
  ${renderCharts(results, summary)}
  ${renderTable(results, ids)}
  ${renderDetails(results, ids)}

  <footer>
    Only scan systems you own or are explicitly authorized to test.<br>
    Confidence measures how strongly the evidence points to a WAF/CDN; risk is a separate security-posture judgment.
    ${usedEmbeddedRanges ? `<br>IP-range data snapshot: ${escapeHtml(RANGES_SNAPSHOT_DATE)} — ranges drift over time; treat matches as a signal, not ground truth.` : ''}
  </footer>
</div>
<script>${SCRIPT}</script>
</body>
</html>`;
}
