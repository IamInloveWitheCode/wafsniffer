/**
 * svgCharts.js
 * ----------------------------------------------------------------------------
 * Pure-JS SVG chart rendering for the HTML report — deliberately NOT using
 * Chart.js or any CDN-hosted library. A client audit deliverable should
 * open correctly offline, on an air-gapped machine, or behind a restrictive
 * corporate proxy that blocks CDN scripts — none of that is guaranteed if
 * the report depends on fetching a library at view-time. Everything here is
 * plain SVG markup computed at report-generation time.
 * ----------------------------------------------------------------------------
 */

function escapeHtml(str) {
  return String(str ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

/**
 * Donut chart from a set of labeled counts.
 * @param {Array<{label: string, value: number, color: string}>} segments
 * @param {object} [opts]
 */
export function renderDonutChart(segments, opts = {}) {
  const { size = 180, strokeWidth = 28 } = opts;
  const total = segments.reduce((sum, s) => sum + s.value, 0);
  const radius = (size - strokeWidth) / 2;
  const cx = size / 2;
  const cy = size / 2;
  const circumference = 2 * Math.PI * radius;

  if (total === 0) {
    return `<svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}">
      <circle cx="${cx}" cy="${cy}" r="${radius}" fill="none" stroke="#e5e7eb" stroke-width="${strokeWidth}"/>
      <text x="${cx}" y="${cy}" text-anchor="middle" dominant-baseline="middle" font-size="13" fill="#9ca3af">No data</text>
    </svg>`;
  }

  let offset = 0;
  const arcs = segments
    .filter((s) => s.value > 0)
    .map((s) => {
      const fraction = s.value / total;
      const dashLength = fraction * circumference;
      const dashArray = `${dashLength} ${circumference - dashLength}`;
      const dashOffset = -offset;
      offset += dashLength;
      return `<circle cx="${cx}" cy="${cy}" r="${radius}" fill="none" stroke="${s.color}" stroke-width="${strokeWidth}"
        stroke-dasharray="${dashArray}" stroke-dashoffset="${dashOffset}" transform="rotate(-90 ${cx} ${cy})">
        <title>${escapeHtml(s.label)}: ${s.value}</title>
      </circle>`;
    })
    .join('\n');

  return `<svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}">
    ${arcs}
    <text x="${cx}" y="${cy - 6}" text-anchor="middle" font-size="22" font-weight="700" fill="#111827">${total}</text>
    <text x="${cx}" y="${cy + 14}" text-anchor="middle" font-size="11" fill="#6b7280">target${total === 1 ? '' : 's'}</text>
  </svg>`;
}

/** Legend list to pair with a donut/bar chart. */
export function renderLegend(segments) {
  return `<div class="legend">${segments
    .map(
      (s) =>
        `<div class="legend-item"><span class="dot" style="background:${s.color}"></span>${escapeHtml(s.label)} <strong>${s.value}</strong></div>`
    )
    .join('')}</div>`;
}

/**
 * Horizontal bar chart — good for vendor distribution / per-target values
 * where labels are text (vs. a time series).
 * @param {Array<{label: string, value: number, color?: string}>} bars
 */
export function renderHorizontalBarChart(bars, opts = {}) {
  const { width = 480, barHeight = 22, gap = 10, labelWidth = 160, color = '#3b82f6', maxLabelChars = 24 } = opts;
  if (bars.length === 0) {
    return `<p class="chart-empty">No data.</p>`;
  }
  const maxValue = Math.max(...bars.map((b) => b.value), 1);
  const chartWidth = width - labelWidth - 50;
  const height = bars.length * (barHeight + gap);

  const rows = bars
    .map((b, i) => {
      const y = i * (barHeight + gap);
      const barLen = Math.max((b.value / maxValue) * chartWidth, 2);
      const label = b.label.length > maxLabelChars ? b.label.slice(0, maxLabelChars - 1) + '…' : b.label;
      return `
        <text x="${labelWidth - 8}" y="${y + barHeight / 2}" text-anchor="end" dominant-baseline="middle" font-size="12" fill="#374151">${escapeHtml(label)}</text>
        <rect x="${labelWidth}" y="${y}" width="${barLen}" height="${barHeight}" rx="4" fill="${b.color ?? color}">
          <title>${escapeHtml(b.label)}: ${b.value}</title>
        </rect>
        <text x="${labelWidth + barLen + 8}" y="${y + barHeight / 2}" dominant-baseline="middle" font-size="12" font-weight="600" fill="#111827">${b.value}</text>`;
    })
    .join('\n');

  return `<svg width="${width}" height="${height}" viewBox="0 0 ${width} ${height}">${rows}</svg>`;
}

/**
 * Vertical bar chart for numeric-per-target values (e.g. confidence %),
 * with a fixed 0-100 y-axis since confidence is always a percentage.
 * @param {Array<{label: string, value: number, color?: string}>} bars
 */
export function renderConfidenceBarChart(bars, opts = {}) {
  const { width = 640, height = 200, barWidth = 36, gap = 20, color = '#3b82f6', maxLabelChars = 14 } = opts;
  if (bars.length === 0) {
    return `<p class="chart-empty">No data.</p>`;
  }
  const chartHeight = height - 40; // leave room for x-axis labels
  const totalWidth = bars.length * (barWidth + gap) + gap;
  const finalWidth = Math.max(width, totalWidth);

  const gridLines = [0, 25, 50, 75, 100]
    .map((pct) => {
      const y = chartHeight - (pct / 100) * chartHeight;
      return `<line x1="0" y1="${y}" x2="${finalWidth}" y2="${y}" stroke="#f3f4f6" stroke-width="1"/>
        <text x="0" y="${y - 4}" font-size="10" fill="#9ca3af">${pct}%</text>`;
    })
    .join('\n');

  const bars_ = bars
    .map((b, i) => {
      const x = gap + i * (barWidth + gap);
      const barH = Math.max((Math.min(b.value, 100) / 100) * chartHeight, 1);
      const y = chartHeight - barH;
      const label = b.label.length > maxLabelChars ? b.label.slice(0, maxLabelChars - 1) + '…' : b.label;
      return `
        <rect x="${x}" y="${y}" width="${barWidth}" height="${barH}" rx="3" fill="${b.color ?? color}">
          <title>${escapeHtml(b.label)}: ${b.value}%</title>
        </rect>
        <text x="${x + barWidth / 2}" y="${chartHeight + 14}" text-anchor="middle" font-size="10" fill="#374151">${escapeHtml(label)}</text>
        <text x="${x + barWidth / 2}" y="${y - 6}" text-anchor="middle" font-size="11" font-weight="600" fill="#111827">${b.value}%</text>`;
    })
    .join('\n');

  return `<svg width="${finalWidth}" height="${height}" viewBox="0 0 ${finalWidth} ${height}">${gridLines}${bars_}</svg>`;
}
