/**
 * scorer.js
 * ----------------------------------------------------------------------------
 * Turns the raw per-layer signals into two distinct numbers:
 *
 *  1. CONFIDENCE (0-100%) — "how sure are we a WAF/CDN is present and which
 *     one", a weighted combination of independent corroborating signals:
 *       CNAME match ............ 40%
 *       TLS certificate match .. 35%
 *       IP range match .......... 15%
 *       HTTP evidence ............ 10%
 *     Weights reflect reliability: CNAME assignment is something the site
 *     owner explicitly configured (hard to fake, rarely coincidental); IP
 *     ranges drift and can be shared/reused; header/body evidence is the
 *     easiest for a misconfigured or custom setup to omit or alter.
 *
 *     Two categories get PARTIAL credit based on evidence strength, not just
 *     a flat yes/no, because they aren't naturally binary:
 *       - TLS certificate: full weight for a cert-issuer match. A JARM
 *         reference-database match is DELIBERATELY EXCLUDED from this
 *         category (see below) — it used to be bundled in here, which was a
 *         category-error: JARM's reference DB only contains known
 *         malicious/C2 fingerprints (jarmReferenceDatabase.js), so a match
 *         there is evidence of a SECURITY RISK, not corroboration that a
 *         legitimate CDN/WAF vendor is present. It already correctly
 *         contributes to RISK via the discrepancy engine
 *         (KNOWN_MALICIOUS_TLS_PROFILE) — it doesn't belong in "confidence
 *         a WAF vendor was identified" too.
 *       - HTTP evidence: full weight (10%) if an actual named signature
 *         matched; half (5%) if probes were BLOCKED with no vendor
 *         identified; a quarter (2.5%) if only response differences were
 *         seen (v2.7.0 — dynamic content, validation or backend errors can
 *         cause those too, so they count least). Before v2.7.0, blocking
 *         without a body diff earned 0%, a bug.
 *     CNAME and IP-range matches remain simple yes/no: a domain's CNAME
 *     either points at a known provider's own domain or it doesn't — there
 *     is no natural partial state to weight there.
 *
 *     CNAME "not applicable": when DNS resolved the host fine but there is no
 *     CNAME at all (an apex domain, or a plain A record), the CNAME category
 *     is dropped and the remaining weights are rescaled to 100%. A site that
 *     structurally CAN'T have a CNAME shouldn't be capped at 60% for it. A
 *     CNAME that exists but points somewhere unknown still counts as 0.
 *
 *     TLS certificate: only STRONG issuer matches count (see tlsCert.js);
 *     generic public CAs like Google Trust Services don't.
 *
 *  2. RISK — a security-posture judgment, NOT the same axis as confidence.
 *     A "Low" risk result means the deployment looks consistent/expected;
 *     "Critical" means the discrepancy engine found something actionable
 *     (e.g. an origin leak, or a JARM match against a known-malicious
 *     reference fingerprint). Confidence and risk are independent: you can
 *     be very confident (95%) that a WAF exists at the HTTP layer while
 *     ALSO flagging Critical risk that it's bypassable.
 * ----------------------------------------------------------------------------
 */

const WEIGHTS = {
  cname: 0.40,
  tlsCert: 0.35,
  ipRange: 0.15,
  http: 0.10
};

const HTTP_STRENGTH_MULTIPLIER = {
  signature: 1.0, // a named WAF signature actually matched
  blocking: 0.5, // no signature, but probes got block status codes a clean same-kind request didn't
  diffOnly: 0.25, // only response differences — app logic/dynamic content can cause these too
  none: 0
};

/**
 * @param {object} signals
 * @param {boolean} signals.cnameMatch
 * @param {boolean} signals.tlsCertMatch - TLS certificate issuer match ONLY (not JARM)
 * @param {boolean} signals.ipRangeMatch
 * @param {'signature'|'blocking'|'diffOnly'|'none'} signals.httpMatchStrength
 * @param {boolean} [signals.cnameApplicable=true] false when the host has no CNAME at all
 * @returns {{ confidence: number, breakdown: object }}
 *   breakdown values are each category's share of the final score (0-1);
 *   breakdown.cname is null when the category was not applicable.
 */
/**
 * OBSERVED BLOCKING (v2.13.0)
 * ---------------------------------------------------------------------------
 * The weighted model above measures how strongly the evidence points to a
 * CDN/WAF *edge*. An on-server WAF (hosting-provider firewall, ModSecurity,
 * an appliance) has no edge footprint, so a site that blocked three
 * different attack probes used to score 8% — technically "no edge
 * evidence", but read as "probably no WAF", which was wrong.
 *
 * Probes actually being blocked is direct observation that something
 * filters traffic, whoever runs it. So it is scored as its own line of
 * evidence, and the final confidence is the STRONGER of the two:
 *
 *   a vendor's block page matched on a probe response   90%
 *   2 different probes blocked                          55%
 *   3 / 4 / 5+ different probes blocked                 65% / 75% / 85%
 *   1 blocked probe, or only response differences        0% (inconclusive)
 *
 * The two lines are not added together: blocking doesn't make an edge more
 * likely, and edge evidence doesn't make blocking more certain.
 * In the breakdown, `behaviour` is the uplift above the edge score.
 */
export function behaviourScore({ blockedProbeCount = 0, activeSignature = false } = {}) {
  if (activeSignature) return 0.9;
  if (blockedProbeCount < 2) return 0;
  return Math.min(0.85, 0.55 + 0.1 * (blockedProbeCount - 2));
}

export function computeConfidence(signals) {
  const httpMultiplier = HTTP_STRENGTH_MULTIPLIER[signals.httpMatchStrength] ?? 0;
  const cnameApplicable = signals.cnameApplicable !== false;
  const raw = {
    cname: cnameApplicable ? (signals.cnameMatch ? WEIGHTS.cname : 0) : null,
    tlsCert: signals.tlsCertMatch ? WEIGHTS.tlsCert : 0,
    ipRange: signals.ipRangeMatch ? WEIGHTS.ipRange : 0,
    http: WEIGHTS.http * httpMultiplier
  };
  const totalWeight = cnameApplicable ? 1 : 1 - WEIGHTS.cname;
  const breakdown = Object.fromEntries(
    Object.entries(raw).map(([k, v]) => [k, v === null ? null : v / totalWeight])
  );
  const edge = Object.values(breakdown).reduce((a, b) => a + (b ?? 0), 0);
  const behaviour = behaviourScore(signals);
  breakdown.behaviour = Math.max(0, behaviour - edge);
  const confidence = Math.round(Math.max(edge, behaviour) * 100);
  return { confidence, breakdown };
}

const RISK_ORDER = ['Low', 'Medium', 'High', 'Critical'];
export const RISK_LEVELS = RISK_ORDER;

/**
 * Derives a risk category from discrepancy engine flags. Takes the highest
 * (worst) severity among the flags produced, mapped onto a 4-level scale.
 * @param {Array<{severity: string}>} discrepancyFlags
 * @returns {{ risk: string, reasons: string[] }}
 */
export function computeRisk(discrepancyFlags) {
  const severityToRisk = {
    critical: 'Critical',
    high: 'High',
    medium: 'Medium',
    info: 'Low',
    ok: 'Low'
  };

  let worst = 'Low';
  const reasons = [];
  for (const flag of discrepancyFlags) {
    const mapped = severityToRisk[flag.severity] ?? 'Medium';
    reasons.push(`${flag.code}: ${flag.message}`);
    if (RISK_ORDER.indexOf(mapped) > RISK_ORDER.indexOf(worst)) {
      worst = mapped;
    }
  }

  // No flags at all (nothing detected anywhere) is its own "Low, but
  // inconclusive" case — distinguish it in the reasons for clarity.
  if (discrepancyFlags.length === 0) {
    reasons.push('No corroborating or conflicting signals found across any layer.');
  }

  return { risk: worst, reasons };
}

/**
 * Convenience wrapper combining both scores for a single target result.
 */
export function scoreTarget({ signals, discrepancyFlags }) {
  const { confidence, breakdown } = computeConfidence(signals);
  const { risk, reasons } = computeRisk(discrepancyFlags);
  return { confidence, confidenceBreakdown: breakdown, risk, riskReasons: reasons };
}
