/**
 * reasons.js
 * ----------------------------------------------------------------------------
 * Collects transparent, human-readable detection reasons during WAF/CDN analysis.
 * ----------------------------------------------------------------------------
 */

export function createReasonCollector() {
  const reasons = [];

  return {
    add(category, message, weight = 0) {
      reasons.push({ category, message, weight });
    },
    getReasons() {
      return reasons;
    },
    clear() {
      reasons.length = 0;
    }
  };
}