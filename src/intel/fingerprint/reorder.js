/**
 * Derived from salesforce/jarm — Copyright (c) 2020, Salesforce.com, Inc.
 * All rights reserved. Licensed under BSD-3-Clause; see THIRD_PARTY_LICENSES.md.
 *
 * reorder.js
 * ----------------------------------------------------------------------------
 * Faithful port of JARM's `cipher_mung()` function (jarm.py). Despite the
 * name, this generic reordering routine is reused by the reference
 * implementation for THREE different lists: TLS cipher suites, ALPN
 * protocol lists, and the supported-TLS-versions list — each JARM probe
 * shuffles one or more of these in a specific way to elicit different
 * server behavior.
 *
 * Modes:
 *   FORWARD     - no change (handled by caller, not this function)
 *   REVERSE     - reverse the whole list
 *   TOP_HALF    - top half of the list, reversed
 *   BOTTOM_HALF - bottom half of the list, as-is
 *   MIDDLE_OUT  - interleaved outward from the center
 * ----------------------------------------------------------------------------
 */

export function reorder(list, mode) {
  const len = list.length;

  if (mode === 'REVERSE') {
    return [...list].reverse();
  }

  if (mode === 'BOTTOM_HALF') {
    return len % 2 === 1 ? list.slice(Math.floor(len / 2) + 1) : list.slice(Math.floor(len / 2));
  }

  if (mode === 'TOP_HALF') {
    const out = [];
    if (len % 2 === 1) {
      out.push(list[Math.floor(len / 2)]); // middle element goes to the top half
    }
    // reverse(list) then take its bottom half
    const reversed = reorder(list, 'REVERSE');
    return out.concat(reorder(reversed, 'BOTTOM_HALF'));
  }

  if (mode === 'MIDDLE_OUT') {
    const out = [];
    const middle = Math.floor(len / 2);
    if (len % 2 === 1) {
      out.push(list[middle]);
      for (let i = 1; i <= middle; i++) {
        out.push(list[middle + i]);
        out.push(list[middle - i]);
      }
    } else {
      for (let i = 1; i <= middle; i++) {
        out.push(list[middle - 1 + i]);
        out.push(list[middle - i]);
      }
    }
    return out;
  }

  return list; // FORWARD / unknown -> unchanged
}
