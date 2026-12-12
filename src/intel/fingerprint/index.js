/**
 * Derived from salesforce/jarm — Copyright (c) 2020, Salesforce.com, Inc.
 * All rights reserved. Licensed under BSD-3-Clause; see THIRD_PARTY_LICENSES.md.
 *
 * index.js — public API of the standalone tls-fingerprint module.
 *
 *   import { jarmScan, ja3sScan } from './src/index.js';
 *   const { fingerprint } = await jarmScan('example.com', 443);
 *   const { fingerprint } = await ja3sScan('example.com', 443);
 */
export { jarmScan } from './jarm.js';
export { ja3sScan } from './ja3s.js';
