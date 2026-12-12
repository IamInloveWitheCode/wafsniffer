/**
 * version.js — the single source of the tool's name and version, read from
 * package.json so banner, HTML report, JSON export and User-Agent never drift.
 */
import { readFileSync } from 'node:fs';

export const TOOL_NAME = 'wafsniffer';

export const VERSION = (() => {
  try {
    return JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
  } catch {
    return 'unknown';
  }
})();
