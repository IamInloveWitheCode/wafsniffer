/**
 * logger.js
 * ----------------------------------------------------------------------------
 * - Provides leveled, colorized console logging (info/verbose/warn/error/success).
 * - Installs global handlers for uncaughtException / unhandledRejection so the
 *   tool never dies with a raw, scary stack trace in the user's terminal.
 *   Instead: a friendly one-line message is printed, and the full technical
 *   detail (timestamp, target URL if known, stack trace) is appended to
 *   ./crash.log for later debugging / bug reports.
 * ----------------------------------------------------------------------------
 */
import fs from 'node:fs';
import path from 'node:path';
import chalk from 'chalk';

const CRASH_LOG_PATH = path.resolve(process.cwd(), 'crash.log');

class Logger {
  constructor() {
    this.useColors = true;
    this.verboseEnabled = false;
    // BUG FIX (reliability): this used to be a single `currentTarget`
    // string, which is a race condition under concurrency — with
    // --threads > 1, multiple scanTarget() calls run simultaneously, each
    // overwriting the same shared field. A crash during a concurrent scan
    // could then misattribute to whichever target happened to be the last
    // one to call setCurrentTarget(), not the one that actually crashed.
    // Tracking every currently in-flight target instead means a crash
    // report says "possible target(s) in flight" (accurate, if sometimes
    // multiple) rather than confidently naming a single, possibly wrong,
    // URL.
    this.activeTargets = new Set();
  }

  configure({ useColors = true, verbose = false } = {}) {
    this.useColors = useColors;
    this.verboseEnabled = verbose;
  }

  /** Call when a target's scan begins. */
  addActiveTarget(url) {
    if (url) this.activeTargets.add(url);
  }

  /** Call when a target's scan ends (success OR failure) — always in a finally block. */
  removeActiveTarget(url) {
    this.activeTargets.delete(url);
  }

  _paint(fn, text) {
    return this.useColors ? fn(text) : text;
  }

  // v2.18.0 (external review O-09): with "-o -" the report goes to stdout
  // and every log line to stderr, so the report can be piped.
  _out(line) {
    if (this.toStderr) console.error(line);
    else console.log(line);
  }

  info(msg) {
    this._out(this._paint(chalk.cyan, '[*]') + ' ' + msg);
  }

  success(msg) {
    this._out(this._paint(chalk.green, '[+]') + ' ' + msg);
  }

  warn(msg) {
    this._out(this._paint(chalk.yellow, '[!]') + ' ' + msg);
  }

  error(msg) {
    console.error(this._paint(chalk.red, '[-]') + ' ' + msg);
  }

  verbose(msg) {
    if (!this.verboseEnabled) return;
    this._out(this._paint(chalk.gray, '[verbose]') + ' ' + this._paint(chalk.gray, msg));
  }

  /**
   * Appends a structured crash record to crash.log. Never throws — logging
   * failures must not cascade into a second crash.
   */
  logCrash({ error, kind, target }) {
    const timestamp = new Date().toISOString();
    const targetLine = target
      ? target
      : this.activeTargets.size > 0
        ? `unknown — possible target(s) in flight: ${[...this.activeTargets].join(', ')}`
        : '(unknown)';
    const record = [
      '='.repeat(80),
      `Timestamp : ${timestamp}`,
      `Kind      : ${kind}`,
      `Target URL: ${targetLine}`,
      `Message   : ${error?.message ?? String(error)}`,
      `Stack     :`,
      error?.stack ?? '(no stack trace available)',
      '='.repeat(80),
      ''
    ].join('\n');

    try {
      fs.appendFileSync(CRASH_LOG_PATH, record + '\n');
      return true;
    } catch (writeErr) {
      // Last resort — if we can't even write the crash log, tell the user
      // directly instead of failing silently.
      console.error(
        this._paint(chalk.red, '[-]') +
          ` Failed to write crash.log: ${writeErr.message}`
      );
      // The record itself, so the details aren't lost (v2.16.2).
      console.error(record);
      return false;
    }
  }
}

export const logger = new Logger();

/**
 * Installs process-wide safety nets. Call once, early, from cli.js.
 */
export function installCrashHandlers() {
  // After an uncaught error the process is in an unknown state, so it
  // really is stopped (process.exit) — previously it only set exitCode and
  // kept running, so the "scan was stopped" message wasn't true and a broken
  // scan could keep going or hang with open sockets/timers.
  process.on('uncaughtException', (error) => {
    const written = logger.logCrash({ error, kind: 'uncaughtException' });
    logger.error('An unexpected error occurred and the scan was stopped.');
    // Only claim the file was written when it was (v2.16.2).
    if (written) logger.error(`Details were written to ${chalk.underline(CRASH_LOG_PATH)}`);
    process.exit(1);
  });

  process.on('unhandledRejection', (reason) => {
    const error = reason instanceof Error ? reason : new Error(String(reason));
    const written = logger.logCrash({ error, kind: 'unhandledRejection' });
    logger.error('An unexpected async error occurred and the scan was stopped.');
    if (written) logger.error(`Details were written to ${chalk.underline(CRASH_LOG_PATH)}`);
    process.exit(1);
  });
}

export { CRASH_LOG_PATH };
