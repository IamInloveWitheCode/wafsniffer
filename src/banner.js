/**
 * banner.js
 * ----------------------------------------------------------------------------
 * Prints the tool's ASCII art banner + version/author line on startup.
 * Uses `figlet` for the big title text and `chalk` for coloring.
 * Colors are skipped entirely when --no-colors is passed (see cli.js).
 * ----------------------------------------------------------------------------
 */
import figlet from 'figlet';
import chalk from 'chalk';
import { VERSION } from './version.js';

export function printBanner({ useColors = true, toStderr = false } = {}) {
  const log = toStderr ? console.error : console.log;
  const title = figlet.textSync('wafsniffer', {
    font: 'Standard',
    horizontalLayout: 'default'
  });

  if (useColors) {
    // Simple vertical gradient across the banner lines for a "cool" effect
    const colors = [chalk.red, chalk.yellow, chalk.green, chalk.cyan, chalk.blue, chalk.magenta];
    const lines = title.split('\n');
    const painted = lines
      .map((line, i) => colors[i % colors.length](line))
      .join('\n');
    log(painted);
    log(
      chalk.gray('  ') +
        chalk.bold.white('wafsniffer') +
        chalk.gray(` v${VERSION} `) +
        chalk.dim('— identify Web Application Firewalls, inspired by wafw00f')
    );
  } else {
    log(title);
    log(`  wafsniffer v${VERSION} — identify Web Application Firewalls, inspired by wafw00f`);
  }
  log(useColors ? chalk.gray('  ' + '-'.repeat(70)) : '  ' + '-'.repeat(70));
}
