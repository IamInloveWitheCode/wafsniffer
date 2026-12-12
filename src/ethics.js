/**
 * ethics.js
 * ----------------------------------------------------------------------------
 * Authorization confirmation gate. This tool does active reconnaissance
 * (probes designed to trigger WAF blocking rules, raw TLS handshake
 * manipulation, and optionally multi-host CIDR sweeps) — the same category
 * of tooling as nmap/sqlmap/wafw00f, all of which require the operator to
 * take responsibility for authorization before running.
 *
 * Enforcement points:
 *   - Any scan at all: requires either an interactive confirmation or the
 *     --i-have-permission flag (for CI/non-interactive use).
 *   - CIDR/range scans: additionally enforced inside scannerPipeline.js,
 *     which refuses to expand a CIDR block without permissionConfirmed.
 * ----------------------------------------------------------------------------
 */
import readline from 'node:readline';

const DISCLAIMER = `
This tool performs ACTIVE reconnaissance against the target(s) you specify:
  - Sends probes designed to trigger WAF/IDS blocking rules
  - Sends raw, non-standard TLS handshakes (JARM fingerprinting)
  - May resolve and scan entire IP ranges if a CIDR block is given
  - With --nmap, runs a TCP port/service scan against each target

Only run this against systems you OWN or are EXPLICITLY AUTHORIZED to test.
Unauthorized scanning may violate laws (e.g. the U.S. Computer Fraud and
Abuse Act, UK Computer Misuse Act, or equivalent) and most Acceptable Use
Policies, even for "read-only" fingerprinting like this.
`;

// v2.18.0 (external review O-08): --passive sends neither probes nor JARM.
// v2.18.1 (O-16): the text follows the options actually in use.
function passiveDisclaimer({ httpOnly = false, asn = false } = {}) {
  const what = httpOnly
    ? 'sends ONE normal page request (--http-only: no DNS lookups, no certificate check)'
    : 'sends ONE normal page request, opens one normal TLS connection to read the certificate, and looks up DNS';
  return `
Passive mode (--passive): for each target this tool ${what}.
No attack-looking probes, no unusual TLS handshakes, no port scans.${asn ? '\nWith --asn, the resolved addresses are also sent to a public ASN lookup service.' : ''}

Even so, only look at systems you own or are allowed to look at.
`;
}

/**
 * @param {object} opts
 * @param {boolean} opts.flagProvided - true if --i-have-permission was passed
 * @param {boolean} [opts.interactive=true] - false to skip the prompt (still requires the flag)
 * @param {NodeJS.ReadableStream} [opts.input=process.stdin] - injectable for testing
 * @param {NodeJS.WritableStream} [opts.output=process.stdout] - injectable for testing
 * @returns {Promise<boolean>} true if the user is confirmed authorized to proceed
 */
export async function confirmAuthorization({ flagProvided, interactive = true, input = process.stdin, output = process.stderr, passive = false, httpOnly = false, asn = false }) {
  if (flagProvided) return true; // explicit non-interactive opt-in
  if (!interactive) return false; // no flag, no prompt possible -> refuse

  // The disclaimer and prompt go to STDERR (v2.16.2): with "-o -" or
  // stdout redirected they used to end up in the results, and the prompt was
  // invisible.
  output.write((passive ? passiveDisclaimer({ httpOnly, asn }) : DISCLAIMER) + '\n');
  const rl = readline.createInterface({ input, output });
  // Ctrl+D (end of input) or Ctrl+C now count as "no" (v2.16.2): before,
  // the question never resolved and the tool exited 0 without a word.
  const answer = await new Promise((resolve) => {
    let done = false;
    const finish = (value) => {
      if (!done) {
        done = true;
        resolve(value);
      }
    };
    rl.on('close', () => finish(''));
    rl.on('SIGINT', () => {
      output.write('\n');
      finish('');
    });
    rl.question('Type "yes" to confirm you are authorized to scan these target(s): ', finish);
  });
  rl.close();
  return answer.trim().toLowerCase() === 'yes';
}

export { DISCLAIMER };
