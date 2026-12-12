/**
 * nmapScanner.js
 * ----------------------------------------------------------------------------
 * Port / service reconnaissance for a single target.
 *
 *   1. Preferred: runs the real `nmap` binary via execFile (argument array,
 *      never a shell string — no command injection from targets or ports),
 *      requests XML output (`-oX -`) and parses it with a structured XML
 *      parser rather than regex.
 *   2. Fallback: if `nmap` is not installed (ENOENT), runs a small built-in
 *      TCP connect check over the SAME requested port list using Node's
 *      `net` module. It only reports open/closed — no service/version
 *      detection — and is capped at MAX_FALLBACK_PORTS ports so a stray
 *      "1-65535" can't turn into a 65k-connection sweep.
 *
 * Both paths return the same shape:
 *   { scanner, version, args, hosts: [{ address, status, ports: [...] }] }
 * where `ports` contains OPEN ports only.
 * ----------------------------------------------------------------------------
 */
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import net from 'node:net';
import dns from 'node:dns/promises';
import { XMLParser } from 'fast-xml-parser';
import { logger } from '../logger.js';

const execFileAsync = promisify(execFile);

export const DEFAULT_PORTS = '80,443,8080,8443,21,22';
export const MAX_FALLBACK_PORTS = 1024;
const FALLBACK_CONCURRENCY = 50;
const FALLBACK_CONNECT_TIMEOUT_MS = 1500;

function hostnameOf(target) {
  try {
    // Without brackets (v2.16.1): nmap and net.connect want "2001:db8::1",
    // not the URL form "[2001:db8::1]".
    return new URL(target).hostname.replace(/^\[(.*)\]$/, '$1');
  } catch {
    return target;
  }
}

/**
 * Parses a port spec like "80,443,8000-8010" into a sorted, de-duplicated
 * array of port numbers. "-" means all ports (1-65535).
 * @throws on malformed input or out-of-range ports
 */
export function parsePortSpec(spec) {
  const clean = String(spec ?? '').trim();
  if (clean === '-') return parsePortSpec('1-65535');
  if (clean === '') throw new Error('Empty port specification');

  const ports = new Set();
  for (const part of clean.split(',')) {
    const p = part.trim();
    const range = p.match(/^(\d{1,5})-(\d{1,5})$/);
    if (range) {
      const lo = Number(range[1]);
      const hi = Number(range[2]);
      if (lo < 1 || hi > 65535 || lo > hi) throw new Error(`Invalid port range "${p}"`);
      for (let i = lo; i <= hi; i++) ports.add(i);
    } else if (/^\d{1,5}$/.test(p)) {
      const n = Number(p);
      if (n < 1 || n > 65535) throw new Error(`Invalid port "${p}"`);
      ports.add(n);
    } else {
      throw new Error(`Invalid port specification "${p}"`);
    }
  }
  return [...ports].sort((a, b) => a - b);
}

/**
 * Runs a port scan against a target and returns structured results.
 * @param {string} targetUrl target URL or hostname
 * @param {object} options
 * @param {string} [options.ports] port spec, e.g. "80,443" or "8000-8100" or "-"
 * @param {string[]} [options.nmapArgs] extra arguments passed to nmap (ignored by the fallback)
 * @param {boolean} [options.allowFallback=true] use the built-in TCP check when nmap is missing
 * @returns {Promise<object|null>} structured results, or null on failure
 */
export async function runNmapScan(targetUrl, options = {}) {
  // pinnedAddress: an address already checked by the redirect guard. Scanning
  // it (instead of letting nmap resolve the name again) closes the DNS
  // rebinding window for port scans.
  const hostname = options.pinnedAddress ?? hostnameOf(targetUrl);
  // A target that starts with "-" would be read by nmap as an OPTION
  // (v2.16.2, external review: "--script=x.localhost"). Real host names never
  // start with a hyphen (RFC 1123), so this is refused outright.
  if (!hostname || hostname.startsWith('-')) {
    throw new Error(`Refusing to pass "${String(hostname).slice(0, 60)}" to nmap: a target may not start with "-".`);
  }
  const ports = options.ports || DEFAULT_PORTS;
  // Re-validated here too, so library callers can't bypass the CLI's check.
  const customArgs = Array.isArray(options.nmapArgs) ? parseNmapArgs(options.nmapArgs.join(' ')) : [];
  const allowFallback = options.allowFallback !== false;

  // "-" is nmap's own shorthand for all ports and needs to be "-p-".
  const portArgs = ports.trim() === '-' ? ['-p-'] : ['-p', ports];
  // nmap needs -6 for IPv6 targets (v2.16.1: IPv6 port scans used to fail).
  const familyArgs = net.isIPv6(hostname) && !customArgs.includes('-6') ? ['-6'] : [];
  const args = [...portArgs, ...familyArgs, ...customArgs, '-oX', '-', hostname];

  logger.verbose(`Executing Nmap: nmap ${args.join(' ')}`);

  try {
    const run = options.execFile ?? execFileAsync; // injectable for tests
    const { stdout, stderr } = await run('nmap', args, {
      timeout: 120000,
      maxBuffer: 1024 * 1024 * 5
    });
    if (stderr && stderr.includes('ERROR')) {
      logger.verbose(`Nmap stderr: ${stderr.trim()}`);
    }
    return parseNmapXml(stdout);
  } catch (err) {
    if (err.code === 'ENOENT') {
      if (!allowFallback) {
        logger.verbose('Nmap is not installed or not found in PATH.');
        return null;
      }
      logger.warn('Nmap not found in PATH — using the built-in TCP connect check instead (open/closed only, no service detection).');
      try {
        return await tcpConnectScan(hostname, ports);
      } catch (fallbackErr) {
        logger.warn(`Built-in TCP check failed: ${fallbackErr.message}`);
        return { scanner: 'node-tcp', error: fallbackErr.message, hosts: [] };
      }
    }
    // Installed but failed (no admin rights, Npcap missing on Windows, bad
    // option...): say so (v2.16.2, external review: this was silent, and the
    // report then looked like "no port scan requested").
    const firstLine = String(err.stderr || err.message).trim().split('\n')[0].slice(0, 200);
    logger.warn(`Nmap failed: ${firstLine}`);
    return { scanner: 'nmap', error: firstLine, hosts: [] };
  }
}

// ---------------------------------------------------------------------------
// --nmap-args allowlist
// ---------------------------------------------------------------------------
// Only flags that change HOW the one authorized target is scanned are
// allowed. Everything else is refused, notably:
//   extra targets (a bare "10.0.0.0/8", -iL file, -iR random hosts) — would
//     scan hosts outside the authorization gate;
//   output flags (-oN/-oX/-oG/-oA <file>, --append-output, --resume) — write
//     or read arbitrary files and break our own "-oX -";
//   --script / -sC / -A — run NSE scripts (intrusive, can attack the target);
//   --datadir, --servicedb, --versiondb, --stylesheet, --excludefile — load
//     files from disk.
const NMAP_FLAGS_NO_VALUE = new Set([
  '-sT', '-sS', '-sV', '-sU', '-Pn', '-n', '-R', '-F', '-O', '--open', '--reason',
  '--version-light', '--version-all', '--osscan-guess', '-T0', '-T1', '-T2', '-T3', '-T4', '-T5'
]);
const NUM = /^\d{1,6}$/;
const TIME = /^\d{1,6}(ms|s|m|h)?$/;
const NMAP_FLAGS_WITH_VALUE = {
  '--version-intensity': /^[0-9]$/,
  '--top-ports': NUM,
  '--max-retries': NUM,
  '--min-rate': NUM,
  '--max-rate': NUM,
  '--min-parallelism': NUM,
  '--max-parallelism': NUM,
  '--host-timeout': TIME,
  '--scan-delay': TIME,
  '--max-scan-delay': TIME,
  '--min-rtt-timeout': TIME,
  '--max-rtt-timeout': TIME,
  '--initial-rtt-timeout': TIME
};
export const ALLOWED_NMAP_FLAGS = [...NMAP_FLAGS_NO_VALUE, ...Object.keys(NMAP_FLAGS_WITH_VALUE)];

/**
 * Parses and validates --nmap-args. Accepts comma- and/or space-separated
 * tokens ("-sV,-T4", "-sV --top-ports 100", "--top-ports=100").
 * @returns {string[]} argument array safe to pass to execFile
 * @throws {Error} naming the first refused token
 */
export function parseNmapArgs(input) {
  const tokens = String(input ?? '').split(/[\s,]+/).filter(Boolean);
  const out = [];
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (NMAP_FLAGS_NO_VALUE.has(tok)) {
      out.push(tok);
      continue;
    }
    const [flag, inline] = tok.includes('=') ? [tok.slice(0, tok.indexOf('=')), tok.slice(tok.indexOf('=') + 1)] : [tok, undefined];
    // Own properties only: "__proto__" or "constructor" must be refused, not crash (v2.16.2).
    const rule = Object.hasOwn(NMAP_FLAGS_WITH_VALUE, flag) ? NMAP_FLAGS_WITH_VALUE[flag] : undefined;
    if (rule) {
      const value = inline ?? tokens[++i];
      if (value === undefined || !rule.test(value)) {
        throw new Error(`--nmap-args: ${flag} needs a valid value (got "${value ?? ''}")`);
      }
      out.push(flag, value);
      continue;
    }
    const why = !tok.startsWith('-')
      ? 'extra targets are not allowed — only the authorized target is scanned'
      : /^-o|^--(append-output|resume|stylesheet)/.test(tok)
        ? 'output/resume flags are not allowed (wafsniffer reads Nmap\'s XML itself)'
        : /^-i/.test(tok)
          ? 'input-list and random-target flags are not allowed — only the authorized target is scanned'
          : /^--script|^-sC$|^-A$/.test(tok)
            ? 'NSE scripts are not allowed (intrusive)'
            : 'not in the allowed list';
    throw new Error(`--nmap-args: "${tok}" refused: ${why}. Allowed: ${ALLOWED_NMAP_FLAGS.join(' ')}`);
  }
  return out;
}

/** Attempts one TCP connection; resolves true if the port accepted it. */
function probePort(address, port, timeoutMs) {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host: address, port });
    const done = (open) => {
      socket.destroy();
      resolve(open);
    };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => done(true));
    socket.once('timeout', () => done(false));
    socket.once('error', () => done(false));
  });
}

/** dns.lookup (OS resolver) has no timeout of its own. */
function lookupWithTimeout(hostname, ms) {
  let timer;
  return Promise.race([
    dns.lookup(hostname).then((r) => r.address),
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(`DNS lookup for ${hostname} timed out after ${ms} ms`)), ms);
    })
  ]).finally(() => clearTimeout(timer));
}

/**
 * Built-in fallback: TCP connect check over the requested ports.
 * @param {string} hostname
 * @param {string} portSpec
 * @param {object} [opts] injectable for tests
 */
export async function tcpConnectScan(hostname, portSpec, opts = {}) {
  const {
    connectTimeoutMs = FALLBACK_CONNECT_TIMEOUT_MS,
    concurrency = FALLBACK_CONCURRENCY,
    probe = probePort
  } = opts;

  const portList = parsePortSpec(portSpec);
  if (portList.length > MAX_FALLBACK_PORTS) {
    throw new Error(
      `Built-in TCP check is capped at ${MAX_FALLBACK_PORTS} ports (requested ${portList.length}). ` +
        'Install nmap for larger port ranges, or pass a smaller --ports list.'
    );
  }

  const address = net.isIP(hostname) ? hostname : await lookupWithTimeout(hostname, 5000);

  const open = [];
  let next = 0;
  async function worker() {
    while (next < portList.length) {
      const port = portList[next++];
      if (await probe(address, port, connectTimeoutMs)) open.push(port);
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, portList.length) }, worker));
  open.sort((a, b) => a - b);

  return {
    scanner: 'node-tcp',
    version: process.version,
    args: `ports=${portSpec}`,
    hosts: [
      {
        address,
        status: 'up',
        ports: open.map((p) => ({
          portid: String(p),
          protocol: 'tcp',
          state: 'open',
          service: '',
          product: '',
          version: '',
          extrainfo: ''
        }))
      }
    ]
  };
}

/**
 * Parses Nmap XML output into a structured summary. Only OPEN ports are kept.
 * @param {string} xmlString raw XML from `nmap -oX -`
 */
export function parseNmapXml(xmlString) {
  const parser = new XMLParser({
    ignoreAttributes: false,
    attributeNamePrefix: '@_',
    isArray: (tagName) => ['host', 'port', 'address'].includes(tagName)
  });

  let jsonObj;
  try {
    jsonObj = parser.parse(xmlString);
  } catch (err) {
    logger.verbose(`Failed to parse Nmap XML output: ${err.message}`);
    return { scanner: 'nmap', hosts: [] };
  }

  const nmaprun = jsonObj?.nmaprun;
  if (!nmaprun) return { scanner: 'nmap', hosts: [] };

  const hosts = (nmaprun.host ?? []).map((host) => {
    const addresses = host.address ?? [];
    const address =
      addresses.find((a) => a['@_addrtype'] === 'ipv4')?.['@_addr'] ??
      addresses.find((a) => a['@_addrtype'] === 'ipv6')?.['@_addr'] ??
      'unknown';

    const ports = (host.ports?.port ?? [])
      .filter((p) => p.state?.['@_state'] === 'open')
      .map((p) => ({
        portid: String(p['@_portid'] ?? ''),
        protocol: p['@_protocol'] ?? 'tcp',
        state: 'open',
        service: p.service?.['@_name'] ?? '',
        product: p.service?.['@_product'] ?? '',
        version: p.service?.['@_version'] ?? '',
        extrainfo: p.service?.['@_extrainfo'] ?? ''
      }));

    return { address, status: host.status?.['@_state'] ?? 'unknown', ports };
  });

  return {
    scanner: 'nmap',
    version: nmaprun['@_version'] ?? 'unknown',
    args: nmaprun['@_args'] ?? '',
    hosts
  };
}
