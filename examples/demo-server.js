#!/usr/bin/env node
/**
 * demo-server.js — a tiny local web server that pretends to be a website
 * protected by a WAF, so you can try wafsniffer safely without scanning
 * anyone else's site.
 *
 *   node examples/demo-server.js            # listens on http://127.0.0.1:8080
 *   node examples/demo-server.js 9000       # another port
 *
 * Behaviour
 *   - Normal requests (GET or POST) get a plain "example.com"-style page.
 *   - Requests that LOOK like attacks (SQL injection, XSS, path traversal,
 *     command injection — in the URL, headers, cookies or body) get a
 *     403 block page from "DemoShield", a WAF that does not exist.
 *
 * The block page and the "DemoShield" name are invented for this example.
 * Nothing here imitates a real vendor. It only listens on 127.0.0.1.
 */
import http from 'node:http';

const PORT = Number(process.argv[2] ?? 8080);
const HOST = '127.0.0.1';

const NORMAL_PAGE = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Example Domain</title></head>
<body>
  <h1>Example Domain</h1>
  <p>This is a demo page served by wafsniffer's demo server.</p>
</body>
</html>
`;

function blockPage(id) {
  return `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Request blocked | DemoShield</title></head>
<body>
  <h1>Access denied</h1>
  <p>Your request was blocked by <strong>DemoShield Web Application Firewall</strong>
     because it matched a security rule.</p>
  <p>Incident ID: ${id}</p>
</body>
</html>
`;
}

// Very small "rule set": patterns that look like common attacks.
// Checked in order; the first match names the rule in the log.
const RULES = [
  { name: 'cmdi', rx: /;\s*cat\s+\//i },
  { name: 'sqli', rx: /'\s*or\s*'1'\s*=\s*'1/i },
  { name: 'xss', rx: /<script\b/i },
  { name: 'traversal', rx: /\.\.\/|\/etc\/passwd/i }
];

function looksMalicious(text) {
  let decoded = text;
  try {
    decoded = decodeURIComponent(text.replace(/\+/g, ' '));
  } catch {
    /* keep the raw text */
  }
  return RULES.find((r) => r.rx.test(decoded)) ?? null;
}

let incident = 1000;

const server = http.createServer((req, res) => {
  let body = '';
  req.on('data', (chunk) => {
    if (body.length < 64 * 1024) body += chunk;
  });
  req.on('end', () => {
    const inspected = [req.url, req.headers['user-agent'] ?? '', req.headers.referer ?? '', req.headers['x-forwarded-for'] ?? '', req.headers.cookie ?? '', body].join('\n');
    const hit = looksMalicious(inspected);
    if (hit) {
      incident++;
      console.log(`[demo] BLOCKED ${req.method} ${req.url} (rule: ${hit.name}, incident ${incident})`);
      res.writeHead(403, {
        'Content-Type': 'text/html; charset=utf-8',
        'X-DemoShield-Incident': String(incident)
      });
      res.end(blockPage(incident));
      return;
    }
    console.log(`[demo] allowed ${req.method} ${req.url}`);
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(NORMAL_PAGE);
  });
});

server.listen(PORT, HOST, () => {
  console.log(`Demo site with a fake WAF ("DemoShield") listening on http://${HOST}:${PORT}`);
  console.log('Scan it from another terminal, e.g.:');
  console.log(`  node src/cli.js http://${HOST}:${PORT} --i-have-permission`);
  console.log('Press Ctrl+C to stop.');
});
