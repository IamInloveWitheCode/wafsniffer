/**
 * tlsCert.js
 * ----------------------------------------------------------------------------
 * Inspects the TLS certificate presented by a target — issuer, SAN, and
 * negotiated cipher/protocol — via a normal, complete TLS handshake (using
 * Node's built-in `tls` module, unlike the raw-socket work in the JARM/JA3S
 * fingerprinting module). This is a DIFFERENT, complementary signal: many
 * WAF/CDN edges terminate TLS with a distinctive, recognizable certificate
 * issuer even when nothing else about the response looks unusual.
 * ----------------------------------------------------------------------------
 */
import tls from 'node:tls';
import net from 'node:net';

// Certificate issuer organization substrings -> provider name.
//
// strength 'strong': the issuer only hands certificates to that provider's
//   own edge/customers (e.g. "Cloudflare Inc ECC CA-3", Amazon/ACM), so a
//   match really is evidence of that provider. Counts toward confidence.
// strength 'weak': a general-purpose public CA that also issues for
//   unrelated sites (Google Trust Services issues for many non-Google sites,
//   including plenty behind Cloudflare). Reported for context, but does NOT
//   count toward confidence or as transport-layer corroboration.
// v2.16.2 (external review): Amazon (ACM) and Microsoft Azure issuers are
// 'weak' — ACM certificates sit on ALBs, API Gateways, Elastic Beanstalk...
// and Azure's on App Service, so neither proves a CDN edge. A Cloudflare
// ORIGIN CA certificate is the opposite of edge evidence: Cloudflare's edge
// never shows it to visitors, so seeing it means this connection reached the
// origin server directly (see `originCertificate`).
const ORIGIN_CA = [{ provider: 'Cloudflare', match: /cloudflare origin (ssl|ecc|rsa)/i }];
// v2.18.0 (external review D-03): a STRONG match is the issuing CA's exact
// organisation name (O=), not any issuer text containing "Cloudflare" — a
// self-signed certificate "O=Fastly Fan Club" used to count as Fastly edge
// evidence. Strong matches also need a certificate chain that validates
// against Node's root store (see `trusted`).
const ISSUER_SIGNATURES = [
  { provider: 'Cloudflare', org: /^Cloudflare,? Inc\.?$/i, strength: 'strong' },
  { provider: 'Akamai', org: /^Akamai Technologies,? Inc\.?$/i, strength: 'strong' },
  { provider: 'AWS (ACM)', match: /amazon/i, strength: 'weak' },
  { provider: 'Fastly', org: /^Fastly,? Inc\.?$/i, strength: 'strong' },
  { provider: 'Sucuri', org: /^Sucuri(,? Inc\.?)?$/i, strength: 'strong' },
  { provider: 'Imperva Incapsula', org: /^(Imperva,? Inc\.?|Incapsula,? Inc\.?)$/i, strength: 'strong' },
  { provider: 'Microsoft Azure', match: /microsoft azure/i, strength: 'weak' },
  { provider: 'Google Trust Services', match: /google trust services/i, strength: 'weak' },
  { provider: 'Microsoft Corporation', match: /microsoft corporation/i, strength: 'weak' }
];

/** The issuer's organisation (O=) from an "K=V, K=V" issuer string. */
export function issuerOrganisation(issuerStr) {
  const m = /(?:^|, )O=(.+?)(?=, (?:C|CN|OU|L|ST|O|emailAddress|serialNumber)=|$)/.exec(issuerStr ?? '');
  return m ? m[1].trim() : null;
}

/**
 * Classifies a certificate issuer string.
 * @param {string|null} issuerStr
 * @param {{ trusted?: boolean, issuerOrg?: string|null }} [opts]
 *   trusted: the chain validated (default true for plain classification)
 * @returns {{ providerMatches: string[], weakProviderMatches: string[], untrusted?: true }}
 */
export function classifyIssuer(issuerStr, { trusted = true, issuerOrg } = {}) {
  const providerMatches = [];
  const weakProviderMatches = [];
  const origin = ORIGIN_CA.find((o) => o.match.test(issuerStr ?? ''));
  if (origin) return { providerMatches, weakProviderMatches: [`${origin.provider} Origin CA`], originCertificate: origin.provider };
  const org = issuerOrg ?? issuerOrganisation(issuerStr);
  let untrusted = false;
  for (const sig of ISSUER_SIGNATURES) {
    if (sig.strength === 'strong') {
      if (!org || !sig.org.test(org)) continue;
      if (trusted) providerMatches.push(sig.provider);
      else {
        // Looks like the vendor's CA, but the certificate doesn't validate:
        // anyone can put that name in a self-signed certificate.
        untrusted = true;
        weakProviderMatches.push(`${sig.provider} (certificate not trusted)`);
      }
    } else if (sig.match.test(issuerStr ?? '') && !providerMatches.length) {
      weakProviderMatches.push(sig.provider);
    }
  }
  return untrusted ? { providerMatches, weakProviderMatches, untrusted: true } : { providerMatches, weakProviderMatches };
}

/**
 * @param {string} host
 * @param {number} [port=443]
 * @param {number} [timeoutMs=6000]
 * @returns {Promise<{
 *   issuer: string|null,
 *   subject: string|null,
 *   subjectAltNames: string[],
 *   cipher: string|null,
 *   protocol: string|null,
 *   providerMatches: string[],      // strong issuer matches only
 *   weakProviderMatches: string[],  // generic public-CA matches (context only)
 *   error?: string
 * }>}
 */
export function inspectCertificate(host, port = 443, timeoutMs = 6000, { lookup } = {}) {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host,
        port,
        // SNI must be a hostname (RFC 6066); for an IP target send none.
        ...(net.isIP(host) ? {} : { servername: host }),
        rejectUnauthorized: false, // we're inspecting, not validating trust
        timeout: timeoutMs,
        // Guarded targets resolve through the redirect guard (v2.16.1).
        ...(lookup ? { lookup } : {})
      },
      () => {
        const cert = socket.getPeerCertificate();
        const cipher = socket.getCipher();
        const protocol = socket.getProtocol();

        const issuerStr = cert?.issuer
          ? Object.entries(cert.issuer).map(([k, v]) => `${k}=${v}`).join(', ')
          : null;
        const subjectStr = cert?.subject
          ? Object.entries(cert.subject).map(([k, v]) => `${k}=${v}`).join(', ')
          : null;
        const sans = cert?.subjectaltname
          ? cert.subjectaltname.split(',').map((s) => s.trim().replace(/^DNS:/, ''))
          : [];

        const issuerOrg = typeof cert?.issuer?.O === 'string' ? cert.issuer.O : Array.isArray(cert?.issuer?.O) ? cert.issuer.O[0] : null;
        // socket.authorized: the chain validated against Node's root store
        // (and the name matched) — inspected without rejecting, though.
        const trusted = socket.authorized === true;
        const { providerMatches, weakProviderMatches, originCertificate = null } = classifyIssuer(issuerStr, { trusted, issuerOrg });

        socket.destroy();
        resolve({
          issuer: issuerStr,
          subject: subjectStr,
          subjectAltNames: sans,
          cipher: cipher?.name ?? null,
          protocol: protocol ?? null,
          providerMatches,
          weakProviderMatches,
          originCertificate,
          trusted,
          ...(trusted ? {} : { trustError: String(socket.authorizationError ?? 'certificate not trusted') })
        });
      }
    );

    socket.once('timeout', () => {
      socket.destroy();
      resolve({ issuer: null, subject: null, subjectAltNames: [], cipher: null, protocol: null, providerMatches: [], weakProviderMatches: [], error: 'TLS connection timed out' });
    });

    socket.once('error', (err) => {
      socket.destroy();
      resolve({ issuer: null, subject: null, subjectAltNames: [], cipher: null, protocol: null, providerMatches: [], weakProviderMatches: [], error: err.message });
    });
  });
}
