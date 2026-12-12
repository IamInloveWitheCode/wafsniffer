/**
 * vendors.js
 * ----------------------------------------------------------------------------
 * Maps the differently-worded provider names used by each layer onto one
 * canonical vendor key, so the discrepancy engine can ask "do the layers
 * agree on WHO it is?" instead of only "did each layer find something?".
 *
 *   HTTP signature name   "Cloudflare (Cloudflare Inc.)"     -> cloudflare
 *   DNS CNAME provider    "Cloudflare"                       -> cloudflare
 *   TLS issuer provider   "AWS (ACM)"                        -> aws
 *   HTTP signature name   "Kona SiteDefender (Akamai)"       -> akamai
 *   HTTP signature name   "ModSecurity (SpiderLabs)"         -> null (no edge footprint)
 *
 * A non-null key also means "this vendor runs an edge/CDN service whose
 * footprint (CNAME suffix, IP range or certificate issuer) this tool knows
 * how to see" — which is what makes an origin-leak conclusion meaningful.
 * WAFs that map to null are either on-premise appliances/plugins
 * (ModSecurity, F5 BIG-IP, FortiWeb, Wordfence...) or cloud services whose
 * footprint isn't in the dataset yet; for those, a missing edge signal is
 * expected and is NOT evidence of a bypass.
 * ----------------------------------------------------------------------------
 */

// Order matters only where patterns could overlap; first match wins.
const VENDOR_PATTERNS = [
  // On-premises / self-hosted products of vendors that ALSO run a cloud edge
  // (v2.18.2, review R-06): Imperva's SecureSphere appliance is not the
  // Incapsula edge. Matched first and mapped to null (no edge footprint).
  [null, /securesphere/i],
  ['cloudflare', /cloudflare/i],
  ['akamai', /akamai|kona sitedefender/i],
  ['aws', /amazon|\baws\b|cloudfront/i],
  // GitHub Pages is served through Fastly (GitHub's own engineering blog;
  // responses carry Fastly's X-Fastly-Request-ID / X-Served-By). v2.17.0
  ['fastly', /fastly|github pages/i],
  ['google', /google/i],
  ['imperva', /imperva|incapsula/i],
  ['sucuri', /sucuri/i],
  ['azure', /azure/i],
  ['stackpath', /stackpath/i],
  ['keycdn', /keycdn/i],
  ['cloudbric', /cloudbric/i],
  ['reblaze', /reblaze/i],
  ['ddos-guard', /ddos-guard/i],
  ['wallarm', /wallarm/i],
  ['instart', /instart/i],
  ['edgecast', /edgecast|verizon/i],
  // Hosting platforms whose own edge network serves every site (v2.17.0).
  ['vercel', /vercel/i],
  ['netlify', /netlify/i]
];

/**
 * Vendors whose edge this tool can recognise by ADDRESS — published IP
 * ranges (embedded or downloaded) or known edge ASNs — and not only by a
 * CNAME name (v2.18.1, external review D-09). For the others (StackPath,
 * DDoS-Guard, KeyCDN…), a site set up with plain A records looks exactly like
 * one reached around the edge, so absence of evidence proves nothing.
 */
const ADDRESS_VERIFIABLE = new Set(['cloudflare', 'fastly', 'aws', 'google', 'akamai', 'imperva', 'sucuri', 'vercel', 'netlify']);
export function edgeVerifiableByAddress(name) {
  return ADDRESS_VERIFIABLE.has(vendorKey(name));
}

/**
 * @param {string} name a provider/WAF name from any layer
 * @returns {string|null} canonical vendor key, or null if not an edge vendor we can see
 */
export function vendorKey(name) {
  if (!name) return null;
  for (const [key, rx] of VENDOR_PATTERNS) {
    if (rx.test(name)) return key; // may be null (on-premises product)
  }
  return null;
}

/**
 * WAF products that can run WITHOUT any edge footprint this tool can see:
 * AWS WAF on a regional load balancer / API Gateway, Azure Application
 * Gateway, Google Cloud Armor on a load balancer (customer address ranges).
 * For these, missing edge evidence is expected, so it is not treated as a
 * possible origin exposure (v2.16.2, external review). Their vendor key is
 * still used to check agreement when edge evidence IS present.
 */
// Exact product names (Cloudfront and Azure Front Door ARE edges, so not listed).
//
// Vercel and Netlify (v2.17.0) are listed for a different reason: their
// headers are added by the platform's own edge, and a site hosted there has
// no separate origin server to reach around it. So when this tool's range
// data misses one of their addresses, that is a data gap, never a possible
// origin exposure.
//
// v2.18.2 (review R-06): "AWS WAF (Amazon)" (split from the ELB entry in
// 2.18.1) runs on regional load balancers too, and Wallarm's filtering node
// (`Server: nginx-wallarm`) is usually self-hosted.
const REGIONAL_WAF = /^(AWS Elastic Load Balancer|AWS WAF|Azure Application Gateway|Google Cloud App Armor|Vercel|Netlify|Wallarm)\b/i;
export function canRunWithoutEdge(name) {
  return REGIONAL_WAF.test(name ?? '');
}

/** @returns {Set<string>} the canonical keys for a list of names (nulls dropped) */
export function vendorKeys(names) {
  return new Set((names ?? []).map(vendorKey).filter(Boolean));
}
