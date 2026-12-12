/**
 * mailProviders.js
 * ----------------------------------------------------------------------------
 * Hosted email / email-sending services, recognised by domain suffix — for
 * MX hostnames ("aspmx.l.google.com") and SPF include targets
 * ("_spf.google.com"). Infrastructure belonging to these services says
 * nothing about where a website's origin server is, so origin hints skip
 * it, and SPF analysis does not expand their (very large) include records.
 *
 * Suffixes are the services' own documented MX / SPF domains. To add one,
 * cite where the provider documents it in your PR (see CONTRIBUTING.md).
 * ----------------------------------------------------------------------------
 */

const PROVIDERS = [
  ['Google Workspace', ['google.com', 'googlemail.com', '_spf.google.com', '_netblocks.google.com']],
  ['Microsoft 365', ['protection.outlook.com', 'outlook.com']],
  ['Proofpoint', ['pphosted.com', 'ppe-hosted.com']],
  ['Mimecast', ['mimecast.com', 'mimecast.co.za']],
  ['Barracuda', ['barracudanetworks.com']],
  ['Cloudflare Email Routing', ['mx.cloudflare.net', '_spf.mx.cloudflare.net']],
  ['Zoho Mail', ['zoho.com', 'zoho.eu', 'zoho.in', 'zohomail.com']],
  ['Fastmail', ['messagingengine.com']],
  ['Proton Mail', ['protonmail.ch']],
  ['iCloud Mail', ['icloud.com']],
  ['Rackspace Email', ['emailsrvr.com']],
  ['GoDaddy Email', ['secureserver.net']],
  // v2.18.0 (D-12): SES host names only — "amazonaws.com" also covers every
  // EC2 public name (ec2-…compute-1.amazonaws.com), which is a server, not SES.
  ['Amazon SES', ['amazonses.com'], /^(email-smtp|inbound-smtp|feedback-smtp)\.[a-z0-9-]+\.amazonaws\.com$/],
  ['SendGrid', ['sendgrid.net']],
  ['Mailgun', ['mailgun.org']],
  ['Mailchimp / Mandrill', ['mandrillapp.com', 'mcsv.net']],
  ['Brevo (Sendinblue)', ['sendinblue.com', 'brevo.com']],
  ['Mailjet', ['mailjet.com']],
  ['SparkPost', ['sparkpostmail.com']],
  ['Postmark', ['mtasv.net']],
  ['HubSpot', ['hubspotemail.net']],
  ['Salesforce', ['_spf.salesforce.com', 'salesforce.com']],
  ['Zendesk', ['mail.zendesk.com']],
  ['Atlassian', ['_spf.atlassian.net']],
  ['MailChannels', ['mailchannels.net']]
];

/**
 * @param {string} host an MX hostname or SPF include/redirect domain
 * @returns {string|null} provider name, or null if not a known mail service
 */
export function matchMailProvider(host) {
  const h = String(host ?? '').toLowerCase().replace(/\.$/, '');
  if (!h) return null;
  for (const [name, suffixes, pattern] of PROVIDERS) {
    if (suffixes.some((s) => h === s || h.endsWith(`.${s}`)) || pattern?.test(h)) return name;
  }
  return null;
}
