/**
 * config.js
 * ----------------------------------------------------------------------------
 * Builds a base fetch() request-init object from CLI options, so scans can
 * reach endpoints sitting behind a login wall: custom headers, a raw Cookie
 * string, and/or a bearer token.
 * ----------------------------------------------------------------------------
 */

/**
 * @param {object} opts
 * @param {string[]} [opts.headers] repeated "Name: Value" strings (commander collects these into an array)
 * @param {string} [opts.cookie] raw Cookie header value, e.g. "session=abc; theme=dark"
 * @param {string} [opts.bearer] bearer token (Authorization: Bearer <token> is added automatically)
 * @returns {{ headers: Record<string,string> }}
 */
// RFC 9110 token characters for header names.
const HEADER_NAME_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
// No control characters (CR, LF, NUL...) in values.
// eslint-disable-next-line no-control-regex
const BAD_VALUE_RE = /[\x00-\x08\x0A-\x1F\x7F]/;

/**
 * Builds the user-supplied request headers. Every problem is reported
 * WITHOUT echoing the value (v2.16.2, external review: a value with a bad
 * character used to come back verbatim in error messages and reports —
 * these values are often secrets).
 */
export function buildRequestInit(opts = {}) {
  const headers = {};

  for (const raw of opts.headers ?? []) {
    const idx = raw.indexOf(':');
    const name = idx === -1 ? '' : raw.slice(0, idx).trim();
    if (idx === -1) throw new Error('Invalid --headers value — expected the format "Name: Value".');
    if (!name) throw new Error('Invalid --headers value — missing header name before ":".');
    if (!HEADER_NAME_RE.test(name)) throw new Error('Invalid --headers name — only letters, digits and !#$%&\'*+.^_`|~- are allowed.');
    const value = raw.slice(idx + 1).trim();
    if (BAD_VALUE_RE.test(value)) throw new Error(`Invalid value for header "${name}" — it contains a control character (e.g. a line break).`);
    headers[name] = value;
  }

  if (opts.cookie) {
    if (BAD_VALUE_RE.test(opts.cookie)) throw new Error('Invalid --cookie value — it contains a control character (e.g. a line break).');
    headers.Cookie = opts.cookie;
  }

  if (opts.bearer) {
    if (BAD_VALUE_RE.test(opts.bearer)) throw new Error('Invalid --bearer value — it contains a control character (e.g. a line break).');
    headers.Authorization = `Bearer ${opts.bearer}`;
  }

  return { headers };
}

/** Commander action helper: accumulates repeated --headers flags into an array. */
export function collectRepeatable(value, previous = []) {
  previous.push(value);
  return previous;
}
