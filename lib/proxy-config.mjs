/**
 * Single proxy-resolution entry for the GPTFree plugin (JS side).
 *
 * Magpie's plugin host exposes the gateway proxy only as MAGPIE_*_PROXY
 * environment variables, while a plain Node/Bun process (and Magpie's spawn
 * wrapper for the Python workers) uses the standard HTTPS_PROXY /
 * HTTP_PROXY names. Every JS request path in this plugin (login, OAuth
 * renewal, text, image, quota sweep) must resolve its proxy through
 * resolveProxy() so a configured proxy is never silently skipped, and a
 * proxy failure is never silently retried as a direct connection.
 *
 * Credential safety: a proxy URL may carry userinfo
 * (http://user:pass@host:port) for standard HTTP(S) proxy auth. The full
 * URL must never reach logs, error snapshots, or pool stats — use
 * maskProxyUrl() / redactProxySecrets() before any proxy URL leaves this
 * module.
 */

// Standard names first: when both spellings exist they carry the same value
// in practice (Magpie's spawn wrapper copies MAGPIE_*_PROXY back to the
// standard names for child processes), and the standard name is the one a
// user would set by hand.
export const PROXY_ENV_KEYS = [
  "HTTPS_PROXY",
  "https_proxy",
  "HTTP_PROXY",
  "http_proxy",
  "MAGPIE_HTTPS_PROXY",
  "MAGPIE_HTTP_PROXY",
];

export function resolveProxy(explicitProxy = "") {
  const direct = String(explicitProxy || "").trim();
  if (direct) return direct;
  for (const key of PROXY_ENV_KEYS) {
    const value = String(process.env[key] || "").trim();
    if (value) return value;
  }
  return "";
}

/**
 * Render a proxy URL safe for logs and error messages: the password is
 * always masked, the username is masked when there is no password to keep
 * (a bare username alone still identifies the credential pair). A URL
 * without userinfo is returned unchanged; an unparsable value is replaced
 * rather than echoed back.
 */
export function maskProxyUrl(raw) {
  const value = String(raw || "").trim();
  if (!value) return "";
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    return "[invalid-proxy-url]";
  }
  if (!parsed.username && !parsed.password) return value;
  const masked = new URL(value);
  if (parsed.password) masked.password = "***";
  else masked.username = "***";
  return masked.toString();
}

/**
 * Remove proxy credentials from free-form text: replace the full raw proxy
 * URL with its masked form, and any bare `user:pass@` pair the underlying
 * HTTP stack may have echoed back. Text without credentials is untouched.
 */
export function redactProxySecrets(text, proxyUrl = "") {
  let out = String(text || "");
  const raw = String(proxyUrl || "").trim();
  if (!raw) return out;
  if (out.includes(raw)) out = out.split(raw).join(maskProxyUrl(raw));
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    return out;
  }
  if (parsed.username || parsed.password) {
    const pairs = new Set();
    try {
      pairs.add(`${decodeURIComponent(parsed.username)}:${decodeURIComponent(parsed.password)}@`);
    } catch {}
    pairs.add(`${parsed.username}:${parsed.password}@`);
    for (const pair of pairs) {
      if (pair.length > 1 && out.includes(pair)) {
        out = out.split(pair).join(`${parsed.username || "***"}:***@`);
      }
    }
  }
  return out;
}

/**
 * Build an explicit proxy-failure error: the message names the (masked)
 * proxy that failed, and the error carries code "proxy_failure" so callers
 * can tell it apart from an upstream rejection and must not swallow it
 * into a generic "authorization expired" message or fall back to another
 * auth path that would hit the same dead proxy.
 */
export function asProxyFailure(error, proxyUrl = "") {
  const masked = maskProxyUrl(proxyUrl);
  const detail = redactProxySecrets(String(error?.message || error || "连接失败"), proxyUrl);
  const label = masked ? `代理 ${masked}` : "代理";
  const err = new Error(`${label} 连接失败：${detail}`);
  err.code = "proxy_failure";
  err.proxyUrl = masked;
  if (error?.cause !== undefined) err.cause = error.cause;
  return err;
}

export function isProxyFailure(error) {
  return Boolean(error && error.code === "proxy_failure");
}
