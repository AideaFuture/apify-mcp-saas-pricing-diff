/**
 * Strict SSRF guard for zero-dependency outbound HTTP fetches.
 * Blocks non-HTTP(S) schemes, embedded credentials, RFC 1918 private IPs, loopback,
 * CGNAT, link-local / cloud metadata (169.254.169.254), IPv6 ULA / mapped-IPv4,
 * DNS-rebind resolutions, and redirect hops targeting private origins.
 */

import dns from "node:dns/promises";
import net from "node:net";

export const MAX_REDIRECTS = 3;
export const DEFAULT_FETCH_TIMEOUT_MS = 8000;
export const DEFAULT_MAX_HTML_BYTES = 500_000;

export class SsrfError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "SsrfError";
    this.code = code;
  }
}

function parseIpv4Octets(ip) {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return nums;
}

export function isLoopbackIp(ip) {
  const normalized = String(ip ?? "").toLowerCase().replace(/^\[|\]$/g, "");
  if (normalized === "::1") return true;
  if (normalized.startsWith("::ffff:")) return isLoopbackIp(normalized.slice(7));
  const v4 = parseIpv4Octets(normalized);
  return Boolean(v4 && v4[0] === 127);
}

export function isPrivateOrReservedIp(ip, { allowLoopbackForTest = false } = {}) {
  const normalized = String(ip ?? "").toLowerCase().replace(/^\[|\]$/g, "").split("%")[0];
  if (!normalized) return true;
  if (allowLoopbackForTest && isLoopbackIp(normalized)) return false;

  if (normalized.startsWith("::ffff:")) {
    const tail = normalized.slice(7);
    if (net.isIPv4(tail)) return isPrivateOrReservedIp(tail, { allowLoopbackForTest });
    const m = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(tail);
    if (m) {
      const hi = parseInt(m[1], 16);
      const lo = parseInt(m[2], 16);
      const dotted = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
      return isPrivateOrReservedIp(dotted, { allowLoopbackForTest });
    }
    return true;
  }

  const v4 = parseIpv4Octets(normalized);
  if (v4) {
    const [a, b, c] = v4;
    if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 0 && c === 0) return true;
    if (a === 192 && b === 168) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    return false;
  }

  if (net.isIPv6(normalized)) {
    if (normalized === "::" || normalized === "::1") return true;
    const first = parseInt(normalized.split(":")[0] || "0", 16);
    if ((first & 0xfe00) === 0xfc00) return true; // fc00::/7
    if ((first & 0xffc0) === 0xfe80) return true; // fe80::/10
    if ((first & 0xff00) === 0xff00) return true; // ff00::/8
    if (normalized.startsWith("2001:db8:")) return true;
    return false;
  }

  return true;
}

export function normalizeTargetUrl(rawInput) {
  let candidate = String(rawInput ?? "").trim();
  if (!candidate) throw new SsrfError("INVALID_URL", "Target URL cannot be empty");
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(candidate)) {
    candidate = `https://${candidate}`;
  }
  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new SsrfError("INVALID_URL", `Invalid URL: ${rawInput}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new SsrfError("BLOCKED_SCHEME", `Forbidden scheme '${parsed.protocol}'; only http/https allowed`);
  }
  if (parsed.username || parsed.password) {
    throw new SsrfError("BLOCKED_CREDENTIALS", "Embedded URL credentials are forbidden");
  }
  return parsed;
}

export function isBlockedHostname(hostname, { allowLoopbackForTest = false } = {}) {
  const h = String(hostname ?? "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (!h) return true;
  if (allowLoopbackForTest && (h === "localhost" || h === "127.0.0.1" || h === "::1")) {
    return false;
  }
  return (
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h.endsWith(".local") ||
    h.endsWith(".internal") ||
    h === "metadata" ||
    h === "metadata.google.internal" ||
    h === "metadata.azure.com"
  );
}

export async function assertSafeUrl(
  rawUrl,
  {
    allowLoopbackForTest = false,
    skipDnsLookup = false,
    lookupImpl = (host) => dns.lookup(host, { all: true, verbatim: true }),
  } = {},
) {
  const parsed = normalizeTargetUrl(rawUrl);
  const host = parsed.hostname.replace(/^\[|\]$/g, "");
  if (isBlockedHostname(host, { allowLoopbackForTest })) {
    throw new SsrfError("SSRF_BLOCKED", `Blocked hostname: ${host}`);
  }
  if (net.isIP(host)) {
    if (isPrivateOrReservedIp(host, { allowLoopbackForTest })) {
      throw new SsrfError("SSRF_BLOCKED", `Blocked private/reserved IP: ${host}`);
    }
    return parsed;
  }
  if (!skipDnsLookup) {
    let records;
    try {
      records = await lookupImpl(host);
    } catch {
      throw new SsrfError("DNS_FAILED", `Unable to resolve host: ${host}`);
    }
    if (!Array.isArray(records) || records.length === 0) {
      throw new SsrfError("DNS_FAILED", `No DNS records for host: ${host}`);
    }
    for (const rec of records) {
      if (isPrivateOrReservedIp(rec.address, { allowLoopbackForTest })) {
        throw new SsrfError(
          "SSRF_BLOCKED",
          `Host ${host} resolved to blocked private/reserved IP ${rec.address}`,
        );
      }
    }
  }
  return parsed;
}

export async function safeFetchHtml(
  rawUrl,
  {
    fetchImpl = globalThis.fetch,
    timeoutMs = DEFAULT_FETCH_TIMEOUT_MS,
    maxBytes = DEFAULT_MAX_HTML_BYTES,
    allowLoopbackForTest = false,
    skipDnsLookup = false,
    lookupImpl = undefined,
    maxRedirects = MAX_REDIRECTS,
  } = {},
) {
  let currentUrl = rawUrl;
  let hops = 0;

  while (hops <= maxRedirects) {
    const safeUrl = await assertSafeUrl(currentUrl, {
      allowLoopbackForTest,
      skipDnsLookup,
      ...(lookupImpl ? { lookupImpl } : {}),
    });

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let res;
    try {
      res = await fetchImpl(safeUrl.href, {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "User-Agent": "apify-mcp-saas-pricing-diff/1.0 (+https://github.com/AideaFuture)",
          Accept: "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.5",
        },
      });
    } catch (err) {
      clearTimeout(timer);
      if (err?.name === "AbortError") {
        throw new SsrfError("TIMEOUT", `Timed out after ${timeoutMs}ms fetching ${safeUrl.href}`);
      }
      throw err;
    }

    if ([301, 302, 303, 307, 308].includes(res.status)) {
      clearTimeout(timer);
      const location = res.headers?.get?.("location");
      if (!location) {
        throw new SsrfError("BAD_REDIRECT", `Redirect HTTP ${res.status} without Location header`);
      }
      currentUrl = new URL(location, safeUrl.href).href;
      hops += 1;
      continue;
    }

    try {
      const contentType = String(res.headers?.get?.("content-type") || "").toLowerCase();
      let text = "";
      let truncated = false;

      if (res.body && typeof res.body.getReader === "function") {
        const reader = res.body.getReader();
        const chunks = [];
        let received = 0;
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          const remaining = maxBytes - received;
          if (value.byteLength >= remaining) {
            chunks.push(value.subarray(0, remaining));
            received += remaining;
            truncated = true;
            await reader.cancel().catch(() => {});
            break;
          }
          chunks.push(value);
          received += value.byteLength;
        }
        text = Buffer.concat(chunks.map((c) => Buffer.from(c))).toString("utf8");
      } else {
        const full = await res.text();
        const buf = Buffer.from(full, "utf8");
        if (buf.byteLength > maxBytes) {
          text = buf.subarray(0, maxBytes).toString("utf8");
          truncated = true;
        } else {
          text = full;
        }
      }

      return {
        ok: res.status >= 200 && res.status < 300,
        status: res.status,
        url: safeUrl.href,
        domain: safeUrl.host,
        contentType,
        text,
        truncated,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  throw new SsrfError("TOO_MANY_REDIRECTS", `Exceeded ${maxRedirects} redirects fetching ${rawUrl}`);
}
