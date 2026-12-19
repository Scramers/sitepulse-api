/**
 * SitePulse — SEO, Metadata and Tech Stack Extractor API
 * Cloudflare Workers, zero external dependencies (standard Web APIs only).
 */

const SERVICE = "sitepulse-api";
const VERSION = "1.0.0";
const FETCH_TIMEOUT_MS = 10_000;
const MAX_HTML_BYTES = 2 * 1024 * 1024;
const MAX_REDIRECTS = 5;
const MAX_BATCH = 10;
const USER_AGENT =
  "Mozilla/5.0 (compatible; SitePulseBot/1.0; +https://sitepulse-api.mailguard-edge.workers.dev)";

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, Accept, X-API-Key",
  "Access-Control-Max-Age": "86400",
};

function json(data: unknown, status = 200, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": status === 200 ? "public, max-age=60" : "no-store",
      "X-Content-Type-Options": "nosniff",
      ...CORS_HEADERS,
      ...extra,
    },
  });
}

function errorResponse(status: number, code: string, message: string): Response {
  return json({ success: false, error: { code, message } }, status);
}

class HttpError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

// ---------------------------------------------------------------------------
// SSRF protection
// ---------------------------------------------------------------------------

function ipv4ToInt(ip: string): number | null {
  const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  if (parts.some((p) => p > 255)) return null;
  return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3];
}

function inCidr(ip: number, base: string, bits: number): boolean {
  const b = ipv4ToInt(base)!;
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return (ip & mask) === (b & mask);
}

const BLOCKED_V4: Array<[string, number]> = [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
];

function isBlockedIpv4(ip: string): boolean {
  const n = ipv4ToInt(ip);
  if (n === null) return false;
  return BLOCKED_V4.some(([b, bits]) => inCidr(n, b, bits));
}

function isIpLiteral(host: string): boolean {
  return ipv4ToInt(host) !== null || host.startsWith("[") || host.includes(":");
}

/** Validates a user supplied URL. Throws HttpError(400) when unsafe or invalid. */
export function validateTargetUrl(raw: string | null | undefined): URL {
  if (!raw || !raw.trim()) throw new HttpError(400, "missing_url", "Query parameter 'url' is required, for example ?url=https://example.com");
  let input = raw.trim();
  if (input.length > 2048) throw new HttpError(400, "url_too_long", "The url parameter must be 2048 characters or fewer");
  if (!/^[a-z][a-z0-9+.-]*:/i.test(input)) input = "https://" + input;
  let u: URL;
  try {
    u = new URL(input);
  } catch {
    throw new HttpError(400, "invalid_url", "The supplied url could not be parsed as a valid URL");
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new HttpError(400, "unsupported_scheme", "Only http and https URLs are supported");
  }
  if (u.username || u.password) throw new HttpError(400, "credentials_not_allowed", "URLs containing embedded credentials are not allowed");
  let host = u.hostname.toLowerCase().replace(/\.$/, "");
  if (!host) throw new HttpError(400, "invalid_url", "The supplied url has no hostname");

  const blockedNames = ["localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback", "broadcasthost"];
  const blockedSuffixes = [".localhost", ".local", ".internal", ".lan", ".home", ".corp", ".intranet", ".localdomain", ".arpa"];
  if (blockedNames.includes(host) || blockedSuffixes.some((s) => host.endsWith(s))) {
    throw new HttpError(400, "blocked_host", "Requests to private, loopback or internal hostnames are not allowed");
  }

  if (host.startsWith("[")) {
    // IPv6 literal
    const v6 = host.slice(1, -1);
    const mapped = v6.match(/^(?:::ffff:|::)(\d+\.\d+\.\d+\.\d+)$/i);
    if (
      v6 === "::1" || v6 === "::" ||
      /^f[cd]/i.test(v6) || /^fe[89ab]/i.test(v6) || /^ff/i.test(v6) ||
      (mapped && isBlockedIpv4(mapped[1]))
    ) {
      throw new HttpError(400, "blocked_host", "Requests to private, loopback or link-local IP addresses are not allowed");
    }
  } else if (ipv4ToInt(host) !== null) {
    if (isBlockedIpv4(host)) throw new HttpError(400, "blocked_host", "Requests to private, loopback or link-local IP addresses are not allowed");
  } else if (/^[\d.]+$/.test(host) || /^0x[0-9a-f]+$/i.test(host)) {
    // Non-standard numeric IPv4 forms (decimal, octal, hex) are rejected outright
    throw new HttpError(400, "blocked_host", "Non-standard numeric host formats are not allowed");
  } else if (!host.includes(".")) {
    throw new HttpError(400, "blocked_host", "Single-label hostnames are not allowed");
  }
  return u;
}

// ---------------------------------------------------------------------------
// Fetching
// ---------------------------------------------------------------------------

interface FetchedPage {
  requested_url: string;
  final_url: string;
  status_code: number;
  headers: Headers;
  body: string;
  truncated: boolean;
  bytes: number;
  response_time_ms: number;
  redirects: string[];
}

async function readLimited(res: Response, limit: number): Promise<{ text: string; truncated: boolean; bytes: number }> {
  if (!res.body) return { text: "", truncated: false, bytes: 0 };
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      if (total + value.byteLength > limit) {
        chunks.push(value.subarray(0, limit - total));
        total = limit;
        truncated = true;
        try { await reader.cancel(); } catch { /* ignore */ }
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  }
  const buf = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { buf.set(c, off); off += c.byteLength; }
  let charset = "utf-8";
  const ct = res.headers.get("content-type") || "";
  const cm = ct.match(/charset\s*=\s*["']?([\w-]+)/i);
  if (cm) charset = cm[1].toLowerCase();
  else {
    const head = new TextDecoder("latin1").decode(buf.subarray(0, 2048));
    const hm = head.match(/<meta[^>]+charset\s*=\s*["']?([\w-]+)/i);
    if (hm) charset = hm[1].toLowerCase();
  }
  let decoder: TextDecoder;
  try { decoder = new TextDecoder(charset); } catch { decoder = new TextDecoder("utf-8"); }
  return { text: decoder.decode(buf), truncated, bytes: total };
}

export async function fetchPage(target: URL): Promise<FetchedPage> {
  const start = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  const redirects: string[] = [];
  let current = target;
  try {
    for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
      let res: Response;
      try {
        res = await fetch(current.toString(), {
          method: "GET",
          redirect: "manual",
          signal: controller.signal,
          headers: {
            "User-Agent": USER_AGENT,
            Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
          },
        });
      } catch (e) {
        if (controller.signal.aborted) throw new HttpError(504, "fetch_timeout", "The target website did not respond within 10 seconds");
        throw new HttpError(502, "fetch_failed", "The target website could not be reached (DNS, TLS or network error)");
      }
      if ([301, 302, 303, 307, 308].includes(res.status)) {
        const loc = res.headers.get("location");
        if (loc) {
          try { await res.body?.cancel(); } catch { /* ignore */ }
          let next: URL;
          try { next = new URL(loc, current); } catch { throw new HttpError(502, "bad_redirect", "The target website returned an invalid redirect"); }
          // Re-validate every redirect hop against SSRF rules
          try { current = validateTargetUrl(next.toString()); } catch {
            throw new HttpError(400, "blocked_redirect", "The target website redirected to a blocked or non-http destination");
          }
          redirects.push(current.toString());
          continue;
        }
      }
      const ct = (res.headers.get("content-type") || "").toLowerCase();
      const isText = !ct || /text\/|html|xml|json|javascript/.test(ct);
      let body = "", truncated = false, bytes = 0;
      if (isText) {
        const r = await readLimited(res, MAX_HTML_BYTES);
        body = r.text; truncated = r.truncated; bytes = r.bytes;
      } else {
        bytes = Number(res.headers.get("content-length") || 0);
        try { await res.body?.cancel(); } catch { /* ignore */ }
      }
      return {
        requested_url: target.toString(),
        final_url: current.toString(),
        status_code: res.status,
        headers: res.headers,
        body,
        truncated,
        bytes,
        response_time_ms: Date.now() - start,
        redirects,
      };
    }
    throw new HttpError(502, "too_many_redirects", "The target website exceeded the maximum of 5 redirects");
  } finally {
    clearTimeout(timer);
  }
}

// ---------------------------------------------------------------------------
// HTML helpers
// ---------------------------------------------------------------------------

const NAMED_ENTITIES: Record<string, string> = {
  amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", copy: "\u00a9", reg: "\u00ae",
  trade: "\u2122", hellip: "\u2026", mdash: "\u2014", ndash: "\u2013", lsquo: "\u2018", rsquo: "\u2019",
  ldquo: "\u201c", rdquo: "\u201d", middot: "\u00b7", bull: "\u2022", laquo: "\u00ab", raquo: "\u00bb",
};

export function decodeEntities(s: string): string {
  return s.replace(/&(#x[0-9a-f]+|#\d+|[a-z][a-z0-9]+);/gi, (m, ent: string) => {
    if (ent[0] === "#") {
      const code = ent[1].toLowerCase() === "x" ? parseInt(ent.slice(2), 16) : parseInt(ent.slice(1), 10);
      if (!Number.isFinite(code) || code <= 0 || code > 0x10ffff) return m;
      try { return String.fromCodePoint(code); } catch { return m; }
    }
    const v = NAMED_ENTITIES[ent.toLowerCase()];
    return v !== undefined ? v : m;
  });
}

function clean(s: string | null | undefined): string | null {
  if (s === null || s === undefined) return null;
  const t = decodeEntities(s).replace(/\s+/g, " ").trim();
  return t.length ? t : null;
}

function parseAttrs(tag: string): Record<string, string> {
  const attrs: Record<string, string> = {};
  const re = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g;
  // skip tag name
  const inner = tag.replace(/^<\/?\s*[a-zA-Z0-9:-]+/, "").replace(/\/?>$/, "");
  let m: RegExpExecArray | null;
  while ((m = re.exec(inner)) !== null) {
    const name = m[1].toLowerCase();
    if (!(name in attrs)) attrs[name] = m[2] ?? m[3] ?? m[4] ?? "";
  }
  return attrs;
}

function findTags(html: string, tagName: string): Array<Record<string, string>> {
  const re = new RegExp("<" + tagName + "(?=[\\s/>])[^>]*>", "gi");
  const out: Array<Record<string, string>> = [];
  let m: RegExpExecArray | null;
  while ((m = re.exec(html)) !== null) out.push(parseAttrs(m[0]));
  return out;
}

function resolveUrl(href: string | null | undefined, base: string): string | null {
  if (!href) return null;
  try { return new URL(decodeEntities(href.trim()), base).toString(); } catch { return null; }
}

function stripNonContent(html: string): string {
  return html
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<script\b[\s\S]*?<\/script\s*>/gi, " ")
    .replace(/<style\b[\s\S]*?<\/style\s*>/gi, " ")
    .replace(/<noscript\b[\s\S]*?<\/noscript\s*>/gi, " ")
    .replace(/<template\b[\s\S]*?<\/template\s*>/gi, " ")
    .replace(/<svg\b[\s\S]*?<\/svg\s*>/gi, " ");
}

function baseDomain(host: string): string {
  return host.toLowerCase().replace(/^www\./, "");
}

// ---------------------------------------------------------------------------
// Extraction
// ---------------------------------------------------------------------------

interface LinkInfo { href: string; text: string; rel: string }

function collectAnchors(html: string, base: string): LinkInfo[] {
  const out: LinkInfo[] = [];
  const re = /<a(?=[\s/>])([^>]*)>([\s\S]*?)<\/a\s*>/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(html)) !== null) {
    const attrs = parseAttrs("<a" + m[1] + ">");
    if (attrs.href === undefined) continue;
    const raw = decodeEntities(attrs.href).trim();
    out.push({ href: raw, text: clean(m[2].replace(/<[^>]+>/g, " ")) || "", rel: (attrs.rel || "").toLowerCase() });
  }
  // anchors without closing tag are rare; also capture href-only anchors
  return out.map((l) => ({ ...l, href: l.href.startsWith("#") || /^(mailto|tel|javascript|sms|data):/i.test(l.href) ? l.href : (resolveUrl(l.href, base) || l.href) }));
}

export function extractMetadata(page: FetchedPage) {
  const html = page.body;
  const base = page.final_url;
  const noComments = html.replace(/<!--[\s\S]*?-->/g, " ");
  const headEnd = noComments.search(/<\/head\s*>/i);
  const head = headEnd >= 0 ? noComments.slice(0, headEnd) : noComments;

  const htmlAttrs = (noComments.match(/<html(?=[\s>])[^>]*>/i) || [""])[0];
  const htmlA = htmlAttrs ? parseAttrs(htmlAttrs) : {};

  const titleM = noComments.match(/<title[^>]*>([\s\S]*?)<\/title\s*>/i);
  const title = titleM ? clean(titleM[1]) : null;

  const metas = findTags(head, "meta");
  const metaByName: Record<string, string> = {};
  const metaByProp: Record<string, string> = {};
  let charset: string | null = null;
  for (const a of metas) {
    if (a.charset) charset = a.charset.toLowerCase();
    if (a.name && a.content !== undefined && !(a.name.toLowerCase() in metaByName)) metaByName[a.name.toLowerCase()] = a.content;
    if (a.property && a.content !== undefined && !(a.property.toLowerCase() in metaByProp)) metaByProp[a.property.toLowerCase()] = a.content;
    if (a["http-equiv"]?.toLowerCase() === "content-type" && !charset) {
      const cm = (a.content || "").match(/charset\s*=\s*([\w-]+)/i);
      if (cm) charset = cm[1].toLowerCase();
    }
  }
  if (!charset) {
    const cm = (page.headers.get("content-type") || "").match(/charset\s*=\s*["']?([\w-]+)/i);
    if (cm) charset = cm[1].toLowerCase();
  }

  const links = findTags(head, "link");
  let canonical: string | null = null;
  let favicon: string | null = null;
  const feeds: Array<{ url: string; type: string; title: string | null }> = [];
  let hreflangCount = 0;
  for (const l of links) {
    const rel = (l.rel || "").toLowerCase().split(/\s+/);
    if (!canonical && rel.includes("canonical") && l.href) canonical = resolveUrl(l.href, base);
    if (!favicon && (rel.includes("icon") || rel.includes("shortcut") || rel.includes("apple-touch-icon")) && l.href) favicon = resolveUrl(l.href, base);
    if (rel.includes("alternate") && l.href && /rss|atom/i.test(l.type || "")) {
      const u = resolveUrl(l.href, base);
      if (u) feeds.push({ url: u, type: /atom/i.test(l.type) ? "atom" : "rss", title: clean(l.title) });
    }
    if (rel.includes("alternate") && l.hreflang) hreflangCount++;
  }
  if (!favicon) favicon = resolveUrl("/favicon.ico", base);

  const description = clean(metaByName["description"]);
  const meta = {
    title,
    title_length: title ? [...title].length : 0,
    description,
    description_length: description ? [...description].length : 0,
    canonical,
    robots: clean(metaByName["robots"]),
    lang: clean(htmlA.lang) || clean(metaByName["language"]) || null,
    charset,
    viewport: clean(metaByName["viewport"]),
    favicon,
    keywords: clean(metaByName["keywords"]),
    author: clean(metaByName["author"]),
    generator: clean(metaByName["generator"]),
    theme_color: clean(metaByName["theme-color"]),
    hreflang_count: hreflangCount,
  };

  const og = (k: string) => clean(metaByProp[k] ?? metaByName[k]);
  const opengraph = {
    "og:title": og("og:title"),
    "og:description": og("og:description"),
    "og:image": resolveUrl(og("og:image"), base) ?? og("og:image"),
    "og:type": og("og:type"),
    "og:site_name": og("og:site_name"),
    "og:url": og("og:url"),
  };
  const tw = (k: string) => clean(metaByName[k] ?? metaByProp[k]);
  const twitter = {
    "twitter:card": tw("twitter:card"),
    "twitter:title": tw("twitter:title"),
    "twitter:description": tw("twitter:description"),
    "twitter:image": resolveUrl(tw("twitter:image"), base) ?? tw("twitter:image"),
    "twitter:site": tw("twitter:site"),
  };

  // JSON-LD
  const types = new Set<string>();
  const blocks: unknown[] = [];
  let ldCount = 0, ldInvalid = 0;
  const ldRe = /<script\b[^>]*type\s*=\s*["']?application\/ld\+json["']?[^>]*>([\s\S]*?)<\/script\s*>/gi;
  let lm: RegExpExecArray | null;
  const collectTypes = (node: unknown, depth = 0) => {
    if (!node || depth > 8) return;
    if (Array.isArray(node)) { node.forEach((n) => collectTypes(n, depth + 1)); return; }
    if (typeof node === "object") {
      const o = node as Record<string, unknown>;
      const t = o["@type"];
      if (typeof t === "string") types.add(t);
      else if (Array.isArray(t)) t.forEach((x) => typeof x === "string" && types.add(x));
      if (Array.isArray(o["@graph"])) collectTypes(o["@graph"], depth + 1);
    }
  };
  while ((lm = ldRe.exec(noComments)) !== null) {
    ldCount++;
    const raw = lm[1].trim().replace(/^<!\[CDATA\[/, "").replace(/\]\]>$/, "").trim();
    try {
      const parsed = JSON.parse(raw);
      collectTypes(parsed);
      if (blocks.length < 5) {
        const s = JSON.stringify(parsed);
        blocks.push(s.length > 4000 ? { truncated: true, preview: s.slice(0, 4000) } : parsed);
      }
    } catch {
      ldInvalid++;
    }
  }

  // Headings
  const contentHtml = stripNonContent(noComments);
  const headingTexts = (level: number): string[] => {
    const re = new RegExp("<h" + level + "(?=[\\s>])[^>]*>([\\s\\S]*?)<\\/h" + level + "\\s*>", "gi");
    const arr: string[] = [];
    let m: RegExpExecArray | null;
    while ((m = re.exec(contentHtml)) !== null) arr.push(clean(m[1].replace(/<[^>]+>/g, " ")) || "");
    return arr;
  };
  const h1s = headingTexts(1);
  const headings = {
    h1: h1s.slice(0, 20),
    h1_count: h1s.length,
    h2_count: headingTexts(2).length,
    h3_count: headingTexts(3).length,
  };

  // Images
  const imgs = findTags(contentHtml, "img");
  const missingAlt = imgs.filter((i) => i.alt === undefined || i.alt.trim() === "").length;

  // Links
  const anchors = collectAnchors(contentHtml, base);
  const pageHost = baseDomain(new URL(base).hostname);
  const internalSet = new Set<string>(), externalSet = new Set<string>();
  let nofollow = 0;
  for (const a of anchors) {
    if (a.rel.includes("nofollow")) nofollow++;
    if (!/^https?:/i.test(a.href)) continue;
    try {
      const h = baseDomain(new URL(a.href).hostname);
      if (h === pageHost || h.endsWith("." + pageHost)) internalSet.add(a.href);
      else if (!SOCIAL_HOSTS.some(([, re]) => re.test(new URL(a.href).hostname))) externalSet.add(a.href);
    } catch { /* ignore */ }
  }

  const text = decodeEntities(contentHtml.replace(/<[^>]+>/g, " ")).replace(/\s+/g, " ").trim();
  const latinWords = (text.match(/[\p{L}\p{N}][\p{L}\p{N}'’-]*/gu) || []).filter((w) => !/[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]/.test(w)).length;
  const cjkChars = (text.match(/[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]/g) || []).length;
  const wordCount = latinWords + cjkChars;

  const content = {
    word_count: wordCount,
    image_count: imgs.length,
    images_missing_alt: missingAlt,
    internal_links: internalSet.size,
    external_links: externalSet.size,
    total_links: anchors.length,
    nofollow_links: nofollow,
  };

  const structured_data = {
    count: ldCount,
    invalid_count: ldInvalid,
    types: [...types],
    blocks,
  };

  const xRobots = page.headers.get("x-robots-tag");

  const seo_audit = runSeoAudit({
    meta, opengraph, twitter, headings, content, structured_data, feeds: feeds.length,
    finalUrl: base, status: page.status_code, xRobots, truncated: page.truncated,
  });

  return { meta, opengraph, twitter, structured_data, headings, content, feeds, seo_audit };
}

function gradeFromScore(score: number): "A" | "B" | "C" | "D" | "F" {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 65) return "C";
  if (score >= 50) return "D";
  return "F";
}

interface AuditInput {
  meta: ReturnType<typeof Object> & any;
  opengraph: Record<string, string | null>;
  twitter: Record<string, string | null>;
  headings: { h1: string[]; h1_count: number; h2_count: number; h3_count: number };
  content: { word_count: number; image_count: number; images_missing_alt: number; internal_links: number; external_links: number };
  structured_data: { count: number; types: string[] };
  feeds: number;
  finalUrl: string;
  status: number;
  xRobots: string | null;
  truncated: boolean;
}

export function runSeoAudit(i: AuditInput) {
  let score = 100;
  const passed: string[] = [];
  const warnings: string[] = [];
  const errors: string[] = [];
  const pass = (m: string) => passed.push(m);
  const warn = (m: string, p: number) => { warnings.push(m); score -= p; };
  const err = (m: string, p: number) => { errors.push(m); score -= p; };

  if (i.status >= 200 && i.status < 300) pass("Page returned a successful HTTP status (" + i.status + ")");
  else if (i.status >= 300 && i.status < 400) warn("Page returned HTTP status " + i.status, 10);
  else err("Page returned HTTP error status " + i.status, 30);

  const t = i.meta.title as string | null;
  if (!t) err("Missing <title> tag", 20);
  else {
    const n = i.meta.title_length as number;
    if (n < 10) warn("Title is very short (" + n + " characters, recommended 30 to 60)", 6);
    else if (n > 60) warn("Title is long (" + n + " characters, recommended 30 to 60) and may be truncated in search results", 4);
    else if (n < 30) warn("Title is shorter than recommended (" + n + " characters, recommended 30 to 60)", 2);
    else pass("Title length is optimal (" + n + " characters)");
  }

  const d = i.meta.description as string | null;
  if (!d) err("Missing meta description", 15);
  else {
    const n = i.meta.description_length as number;
    if (n < 50) warn("Meta description is short (" + n + " characters, recommended 70 to 160)", 5);
    else if (n > 160) warn("Meta description is long (" + n + " characters, recommended 70 to 160) and may be truncated", 3);
    else pass("Meta description length is good (" + n + " characters)");
  }

  if (i.meta.canonical) pass("Canonical URL is declared");
  else warn("No canonical link element found", 5);

  if (i.headings.h1_count === 1) pass("Exactly one H1 heading found");
  else if (i.headings.h1_count === 0) err("No H1 heading found", 10);
  else warn("Multiple H1 headings found (" + i.headings.h1_count + ")", 4);

  if (i.headings.h2_count > 0) pass("Page uses H2 subheadings (" + i.headings.h2_count + ")");
  else warn("No H2 subheadings found", 2);

  if (i.meta.viewport) pass("Mobile viewport meta tag is present");
  else warn("Missing viewport meta tag, page may not be mobile friendly", 6);

  if (i.meta.lang) pass("HTML lang attribute is declared (" + i.meta.lang + ")");
  else warn("Missing lang attribute on the <html> element", 4);

  if (i.meta.charset) pass("Character encoding is declared (" + i.meta.charset + ")");
  else warn("Character encoding is not declared", 2);

  if (i.finalUrl.startsWith("https://")) pass("Page is served over HTTPS");
  else err("Page is not served over HTTPS", 8);

  const robots = ((i.meta.robots || "") + " " + (i.xRobots || "")).toLowerCase();
  if (/\bnoindex\b/.test(robots)) err("Page is marked noindex and will not appear in search results", 20);
  else pass("Page is indexable (no noindex directive)");

  if (i.opengraph["og:title"] && i.opengraph["og:description"] && i.opengraph["og:image"]) pass("Open Graph tags (title, description, image) are complete");
  else if (i.opengraph["og:title"] || i.opengraph["og:image"]) warn("Open Graph tags are incomplete", 2);
  else warn("No Open Graph tags found, social shares may look poor", 4);

  if (i.twitter["twitter:card"]) pass("Twitter Card tag is present (" + i.twitter["twitter:card"] + ")");
  else warn("No twitter:card tag found", 2);

  if (i.content.image_count === 0) pass("No images to check for alt text");
  else if (i.content.images_missing_alt === 0) pass("All " + i.content.image_count + " images have alt text");
  else {
    const ratio = i.content.images_missing_alt / i.content.image_count;
    warn(i.content.images_missing_alt + " of " + i.content.image_count + " images are missing alt text", ratio > 0.5 ? 6 : 3);
  }

  if (i.content.word_count >= 300) pass("Content length is substantial (" + i.content.word_count + " words)");
  else if (i.content.word_count >= 100) warn("Thin content (" + i.content.word_count + " words, 300 or more recommended)", 3);
  else warn("Very little text content (" + i.content.word_count + " words)", 6);

  if (i.structured_data.count > 0) pass("Structured data (JSON-LD) found: " + (i.structured_data.types.join(", ") || "untyped"));
  else warn("No JSON-LD structured data found", 3);

  if (i.meta.favicon) pass("Favicon reference resolved");

  if (i.truncated) warnings.push("HTML exceeded 2 MB and was truncated before analysis");

  score = Math.max(0, Math.min(100, Math.round(score)));
  return { score, grade: gradeFromScore(score), passed, warnings, errors };
}

// ---------------------------------------------------------------------------
// Technology detection
// ---------------------------------------------------------------------------

interface Signature {
  name: string;
  category: string;
  html?: RegExp[];
  headers?: Array<[string, RegExp]>;
  cookies?: RegExp;
  version?: RegExp;
}

const S = (name: string, category: string, sig: Omit<Signature, "name" | "category">): Signature => ({ name, category, ...sig });

export const TECH_SIGNATURES: Signature[] = [
  // Frameworks and libraries
  S("Next.js", "JavaScript frameworks", { html: [/<script[^>]+id=["']__NEXT_DATA__["']/i, /\/_next\/static\//i, /<meta[^>]+name=["']next-head-count["']/i], headers: [["x-powered-by", /next\.js/i], ["x-nextjs-cache", /.+/]] }),
  S("Nuxt", "JavaScript frameworks", { html: [/id=["']__nuxt["']/i, /window\.__NUXT__/i, /\/_nuxt\//i] }),
  S("React", "JavaScript frameworks", { html: [/data-reactroot/i, /data-reactid/i, /react(?:-dom)?(?:\.production|\.development)?(?:\.min)?\.js/i, /__REACT_DEVTOOLS/i] }),
  S("Vue.js", "JavaScript frameworks", { html: [/data-v-[0-9a-f]{8}/i, /vue(?:\.runtime)?(?:\.global)?(?:\.prod|\.min)?\.js/i, /__VUE__/i] }),
  S("Svelte", "JavaScript frameworks", { html: [/class=["'][^"']*svelte-[a-z0-9]{6}/i, /\/_app\/immutable\//i] }),
  S("SvelteKit", "JavaScript frameworks", { html: [/data-sveltekit-/i, /__sveltekit_/i] }),
  S("Astro", "JavaScript frameworks", { html: [/<astro-island/i, /astro-[a-z0-9]{8}/i, /<meta[^>]+name=["']generator["'][^>]+astro/i], version: /astro v?([\d.]+)/i }),
  S("Angular", "JavaScript frameworks", { html: [/\bng-version=["']([\d.]+)/i, /<app-root[\s>]/i, /\bng-app\b/i], version: /ng-version=["']([\d.]+)/i }),
  S("AngularJS", "JavaScript frameworks", { html: [/angular(?:\.min)?\.js/i, /\bng-controller\b/i] }),
  S("Gatsby", "JavaScript frameworks", { html: [/id=["']___gatsby["']/i, /\/page-data\//i, /gatsby-/i] }),
  S("Remix", "JavaScript frameworks", { html: [/window\.__remixContext/i, /__remixManifest/i] }),
  S("jQuery", "JavaScript libraries", { html: [/jquery(?:-|\.)([\d.]+)?(?:\.min)?\.js/i, /jquery\.min\.js/i], version: /jquery[-.]([\d]+\.[\d.]+)(?:\.min)?\.js/i }),
  S("Alpine.js", "JavaScript libraries", { html: [/alpine(?:js)?(?:\.min)?\.js/i, /\sx-data=/i] }),
  S("htmx", "JavaScript libraries", { html: [/htmx(?:\.min)?\.js/i, /\shx-(?:get|post|trigger)=/i] }),
  S("Lodash", "JavaScript libraries", { html: [/lodash(?:\.min)?\.js/i] }),
  S("Bootstrap", "UI frameworks", { html: [/bootstrap(?:\.min)?\.(?:css|js)/i, /bootstrap@[\d.]+/i], version: /bootstrap[@\/-]v?([\d]+\.[\d.]+)/i }),
  S("Tailwind CSS", "UI frameworks", { html: [/tailwind(?:css)?(?:\.min)?\.css/i, /cdn\.tailwindcss\.com/i, /class=["'][^"']*\b(?:flex|grid)\b[^"']*\b(?:items-center|justify-between|px-\d|py-\d|text-(?:sm|lg|xl))\b/i] }),
  S("Font Awesome", "Font scripts", { html: [/font-?awesome/i, /use\.fontawesome\.com/i, /kit\.fontawesome\.com/i] }),
  S("Google Fonts", "Font scripts", { html: [/fonts\.googleapis\.com/i, /fonts\.gstatic\.com/i] }),
  S("Modernizr", "JavaScript libraries", { html: [/modernizr/i] }),
  S("RequireJS", "JavaScript libraries", { html: [/require(?:\.min)?\.js/i, /data-main=/i] }),
  S("GSAP", "JavaScript libraries", { html: [/gsap(?:\.min)?\.js/i, /TweenMax/i] }),
  S("Three.js", "JavaScript libraries", { html: [/three(?:\.min|\.module)?\.js/i] }),
  S("D3.js", "JavaScript libraries", { html: [/d3(?:\.v\d)?(?:\.min)?\.js/i] }),
  S("Chart.js", "JavaScript libraries", { html: [/chart(?:\.umd)?(?:\.min)?\.js/i] }),
  S("Swiper", "JavaScript libraries", { html: [/swiper(?:-bundle)?(?:\.min)?\.(?:js|css)/i] }),
  S("Webpack", "Build tools", { html: [/webpackJsonp/i, /__webpack_require__/i, /webpackChunk/i] }),
  S("Vite", "Build tools", { html: [/\/@vite\/client/i, /type=["']module["'][^>]+src=["'][^"']*\/assets\/[^"']+-[A-Za-z0-9_-]{8}\.js/i] }),

  // CMS and site builders
  S("WordPress", "CMS", { html: [/\/wp-content\//i, /\/wp-includes\//i, /<meta[^>]+name=["']generator["'][^>]+wordpress/i, /wp-json/i], headers: [["link", /rel="?https:\/\/api\.w\.org/i], ["x-powered-by", /wordpress/i]], version: /wordpress\s+([\d.]+)/i }),
  S("WooCommerce", "Ecommerce", { html: [/woocommerce/i, /wc-ajax/i] }),
  S("Elementor", "Page builders", { html: [/elementor/i] }),
  S("Yoast SEO", "SEO plugins", { html: [/yoast/i] }),
  S("Shopify", "Ecommerce", { html: [/cdn\.shopify\.com/i, /Shopify\.theme/i, /shopify-features/i], headers: [["x-shopid", /.+/], ["x-shopify-stage", /.+/], ["x-sorting-hat-shopid", /.+/]] }),
  S("Webflow", "Website builders", { html: [/data-wf-(?:site|page)=/i, /webflow(?:\.min)?\.js/i, /<meta[^>]+content=["']Webflow["']/i] }),
  S("Ghost", "CMS", { html: [/<meta[^>]+name=["']generator["'][^>]+ghost/i, /ghost-(?:head|foot)/i, /\/ghost\/api\//i], version: /ghost\s+([\d.]+)/i }),
  S("Wix", "Website builders", { html: [/static\.wixstatic\.com/i, /wix\.com/i, /wixBiSession/i], headers: [["x-wix-request-id", /.+/]] }),
  S("Squarespace", "Website builders", { html: [/static1\.squarespace\.com/i, /squarespace-cdn/i, /SQUARESPACE_CONTEXT/i], headers: [["server", /squarespace/i]] }),
  S("Drupal", "CMS", { html: [/Drupal\.settings/i, /\/sites\/default\/files\//i, /<meta[^>]+name=["']generator["'][^>]+drupal/i], headers: [["x-generator", /drupal/i], ["x-drupal-cache", /.+/]] }),
  S("Joomla", "CMS", { html: [/<meta[^>]+name=["']generator["'][^>]+joomla/i, /\/media\/jui\//i] }),
  S("HubSpot CMS", "CMS", { html: [/hs-scripts\.com/i, /hubspot/i, /hsforms/i], headers: [["x-hs-cfworker-meta", /.+/], ["server", /hubspot/i]] }),
  S("Framer", "Website builders", { html: [/framerusercontent\.com/i, /<meta[^>]+name=["']generator["'][^>]+framer/i] }),
  S("Magento", "Ecommerce", { html: [/\/static\/version\d+\/frontend\//i, /Magento_/i, /mage\/cookies/i], cookies: /(?:^|;\s*)(?:X-Magento-Vary|mage-cache-storage)/i }),
  S("BigCommerce", "Ecommerce", { html: [/cdn\d*\.bigcommerce\.com/i, /bigcommerce/i] }),
  S("PrestaShop", "Ecommerce", { html: [/prestashop/i] }),
  S("Blogger", "CMS", { html: [/www\.blogger\.com/i, /blogspot\.com/i] }),
  S("Docusaurus", "Static site generators", { html: [/<meta[^>]+name=["']generator["'][^>]+docusaurus/i, /docusaurus/i] }),
  S("Hugo", "Static site generators", { html: [/<meta[^>]+name=["']generator["'][^>]+hugo/i], version: /hugo\s+([\d.]+)/i }),
  S("Jekyll", "Static site generators", { html: [/<meta[^>]+name=["']generator["'][^>]+jekyll/i] }),
  S("Hexo", "Static site generators", { html: [/<meta[^>]+name=["']generator["'][^>]+hexo/i] }),
  S("Eleventy", "Static site generators", { html: [/<meta[^>]+name=["']generator["'][^>]+eleventy/i] }),
  S("MkDocs", "Static site generators", { html: [/<meta[^>]+name=["']generator["'][^>]+mkdocs/i] }),

  // CDN and hosting
  S("Cloudflare", "CDN", { headers: [["server", /cloudflare/i], ["cf-ray", /.+/], ["cf-cache-status", /.+/]], html: [/\/cdn-cgi\//i] }),
  S("Fastly", "CDN", { headers: [["x-served-by", /cache-/i], ["via", /varnish/i], ["x-fastly-request-id", /.+/], ["fastly-debug-digest", /.+/]] }),
  S("Amazon CloudFront", "CDN", { headers: [["via", /cloudfront/i], ["x-amz-cf-id", /.+/], ["x-amz-cf-pop", /.+/], ["server", /cloudfront/i]] }),
  S("Amazon S3", "Hosting", { headers: [["server", /amazons3/i]] }),
  S("Vercel", "Hosting", { headers: [["server", /vercel/i], ["x-vercel-id", /.+/], ["x-vercel-cache", /.+/]] }),
  S("Netlify", "Hosting", { headers: [["server", /netlify/i], ["x-nf-request-id", /.+/]] }),
  S("Akamai", "CDN", { headers: [["server", /akamaighost|akamai/i], ["x-akamai-transformed", /.+/]] }),
  S("Google Cloud CDN", "CDN", { headers: [["via", /google/i], ["server", /google frontend|ESF/i]] }),
  S("Azure CDN", "CDN", { headers: [["x-azure-ref", /.+/], ["x-msedge-ref", /.+/]] }),
  S("jsDelivr", "CDN", { headers: [["x-jsd-version", /.+/]], html: [/cdn\.jsdelivr\.net/i] }),
  S("cdnjs", "CDN", { html: [/cdnjs\.cloudflare\.com/i] }),
  S("unpkg", "CDN", { html: [/unpkg\.com/i] }),
  S("Sucuri", "Security", { headers: [["x-sucuri-id", /.+/], ["server", /sucuri/i]] }),
  S("GitHub Pages", "Hosting", { headers: [["server", /github\.com/i], ["x-github-request-id", /.+/]] }),
  S("Heroku", "Hosting", { headers: [["via", /heroku/i], ["server", /heroku/i]] }),

  // Servers and languages
  S("nginx", "Web servers", { headers: [["server", /nginx/i]], version: /nginx\/([\d.]+)/i }),
  S("Apache HTTP Server", "Web servers", { headers: [["server", /apache/i]], version: /apache\/([\d.]+)/i }),
  S("Caddy", "Web servers", { headers: [["server", /caddy/i], ["via", /caddy/i]] }),
  S("Microsoft IIS", "Web servers", { headers: [["server", /microsoft-iis/i]], version: /iis\/([\d.]+)/i }),
  S("LiteSpeed", "Web servers", { headers: [["server", /litespeed/i]] }),
  S("OpenResty", "Web servers", { headers: [["server", /openresty/i]] }),
  S("Envoy", "Web servers", { headers: [["server", /envoy/i], ["x-envoy-upstream-service-time", /.+/]] }),
  S("PHP", "Programming languages", { headers: [["x-powered-by", /php/i]], cookies: /(?:^|;\s*)PHPSESSID=/i, version: /php\/([\d.]+)/i }),
  S("ASP.NET", "Programming languages", { headers: [["x-powered-by", /asp\.net/i], ["x-aspnet-version", /.+/]], cookies: /(?:^|;\s*)ASP\.NET_SessionId=/i, html: [/__VIEWSTATE/i] }),
  S("Express", "Web frameworks", { headers: [["x-powered-by", /express/i]], cookies: /(?:^|;\s*)connect\.sid=/i }),
  S("Node.js", "Programming languages", { headers: [["x-powered-by", /node|express/i]] }),
  S("Ruby on Rails", "Web frameworks", { headers: [["x-powered-by", /phusion passenger/i], ["server", /puma|passenger/i]], cookies: /(?:^|;\s*)_[a-z0-9_]*session=/i, html: [/name=["']csrf-param["']/i] }),
  S("Django", "Web frameworks", { cookies: /(?:^|;\s*)csrftoken=/i, html: [/name=["']csrfmiddlewaretoken["']/i] }),
  S("Laravel", "Web frameworks", { cookies: /(?:^|;\s*)laravel_session=/i, headers: [["set-cookie", /laravel_session/i]] }),
  S("Java", "Programming languages", { cookies: /(?:^|;\s*)JSESSIONID=/i, headers: [["x-powered-by", /servlet|jsp|java/i]] }),

  // Analytics and marketing
  S("Google Analytics 4", "Analytics", { html: [/googletagmanager\.com\/gtag\/js\?id=G-/i, /gtag\(\s*['"]config['"]\s*,\s*['"]G-/i] }),
  S("Google Analytics (Universal)", "Analytics", { html: [/google-analytics\.com\/(?:analytics|ga)\.js/i, /['"]UA-\d+-\d+['"]/i] }),
  S("Google Tag Manager", "Tag managers", { html: [/googletagmanager\.com\/gtm\.js/i, /GTM-[A-Z0-9]{4,}/, /googletagmanager\.com\/ns\.html/i] }),
  S("Google Ads", "Advertising", { html: [/googleadservices\.com/i, /AW-\d{6,}/, /googlesyndication\.com/i] }),
  S("Plausible Analytics", "Analytics", { html: [/plausible\.io\/js\//i, /plausible\.[a-z]+\/js/i] }),
  S("PostHog", "Analytics", { html: [/posthog(?:\.min)?\.js/i, /posthog\.init/i, /[a-z.]*posthog\.com\/static/i] }),
  S("Mixpanel", "Analytics", { html: [/mixpanel/i] }),
  S("Segment", "Analytics", { html: [/cdn\.segment\.(?:com|io)/i, /analytics\.load\(/i] }),
  S("Amplitude", "Analytics", { html: [/amplitude(?:\.min)?\.js/i, /cdn\.amplitude\.com/i] }),
  S("Hotjar", "Analytics", { html: [/static\.hotjar\.com/i, /hotjar/i] }),
  S("Microsoft Clarity", "Analytics", { html: [/clarity\.ms\/tag/i] }),
  S("Matomo", "Analytics", { html: [/matomo\.js/i, /piwik\.js/i] }),
  S("Fathom Analytics", "Analytics", { html: [/cdn\.usefathom\.com/i] }),
  S("Umami", "Analytics", { html: [/umami(?:\.is)?\/(?:script|umami)\.js/i, /data-website-id=/i] }),
  S("Cloudflare Web Analytics", "Analytics", { html: [/static\.cloudflareinsights\.com/i] }),
  S("Vercel Analytics", "Analytics", { html: [/_vercel\/insights/i, /va\.vercel-scripts\.com/i] }),
  S("Facebook Pixel", "Advertising", { html: [/connect\.facebook\.net\/[a-z_]+\/fbevents\.js/i, /fbq\(\s*['"]init['"]/i] }),
  S("LinkedIn Insight Tag", "Advertising", { html: [/snap\.licdn\.com/i] }),
  S("TikTok Pixel", "Advertising", { html: [/analytics\.tiktok\.com/i] }),
  S("Intercom", "Live chat", { html: [/widget\.intercom\.io/i, /intercomSettings/i] }),
  S("Zendesk", "Live chat", { html: [/static\.zdassets\.com/i, /zendesk/i] }),
  S("Crisp", "Live chat", { html: [/client\.crisp\.chat/i] }),
  S("Drift", "Live chat", { html: [/js\.driftt\.com/i] }),
  S("HubSpot Chat", "Live chat", { html: [/js\.hs-scripts\.com/i, /js\.usemessages\.com/i] }),
  S("reCAPTCHA", "Security", { html: [/google\.com\/recaptcha/i, /gstatic\.com\/recaptcha/i, /g-recaptcha/i] }),
  S("hCaptcha", "Security", { html: [/hcaptcha\.com/i] }),
  S("Cloudflare Turnstile", "Security", { html: [/challenges\.cloudflare\.com\/turnstile/i, /cf-turnstile/i] }),
  S("Cloudflare Bot Management", "Security", { html: [/challenge-platform/i], headers: [["cf-mitigated", /.+/]] }),
  S("OneTrust", "Cookie compliance", { html: [/cdn\.cookielaw\.org/i, /onetrust/i] }),
  S("Cookiebot", "Cookie compliance", { html: [/consent\.cookiebot\.com/i] }),

  // Payments
  S("Stripe", "Payments", { html: [/js\.stripe\.com/i, /checkout\.stripe\.com/i, /stripe(?:\.min)?\.js/i] }),
  S("PayPal", "Payments", { html: [/paypal\.com\/sdk\/js/i, /paypalobjects\.com/i, /paypal-button/i] }),
  S("Paddle", "Payments", { html: [/cdn\.paddle\.com/i, /paddle\.js/i, /Paddle\.(?:Setup|Initialize)/i] }),
  S("Lemon Squeezy", "Payments", { html: [/lemonsqueezy\.com/i, /assets\.lemonsqueezy\.com/i] }),
  S("Gumroad", "Payments", { html: [/gumroad\.com/i] }),
  S("Braintree", "Payments", { html: [/js\.braintreegateway\.com/i] }),
  S("Square", "Payments", { html: [/squareup\.com\/(?:v2\/)?(?:payments\/)?.*\.js/i, /square\.site/i] }),
  S("Klarna", "Payments", { html: [/klarna/i] }),

  // Misc
  S("Algolia", "Search engines", { html: [/algolia(?:net)?\.(?:com|net)/i, /algoliasearch/i] }),
  S("Sentry", "Monitoring", { html: [/browser\.sentry-cdn\.com/i, /sentry\.io/i, /@sentry\//i] }),
  S("AMP", "Accelerated pages", { html: [/<html[^>]+(?:\samp|\s⚡)[\s>]/i, /cdn\.ampproject\.org/i] }),
  S("Open Graph", "Metadata", { html: [/property=["']og:/i] }),
  S("Progressive Web App", "Miscellaneous", { html: [/<link[^>]+rel=["']manifest["']/i] }),
  S("HTTP/3", "Performance", { headers: [["alt-svc", /h3/i]] }),
  S("HSTS", "Security", { headers: [["strict-transport-security", /.+/]] }),
];

export function detectTechnologies(html: string, headers: Headers) {
  const cookieHeader = headers.get("set-cookie") || "";
  const found: Array<{ name: string; category: string; version: string | null; evidence: string }> = [];
  for (const sig of TECH_SIGNATURES) {
    let evidence: string | null = null;
    if (sig.headers) {
      for (const [h, re] of sig.headers) {
        const v = headers.get(h);
        if (v && re.test(v)) { evidence = "header " + h; break; }
      }
    }
    if (!evidence && sig.cookies && sig.cookies.test(cookieHeader)) evidence = "cookie";
    if (!evidence && sig.html) {
      for (const re of sig.html) if (re.test(html)) { evidence = "html"; break; }
    }
    if (evidence) {
      let version: string | null = null;
      if (sig.version) {
        const src = evidence.startsWith("header") ? (headers.get(evidence.slice(7)) || "") + " " + html.slice(0, 200000) : html;
        const vm = src.match(sig.version);
        if (vm && vm[1]) version = vm[1];
      }
      found.push({ name: sig.name, category: sig.category, version, evidence });
    }
  }
  const byCategory: Record<string, string[]> = {};
  for (const f of found) (byCategory[f.category] ||= []).push(f.name);
  return { count: found.length, technologies: found, by_category: byCategory };
}

const SECURITY_HEADERS: Array<{ header: string; label: string; weight: number; advice: string }> = [
  { header: "strict-transport-security", label: "HSTS", weight: 25, advice: "Add Strict-Transport-Security: max-age=31536000; includeSubDomains" },
  { header: "content-security-policy", label: "CSP", weight: 25, advice: "Add a Content-Security-Policy header to restrict script and resource origins" },
  { header: "x-frame-options", label: "X-Frame-Options", weight: 15, advice: "Add X-Frame-Options: SAMEORIGIN or a CSP frame-ancestors directive" },
  { header: "x-content-type-options", label: "X-Content-Type-Options", weight: 15, advice: "Add X-Content-Type-Options: nosniff" },
  { header: "referrer-policy", label: "Referrer-Policy", weight: 10, advice: "Add Referrer-Policy: strict-origin-when-cross-origin" },
  { header: "permissions-policy", label: "Permissions-Policy", weight: 10, advice: "Add Permissions-Policy to restrict camera, microphone and geolocation access" },
];

export function auditSecurityHeaders(headers: Headers, finalUrl: string) {
  const checks: Array<Record<string, unknown>> = [];
  let score = 0;
  const csp = headers.get("content-security-policy") || "";
  for (const s of SECURITY_HEADERS) {
    let value = headers.get(s.header);
    let present = !!value;
    // frame-ancestors in CSP is an accepted equivalent of X-Frame-Options
    if (!present && s.header === "x-frame-options" && /frame-ancestors/i.test(csp)) {
      present = true;
      value = "via CSP frame-ancestors";
    }
    if (present) score += s.weight;
    checks.push({
      header: s.label,
      present,
      value: value ? (value.length > 300 ? value.slice(0, 300) + "..." : value) : null,
      weight: s.weight,
      recommendation: present ? null : s.advice,
    });
  }
  const server = headers.get("server");
  const powered = headers.get("x-powered-by");
  const leaks: string[] = [];
  if (server && /\d/.test(server)) leaks.push("Server header discloses version: " + server);
  if (powered) leaks.push("X-Powered-By header discloses technology: " + powered);
  if (!finalUrl.startsWith("https://")) leaks.push("Site is not served over HTTPS");
  if (leaks.length) score = Math.max(0, score - Math.min(10, leaks.length * 5));
  score = Math.max(0, Math.min(100, score));
  return {
    score,
    grade: gradeFromScore(score),
    https: finalUrl.startsWith("https://"),
    headers: checks,
    present_count: checks.filter((c) => c.present).length,
    missing: checks.filter((c) => !c.present).map((c) => c.header),
    information_leaks: leaks,
  };
}

// ---------------------------------------------------------------------------
// Link extraction
// ---------------------------------------------------------------------------

const SOCIAL_HOSTS: Array<[string, RegExp]> = [
  ["x", /^(?:www\.|mobile\.)?(?:x|twitter)\.com$/i],
  ["github", /^(?:www\.)?github\.com$/i],
  ["linkedin", /^(?:[a-z]+\.)?linkedin\.com$/i],
  ["youtube", /^(?:www\.|m\.)?(?:youtube\.com|youtu\.be)$/i],
  ["instagram", /^(?:www\.)?instagram\.com$/i],
  ["facebook", /^(?:[a-z]+\.)?(?:facebook\.com|fb\.com|fb\.me)$/i],
  ["discord", /^(?:www\.)?(?:discord\.gg|discord\.com|discordapp\.com)$/i],
];

export function extractLinks(page: FetchedPage) {
  const html = page.body.replace(/<!--[\s\S]*?-->/g, " ");
  const base = page.final_url;
  const pageHost = baseDomain(new URL(base).hostname);
  const internal = new Set<string>(), external = new Set<string>(), mailto = new Set<string>(), tel = new Set<string>();
  const social: Record<string, Set<string>> = {};
  const feeds = new Set<string>();

  const anchorRe = /<a(?=[\s/>])([^>]*)>/gi;
  let m: RegExpExecArray | null;
  let totalAnchors = 0;
  while ((m = anchorRe.exec(html)) !== null) {
    const attrs = parseAttrs("<a" + m[1] + ">");
    if (attrs.href === undefined) continue;
    totalAnchors++;
    const raw = decodeEntities(attrs.href).trim();
    if (!raw || raw.startsWith("#") || /^(?:javascript|data|sms|blob):/i.test(raw)) continue;
    if (/^mailto:/i.test(raw)) { mailto.add(raw.replace(/^mailto:/i, "").split("?")[0]); continue; }
    if (/^tel:/i.test(raw)) { tel.add(raw.replace(/^tel:/i, "")); continue; }
    let abs: URL;
    try { abs = new URL(raw, base); } catch { continue; }
    if (abs.protocol !== "http:" && abs.protocol !== "https:") continue;
    abs.hash = "";
    const href = abs.toString();
    const host = abs.hostname.toLowerCase();
    const socialHit = SOCIAL_HOSTS.find(([, re]) => re.test(host));
    if (socialHit) { (social[socialHit[0]] ||= new Set()).add(href); continue; }
    const h = baseDomain(host);
    if (h === pageHost || h.endsWith("." + pageHost)) internal.add(href);
    else external.add(href);
  }
  for (const l of findTags(html, "link")) {
    const rel = (l.rel || "").toLowerCase().split(/\s+/);
    if (rel.includes("alternate") && /rss|atom|feed/i.test(l.type || "") && l.href) {
      const u = resolveUrl(l.href, base);
      if (u) feeds.add(u);
    }
  }
  for (const a of [internal, external]) {
    for (const u of a) if (/\.(?:rss|atom|xml)(?:$|\?)|\/(?:feed|rss|atom)\/?$/i.test(u)) feeds.add(u);
  }

  const socialOut: Record<string, string[]> = {};
  let socialCount = 0;
  for (const [k, v] of Object.entries(social)) { socialOut[k] = [...v]; socialCount += v.size; }
  const cap = (s: Set<string>) => [...s].slice(0, 500);
  return {
    counts: {
      total_anchors: totalAnchors,
      unique_links: internal.size + external.size + socialCount + mailto.size + tel.size,
      internal: internal.size,
      external: external.size,
      social: socialCount,
      mailto: mailto.size,
      tel: tel.size,
      feeds: feeds.size,
    },
    internal: cap(internal),
    external: cap(external),
    social: socialOut,
    mailto: [...mailto],
    tel: [...tel],
    feeds: [...feeds],
  };
}

// ---------------------------------------------------------------------------
// Endpoint handlers
// ---------------------------------------------------------------------------

function getTarget(reqUrl: URL): URL {
  return validateTargetUrl(reqUrl.searchParams.get("url"));
}

async function doExtract(target: URL) {
  const page = await fetchPage(target);
  const x = extractMetadata(page);
  return {
    success: true,
    url: page.requested_url,
    final_url: page.final_url,
    status_code: page.status_code,
    content_type: page.headers.get("content-type"),
    response_time_ms: page.response_time_ms,
    redirects: page.redirects,
    html_bytes: page.bytes,
    truncated: page.truncated,
    meta: x.meta,
    opengraph: x.opengraph,
    twitter: x.twitter,
    structured_data: x.structured_data,
    headings: x.headings,
    content: x.content,
    feeds: x.feeds,
    seo_audit: x.seo_audit,
  };
}

async function handleExtract(reqUrl: URL): Promise<Response> {
  return json(await doExtract(getTarget(reqUrl)));
}

async function handleTech(reqUrl: URL): Promise<Response> {
  const page = await fetchPage(getTarget(reqUrl));
  const tech = detectTechnologies(page.body, page.headers);
  const security = auditSecurityHeaders(page.headers, page.final_url);
  const interesting = ["server", "x-powered-by", "via", "cf-ray", "x-vercel-id", "x-nf-request-id", "x-amz-cf-id", "x-served-by", "content-encoding", "alt-svc", "x-generator", "link"];
  const responseHeaders: Record<string, string> = {};
  for (const h of interesting) { const v = page.headers.get(h); if (v) responseHeaders[h] = v.length > 300 ? v.slice(0, 300) + "..." : v; }
  return json({
    success: true,
    url: page.requested_url,
    final_url: page.final_url,
    status_code: page.status_code,
    response_time_ms: page.response_time_ms,
    technology_count: tech.count,
    technologies: tech.technologies,
    by_category: tech.by_category,
    signatures_checked: TECH_SIGNATURES.length,
    security_headers: security,
    response_headers: responseHeaders,
  });
}

async function handleLinks(reqUrl: URL): Promise<Response> {
  const page = await fetchPage(getTarget(reqUrl));
  const links = extractLinks(page);
  return json({
    success: true,
    url: page.requested_url,
    final_url: page.final_url,
    status_code: page.status_code,
    response_time_ms: page.response_time_ms,
    ...links,
  });
}

async function handleBatch(req: Request): Promise<Response> {
  const ct = req.headers.get("content-type") || "";
  let body: any;
  try {
    body = await req.json();
  } catch {
    throw new HttpError(400, "invalid_json", "Request body must be valid JSON, for example {\"urls\": [\"https://example.com\"]}");
  }
  const urls = Array.isArray(body) ? body : body?.urls;
  if (!Array.isArray(urls)) throw new HttpError(422, "invalid_body", "Request body must contain a 'urls' array of strings");
  if (urls.length === 0) throw new HttpError(422, "empty_batch", "The 'urls' array must contain at least one URL");
  if (urls.length > MAX_BATCH) throw new HttpError(422, "batch_limit_exceeded", "A maximum of " + MAX_BATCH + " URLs is allowed per batch request");
  if (urls.some((u) => typeof u !== "string")) throw new HttpError(422, "invalid_body", "Every item in the 'urls' array must be a string");

  const settled = await Promise.allSettled(urls.map(async (u: string) => doExtract(validateTargetUrl(u))));
  const results = settled.map((r, idx) => {
    if (r.status === "fulfilled") return { ok: true, ...r.value, url: urls[idx] };
    const e = r.reason;
    const status = e instanceof HttpError ? e.status : 500;
    const code = e instanceof HttpError ? e.code : "internal_error";
    return { url: urls[idx], ok: false, error: { status, code, message: e instanceof Error ? e.message : "Unknown error" } };
  });
  const succeeded = results.filter((r) => r.ok).length;
  return json({ success: true, count: results.length, succeeded, failed: results.length - succeeded, results });
}

function stats() {
  const categories = [...new Set(TECH_SIGNATURES.map((s) => s.category))];
  return {
    service: "SitePulse SEO, Metadata and Tech Stack Extractor API",
    id: SERVICE,
    version: VERSION,
    status: "operational",
    capabilities: [
      "SEO metadata extraction: title, description, canonical, robots, language, charset, viewport, favicon",
      "Open Graph and Twitter Card extraction",
      "JSON-LD structured data parsing",
      "Heading structure and content statistics",
      "SEO audit score from 0 to 100 with letter grade and recommendations",
      "Technology stack detection from HTTP headers and HTML signatures",
      "Security headers audit with score and grade",
      "Link extraction grouped into internal, external, social, mailto, tel and feeds",
      "Batch analysis of up to 10 URLs in parallel",
    ],
    endpoints: ["GET /health", "GET /v1/extract", "GET /v1/tech", "GET /v1/links", "POST /v1/batch", "GET /v1/stats", "GET /openapi.json"],
    supported_tech_signatures: TECH_SIGNATURES.length,
    tech_categories: categories,
    limits: { max_batch_urls: MAX_BATCH, fetch_timeout_seconds: FETCH_TIMEOUT_MS / 1000, max_html_bytes: MAX_HTML_BYTES, max_redirects: MAX_REDIRECTS },
    security: { ssrf_protection: true, blocked: "private, loopback, link-local and internal hostnames, non-http schemes" },
  };
}

const OPENAPI = buildOpenApi();

function buildOpenApi() {
  const urlParam = {
    name: "url",
    in: "query",
    required: true,
    description: "The full public website URL to analyze, for example https://example.com",
    schema: { type: "string", example: "https://example.com" },
  };
  const errResponses = {
    "400": { description: "The url parameter is missing, invalid, uses a non-http scheme or points to a blocked private host" },
    "502": { description: "The target website could not be reached because of a DNS, TLS, network or redirect error" },
    "504": { description: "The target website did not respond within the 10 second fetch timeout limit" },
  };
  const ok = (desc: string) => ({ "200": { description: desc, content: { "application/json": { schema: { type: "object" } } } }, ...errResponses });
  return {
    openapi: "3.0.3",
    info: {
      title: "SitePulse SEO, Metadata and Tech Stack Extractor API",
      version: VERSION,
      description:
        "SitePulse analyzes any public web page and returns SEO metadata, Open Graph and Twitter Card tags, JSON-LD structured data, headings, content statistics, an SEO audit score with grade, detected technology stack, security headers audit and categorized links. Includes SSRF protection and batch analysis of up to 10 URLs.",
    },
    servers: [{ url: "https://sitepulse-api.mailguard-edge.workers.dev", description: "Production edge server" }],
    paths: {
      "/health": {
        get: {
          operationId: "healthCheck",
          summary: "Check that the SitePulse API service is running and healthy",
          description: "Returns the current health status, service identifier and version number of the SitePulse API.",
          tags: ["Service"],
          responses: { "200": { description: "The service is healthy and ready to accept analysis requests" } },
        },
      },
      "/v1/extract": {
        get: {
          operationId: "extractSeoMetadata",
          summary: "Extract SEO metadata, social tags, headings and an SEO audit score",
          description:
            "Fetches the given URL and returns title, meta description, canonical, robots, language, Open Graph and Twitter Card tags, JSON-LD structured data, headings, content statistics and an SEO audit score from 0 to 100 with a letter grade.",
          tags: ["SEO Analysis"],
          parameters: [urlParam],
          responses: ok("SEO metadata and audit report for the requested page was generated successfully"),
        },
      },
      "/v1/tech": {
        get: {
          operationId: "detectTechnologies",
          summary: "Detect the technology stack and audit security headers of a website",
          description:
            "Detects frameworks, CMS platforms, CDN providers, analytics tools, payment providers and web servers from HTTP headers and HTML signatures, and returns a security headers audit with a score from 0 to 100.",
          tags: ["Technology Detection"],
          parameters: [urlParam],
          responses: ok("Detected technologies and security headers audit were returned successfully"),
        },
      },
      "/v1/links": {
        get: {
          operationId: "extractLinks",
          summary: "Extract and categorize all links found on a web page",
          description:
            "Fetches the given URL and returns deduplicated links grouped into internal, external, social networks, mailto, tel and RSS or Atom feeds, together with total counts for each group.",
          tags: ["Link Analysis"],
          parameters: [urlParam],
          responses: ok("Categorized links and link counts for the requested page were returned successfully"),
        },
      },
      "/v1/batch": {
        post: {
          operationId: "batchExtractSeoMetadata",
          summary: "Run SEO metadata extraction for up to 10 URLs in a single request",
          description:
            "Accepts a JSON body with a urls array containing up to 10 URLs, analyzes them in parallel and returns the extraction result or error for each URL along with success and failure counts.",
          tags: ["SEO Analysis"],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["urls"],
                  properties: { urls: { type: "array", maxItems: 10, items: { type: "string" }, example: ["https://example.com", "https://github.com"] } },
                },
              },
            },
          },
          responses: {
            "200": { description: "Batch analysis finished and per-URL results were returned successfully" },
            "400": { description: "The request body is not valid JSON" },
            "422": { description: "The urls array is missing, empty, contains non-string items or has more than 10 URLs" },
          },
        },
      },
      "/v1/stats": {
        get: {
          operationId: "serviceStats",
          summary: "Get SitePulse service capabilities, limits and supported technology signatures",
          description: "Returns the list of service capabilities, available endpoints, request limits, version and the number of supported technology detection signatures.",
          tags: ["Service"],
          responses: { "200": { description: "Service capabilities and statistics were returned successfully" } },
        },
      },
      "/openapi.json": {
        get: {
          operationId: "openApiSpec",
          summary: "Download the OpenAPI 3.0.3 specification document for this API",
          description: "Returns the machine readable OpenAPI 3.0.3 specification describing all SitePulse endpoints, parameters and responses.",
          tags: ["Service"],
          responses: { "200": { description: "The OpenAPI specification document was returned successfully" } },
        },
      },
    },
  };
}

function overview() {
  return {
    name: "SitePulse SEO, Metadata and Tech Stack Extractor API",
    version: VERSION,
    description: "Analyze any public web page for SEO metadata, social tags, structured data, technology stack, security headers and links.",
    documentation: "/openapi.json",
    endpoints: [
      { method: "GET", path: "/health", description: "Service health check" },
      { method: "GET", path: "/v1/extract?url=https://example.com", description: "SEO metadata, social tags, structured data and SEO audit score" },
      { method: "GET", path: "/v1/tech?url=https://example.com", description: "Technology stack detection and security headers audit" },
      { method: "GET", path: "/v1/links?url=https://example.com", description: "Categorized internal, external, social and feed links" },
      { method: "POST", path: "/v1/batch", description: "Batch SEO extraction for up to 10 URLs" },
      { method: "GET", path: "/v1/stats", description: "Service capabilities and statistics" },
      { method: "GET", path: "/openapi.json", description: "OpenAPI 3.0.3 specification" },
    ],
  };
}

export async function handleRequest(request: Request): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }
  try {
    if (path === "/v1/batch") {
      if (request.method !== "POST") return errorResponse(405, "method_not_allowed", "Use POST with a JSON body for /v1/batch");
      return await handleBatch(request);
    }
    if (request.method !== "GET" && request.method !== "HEAD") {
      return errorResponse(405, "method_not_allowed", "Only GET requests are supported for this endpoint");
    }
    switch (path) {
      case "/": return json(overview());
      case "/health": return json({ status: "ok", service: SERVICE, version: VERSION });
      case "/openapi.json": return json(OPENAPI);
      case "/v1/stats": return json(stats());
      case "/v1/extract": return await handleExtract(url);
      case "/v1/tech": return await handleTech(url);
      case "/v1/links": return await handleLinks(url);
      default: return errorResponse(404, "not_found", "Unknown endpoint. See /openapi.json for the list of available endpoints");
    }
  } catch (e) {
    if (e instanceof HttpError) return errorResponse(e.status, e.code, e.message);
    return errorResponse(500, "internal_error", "An unexpected error occurred while processing the request");
  }
}

export default {
  fetch(request: Request): Promise<Response> {
    return handleRequest(request);
  },
};
