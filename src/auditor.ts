import * as cheerio from "cheerio";

export interface DomainAuditResult {
  inputUrl: string;
  finalUrl: string;
  domain: string;
  httpStatus: number;
  geoScore: number;
  isHttps: boolean;
  hasRobotsTxt: boolean;
  robotsBlocksAiBots: boolean;
  hasSitemapXml: boolean;
  hasLlmsTxt: boolean;
  llmsTxtLength: number;
  jsonLdTypes: string[];
  hasOpenGraph: boolean;
  hasCanonical: boolean;
  hasPrivacyPolicy: boolean;
  hasTermsOfService: boolean;
  securityHeaders: {
    hsts: boolean;
    csp: boolean;
    xFrameOptions: boolean;
  };
  emails: string[];
  auditedAt: string;
}

export function normalizeAuditUrl(rawUrl: string): string | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) && !/^https?:\/\//i.test(trimmed)) {
    return null;
  }
  const withProtocol = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    const parsed = new URL(withProtocol);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

function extractJsonLdTypes($: cheerio.CheerioAPI): string[] {
  const types = new Set<string>();
  $('script[type="application/ld+json"]').each((_, el) => {
    const raw = $(el).text().trim();
    if (!raw) return;
    try {
      const parsed = JSON.parse(raw) as unknown;
      const collect = (node: unknown): void => {
        if (!node || typeof node !== "object") return;
        if (Array.isArray(node)) {
          node.forEach(collect);
          return;
        }
        const record = node as Record<string, unknown>;
        if (typeof record["@type"] === "string") {
          types.add(record["@type"]);
        } else if (Array.isArray(record["@type"])) {
          for (const t of record["@type"]) {
            if (typeof t === "string") types.add(t);
          }
        }
        if (Array.isArray(record["@graph"])) {
          record["@graph"].forEach(collect);
        }
      };
      collect(parsed);
    } catch {
      // Ignore invalid JSON-LD blocks
    }
  });
  return [...types];
}

function checksRobotsBlocksAi(robotsContent: string): boolean {
  if (!robotsContent) return false;
  return /User-agent:\s*(GPTBot|OAI-SearchBot|ClaudeBot|PerplexityBot)[\s\S]{0,120}?Disallow:\s*\/\s*$/im.test(
    robotsContent
  );
}

function extractPublicEmails(html: string): string[] {
  const matches = html.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) ?? [];
  const filtered = new Set<string>();
  for (const email of matches) {
    const lower = email.toLowerCase();
    if (
      lower.endsWith(".png") ||
      lower.endsWith(".jpg") ||
      lower.endsWith(".webp") ||
      lower.includes("example.com") ||
      lower.includes("sentry.io")
    ) {
      continue;
    }
    filtered.add(lower);
    if (filtered.size >= 5) break;
  }
  return [...filtered];
}

export function buildDomainAuditResult(params: {
  inputUrl: string;
  finalUrl: string;
  httpStatus: number;
  html: string;
  headers: Record<string, string>;
  robotsTxt: { ok: boolean; text: string };
  sitemapXml: { ok: boolean };
  llmsTxt: { ok: boolean; text: string };
}): DomainAuditResult {
  const { inputUrl, finalUrl, httpStatus, html, headers, robotsTxt, sitemapXml, llmsTxt } = params;
  const $ = cheerio.load(html);
  const parsedFinal = new URL(finalUrl);
  const domain = parsedFinal.hostname.replace(/^www\./, "");
  const isHttps = parsedFinal.protocol === "https:";

  const jsonLdTypes = extractJsonLdTypes($);
  const hasOpenGraph = Boolean(
    $('meta[property="og:title"]').attr("content")?.trim() &&
      $('meta[property="og:description"]').attr("content")?.trim()
  );
  const hasCanonical = Boolean($('link[rel="canonical"]').attr("href")?.trim());

  let hasPrivacyPolicy = false;
  let hasTermsOfService = false;
  $("a[href]").each((_, el) => {
    const href = ($(el).attr("href") || "").toLowerCase();
    const text = $(el).text().toLowerCase();
    if (href.includes("privacy") || text.includes("privacy")) {
      hasPrivacyPolicy = true;
    }
    if (href.includes("terms") || text.includes("terms")) {
      hasTermsOfService = true;
    }
  });

  const hasLlmsTxt = llmsTxt.ok && llmsTxt.text.trim().length > 20;
  const robotsBlocksAiBots = robotsTxt.ok ? checksRobotsBlocksAi(robotsTxt.text) : false;

  let geoScore = 0;
  if (isHttps) geoScore += 15;
  if (robotsTxt.ok) geoScore += 15;
  if (sitemapXml.ok) geoScore += 15;
  if (hasLlmsTxt) geoScore += 20;
  if (jsonLdTypes.length > 0) geoScore += 15;
  if (hasOpenGraph && hasCanonical) geoScore += 10;
  if (hasPrivacyPolicy && hasTermsOfService) geoScore += 10;

  return {
    inputUrl,
    finalUrl,
    domain,
    httpStatus,
    geoScore,
    isHttps,
    hasRobotsTxt: robotsTxt.ok,
    robotsBlocksAiBots,
    hasSitemapXml: sitemapXml.ok,
    hasLlmsTxt,
    llmsTxtLength: hasLlmsTxt ? llmsTxt.text.trim().length : 0,
    jsonLdTypes,
    hasOpenGraph,
    hasCanonical,
    hasPrivacyPolicy,
    hasTermsOfService,
    securityHeaders: {
      hsts: Boolean(headers["strict-transport-security"]),
      csp: Boolean(headers["content-security-policy"]),
      xFrameOptions: Boolean(headers["x-frame-options"]),
    },
    emails: extractPublicEmails(html),
    auditedAt: new Date().toISOString(),
  };
}
