import { describe, it, expect } from "vitest";
import { buildDomainAuditResult, normalizeAuditUrl } from "./auditor.js";

describe("normalizeAuditUrl", () => {
  it("prepends https when missing", () => {
    expect(normalizeAuditUrl("apify.com")).toBe("https://apify.com/");
  });

  it("rejects empty and non-http URLs", () => {
    expect(normalizeAuditUrl("")).toBeNull();
    expect(normalizeAuditUrl("ftp://example.com")).toBeNull();
  });
});

describe("buildDomainAuditResult", () => {
  it("computes full 100 GEO score when all signals are present", () => {
    const html = `
      <!doctype html>
      <html>
        <head>
          <link rel="canonical" href="https://example.com/" />
          <meta property="og:title" content="Example SaaS" />
          <meta property="og:description" content="Best B2B tool" />
          <script type="application/ld+json">
            {"@context":"https://schema.org","@graph":[{"@type":"SoftwareApplication"},{"@type":"FAQPage"}]}
          </script>
        </head>
        <body>
          <a href="/privacy">Privacy Policy</a>
          <a href="/terms">Terms of Service</a>
          <a href="mailto:hello@koopex.io">Contact</a>
        </body>
      </html>
    `;

    const result = buildDomainAuditResult({
      inputUrl: "example.com",
      finalUrl: "https://example.com/",
      httpStatus: 200,
      html,
      headers: { "strict-transport-security": "max-age=31536000" },
      robotsTxt: { ok: true, text: "User-agent: *\nAllow: /" },
      sitemapXml: { ok: true },
      llmsTxt: { ok: true, text: "# Example SaaS\nFull documentation summary for LLMs." },
    });

    expect(result.geoScore).toBe(100);
    expect(result.jsonLdTypes).toEqual(["SoftwareApplication", "FAQPage"]);
    expect(result.hasLlmsTxt).toBe(true);
    expect(result.hasPrivacyPolicy).toBe(true);
    expect(result.hasTermsOfService).toBe(true);
    expect(result.securityHeaders.hsts).toBe(true);
    expect(result.emails).toEqual(["hello@koopex.io"]);
  });

  it("flags AI bot blocks in robots.txt", () => {
    const result = buildDomainAuditResult({
      inputUrl: "blocked.example",
      finalUrl: "https://blocked.example/",
      httpStatus: 200,
      html: "<html><body>Hello</body></html>",
      headers: {},
      robotsTxt: { ok: true, text: "User-agent: GPTBot\nDisallow: /" },
      sitemapXml: { ok: false },
      llmsTxt: { ok: false, text: "" },
    });

    expect(result.robotsBlocksAiBots).toBe(true);
    expect(result.geoScore).toBe(30);
  });
});
