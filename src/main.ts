import { Actor, log } from "apify";
import { z } from "zod";
import { buildDomainAuditResult, normalizeAuditUrl } from "./auditor.js";

const InputSchema = z.object({
  urls: z.array(z.string().min(1)).min(1, "Provide at least one domain or URL."),
  maxConcurrency: z.number().int().min(1).max(20).default(10),
  timeoutMs: z.number().int().min(2000).max(30000).default(10000),
});

async function safeFetchText(
  url: string,
  timeoutMs: number
): Promise<{ ok: boolean; status: number; finalUrl: string; text: string; headers: Record<string, string> }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(url, {
      method: "GET",
      redirect: "follow",
      signal: controller.signal,
      headers: {
        "User-Agent": "Mozilla/5.0 (compatible; KoopeXGEOAuditor/1.0; +https://apify.com)",
        Accept: "text/html,text/plain,application/xml;q=0.9,*/*;q=0.8",
      },
    });
    const text = await response.text();
    const headers: Record<string, string> = {};
    response.headers.forEach((value, key) => {
      headers[key.toLowerCase()] = value;
    });
    return {
      ok: response.ok,
      status: response.status,
      finalUrl: response.url || url,
      text,
      headers,
    };
  } catch {
    return { ok: false, status: 0, finalUrl: url, text: "", headers: {} };
  } finally {
    clearTimeout(timer);
  }
}

await Actor.init();

try {
  const rawInput = await Actor.getInput();
  const parsed = InputSchema.safeParse(rawInput);
  if (!parsed.success) {
    throw new Error(`Invalid input: ${parsed.error.issues.map((i) => i.message).join("; ")}`);
  }

  const { urls, maxConcurrency, timeoutMs } = parsed.data;
  const targets = urls
    .map((raw) => ({ raw, normalized: normalizeAuditUrl(raw) }))
    .filter((item): item is { raw: string; normalized: string } => item.normalized !== null);

  if (targets.length === 0) {
    throw new Error("No valid HTTP/HTTPS URLs provided.");
  }

  let auditedCount = 0;
  let failedCount = 0;

  for (let i = 0; i < targets.length; i += maxConcurrency) {
    const batch = targets.slice(i, i + maxConcurrency);

    await Promise.all(
      batch.map(async ({ raw, normalized }) => {
        const page = await safeFetchText(normalized, timeoutMs);
        if (!page.ok || page.text.length < 80) {
          failedCount += 1;
          log.warning(`Skipped ${normalized}: HTTP ${page.status}`);
          return;
        }

        const origin = new URL(page.finalUrl).origin;
        const [robotsRes, sitemapRes, llmsRes] = await Promise.all([
          safeFetchText(`${origin}/robots.txt`, timeoutMs),
          safeFetchText(`${origin}/sitemap.xml`, timeoutMs),
          safeFetchText(`${origin}/llms.txt`, timeoutMs),
        ]);

        const audit = buildDomainAuditResult({
          inputUrl: raw,
          finalUrl: page.finalUrl,
          httpStatus: page.status,
          html: page.text,
          headers: page.headers,
          robotsTxt: { ok: robotsRes.ok, text: robotsRes.text },
          sitemapXml: { ok: sitemapRes.ok && /<urlset|<sitemapindex/i.test(sitemapRes.text) },
          llmsTxt: { ok: llmsRes.ok && !/<html/i.test(llmsRes.text), text: llmsRes.text },
        });

        await Actor.pushData(audit);
        auditedCount += 1;
      })
    );
  }

  log.info(`Completed. Domains audited: ${auditedCount}, Skipped/Failed: ${failedCount}`);
} finally {
  await Actor.exit();
}
