/**
 * Zero-dependency Apify Actor entrypoint for `apify-mcp-saas-pricing-diff`.
 *
 * Uses native Node.js `fetch` directly against Apify REST API v2:
 * - GET  /v2/key-value-stores/:id/records/INPUT
 * - POST /v2/datasets/:id/items
 * - POST /v2/actor-runs/:runId/charge (with mandatory `idempotency-key` header)
 *
 * Also supports offline local CLI execution via `--local`.
 */

import crypto from "node:crypto";
import { pathToFileURL } from "node:url";
import { fetchAndExtractPricing } from "./pricing-parser.mjs";

export const CHARGE_EVENT_NAME = "pricing-page-extracted";
export const DEFAULT_LOCAL_INPUT = Object.freeze({
  urls: ["https://vercel.com/pricing"],
  timeoutMs: 8000,
  maxHtmlBytes: 500_000,
  includeMarkdownSummary: true,
});

export function createApifyRestClient(env = process.env, fetchImpl = globalThis.fetch) {
  const apiBase = (env.APIFY_API_BASE_URL || "https://api.apify.com").replace(/\/+$/, "");
  const token = env.APIFY_TOKEN || "";
  const kvsId = env.APIFY_DEFAULT_KEY_VALUE_STORE_ID || "";
  const datasetId = env.APIFY_DEFAULT_DATASET_ID || "";
  const runId = env.APIFY_ACTOR_RUN_ID || env.ACTOR_RUN_ID || "";
  const isCloud = Boolean(token && datasetId);

  const authHeaders = () => ({
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json",
  });

  return {
    isCloud,
    async getInput() {
      if (!isCloud || !kvsId) return null;
      const res = await fetchImpl(
        `${apiBase}/v2/key-value-stores/${encodeURIComponent(kvsId)}/records/INPUT`,
        { headers: { Authorization: `Bearer ${token}` } },
      );
      if (res.status === 404) return null;
      if (!res.ok) throw new Error(`Failed to fetch INPUT (HTTP ${res.status})`);
      return await res.json();
    },

    async pushData(item) {
      if (!isCloud) return;
      const items = Array.isArray(item) ? item : [item];
      const res = await fetchImpl(
        `${apiBase}/v2/datasets/${encodeURIComponent(datasetId)}/items`,
        {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify(items),
        },
      );
      if (!res.ok) throw new Error(`Failed to push dataset item (HTTP ${res.status})`);
    },

    async charge({ eventName = CHARGE_EVENT_NAME, count = 1 }) {
      if (!isCloud || !runId) return { eventChargeLimitReached: false };
      const idempotencyKey = `${new Date().toISOString()}-${crypto.randomUUID()}`;
      const res = await fetchImpl(
        `${apiBase}/v2/actor-runs/${encodeURIComponent(runId)}/charge`,
        {
          method: "POST",
          headers: {
            ...authHeaders(),
            "idempotency-key": idempotencyKey,
          },
          body: JSON.stringify({ eventName, count }),
        },
      );
      if (!res.ok) {
        throw new Error(`PPE charge failed (HTTP ${res.status})`);
      }
      const payload = await res.json().catch(() => ({}));
      return {
        eventChargeLimitReached: Boolean(payload?.data?.eventChargeLimitReached),
        chargedEventCount: payload?.data?.chargedCount ?? count,
      };
    },
  };
}

export async function runPricingExtractor(rawInput, deps = {}) {
  const input = {
    urls: Array.isArray(rawInput?.urls)
      ? rawInput.urls.map((u) => String(u).trim()).filter(Boolean).slice(0, 100)
      : [],
    timeoutMs: Math.max(1000, Math.min(25_000, Number(rawInput?.timeoutMs) || 8000)),
    maxHtmlBytes: Math.max(16_384, Math.min(2_000_000, Number(rawInput?.maxHtmlBytes) || 500_000)),
    includeMarkdownSummary: rawInput?.includeMarkdownSummary !== false,
  };

  if (input.urls.length === 0) {
    throw new Error("Input 'urls' must be a non-empty array of pricing page URLs");
  }

  const pushData = deps.pushData || (async () => {});
  const charge = deps.charge || (async () => ({ eventChargeLimitReached: false }));
  const extract = deps.fetchAndExtractPricing || fetchAndExtractPricing;
  const log = deps.log || console;

  const results = [];
  const errors = [];
  let chargedCount = 0;
  let limitReached = false;

  for (const rawUrl of input.urls) {
    try {
      const digest = await extract(rawUrl, {
        timeoutMs: input.timeoutMs,
        maxHtmlBytes: input.maxHtmlBytes,
        includeMarkdownSummary: input.includeMarkdownSummary,
        fetchImpl: deps.fetchImpl,
        allowLoopbackForTest: deps.allowLoopbackForTest,
        skipDnsLookup: deps.skipDnsLookup,
        lookupImpl: deps.lookupImpl,
      });

      await pushData(digest);
      results.push(digest);

      // Honest billing: charge ONLY for successfully fetched pages (not HTTP 4xx/5xx or SSRF errors).
      if (digest.status !== "error") {
        const chargeRes = await charge({ eventName: CHARGE_EVENT_NAME, count: 1 });
        chargedCount += 1;
        if (chargeRes?.eventChargeLimitReached) {
          limitReached = true;
          log.info?.(`[pricing-diff] Charge limit reached after ${chargedCount} page(s); stopping.`);
          break;
        }
      }
    } catch (err) {
      const rec = {
        url: rawUrl,
        errorCode: err?.code || "ERROR",
        errorMessage: err?.message || String(err),
      };
      errors.push(rec);
      log.warn?.(`[pricing-diff] Skipped ${rec.url} (${rec.errorCode}): ${rec.errorMessage}`);
    }
  }

  return { results, errors, chargedCount, limitReached };
}

async function main() {
  const isLocal = process.argv.includes("--local");
  if (isLocal) {
    const rawArg = process.argv.find((a) => a.startsWith("--input="));
    const input = rawArg ? JSON.parse(rawArg.slice("--input=".length)) : DEFAULT_LOCAL_INPUT;
    const summary = await runPricingExtractor(input, {
      pushData: async (item) => console.log(JSON.stringify(item, null, 2)),
      charge: async ({ eventName, count }) => {
        console.error(`[local-ppe-sim] would charge ${eventName} x${count}`);
        return { eventChargeLimitReached: false };
      },
    });
    console.error(
      `[local] extracted=${summary.results.length} errors=${summary.errors.length} charged=${summary.chargedCount}`,
    );
    if (summary.results.length === 0 && summary.errors.length > 0) process.exitCode = 1;
    return;
  }

  const client = createApifyRestClient(process.env);
  const input = (await client.getInput()) || DEFAULT_LOCAL_INPUT;
  const summary = await runPricingExtractor(input, {
    pushData: (item) => client.pushData(item),
    charge: (ev) => client.charge(ev),
    log: {
      info: (m) => console.log(m),
      warn: (m) => console.warn(m),
    },
  });
  console.log(
    `[done] extracted=${summary.results.length} errors=${summary.errors.length} charged=${summary.chargedCount} limitReached=${summary.limitReached}`,
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
