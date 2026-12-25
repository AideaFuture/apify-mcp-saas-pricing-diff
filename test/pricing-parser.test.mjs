import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  SsrfError,
  assertSafeUrl,
  isPrivateOrReservedIp,
  safeFetchHtml,
} from "../src/ssrf-guard.mjs";
import {
  MAX_PRICING_BYTES,
  extractPricingFromHtml,
  fetchAndExtractPricing,
} from "../src/pricing-parser.mjs";
import {
  CHARGE_EVENT_NAME,
  createApifyRestClient,
  runPricingExtractor,
} from "../src/main.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

test("1. Schema.org JSON-LD SoftwareApplication + @graph Offer extraction", () => {
  const html = `<!doctype html><html><head>
    <script type="application/ld+json">
      {
        "@context": "https://schema.org",
        "@graph": [
          {
            "@type": "SoftwareApplication",
            "name": "NovaCRM Pro",
            "offers": [
              { "@type": "Offer", "name": "Starter", "price": "0", "priceCurrency": "USD", "description": "Free forever" },
              { "@type": "Offer", "name": "Growth", "price": "49", "priceCurrency": "USD", "priceSpecification": { "unitText": "per user per month" } },
              { "@type": "Offer", "name": "Scale", "price": "490", "priceCurrency": "USD", "priceSpecification": { "unitText": "per year" } }
            ]
          }
        ]
      }
    </script>
  </head><body></body></html>`;

  const res = extractPricingFromHtml(html, "https://novacrm.example/pricing");
  assert.equal(res.status, "ok");
  assert.equal(res.currency, "USD");
  assert.equal(res.hasFreeTier, true);
  assert.equal(res.billingModel, "per-seat");
  assert.ok(res.sources.includes("json-ld"));
  assert.ok(res.tiers.length >= 3);
  assert.ok(res.confidence >= 0.65);
  assert.ok(Buffer.byteLength(JSON.stringify(res), "utf8") <= MAX_PRICING_BYTES);
});

test("2. HTML SaaS pricing cards with mixed monthly/yearly, free tier, and enterprise custom", () => {
  const html = `
    <div class="pricing-grid">
      <section class="pricing-card">
        <h3>Hobby</h3>
        <div class="price">$0/mo</div>
        <ul><li>1 project</li><li>Community support</li></ul>
      </section>
      <section class="pricing-card">
        <h3>Pro</h3>
        <div class="price">$29/mo or $24/yr billed annually per seat</div>
        <ul><li>Unlimited projects</li><li>SSO &amp; RBAC</li></ul>
      </section>
      <section class="pricing-card">
        <h3>Enterprise</h3>
        <div class="price">Contact sales</div>
        <ul><li>Dedicated SLA</li><li>Custom invoicing</li></ul>
      </section>
    </div>
  `;

  const res = extractPricingFromHtml(html, "https://acme.example/pricing");
  assert.equal(res.status, "ok");
  assert.equal(res.currency, "USD");
  assert.equal(res.hasFreeTier, true);
  assert.equal(res.hasEnterpriseContact, true);
  assert.equal(res.billingModel, "per-seat");
  assert.equal(res.tiers.length, 3);
  assert.equal(res.tiers[0].monthlyPrice, 0);
  assert.equal(res.tiers[1].monthlyPrice, 29);
  assert.equal(res.tiers[1].yearlyPrice, 24);
  assert.equal(res.tiers[1].perSeat, true);
  assert.equal(res.tiers[2].billingCycle, "custom");
});

test("3. Enterprise custom-only pricing page without numeric dollar figures", () => {
  const html = `
    <article class="plan-card">
      <h2>Enterprise</h2>
      <p>Custom pricing tailored to your security needs. Talk to sales for a quote.</p>
      <ul><li>On-prem deployment</li><li>SOC 2 Type II</li></ul>
    </article>
  `;
  const res = extractPricingFromHtml(html, "https://corp.example/pricing");
  assert.equal(res.status, "ok");
  assert.equal(res.billingModel, "enterprise-custom");
  assert.equal(res.hasEnterpriseContact, true);
  assert.equal(res.hasFreeTier, false);
});

test("4. Multi-currency extraction: EUR, GBP, JPY, and CNY (¥ + 元/RMB)", () => {
  const eur = extractPricingFromHtml(
    `<div class="tier-card"><h3>Team</h3><p>€19.99/month</p></div>`,
    "https://eu.example/pricing",
  );
  assert.equal(eur.currency, "EUR");
  assert.equal(eur.tiers[0].monthlyPrice, 19.99);

  const gbp = extractPricingFromHtml(
    `<div class="tier-card"><h3>Pro</h3><p>£45/month</p></div>`,
    "https://uk.example/pricing",
  );
  assert.equal(gbp.currency, "GBP");
  assert.equal(gbp.tiers[0].monthlyPrice, 45);

  const jpy = extractPricingFromHtml(
    `<div class="tier-card"><h3>Basic</h3><p>¥3,000/month</p></div>`,
    "https://jp.example/pricing",
  );
  assert.equal(jpy.currency, "JPY");
  assert.equal(jpy.tiers[0].monthlyPrice, 3000);

  const cny = extractPricingFromHtml(
    `<div class="tier-card"><h3>专业版</h3><p>199元/month (RMB)</p></div>`,
    "https://cn.example/pricing",
  );
  assert.equal(cny.currency, "CNY");
  assert.equal(cny.tiers[0].monthlyPrice, 199);
});

test("5. Usage-based billing model detection & free-trial false-positive guard", () => {
  const html = `
    <div class="pricing-card">
      <h3>Pro Plan</h3>
      <p>$49/month — Start a 14-day free trial! Pay-as-you-go $0.002 per 1,000 tokens.</p>
    </div>
  `;
  const res = extractPricingFromHtml(html, "https://api.example/pricing");
  assert.equal(res.hasFreeTier, false); // "free trial" alone must NOT count as permanent free tier
  assert.equal(res.billingModel, "usage-based");
});

test("6. Graceful degradation on pages with zero pricing signals", () => {
  const res = extractPricingFromHtml(
    `<html><body><h1>About Us</h1><p>We build developer tooling since 2021.</p></body></html>`,
    "https://about.example/company",
  );
  assert.equal(res.status, "no_pricing_found");
  assert.equal(res.tiers.length, 0);
  assert.equal(res.billingModel, "unknown");
  assert.equal(res.confidence, 0);
  assert.equal(res.hasFreeTier, false);
  assert.equal(res.hasEnterpriseContact, false);
});

test("7. Strict <2.5 KB JSON budget holds even with 12 verbose pricing cards", () => {
  const cards = Array.from({ length: 12 }, (_, i) => `
    <section class="pricing-card">
      <h3>Enterprise Tier Plan Number ${i} Extended Edition</h3>
      <div class="price">$${(i + 1) * 99}/month</div>
      <ul>
        ${Array.from({ length: 6 }, (_, j) => `<li>Comprehensive feature benefit item number ${j} for tier ${i} included</li>`).join("")}
      </ul>
    </section>
  `).join("\n");

  const res = extractPricingFromHtml(cards, "https://huge.example/pricing");
  assert.ok(res.tiers.length >= 3);
  assert.ok(Buffer.byteLength(JSON.stringify(res), "utf8") <= MAX_PRICING_BYTES);
});

test("8. Large HTML truncation safety (maxHtmlBytes) & linear-time ReDoS immunity", async () => {
  const hugeNoise = "<div>" + "a".repeat(250_000) + "</div>" + `<section class="pricing-card"><h3>Late</h3><p>$99/mo</p></section>`;
  const fetchImpl = async () => ({
    status: 200,
    headers: { get: (k) => (k.toLowerCase() === "content-type" ? "text/html" : null) },
    text: async () => hugeNoise,
  });

  const t0 = performance.now();
  const res = await fetchAndExtractPricing("https://big.example/pricing", {
    fetchImpl,
    skipDnsLookup: true,
    maxHtmlBytes: 64_000,
  });
  const elapsedMs = performance.now() - t0;
  assert.ok(elapsedMs < 500, `Parser took too long: ${elapsedMs}ms`);
  assert.equal(res.status, "no_pricing_found"); // price past 64 KB cap was safely truncated
});

test("9. SSRF guard blocks private/loopback/metadata/IPv6-mapped, schemes, creds, DNS rebind, and 302 hops", async () => {
  for (const ip of ["127.0.0.1", "10.0.0.1", "172.16.5.4", "192.168.0.1", "169.254.169.254", "::1", "::ffff:127.0.0.1", "fc00::1"]) {
    assert.equal(isPrivateOrReservedIp(ip), true, `Expected blocked: ${ip}`);
  }
  for (const bad of ["file:///etc/passwd", "http://admin:pw@example.com/", "http://localhost:8080/", "http://169.254.169.254/latest/meta-data/"]) {
    await assert.rejects(() => assertSafeUrl(bad, { skipDnsLookup: true }), SsrfError);
  }
  await assert.rejects(
    () =>
      assertSafeUrl("https://rebind.example/pricing", {
        lookupImpl: async () => [{ address: "192.168.1.99", family: 4 }],
      }),
    (err) => err instanceof SsrfError && err.code === "SSRF_BLOCKED",
  );
  await assert.rejects(
    () =>
      safeFetchHtml("https://hop.example/pricing", {
        skipDnsLookup: true,
        fetchImpl: async () => ({
          status: 302,
          headers: { get: (k) => (k.toLowerCase() === "location" ? "http://169.254.169.254/" : null) },
        }),
      }),
    (err) => err instanceof SsrfError && err.code === "SSRF_BLOCKED",
  );
});

test("10. Real local loopback HTTP server end-to-end fetch & extraction", async () => {
  const server = http.createServer((_req, res) => {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(`
      <div class="pricing-card"><h3>Starter</h3><p>$0/mo</p><ul><li>Free forever</li></ul></div>
      <div class="pricing-card"><h3>Team</h3><p>$15/month per seat</p><ul><li>Shared workspace</li></ul></div>
    `);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  try {
    const res = await fetchAndExtractPricing(`http://127.0.0.1:${port}/pricing`, {
      allowLoopbackForTest: true,
    });
    assert.equal(res.status, "ok");
    assert.equal(res.hasFreeTier, true);
    assert.equal(res.billingModel, "per-seat");
    assert.equal(res.tiers.length, 2);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("11. Apify REST v2 client sends Bearer token & mandatory idempotency-key on PPE charge", async () => {
  const calls = [];
  const mockFetch = async (url, init = {}) => {
    calls.push({ url, method: init.method || "GET", headers: init.headers || {}, body: init.body });
    if (url.includes("/records/INPUT")) {
      return { ok: true, status: 200, json: async () => ({ urls: ["https://ok.example/pricing"] }) };
    }
    if (url.includes("/charge")) {
      return { ok: true, status: 200, json: async () => ({ data: { eventChargeLimitReached: false, chargedCount: 1 } }) };
    }
    return { ok: true, status: 201, json: async () => ({}) };
  };

  const client = createApifyRestClient(
    {
      APIFY_API_BASE_URL: "https://api.apify.com",
      APIFY_TOKEN: "tok_test",
      APIFY_DEFAULT_KEY_VALUE_STORE_ID: "kvs_1",
      APIFY_DEFAULT_DATASET_ID: "ds_1",
      APIFY_ACTOR_RUN_ID: "run_1",
    },
    mockFetch,
  );

  const input = await client.getInput();
  assert.deepEqual(input, { urls: ["https://ok.example/pricing"] });
  await client.pushData({ domain: "ok.example" });
  const chargeRes = await client.charge({ eventName: CHARGE_EVENT_NAME, count: 1 });
  assert.equal(chargeRes.eventChargeLimitReached, false);

  const chargeCall = calls.find((c) => c.url.includes("/actor-runs/run_1/charge"));
  assert.ok(chargeCall);
  assert.equal(chargeCall.headers.Authorization, "Bearer tok_test");
  assert.ok(chargeCall.headers["idempotency-key"] && chargeCall.headers["idempotency-key"].length > 10);
  assert.deepEqual(JSON.parse(chargeCall.body), { eventName: "pricing-page-extracted", count: 1 });
});

test("12. PPE billing skips SSRF/HTTP errors and stops cleanly at eventChargeLimitReached", async () => {
  const pushed = [];
  const charges = [];
  const fetchImpl = async (url) => {
    if (url.includes("500.example")) {
      return { status: 500, headers: { get: () => "text/html" }, text: async () => "err" };
    }
    return {
      status: 200,
      headers: { get: () => "text/html" },
      text: async () => `<div class="pricing-card"><h3>Pro</h3><p>$10/mo</p></div>`,
    };
  };

  const summary = await runPricingExtractor(
    {
      urls: [
        "https://a.example/pricing",
        "http://169.254.169.254/latest/meta-data/",
        "https://500.example/pricing",
        "https://b.example/pricing",
        "https://c.example/pricing",
      ],
    },
    {
      fetchImpl,
      skipDnsLookup: true,
      pushData: async (item) => pushed.push(item),
      charge: async (ev) => {
        charges.push(ev);
        return { eventChargeLimitReached: charges.length >= 2 };
      },
      log: { info: () => {}, warn: () => {} },
    },
  );

  assert.equal(summary.errors.length, 1);
  assert.equal(summary.errors[0].errorCode, "SSRF_BLOCKED");
  assert.equal(summary.chargedCount, 2);
  assert.equal(summary.limitReached, true);
  assert.equal(pushed.filter((p) => p.status === "error").length, 1); // 500 recorded, NOT charged
});

test("13. Official .actor/*.json schemas & PPE pricing configuration are valid", () => {
  const actor = JSON.parse(fs.readFileSync(path.join(ROOT, ".actor/actor.json"), "utf8"));
  const input = JSON.parse(fs.readFileSync(path.join(ROOT, ".actor/input_schema.json"), "utf8"));
  const dataset = JSON.parse(fs.readFileSync(path.join(ROOT, ".actor/dataset_schema.json"), "utf8"));
  const ppe = JSON.parse(fs.readFileSync(path.join(ROOT, ".actor/pay_per_event.json"), "utf8"));

  assert.equal(actor.actorSpecification, 1);
  assert.equal(actor.dockerfile, "../Dockerfile");
  assert.equal(input.schemaVersion, 1);
  assert.deepEqual(input.properties.urls.prefill, ["https://vercel.com/pricing"]);
  assert.equal(dataset.actorSpecification, 1);
  assert.ok(dataset.views.overview.transformation.fields.includes("tiers"));
  assert.ok(dataset.views.overview.transformation.fields.includes("confidence"));

  const ev = ppe.find((o) => "pricing-page-extracted" in o)?.["pricing-page-extracted"];
  assert.ok(ev);
  assert.equal(ev.eventPriceUsd, 0.01);
  assert.equal(ev.isPrimaryEvent, true);
});
