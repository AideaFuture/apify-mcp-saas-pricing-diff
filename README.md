# MCP SaaS Pricing Page Structured Extractor & Diff Digest

> **Turn messy SaaS pricing pages into clean, diffable `<2.5 KB` JSON for sales teams, competitive intel, and AI agents.**
> Pure Node.js 22 (`node:22-alpine`), **zero headless browsers, zero external npm dependencies**, strict SSRF protection, and native Apify Pay-Per-Event REST v2 billing.

![Node](https://img.shields.io/badge/node-%3E%3D20.0.0-brightgreen)
![Dependencies](https://img.shields.io/badge/npm%20deps-0-blue)
![Security](https://img.shields.io/badge/SSRF-hardened-green)
![Payload](https://img.shields.io/badge/output-%3C2.5%20KB%20MCP--ready-purple)
![License](https://img.shields.io/badge/license-MIT-yellow)

---

## Why Sales & AI Agents Use This Actor

Full-page HTML scrapes burn thousands of LLM tokens and spin up costly Chromium containers just to compare competitor pricing tiers. **MCP SaaS Pricing Page Structured Extractor & Diff Digest** extracts structured plans directly from:

- **Schema.org JSON-LD** (`Product`, `SoftwareApplication`, `Offer`, `AggregateOffer`, `PriceSpecification`, including `@graph` nesting).
- **Pricing Card HTML** (linear-time, ReDoS-safe parser detecting plan names, monthly & yearly prices, feature bullets, and custom/enterprise cards).
- **Multi-Currency Recognition**: `USD ($)`, `EUR (€)`, `GBP (£)`, `JPY (¥)`, `CNY (¥/元/RMB)`, plus ISO codes (`CAD`, `AUD`, `CHF`, `INR`, `SGD`).
- **Billing Intelligence**: `per-seat`, `usage-based`, `tiered-flat`, `freemium`, `enterprise-custom`, `hybrid`; accurately distinguishes permanent **Free Tiers** from paid **"14-day free trial"** labels.
- **Strict `<2.5 KB` Output Budget & Confidence Score (`0.0–1.0`)**: Designed for clean snapshots and scheduled pricing-diff workflows.

---

## Pay-Per-Event Pricing

| Event Name | Description | Price (USD) |
| :--- | :--- | ---: |
| `actor-start` | Lightweight container startup (`node:22-alpine`, 0 npm deps) | `$0.001` |
| **`pricing-page-extracted`** *(primary)* | Per successfully fetched & parsed pricing page (`<2.5 KB` JSON). SSRF-blocked or invalid URLs are **never charged**. | **`$0.01`** |

---

## Input Example

```json
{
  "urls": ["https://vercel.com/pricing"],
  "timeoutMs": 8000,
  "maxHtmlBytes": 500000,
  "includeMarkdownSummary": true
}
```

## Output Example (`<2.5 KB` JSON)

```json
{
  "url": "https://acme.example/pricing",
  "domain": "acme.example",
  "status": "ok",
  "currency": "USD",
  "billingModel": "freemium",
  "billingCycles": ["free", "monthly", "yearly", "custom"],
  "hasFreeTier": true,
  "hasEnterpriseContact": true,
  "confidence": 0.9,
  "sources": ["html-cards"],
  "tiers": [
    {
      "name": "Hobby",
      "monthlyPrice": 0,
      "yearlyPrice": 0,
      "rawPriceText": "$0/mo",
      "currency": "USD",
      "billingCycle": "free",
      "perSeat": false,
      "features": ["1 project", "Community support"]
    },
    {
      "name": "Pro",
      "monthlyPrice": 29,
      "yearlyPrice": 24,
      "rawPriceText": "$29/mo | $24/mo billed annually",
      "currency": "USD",
      "billingCycle": "mixed",
      "perSeat": true,
      "features": ["Unlimited projects", "SSO & RBAC"]
    },
    {
      "name": "Enterprise",
      "monthlyPrice": null,
      "yearlyPrice": null,
      "rawPriceText": "Contact sales",
      "currency": "USD",
      "billingCycle": "custom",
      "perSeat": false,
      "features": ["Dedicated SLA", "Custom invoicing"]
    }
  ],
  "summary": "acme.example: 3 tiers (USD, freemium, free tier, enterprise custom) | confidence 0.9"
}
```

---

## Connect via Apify MCP Server (Claude Desktop / Cursor)

```json
{
  "mcpServers": {
    "apify": {
      "url": "https://mcp.apify.com?actors=aideafuture/apify-mcp-saas-pricing-diff"
    }
  }
}
```

---

## Local Development & Verification

```bash
node --check src/ssrf-guard.mjs src/pricing-parser.mjs src/main.mjs
node --test test/pricing-parser.test.mjs
node src/main.mjs --local --input='{"urls":["https://vercel.com/pricing"]}'
```

## Architecture & Safety

- Uses Apify REST API v2 directly (`APIFY_DEFAULT_KEY_VALUE_STORE_ID`, `APIFY_DEFAULT_DATASET_ID`, `APIFY_ACTOR_RUN_ID`, `APIFY_TOKEN`) with mandatory `idempotency-key` headers on `/v2/actor-runs/:runId/charge`.
- Enforces strict SSRF checks (blocks non-HTTP(S) schemes, credentials, RFC 1918, loopback, CGNAT, cloud metadata `169.254.169.254`, IPv6 ULA/mapped-IPv4, DNS rebinding, and `301/302/303/307/308` redirect hops).
- Linear-time, ReDoS-safe HTML parsing with configurable `maxHtmlBytes` ceiling (default `500 KB`).

## License

[MIT](./LICENSE) © 2026 AideaFuture
