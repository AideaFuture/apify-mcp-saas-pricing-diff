/**
 * Linear-time, ReDoS-safe SaaS pricing page parser extracting:
 * - Schema.org JSON-LD Product / SoftwareApplication / Offer / AggregateOffer
 * - HTML pricing cards (plan name, monthly/yearly prices, features, custom/enterprise)
 * - Currencies (USD, EUR, GBP, JPY, CNY, CAD, AUD, CHF, INR, SGD)
 * - Billing cycles, free-tier detection (ignoring 'free trial' false positives),
 *   enterprise contact signals, billing model, confidence score, and <2.5 KB JSON budget.
 */

import { DEFAULT_MAX_HTML_BYTES, safeFetchHtml } from "./ssrf-guard.mjs";

export const MAX_PRICING_BYTES = 2500;

const SYMBOL_TO_ISO = {
  "$": "USD",
  "€": "EUR",
  "£": "GBP",
  "¥": "JPY",
};
const KNOWN_ISO = new Set(["USD", "EUR", "GBP", "JPY", "CNY", "RMB", "CAD", "AUD", "CHF", "INR", "SGD"]);

const ENTERPRISE_RE =
  /\b(?:contact\s+sales|talk\s+to\s+sales|custom\s+pricing|request\s+(?:a\s+)?quote|get\s+a\s+quote|book\s+a\s+demo|let'?s\s+talk|custom\s+plan)\b/i;
const PER_SEAT_RE =
  /(?:per\s+(?:user|seat|member|editor|agent|account)|\/\s*(?:user|seat|member|editor)\b)/i;
const USAGE_RE =
  /(?:pay[- ]as[- ]you[- ]go|usage[- ]based|per\s+(?:1k|1m|1,000|1,000,000|token|request|call|credit|gb|mb|minute|email|event)|metered)/i;
const MONTHLY_RE = /(?:\/\s*(?:mo|month)\b|\bper\s+month\b|\bmonthly\b|\bbilled\s+monthly\b)/i;
const YEARLY_RE = /(?:\/\s*(?:yr|year)\b|\bper\s+year\b|\bannual(?:ly)?\b|\byearly\b|\bbilled\s+annually\b|\bbilled\s+yearly\b)/i;
const ONE_TIME_RE = /\b(?:one[- ]time|lifetime\s+deal|single\s+payment)\b/i;
const FREE_TRIAL_RE = /\bfree\s+trial\b|\b\d+[- ]day(?:s)?\s+free\b|\btry\s+(?:it\s+)?free\b/i;
const FREE_TIER_NAME_RE = /^(?:free|hobby|community|personal|starter\s+free|free\s+tier|free\s+plan)$/i;
const CARD_ATTR_RE = /\b(?:pricing[-_]?card|plan[-_]?card|price[-_]?card|tier[-_]?card|pricing[-_]?tier|pricing[-_]?plan|pricing[-_]?column|data-plan|data-tier)\b|\b(?:class|id|data-testid)=["'][^"']*\b(?:plan|tier|price|pricing|package)\b[^"']*["']/i;
const HEADING_NAMES_RE = /\b(?:free|hobby|starter|basic|lite|standard|plus|growth|pro|professional|team|business|scale|enterprise|ultimate|custom|community|creator|developer|agency|organization)\b/i;

function decodeEntities(str) {
  return String(str ?? "")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&#x24;/gi, "$")
    .replace(/&euro;/gi, "€")
    .replace(/&pound;/gi, "£")
    .replace(/&yen;/gi, "¥")
    .replace(/&#(\d{2,5});/g, (_m, n) => {
      const code = Number(n);
      return code >= 32 && code <= 65535 ? String.fromCharCode(code) : " ";
    });
}

function stripTagsFlat(htmlChunk) {
  // Linear scan stripping tags without nested quantifiers.
  const out = [];
  let inTag = false;
  for (let i = 0; i < htmlChunk.length; i++) {
    const ch = htmlChunk[i];
    if (ch === "<") {
      inTag = true;
      out.push(" ");
    } else if (ch === ">") {
      inTag = false;
      out.push(" ");
    } else if (!inTag) {
      out.push(ch);
    }
  }
  return decodeEntities(out.join("")).replace(/\s+/g, " ").trim();
}

function removeBlockTag(src, tagName) {
  const openToken = `<${tagName}`;
  const closeToken = `</${tagName}>`;
  const lower = src.toLowerCase();
  let cursor = 0;
  let result = "";
  while (cursor < src.length) {
    const start = lower.indexOf(openToken, cursor);
    if (start === -1) {
      result += src.slice(cursor);
      break;
    }
    const nextChar = lower[start + openToken.length];
    if (nextChar && /[a-z0-9-]/.test(nextChar)) {
      result += src.slice(cursor, start + openToken.length);
      cursor = start + openToken.length;
      continue;
    }
    result += src.slice(cursor, start);
    const end = lower.indexOf(closeToken, start + openToken.length);
    if (end === -1) break;
    cursor = end + closeToken.length;
  }
  return result;
}

function removeComments(src) {
  let cursor = 0;
  let out = "";
  while (cursor < src.length) {
    const start = src.indexOf("<!--", cursor);
    if (start === -1) {
      out += src.slice(cursor);
      break;
    }
    out += src.slice(cursor, start);
    const end = src.indexOf("-->", start + 4);
    if (end === -1) break;
    cursor = end + 3;
  }
  return out;
}

/**
 * Extracts all <script type="application/ld+json"> bodies linearly using indexOf.
 */
export function extractJsonLdBlocks(html) {
  const blocks = [];
  const lower = html.toLowerCase();
  let cursor = 0;
  while (cursor < html.length) {
    const open = lower.indexOf("<script", cursor);
    if (open === -1) break;
    const tagEnd = lower.indexOf(">", open + 7);
    if (tagEnd === -1) break;
    const openTag = lower.slice(open, tagEnd + 1);
    const close = lower.indexOf("</script>", tagEnd + 1);
    if (close === -1) break;
    if (openTag.includes("application/ld+json")) {
      const raw = html.slice(tagEnd + 1, close).trim();
      if (raw) {
        try {
          blocks.push(JSON.parse(raw));
        } catch {
          // Ignore invalid JSON-LD snippets safely.
        }
      }
    }
    cursor = close + 9;
  }
  return blocks;
}

function normalizeCurrency(rawToken, contextText) {
  const t = String(rawToken ?? "").toUpperCase();
  if (t === "RMB" || t === "元") return "CNY";
  if (t === "円") return "JPY";
  if (t === "¥") {
    if (/\b(?:CNY|RMB)\b|人民币|元/.test(contextText)) return "CNY";
    return "JPY";
  }
  if (SYMBOL_TO_ISO[rawToken]) return SYMBOL_TO_ISO[rawToken];
  if (KNOWN_ISO.has(t)) return t;
  return null;
}

function parsePriceNumber(str) {
  const cleaned = String(str ?? "").replace(/,/g, "").trim();
  const num = Number(cleaned);
  return Number.isFinite(num) && num >= 0 ? num : null;
}

function collectJsonLdOffers(node, out, fallbackName = null) {
  if (!node) return;
  if (Array.isArray(node)) {
    for (const item of node) collectJsonLdOffers(item, out, fallbackName);
    return;
  }
  if (typeof node !== "object") return;

  const typeField = Array.isArray(node["@type"]) ? node["@type"].join(" ") : String(node["@type"] || "");
  const nodeName = typeof node.name === "string" && node.name.trim() ? node.name.trim() : fallbackName;

  if (/\b(?:Offer|AggregateOffer)\b/i.test(typeField)) {
    const spec = node.priceSpecification && typeof node.priceSpecification === "object"
      ? node.priceSpecification
      : null;
    const rawPrice = node.price ?? node.lowPrice ?? spec?.price;
    const priceNum = rawPrice !== undefined ? parsePriceNumber(rawPrice) : null;
    const currency = normalizeCurrency(
      node.priceCurrency || spec?.priceCurrency || "",
      JSON.stringify(node),
    );
    const unitText = String(spec?.unitText || spec?.billingIncrement || node.description || "");
    const billingCycle =
      priceNum === 0
        ? "free"
        : YEARLY_RE.test(unitText)
          ? "yearly"
          : MONTHLY_RE.test(unitText)
            ? "monthly"
            : ONE_TIME_RE.test(unitText)
              ? "one-time"
              : priceNum === null && ENTERPRISE_RE.test(JSON.stringify(node))
                ? "custom"
                : "monthly";

    if (priceNum !== null || ENTERPRISE_RE.test(JSON.stringify(node))) {
      out.push({
        name: (nodeName || "Plan").slice(0, 48),
        monthlyPrice: billingCycle === "yearly" ? null : priceNum,
        yearlyPrice: billingCycle === "yearly" ? priceNum : priceNum === 0 ? 0 : null,
        rawPriceText: priceNum !== null
          ? `${currency || ""} ${priceNum}${billingCycle === "yearly" ? "/yr" : billingCycle === "monthly" ? "/mo" : ""}`.trim()
          : "Contact sales",
        currency: currency || null,
        billingCycle,
        perSeat: PER_SEAT_RE.test(unitText),
        features: typeof node.description === "string" && node.description.trim()
          ? [node.description.trim().slice(0, 80)]
          : [],
      });
    }
  }

  if (node.offers) collectJsonLdOffers(node.offers, out, nodeName);
  if (node["@graph"]) collectJsonLdOffers(node["@graph"], out, nodeName);
}

/**
 * Extracts bounded candidate HTML card chunks by matching tags with pricing attributes linearly.
 */
function extractCardChunks(cleanHtml) {
  const chunks = [];
  const lower = cleanHtml.toLowerCase();
  const tagNames = ["article", "section", "div", "li"];
  let cursor = 0;
  let scanned = 0;

  while (cursor < cleanHtml.length && chunks.length < 24 && scanned < 2000) {
    scanned += 1;
    const lt = lower.indexOf("<", cursor);
    if (lt === -1) break;
    const gt = lower.indexOf(">", lt + 1);
    if (gt === -1) break;
    if (lower[lt + 1] === "/") {
      cursor = gt + 1;
      continue;
    }

    const openTag = cleanHtml.slice(lt, gt + 1);
    const spaceIdx = openTag.search(/[\s/>]/);
    const tagName = spaceIdx > 1 ? openTag.slice(1, spaceIdx).toLowerCase() : "";

    // Skip broad layout wrappers (e.g. pricing-grid, plans-container) so we descend into leaf cards.
    if (
      !tagNames.includes(tagName) ||
      !CARD_ATTR_RE.test(openTag) ||
      /\b(?:grid|wrapper|container|list|table|row|header|footer|hero|toggle|switch|faq|comparison|matrix)\b/i.test(openTag)
    ) {
      cursor = gt + 1;
      continue;
    }

    // Track matching tag depth linearly to capture the full card subtree.
    const openSig = `<${tagName}`;
    const closeSig = `</${tagName}>`;
    let depth = 1;
    let pos = gt + 1;
    let steps = 0;
    let endPos = -1;
    while (pos < cleanHtml.length && depth > 0 && steps < 400) {
      steps += 1;
      const nextOpen = lower.indexOf(openSig, pos);
      const nextClose = lower.indexOf(closeSig, pos);
      if (nextClose === -1) break;
      if (nextOpen !== -1 && nextOpen < nextClose) {
        const after = lower[nextOpen + openSig.length];
        if (!after || /[\s/>]/.test(after)) depth += 1;
        pos = nextOpen + openSig.length;
      } else {
        depth -= 1;
        pos = nextClose + closeSig.length;
        if (depth === 0) endPos = pos;
      }
    }

    if (endPos !== -1) {
      const inner = cleanHtml.slice(lt, endPos);
      const headingCount = (inner.match(/<h[2-4]\b/gi) || []).length;
      // Skip giant container wrappers holding multiple nested plan headings/cards.
      if (inner.length <= 16_000 && headingCount <= 1) {
        chunks.push(inner);
        cursor = endPos;
        continue;
      }
    }
    cursor = gt + 1;
  }

  return chunks;
}

function extractFirstHeading(chunk) {
  const lower = chunk.toLowerCase();
  for (const tag of ["h1", "h2", "h3", "h4", "strong"]) {
    const start = lower.indexOf(`<${tag}`);
    if (start === -1) continue;
    const tagEnd = lower.indexOf(">", start);
    const close = lower.indexOf(`</${tag}>`, tagEnd + 1);
    if (tagEnd !== -1 && close !== -1 && close - tagEnd < 200) {
      const txt = stripTagsFlat(chunk.slice(tagEnd + 1, close));
      if (txt && txt.length <= 42) return txt;
    }
  }
  return null;
}

function extractFeatures(chunk) {
  const features = [];
  const lower = chunk.toLowerCase();
  let cursor = 0;
  while (cursor < chunk.length && features.length < 5) {
    const start = lower.indexOf("<li", cursor);
    if (start === -1) break;
    const tagEnd = lower.indexOf(">", start);
    const close = lower.indexOf("</li>", tagEnd + 1);
    if (tagEnd === -1 || close === -1) break;
    const txt = stripTagsFlat(chunk.slice(tagEnd + 1, close));
    if (txt && txt.length >= 3 && txt.length <= 72) {
      features.push(txt);
    }
    cursor = close + 5;
  }
  return features;
}

function detectLocalCycle(text, matchStart, matchLen, nextStart, amount) {
  const bound = nextStart !== -1 && nextStart < matchStart + 48 ? nextStart : Math.min(text.length, matchStart + 48);
  const afterCtx = text.slice(matchStart + matchLen, bound);
  if (YEARLY_RE.test(afterCtx)) return "yearly";
  if (MONTHLY_RE.test(afterCtx)) return "monthly";
  if (ONE_TIME_RE.test(afterCtx)) return "one-time";
  if (amount === 0) return "free";
  return null;
}

function extractPricesFromText(text) {
  const rawMatches = [];
  const prefixRe = /([€£¥$]|\b(?:USD|EUR|GBP|JPY|CNY|RMB|CAD|AUD|CHF|INR|SGD)\b)\s*(\d{1,3}(?:,\d{3})*(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?)/gi;
  let m;
  while ((m = prefixRe.exec(text)) !== null && rawMatches.length < 12) {
    const num = parsePriceNumber(m[2]);
    if (num === null) continue;
    rawMatches.push({
      index: m.index,
      len: m[0].length,
      amount: num,
      currency: normalizeCurrency(m[1], text),
      raw: m[0].trim(),
    });
  }

  const suffixRe = /(\d{1,3}(?:,\d{3})*(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?)\s*(元|円|\b(?:USD|EUR|GBP|JPY|CNY|RMB)\b)/gi;
  while ((m = suffixRe.exec(text)) !== null && rawMatches.length < 12) {
    const num = parsePriceNumber(m[1]);
    if (num === null) continue;
    rawMatches.push({
      index: m.index,
      len: m[0].length,
      amount: num,
      currency: normalizeCurrency(m[2], text),
      raw: m[0].trim(),
    });
  }

  rawMatches.sort((a, b) => a.index - b.index);
  return rawMatches.map((item, idx) => {
    const nextStart = idx + 1 < rawMatches.length ? rawMatches[idx + 1].index : -1;
    return {
      amount: item.amount,
      currency: item.currency,
      cycle: detectLocalCycle(text, item.index, item.len, nextStart, item.amount),
      raw: item.raw,
    };
  });
}

function parseCardChunk(chunk) {
  const text = stripTagsFlat(chunk);
  if (!text || text.length < 6) return null;

  const prices = extractPricesFromText(text);
  const heading = extractFirstHeading(chunk);
  const isEnterprise = ENTERPRISE_RE.test(text);
  const textWithoutTrial = text.replace(FREE_TRIAL_RE, "");
  const isFreePlan =
    prices.some((p) => p.amount === 0) ||
    (heading && FREE_TIER_NAME_RE.test(heading) && !/\$\s*[1-9]/.test(textWithoutTrial));

  if (prices.length === 0 && !isEnterprise && !isFreePlan) {
    return null;
  }

  let monthlyPrice = null;
  let yearlyPrice = null;
  let currency = null;
  let rawPriceText = "Custom pricing";

  if (prices.length > 0) {
    currency = prices[0].currency;
    const mo = prices.find((p) => p.cycle === "monthly");
    const yr = prices.find((p) => p.cycle === "yearly");
    if (mo) monthlyPrice = mo.amount;
    if (yr) yearlyPrice = yr.amount;
    if (monthlyPrice === null && yearlyPrice === null) {
      if (isFreePlan) {
        monthlyPrice = 0;
        yearlyPrice = 0;
      } else {
        monthlyPrice = prices[0].amount;
      }
    }
    if (mo && yr) rawPriceText = `${mo.raw}/mo | ${yr.raw}/yr`;
    else rawPriceText = prices[0].raw;
  } else if (isFreePlan) {
    monthlyPrice = 0;
    yearlyPrice = 0;
    rawPriceText = "Free";
  } else if (isEnterprise) {
    rawPriceText = "Contact sales";
  }

  const billingCycle =
    monthlyPrice === 0 && (yearlyPrice === null || yearlyPrice === 0) && !isEnterprise
      ? "free"
      : monthlyPrice !== null && yearlyPrice !== null
        ? "mixed"
        : yearlyPrice !== null
          ? "yearly"
          : ONE_TIME_RE.test(text)
            ? "one-time"
            : isEnterprise && prices.length === 0
              ? "custom"
              : "monthly";

  return {
    name: (heading || (isEnterprise ? "Enterprise" : isFreePlan ? "Free" : "Plan")).slice(0, 42),
    monthlyPrice,
    yearlyPrice,
    rawPriceText: rawPriceText.slice(0, 48),
    currency,
    billingCycle,
    perSeat: PER_SEAT_RE.test(text),
    features: extractFeatures(chunk),
  };
}

function dedupeTiers(tiers) {
  const seen = new Set();
  const out = [];
  for (const t of tiers) {
    const key = `${t.name.toLowerCase()}|${t.monthlyPrice}|${t.yearlyPrice}|${t.currency}|${t.billingCycle}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(t);
    if (out.length >= 8) break;
  }
  return out;
}

function inferPrimaryCurrency(tiers, fallbackText) {
  const counts = new Map();
  for (const t of tiers) {
    if (!t.currency) continue;
    counts.set(t.currency, (counts.get(t.currency) ?? 0) + 1);
  }
  if (counts.size > 0) {
    return [...counts.entries()].sort((a, b) => b[1] - a[1])[0][0];
  }
  const fallback = extractPricesFromText(fallbackText);
  return fallback[0]?.currency || null;
}

function inferBillingModel({ tiers, hasFreeTier, hasEnterpriseContact, plainText }) {
  if (tiers.length === 0 && !hasEnterpriseContact && !hasFreeTier) return "unknown";
  const hasPerSeat = tiers.some((t) => t.perSeat) || PER_SEAT_RE.test(plainText);
  const hasUsage = USAGE_RE.test(plainText);
  const hasPaidNumeric = tiers.some((t) => (t.monthlyPrice ?? 0) > 0 || (t.yearlyPrice ?? 0) > 0);

  if (!hasPaidNumeric && hasEnterpriseContact) return "enterprise-custom";
  if (hasPerSeat && hasUsage) return "hybrid";
  if (hasPerSeat) return "per-seat";
  if (hasUsage) return "usage-based";
  if (hasFreeTier && hasPaidNumeric) return "freemium";
  if (hasPaidNumeric) return "tiered-flat";
  return "unknown";
}

function renderMarkdown(digest) {
  const lines = [
    `### Pricing: ${digest.domain} (${digest.billingModel}${digest.currency ? `, ${digest.currency}` : ""})`,
    `Free tier: ${digest.hasFreeTier} | Enterprise custom: ${digest.hasEnterpriseContact} | Confidence: ${digest.confidence}`,
  ];
  for (const t of digest.tiers.slice(0, 5)) {
    const p = t.monthlyPrice !== null && t.yearlyPrice !== null && t.monthlyPrice !== t.yearlyPrice
      ? `${t.monthlyPrice}/mo · ${t.yearlyPrice}/yr`
      : t.rawPriceText;
    lines.push(`- **${t.name}**: ${p}${t.perSeat ? " (per seat)" : ""}`);
  }
  return lines.join("\n");
}

function byteLen(obj) {
  return Buffer.byteLength(JSON.stringify(obj), "utf8");
}

export function enforcePricingBudget(digest, maxBytes = MAX_PRICING_BYTES) {
  let guard = 0;
  while (byteLen(digest) > maxBytes && guard < 150) {
    guard += 1;
    let trimmed = false;
    for (const tier of digest.tiers) {
      if (tier.features.length > 1) {
        tier.features.pop();
        trimmed = true;
        break;
      }
    }
    if (!trimmed) {
      for (const tier of digest.tiers) {
        if (tier.features.length > 0) {
          tier.features.pop();
          trimmed = true;
          break;
        }
      }
    }
    if (!trimmed && digest.tiers.length > 3) {
      digest.tiers.pop();
      trimmed = true;
    }
    if (!trimmed && digest.tokenOptimizedMarkdown && digest.tokenOptimizedMarkdown.length > 80) {
      digest.tokenOptimizedMarkdown = `${digest.tokenOptimizedMarkdown.slice(0, digest.tokenOptimizedMarkdown.length - 60)}...`;
      trimmed = true;
    }
    if (!trimmed) break;
  }
  return digest;
}

/**
 * Pure offline HTML -> structured pricing digest (<2.5 KB JSON).
 */
export function extractPricingFromHtml(html, url = "https://example.com/pricing", { includeMarkdownSummary = true } = {}) {
  let domain = "unknown";
  try {
    domain = new URL(url).host;
  } catch {
    domain = String(url);
  }

  const rawHtml = String(html ?? "");
  const jsonLdBlocks = extractJsonLdBlocks(rawHtml);
  const jsonLdOffers = [];
  for (const b of jsonLdBlocks) collectJsonLdOffers(b, jsonLdOffers);

  const withoutComments = removeComments(rawHtml);
  let cleanHtml = removeBlockTag(withoutComments, "script");
  cleanHtml = removeBlockTag(cleanHtml, "style");
  cleanHtml = removeBlockTag(cleanHtml, "svg");
  cleanHtml = removeBlockTag(cleanHtml, "noscript");

  const plainText = stripTagsFlat(cleanHtml);
  const cardChunks = extractCardChunks(cleanHtml);
  const cardTiers = cardChunks.map(parseCardChunk).filter(Boolean);

  const sources = [];
  let tiers = [];
  if (jsonLdOffers.length > 0) {
    sources.push("json-ld");
    tiers = tiers.concat(jsonLdOffers);
  }
  if (cardTiers.length > 0) {
    sources.push("html-cards");
    tiers = tiers.concat(cardTiers);
  }

  // Fallback text scan if neither JSON-LD nor structured cards matched
  if (tiers.length === 0) {
    const textPrices = extractPricesFromText(plainText);
    const hasEnt = ENTERPRISE_RE.test(plainText);
    if (textPrices.length > 0) {
      sources.push("text-prices");
      for (const p of textPrices.slice(0, 4)) {
        tiers.push({
          name: p.amount === 0 ? "Free" : "Plan",
          monthlyPrice: p.cycle === "yearly" ? null : p.amount,
          yearlyPrice: p.cycle === "yearly" ? p.amount : p.amount === 0 ? 0 : null,
          rawPriceText: p.raw,
          currency: p.currency,
          billingCycle: p.cycle || "monthly",
          perSeat: PER_SEAT_RE.test(plainText),
          features: [],
        });
      }
    } else if (hasEnt && HEADING_NAMES_RE.test(plainText)) {
      sources.push("text-prices");
      tiers.push({
        name: "Enterprise",
        monthlyPrice: null,
        yearlyPrice: null,
        rawPriceText: "Contact sales",
        currency: null,
        billingCycle: "custom",
        perSeat: false,
        features: [],
      });
    }
  }

  tiers = dedupeTiers(tiers);
  const currency = inferPrimaryCurrency(tiers, plainText);
  for (const t of tiers) {
    if (!t.currency && currency && t.billingCycle !== "custom") t.currency = currency;
  }

  const billingCycles = [...new Set(tiers.map((t) => t.billingCycle).filter(Boolean))];
  if (YEARLY_RE.test(plainText) && MONTHLY_RE.test(plainText) && !billingCycles.includes("yearly") && tiers.length > 0) {
    billingCycles.push("yearly");
  }

  const hasFreeTier = tiers.some(
    (t) =>
      t.billingCycle === "free" ||
      t.monthlyPrice === 0 ||
      t.yearlyPrice === 0,
  );
  const hasEnterpriseContact =
    tiers.some((t) => t.billingCycle === "custom") ||
    ENTERPRISE_RE.test(plainText);

  const billingModel = inferBillingModel({ tiers, hasFreeTier, hasEnterpriseContact, plainText });

  let confidence = 0;
  if (sources.includes("json-ld")) confidence += 0.45;
  if (sources.includes("html-cards")) confidence += 0.35;
  if (sources.includes("text-prices")) confidence += 0.2;
  if (currency && tiers.some((t) => t.monthlyPrice !== null || t.yearlyPrice !== null)) confidence += 0.15;
  if (billingCycles.length > 0) confidence += 0.1;
  if (hasFreeTier || hasEnterpriseContact) confidence += 0.05;
  if (tiers.length === 0 && !hasEnterpriseContact) confidence = 0;
  confidence = Math.min(1, Math.round(confidence * 100) / 100);

  const status = tiers.length > 0 || hasEnterpriseContact ? "ok" : "no_pricing_found";
  const summary =
    status === "ok"
      ? `${domain}: ${tiers.length} tier${tiers.length === 1 ? "" : "s"} (${currency || "multi/n/a"}, ${billingModel}${hasFreeTier ? ", free tier" : ""}${hasEnterpriseContact ? ", enterprise custom" : ""}) | confidence ${confidence}`
      : `${domain}: no structured SaaS pricing found`;

  const digest = {
    url,
    domain,
    status,
    currency,
    billingModel,
    billingCycles,
    hasFreeTier,
    hasEnterpriseContact,
    tiers,
    confidence,
    sources,
    summary,
  };
  if (includeMarkdownSummary) {
    digest.tokenOptimizedMarkdown = renderMarkdown(digest);
  }
  return enforcePricingBudget(digest);
}

/**
 * Fetches a pricing page through the SSRF guard and returns a <2.5 KB structured digest.
 */
export async function fetchAndExtractPricing(rawUrl, options = {}) {
  const res = await safeFetchHtml(rawUrl, {
    fetchImpl: options.fetchImpl || globalThis.fetch,
    timeoutMs: options.timeoutMs ?? 8000,
    maxBytes: options.maxHtmlBytes ?? DEFAULT_MAX_HTML_BYTES,
    allowLoopbackForTest: Boolean(options.allowLoopbackForTest),
    skipDnsLookup: Boolean(options.skipDnsLookup),
    lookupImpl: options.lookupImpl,
  });

  if (!res.ok) {
    return {
      url: res.url,
      domain: res.domain,
      status: "error",
      errorCode: `HTTP_${res.status}`,
      currency: null,
      billingModel: "unknown",
      billingCycles: [],
      hasFreeTier: false,
      hasEnterpriseContact: false,
      tiers: [],
      confidence: 0,
      sources: [],
      summary: `${res.domain}: HTTP ${res.status}`,
    };
  }

  return extractPricingFromHtml(res.text, res.url, {
    includeMarkdownSummary: options.includeMarkdownSummary !== false,
  });
}
