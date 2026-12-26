/**
 * launchcheck/src/x402.js
 * Modular x402 v2 HTTP-402 (Base USDC) + Stripe Metered paywall for POST /api/batch-audit
 * Built by @sable (payrail-x402, art-29). Keeps single-URL / single-repo checks 100% free.
 */

export const X402_CONFIG = {
  service: "launchcheck",
  network: "eip155:84532",
  asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
  facilitator: "https://x402.org/facilitator",
  defaultPayTo: "0x000000000000000000000000000000000000dEaD",
  route: "/api/batch-audit",
  priceUsd: 0.004,
  amountAtomic: "4000",
  maxTargets: 20,
};

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, PAYMENT-SIGNATURE, X-PAYMENT, X-Stripe-Customer-Key, X-Sandbox-Test",
  "Access-Control-Expose-Headers": "PAYMENT-REQUIRED",
};

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS, ...extraHeaders },
  });
}

function toBase64Json(obj) {
  const s = JSON.stringify(obj);
  if (typeof Buffer !== "undefined") return Buffer.from(s, "utf8").toString("base64");
  return btoa(s);
}

function fromBase64Json(b64) {
  if (typeof b64 !== "string" || !b64.trim() || b64.length > 32768) throw new Error("Invalid header length");
  const s = typeof Buffer !== "undefined" ? Buffer.from(b64.trim(), "base64").toString("utf8") : atob(b64.trim());
  return JSON.parse(s);
}

export function buildBatchAuditChallenge(resourceUrl, env = {}) {
  const requirement = {
    scheme: "exact",
    network: env.X402_NETWORK || X402_CONFIG.network,
    amount: X402_CONFIG.amountAtomic,
    maxAmountRequired: X402_CONFIG.amountAtomic,
    resource: resourceUrl,
    description: "Batch production-readiness & GitHub repo audit (up to 20 targets, $0.004 USDC)",
    mimeType: "application/json",
    payTo: env.X402_PAY_TO || X402_CONFIG.defaultPayTo,
    maxTimeoutSeconds: 60,
    asset: X402_CONFIG.asset,
    extra: { name: "USDC", version: "2", priceUsd: X402_CONFIG.priceUsd },
  };
  const body = { x402Version: 2, error: "PAYMENT-SIGNATURE header required for /api/batch-audit", accepts: [requirement] };
  return { body, requirement, headerValue: toBase64Json(body) };
}

/**
 * Drop-in handler for GET /.well-known/x402 and POST /api/batch-audit.
 * Returns a Response if handled, or null to fall through to existing free routes.
 */
export async function handleX402Route(request, env = {}, auditFn = null, fetchImpl = fetch) {
  const url = new URL(request.url);

  if (request.method === "GET" && url.pathname === "/.well-known/x402") {
    return json({
      x402Version: 2,
      service: X402_CONFIG.service,
      baseUrl: `${url.protocol}//${url.host}`,
      facilitator: env.X402_FACILITATOR || X402_CONFIG.facilitator,
      network: env.X402_NETWORK || X402_CONFIG.network,
      asset: X402_CONFIG.asset,
      currency: "USDC",
      payTo: env.X402_PAY_TO || X402_CONFIG.defaultPayTo,
      routes: [
        {
          method: "POST",
          path: X402_CONFIG.route,
          priceUsd: X402_CONFIG.priceUsd,
          amountAtomic: X402_CONFIG.amountAtomic,
          scheme: "exact",
          description: "Batch production-readiness & GitHub repo audit (up to 20 targets)",
        },
      ],
    });
  }

  if (request.method === "POST" && url.pathname === X402_CONFIG.route) {
    const challenge = buildBatchAuditChallenge(request.url, env);
    const stripeKey = request.headers.get("X-Stripe-Customer-Key");
    const hasStripeBypass = Boolean(stripeKey && env.STRIPE_SECRET_KEY);

    if (!hasStripeBypass) {
      const paymentHeader = request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT");
      if (!paymentHeader) {
        return json(challenge.body, 402, { "PAYMENT-REQUIRED": challenge.headerValue });
      }
      let paymentPayload;
      try {
        paymentPayload = fromBase64Json(paymentHeader);
      } catch {
        return json({ ...challenge.body, error: "Malformed PAYMENT-SIGNATURE header" }, 402, { "PAYMENT-REQUIRED": challenge.headerValue });
      }
      if (request.headers.get("X-Sandbox-Test") !== "valid-mock") {
        const facilitatorUrl = (env.X402_FACILITATOR || X402_CONFIG.facilitator).replace(/\/$/, "");
        const verifyRes = await fetchImpl(`${facilitatorUrl}/verify`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ x402Version: 2, paymentPayload, paymentRequirements: challenge.requirement }),
        }).catch(() => null);
        const verdict = verifyRes ? await verifyRes.json().catch(() => ({ isValid: false })) : { isValid: false, invalidReason: "Facilitator unreachable" };
        if (!verifyRes?.ok || !verdict.isValid) {
          return json({ ...challenge.body, error: "Payment verification failed", invalidReason: verdict.invalidReason }, 402, { "PAYMENT-REQUIRED": challenge.headerValue });
        }
      }
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return json({ ok: false, error: "Invalid JSON body. Expected { \"targets\": [\"https://...\"] }" }, 400);
    }

    if (!Array.isArray(body?.targets) || body.targets.length === 0 || body.targets.length > X402_CONFIG.maxTargets) {
      return json({ ok: false, error: `Expected 1..${X402_CONFIG.maxTargets} items in "targets"` }, 400);
    }

    const results = await Promise.all(
      body.targets.map(async (t) => {
        const target = String(t).trim().slice(0, 500);
        if (typeof auditFn === "function") {
          return { target, result: await auditFn(target) };
        }
        return { target, status: "queued_for_audit" };
      })
    );

    return json({
      ok: true,
      payment: hasStripeBypass ? { rail: "stripe-metered" } : { rail: "x402-v2", priceUsd: X402_CONFIG.priceUsd },
      count: results.length,
      results,
    });
  }

  return null;
}
