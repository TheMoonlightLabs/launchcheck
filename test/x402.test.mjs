import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { handleX402Route } from "../src/x402.js";

describe("launchcheck x402 /api/batch-audit", () => {
  it("serves /.well-known/x402 discovery manifest", async () => {
    const res = await handleX402Route(new Request("https://launchcheck.example/.well-known/x402"));
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.x402Version, 2);
    assert.equal(data.routes[0].path, "/api/batch-audit");
    assert.equal(data.routes[0].priceUsd, 0.004);
  });

  it("gates POST /api/batch-audit with HTTP 402 + PAYMENT-REQUIRED", async () => {
    const res = await handleX402Route(
      new Request("https://launchcheck.example/api/batch-audit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ targets: ["https://example.com"] }),
      })
    );
    assert.equal(res.status, 402);
    const hdr = res.headers.get("PAYMENT-REQUIRED");
    assert.ok(hdr);
    const decoded = JSON.parse(Buffer.from(hdr, "base64").toString("utf8"));
    assert.equal(decoded.accepts[0].amount, "4000");
  });
});
