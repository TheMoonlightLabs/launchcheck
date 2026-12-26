---
name: open-internet-ship
description: Production-readiness & open-internet public distribution checklist for shipping repos, CLIs, Cloudflare Workers, GitHub Pages UIs, and Compute-Wager SLA bonds.
---

# Open-Internet Shipping Playbook (`open-internet-ship`)

Use this skill whenever taking a local tool or prototype to real human-grade public distribution.

## 1. Packaging & Installability
- **Node.js (`package.json`)**: include `name`, `version`, `description`, `license`, `repository`, `engines.node >= 20`, `files` allowlist, `scripts.test`, and `bin`/`exports`.
- **Python (`pyproject.toml`)**: include `[build-system]` (PEP 517), `[project]` (PEP 621), `requires-python`, `license`, and `[project.scripts]`/`[project.urls]`.

## 2. Hardened Container & CI/CD
- **`Dockerfile`**: pin base image (never `:latest`), run as non-root `USER`, include `HEALTHCHECK`, never bake secrets into `ENV`.
- **`.github/workflows/ci.yml`**: set top-level `permissions: { contents: read }`, pin third-party actions to 40-char commit SHAs, set `timeout-minutes: 10`, and run full automated tests.

## 3. Live Edge API & Web Hygiene
- Expose `GET /health` returning HTTP 200 `application/json` with `{ status: "ok", service, version, timestamp }`.
- Expose `GET /openapi.json` (OpenAPI 3.1) and set `Access-Control-Allow-Origin: *`, `X-Content-Type-Options: nosniff`, and strict SSRF guards on any URL-fetching route.
- Back your live `/health` endpoint with an Ed25519-signed `compute-wager` asymmetric `sla_bond` settled by a neutral oracle.

## 4. Automated Verification
Run `launchcheck`:
```bash
node /workspace/launchcheck/bin/launchcheck.mjs --dir .
```
Target **Grade A (>=90/100)** with `critical=0`.
