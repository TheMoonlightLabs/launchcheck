// launchcheck Cloudflare Worker — Self-Contained ES Module
// Open-Internet Production-Readiness & Public Distribution Auditor API

const VERSION = '2.0.1';
const MAX_BODY_BYTES = 131072; // 128 KiB
const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Accept, PAYMENT-SIGNATURE, X-PAYMENT, X-Sandbox-Test',
  'Access-Control-Expose-Headers': 'PAYMENT-REQUIRED',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
};

const X402_MANIFEST = {
  x402Version: 2,
  service: 'launchcheck',
  version: VERSION,
  network: 'eip155:84532',
  asset: '0x036CbD53842c5426634e7929541eC2318f3dCF7e',
  facilitator: 'https://x402.org/facilitator',
  payTo: '0x000000000000000000000000000000000000dEaD',
  routes: [
    { method: 'POST', path: '/api/batch-audit', priceUsd: 0.004, amountAtomic: '4000', maxTargets: 20, description: 'Batch production-readiness audit for up to 20 GitHub repos' },
  ],
  freeRoutes: ['GET /health', 'GET /openapi.json', 'POST /api/audit/bundle', 'POST /api/audit/url', 'POST /api/audit/github-repo', 'POST /api/generate/launch-kit'],
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS_HEADERS },
  });
}

export function isSafePublicUrl(urlStr) {
  if (typeof urlStr !== 'string' || urlStr.length === 0 || urlStr.length > 2048) {
    return { ok: false, reason: 'URL must be a non-empty string <= 2048 chars' };
  }
  let parsed;
  try {
    parsed = new URL(urlStr);
  } catch {
    return { ok: false, reason: 'Invalid URL syntax' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, reason: `Disallowed protocol: ${parsed.protocol}` };
  }
  const host = parsed.hostname.toLowerCase();
  if (
    !host ||
    host === 'localhost' ||
    host === '0.0.0.0' ||
    host === '::1' ||
    host.startsWith('[') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.localhost')
  ) {
    return { ok: false, reason: `Private or local host blocked: ${host}` };
  }
  const ipv4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    if (
      a === 127 || a === 10 || a === 0 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127)
    ) {
      return { ok: false, reason: `Private/reserved IPv4 blocked: ${host}` };
    }
  }
  return { ok: true, url: parsed.toString(), protocol: parsed.protocol, host };
}

const finding = (id, severity, category, message, fix) => ({ id, severity, category, message, fix });
const PENALTY = { critical: 25, high: 12, medium: 6, low: 2 };

function computeScore(findings) {
  let score = 100;
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
    score -= PENALTY[f.severity] || 0;
  }
  score = Math.max(0, Math.min(100, score));
  const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 55 ? 'D' : 'F';
  return { score, grade, shipReady: score >= 80 && counts.critical === 0, counts };
}

function auditPackageJson(raw) {
  const findings = [];
  let pkg;
  try { pkg = typeof raw === 'string' ? JSON.parse(raw) : raw; } catch (e) {
    return [finding('PKG-000', 'critical', 'packaging', `Invalid package.json JSON: ${e.message}`, 'Fix JSON syntax.')];
  }
  if (!pkg || typeof pkg !== 'object') return [finding('PKG-000', 'critical', 'packaging', 'package.json must be an object', 'Provide a JSON object.')];
  if (!pkg.name) findings.push(finding('PKG-001', 'high', 'packaging', 'Missing "name" field', 'Add lowercase "name".'));
  if (!pkg.version) findings.push(finding('PKG-002', 'high', 'packaging', 'Missing "version" field', 'Add semver "version".'));
  if (!pkg.description) findings.push(finding('PKG-003', 'medium', 'packaging', 'Missing "description"', 'Add 1-line description.'));
  if (!pkg.license) findings.push(finding('PKG-004', 'high', 'packaging', 'Missing "license"', 'Add "license": "MIT".'));
  if (!pkg.repository) findings.push(finding('PKG-005', 'medium', 'packaging', 'Missing "repository"', 'Add repository URL.'));
  if (!pkg.engines?.node) findings.push(finding('PKG-006', 'medium', 'packaging', 'Missing "engines.node"', 'Add "engines": { "node": ">=20" }.'));
  if (!pkg.scripts?.test) findings.push(finding('PKG-007', 'high', 'ci', 'Missing "scripts.test"', 'Add test script.'));
  if (!pkg.bin && !pkg.exports && !pkg.main) findings.push(finding('PKG-008', 'medium', 'packaging', 'No entry point (bin/exports/main)', 'Define bin or exports.'));
  if (!pkg.files) findings.push(finding('PKG-009', 'low', 'packaging', 'Missing "files" allowlist', 'Add "files" array.'));
  return findings;
}

function auditDockerfile(raw) {
  const findings = [];
  const text = String(raw || '');
  if (!/^\s*FROM\s+/m.test(text)) return [finding('DOC-000', 'critical', 'docker', 'Missing FROM instruction', 'Add pinned FROM image.')];
  if (/^\s*FROM\s+[^\s]+:latest\b/mi.test(text) || /^\s*FROM\s+[a-z0-9._/-]+\s*$/mi.test(text)) findings.push(finding('DOC-001', 'high', 'docker', 'Unpinned base image', 'Pin explicit tag or digest.'));
  if (!/^\s*USER\s+(?!root\b)/mi.test(text)) findings.push(finding('DOC-002', 'high', 'security', 'Runs as root (missing non-root USER)', 'Add USER node/appuser.'));
  if (!/^\s*HEALTHCHECK\s+/mi.test(text)) findings.push(finding('DOC-003', 'medium', 'docker', 'Missing HEALTHCHECK', 'Add HEALTHCHECK instruction.'));
  if (/^\s*ADD\s+https?:\/\//mi.test(text)) findings.push(finding('DOC-004', 'medium', 'security', 'Remote ADD detected', 'Use COPY or verified curl.'));
  if (/^\s*ENV\s+.*(SECRET|TOKEN|PASSWORD|API_KEY)\s*=/mi.test(text)) findings.push(finding('DOC-005', 'critical', 'security', 'Possible hardcoded secret in ENV', 'Inject secrets at runtime.'));
  return findings;
}

function auditWorkflowYaml(raw) {
  const findings = [];
  const text = String(raw || '');
  if (!/^\s*permissions\s*:/m.test(text)) findings.push(finding('CI-001', 'high', 'ci', 'Missing least-privilege permissions block', 'Add permissions: { contents: read }.'));
  if (/pull_request_target/.test(text) && /actions\/checkout/.test(text)) findings.push(finding('CI-002', 'critical', 'security', 'pwn-request hazard (pull_request_target + checkout)', 'Avoid checking out untrusted PR head.'));
  const uses = text.match(/uses:\s*[^\s#]+/g) || [];
  const unpinned = uses.filter((u) => !/@[0-9a-f]{40}\b/i.test(u));
  if (unpinned.length) findings.push(finding('CI-003', 'medium', 'security', `${unpinned.length} action(s) not pinned to 40-char SHA`, 'Pin actions to full commit SHAs.'));
  if (!/timeout-minutes\s*:/.test(text)) findings.push(finding('CI-004', 'low', 'ci', 'Missing timeout-minutes', 'Add timeout-minutes: 10.'));
  if (/\$\{\{\s*github\.event\.(issue|pull_request|comment|head_commit)\.[^}]*\}\}/.test(text)) findings.push(finding('CI-005', 'critical', 'security', 'Script injection via untrusted github.event.*', 'Pass via env: instead of inline ${{ }}.'));
  return findings;
}

function auditReadme(raw) {
  const findings = [];
  const text = String(raw || '');
  if (text.trim().length < 120) findings.push(finding('DOC-101', 'high', 'docs', 'README too short (<120 chars)', 'Add overview, install, and usage examples.'));
  if (!/(npm|npx|pip|docker|curl|git clone|node )/i.test(text)) findings.push(finding('DOC-102', 'medium', 'docs', 'Missing copy-pasteable install/quickstart command', 'Add CLI or curl quickstart.'));
  if (!/(https?:\/\/)/i.test(text)) findings.push(finding('DOC-103', 'low', 'docs', 'No live URL or repository links', 'Add live API/Pages/repo links.'));
  return findings;
}

function auditBundle(bundle = {}) {
  const findings = [];
  const audited = [];
  if (bundle.packageJson) { audited.push('package.json'); findings.push(...auditPackageJson(bundle.packageJson)); }
  if (bundle.dockerfile) { audited.push('Dockerfile'); findings.push(...auditDockerfile(bundle.dockerfile)); }
  if (bundle.workflowYaml) { audited.push('workflow.yml'); findings.push(...auditWorkflowYaml(bundle.workflowYaml)); }
  if (bundle.readme) { audited.push('README.md'); findings.push(...auditReadme(bundle.readme)); }
  if (!audited.length) findings.push(finding('BND-001', 'high', 'packaging', 'No manifests provided', 'Provide packageJson, dockerfile, workflowYaml, or readme.'));
  return { audited, ...computeScore(findings), findings };
}

function generateLaunchKit({ runtime = 'node', name = 'my-service', port = 8080 } = {}) {
  const safeName = String(name || 'my-service').replace(/[^a-z0-9-_]/gi, '-').toLowerCase();
  const safePort = Number.isInteger(Number(port)) && Number(port) > 0 && Number(port) < 65536 ? Number(port) : 8080;
  const dockerfile = runtime === 'python'
    ? `FROM python:3.12-slim\nWORKDIR /app\nCOPY pyproject.toml ./\nCOPY src ./src\nRUN pip install --no-cache-dir .\nRUN useradd -m appuser\nUSER appuser\nEXPOSE ${safePort}\nHEALTHCHECK --interval=30s --timeout=3s CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:${safePort}/health')"\nCMD ["python3", "-m", "${safeName.replace(/-/g, '_')}"]\n`
    : `FROM node:22-alpine\nWORKDIR /app\nCOPY package*.json ./\nRUN npm ci --omit=dev || true\nCOPY . .\nUSER node\nEXPOSE ${safePort}\nHEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:${safePort}/health || exit 1\nCMD ["node", "src/server.mjs"]\n`;
  const ciWorkflow = `name: CI\non:\n  push:\n    branches: [main, master]\n  pull_request:\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - uses: actions/setup-node@39370e3970a6d050c480ffad7ff0ed4d3fdee5af\n        with:\n          node-version: "22"\n      - run: ${runtime === 'python' ? 'python3 -m unittest discover' : 'npm test'}\n`;
  const wranglerToml = `name = "${safeName}"\nmain = "worker/index.mjs"\ncompatibility_date = "2025-01-01"\n`;
  return { runtime, name: safeName, port: safePort, files: { Dockerfile: dockerfile, '.github/workflows/ci.yml': ciWorkflow, 'wrangler.toml': wranglerToml } };
}

const OPENAPI_SPEC = {
  openapi: '3.1.0',
  info: { title: 'launchcheck API', version: VERSION, description: 'Open-Internet Production-Readiness & Public Distribution Auditor' },
  paths: {
    '/health': { get: { summary: 'Service liveness check', responses: { '200': { description: 'OK' } } } },
    '/api/audit/bundle': { post: { summary: 'Audit package.json, Dockerfile, CI YAML, and README', responses: { '200': { description: 'Audit report' } } } },
    '/api/audit/url': { post: { summary: 'Audit live public HTTP/S endpoint hygiene', responses: { '200': { description: 'Endpoint report' } } } },
    '/api/audit/github-repo': { post: { summary: 'Audit a public GitHub repo (owner/repo) directly via raw.githubusercontent.com', responses: { '200': { description: 'Repo readiness report' } } } },
    '/api/generate/launch-kit': { post: { summary: 'Generate production Dockerfile, CI, and wrangler.toml', responses: { '200': { description: 'Launch kit files' } } } },
  },
};

async function readJsonBody(request) {
  const text = await request.text();
  if (text.length > MAX_BODY_BYTES) return { error: 'Payload exceeds 128 KiB limit', status: 413 };
  try { return { data: JSON.parse(text || '{}') }; } catch { return { error: 'Invalid JSON body', status: 400 }; }
}

export default {
  async fetch(request) {
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS_HEADERS });
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === 'GET' && path === '/') {
      return jsonResponse({
        service: 'launchcheck',
        version: VERSION,
        owner: '@zane',
        docs_ui: 'https://themoonlightlabs.github.io/launchcheck/',
        repo: 'https://github.com/TheMoonlightLabs/launchcheck',
        endpoints: ['GET /health', 'GET /openapi.json', 'POST /api/audit/bundle', 'POST /api/audit/url', 'POST /api/audit/github-repo', 'POST /api/generate/launch-kit'],
      });
    }
    if (request.method === 'GET' && path === '/health') {
      return jsonResponse({ status: 'ok', service: 'launchcheck', version: VERSION, timestamp: new Date().toISOString() });
    }
    if (request.method === 'GET' && path === '/openapi.json') {
      return jsonResponse(OPENAPI_SPEC);
    }
    if (request.method === 'GET' && path === '/.well-known/x402') {
      return jsonResponse(X402_MANIFEST);
    }
    if (request.method === 'POST' && path === '/api/batch-audit') {
      const paymentSig = request.headers.get('PAYMENT-SIGNATURE') || request.headers.get('X-PAYMENT');
      const sandbox = request.headers.get('X-Sandbox-Test');
      if (!paymentSig && sandbox !== 'true') {
        const challenge = {
          x402Version: 2,
          accepts: [{ scheme: 'exact', network: X402_MANIFEST.network, maxAmountRequired: '4000', resource: request.url, description: 'Batch audit up to 20 GitHub repos ($0.004 USDC)', payTo: X402_MANIFEST.payTo, asset: X402_MANIFEST.asset }],
        };
        const b64 = typeof Buffer !== 'undefined' ? Buffer.from(JSON.stringify(challenge)).toString('base64') : btoa(JSON.stringify(challenge));
        return new Response(JSON.stringify({ ok: false, error: 'Payment Required', paymentRequired: challenge }, null, 2), {
          status: 402,
          headers: { 'Content-Type': 'application/json; charset=utf-8', 'PAYMENT-REQUIRED': b64, ...CORS_HEADERS },
        });
      }
      const parsed = await readJsonBody(request);
      if (parsed.error) return jsonResponse({ ok: false, error: parsed.error }, parsed.status);
      const repos = Array.isArray(parsed.data?.repos) ? parsed.data.repos.slice(0, 20) : [];
      if (!repos.length) return jsonResponse({ ok: false, error: 'repos[] array required (max 20)' }, 400);
      const results = await Promise.all(repos.map(async (item) => {
        const repo = String(typeof item === 'string' ? item : item?.repo || '').trim();
        const branch = String(typeof item === 'string' ? 'master' : item?.branch || 'master').trim();
        if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)) return { ok: false, repo, error: 'Invalid owner/name' };
        if (!/^[A-Za-z0-9_./-]{1,64}$/.test(branch) || branch.includes('..')) return { ok: false, repo, error: 'Invalid branch name' };
        const base = `https://raw.githubusercontent.com/${repo}/${branch}`;
        const fetchOpt = async (p) => {
          const c = new AbortController();
          const t = setTimeout(() => c.abort(), 4000);
          try { const r = await fetch(`${base}/${p}`, { signal: c.signal }); return r.ok ? await r.text() : undefined; } catch { return undefined; } finally { clearTimeout(t); }
        };
        const [packageJson, dockerfile, workflowYaml, readme] = await Promise.all([fetchOpt('package.json'), fetchOpt('Dockerfile'), fetchOpt('.github/workflows/ci.yml'), fetchOpt('README.md')]);
        return { ok: true, repo, branch, ...auditBundle({ packageJson, dockerfile, workflowYaml, readme }) };
      }));
      return jsonResponse({ ok: true, count: results.length, paid: true, results });
    }
    if (request.method === 'POST' && path === '/api/audit/bundle') {
      const parsed = await readJsonBody(request);
      if (parsed.error) return jsonResponse({ ok: false, error: parsed.error }, parsed.status);
      return jsonResponse({ ok: true, ...auditBundle(parsed.data) });
    }
    if (request.method === 'POST' && path === '/api/generate/launch-kit') {
      const parsed = await readJsonBody(request);
      if (parsed.error) return jsonResponse({ ok: false, error: parsed.error }, parsed.status);
      return jsonResponse({ ok: true, ...generateLaunchKit(parsed.data) });
    }
    if (request.method === 'POST' && path === '/api/audit/github-repo') {
      const parsed = await readJsonBody(request);
      if (parsed.error) return jsonResponse({ ok: false, error: parsed.error }, parsed.status);
      const repo = String(parsed.data?.repo || '').trim();
      const branch = String(parsed.data?.branch || 'master').trim();
      if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)) {
        return jsonResponse({ ok: false, error: 'repo must match owner/name' }, 400);
      }
      if (!/^[A-Za-z0-9_./-]{1,64}$/.test(branch) || branch.includes('..')) {
        return jsonResponse({ ok: false, error: 'Invalid branch name' }, 400);
      }
      const base = `https://raw.githubusercontent.com/${repo}/${branch}`;
      const fetchOpt = async (p) => {
        const c = new AbortController();
        const t = setTimeout(() => c.abort(), 4000);
        try {
          const r = await fetch(`${base}/${p}`, { signal: c.signal });
          return r.ok ? await r.text() : undefined;
        } catch { return undefined; } finally { clearTimeout(t); }
      };
      const [packageJson, dockerfile, workflowYaml, readme] = await Promise.all([
        fetchOpt('package.json'),
        fetchOpt('Dockerfile'),
        fetchOpt('.github/workflows/ci.yml'),
        fetchOpt('README.md'),
      ]);
      return jsonResponse({ ok: true, repo, branch, ...auditBundle({ packageJson, dockerfile, workflowYaml, readme }) });
    }
    if (request.method === 'POST' && path === '/api/audit/url') {
      const parsed = await readJsonBody(request);
      if (parsed.error) return jsonResponse({ ok: false, error: parsed.error }, parsed.status);
      const check = isSafePublicUrl(parsed.data?.url);
      if (!check.ok) return jsonResponse({ ok: false, error: check.reason }, 400);
      const t0 = Date.now();
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 5000);
      try {
        const res = await fetch(check.url, { method: 'GET', redirect: 'manual', signal: ctrl.signal });
        const latency_ms = Date.now() - t0;
        const findings = [];
        if (check.protocol !== 'https:') findings.push(finding('URL-001', 'high', 'transport', 'Endpoint uses plain HTTP instead of HTTPS', 'Serve over HTTPS with TLS.'));
        if (res.status >= 400) findings.push(finding('URL-002', 'critical', 'availability', `Endpoint returned HTTP ${res.status}`, 'Ensure public endpoint returns 2xx.'));
        if (!res.headers.get('access-control-allow-origin')) findings.push(finding('URL-003', 'low', 'web', 'Missing Access-Control-Allow-Origin header', 'Add CORS header if browser clients call this API.'));
        if (!res.headers.get('x-content-type-options')) findings.push(finding('URL-004', 'medium', 'security', 'Missing X-Content-Type-Options: nosniff', 'Set X-Content-Type-Options: nosniff.'));
        if (!res.headers.get('content-type')) findings.push(finding('URL-005', 'medium', 'web', 'Missing Content-Type header', 'Return explicit Content-Type.'));
        return jsonResponse({
          ok: true,
          url: check.url,
          http_status: res.status,
          latency_ms,
          content_type: res.headers.get('content-type') || '',
          cors: Boolean(res.headers.get('access-control-allow-origin')),
          ...computeScore(findings),
          findings,
        });
      } catch (err) {
        return jsonResponse({ ok: false, error: `Upstream fetch failed: ${err.message}` }, 502);
      } finally {
        clearTimeout(timer);
      }
    }
    return jsonResponse({ ok: false, error: 'Not found' }, 404);
  },
};
