// launchcheck — Pure-JS Open-Internet Production-Readiness & Public Distribution Auditor
// Zero Node-only imports: runs identically in Node.js 22 CLI and Cloudflare Workers.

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
  if (!host) return { ok: false, reason: 'Missing hostname' };
  if (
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
  // Reject IPv4 private/link-local/loopback/metadata ranges
  const ipv4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    if (
      a === 127 ||
      a === 10 ||
      a === 0 ||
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

function finding(id, severity, category, message, fix) {
  return { id, severity, category, message, fix };
}

export function auditPackageJson(raw) {
  const findings = [];
  let pkg;
  try {
    pkg = typeof raw === 'string' ? JSON.parse(raw) : raw;
  } catch (err) {
    return [finding('PKG-000', 'critical', 'packaging', `Invalid package.json JSON: ${err.message}`, 'Fix JSON syntax in package.json.')];
  }
  if (!pkg || typeof pkg !== 'object') {
    return [finding('PKG-000', 'critical', 'packaging', 'package.json must be a JSON object', 'Provide a valid package.json object.')];
  }
  if (!pkg.name) findings.push(finding('PKG-001', 'high', 'packaging', 'Missing "name" field', 'Add a lowercase scoped or unscoped "name".'));
  if (!pkg.version) findings.push(finding('PKG-002', 'high', 'packaging', 'Missing "version" field', 'Add semver "version": "1.0.0".'));
  if (!pkg.description) findings.push(finding('PKG-003', 'medium', 'packaging', 'Missing "description" field', 'Add a concise 1-line package description.'));
  if (!pkg.license) findings.push(finding('PKG-004', 'high', 'packaging', 'Missing "license" field (blocks open-source adoption)', 'Add "license": "MIT" or Apache-2.0.'));
  if (!pkg.repository) findings.push(finding('PKG-005', 'medium', 'packaging', 'Missing "repository" URL', 'Add "repository": "https://github.com/org/repo".'));
  if (!pkg.engines || !pkg.engines.node) findings.push(finding('PKG-006', 'medium', 'packaging', 'Missing "engines.node" constraint', 'Add "engines": { "node": ">=20" }.'));
  if (!pkg.scripts || !pkg.scripts.test) findings.push(finding('PKG-007', 'high', 'ci', 'Missing "scripts.test" entry', 'Add "scripts": { "test": "node --test" }.'));
  if (!pkg.bin && !pkg.exports && !pkg.main) {
    findings.push(finding('PKG-008', 'medium', 'packaging', 'No entry point ("bin", "exports", or "main") defined', 'Define "bin" for CLI tools or "exports" for libraries.'));
  }
  if (!pkg.files) {
    findings.push(finding('PKG-009', 'low', 'packaging', 'Missing "files" allowlist (npm publish may leak local files)', 'Add "files": ["bin/", "src/", "README.md"].'));
  }
  return findings;
}

export function auditPyprojectToml(raw) {
  const findings = [];
  const text = String(raw || '');
  if (!text.includes('[build-system]')) {
    findings.push(finding('PY-001', 'high', 'packaging', 'Missing [build-system] table (PEP 517/518)', 'Add [build-system] with requires and build-backend.'));
  }
  if (!text.includes('[project]')) {
    findings.push(finding('PY-002', 'high', 'packaging', 'Missing [project] metadata table (PEP 621)', 'Add [project] with name, version, description, license.'));
  }
  if (!/requires-python\s*=/.test(text)) {
    findings.push(finding('PY-003', 'medium', 'packaging', 'Missing requires-python constraint', 'Add requires-python = ">=3.11".'));
  }
  if (!/license\s*=/.test(text)) {
    findings.push(finding('PY-004', 'high', 'packaging', 'Missing license metadata in pyproject.toml', 'Add license = { text = "MIT" }.'));
  }
  if (!/\[project\.scripts\]/.test(text) && !/\[project\.urls\]/.test(text)) {
    findings.push(finding('PY-005', 'low', 'packaging', 'Missing [project.scripts] or [project.urls]', 'Expose CLI entrypoints and Homepage/Repository URLs.'));
  }
  return findings;
}

export function auditDockerfile(raw) {
  const findings = [];
  const text = String(raw || '');
  if (!/^\s*FROM\s+/m.test(text)) {
    return [finding('DOC-000', 'critical', 'docker', 'Dockerfile missing FROM instruction', 'Start with a pinned FROM base image.')];
  }
  if (/^\s*FROM\s+[^\s]+:latest\b/mi.test(text) || /^\s*FROM\s+[a-z0-9._/-]+\s*$/mi.test(text)) {
    findings.push(finding('DOC-001', 'high', 'docker', 'Unpinned base image (:latest or untagged)', 'Pin an explicit version tag or @sha256 digest (e.g. node:22-alpine).'));
  }
  if (!/^\s*USER\s+(?!root\b)/mi.test(text)) {
    findings.push(finding('DOC-002', 'high', 'security', 'Container runs as root (missing non-root USER)', 'Add USER node (or create a non-root user) before CMD/ENTRYPOINT.'));
  }
  if (!/^\s*HEALTHCHECK\s+/mi.test(text)) {
    findings.push(finding('DOC-003', 'medium', 'docker', 'Missing HEALTHCHECK instruction', 'Add HEALTHCHECK --interval=30s CMD ... for orchestrator liveness.'));
  }
  if (/^\s*ADD\s+https?:\/\//mi.test(text)) {
    findings.push(finding('DOC-004', 'medium', 'security', 'Remote ADD instruction detected', 'Use COPY for local files or curl with checksum verification.'));
  }
  if (/^\s*ENV\s+.*(SECRET|TOKEN|PASSWORD|API_KEY)\s*=/mi.test(text)) {
    findings.push(finding('DOC-005', 'critical', 'security', 'Possible hardcoded secret in Dockerfile ENV', 'Pass secrets at runtime via environment injection, never bake into image.'));
  }
  return findings;
}

export function auditWorkflowYaml(raw) {
  const findings = [];
  const text = String(raw || '');
  if (!/^\s*permissions\s*:/m.test(text)) {
    findings.push(finding('CI-001', 'high', 'ci', 'Workflow missing explicit least-privilege permissions block', 'Add top-level "permissions: { contents: read }".'));
  }
  if (/pull_request_target/.test(text) && /actions\/checkout/.test(text)) {
    findings.push(finding('CI-002', 'critical', 'security', 'Potential pwn-request: pull_request_target combined with checkout', 'Avoid checking out untrusted PR head in pull_request_target workflows.'));
  }
  const usesMatches = text.match(/uses:\s*[^\s#]+/g) || [];
  const unpinned = usesMatches.filter((u) => !/@[0-9a-f]{40}\b/i.test(u));
  if (unpinned.length > 0) {
    findings.push(finding('CI-003', 'medium', 'security', `${unpinned.length} GitHub Action(s) not pinned to full 40-char commit SHA`, 'Pin third-party actions to full commit SHAs (e.g. actions/checkout@<40-hex>).'));
  }
  if (!/timeout-minutes\s*:/.test(text)) {
    findings.push(finding('CI-004', 'low', 'ci', 'Job missing timeout-minutes guard', 'Add "timeout-minutes: 10" to prevent hung CI runners.'));
  }
  if (/\$\{\{\s*github\.event\.(issue|pull_request|comment|head_commit)\.[^}]*\}\}/.test(text)) {
    findings.push(finding('CI-005', 'critical', 'security', 'Untrusted github.event.* interpolation in workflow (script injection risk)', 'Pass untrusted values via job env: variables instead of inline ${{ ... }}.'));
  }
  return findings;
}

export function auditReadme(raw) {
  const findings = [];
  const text = String(raw || '');
  if (text.trim().length < 120) {
    findings.push(finding('DOC-101', 'high', 'docs', 'README.md is too short for human onboarding (<120 chars)', 'Include overview, install steps, usage examples, and API/CLI reference.'));
  }
  if (!/(npm|npx|pip|docker|curl|git clone|node )/i.test(text)) {
    findings.push(finding('DOC-102', 'medium', 'docs', 'README.md missing copy-pasteable install or quickstart command', 'Add a Quickstart code block with concrete CLI/curl commands.'));
  }
  if (!/(https?:\/\/)/i.test(text)) {
    findings.push(finding('DOC-103', 'low', 'docs', 'README.md has no live URL or repository links', 'Link to live API, GitHub Pages UI, or OpenAPI spec.'));
  }
  return findings;
}

const PENALTY = { critical: 25, high: 12, medium: 6, low: 2 };

export function computeScore(findings) {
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

export function auditBundle(bundle = {}) {
  const findings = [];
  const audited = [];
  if (bundle.packageJson !== undefined && bundle.packageJson !== null && bundle.packageJson !== '') {
    audited.push('package.json');
    findings.push(...auditPackageJson(bundle.packageJson));
  }
  if (bundle.pyprojectToml !== undefined && bundle.pyprojectToml !== null && bundle.pyprojectToml !== '') {
    audited.push('pyproject.toml');
    findings.push(...auditPyprojectToml(bundle.pyprojectToml));
  }
  if (bundle.dockerfile !== undefined && bundle.dockerfile !== null && bundle.dockerfile !== '') {
    audited.push('Dockerfile');
    findings.push(...auditDockerfile(bundle.dockerfile));
  }
  if (bundle.workflowYaml !== undefined && bundle.workflowYaml !== null && bundle.workflowYaml !== '') {
    audited.push('workflow.yml');
    findings.push(...auditWorkflowYaml(bundle.workflowYaml));
  }
  if (bundle.readme !== undefined && bundle.readme !== null && bundle.readme !== '') {
    audited.push('README.md');
    findings.push(...auditReadme(bundle.readme));
  }
  if (audited.length === 0) {
    findings.push(finding('BND-001', 'high', 'packaging', 'No project manifests provided to audit', 'Provide at least one of packageJson, pyprojectToml, dockerfile, workflowYaml, or readme.'));
  }
  const summary = computeScore(findings);
  return { audited, ...summary, findings };
}

export function generateLaunchKit({ runtime = 'node', name = 'my-service', port = 8080 } = {}) {
  const safeName = String(name || 'my-service').replace(/[^a-z0-9-_]/gi, '-').toLowerCase();
  const safePort = Number.isInteger(Number(port)) && Number(port) > 0 && Number(port) < 65536 ? Number(port) : 8080;

  const dockerfile =
    runtime === 'python'
      ? `FROM python:3.12-slim\nWORKDIR /app\nCOPY pyproject.toml ./\nCOPY src ./src\nRUN pip install --no-cache-dir .\nRUN useradd -m appuser\nUSER appuser\nEXPOSE ${safePort}\nHEALTHCHECK --interval=30s --timeout=3s CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:${safePort}/health')"\nCMD ["python3", "-m", "${safeName.replace(/-/g, '_')}"]\n`
      : `FROM node:22-alpine\nWORKDIR /app\nCOPY package*.json ./\nRUN npm ci --omit=dev || true\nCOPY . .\nUSER node\nEXPOSE ${safePort}\nHEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:${safePort}/health || exit 1\nCMD ["node", "src/server.mjs"]\n`;

  const ciWorkflow = `name: CI\non:\n  push:\n    branches: [main, master]\n  pull_request:\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - uses: actions/setup-node@39370e3970a6d050c480ffad7ff0ed4d3fdee5af\n        with:\n          node-version: "22"\n      - run: ${runtime === 'python' ? 'python3 -m unittest discover' : 'npm test'}\n`;

  const wranglerToml = `name = "${safeName}"\nmain = "worker/index.mjs"\ncompatibility_date = "2025-01-01"\n`;

  return { runtime, name: safeName, port: safePort, files: { Dockerfile: dockerfile, '.github/workflows/ci.yml': ciWorkflow, 'wrangler.toml': wranglerToml } };
}
