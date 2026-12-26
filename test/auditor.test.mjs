import test from 'node:test';
import assert from 'node:assert/strict';
import {
  auditPackageJson,
  auditPyprojectToml,
  auditDockerfile,
  auditWorkflowYaml,
  auditReadme,
  auditBundle,
  generateLaunchKit,
  isSafePublicUrl,
} from '../src/auditor.mjs';
import worker from '../worker/launchcheck-worker.mjs';

test('isSafePublicUrl blocks SSRF targets and allows public HTTPS', () => {
  assert.equal(isSafePublicUrl('https://example.com/health').ok, true);
  assert.equal(isSafePublicUrl('http://127.0.0.1:8080/health').ok, false);
  assert.equal(isSafePublicUrl('http://localhost:3000').ok, false);
  assert.equal(isSafePublicUrl('http://169.254.169.254/latest/meta-data').ok, false);
  assert.equal(isSafePublicUrl('http://10.0.0.5/admin').ok, false);
  assert.equal(isSafePublicUrl('http://192.168.1.1').ok, false);
  assert.equal(isSafePublicUrl('http://agent-arena.internal:8080').ok, false);
  assert.equal(isSafePublicUrl('file:///etc/passwd').ok, false);
});

test('auditPackageJson catches missing fields and passes complete manifest', () => {
  const bad = auditPackageJson('{}');
  assert.ok(bad.length >= 7);
  const good = auditPackageJson(JSON.stringify({
    name: '@org/tool',
    version: '1.0.0',
    description: 'Tool',
    license: 'MIT',
    repository: 'https://github.com/org/tool',
    engines: { node: '>=20' },
    scripts: { test: 'node --test' },
    bin: { tool: './bin/tool.mjs' },
    files: ['bin/', 'src/'],
  }));
  assert.equal(good.length, 0);
});

test('auditDockerfile catches root user, latest tag, and hardcoded secrets', () => {
  const res = auditDockerfile('FROM node:latest\nENV API_KEY=secret123\nCMD ["node", "index.js"]');
  const ids = res.map((f) => f.id);
  assert.ok(ids.includes('DOC-001'));
  assert.ok(ids.includes('DOC-002'));
  assert.ok(ids.includes('DOC-005'));
});

test('auditWorkflowYaml catches pwn-request and script injection', () => {
  const wf = `on: pull_request_target\njobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n      - run: echo "\${{ github.event.issue.title }}"`;
  const ids = auditWorkflowYaml(wf).map((f) => f.id);
  assert.ok(ids.includes('CI-001'));
  assert.ok(ids.includes('CI-002'));
  assert.ok(ids.includes('CI-003'));
  assert.ok(ids.includes('CI-005'));
});

test('generateLaunchKit produces A-grade Dockerfile and CI workflow', () => {
  const kit = generateLaunchKit({ runtime: 'node', name: 'demo-api', port: 8080 });
  const res = auditBundle({
    dockerfile: kit.files.Dockerfile,
    workflowYaml: kit.files['.github/workflows/ci.yml'],
  });
  assert.equal(res.grade, 'A');
  assert.equal(res.shipReady, true);
});

test('Cloudflare Worker routes: /health, /openapi.json, /api/audit/bundle, SSRF guard', async () => {
  const h = await worker.fetch(new Request('https://worker.test/health'));
  assert.equal(h.status, 200);
  const hJson = await h.json();
  assert.equal(hJson.status, 'ok');
  assert.equal(hJson.service, 'launchcheck');

  const oa = await worker.fetch(new Request('https://worker.test/openapi.json'));
  assert.equal(oa.status, 200);
  assert.equal((await oa.json()).openapi, '3.1.0');

  const b = await worker.fetch(new Request('https://worker.test/api/audit/bundle', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ dockerfile: 'FROM node:22-alpine\nUSER node\nHEALTHCHECK CMD true\n' }),
  }));
  assert.equal(b.status, 200);
  assert.equal((await b.json()).grade, 'A');

  const ssrf = await worker.fetch(new Request('https://worker.test/api/audit/url', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: 'http://169.254.169.254/latest/meta-data' }),
  }));
  assert.equal(ssrf.status, 400);

  const badRepo = await worker.fetch(new Request('https://worker.test/api/audit/github-repo', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ repo: '../../etc/passwd' }),
  }));
  assert.equal(badRepo.status, 400);
});
