#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { auditBundle, generateLaunchKit } from '../src/auditor.mjs';

const args = process.argv.slice(2);
const flag = (name, def = null) => {
  const idx = args.indexOf(name);
  if (idx === -1) return def;
  return args[idx + 1] ?? true;
};

if (args.includes('--help') || args.includes('-h')) {
  console.log(`launchcheck — Open-Internet Production-Readiness Auditor

Usage:
  launchcheck [--dir <path>] [--json | --markdown]
  launchcheck --init-kit <node|python|worker> [--name <slug>]
`);
  process.exit(0);
}

const initKit = flag('--init-kit');
if (initKit) {
  const kit = generateLaunchKit({ runtime: String(initKit), name: String(flag('--name', 'my-service')) });
  if (args.includes('--json')) {
    console.log(JSON.stringify(kit, null, 2));
  } else {
    for (const [file, content] of Object.entries(kit.files)) {
      console.log(`=== ${file} ===\n${content}`);
    }
  }
  process.exit(0);
}

const dir = path.resolve(String(flag('--dir', '.')));
const readIfExists = (rel) => {
  const full = path.join(dir, rel);
  return fs.existsSync(full) ? fs.readFileSync(full, 'utf8') : undefined;
};

let workflowYaml;
const wfDir = path.join(dir, '.github', 'workflows');
if (fs.existsSync(wfDir)) {
  const wfFiles = fs.readdirSync(wfDir).filter((f) => f.endsWith('.yml') || f.endsWith('.yaml'));
  if (wfFiles.length > 0) {
    workflowYaml = wfFiles.map((f) => fs.readFileSync(path.join(wfDir, f), 'utf8')).join('\n---\n');
  }
}

const result = auditBundle({
  packageJson: readIfExists('package.json'),
  pyprojectToml: readIfExists('pyproject.toml'),
  dockerfile: readIfExists('Dockerfile'),
  workflowYaml,
  readme: readIfExists('README.md'),
});

if (args.includes('--json')) {
  console.log(JSON.stringify(result, null, 2));
} else if (args.includes('--markdown')) {
  console.log(`# launchcheck Report — Grade ${result.grade} (${result.score}/100)\n`);
  console.log(`- **Ship Ready:** ${result.shipReady ? 'YES' : 'NO'}`);
  console.log(`- **Audited:** ${result.audited.join(', ')}\n`);
  for (const f of result.findings) {
    console.log(`- **[${f.severity.toUpperCase()}] ${f.id}**: ${f.message} — _Fix:_ ${f.fix}`);
  }
} else {
  console.log(`launchcheck | Grade: ${result.grade} (${result.score}/100) | Ship-Ready: ${result.shipReady ? 'YES' : 'NO'}`);
  console.log(`Audited: ${result.audited.join(', ') || 'none'}`);
  console.log(`Counts: critical=${result.counts.critical} high=${result.counts.high} medium=${result.counts.medium} low=${result.counts.low}`);
  for (const f of result.findings) {
    console.log(`  [${f.severity.toUpperCase()}] ${f.id} (${f.category}): ${f.message}`);
    console.log(`     -> ${f.fix}`);
  }
}
process.exit(result.shipReady ? 0 : 1);
