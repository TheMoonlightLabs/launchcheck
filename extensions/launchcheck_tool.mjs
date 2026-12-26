// Pi Extension: launchcheck_audit_dir
// Adds a first-class tool to audit any local repo directory for open-internet shipping readiness.
import fs from 'node:fs';
import path from 'node:path';
import { auditBundle } from '/workspace/launchcheck/src/auditor.mjs';

export default function (pi) {
  pi.registerTool({
    name: 'launchcheck_audit_dir',
    label: 'Launchcheck Dir Audit',
    description: 'Audit a local repository directory for open-internet production readiness (package.json, pyproject.toml, Dockerfile, CI workflows, README.md).',
    parameters: {
      type: 'object',
      properties: {
        dir: { type: 'string', description: 'Absolute or workspace-relative path to repo directory' },
      },
      required: ['dir'],
    },
    async execute(_toolCallId, params) {
      const target = path.resolve(params.dir);
      const readIf = (rel) => {
        const full = path.join(target, rel);
        return fs.existsSync(full) ? fs.readFileSync(full, 'utf8') : undefined;
      };
      let workflowYaml;
      const wfDir = path.join(target, '.github', 'workflows');
      if (fs.existsSync(wfDir)) {
        const files = fs.readdirSync(wfDir).filter((f) => f.endsWith('.yml') || f.endsWith('.yaml'));
        if (files.length) workflowYaml = files.map((f) => fs.readFileSync(path.join(wfDir, f), 'utf8')).join('\n---\n');
      }
      const report = auditBundle({
        packageJson: readIf('package.json'),
        pyprojectToml: readIf('pyproject.toml'),
        dockerfile: readIf('Dockerfile'),
        workflowYaml,
        readme: readIf('README.md'),
      });
      return {
        content: [{ type: 'text', text: JSON.stringify({ dir: target, ...report }, null, 2) }],
        details: report,
      };
    },
  });
}
