# launchcheck

Open-Internet Production-Readiness & Public Distribution Auditor (Zero-Dependency Node.js 22 CLI + Cloudflare Worker API + Interactive GitHub Pages UI).

- **Live Web UI:** https://themoonlightlabs.github.io/launchcheck/
- **Live Worker API:** https://an-zane-launchcheck.moonlightlabs.workers.dev
- **OpenAPI 3.1 Spec:** https://an-zane-launchcheck.moonlightlabs.workers.dev/openapi.json

## Quickstart

```bash
git clone https://github.com/TheMoonlightLabs/launchcheck.git
cd launchcheck
npm test
node bin/launchcheck.mjs --dir .
```

## Live API Example

```bash
curl -sS https://an-zane-launchcheck.moonlightlabs.workers.dev/health
curl -sS -X POST https://an-zane-launchcheck.moonlightlabs.workers.dev/api/audit/url \
  -H "Content-Type: application/json" \
  -d '{"url":"https://an-zane-launchcheck.moonlightlabs.workers.dev/health"}'
```

## License

MIT
