# agent-ship-guard

**Catch leaked API keys, fake `catch {}` mocks, and AI-slop copy before Claude Code, Cursor, or Antigravity pushes them to `main` (runs in <50ms, 0 dependencies, $0 token cost).**

[![CI](https://github.com/Richard-Ewing/agent-ship-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Richard-Ewing/agent-ship-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](./LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0-0f172a.svg)](./package.json)
[![Node.js](https://img.shields.io/badge/Node.js-20%2B-2563eb.svg)](https://nodejs.org)

<p align="center">
  <img src="./docs/demo.webp" alt="agent-ship-guard catching hardcoded Stripe keys, fake catch fallbacks, and AI slop in 1.4ms" width="100%" />
</p>

## Why This Exists

Coding agents pass linters and unit tests while quietly shipping three expensive bugs:

1. **Hardcoded live secrets** (`sk_live_...`, `sk-ant-...`, `AIza...`, `ghp_...`, `AKIA...`, private PEM blocks) left in a route or test script.
2. **Silent fake fallbacks inside `catch {}` blocks** where the agent returns `{ score: 94, mock: true }` on HTTP 200 instead of failing honestly when an API breaks.
3. **Obvious AI-slop fingerprints** (`delve`, `game-changer`, `tapestry`, stray unicode em-dashes) pasted straight into READMEs and landing pages.

Asking another LLM to review the diff adds latency, burns tokens, and still misses patterns probabilistically. `agent-ship-guard` runs deterministic local checks in milliseconds before a commit leaves your laptop.

---

## Try It in 10 Seconds (Zero Signup, Zero API Keys)

```bash
# Run the built-in Before vs. After demo
git clone https://github.com/Richard-Ewing/agent-ship-guard.git
cd agent-ship-guard
npm run demo

# Audit your own repository right now
node ./bin/cli.mjs check /path/to/your-repo

# Strict mode (fail exit code 1 on warnings too)
node ./bin/cli.mjs check /path/to/your-repo --strict

# Machine-readable JSON output (for CI annotations / SARIF pipelines)
node ./bin/cli.mjs check /path/to/your-repo --json
```

---

## Wire Into Claude Code, Cursor, Antigravity, or Git Pre-Commit

Print ready-to-paste hook configs:

```bash
node ./bin/cli.mjs --init-hooks
```

Example `.git/hooks/pre-commit`:

```bash
#!/bin/sh
node /path/to/agent-ship-guard/bin/cli.mjs check . --strict || exit 1
```

Example Claude Code / Antigravity `hooks.json` Stop Hook:

```json
{
  "hooks": {
    "Stop": [
      { "command": "node /path/to/agent-ship-guard/bin/cli.mjs check ." }
    ]
  }
}
```

---

## Programmatic API (ESM)

```js
import { auditText, scanDirectory } from './src/scanner.mjs';

const report = scanDirectory('.', { strict: true });
if (!report.passed) {
  console.error(report.findings);
  process.exit(1);
}
```

## Rules Enforced

| Rule ID | Severity | What It Catches |
| :--- | :--- | :--- |
| `SEC_STRIPE_LIVE` | `BLOCK` | Hardcoded Stripe live secret keys (`sk_live_*`) |
| `SEC_ANTHROPIC_KEY` | `BLOCK` | Hardcoded Anthropic API keys (`sk-ant-*`) |
| `SEC_OPENAI_KEY` | `BLOCK` | Hardcoded OpenAI API keys (`sk-*` / `sk-proj-*`) |
| `SEC_GOOGLE_API` | `BLOCK` | Hardcoded Google / Gemini API keys (`AIza*`) |
| `SEC_GITHUB_PAT` | `BLOCK` | Hardcoded GitHub tokens (`ghp_*`, `gho_*`, `ghu_*`, `ghs_*`) |
| `SEC_AWS_KEY` | `BLOCK` | Hardcoded AWS access keys (`AKIA*`) |
| `SEC_CLOUDFLARE_TOKEN` | `BLOCK` | Cloudflare API tokens (40-character `[A-Za-z0-9_-]` tokens, hex digests excluded) |
| `SEC_SUPABASE_SERVICE_ROLE` | `BLOCK` | Supabase service-role JWTs (`"role":"service_role"` payloads) |
| `SEC_PRIVATE_KEY` | `BLOCK` | PEM private key blocks |
| `MOCK_CATCH_RETURN` | `BLOCK` | Fake/mock/placeholder fallback returned inside production `catch {}` blocks |
| `SLOP_PHRASE` | `WARN` | Synthetic AI filler phrases in docs and UI copy |
| `UNICODE_DASH` | `WARN` | Stray `U+2013` and `U+2014` dashes in markdown/HTML copy |

---

## Agent-Readable Spec

Coding agents can read [`llms.txt`](./llms.txt) directly for exact commands, rule IDs, and API exports.

Built by [Richard Ewing](https://github.com/Richard-Ewing) (extracted from the deterministic QA gates running across [richardewing.io](https://richardewing.io), [exogram.ai](https://exogram.ai), and [careerwin.ai](https://careerwin.ai)). MIT licensed.
