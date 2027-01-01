# agent-ship-guard

**Catch leaked API keys, fake `catch {}` mocks, and AI-slop copy before Claude Code, Cursor, or Antigravity pushes them to `main` (runs in <50ms, 0 dependencies, $0 token cost).**

[![CI](https://github.com/Richard-Ewing/agent-ship-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Richard-Ewing/agent-ship-guard/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/agent-ship-guard.svg)](https://www.npmjs.com/package/agent-ship-guard)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](https://github.com/Richard-Ewing/agent-ship-guard/blob/main/LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0-0f172a.svg)](https://github.com/Richard-Ewing/agent-ship-guard/blob/main/package.json)
[![Node.js](https://img.shields.io/badge/Node.js-20%2B-2563eb.svg)](https://nodejs.org)

<p align="center">
  <img src="https://raw.githubusercontent.com/Richard-Ewing/agent-ship-guard/main/docs/demo.webp" alt="agent-ship-guard catching hardcoded Stripe keys, fake catch fallbacks, and AI slop in 1.4ms" width="100%" />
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
npx agent-ship-guard --demo

# Audit your own repository right now
npx agent-ship-guard check .

# Strict mode (fail exit code 1 on warnings too)
npx agent-ship-guard check . --strict

# Machine-readable JSON output (for CI annotations)
npx agent-ship-guard check . --json

# SARIF 2.1.0 output (for GitHub Code Scanning Security tab)
npx agent-ship-guard check . --sarif
```

Add a `.shipguardignore` file in your repo root (`.gitignore` glob syntax) to exclude intentional test fixtures or generated paths.

---

## Wire Into Claude Code, Cursor, Antigravity, or Git Pre-Commit

Print ready-to-paste hook configs:

```bash
npx agent-ship-guard --init-hooks
```

Example `.git/hooks/pre-commit`:

```bash
#!/bin/sh
npx --yes agent-ship-guard check . --strict || exit 1
```

Example Claude Code / Antigravity `hooks.json` Stop Hook:

```json
{
  "hooks": {
    "Stop": [
      { "command": "npx --yes agent-ship-guard check ." }
    ]
  }
}
```

---

## Programmatic API (ESM)

```js
import { auditText, scanDirectory } from 'agent-ship-guard';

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

Coding agents can read [`llms.txt`](https://github.com/Richard-Ewing/agent-ship-guard/blob/main/llms.txt) directly for exact commands, rule IDs, and API exports.

Built by [Richard Ewing](https://github.com/Richard-Ewing) (extracted from the deterministic QA gates running across [richardewing.io](https://richardewing.io), [exogram.ai](https://exogram.ai), and [careerwin.ai](https://careerwin.ai)). MIT licensed.
