# Contributing to agent-ship-guard

Pull requests that catch real coding-agent failure modes with zero external dependencies and passing `node --test` coverage are welcome.

1. Keep `package.json` at **0 runtime dependencies** (`node:fs`, `node:path`, `node:test`).
2. Add a positive and negative unit test in `test/guard.test.mjs` for every new detector rule.
3. Run `npm test && npm run demo` before opening a PR.
