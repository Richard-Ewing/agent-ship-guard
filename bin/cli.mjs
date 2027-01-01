#!/usr/bin/env node
import fs from 'node:fs';
import { auditText, scanDirectory, toSarif } from '../src/scanner.mjs';

const pkgVersion = JSON.parse(
  fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')
).version;

const args = process.argv.slice(2);

function printDemo() {
  const syntheticStripeFixture = ['sk', 'live', '4f8b9c2d1e0a7b6c5d4e3f2a1b'].join('_');
  const sampleRoute = `
export async function POST(req) {
  const apiKey = "${syntheticStripeFixture}";
  try {
    return await callBilling(apiKey);
  } catch (err) {
    // Agent silently faked a 200 score instead of returning an error
    return Response.json({ score: 94, mock: true });
  }
}
`;
  const sampleCopy =
    'Let us delve into this game-changer \u2014 unlock the power of our revolutionary tapestry.';

  const start = performance.now();
  const routeFindings = auditText(sampleRoute, 'app/api/audit/route.ts');
  const copyFindings = auditText(sampleCopy, 'README.md');
  const elapsed = (performance.now() - start).toFixed(2);

  console.log('========================================================================');
  console.log(` AGENT-SHIP-GUARD v${pkgVersion} - BEFORE vs AFTER CODING AGENT COMMIT CHECK`);
  console.log('========================================================================\n');
  console.log('BEFORE (Unchecked AI Agent Diff):');
  console.log('  git commit -> passes syntax check -> ships silently to main:\n');
  console.log('  [X] Live Stripe key hardcoded in app/api/audit/route.ts');
  console.log('  [X] Silent mock fallback returned inside catch() block');
  console.log('  [X] Obvious AI-slop copy and em-dash fingerprints in README.md\n');

  console.log(`AFTER (agent-ship-guard caught ${routeFindings.length + copyFindings.length} issues in ${elapsed}ms, $0.00 tokens):`);
  for (const f of [...routeFindings, ...copyFindings]) {
    console.log(`  [${f.severity}] ${f.file}:${f.line} (${f.ruleId}) -> ${f.message}`);
  }
  console.log('\nExit code: 1 (Commit blocked before secrets or fake fallbacks leave your laptop)');
  console.log('========================================================================');
}

function printHooks() {
  console.log('# 1. Git pre-commit hook (.git/hooks/pre-commit):');
  console.log('npx --yes agent-ship-guard check . --strict || exit 1\n');
  console.log('# 2. Claude Code / Antigravity Stop Hook (hooks.json):');
  console.log(
    JSON.stringify(
      {
        hooks: {
          Stop: [{ command: 'npx --yes agent-ship-guard check .' }],
        },
      },
      null,
      2
    )
  );
}

function printHelp() {
  console.log(`agent-ship-guard v${pkgVersion}

Catch leaked API keys, silent catch-block mocks, and AI-slop copy before commit.

Usage:
  agent-ship-guard [check] [path] [options]

Options:
  --strict        Exit 1 on warnings as well as blockers
  --json          Output machine-readable JSON report
  --sarif         Output SARIF 2.1.0 JSON for GitHub Code Scanning
  --demo          Run built-in Before vs After demo (0 API keys)
  --init-hooks    Print Git pre-commit and agent Stop Hook configs
  -v, --version   Print version
  -h, --help      Show this help message`);
}

if (args.includes('--version') || args.includes('-v')) {
  console.log(pkgVersion);
  process.exit(0);
}

if (args.includes('--help') || args.includes('-h')) {
  printHelp();
  process.exit(0);
}

if (args.includes('--demo')) {
  printDemo();
  process.exit(0);
}

if (args.includes('--init-hooks')) {
  printHooks();
  process.exit(0);
}

const strict = args.includes('--strict');
const json = args.includes('--json');
const sarif = args.includes('--sarif');
const targetArg = args.find(a => !a.startsWith('-') && a !== 'check') || '.';

let report;
try {
  report = scanDirectory(targetArg, { strict });
} catch (err) {
  console.error(`agent-ship-guard error: ${err.message}`);
  process.exit(1);
}

if (sarif) {
  console.log(JSON.stringify(toSarif(report, pkgVersion), null, 2));
} else if (json) {
  console.log(JSON.stringify(report, null, 2));
} else {
  console.log(
    `agent-ship-guard scanned ${report.scannedFiles} files in ${report.durationMs}ms ` +
      `(blockers: ${report.blockers.length}, warnings: ${report.warnings.length})`
  );
  for (const f of report.findings) {
    console.log(`  [${f.severity}] ${f.file}:${f.line} (${f.ruleId}) -> ${f.message}`);
  }
}

process.exit(report.passed ? 0 : 1);
