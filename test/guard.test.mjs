import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { auditText, isIgnored, loadIgnorePatterns, scanDirectory, toSarif } from '../src/scanner.mjs';

test('blocks hardcoded Stripe and Anthropic live keys', () => {
  const stripeFixture = ['sk', 'live', '4f8b9c2d1e0a7b6c5d4e3f2a1b'].join('_');
  const anthropicFixture = ['sk', 'ant', 'api03-abcdef1234567890abcdef123456'].join('-');
  const code = [
    `const s = "${stripeFixture}";`,
    `const a = "${anthropicFixture}";`,
  ].join('\n');
  const findings = auditText(code, 'app/api/pay/route.ts');
  const ids = findings.map(f => f.ruleId);
  assert.ok(ids.includes('SEC_STRIPE_LIVE'));
  assert.ok(ids.includes('SEC_ANTHROPIC_KEY'));
});

test('blocks Cloudflare API tokens and ignores 40-char hex digests', () => {
  const cfFixture = ['A1b2C3d4E5f6G7h8', 'I9j0K1l2M3n4O5p6Q7r8S9t0'].join('');
  const shaFixture = 'a'.repeat(40);
  const code = [
    `const CLOUDFLARE_API_TOKEN = "${cfFixture}";`,
    `const sha = "${shaFixture}";`,
  ].join('\n');
  const findings = auditText(code, 'src/deploy.mjs');
  const ids = findings.map(f => f.ruleId);
  assert.ok(ids.includes('SEC_CLOUDFLARE_TOKEN'));
  assert.equal(ids.filter(id => id === 'SEC_CLOUDFLARE_TOKEN').length, 1);
  assert.equal(findings.filter(f => f.line === 2).length, 0);
});

test('does not flag a 40-char identifier without a Cloudflare context cue', () => {
  const identifierFixture = ['Ab1'.repeat(13), 'X'].join('');
  const code = `const buildArtifactName = "${identifierFixture}";`;
  const findings = auditText(code, 'src/build.mjs');
  assert.equal(findings.filter(f => f.ruleId === 'SEC_CLOUDFLARE_TOKEN').length, 0);
});

test('blocks Supabase service-role JWTs but not authenticated-role JWTs', () => {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const serviceRole = Buffer.from(JSON.stringify({ role: 'service_role', iss: 'supabase' })).toString('base64url');
  const authenticated = Buffer.from(JSON.stringify({ role: 'authenticated', iss: 'supabase' })).toString('base64url');
  const sig = 'x'.repeat(43);
  const serviceJwt = `${header}.${serviceRole}.${sig}`;
  const anonJwt = `${header}.${authenticated}.${sig}`;
  const code = [
    `const service = "${serviceJwt}";`,
    `const anon = "${anonJwt}";`,
  ].join('\n');
  const findings = auditText(code, 'src/supabase.mjs');
  const ids = findings.map(f => f.ruleId);
  assert.ok(ids.includes('SEC_SUPABASE_SERVICE_ROLE'));
  assert.equal(ids.filter(id => id === 'SEC_SUPABASE_SERVICE_ROLE').length, 1);
  assert.equal(findings.filter(f => f.line === 2).length, 0);
});

test('blocks silent fake fallback returned inside production catch block', () => {
  const code = `
export async function GET() {
  try {
    return await fetchScore();
  } catch (err) {
    return Response.json({ score: 88, mock: true });
  }
}`;
  const findings = auditText(code, 'app/api/score/route.ts');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, 'BLOCK');
  assert.equal(findings[0].ruleId, 'MOCK_CATCH_RETURN');
});

test('flags AI-slop filler words and unicode em-dashes in public markdown', () => {
  const md = 'Let us delve into this game-changer \u2014 unlock the power today.';
  const findings = auditText(md, 'README.md');
  const ids = findings.map(f => f.ruleId);
  assert.ok(ids.includes('SLOP_PHRASE'));
  assert.ok(ids.includes('UNICODE_DASH'));
});

test('passes clean fail-closed production route with zero findings', () => {
  const cleanCode = `
export async function GET() {
  try {
    const data = await fetchLiveMetrics();
    return Response.json(data);
  } catch (err) {
    return Response.json({ error: 'Upstream unavailable' }, { status: 503 });
  }
}`;
  const findings = auditText(cleanCode, 'app/api/metrics/route.ts');
  assert.equal(findings.length, 0);
});

test('toSarif emits valid SARIF 2.1.0 with mapped levels and deduplicated rules', () => {
  const stripeFixture = ['sk', 'live', '4f8b9c2d1e0a7b6c5d4e3f2a1b'].join('_');
  const code = `const a = "${stripeFixture}";\nconst b = "${stripeFixture}";`;
  const findings = [
    ...auditText(code, 'src\\pay.ts'),
    ...auditText('Let us delve into this.', 'README.md'),
  ];
  const sarif = toSarif({ findings }, '1.0.0');

  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.$schema, 'https://json.schemastore.org/sarif-2.1.0.json');
  assert.equal(sarif.runs.length, 1);
  assert.equal(sarif.runs[0].tool.driver.name, 'agent-ship-guard');
  assert.equal(sarif.runs[0].tool.driver.version, '1.0.0');
  assert.equal(sarif.runs[0].tool.driver.rules.length, 2);
  assert.equal(sarif.runs[0].results.length, 3);
  assert.equal(sarif.runs[0].results[0].level, 'error');
  assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, 'src/pay.ts');
  assert.equal(sarif.runs[0].results[2].level, 'warning');
});

test('CLI --sarif outputs valid SARIF 2.1.0 JSON and exits 1 on blockers', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipguard-sarif-'));
  try {
    const cli = path.resolve('bin/cli.mjs');
    const stripeFixture = ['sk', 'live', '4f8b9c2d1e0a7b6c5d4e3f2a1b'].join('_');
    fs.writeFileSync(path.join(dir, 'index.js'), `const k = "${stripeFixture}";\n`);

    const blocked = spawnSync(process.execPath, [cli, dir, '--sarif'], { encoding: 'utf8' });
    assert.equal(blocked.status, 1);
    const parsedBlocked = JSON.parse(blocked.stdout);
    assert.equal(parsedBlocked.version, '2.1.0');
    assert.equal(parsedBlocked.runs[0].results.length, 1);
    assert.equal(parsedBlocked.runs[0].results[0].ruleId, 'SEC_STRIPE_LIVE');

    fs.writeFileSync(path.join(dir, 'index.js'), 'export const ok = true;\n');
    const cleanOut = execFileSync(process.execPath, [cli, dir, '--sarif'], { encoding: 'utf8' });
    const parsedClean = JSON.parse(cleanOut);
    assert.equal(parsedClean.version, '2.1.0');
    assert.equal(parsedClean.runs[0].results.length, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('scanDirectory respects .shipguardignore directories (with or without trailing slash), globs, and comments', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipguard-ignore-'));
  try {
    const stripeFixture = ['sk', 'live', '4f8b9c2d1e0a7b6c5d4e3f2a1b'].join('_');
    fs.mkdirSync(path.join(dir, 'fixtures'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'bare_fixtures'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, '.shipguardignore'),
      ['# Intentional test fixtures', '', 'fixtures/', 'bare_fixtures', '*.snap.js', 'src/ignored.ts'].join('\n')
    );
    fs.writeFileSync(path.join(dir, 'fixtures', 'sample.ts'), `const k = "${stripeFixture}";\n`);
    fs.writeFileSync(path.join(dir, 'bare_fixtures', 'sample.ts'), `const k = "${stripeFixture}";\n`);
    fs.writeFileSync(path.join(dir, 'src', 'demo.snap.js'), `const k = "${stripeFixture}";\n`);
    fs.writeFileSync(path.join(dir, 'src', 'ignored.ts'), `const k = "${stripeFixture}";\n`);
    fs.writeFileSync(path.join(dir, 'src', 'real.ts'), `const k = "${stripeFixture}";\n`);

    const report = scanDirectory(dir);
    assert.equal(report.scannedFiles, 1);
    assert.equal(report.findings.length, 1);
    assert.equal(report.findings[0].file, 'src/real.ts');
    assert.equal(scanDirectory(dir, { ignore: false }).findings.length, 5);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('.shipguardignore matcher resists catastrophic backtracking on repeated **/ patterns', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipguard-redos-'));
  try {
    fs.writeFileSync(path.join(dir, '.shipguardignore'), '**/**/**/**/**/**/**/**/target.ts\n');
    const matchers = loadIgnorePatterns(dir);
    const longPath = `${'a/'.repeat(60)}miss.ts`;
    const start = performance.now();
    assert.equal(isIgnored(longPath, matchers, false), false);
    assert.equal(isIgnored('x/y/z/target.ts', matchers, false), true);
    assert.ok(performance.now() - start < 50);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI supports --version and --help without scanning current directory', () => {
  const cli = path.resolve('bin/cli.mjs');
  const pkg = JSON.parse(fs.readFileSync(path.resolve('package.json'), 'utf8'));

  const ver = spawnSync(process.execPath, [cli, '--version'], { encoding: 'utf8' });
  assert.equal(ver.status, 0);
  assert.equal(ver.stdout.trim(), pkg.version);

  const help = spawnSync(process.execPath, [cli, '--help'], { encoding: 'utf8' });
  assert.equal(help.status, 0);
  assert.ok(help.stdout.includes('--sarif'));
  assert.ok(help.stdout.includes('--strict'));
});

test('scanDirectory and CLI fail closed on nonexistent path and support single file targets', () => {
  const cli = path.resolve('bin/cli.mjs');
  const missing = path.join(os.tmpdir(), `shipguard-does-not-exist-${Date.now()}`);

  assert.throws(() => scanDirectory(missing), /Target path does not exist/);

  const proc = spawnSync(process.execPath, [cli, 'check', missing], { encoding: 'utf8' });
  assert.equal(proc.status, 1);
  assert.ok(proc.stderr.includes('Target path does not exist'));

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipguard-single-'));
  try {
    const stripeFixture = ['sk', 'live', '4f8b9c2d1e0a7b6c5d4e3f2a1b'].join('_');
    const filePath = path.join(dir, 'pay.ts');
    fs.writeFileSync(filePath, `const k = "${stripeFixture}";\n`);
    const singleReport = scanDirectory(filePath);
    assert.equal(singleReport.scannedFiles, 1);
    assert.equal(singleReport.blockers.length, 1);
    assert.equal(singleReport.passed, false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
