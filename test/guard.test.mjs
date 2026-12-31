import test from 'node:test';
import assert from 'node:assert/strict';
import { auditText } from '../src/scanner.mjs';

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
