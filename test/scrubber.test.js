const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const { scrubTrace } = require('../src/scrubber');
const sample = require('../samples/support-agent-refund-failure.json');
const voice = require('../samples/voice-agent-call-transcript.json');

const tokenKey = crypto.randomBytes(32);
const KNOWN_SECRETS = [
  'maria.gonzalez@example.com', '4111 1111 1111 1111', '4111-1111-1111-1111', '(415) 555-0132', '415-555-0132',
  '123-45-6789', '1988-03-14', 'sk_live_FAKEdemoKey00000000x', 'xoxb-2048-9931-Zq8rT2vB7nKp',
  'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzdXBwb3J0LWFnZW50In0.dGhpc2lzbm90YXJlYWxzaWduYXR1cmU', 'Maria Gonzalez',
];

test('removes every known secret from the sample trace', () => {
  const out = JSON.stringify(scrubTrace(sample, { tokenKey }).scrubbed);
  for (const s of KNOWN_SECRETS) assert.ok(!out.includes(s), `leaked: ${s}`);
});

test('removes secrets from the voice-agent transcript', () => {
  const out = JSON.stringify(scrubTrace(voice, { tokenKey }).scrubbed);
  for (const s of ['650-555-0199', '1979-03-02', 'jpatel79@example.org', 'W123456789', '5555 5555 5555 4444', '5555555555554444', 'AKIAIOSFODNN7EXAMPLE']) {
    assert.ok(!out.includes(s), `leaked: ${s}`);
  }
});

test('repeated values get the same token, even across formats and traces', () => {
  const a = scrubTrace(sample, { tokenKey }).scrubbed;
  const b = scrubTrace(sample, { tokenKey }).scrubbed;
  assert.deepStrictEqual(a, b, 'deterministic across runs');
  const emailTok = a.events[2].args.email;
  assert.match(a.events[0].content, new RegExp(emailTok));
  assert.match(a.events[7].args.text, new RegExp(emailTok));
  const cards = JSON.stringify(a).match(/CREDIT_CARD_[0-9a-f]{10}/g);
  assert.strictEqual(new Set(cards).size, 1, 'spaced and dashed card number map to one token');
});

test('different keys produce different tokens (no cross-tenant linkability)', () => {
  const a = scrubTrace(sample, { tokenKey }).scrubbed.events[2].args.email;
  const b = scrubTrace(sample, { tokenKey: crypto.randomBytes(32) }).scrubbed.events[2].args.email;
  assert.notStrictEqual(a, b);
});

test('output is valid JSON and debugging structure is preserved', () => {
  const { scrubbed, report } = scrubTrace(sample, { tokenKey });
  assert.doesNotThrow(() => JSON.parse(JSON.stringify(scrubbed)));
  assert.ok(Object.values(report.preserved).every(Boolean), JSON.stringify(report.preserved));
  assert.deepStrictEqual(Object.keys(scrubbed.events[3].result), Object.keys(sample.events[3].result), 'keys untouched');
  assert.strictEqual(scrubbed.events.length, sample.events.length);
});

test('non-sensitive debugging info survives untouched', () => {
  const { scrubbed } = scrubTrace(sample, { tokenKey });
  const out = JSON.stringify(scrubbed);
  for (const v of ['cus_8842', 'ch_3PQ91', 'CARD_DECLINED_REFUND_WINDOW', 'payments.refund', 'crm.lookup_customer', '#support-escalations', 'payments/client.js:88:11', '2026-12-04T19:02:14.881Z']) {
    assert.ok(out.includes(v), `lost debug value: ${v}`);
  }
  assert.strictEqual(scrubbed.events[4].args.amount_usd, 49);
  assert.strictEqual(scrubbed.events[1].latency_ms, 1284);
});

test('scrubbing is idempotent', () => {
  const once = scrubTrace(sample, { tokenKey }).scrubbed;
  const twice = scrubTrace(once, { tokenKey }).scrubbed;
  assert.deepStrictEqual(twice, once);
});

test('non-Luhn digit runs are not treated as cards', () => {
  const { scrubbed } = scrubTrace({ events: [{ type: 'x', note: 'order 1234 5678 9012 3456 batch' }] }, { tokenKey });
  assert.match(scrubbed.events[0].note, /1234 5678 9012 3456/);
});
