const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { BasicTracerProvider, SimpleSpanProcessor, InMemorySpanExporter } = require('@opentelemetry/sdk-trace-base');
const { ScrubbingSpanProcessor } = require('../src/otel');
const { makeTokenizer } = require('../src/scrubber');
const { createApp } = require('../src/app');
const { runSupportAgent, SECRETS } = require('../examples/otel-agent');

const UNKNOWN = 'q7Lz2mX8vR1tB6nW4yC0pH5sJ9uA3kF';
const dumpSpans = (spans) => JSON.stringify(spans.map((s) => ({ a: s.attributes, e: s.events, st: s.status })));
const leaked = (dump) => Object.entries(SECRETS).filter(([, v]) => dump.includes(v)).map(([k]) => k);

// One provider, two pipelines fed the SAME span objects: raw and scrubbed. Lets us compare structure exactly.
function tee({ tokenKey = crypto.randomBytes(32), vault, opts } = {}) {
  const raw = new InMemorySpanExporter();
  const clean = new InMemorySpanExporter();
  const drops = [];
  const scrubbing = new ScrubbingSpanProcessor(new SimpleSpanProcessor(clean), { tokenKey, vault, onDrop: (d) => drops.push(d) });
  const provider = new BasicTracerProvider({ spanProcessors: [new SimpleSpanProcessor(raw), scrubbing] });
  runSupportAgent(provider.getTracer('test'), opts);
  return { raw: raw.getFinishedSpans(), clean: clean.getFinishedSpans(), drops, scrubbing, tokenKey };
}

test('baseline: without the processor, every synthetic secret reaches the exporter', () => {
  const { raw } = tee();
  assert.deepStrictEqual(leaked(dumpSpans(raw)).sort(), Object.keys(SECRETS).sort());
});

test('with the processor, no synthetic secret reaches the exporter', () => {
  const { clean, drops } = tee();
  assert.strictEqual(clean.length, 3);
  assert.strictEqual(drops.length, 0);
  assert.deepStrictEqual(leaked(dumpSpans(clean)), []);
});

test('tokens match the main scrubber (same key → same token)', () => {
  const { clean, tokenKey } = tee();
  const tok = makeTokenizer(tokenKey);
  const lookup = clean.find((s) => s.name === 'crm.lookup_customer');
  assert.strictEqual(lookup.attributes['tool.args.email'], tok('EMAIL', SECRETS.email));
  assert.strictEqual(lookup.attributes['tool.result.ssn'], tok('SECRET', SECRETS.ssn));
  const refund = clean.find((s) => s.name === 'payments.refund');
  assert.match(refund.events[0].attributes['exception.message'], new RegExp(tok('CREDIT_CARD', '4111111111111111')));
});

test('structure is preserved: ids, parents, names, kind, timing, status codes, event order, non-sensitive attributes', () => {
  const { raw, clean } = tee();
  assert.strictEqual(clean.length, raw.length);
  for (let i = 0; i < raw.length; i++) {
    const r = raw[i], c = clean[i];
    assert.strictEqual(c.name, r.name);
    assert.strictEqual(c.kind, r.kind);
    assert.deepStrictEqual(c.spanContext(), r.spanContext());
    assert.strictEqual(c.parentSpanContext?.spanId, r.parentSpanContext?.spanId);
    assert.deepStrictEqual(c.startTime, r.startTime);
    assert.deepStrictEqual(c.endTime, r.endTime);
    assert.strictEqual(c.status.code, r.status.code);
    assert.deepStrictEqual(c.events.map((e) => [e.name, e.time]), r.events.map((e) => [e.name, e.time]));
    assert.deepStrictEqual(Object.keys(c.attributes), Object.keys(r.attributes));
    assert.strictEqual(c.resource, r.resource);
  }
  const refund = clean.find((s) => s.name === 'payments.refund');
  assert.strictEqual(refund.attributes['tool.name'], 'payments.refund');
  assert.strictEqual(refund.attributes['tool.args.charge_id'], 'ch_3PQ91');
  assert.strictEqual(refund.attributes['tool.args.amount_usd'], 49);
  assert.strictEqual(refund.events[0].attributes['exception.type'], 'CARD_DECLINED_REFUND_WINDOW');
  assert.match(refund.status.message, /^CARD_DECLINED_REFUND_WINDOW for EMAIL_[0-9a-f]{10}$/);
  const root = clean.find((s) => s.name === 'agent.run');
  assert.strictEqual(root.attributes['agent.name'], 'acme-support-agent', 'tool/agent names are not treated as person names');
  // parent links really point at agent.run
  for (const child of clean.filter((s) => s.name !== 'agent.run')) assert.strictEqual(child.parentSpanContext.spanId, root.spanContext().spanId);
});

test('the original span is not mutated, and the sanitized view is read-only', () => {
  const { raw, clean } = tee();
  assert.ok(dumpSpans(raw).includes(SECRETS.ssn), 'raw pipeline still sees the original values');
  const c = clean[0];
  assert.throws(() => { 'use strict'; c.attributes['tool.name'] = 'x'; });
  assert.throws(() => { 'use strict'; c.events.push({}); });
});

test('fail closed: a span with an unresolved flag is dropped, others still flow, and the drop report has no values', () => {
  const { clean, drops } = tee({ opts: { withUnknownCredential: true } });
  assert.deepStrictEqual(clean.map((s) => s.name).sort(), ['agent.run', 'crm.lookup_customer']);
  assert.strictEqual(drops.length, 1);
  assert.strictEqual(drops[0].spanName, 'payments.refund');
  assert.strictEqual(drops[0].reason, 'unresolved_flag');
  const report = JSON.stringify(drops);
  assert.ok(!report.includes(UNKNOWN));
  for (const v of Object.values(SECRETS)) assert.ok(!report.includes(v));
});

test('fail closed: if sanitization throws, the span is dropped, not forwarded raw', () => {
  const brokenVault = { put() { throw new Error(`boom ${SECRETS.ssn}`); }, flush() {} };
  const { clean, drops } = tee({ vault: brokenVault });
  assert.strictEqual(clean.length, 0, 'nothing reaches the exporter');
  assert.ok(drops.length >= 2 && drops.every((d) => d.reason === 'sanitizer_error'));
  assert.ok(!JSON.stringify(drops).includes(SECRETS.ssn), 'error text is not echoed into the drop report');
});

test('vault integration: a token produced by the OTel processor is revealable by an admin through the existing API', async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ts-otel-'));
  const app = createApp({ dataDir });
  const { tokenKey, vault } = app.locals.scrubContext;
  const { clean } = tee({ tokenKey, vault });
  const ssnToken = clean.find((s) => s.name === 'crm.lookup_customer').attributes['tool.result.ssn'];

  const server = app.listen(0);
  await new Promise((r) => server.once('listening', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const login = async (u, p) => (await fetch(`${base}/api/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username: u, password: p }) })).headers.get('set-cookie').split(';')[0];
  const reveal = (cookie, reason) => fetch(`${base}/api/reveal`, { method: 'POST', headers: { 'content-type': 'application/json', cookie }, body: JSON.stringify({ token: ssnToken, reason }) });
  try {
    assert.strictEqual((await reveal(await login('alex', 'viewer-demo'), 'checking the otel span')).status, 403);
    const r = await reveal(await login('sam', 'admin-demo'), 'INC-91: verify OTel-exported customer');
    assert.strictEqual(r.status, 200);
    assert.strictEqual((await r.json()).value, SECRETS.ssn);
    assert.ok(!fs.readFileSync(path.join(dataDir, 'vault.json'), 'utf8').includes(SECRETS.ssn), 'vault on disk is encrypted');
  } finally { server.close(); }
});
