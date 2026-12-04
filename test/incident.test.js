const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createApp } = require('../src/app');
const support = require('../samples/support-agent-refund-failure.json');
const voice = require('../samples/voice-agent-call-transcript.json');
const unknownCred = require('../samples/analytics-agent-unknown-credential.json');

const SUPPORTED_SECRETS = ['maria.gonzalez@example.com', '4111 1111 1111 1111', '4111-1111-1111-1111', '(415) 555-0132', '415-555-0132',
  '123-45-6789', '1988-03-14', 'sk_live_FAKEdemoKey00000000x', 'xoxb-2048-9931-Zq8rT2vB7nKp', 'Maria Gonzalez',
  'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzdXBwb3J0LWFnZW50In0.dGhpc2lzbm90YXJlYWxzaWduYXR1cmU'];

let server, base;
test.before(async () => {
  server = createApp({ dataDir: fs.mkdtempSync(path.join(os.tmpdir(), 'ts-inc-')) }).listen(0);
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(() => server.close());
const login = async () => (await fetch(`${base}/api/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username: 'alex', password: 'viewer-demo' }) })).headers.get('set-cookie').split(';')[0];
const incident = (cookie, body) => fetch(`${base}/api/incident`, { method: 'POST', headers: { 'content-type': 'application/json', ...(cookie ? { cookie } : {}) }, body: JSON.stringify(body) });

test('requires sign-in', async () => {
  assert.strictEqual((await incident(null, { trace: support })).status, 401);
});

test('report contains debugging context and no supported sensitive values anywhere in the response', async () => {
  const r = await incident(await login(), { trace: support, ticket: 'SUP-4412' });
  assert.strictEqual(r.status, 200);
  const raw = await r.text();
  for (const s of SUPPORTED_SECRETS) assert.ok(!raw.includes(s), `leaked: ${s}`);
  const j = JSON.parse(raw);
  for (const v of ['# Agent incident: CARD_DECLINED_REFUND_WINDOW · SUP-4412', 'payments.refund', 'crm.lookup_customer', 'ch_3PQ91', 'cus_8842', '| 6 | +3.76s | **error**', 'Unsupported formats']) {
    assert.ok(j.markdown.includes(v), `missing: ${v}`);
  }
  assert.match(j.markdown, /EMAIL_[0-9a-f]{10}`: steps 1, 2, 3, 7, 8/);
  assert.ok(!/PaymentsError|client\.js/.test(j.markdown), 'stack trace is not included');
  assert.match(j.filename, /^incident-CARD_DECLINED_REFUND_WINDOW-[0-9a-f]{12}\.md$/);
});

test('report is deterministic for the same trace', async () => {
  const c = await login();
  const a = await (await incident(c, { trace: support })).json();
  const b = await (await incident(c, { trace: support })).json();
  assert.strictEqual(a.markdown, b.markdown);
  assert.strictEqual(a.reportId, b.reportId);
});

test('blocked trace: 409 with no report body, so nothing can be previewed, copied or downloaded', async () => {
  const r = await incident(await login(), { trace: unknownCred });
  assert.strictEqual(r.status, 409);
  const raw = await r.text();
  const j = JSON.parse(raw);
  assert.strictEqual(j.markdown, undefined);
  assert.strictEqual(j.filename, undefined);
  assert.ok(!raw.includes('q7Lz2mX8vR1tB6nW4yC0pH5sJ9uA3kF'), 'flagged value never returned');
  assert.ok(!raw.includes('dana.whitfield@example.com'));
});

test('title, filename and metadata cannot carry sensitive values from the ticket or error code', async () => {
  const trace = { trace_id: 'leak-test', events: [
    { id: 'e1', type: 'tool_call', timestamp: '2026-12-04T10:00:00Z', tool: 'crm.update' },
    { id: 'e2', type: 'error', timestamp: '2026-12-04T10:00:01Z', tool: 'crm.update', error: { code: 'FAILED_FOR_bob@example.com', message: 'ssn 234-56-7890 rejected' } },
  ] };
  const r = await incident(await login(), { trace, ticket: 'SUP-9 for bob@example.com' });
  const raw = await r.text();
  assert.strictEqual(r.status, 200);
  for (const s of ['bob@example.com', '234-56-7890']) assert.ok(!raw.includes(s), `leaked: ${s}`);
  const j = JSON.parse(raw);
  assert.match(j.markdown.split('\n')[0], /EMAIL_[0-9a-f]{10}/);
  assert.match(j.filename, /^[A-Za-z0-9_-]+\.md$/);
});

test('voice report carries the unsupported-format warning (spoken names are a known gap)', async () => {
  const j = await (await incident(await login(), { trace: voice })).json();
  assert.ok(j.markdown.includes('names or dates spoken in free text'));
  for (const s of ['650-555-0199', '1979-03-02', 'jpatel79@example.org', '5555 5555 5555 4444', 'AKIAIOSFODNN7EXAMPLE']) assert.ok(!j.markdown.includes(s), `leaked: ${s}`);
});
