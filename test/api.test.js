const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createApp } = require('../src/app');
const sample = require('../samples/support-agent-refund-failure.json');

let server, base, dataDir;
test.before(async () => {
  dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ts-'));
  server = createApp({ dataDir }).listen(0);
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(() => server.close());

async function login(username, password) {
  const r = await fetch(`${base}/api/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username, password }) });
  return r.headers.get('set-cookie')?.split(';')[0];
}
const call = (method, url, cookie, body, extra = {}) =>
  fetch(base + url, { method, headers: { 'content-type': 'application/json', ...(cookie ? { cookie } : {}), ...extra }, body: body ? JSON.stringify(body) : undefined });

async function scrubAndGetSsnToken(cookie) {
  const r = await call('POST', '/api/scrub', cookie, { trace: sample });
  const j = await r.json();
  return j.scrubbed.events[3].result.ssn;
}

test('unauthenticated users cannot scrub or reveal', async () => {
  assert.strictEqual((await call('POST', '/api/scrub', null, { trace: sample })).status, 401);
  assert.strictEqual((await call('POST', '/api/reveal', null, { token: 'x', reason: 'xxxxxxxxxxxx' })).status, 401);
});

test('wrong password is rejected', async () => {
  assert.strictEqual(await login('sam', 'nope'), undefined);
});

test('scrub response never contains raw secrets', async () => {
  const viewer = await login('alex', 'viewer-demo');
  const r = await call('POST', '/api/scrub', viewer, { trace: sample });
  const text = await r.text();
  for (const s of ['123-45-6789', 'maria.gonzalez@example.com', 'sk_live_FAKEdemoKey00000000x']) assert.ok(!text.includes(s));
});

test('viewer cannot reveal, and the attempt is audited', async () => {
  const viewer = await login('alex', 'viewer-demo');
  const token = await scrubAndGetSsnToken(viewer);
  const r = await call('POST', '/api/reveal', viewer, { token, reason: 'just curious about this one' });
  assert.strictEqual(r.status, 403);
  const { entries } = await (await call('GET', '/api/audit', viewer)).json();
  const last = entries.at(-1);
  assert.strictEqual(last.user, 'alex');
  assert.match(last.outcome, /denied/);
});

test('forged role header does not grant admin', async () => {
  const viewer = await login('alex', 'viewer-demo');
  const token = await scrubAndGetSsnToken(viewer);
  const r = await call('POST', '/api/reveal', viewer, { token, reason: 'pretending to be admin here' }, { 'x-role': 'admin', 'x-user': 'sam' });
  assert.strictEqual(r.status, 403);
});

test('admin must give a justification', async () => {
  const admin = await login('sam', 'admin-demo');
  const token = await scrubAndGetSsnToken(admin);
  assert.strictEqual((await call('POST', '/api/reveal', admin, { token, reason: '' })).status, 400);
  assert.strictEqual((await call('POST', '/api/reveal', admin, { token })).status, 400);
});

test('admin reveal with justification works and is logged without the secret', async () => {
  const admin = await login('sam', 'admin-demo');
  const token = await scrubAndGetSsnToken(admin);
  const r = await call('POST', '/api/reveal', admin, { token, reason: 'Ticket SUP-4412: verify identity for refund dispute' });
  assert.strictEqual(r.status, 200);
  assert.strictEqual((await r.json()).value, '123-45-6789');
  const raw = fs.readFileSync(path.join(dataDir, 'audit.jsonl'), 'utf8');
  assert.ok(!raw.includes('123-45-6789'), 'revealed value must never be written to the audit log');
  const last = JSON.parse(raw.trim().split('\n').at(-1));
  assert.strictEqual(last.outcome, 'allowed');
  assert.strictEqual(last.token, token);
});

test('audit log cannot be modified through the API', async () => {
  const admin = await login('sam', 'admin-demo');
  for (const m of ['PUT', 'PATCH', 'DELETE', 'POST']) {
    assert.strictEqual((await call(m, '/api/audit', admin, { entries: [] })).status, 405, m);
  }
});

test('audit hash chain verifies, and detects tampering on disk', async () => {
  const admin = await login('sam', 'admin-demo');
  let j = await (await call('GET', '/api/audit', admin)).json();
  assert.strictEqual(j.integrity.ok, true);
  const file = path.join(dataDir, 'audit.jsonl');
  const lines = fs.readFileSync(file, 'utf8').trim().split('\n');
  const e = JSON.parse(lines[0]); e.outcome = 'allowed'; lines[0] = JSON.stringify(e);
  fs.writeFileSync(file, lines.join('\n') + '\n');
  j = await (await call('GET', '/api/audit', admin)).json();
  assert.strictEqual(j.integrity.ok, false);
  assert.strictEqual(j.integrity.brokenAt, 1);
});

test('vault stores ciphertext, not plaintext', () => {
  const raw = fs.readFileSync(path.join(dataDir, 'vault.json'), 'utf8');
  assert.ok(!raw.includes('123-45-6789') && !raw.includes('maria.gonzalez@example.com'));
});

const unknownCred = require('../samples/analytics-agent-unknown-credential.json');

test('export of a clean trace is allowed', async () => {
  const viewer = await login('alex', 'viewer-demo');
  const r = await call('POST', '/api/export', viewer, { trace: sample });
  assert.strictEqual(r.status, 200);
  assert.strictEqual((await r.json()).status, 'clean');
});

test('export is blocked when the scanner has unresolved flags, and the response does not leak the value', async () => {
  const viewer = await login('alex', 'viewer-demo');
  const r = await call('POST', '/api/export', viewer, { trace: unknownCred });
  assert.strictEqual(r.status, 409);
  const text = await r.text();
  assert.ok(!text.includes('q7Lz2mX8vR1tB6nW4yC0pH5sJ9uA3kF'), 'blocked response must not contain the flagged value');
  assert.ok(JSON.parse(text).unresolved.length >= 1);
});

test('viewer cannot override an export block, and the attempt is audited', async () => {
  const viewer = await login('alex', 'viewer-demo');
  const r = await call('POST', '/api/export', viewer, { trace: unknownCred, override: true, reason: 'need it for a ticket now' });
  assert.strictEqual(r.status, 403);
  const { entries } = await (await call('GET', '/api/audit', viewer)).json();
  assert.strictEqual(entries.at(-1).action, 'export_override');
  assert.match(entries.at(-1).outcome, /denied/);
});

test('admin override requires justification and is audited', async () => {
  const admin = await login('sam', 'admin-demo');
  assert.strictEqual((await call('POST', '/api/export', admin, { trace: unknownCred, override: true, reason: '' })).status, 400);
  const r = await call('POST', '/api/export', admin, { trace: unknownCred, override: true, reason: 'Vendor confirmed credential already rotated (INC-88)' });
  assert.strictEqual(r.status, 200);
  const j = await r.json();
  assert.strictEqual(j.status, 'override');
  const last = JSON.parse(fs.readFileSync(path.join(dataDir, 'audit.jsonl'), 'utf8').trim().split('\n').at(-1));
  assert.strictEqual(last.action, 'export_override');
  assert.strictEqual(last.outcome, 'allowed');
});
