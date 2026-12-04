const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createApp } = require('../src/app');
const { safeJson } = require('../src/capsule');
const support = require('../samples/support-agent-refund-failure.json');
const voice = require('../samples/voice-agent-call-transcript.json');
const unknownCred = require('../samples/analytics-agent-unknown-credential.json');

const SUPPORTED_SECRETS = ['maria.gonzalez@example.com', '4111 1111 1111 1111', '4111-1111-1111-1111', '(415) 555-0132', '415-555-0132',
  '123-45-6789', '1988-03-14', 'sk_live_FAKEdemoKey00000000x', 'xoxb-2048-9931-Zq8rT2vB7nKp', 'Maria Gonzalez',
  'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzdXBwb3J0LWFnZW50In0.dGhpc2lzbm90YXJlYWxzaWduYXR1cmU'];
const INJECTION = {
  trace_id: 'xss-test</title><script>alert(1)</script>', agent: '"><img src=x onerror=alert(2)>',
  events: [
    { id: 'e1', type: 'user_message', timestamp: '2026-12-04T10:00:00Z', content: '</script><script>alert(3)</script>   <!-- & <style>body{display:none}</style>' },
    { id: 'e2', type: 'error', timestamp: '2026-12-04T10:00:01Z', tool: '<b onclick=alert(4)>x</b>', error: { code: 'E</script>', message: '<iframe src="https://evil.example"></iframe>' } },
  ],
};

let server, base, cookie;
test.before(async () => {
  server = createApp({ dataDir: fs.mkdtempSync(path.join(os.tmpdir(), 'ts-cap-')) }).listen(0);
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
  cookie = (await fetch(`${base}/api/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username: 'alex', password: 'viewer-demo' }) })).headers.get('set-cookie').split(';')[0];
});
test.after(() => server.close());
const capsule = (body, c = cookie) => fetch(`${base}/api/capsule`, { method: 'POST', headers: { 'content-type': 'application/json', ...(c ? { cookie: c } : {}) }, body: JSON.stringify(body) });
const dataBlock = (html) => html.match(/<script type="application\/json" id="capsule-data">([\s\S]*?)<\/script>/)[1];
const template = (html) => html.replace(dataBlock(html), '');

test('requires sign-in', async () => {
  assert.strictEqual((await capsule({ trace: support }, null)).status, 401);
});

test('export gate: flagged trace returns 409 with no HTML, filename or flagged value', async () => {
  const r = await capsule({ trace: unknownCred });
  assert.strictEqual(r.status, 409);
  const raw = await r.text(); const j = JSON.parse(raw);
  assert.strictEqual(j.html, undefined); assert.strictEqual(j.filename, undefined);
  assert.ok(!raw.includes('q7Lz2mX8vR1tB6nW4yC0pH5sJ9uA3kF'));
  assert.ok(!raw.includes('<html'));
});

test('no supported secret appears anywhere in the response: HTML, embedded data, script, filename', async () => {
  for (const trace of [support, voice]) {
    const raw = await (await capsule({ trace, ticket: 'SUP-4412 maria.gonzalez@example.com' })).text();
    for (const s of [...SUPPORTED_SECRETS, '650-555-0199', '1979-03-02', 'jpatel79@example.org', '5555 5555 5555 4444', '5555555555554444', 'AKIAIOSFODNN7EXAMPLE']) {
      assert.ok(!raw.includes(s), `leaked: ${s}`);
    }
  }
});

test('self-contained and offline: strict CSP, no external resources, no network APIs in the viewer', async () => {
  const { html } = await (await capsule({ trace: support })).json();
  assert.match(html, /<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'sha256-[^']+'; style-src 'sha256-[^']+'; img-src 'none'; connect-src 'none'/);
  const t = template(html);
  assert.ok(!/https?:\/\//.test(t), 'no URLs in the template');
  assert.ok(!/\b(src|href)=/.test(t), 'no src/href attributes');
  assert.ok(!/fetch\(|XMLHttpRequest|WebSocket|sendBeacon|EventSource|import\(|innerHTML|eval\(|new Function/.test(t), 'no network or dynamic-code APIs');
  assert.strictEqual((html.match(/<script/g) || []).length, 2, 'exactly the data block and the viewer script');
});

test('injection resistance: hostile trace strings cannot close tags or add markup', async () => {
  const r = await capsule({ trace: INJECTION });
  assert.strictEqual(r.status, 200);
  const { html } = await r.json();
  assert.strictEqual((html.match(/<script/g) || []).length, 2);
  assert.strictEqual((html.match(/<\/script>/g) || []).length, 2);
  assert.ok(!/<img|<iframe|<b onclick|<style>body/.test(html.replace(/<style>[\s\S]*?<\/style>/, '')));
  const data = dataBlock(html);
  assert.ok(!/[<>]/.test(data) && !data.includes(' '), 'data block has no raw < > or U+2028');
  const parsed = JSON.parse(data);
  assert.strictEqual(parsed.events[0].content.startsWith('</script><script>alert(3)</script>'), true, 'content survives as data');
  assert.ok(!/<[a-z]/i.test(safeJson({ x: '<script>' })));
});

test('Secret Journey: one token per value, with every step and field it appears in', async () => {
  const { html } = await (await capsule({ trace: support })).json();
  const d = JSON.parse(dataBlock(html));
  const email = d.journeys.find((j) => j.token.startsWith('EMAIL_'));
  assert.deepStrictEqual(email.occurrences.map((o) => o.step), [1, 2, 3, 7, 8]);
  assert.deepStrictEqual(email.occurrences.map((o) => o.field), ['content', 'prompt', 'args.email', 'prompt', 'args.text']);
  const card = d.journeys.find((j) => j.token.startsWith('CREDIT_CARD_'));
  assert.deepStrictEqual(card.occurrences.map((o) => `${o.step}:${o.field}`), ['1:content', '6:error.message']);
});

test('debugging evidence preserved; stack trace omitted; deterministic for the same trace', async () => {
  const a = await (await capsule({ trace: support })).json();
  const b = await (await capsule({ trace: support })).json();
  assert.strictEqual(a.html, b.html); assert.strictEqual(a.fingerprint, b.fingerprint);
  assert.match(a.filename, /^capsule-CARD_DECLINED_REFUND_WINDOW-[0-9a-f]{12}\.html$/);
  const d = JSON.parse(dataBlock(a.html));
  assert.strictEqual(d.events.length, 9);
  assert.deepStrictEqual(d.errorSteps, [6]);
  assert.strictEqual(d.events[5].error.code, 'CARD_DECLINED_REFUND_WINDOW');
  assert.strictEqual(d.events[5].error.stack, undefined);
  assert.strictEqual(d.events[5].error.stack_omitted_lines, 3);
  assert.deepStrictEqual(d.events.map((e) => e.timestamp), support.events.map((e) => e.timestamp));
  assert.ok(d.markdown.startsWith('# Agent incident: CARD_DECLINED_REFUND_WINDOW'));
  assert.ok(a.html.includes('Recorded execution replay'));
});
