// Privacy Flight Recorder: a single self-contained, offline HTML "investigation capsule"
// built ONLY from a scrubbed trace. Recorded execution replay — never re-executes anything.
//
// Safety model:
//  - The HTML/CSS/JS template below is static. Trace data is NEVER concatenated into markup or code.
//  - Data is embedded once, as JSON inside <script type="application/json">, with < > & U+2028 U+2029 escaped,
//    so no trace string can close the tag or inject markup.
//  - The viewer renders data with textContent only (no innerHTML).
//  - CSP: default-src 'none'; the one script and one stylesheet are allowed by SHA-256 hash; no network.
const crypto = require('crypto');
const { TOKEN_RE } = require('./detectors');
const { buildIncidentReport } = require('./incident');

const STYLE = `
:root{--bg:#FAF8F3;--card:#fff;--ink:#1F1F1F;--muted:#6B6B66;--line:#E8E4DA;--green:#3F7D58;--gs:#E7F1EA;--red:#B4483C;--rs:#F8E8E5;--amber:#9A6B12;--as:#FBF1DC}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14.5px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,sans-serif}
header{padding:20px 28px;border-bottom:1px solid var(--line)}h1{margin:0;font-size:20px}h2{font-size:15px;margin:0 0 10px}
.sub{color:var(--muted);font-size:13px}.wrap{max-width:1200px;margin:0 auto;padding:20px 28px 60px}
.banner{background:var(--as);color:var(--amber);border-radius:10px;padding:10px 12px;font-size:13px;margin:12px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px;margin-bottom:14px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}.stat{border:1px solid var(--line);border-radius:10px;padding:10px 12px;background:#FCFBF8}
.stat b{display:block;font-size:20px}.stat span{color:var(--muted);font-size:12px}
.grid{display:grid;grid-template-columns:minmax(260px,1fr) 2fr;gap:14px}@media(max-width:820px){.grid{grid-template-columns:1fr}.wrap{padding:14px}}
.ev{display:block;width:100%;text-align:left;border:1px solid var(--line);background:#FCFBF8;border-radius:10px;padding:8px 10px;margin-bottom:6px;cursor:pointer;font:inherit;color:inherit}
.ev.sel{outline:2px solid var(--green)}.ev.err{background:var(--rs);border-color:#EBC9C3}.ev.hit{box-shadow:inset 4px 0 0 var(--green)}
.ev small{color:var(--muted);display:block}.pill{display:inline-block;font-size:11.5px;padding:1px 8px;border-radius:999px;background:#F1EFE9;color:var(--muted);margin-left:4px}
.pill.red{background:var(--rs);color:var(--red)}pre{margin:0;white-space:pre-wrap;word-break:break-word;font:12px/1.5 ui-monospace,Menlo,monospace;background:#FCFBF8;border:1px solid var(--line);border-radius:10px;padding:12px;max-height:520px;overflow:auto}
.tok{display:inline-block;margin:3px 4px 3px 0;padding:3px 8px;border-radius:8px;background:var(--gs);color:var(--green);font:600 12px ui-monospace,Menlo,monospace;border:0;cursor:pointer}
.tok.sel{outline:2px solid var(--green)}table{width:100%;border-collapse:collapse;font-size:13px}td,th{text-align:left;padding:6px;border-bottom:1px solid var(--line)}th{color:var(--muted);font-weight:500}
header{background:linear-gradient(180deg,#fff,var(--bg))}.eyebrow{font:600 11px/1 ui-monospace,Menlo,monospace;letter-spacing:.12em;color:var(--green);text-transform:uppercase;margin-bottom:8px}
.badges{margin-top:10px}.badge{display:inline-block;font-size:12px;padding:3px 10px;border-radius:999px;background:var(--gs);color:var(--green);margin:0 6px 4px 0;font-weight:600}
.failcard{border-color:#EBC9C3;background:linear-gradient(180deg,#FFF8F6,#fff)}.failcode{font:700 18px/1.3 ui-monospace,Menlo,monospace;color:var(--red);margin:2px 0 6px;word-break:break-word}
.howto{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-top:4px}.howto div{font-size:13px;color:var(--muted)}.howto b{color:var(--ink);display:block}
@media(max-width:820px){.howto{grid-template-columns:1fr}}
#timeline{position:relative;padding-left:14px;border-left:2px solid var(--line)}.ev{position:relative}.ev::before{content:"";position:absolute;left:-21px;top:13px;width:10px;height:10px;border-radius:50%;background:var(--green);border:2px solid var(--bg)}.ev.err::before{background:var(--red)}
button.btn{border:1px solid var(--line);background:#fff;border-radius:9px;padding:6px 12px;font:inherit;cursor:pointer}.muted{color:var(--muted);font-size:13px}code{font:12px ui-monospace,Menlo,monospace}
`;

const SCRIPT = `
(function(){
  var D = JSON.parse(document.getElementById('capsule-data').textContent);
  function el(tag, cls, text){ var e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = String(text); return e; }
  function $(id){ return document.getElementById(id); }
  $('title').textContent = D.title;
  $('subtitle').textContent = 'Trace ' + D.traceId + ' \\u00b7 agent ' + D.agent + (D.channel ? ' \\u00b7 ' + D.channel : '');
  $('fingerprint').textContent = D.fingerprint;
  [['events', D.events.length], ['errors', D.errorSteps.length], ['duration', D.duration], ['tokenized values', D.journeys.length]].forEach(function(s){
    var c = el('div', 'stat'); c.appendChild(el('b', '', s[1])); c.appendChild(el('span', '', s[0])); $('stats').appendChild(c);
  });
  $('failcode').textContent = D.failCode || 'No error recorded';
  $('failure').textContent = D.failure || 'This run recorded no error event.';
  var buttons = [];
  function select(i){
    buttons.forEach(function(b, j){ b.classList.toggle('sel', i === j); });
    var ev = D.events[i];
    $('detailTitle').textContent = 'Step ' + (i + 1) + ' \\u00b7 ' + (ev.type || 'event') + (ev.tool ? ' \\u00b7 ' + ev.tool : '');
    $('detail').textContent = JSON.stringify(ev, null, 2);
  }
  D.events.forEach(function(ev, i){
    var b = el('button', 'ev' + (D.errorSteps.indexOf(i + 1) >= 0 ? ' err' : ''));
    b.appendChild(el('strong', '', (i + 1) + '. ' + (ev.type || 'event')));
    if (ev.tool) b.appendChild(el('span', 'pill', ev.tool));
    if (ev.error && ev.error.code) b.appendChild(el('span', 'pill red', ev.error.code));
    b.appendChild(el('small', '', D.offsets[i] + (ev.latency_ms != null ? ' \\u00b7 ' + ev.latency_ms + ' ms' : '')));
    b.addEventListener('click', function(){ select(i); });
    $('timeline').appendChild(b); buttons.push(b);
  });
  var tokButtons = [];
  function journey(k){
    tokButtons.forEach(function(b, j){ b.classList.toggle('sel', j === k); });
    var j = D.journeys[k], steps = {};
    j.occurrences.forEach(function(o){ steps[o.step] = true; });
    buttons.forEach(function(b, i){ b.classList.toggle('hit', !!steps[i + 1]); });
    var tb = $('journeyRows'); tb.textContent = '';
    j.occurrences.forEach(function(o){
      var tr = el('tr'); tr.appendChild(el('td', '', o.step)); tr.appendChild(el('td', '', o.type)); tr.appendChild(el('td', '', o.tool || '')); tr.appendChild(el('td', '', o.field)); tb.appendChild(tr);
    });
    $('journeyTitle').textContent = j.token + ' appears in ' + j.occurrences.length + ' field(s) across ' + Object.keys(steps).length + ' step(s)';
  }
  D.journeys.forEach(function(j, k){
    var b = el('button', 'tok', j.token); b.addEventListener('click', function(){ journey(k); }); $('tokens').appendChild(b); tokButtons.push(b);
  });
  if (!D.journeys.length) $('tokens').appendChild(el('span', 'muted', 'No tokenized values in this trace.'));
  $('markdown').textContent = D.markdown;
  $('copy').addEventListener('click', function(){
    var b = this;
    try { navigator.clipboard.writeText(D.markdown).then(function(){ b.textContent = 'Copied'; }, function(){ b.textContent = 'Select the text to copy'; }); }
    catch (e) { b.textContent = 'Select the text to copy'; }
  });
  select(D.errorSteps.length ? D.errorSteps[0] - 1 : 0);
  if (D.journeys.length) journey(0);
})();
`;

const sha = (s) => `'sha256-${crypto.createHash('sha256').update(s, 'utf8').digest('base64')}'`;
const CSP = [`default-src 'none'`, `script-src ${sha(SCRIPT)}`, `style-src ${sha(STYLE)}`, `img-src 'none'`, `connect-src 'none'`, `object-src 'none'`, `font-src 'none'`, `form-action 'none'`, `base-uri 'none'`, `frame-src 'none'`].join('; ');

// JSON that is safe to place inside <script type="application/json">.
const safeJson = (obj) => JSON.stringify(obj)
  .replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/&/g, '\\u0026')
  .replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');

function collectJourneys(events) {
  const map = new Map();
  const walk = (node, step, ev, field) => {
    if (Array.isArray(node)) return node.forEach((v, i) => walk(v, step, ev, `${field}[${i}]`));
    if (node && typeof node === 'object') return Object.entries(node).forEach(([k, v]) => walk(v, step, ev, field ? `${field}.${k}` : k));
    if (typeof node !== 'string') return;
    for (const tok of new Set(node.match(TOKEN_RE) || [])) {
      if (!map.has(tok)) map.set(tok, []);
      map.get(tok).push({ step, type: ev.type || 'event', tool: ev.tool || null, field });
    }
  };
  events.forEach((ev, i) => walk(ev, i + 1, ev, ''));
  return [...map.entries()]
    .map(([token, occurrences]) => ({ token, occurrences }))
    .sort((a, b) => b.occurrences.length - a.occurrences.length || a.token.localeCompare(b.token));
}

function buildCapsule(scrubbed, scrubReport, { ticket } = {}) {
  const report = buildIncidentReport(scrubbed, scrubReport, { ticket });
  const rawEvents = Array.isArray(scrubbed.events) ? scrubbed.events : [];
  // Same policy as the incident report: stack traces are omitted from shareable artifacts.
  const events = rawEvents.map((e) => {
    if (!e.error || !e.error.stack) return e;
    const { stack, ...rest } = e.error;
    return { ...e, error: { ...rest, stack_omitted_lines: String(stack).split('\n').length } };
  });
  const t0 = events.length ? Date.parse(events[0].timestamp) : NaN;
  const offsets = events.map((e) => (Number.isFinite(t0) && e.timestamp ? `+${((Date.parse(e.timestamp) - t0) / 1000).toFixed(2)}s` : ''));
  const errorSteps = events.map((e, i) => (e.type === 'error' || e.error ? i + 1 : 0)).filter(Boolean);
  const first = errorSteps.length ? events[errorSteps[0] - 1] : null;
  const evidence = {
    title: report.markdown.split('\n')[0].replace(/^#\s*/, ''),
    traceId: String(scrubbed.trace_id || 'unknown'),
    agent: String(scrubbed.agent || 'unknown'),
    channel: scrubbed.channel ? String(scrubbed.channel) : '',
    duration: events.length > 1 && Number.isFinite(t0) ? `${((Date.parse(events[events.length - 1].timestamp) - t0) / 1000).toFixed(2)}s` : 'n/a',
    failCode: first ? String(first.error?.code || 'ERROR') : '',
    failure: first ? `Step ${errorSteps[0]} · ${first.tool || 'n/a'} · ${first.error?.code || 'ERROR'}: ${first.error?.message || ''}` : '',
    events, offsets, errorSteps,
    journeys: collectJourneys(events),
    markdown: report.markdown,
  };
  // Fingerprint of the evidence itself (before it's wrapped in HTML).
  const fingerprint = crypto.createHash('sha256').update(JSON.stringify(evidence)).digest('hex');
  evidence.fingerprint = fingerprint;

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${CSP}">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Trace Scrubber investigation capsule</title>
<style>${STYLE}</style>
</head>
<body>
<header>
  <div class="eyebrow">Trace Scrubber · Privacy Flight Recorder</div>
  <h1 id="title"></h1>
  <div class="sub" id="subtitle"></div>
  <div class="badges"><span class="badge">Sanitized evidence</span><span class="badge">Works offline</span><span class="badge">Recorded execution replay</span></div>
  <div class="sub">Shows what was recorded. It does not re-run the model, call tools, or reproduce external decisions.</div>
</header>
<div class="wrap">
  <div class="banner"><b>Sanitized evidence only.</b> Supported sensitive values are replaced with tokens. Unsupported formats (e.g. names or dates spoken in free text, international phone numbers, unrecognized token formats) may remain undetected. No raw trace, no token mappings, no credentials, no network access: this file works fully offline.</div>
  <div class="card"><div class="stats" id="stats"></div>
    <div class="howto"><div><b>1 · Read the failure</b>The first error the agent hit, with its recorded message.</div><div><b>2 · Walk the timeline</b>Click any step to see exactly what was recorded there.</div><div><b>3 · Follow a value</b>Click a token in Secret Journey to see every step that touched it.</div></div></div>
  <div class="card failcard"><h2>First failure</h2><div class="failcode" id="failcode"></div><div id="failure"></div></div>
  <div class="grid">
    <div class="card"><h2>Recorded timeline</h2><div id="timeline"></div></div>
    <div class="card"><h2 id="detailTitle"></h2><pre id="detail"></pre></div>
  </div>
  <div class="card"><h2>Secret Journey</h2>
    <p class="muted">Where each tokenized value appears in this run. Same token = same underlying value. This tracks occurrences, not proven causal flow. Click a token: its steps are marked in the timeline.</p>
    <div id="tokens"></div>
    <p><b id="journeyTitle"></b></p>
    <table><thead><tr><th>Step</th><th>Event</th><th>Tool</th><th>Field</th></tr></thead><tbody id="journeyRows"></tbody></table>
  </div>
  <div class="card"><h2>Incident report (Markdown)</h2><p><button class="btn" id="copy">Copy Markdown</button></p><pre id="markdown"></pre></div>
  <div class="card"><h2>Evidence fingerprint</h2><code id="fingerprint"></code>
    <p class="muted">SHA-256 of the sanitized evidence in this capsule. Compare it with the fingerprint Trace Scrubber showed when the capsule was created: a match means the evidence was not changed. A hash alone does not prove who created the file.</p></div>
</div>
<script type="application/json" id="capsule-data">${safeJson(evidence)}</script>
<script>${SCRIPT}</script>
</body>
</html>
`;
  const filename = report.filename.replace(/^incident-/, 'capsule-').replace(/\.md$/, '.html');
  return { html, fingerprint, filename, reportId: report.reportId };
}

module.exports = { buildCapsule, collectJourneys, CSP, safeJson };
