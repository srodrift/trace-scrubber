// Safe Incident Handoff: turn a SCRUBBED trace into a shareable Markdown incident report.
// Input is only the scrubbed trace + scrub report; this module never sees raw values,
// the vault, or the token key. Output is deterministic for the same input.
const crypto = require('crypto');
const { TOKEN_RE } = require('./detectors');

const MAX_DETAIL = 160;
const oneLine = (s) => String(s).replace(/\s+/g, ' ').trim();
const clip = (s, n = MAX_DETAIL) => (s.length > n ? s.slice(0, n - 1) + '…' : s);
const mdCell = (s) => clip(oneLine(s)).replace(/\|/g, '\\|').replace(/`/g, "'");

function eventDetail(e) {
  if (e.error) return `${e.error.code || 'ERROR'}: ${e.error.message || ''}`;
  for (const k of ['content', 'text', 'prompt', 'summary', 'output']) if (typeof e[k] === 'string') return e[k];
  if (e.args) return `args: ${JSON.stringify(e.args)}`;
  if (e.result) return `result: ${JSON.stringify(e.result)}`;
  return '';
}

function buildIncidentReport(scrubbed, scrubReport, { ticket } = {}) {
  const events = Array.isArray(scrubbed.events) ? scrubbed.events : [];
  const t0 = events.length ? Date.parse(events[0].timestamp) : NaN;
  const rel = (ts) => (Number.isFinite(t0) && ts ? `+${((Date.parse(ts) - t0) / 1000).toFixed(2)}s` : '');
  const errors = events.map((e, i) => ({ e, i })).filter(({ e }) => e.type === 'error' || e.error);
  const first = errors[0];
  const end = events.filter((e) => e.type === 'agent_end').pop();
  const tools = [...new Set(events.map((e) => e.tool).filter(Boolean))];
  const durationS = events.length > 1 && Number.isFinite(t0) ? ((Date.parse(events[events.length - 1].timestamp) - t0) / 1000).toFixed(2) : null;
  const errorCode = first?.e.error?.code || 'NO_ERROR_EVENT';
  const reportId = crypto.createHash('sha256').update(JSON.stringify(scrubbed)).digest('hex').slice(0, 12);

  // Where each token appears (lets a reader follow one customer/value across steps without seeing it)
  const appearances = new Map();
  events.forEach((e, i) => {
    for (const tok of new Set(JSON.stringify(e).match(TOKEN_RE) || [])) {
      if (!appearances.has(tok)) appearances.set(tok, []);
      appearances.get(tok).push(i + 1);
    }
  });

  const L = [];
  L.push(`# Agent incident: ${errorCode}${ticket ? ` · ${oneLine(ticket)}` : ''}`);
  L.push('');
  L.push(`> **Sanitized by Trace Scrubber** · report \`${reportId}\` · contains tokens instead of supported sensitive values. Unsupported formats (e.g. names or dates spoken in free text, international phone numbers, unrecognized token formats) may remain undetected. Review before sharing outside your team.`);
  L.push('');
  L.push('## Summary');
  L.push('');
  L.push(`- **Trace:** \`${oneLine(scrubbed.trace_id || 'unknown')}\` · agent \`${oneLine(scrubbed.agent || 'unknown')}\`${scrubbed.channel ? ` · channel \`${oneLine(scrubbed.channel)}\`` : ''}`);
  L.push(`- **Outcome:** ${end ? `\`${oneLine(end.status || 'ended')}\`` : 'no agent_end event'}${durationS ? ` after ${durationS}s` : ''} · ${events.length} events · ${errors.length} error event(s)`);
  if (first) L.push(`- **First failure:** step ${first.i + 1} · tool \`${oneLine(first.e.tool || 'n/a')}\` · \`${errorCode}\` at ${rel(first.e.timestamp) || first.e.timestamp}`);
  if (tools.length) L.push(`- **Tools involved:** ${tools.map((t) => `\`${oneLine(t)}\``).join(', ')}`);
  if (end?.summary) L.push(`- **Agent's own summary:** ${mdCell(end.summary)}`);
  L.push('');
  if (first) {
    L.push('## Failure evidence (sanitized)');
    L.push('');
    L.push('```json');
    const { stack, ...errNoStack } = first.e.error || {};
    L.push(JSON.stringify({ step: first.i + 1, tool: first.e.tool, timestamp: first.e.timestamp, error: errNoStack }, null, 2));
    L.push('```');
    if (stack) L.push(`_Stack trace omitted from this report (${String(stack).split('\n').length} lines in the sanitized trace)._`);
    L.push('');
  }
  L.push('## Timeline');
  L.push('');
  L.push('| # | t | event | tool | latency | detail |');
  L.push('|---|---|---|---|---|---|');
  events.forEach((e, i) => {
    const isErr = e.type === 'error' || e.error;
    L.push(`| ${i + 1} | ${rel(e.timestamp)} | ${isErr ? '**' : ''}${mdCell(e.type || '')}${isErr ? '**' : ''} | ${mdCell(e.tool || '')} | ${e.latency_ms != null ? `${e.latency_ms} ms` : ''} | ${mdCell(eventDetail(e))} |`);
  });
  L.push('');
  if (appearances.size) {
    L.push('## Tokenized values (where each appears)');
    L.push('');
    for (const [tok, steps] of [...appearances].sort((a, b) => a[0].localeCompare(b[0]))) L.push(`- \`${tok}\`: steps ${steps.join(', ')}`);
    L.push('');
    L.push('_Same token = same underlying value. Originals can only be revealed by a privacy admin in Trace Scrubber, with a justification, and every request is audited._');
    L.push('');
  }
  L.push('## Privacy check');
  L.push('');
  const counts = Object.entries(scrubReport.counts || {}).sort().map(([k, v]) => `${k} × ${v}`).join(', ') || 'none';
  L.push(`- Replacements: ${scrubReport.findings?.length || 0} (${counts})`);
  L.push(`- Unresolved flags: ${scrubReport.potentialMisses?.length || 0}`);
  L.push(`- Debug context preserved: ${Object.entries(scrubReport.preserved || {}).map(([k, v]) => `${k} ${v ? '✓' : '✗'}`).join(' · ')}`);
  L.push('- Not included: original trace, raw values, token mappings, stack traces.');
  const filename = `incident-${errorCode}-${reportId}`.replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 80) + '.md';
  return { reportId, markdown: L.join('\n') + '\n', errorCode, filename };
}

module.exports = { buildIncidentReport };
