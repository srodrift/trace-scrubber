// npm run otel-demo
// Runs an OpenTelemetry-instrumented agent twice: once exporting raw spans, once through
// ScrubbingSpanProcessor. Prints what the exporter actually received.
const { BasicTracerProvider, SimpleSpanProcessor, InMemorySpanExporter } = require('@opentelemetry/sdk-trace-base');
const crypto = require('crypto');
const { ScrubbingSpanProcessor } = require('../src/otel');
const { runSupportAgent, SECRETS } = require('./otel-agent');

function run(label, wrap, opts) {
  const exporter = new InMemorySpanExporter();
  const drops = [];
  const downstream = new SimpleSpanProcessor(exporter);
  const processor = wrap ? new ScrubbingSpanProcessor(downstream, { tokenKey: crypto.randomBytes(32), onDrop: (d) => drops.push(d) }) : downstream;
  const provider = new BasicTracerProvider({ spanProcessors: [processor] });
  runSupportAgent(provider.getTracer('demo'), opts);
  const spans = exporter.getFinishedSpans();
  const dump = JSON.stringify(spans.map((s) => ({ name: s.name, attributes: s.attributes, events: s.events.map((e) => ({ name: e.name, attributes: e.attributes })), status: s.status })));
  const leaked = Object.entries(SECRETS).filter(([, v]) => dump.includes(v)).map(([k]) => k);
  console.log(`\n=== ${label} ===`);
  console.log(`exporter received ${spans.length} span(s); synthetic secrets present: ${leaked.length ? leaked.join(', ') : 'none'}`);
  if (drops.length) console.log('dropped (fail-closed):', JSON.stringify(drops));
  return spans;
}

run('WITHOUT Trace Scrubber (raw exporter)', false);
const spans = run('WITH ScrubbingSpanProcessor', true);
for (const s of spans) {
  console.log(`\n${s.name}  status=${s.status.code}${s.status.message ? ` "${s.status.message}"` : ''}`);
  for (const [k, v] of Object.entries(s.attributes)) console.log(`  ${k} = ${JSON.stringify(v)}`);
  for (const e of s.events) console.log(`  event ${e.name}: ${JSON.stringify(e.attributes)}`);
}
run('WITH ScrubbingSpanProcessor + unknown credential', true, { withUnknownCredential: true });
