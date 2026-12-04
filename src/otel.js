// OpenTelemetry integration: a SpanProcessor that sanitizes finished spans
// before they reach the downstream processor/exporter.
//
// Guarantees (tested in test/otel.test.js):
//  - Fail closed: if scrubbing throws, or the scanner flags an unresolved value,
//    the span is NOT forwarded. onDrop receives span name/id, reason and attribute
//    paths only, never values.
//  - The original span is never mutated; downstream receives a read-only view.
//  - Span IDs, parent links, names, timing, status code, links, resource and
//    event order are passed through unchanged.
//
// Outside the sanitization boundary (documented): span names, resource attributes,
// link attributes, and every format the detectors do not support.
const { scrubTrace } = require('./scrubber');

// Attribute keys are dotted ("tool.result.ssn"). Field rules apply to the last segment,
// except "<namespace>.name" (tool.name, agent.name, service.name…), which names a thing, not a person.
const NON_PERSON_PARENTS = new Set(['tool', 'agent', 'service', 'span', 'model', 'function', 'event', 'exception', 'host', 'db', 'rpc', 'method', 'dashboard', 'file', 'queue', 'topic', 'http', 'gen_ai', 'operation', 'job', 'task', 'step', 'workflow', 'library', 'scope', 'telemetry', 'sdk', 'process', 'container', 'k8s', 'cloud']);
function lastSegment(k) {
  const parts = String(k).split('.');
  const seg = parts[parts.length - 1];
  if (seg === 'name' && parts.length > 1 && NON_PERSON_PARENTS.has(parts[parts.length - 2])) return parts.join('_');
  return seg;
}

class ScrubbingSpanProcessor {
  /**
   * @param {import('@opentelemetry/sdk-trace-base').SpanProcessor} downstream
   * @param {{ tokenKey: Buffer, vault?: object, onDrop?: (info) => void }} opts
   */
  constructor(downstream, { tokenKey, vault, onDrop } = {}) {
    if (!downstream) throw new Error('downstream processor required');
    if (!tokenKey) throw new Error('tokenKey required');
    this.downstream = downstream;
    this.tokenKey = tokenKey;
    this.vault = vault;
    this.onDrop = onDrop || (() => {});
    this.stats = { forwarded: 0, dropped: 0, valuesScrubbed: 0 };
  }

  onStart(span, ctx) { this.downstream.onStart(span, ctx); }

  onEnd(span) {
    let view;
    try {
      view = this.sanitize(span);
    } catch (err) {
      return this.drop(span, 'sanitizer_error', [], err && err.name);
    }
    if (view.unresolved.length) return this.drop(span, 'unresolved_flag', view.unresolved);
    this.stats.forwarded++;
    this.stats.valuesScrubbed += view.count;
    this.downstream.onEnd(view.span);
  }

  drop(span, reason, paths, detail) {
    this.stats.dropped++;
    // Never include values here: only where the problem is.
    this.onDrop({ spanName: span.name, spanId: span.spanContext().spanId, reason, paths, detail });
  }

  sanitize(span) {
    // Attributes as an ordered list of single-key objects keyed by the last name segment
    // ("customer.ssn" -> "ssn") so field rules apply, without key collisions.
    const attrs = Object.entries(span.attributes || {});
    const events = span.events || [];
    const doc = {
      attributes: attrs.map(([k, v]) => ({ [lastSegment(k)]: v })),
      events: events.map((e) => Object.entries(e.attributes || {}).map(([k, v]) => ({ [lastSegment(k)]: v }))),
      status_message: span.status && span.status.message !== undefined ? span.status.message : null,
    };
    const { scrubbed, report } = scrubTrace(doc, { tokenKey: this.tokenKey, vault: this.vault });
    if (this.vault && this.vault.flush) this.vault.flush();

    const attributes = Object.freeze(Object.fromEntries(attrs.map(([k], i) => [k, Object.values(scrubbed.attributes[i])[0]])));
    const newEvents = Object.freeze(events.map((e, i) => Object.freeze({
      ...e,
      attributes: Object.freeze(Object.fromEntries(Object.keys(e.attributes || {}).map((k, j) => [k, Object.values(scrubbed.events[i][j])[0]]))),
    })));
    const status = Object.freeze({ ...span.status, ...(scrubbed.status_message !== null ? { message: scrubbed.status_message } : {}) });

    const overrides = { attributes, events: newEvents, status };
    const view = new Proxy(span, {
      get(target, prop) {
        if (Object.prototype.hasOwnProperty.call(overrides, prop)) return overrides[prop];
        const v = Reflect.get(target, prop, target);
        return typeof v === 'function' ? v.bind(target) : v;
      },
      set() { return false; },
      defineProperty() { return false; },
      deleteProperty() { return false; },
    });
    return { span: view, count: report.findings.length, unresolved: report.potentialMisses.map((m) => m.path) };
  }

  forceFlush() { return this.downstream.forceFlush(); }
  shutdown() { return this.downstream.shutdown(); }
}

module.exports = { ScrubbingSpanProcessor };
