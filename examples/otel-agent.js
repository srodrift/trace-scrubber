// A small support agent instrumented with the real OpenTelemetry API.
// All sensitive values are synthetic.
const { trace, context, SpanStatusCode, SpanKind } = require('@opentelemetry/api');

const SECRETS = {
  email: 'maria.gonzalez@example.com',
  card: '4111 1111 1111 1111',
  cardDashed: '4111-1111-1111-1111',
  ssn: '123-45-6789',
  phone: '(415) 555-0132',
  apiKey: 'sk_live_FAKEdemoKey00000000x',
  bearer: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzdXBwb3J0LWFnZW50In0.dGhpc2lzbm90YXJlYWxzaWduYXR1cmU',
  name: 'Maria Gonzalez',
};

/** Runs one agent turn; returns nothing. Spans: agent.run -> crm.lookup_customer, payments.refund (fails). */
function runSupportAgent(tracer, { withUnknownCredential = false } = {}) {
  const root = tracer.startSpan('agent.run', {
    kind: SpanKind.INTERNAL,
    attributes: {
      'agent.name': 'acme-support-agent',
      'gen_ai.request.model': 'claude-sonnet',
      'gen_ai.prompt': `Customer ${SECRETS.email} says card ${SECRETS.card} was double charged. Callback ${SECRETS.phone}.`,
    },
  });
  const ctx = trace.setSpan(context.active(), root);

  const lookup = tracer.startSpan('crm.lookup_customer', {
    kind: SpanKind.CLIENT,
    attributes: {
      'tool.name': 'crm.lookup_customer',
      'tool.args.email': SECRETS.email,
      'http.request.header.authorization': `Bearer ${SECRETS.bearer}`,
      'tool.result.customer_id': 'cus_8842',
      'tool.result.name': SECRETS.name,
      'tool.result.ssn': SECRETS.ssn,
      'tool.latency_ms': 467,
    },
  }, ctx);
  lookup.addEvent('crm.response', { 'response.summary': `Found ${SECRETS.name}, plan=pro`, 'response.bytes': 812 });
  lookup.setStatus({ code: SpanStatusCode.OK });
  lookup.end();

  const refund = tracer.startSpan('payments.refund', {
    kind: SpanKind.CLIENT,
    attributes: {
      'tool.name': 'payments.refund',
      'tool.args.customer_id': 'cus_8842',
      'tool.args.charge_id': 'ch_3PQ91',
      'tool.args.amount_usd': 49,
      'tool.args.api_key': SECRETS.apiKey,
      ...(withUnknownCredential ? { 'tool.args.vendor_credential': 'q7Lz2mX8vR1tB6nW4yC0pH5sJ9uA3kF' } : {}),
    },
  }, ctx);
  const err = new Error(`Refund rejected for card ${SECRETS.cardDashed}: charge older than 30 days`);
  err.name = 'CARD_DECLINED_REFUND_WINDOW';
  refund.recordException(err);
  refund.setStatus({ code: SpanStatusCode.ERROR, message: `CARD_DECLINED_REFUND_WINDOW for ${SECRETS.email}` });
  refund.end();

  root.setStatus({ code: SpanStatusCode.ERROR, message: 'Escalated: refund window exceeded' });
  root.end();
}

module.exports = { runSupportAgent, SECRETS };
