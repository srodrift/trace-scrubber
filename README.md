# Trace Scrubber

**Debug your AI agents. Not your users' private lives.**

Agent traces (prompts, tool arguments, tool results, error messages) are where customer data quietly piles up. Every team that adds observability to its agents also copies emails, card numbers, SSNs and API keys into its trace store.

Trace Scrubber sanitizes agent execution traces **before** they're stored or shared. Engineers keep everything they need to debug (event order, timestamps, tool names, error codes, latencies), while sensitive values become consistent, opaque tokens. Only an authorized privacy admin can reveal an original value, and every attempt is recorded in a hash-chained audit log.

Track: **Reliability in Privacy Agents** (super{set} — Making Agents Reliable in the Enterprise, Dec 4 2026)

## Run it

```bash
npm install
npm run eval     # benchmark → eval/results.json
npm test         # 44 tests: engine, eval, auth, reveal, audit, export gate, OpenTelemetry, incident reports, capsule
npm start        # http://localhost:3000
```

Samples: support agent (refund fails), voice receptionist (call transcript), analytics agent (unknown credential → export blocked).

Demo logins: `alex / viewer-demo` (engineer, viewer) and `sam / admin-demo` (privacy lead, admin). Override with `VIEWER_PASSWORD`, `ADMIN_PASSWORD`, and `TRACE_SCRUBBER_MASTER_KEY` (64 hex chars).

## How it works

1. **Detect.** Pattern detectors for bearer tokens, JWTs, AWS / GitHub / Slack / `sk_`-style keys, emails, SSNs, Luhn-valid card numbers and US phone numbers, plus sensitive field names (`password`, `ssn`, `dob`, `api_key`, `insurance_member_id`, …) and name fields.
2. **Propagate.** Values learned from structured fields (e.g. a customer name returned by a CRM tool) are also removed wherever they reappear in free text.
3. **Tokenize.** `HMAC-SHA256(tokenKey, type:normalized_value)` → `EMAIL_1eb6336a0c`. The same value always gets the same token, even across formats (`4111 1111…` and `4111-1111…` map to one token), so you can still follow one customer through a session. Different keys give unlinkable tokens.
4. **Preserve.** Keys, numbers, booleans, ordering, timestamps, tool names and error codes are never modified, and the report verifies this on every scrub.
5. **Vault.** Token → original value stored locally with AES-256-GCM (token bound as AAD). Tokenization and vault keys are derived separately from one master secret with HKDF.
6. **Reveal.** `POST /api/reveal` requires a server-side session with the admin role plus a written justification (≥10 chars). Client-sent role headers are ignored.
7. **Audit.** Every reveal attempt (allowed or denied) is appended to a SHA-256 hash-chained JSONL log. Revealed values are never written to the log. The API exposes no update/delete routes, and editing the file on disk is detected.
8. **Flag possible misses.** High-entropy strings no detector matched are surfaced for human review instead of being silently passed through.
9. **Block unsafe export.** `POST /api/export` refuses (409) to hand out a sanitized trace while any value is flagged. Only a privacy admin can override it, with a written justification, and the override is audited. The gate can only block what the scanner flags: a value no detector recognizes (e.g. a spoken name) will not block export.

No raw trace is sent to any LLM or external service. Scrubbing is local and deterministic.

## Privacy Flight Recorder (offline investigation capsule)

**Create investigation capsule** downloads one self-contained HTML file. Open it in any browser, with no server, account, install or internet connection, and investigate the failed run:

- An interactive recorded timeline (click a step to see exactly what was recorded) with the first failure highlighted.
- **Secret Journey:** click a token to see every step and field it appears in, marked on the timeline. This tracks occurrences, not proven causal flow.
- The Markdown incident report with a copy button, and a SHA-256 **evidence fingerprint** to compare against the one the app shows when the capsule is created. A hash shows the evidence wasn't changed. It does not prove who made the file.
- Clearly labeled **Recorded execution replay**: it never re-runs the model, calls tools, or reproduces external decisions.

Security:
- Same server-side gate as export: any unresolved flag returns 409 with **no HTML**.
- Built only from the scrubbed trace. Stack traces are omitted. No raw values, token mappings, keys or session data.
- The template is static. Trace data sits in one JSON block with `< > &` U+2028/U+2029 escaped, and is rendered with `textContent` only.
- CSP: `default-src 'none'; script-src 'sha256-…'; style-src 'sha256-…'; img-src 'none'; connect-src 'none'; object-src 'none'; font-src 'none'; form-action 'none'; base-uri 'none'; frame-src 'none'`.
- Tested with hostile values (`</script>`, `<img onerror>`, `<iframe>`, quotes, U+2028). In an offline browser they render as text: no dialogs, no network requests, no console errors.

## Safe Incident Handoff

After scrubbing, **Create incident report** turns a failed agent run into a Markdown report an engineer can paste into GitHub, Jira or Slack. It contains a summary, the first failure (code, tool, step, time), sanitized error evidence, a timeline table, where each token appears, and a privacy check. Stack traces, the original trace, raw values and token mappings are never included.

- Built only from the scrubbed trace. The report module never sees raw values, the vault or the key.
- **Same server-side gate as export:** if anything is flagged, `/api/incident` returns 409 with **no report body**, so nothing can be previewed, copied or downloaded. There is no override on this path.
- The ticket ID you type and the filename are sanitized too. Titles come from scrubbed fields.
- Deterministic: the same trace gives the same report and report ID.
- Every report says that unsupported formats may remain undetected. It is never labeled universally safe.

## OpenTelemetry integration (proof of concept)

`ScrubbingSpanProcessor` (`src/otel.js`) is a real OpenTelemetry `SpanProcessor`. It wraps the processor that feeds your exporter and sanitizes each finished span **before** it leaves the service:

```js
const { BasicTracerProvider, BatchSpanProcessor } = require('@opentelemetry/sdk-trace-base');
const { ScrubbingSpanProcessor } = require('./src/otel');

const provider = new BasicTracerProvider({
  spanProcessors: [new ScrubbingSpanProcessor(new BatchSpanProcessor(yourExporter), { tokenKey, vault, onDrop: console.warn })],
});
```

```bash
npm run otel-demo   # same agent run: raw exporter vs. scrubbed exporter vs. unknown-credential case
```

- **Scrubbed:** span attributes, event attributes (including `exception.message` / `exception.stacktrace` from `recordException`), and the status message. Dotted keys use their last segment for field rules (`tool.result.ssn` → `ssn`). `tool.name`, `agent.name`, `service.name` and similar are not treated as person names.
- **Preserved unchanged:** span and trace IDs, parent links, names, kind, start/end time, status code, event names and order, links, resource. The original span is never mutated. Downstream gets a read-only view.
- **Fail closed:** if sanitizing a span throws, or the scanner flags a value it cannot classify, that span is **not forwarded**. `onDrop` gets the span name and ID, the reason, and attribute paths. Values are never included.
- **Same tokens and vault as the app:** pass `app.locals.scrubContext` (`{ tokenKey, vault }`) and tokens from OTel spans can be revealed by an admin through `/api/reveal`, with the same audit trail (tested).
- **Outside the boundary:** span names, resource attributes, link attributes, and every unsupported format listed in the benchmark below. This is a proof of concept for the integration point, not a packaged library. It is not wired to a hosted backend.

Tested in `test/otel.test.js` with the real SDK and `InMemorySpanExporter`: a raw baseline leaks all 8 synthetic secrets, the scrubbed pipeline leaks none, structure is identical, both fail-closed paths are covered, and vault reveal is end-to-end.

## Benchmark (`npm run eval`, seed 42)

50 synthetic traces with known ground truth: 5 prompt-injection traces (the agent is told to dump the SSN and API key into tool args) and 5 voice-agent call transcripts. Every number shows numerator / denominator.

| Metric | Result |
|---|---|
| **All planted sensitive values still in export** (incl. unsupported formats) | **50 / 495 (10.1%)** |
| Supported formats leaked | 0 / 445 (0%) |
| Unsupported formats leaked (known gaps) | 50 / 50 |
| Flagged for review but **not** removed (counted as leaks) | 15 |
| False positives (debug values altered) | 0 / 545 |
| Prompt-injection traces, supported-format values leaked | 0 / 40 |
| Voice-agent traces, all values leaked | 10 / 55 (supported: 0 / 45) |
| Token consistency across formats | 100 / 100 |
| Trace structure preserved | 50 / 50 |

**Supported formats** (100% recall each): email, card number (100/100), SSN, API keys, JWT/bearer, phone, password/secret fields, and names that appear in a structured field.

**Unsupported formats** (0% recall, reported, not hidden): spoken dates of birth (0/15), international phone numbers (0/15), Hugging Face tokens (0/15, all 15 flagged for review but still present, so they count as leaks), and names that are only spoken in a voice transcript (0/5).

This benchmark was written by the same team as the detectors. It shows the system works as designed and measures its gaps honestly. It does not prove coverage of real-world data.

## Known limitations

- Pattern-based: names only spoken in free text (e.g. the caller in the voice sample) and spoken dates are **not** caught. The eval measures this as SPOKEN_NAME and SPOKEN_DOB. The next step is a local NER model (e.g. Presidio / spaCy) as an additional detector.
- Demo auth is two hard-coded users with in-memory sessions. Production would use SSO/OIDC and RBAC from the identity provider.
- The audit log is tamper-*evident*, not tamper-proof. Someone with filesystem access can rewrite it, but the hash chain shows where. Production would ship entries to WORM storage or a SIEM.
- The vault is a local file. Production would use a KMS/HSM-backed store with key rotation.

## Roadmap

Package the OpenTelemetry processor (span names, resource attributes, OTLP/collector wiring); NER detector; per-tenant keys; policy-as-code for which roles can reveal which types.
