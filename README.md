# Trace Scrubber

**Debug your AI agents. Not your users' private lives.**

Agent traces (prompts, tool arguments, tool results, error messages) are where customer data quietly piles up. Every team that adds observability to its agents also copies emails, card numbers, SSNs and API keys into its trace store.

Trace Scrubber sanitizes agent execution traces **before** they're stored or shared. Engineers keep everything they need to debug (event order, timestamps, tool names, error codes, latencies), while sensitive values become consistent, opaque tokens. Only an authorized privacy admin can reveal an original value, and every attempt is recorded in a hash-chained audit log.

Track: **Reliability in Privacy Agents** (super{set} — Making Agents Reliable in the Enterprise, Dec 4 2026)

## Run it

```bash
npm install
npm run eval     # benchmark → eval/results.json
npm test         # 23 tests: engine, eval, auth, reveal, audit, export gate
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

OpenTelemetry span processor and Langfuse/LangSmith export hooks, so scrubbing happens inline before traces leave the service; NER detector; per-tenant keys; policy-as-code for which roles can reveal which types.
