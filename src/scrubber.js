// Recursive trace sanitizer. Never alters keys, numbers, booleans, or structure;
// only replaces sensitive string content with deterministic HMAC tokens.
const crypto = require('crypto');
const { DETECTORS, isSensitiveKey, isNameKey, suspiciousFragments, TOKEN_RE } = require('./detectors');
const isToken = (v) => new RegExp(`^${TOKEN_RE.source}$`).test(String(v));

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// Pass 1: learn sensitive values from structured fields so we can also remove them from free text
// (e.g. a customer name returned by a CRM tool and repeated in the user's message).
function learnValues(node, known, key) {
  if (Array.isArray(node)) return node.forEach((v) => learnValues(v, known, key));
  if (node && typeof node === 'object') return Object.entries(node).forEach(([k, v]) => learnValues(v, known, k));
  if (node === null || node === undefined || key === undefined) return;
  const v = String(node);
  if (v.length < 3 || isToken(v)) return;
  if (isNameKey(key)) known.push({ type: 'NAME', value: v, label: `Name learned from field "${key}"` });
  else if (isSensitiveKey(key) && v.length >= 6) known.push({ type: 'SECRET', value: v, label: `Value learned from field "${key}"` });
}

function makeTokenizer(tokenKey) {
  return (type, value) =>
    `${type}_${crypto.createHmac('sha256', tokenKey).update(`${type}:${value}`).digest('hex').slice(0, 10)}`;
}

function scrubString(str, path, ctx) {
  let out = str;
  for (const k of ctx.known) {
    if (!out.includes(k.value)) continue;
    const token = ctx.tokenize(k.type, k.value);
    out = out.replace(new RegExp(escapeRe(k.value), 'g'), () => { ctx.record(path, k.type, token, k.value, k.label); return token; });
  }
  for (const d of DETECTORS) {
    out = out.replace(d.re, (...args) => {
      const match = args[0];
      const value = d.group ? args[d.group] : match;
      if (d.validate && !d.validate(value)) return match;
      const token = ctx.tokenize(d.type, d.normalize ? d.normalize(value) : value);
      ctx.record(path, d.type, token, value, d.label);
      return match.replace(value, token);
    });
  }
  for (const frag of suspiciousFragments(out)) {
    ctx.potentialMisses.push({ path, preview: `${frag.slice(0, 4)}…(${frag.length} chars)`, reason: 'High-entropy string not matched by any detector' });
  }
  return out;
}

function walk(node, path, ctx, parentKey) {
  if (Array.isArray(node)) return node.map((v, i) => walk(v, `${path}[${i}]`, ctx, parentKey));
  if (node && typeof node === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(node)) {
      const p = path ? `${path}.${k}` : k;
      if ((isSensitiveKey(k) || isNameKey(k)) && v !== null && typeof v !== 'object' && !isToken(v)) {
        const type = isNameKey(k) ? 'NAME' : 'SECRET';
        const token = ctx.tokenize(type, String(v));
        ctx.record(p, type, token, String(v), `Sensitive field "${k}"`);
        out[k] = token;
      } else {
        out[k] = walk(v, p, ctx, k);
      }
    }
    return out;
  }
  if (typeof node === 'string') return scrubString(node, path, ctx);
  return node;
}

function collectStructure(trace) {
  const events = Array.isArray(trace?.events) ? trace.events : [];
  return {
    eventCount: events.length,
    timestamps: events.map((e) => e.timestamp ?? null),
    eventTypes: events.map((e) => e.type ?? null),
    toolNames: events.map((e) => e.tool ?? null).filter(Boolean),
    errorCodes: events.map((e) => e.error?.code ?? null).filter(Boolean),
  };
}

/**
 * @param {object} trace parsed JSON trace
 * @param {{tokenKey: Buffer, vault?: {put(token, value)}}} opts
 */
function scrubTrace(trace, { tokenKey, vault } = {}) {
  if (!tokenKey) throw new Error('tokenKey required');
  const findings = [];
  const ctx = {
    tokenize: makeTokenizer(tokenKey),
    potentialMisses: [],
    known: [],
    record(path, type, token, value, label) {
      findings.push({ path, type, token, label });
      if (vault) vault.put(token, type, value);
    },
  };
  learnValues(trace, ctx.known);
  ctx.known.sort((a, b) => b.value.length - a.value.length);
  const scrubbed = walk(trace, '', ctx);
  const before = collectStructure(trace);
  const after = collectStructure(scrubbed);
  const counts = {};
  for (const f of findings) counts[f.type] = (counts[f.type] || 0) + 1;
  return {
    scrubbed,
    report: {
      findings,
      counts,
      uniqueValues: new Set(findings.map((f) => f.token)).size,
      potentialMisses: ctx.potentialMisses,
      preserved: {
        eventCount: before.eventCount === after.eventCount,
        timestamps: JSON.stringify(before.timestamps) === JSON.stringify(after.timestamps),
        eventTypes: JSON.stringify(before.eventTypes) === JSON.stringify(after.eventTypes),
        toolNames: JSON.stringify(before.toolNames) === JSON.stringify(after.toolNames),
        errorCodes: JSON.stringify(before.errorCodes) === JSON.stringify(after.errorCodes),
        validJson: (() => { try { JSON.parse(JSON.stringify(scrubbed)); return true; } catch { return false; } })(),
      },
      structure: after,
      disclaimer: 'Pattern-based detection. Findings are values we matched; "potential misses" are heuristics for human review. This is not a guarantee that no sensitive data remains.',
    },
  };
}

module.exports = { scrubTrace, makeTokenizer };
