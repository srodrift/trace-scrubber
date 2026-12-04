// Pattern detectors. Order matters: most specific first.
// Each detector: { type, re (global), group (capture index holding the secret, 0 = whole match), validate? }

function luhn(digits) {
  let sum = 0, alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = +digits[i];
    if (alt) { n *= 2; if (n > 9) n -= 9; }
    sum += n; alt = !alt;
  }
  return sum % 10 === 0;
}

const DETECTORS = [
  { type: 'BEARER', re: /(Bearer\s+)([A-Za-z0-9\-._~+/]{8,}=*)/g, group: 2, label: 'Bearer token in auth header' },
  { type: 'JWT', re: /\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}/g, group: 0, label: 'JSON Web Token' },
  { type: 'API_KEY', re: /\bAKIA[0-9A-Z]{16}\b/g, group: 0, label: 'AWS access key ID' },
  { type: 'API_KEY', re: /\bgh[pousr]_[A-Za-z0-9]{36}\b/g, group: 0, label: 'GitHub token' },
  { type: 'API_KEY', re: /\bxox[abprs]-[A-Za-z0-9-]{10,}/g, group: 0, label: 'Slack token' },
  { type: 'API_KEY', re: /\b(?:sk|rk|pk)[-_](?:live[-_]|test[-_]|proj[-_]|ant[-_])?[A-Za-z0-9_-]{16,}/g, group: 0, label: 'Secret API key (sk-/rk-/pk- style)' },
  { type: 'EMAIL', re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, group: 0, label: 'Email address' },
  { type: 'SSN', re: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g, group: 0, label: 'US Social Security number' },
  {
    type: 'CREDIT_CARD', re: /\b(?:\d[ -]?){12,18}\d\b/g, group: 0, label: 'Payment card number (Luhn-valid)',
    validate: (v) => { const d = v.replace(/\D/g, ''); return d.length >= 13 && d.length <= 19 && luhn(d); },
    normalize: (v) => v.replace(/\D/g, ''),
  },
  { type: 'PHONE', re: /(?<![\w+])(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b/g, group: 0, label: 'US phone number',
    normalize: (v) => v.replace(/\D/g, '').replace(/^1(?=\d{10}$)/, '') },
];

// Field names whose entire value is sensitive regardless of content.
const SENSITIVE_KEYS = new Set([
  'password', 'passwd', 'secret', 'client_secret', 'apikey', 'api_key', 'access_token', 'refresh_token',
  'auth_token', 'authorization', 'ssn', 'social_security_number', 'dob', 'date_of_birth', 'card_number',
  'cvv', 'cvc', 'private_key', 'pin', 'account_number', 'routing_number', 'insurance_member_id', 'member_id',
]);
// Field names holding a person's name: scrubbed, and the learned value is propagated to free text.
const NAME_KEYS = new Set(['name', 'full_name', 'first_name', 'last_name', 'customer_name', 'patient_name', 'contact_name']);
const isNameKey = (k) => NAME_KEYS.has(String(k).toLowerCase().replace(/-/g, '_'));
const isSensitiveKey = (k) => SENSITIVE_KEYS.has(String(k).toLowerCase().replace(/-/g, '_'));

const TOKEN_RE = /\b(?:BEARER|JWT|API_KEY|EMAIL|SSN|CREDIT_CARD|PHONE|SECRET|NAME)_[0-9a-f]{10}\b/g;

// Heuristic for "potential misses": long, high-entropy, unrecognized strings.
function entropy(s) {
  const f = {};
  for (const c of s) f[c] = (f[c] || 0) + 1;
  return Object.values(f).reduce((h, n) => h - (n / s.length) * Math.log2(n / s.length), 0);
}
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T/;
function suspiciousFragments(str) {
  const out = [];
  for (let frag of str.split(/[\s"'`,;()<>[\]{}=]+/)) {
    frag = frag.replace(/[.:!?]+$/, '');
    if (/\.(js|ts|py|go|java|rb|cs)(:\d+)*$/.test(frag)) continue; // stack-trace file paths
    if (/[/\\]|^node:/.test(frag) && /:\d+(:\d+)?$/.test(frag)) continue; // stack-frame locations (e.g. node:internal/vm:209:10)
    if (/^[A-Za-z_$.<>]+$/.test(frag)) continue; // digit-free identifiers (function / class names)
    if (frag.length < 20 || UUID_RE.test(frag) || ISO_RE.test(frag) || /^https?:/.test(frag)) continue;
    if (new RegExp(`^${TOKEN_RE.source}$`).test(frag)) continue;
    const classes = [/[a-z]/, /[A-Z]/, /\d/].filter((r) => r.test(frag)).length;
    if (classes >= 2 && entropy(frag) >= 3.5) out.push(frag);
  }
  return out;
}

module.exports = { DETECTORS, isSensitiveKey, isNameKey, TOKEN_RE, suspiciousFragments, luhn };
