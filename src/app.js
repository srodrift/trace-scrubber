const express = require('express');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const { loadMaster, deriveKeys } = require('./keys');
const { scrubTrace } = require('./scrubber');
const { Vault } = require('./vault');
const { AuditLog } = require('./audit');
const { buildIncidentReport } = require('./incident');
const { buildCapsule } = require('./capsule');

// Demo identities. Role is decided ONLY by the server from the session, never by the client.
function demoUsers() {
  return {
    alex: { password: process.env.VIEWER_PASSWORD || 'viewer-demo', role: 'viewer', name: 'Alex (Engineer)' },
    sam: { password: process.env.ADMIN_PASSWORD || 'admin-demo', role: 'admin', name: 'Sam (Privacy Lead)' },
  };
}

const safeEqual = (a, b) => {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
};

function parseCookies(header = '') {
  return Object.fromEntries(header.split(';').map((c) => c.trim().split('=')).filter(([k]) => k).map(([k, ...v]) => [k, decodeURIComponent(v.join('='))]));
}

function createApp({ dataDir = path.join(__dirname, '..', '.data') } = {}) {
  const { tokenKey, vaultKey } = deriveKeys(loadMaster(dataDir));
  const vault = new Vault(vaultKey, path.join(dataDir, 'vault.json'));
  const audit = new AuditLog(path.join(dataDir, 'audit.jsonl'));
  const users = demoUsers();
  const sessions = new Map(); // sid -> { username, role, name }

  const app = express();
  app.disable('x-powered-by');
  // Shared scrubbing context, so in-process integrations (e.g. the OpenTelemetry
  // processor) tokenize with the same key and write to the same vault the reveal flow uses.
  app.locals.scrubContext = { tokenKey, vault };
  app.use(express.json({ limit: '5mb' }));

  app.use((req, _res, next) => {
    const sid = parseCookies(req.headers.cookie).ts_sid;
    req.user = sid ? sessions.get(sid) || null : null;
    req.sid = sid;
    next();
  });
  const requireUser = (req, res, next) => (req.user ? next() : res.status(401).json({ error: 'Sign in required' }));

  app.post('/api/login', (req, res) => {
    const { username, password } = req.body || {};
    const u = users[username];
    if (!u || !safeEqual(password || '', u.password)) return res.status(401).json({ error: 'Invalid credentials' });
    const sid = crypto.randomBytes(32).toString('hex');
    sessions.set(sid, { username, role: u.role, name: u.name });
    res.setHeader('Set-Cookie', `ts_sid=${sid}; HttpOnly; SameSite=Strict; Path=/`);
    res.json({ username, role: u.role, name: u.name });
  });
  app.post('/api/logout', (req, res) => {
    if (req.sid) sessions.delete(req.sid);
    res.setHeader('Set-Cookie', 'ts_sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
    res.json({ ok: true });
  });
  app.get('/api/me', (req, res) => res.json(req.user || null));

  app.get('/api/samples', (_req, res) => {
    const dir = path.join(__dirname, '..', 'samples');
    res.json(fs.readdirSync(dir).filter((f) => f.endsWith('.json')).map((f) => ({ id: f, trace: JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8')) })));
  });

  app.post('/api/scrub', requireUser, (req, res) => {
    const trace = req.body?.trace;
    if (!trace || typeof trace !== 'object') return res.status(400).json({ error: 'Body must be { "trace": <JSON object> }' });
    const result = scrubTrace(trace, { tokenKey, vault });
    vault.flush();
    res.json(result); // raw values are never returned; only tokens + report
  });

  // Export gate: refuse to hand out a "sanitized" trace while the scanner has unresolved flags.
  // An admin may override with a written justification; the override is audited.
  app.post('/api/export', requireUser, (req, res) => {
    const { trace, override, reason } = req.body || {};
    if (!trace || typeof trace !== 'object') return res.status(400).json({ error: 'Body must be { "trace": <JSON object> }' });
    const { scrubbed, report } = scrubTrace(trace, { tokenKey, vault });
    vault.flush();
    const unresolved = report.potentialMisses;
    if (!unresolved.length) return res.json({ status: 'clean', scrubbed });
    const base = { user: req.user.username, role: req.user.role, action: 'export_override', token: `${unresolved.length} unresolved`, reason: String(reason || '').slice(0, 500) };
    if (!override) {
      return res.status(409).json({ status: 'blocked', error: 'The scanner flagged values it could not classify. Review them before sharing.', unresolved });
    }
    if (req.user.role !== 'admin') {
      audit.append({ ...base, outcome: 'denied: insufficient role' });
      return res.status(403).json({ error: 'Only privacy admins can override an export block. This attempt was logged.', unresolved });
    }
    if (!reason || String(reason).trim().length < 10) {
      audit.append({ ...base, outcome: 'denied: missing justification' });
      return res.status(400).json({ error: 'A justification of at least 10 characters is required.', unresolved });
    }
    const entry = audit.append({ ...base, outcome: 'allowed' });
    res.json({ status: 'override', scrubbed, unresolved, auditSeq: entry.seq });
  });

  // Safe Incident Handoff: Markdown report built ONLY from the scrubbed trace.
  // Same gate as export: unresolved flags block it, and there is no override on this path.
  app.post('/api/incident', requireUser, (req, res) => {
    const { trace, ticket } = req.body || {};
    if (!trace || typeof trace !== 'object') return res.status(400).json({ error: 'Body must be { "trace": <JSON object> }' });
    const { scrubbed, report } = scrubTrace(trace, { tokenKey, vault });
    vault.flush();
    if (report.potentialMisses.length) {
      return res.status(409).json({ status: 'blocked', error: 'Incident report blocked: the scanner flagged values it could not classify. Resolve them before sharing.', unresolved: report.potentialMisses });
    }
    const safeTicket = typeof ticket === 'string' ? scrubTrace({ t: ticket.slice(0, 80) }, { tokenKey }).scrubbed.t : undefined;
    res.json({ status: 'ok', ...buildIncidentReport(scrubbed, report, { ticket: safeTicket }) });
  });

  // Privacy Flight Recorder: offline HTML investigation capsule, built only from the scrubbed trace.
  // Same gate as export / incident: unresolved flags -> 409, no HTML, no override.
  app.post('/api/capsule', requireUser, (req, res) => {
    const { trace, ticket } = req.body || {};
    if (!trace || typeof trace !== 'object') return res.status(400).json({ error: 'Body must be { "trace": <JSON object> }' });
    const { scrubbed, report } = scrubTrace(trace, { tokenKey, vault });
    vault.flush();
    if (report.potentialMisses.length) {
      return res.status(409).json({ status: 'blocked', error: 'Capsule blocked: the scanner flagged values it could not classify. Resolve them before sharing.', unresolved: report.potentialMisses });
    }
    const safeTicket = typeof ticket === 'string' ? scrubTrace({ t: ticket.slice(0, 80) }, { tokenKey }).scrubbed.t : undefined;
    res.json({ status: 'ok', ...buildCapsule(scrubbed, report, { ticket: safeTicket }) });
  });

  app.post('/api/reveal', requireUser, (req, res) => {
    const { token, reason } = req.body || {};
    const base = { user: req.user.username, role: req.user.role, action: 'reveal', token: String(token || ''), reason: String(reason || '').slice(0, 500) };
    if (req.user.role !== 'admin') {
      audit.append({ ...base, outcome: 'denied: insufficient role' });
      return res.status(403).json({ error: 'Only privacy admins can reveal values. This attempt was logged.' });
    }
    if (!reason || String(reason).trim().length < 10) {
      audit.append({ ...base, outcome: 'denied: missing justification' });
      return res.status(400).json({ error: 'A justification of at least 10 characters is required.' });
    }
    if (!vault.has(token)) {
      audit.append({ ...base, outcome: 'denied: unknown token' });
      return res.status(404).json({ error: 'Unknown token' });
    }
    const entry = audit.append({ ...base, outcome: 'allowed' }); // the revealed value is never written to the log
    res.json({ token, value: vault.get(token), auditSeq: entry.seq });
  });

  app.get('/api/audit', requireUser, (_req, res) => res.json({ entries: audit.list(), integrity: audit.verify() }));
  // Deliberately no PUT/PATCH/DELETE routes for the audit log.
  app.all('/api/audit', (_req, res) => res.status(405).json({ error: 'Audit log is append-only' }));

  app.get('/api/eval', (_req, res) => {
    const f = path.join(__dirname, '..', 'eval', 'results.json');
    if (!fs.existsSync(f)) return res.status(404).json({ error: 'Run `npm run eval` first' });
    res.json(JSON.parse(fs.readFileSync(f, 'utf8')));
  });

  app.use(express.static(path.join(__dirname, '..', 'public')));
  return app;
}

module.exports = { createApp };
