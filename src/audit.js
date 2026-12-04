// Append-only, hash-chained audit log (JSONL).
// Tamper-EVIDENT, not tamper-proof: anyone with filesystem access can rewrite the
// file, but any edit breaks the hash chain and verify() reports where.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const GENESIS = '0'.repeat(64);
const hashEntry = (prevHash, body) =>
  crypto.createHash('sha256').update(prevHash + JSON.stringify(body)).digest('hex');

class AuditLog {
  constructor(file) {
    this.file = file;
    fs.mkdirSync(path.dirname(file), { recursive: true });
    if (!fs.existsSync(file)) fs.writeFileSync(file, '');
  }
  list() {
    return fs.readFileSync(this.file, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
  }
  append({ user, role, action, token, reason, outcome }) {
    const entries = this.list();
    const prevHash = entries.length ? entries[entries.length - 1].hash : GENESIS;
    const body = { seq: entries.length + 1, at: new Date().toISOString(), user, role, action, token, reason, outcome };
    const entry = { ...body, prevHash, hash: hashEntry(prevHash, body) };
    fs.appendFileSync(this.file, JSON.stringify(entry) + '\n');
    return entry;
  }
  verify() {
    let prev = GENESIS;
    const entries = this.list();
    for (const e of entries) {
      const { prevHash, hash, ...body } = e;
      if (prevHash !== prev || hashEntry(prev, body) !== hash) return { ok: false, brokenAt: e.seq, total: entries.length };
      prev = hash;
    }
    return { ok: true, total: entries.length };
  }
}

module.exports = { AuditLog };
