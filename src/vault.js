// Encrypted token -> original value store (AES-256-GCM, local file).
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

class Vault {
  constructor(vaultKey, file) {
    this.key = vaultKey;
    this.file = file;
    this.entries = file && fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : {};
  }
  put(token, type, value) {
    if (this.entries[token]) return;
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv('aes-256-gcm', this.key, iv);
    c.setAAD(Buffer.from(token));
    const ct = Buffer.concat([c.update(String(value), 'utf8'), c.final()]);
    this.entries[token] = { type, iv: iv.toString('hex'), tag: c.getAuthTag().toString('hex'), ct: ct.toString('hex') };
    this.dirty = true;
  }
  has(token) { return Boolean(this.entries[token]); }
  get(token) {
    const e = this.entries[token];
    if (!e) return null;
    const d = crypto.createDecipheriv('aes-256-gcm', this.key, Buffer.from(e.iv, 'hex'));
    d.setAAD(Buffer.from(token));
    d.setAuthTag(Buffer.from(e.tag, 'hex'));
    return Buffer.concat([d.update(Buffer.from(e.ct, 'hex')), d.final()]).toString('utf8');
  }
  flush() {
    if (!this.file || !this.dirty) return;
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    fs.writeFileSync(this.file, JSON.stringify(this.entries), { mode: 0o600 });
    this.dirty = false;
  }
}

module.exports = { Vault };
