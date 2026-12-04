// Key management: one master secret, two independent derived keys (HKDF).
// - tokenKey: deterministic HMAC tokenization
// - vaultKey: AES-256-GCM encryption of the reveal vault
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

function loadMaster(dataDir) {
  if (process.env.TRACE_SCRUBBER_MASTER_KEY) {
    return Buffer.from(process.env.TRACE_SCRUBBER_MASTER_KEY, 'hex');
  }
  const file = path.join(dataDir, 'master.key');
  if (fs.existsSync(file)) return Buffer.from(fs.readFileSync(file, 'utf8').trim(), 'hex');
  fs.mkdirSync(dataDir, { recursive: true });
  const key = crypto.randomBytes(32);
  fs.writeFileSync(file, key.toString('hex'), { mode: 0o600 });
  return key;
}

function deriveKeys(master) {
  const derive = (info) => Buffer.from(crypto.hkdfSync('sha256', master, Buffer.alloc(0), info, 32));
  return { tokenKey: derive('trace-scrubber/tokenize/v1'), vaultKey: derive('trace-scrubber/vault/v1') };
}

module.exports = { loadMaster, deriveKeys };
