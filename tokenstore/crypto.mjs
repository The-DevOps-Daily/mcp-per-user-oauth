// AES-256-GCM envelope. The AAD binds each ciphertext to its user and
// provider, so a row copied onto another user fails to decrypt.
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

export function loadKeys(spec) {
  // spec: "kid1:base64key,kid2:base64key"; the first one encrypts.
  const keys = new Map();
  for (const part of spec.split(',')) {
    const [kid, b64] = part.split(':');
    const key = Buffer.from(b64, 'base64');
    if (key.length !== 32) throw new Error(`key ${kid} must be 32 bytes`);
    keys.set(kid, key);
  }
  return { current: [...keys.keys()][0], keys };
}

export function seal(keyring, plaintext, aad) {
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', keyring.keys.get(keyring.current), iv);
  c.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([c.update(plaintext, 'utf8'), c.final()]);
  return { kid: keyring.current, iv, ct, tag: c.getAuthTag() };
}

export function open(keyring, { kid, iv, ct, tag }, aad) {
  const key = keyring.keys.get(kid);
  if (!key) throw new Error(`unknown key id ${kid}`);
  const d = createDecipheriv('aes-256-gcm', key, iv);
  d.setAAD(Buffer.from(aad));
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]).toString('utf8');
}
