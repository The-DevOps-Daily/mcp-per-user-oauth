// Per-user token store on SQLite. One row per (user, provider) holding the
// encrypted access and refresh tokens, plus single-use OAuth states.
import { DatabaseSync } from 'node:sqlite';
import { seal, open } from './crypto.mjs';

export class TokenStore {
  constructor(path, keyring) {
    this.db = new DatabaseSync(path);
    this.keyring = keyring;
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS tokens (
        user_id TEXT NOT NULL, provider TEXT NOT NULL,
        kid TEXT NOT NULL, iv BLOB NOT NULL, ct BLOB NOT NULL, tag BLOB NOT NULL,
        expires_at INTEGER, refresh_expires_at INTEGER,
        login TEXT, scopes TEXT, updated_at INTEGER NOT NULL,
        revocation_pending INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (user_id, provider));
      CREATE TABLE IF NOT EXISTS oauth_states (
        state TEXT PRIMARY KEY, user_id TEXT NOT NULL, provider TEXT NOT NULL,
        verifier TEXT NOT NULL, binding_hash TEXT NOT NULL, created_at INTEGER NOT NULL);`);
    this.qGet = this.db.prepare('SELECT * FROM tokens WHERE user_id = ? AND provider = ?');
    // A new consent replaces the row and clears a pending revocation.
    this.qConsent = this.db.prepare(`INSERT INTO tokens VALUES (?,?,?,?,?,?,?,?,?,?,?,0)
      ON CONFLICT(user_id, provider) DO UPDATE SET kid=excluded.kid, iv=excluded.iv,
      ct=excluded.ct, tag=excluded.tag, expires_at=excluded.expires_at,
      refresh_expires_at=excluded.refresh_expires_at, login=excluded.login,
      scopes=excluded.scopes, updated_at=excluded.updated_at, revocation_pending=0`);
    // A refresh only updates an existing row: it never brings back a deleted
    // row and never clears a pending revocation.
    this.qRefresh = this.db.prepare(`UPDATE tokens SET kid=?, iv=?, ct=?, tag=?, expires_at=?,
      refresh_expires_at=?, updated_at=? WHERE user_id=? AND provider=?`);
    // Drops a rejected token only if nobody changed the row since it was read
    // (same ciphertext) and no revocation is pending.
    this.qDelIf = this.db.prepare(`DELETE FROM tokens WHERE user_id=? AND provider=?
      AND revocation_pending=0 AND ct=?`);
    this.qPending = this.db.prepare('UPDATE tokens SET revocation_pending=1 WHERE user_id=? AND provider=?');
    this.qDel = this.db.prepare('DELETE FROM tokens WHERE user_id = ? AND provider = ?');
    this.qState = this.db.prepare('INSERT INTO oauth_states VALUES (?,?,?,?,?,?)');
    this.qTake = this.db.prepare('DELETE FROM oauth_states WHERE state = ? RETURNING *');
  }

  aad(userId, provider) {
    return `${provider}\u0000${userId}`;
  }

  seal(userId, provider, t) {
    const secret = JSON.stringify({ access_token: t.access_token, refresh_token: t.refresh_token ?? null });
    return seal(this.keyring, secret, this.aad(userId, provider));
  }

  putConsent(userId, provider, t) {
    const s = this.seal(userId, provider, t);
    this.qConsent.run(userId, provider, s.kid, s.iv, s.ct, s.tag, t.expires_at ?? null,
      t.refresh_expires_at ?? null, t.login ?? null, t.scopes ?? null, Date.now());
  }

  // Returns false if the row is gone (revoked or deleted meanwhile).
  putRefresh(userId, provider, t) {
    const s = this.seal(userId, provider, t);
    return this.qRefresh.run(s.kid, s.iv, s.ct, s.tag, t.expires_at ?? null, t.refresh_expires_at ?? null,
      Date.now(), userId, provider).changes === 1;
  }

  markRevocationPending(userId, provider) {
    return this.qPending.run(userId, provider).changes === 1;
  }

  get(userId, provider) {
    const row = this.qGet.get(userId, provider);
    if (!row) return null;
    const secret = JSON.parse(open(this.keyring, row, this.aad(userId, provider)));
    return { ...secret, expires_at: row.expires_at, refresh_expires_at: row.refresh_expires_at,
      login: row.login, scopes: row.scopes, kid: row.kid, version: row.ct, revocation_pending: row.revocation_pending === 1 };
  }

  deleteIfUnchanged(userId, provider, version) {
    return this.qDelIf.run(userId, provider, version).changes === 1;
  }

  delete(userId, provider) {
    return this.qDel.run(userId, provider).changes;
  }

  rawRow(userId, provider) {
    return this.qGet.get(userId, provider);
  }

  saveState(state, userId, provider, verifier, bindingHash) {
    this.qState.run(state, userId, provider, verifier, bindingHash, Date.now());
  }

  // Single use: the row is deleted as it is read. 10-minute lifetime.
  takeState(state) {
    const row = this.qTake.get(state);
    if (!row || Date.now() - row.created_at > 10 * 60_000) return null;
    return row;
  }
}
