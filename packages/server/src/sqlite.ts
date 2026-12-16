import { DatabaseSync } from "node:sqlite";
import type { Enrollment, QAuthStore } from "./store.ts";

/**
 * SQLite store built into Node. It survives restarts and is safe for several processes on one host.
 * Several hosts need a shared database behind the same interface.
 */
export class SqliteStore implements QAuthStore {
  private readonly db: DatabaseSync;

  constructor(path: string) {
    this.db = new DatabaseSync(path);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA busy_timeout = 2000;
      CREATE TABLE IF NOT EXISTS nonces (
        nonce TEXT PRIMARY KEY, wallet TEXT NOT NULL, expires_at INTEGER NOT NULL
      ) STRICT;
      CREATE INDEX IF NOT EXISTS nonces_expiry ON nonces (expires_at);
      CREATE TABLE IF NOT EXISTS enrollments (
        wallet TEXT PRIMARY KEY, root TEXT NOT NULL, key_set TEXT NOT NULL, enrolled_at TEXT NOT NULL
      ) STRICT;
    `);
  }

  async putNonce(nonce: string, wallet: string, expiresAt: number, now: number) {
    this.db.prepare("DELETE FROM nonces WHERE expires_at <= ?").run(now);
    this.db.prepare("INSERT INTO nonces (nonce, wallet, expires_at) VALUES (?, ?, ?)").run(nonce, wallet, expiresAt);
  }

  async consumeNonce(nonce: string, wallet: string, now: number) {
    const r = this.db
      .prepare("DELETE FROM nonces WHERE nonce = ? AND wallet = ? AND expires_at > ?")
      .run(nonce, wallet, now);
    return Number(r.changes) === 1;
  }

  async getEnrollment(wallet: string) {
    const row = this.db
      .prepare("SELECT wallet, root, key_set AS keySet, enrolled_at AS enrolledAt FROM enrollments WHERE wallet = ?")
      .get(wallet);
    return row ? ({ ...row } as unknown as Enrollment) : null;
  }

  async putEnrollment(e: Enrollment, replaces: string | null) {
    const r =
      replaces === null
        ? this.db
            .prepare("INSERT INTO enrollments (wallet, root, key_set, enrolled_at) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING")
            .run(e.wallet, e.root, e.keySet, e.enrolledAt)
        : this.db
            .prepare("UPDATE enrollments SET root = ?, key_set = ?, enrolled_at = ? WHERE wallet = ? AND root = ?")
            .run(e.root, e.keySet, e.enrolledAt, e.wallet, replaces);
    return Number(r.changes) === 1;
  }

  close() {
    this.db.close();
  }
}
