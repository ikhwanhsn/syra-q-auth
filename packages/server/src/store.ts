export interface Enrollment {
  wallet: string;
  /** hex */
  root: string;
  keySet: string;
  enrolledAt: string;
}

/**
 * Nonces, and enrollments when no onchain registry is used. Implementations must make `consumeNonce`
 * and `putEnrollment` atomic across every server instance that shares the store: single use and
 * "only the current root can be replaced" both depend on it.
 */
export interface QAuthStore {
  putNonce(nonce: string, wallet: string, expiresAt: number, now: number): Promise<void>;
  /** True exactly once, for the wallet the nonce was issued to and before it expires. */
  consumeNonce(nonce: string, wallet: string, now: number): Promise<boolean>;
  getEnrollment(wallet: string): Promise<Enrollment | null>;
  /** `replaces: null` inserts only if none exists. A root replaces only if it is still current. */
  putEnrollment(e: Enrollment, replaces: string | null): Promise<boolean>;
}

/** For one process, tests and the browser demo. Everything is lost when the process ends. */
export class MemoryStore implements QAuthStore {
  private readonly nonces = new Map<string, { wallet: string; expiresAt: number }>();
  private readonly enrollments = new Map<string, Enrollment>();

  async putNonce(nonce: string, wallet: string, expiresAt: number, now: number) {
    for (const [k, v] of this.nonces) if (v.expiresAt <= now) this.nonces.delete(k);
    this.nonces.set(nonce, { wallet, expiresAt });
  }

  async consumeNonce(nonce: string, wallet: string, now: number) {
    const found = this.nonces.get(nonce);
    if (!found || found.wallet !== wallet || found.expiresAt <= now) return false;
    return this.nonces.delete(nonce);
  }

  async getEnrollment(wallet: string) {
    return this.enrollments.get(wallet) ?? null;
  }

  async putEnrollment(e: Enrollment, replaces: string | null) {
    if ((this.enrollments.get(e.wallet)?.root ?? null) !== replaces) return false;
    this.enrollments.set(e.wallet, e);
    return true;
  }
}
