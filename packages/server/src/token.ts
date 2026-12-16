import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { base64urlnopad } from "@scure/base";
import { equalBytes } from "@syra-q-auth/core";

export const SESSION_TTL_MS = 15 * 60_000;

export interface SessionClaims {
  v: 1;
  wallet: string;
  aud: string;
  /** milliseconds since the epoch */
  exp: number;
  pqVerified: boolean;
  edVerified: boolean;
  /** Issued while Ed25519 was simulated as broken. Never valid outside the simulation. */
  sim: boolean;
  sessionId: string;
}

const utf8 = (s: string) => new TextEncoder().encode(s);

/**
 * Bearer tokens: base64url(JSON claims) "." base64url(HMAC-SHA256). A symmetric MAC is not exposed
 * to Shor's algorithm, so the token itself needs no post-quantum signature.
 */
export class TokenIssuer {
  private readonly secret: Uint8Array;

  constructor(secret: string, private readonly aud: string) {
    this.secret = utf8(secret);
    if (this.secret.length < 32) throw new Error("QAUTH_SESSION_SECRET must be at least 32 bytes");
  }

  private mac(payload: string) {
    return hmac(sha256, this.secret, utf8(`syra-q-auth/v1/token.${payload}`));
  }

  issue(c: Pick<SessionClaims, "wallet" | "pqVerified" | "edVerified" | "sim">, now: number) {
    const claims: SessionClaims = { v: 1, ...c, aud: this.aud, exp: now + SESSION_TTL_MS, sessionId: crypto.randomUUID() };
    const payload = base64urlnopad.encode(utf8(JSON.stringify(claims)));
    return { token: `${payload}.${base64urlnopad.encode(this.mac(payload))}`, claims };
  }

  verify(token: string, now: number): SessionClaims | null {
    if (token.length > 1024) return null;
    const [payload, mac, extra] = token.split(".");
    if (!payload || !mac || extra !== undefined) return null;
    try {
      if (!equalBytes(base64urlnopad.decode(mac), this.mac(payload))) return null;
      const claims = JSON.parse(new TextDecoder().decode(base64urlnopad.decode(payload))) as SessionClaims;
      if (claims.v !== 1 || claims.aud !== this.aud || !(claims.exp > now)) return null;
      return claims;
    } catch {
      return null;
    }
  }
}
