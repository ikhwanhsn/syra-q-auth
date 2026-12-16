/**
 * The Q-Auth server on web-standard Request and Response. It imports nothing from Node, so it runs in
 * Express (see express.ts), Next.js route handlers, Hono, edge runtimes and a browser tab.
 */
import {
  equalBytes, enrollMessage, type EnrollFields, type EnrollRequest, fromBase64, fromHex, ISSUED_AT_WINDOW_MS, KeySet,
  legacyMessage, NONCE_LENGTH, parseIssuedAt, parseSessionRequest, toBase58, toHex, verifyEd25519, verifyRotation,
  verifySession, walletBytes,
} from "@syra-q-auth/core";
import type { QAuthStore } from "./store.ts";
import { type SessionClaims, TokenIssuer } from "./token.ts";

export const CHALLENGE_TTL_MS = 60_000;
/** An SLH-DSA session is about 11 KB of base64, an ML-DSA rotation about 6 KB. */
export const MAX_BODY_BYTES = 32_768;
export const SIM_HEADER = "x-qauth-sim";
export const SIM_ED_UNTRUSTED = "ed_untrusted";

/** Why a request was refused. Goes to `onAttempt` only and is never sent to the caller. */
export type Reason =
  | "ok" | "malformed" | "stale" | "nonce" | "not_enrolled" | "already_enrolled" | "rotation" | "registry_unavailable"
  | "proof" | "pq_signature" | "ed_signature" | "ed_untrusted" | "token" | "pq_required" | "sim_token";

export interface Attempt {
  at: string;
  action: "enroll" | "session" | "legacy_session" | "access";
  wallet: string | null;
  accepted: boolean;
  reason: Reason;
  simulation: boolean;
}

export interface PqAuth {
  wallet: string;
  pqVerified: boolean;
  edVerified: boolean;
  sessionId: string;
}

/** `OnchainRegistry` from the core package fits this. */
export interface RootSource {
  /** The registered root, or null if the wallet has none. Throws if it cannot tell. */
  lookup(wallet: Uint8Array): Promise<{ root: Uint8Array; address?: Uint8Array } | null>;
}

export interface QAuthOptions {
  store: QAuthStore;
  /**
   * Read roots from the Solana PQ Key Registry. This server then takes no enrollments of its own: a
   * wallet registers once, onchain, and every app that reads the registry can sign it in.
   */
  registry?: RootSource;
  /** At least 32 bytes, from process.env.QAUTH_SESSION_SECRET. */
  sessionSecret: string;
  /** The audience clients sign for: your API's host name. */
  aud: string;
  /**
   * Honour the `X-QAuth-Sim: ed_untrusted` header. Off by default, and must stay off in
   * production: in the simulation a session needs no Ed25519 signature.
   */
  allowSimulation?: boolean;
  /** Called with the real outcome of every attempt. Holds no signature, key, nonce or token. */
  onAttempt?: (a: Attempt) => void;
  now?: () => number;
}

class Rejected extends Error {
  constructor(readonly reason: Reason) {
    super(reason);
  }
}

/** Turns any parse error into one reason, so malformed input cannot reach a 500. */
function parse<T>(f: () => T): T {
  try {
    return f();
  } catch {
    throw new Rejected("malformed");
  }
}

export const json = (status: number, body: unknown): Response =>
  new Response(JSON.stringify(body), {
    status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });

/** One answer for every refusal, so a caller cannot learn which check failed from the response. */
const refused = () => json(401, { error: "qauth_rejected" });

type Body = Record<string, unknown>;

async function readBody(request: Request): Promise<Body | Response> {
  if (Number(request.headers.get("content-length") ?? 0) > MAX_BODY_BYTES) return json(413, { error: "bad_request" });
  const text = await request.text();
  if (text.length > MAX_BODY_BYTES) return json(413, { error: "bad_request" });
  try {
    const body: unknown = JSON.parse(text);
    return typeof body === "object" && body !== null ? (body as Body) : json(400, { error: "bad_request" });
  } catch {
    return json(400, { error: "bad_request" });
  }
}

export function createQAuthEngine(options: QAuthOptions) {
  const { store, registry } = options;
  const { aud } = options;
  if (!aud) throw new Error("aud is required: the host name your clients sign in to");
  const now = options.now ?? Date.now;
  const tokens = new TokenIssuer(options.sessionSecret, aud);

  const isSim = (headers: Headers) =>
    options.allowSimulation === true && headers.get(SIM_HEADER)?.trim().toLowerCase() === SIM_ED_UNTRUSTED;

  const report = (sim: boolean, action: Attempt["action"], wallet: unknown, reason: Reason) => {
    let known: string | null = null;
    try {
      walletBytes(wallet);
      known = wallet as string;
    } catch {
      // Unvalidated input is not logged.
    }
    options.onAttempt?.({
      at: new Date(now()).toISOString(), action, wallet: known, accepted: reason === "ok", reason, simulation: sim,
    });
  };

  async function registeredRoot(wallet: string): Promise<Uint8Array | null> {
    if (!registry) {
      const found = await store.getEnrollment(wallet);
      return found ? fromHex(found.root, 32) : null;
    }
    try {
      return (await registry.lookup(walletBytes(wallet)))?.root ?? null;
    } catch {
      throw new Rejected("registry_unavailable"); // Fail closed.
    }
  }

  /** Freshness, then single use. The nonce is spent even if a later check fails. */
  async function spendNonce(wallet: string, nonce: string, issuedAt: string) {
    if (Math.abs(now() - parse(() => parseIssuedAt(issuedAt))) > ISSUED_AT_WINDOW_MS) throw new Rejected("stale");
    if (!(await store.consumeNonce(nonce, wallet, now()))) throw new Rejected("nonce");
  }

  const issue = (c: Pick<SessionClaims, "wallet" | "pqVerified" | "edVerified" | "sim">) => {
    const { token, claims } = tokens.issue(c, now());
    return {
      token,
      expiresAt: new Date(claims.exp).toISOString(),
      pqVerified: claims.pqVerified,
      edVerified: claims.edVerified,
      simulation: claims.sim,
    };
  };

  async function enroll(raw: Body, sim: boolean) {
    const body = raw as unknown as EnrollRequest;
    const { wallet, root, edSig } = parse(() => {
      KeySet.parse(body.keySet);
      fromHex(body.nonce, NONCE_LENGTH);
      return { wallet: walletBytes(body.wallet), root: fromHex(body.root, 32), edSig: fromBase64(body.edSig, 64) };
    });
    if (equalBytes(root, new Uint8Array(32))) throw new Rejected("malformed");
    await spendNonce(body.wallet, body.nonce, body.issuedAt);

    const fields: EnrollFields = {
      wallet: body.wallet, keySet: body.keySet, root: body.root, nonce: body.nonce, issuedAt: body.issuedAt,
    };
    const current = await store.getEnrollment(body.wallet);
    if (current) {
      // Ed25519 alone can never replace a root.
      if (!body.rotation) throw new Rejected("already_enrolled");
      if (!verifyRotation(body.rotation, fields, aud, fromHex(current.root, 32))) throw new Rejected("rotation");
    }
    if (sim) {
      // A first enrollment rests on Ed25519 alone, so it has no authority in the simulation.
      if (!current) throw new Rejected("ed_untrusted");
    } else if (!verifyEd25519(edSig, enrollMessage(fields), wallet)) {
      throw new Rejected("ed_signature");
    }
    const enrolledAt = new Date(now()).toISOString();
    const stored = await store.putEnrollment(
      { wallet: body.wallet, root: body.root, keySet: body.keySet, enrolledAt },
      current?.root ?? null,
    );
    if (!stored) throw new Rejected("already_enrolled");
    return { wallet: body.wallet, root: body.root, keySet: body.keySet, enrolledAt };
  }

  async function session(body: Body, sim: boolean) {
    const p = parse(() => parseSessionRequest(body));
    const wallet = toBase58(p.wallet);
    await spendNonce(wallet, toHex(p.nonce), p.issuedAt);
    const root = await registeredRoot(wallet);
    if (!root) throw new Rejected("not_enrolled");
    const checks = verifySession(p, root, aud);
    if (!checks.proof) throw new Rejected("proof");
    if (!checks.pq) throw new Rejected("pq_signature");
    if (!checks.ed && !sim) throw new Rejected("ed_signature");
    return issue({ wallet, pqVerified: true, edVerified: checks.ed && !sim, sim });
  }

  /** Stands in for today's "sign a message with your wallet" login. */
  async function legacySession(body: Body, sim: boolean) {
    const { wallet, address, nonce, issuedAt, sigEd } = parse(() => {
      fromHex(body.nonce, NONCE_LENGTH);
      return {
        wallet: walletBytes(body.wallet), address: body.wallet as string, nonce: body.nonce as string,
        issuedAt: body.issuedAt as string, sigEd: fromBase64(body.sigEd, 64),
      };
    });
    await spendNonce(address, nonce, issuedAt);
    if (sim) throw new Rejected("ed_untrusted");
    if (!verifyEd25519(sigEd, legacyMessage({ wallet: address, aud, nonce, issuedAt }), wallet)) throw new Rejected("ed_signature");
    return issue({ wallet: address, pqVerified: false, edVerified: true, sim: false });
  }

  async function challenge(wallet: string | null): Promise<Response> {
    try {
      walletBytes(wallet);
    } catch {
      return json(400, { error: "invalid_wallet" });
    }
    const nonce = toHex(crypto.getRandomValues(new Uint8Array(NONCE_LENGTH)));
    const expiresAt = now() + CHALLENGE_TTL_MS;
    await store.putNonce(nonce, wallet!, expiresAt, now());
    return json(200, { nonce, expiresAt: new Date(expiresAt).toISOString(), aud });
  }

  async function enrollment(wallet: string): Promise<Response> {
    if (!registry) {
      const found = await store.getEnrollment(wallet);
      return found ? json(200, { ...found, source: "server" }) : json(404, { error: "not_enrolled" });
    }
    let bytes: Uint8Array;
    try {
      bytes = walletBytes(wallet);
    } catch {
      return json(404, { error: "not_enrolled" });
    }
    try {
      const found = await registry.lookup(bytes);
      if (!found) return json(404, { error: "not_enrolled" });
      return json(200, {
        wallet, root: toHex(found.root), source: "solana", registry: found.address ? toBase58(found.address) : undefined,
      });
    } catch {
      return json(503, { error: "registry_unavailable" });
    }
  }

  const actions: Record<string, [Attempt["action"], (body: Body, sim: boolean) => Promise<object>]> = {
    ...(registry ? {} : { "/pq/enroll": ["enroll", enroll] as const }),
    "/pq/session": ["session", session],
    "/legacy/session": ["legacy_session", legacySession],
  } as Record<string, [Attempt["action"], (body: Body, sim: boolean) => Promise<object>]>;

  /** Answers the Q-Auth routes. Returns null for any other path, so a host app can go on. */
  async function handle(request: Request): Promise<Response | null> {
    const url = new URL(request.url);
    if (request.method === "GET") {
      if (url.pathname === "/pq/challenge") return challenge(url.searchParams.get("wallet"));
      const wallet = /^\/pq\/enrollment\/([1-9A-HJ-NP-Za-km-z]{1,64})$/.exec(url.pathname)?.[1];
      return wallet ? enrollment(wallet) : null;
    }
    const found = request.method === "POST" && Object.hasOwn(actions, url.pathname) ? actions[url.pathname] : undefined;
    if (!found) return null;
    const [action, run] = found;
    const body = await readBody(request);
    if (body instanceof Response) return body;
    const sim = isSim(request.headers);
    try {
      const result = await run(body, sim);
      report(sim, action, body.wallet, "ok");
      return json(200, result);
    } catch (e) {
      if (!(e instanceof Rejected)) throw e;
      report(sim, action, body.wallet, e.reason);
      return e.reason === "registry_unavailable" ? json(503, { error: "registry_unavailable" }) : refused();
    }
  }

  /**
   * Checks a request's bearer session. `pq: true` passes only sessions whose PQ signature was
   * verified. Returns the wallet, or the response to send.
   */
  function authenticate(headers: Headers, o: { pq: boolean }): PqAuth | Response {
    const bearer = /^Bearer ([A-Za-z0-9_.-]+)$/.exec(headers.get("authorization") ?? "")?.[1];
    const claims = bearer ? tokens.verify(bearer, now()) : null;
    const sim = isSim(headers);
    const reason: Reason = !claims
      ? "token"
      : claims.sim && !sim
        ? "sim_token"
        : !claims.pqVerified && o.pq
          ? "pq_required"
          : !claims.pqVerified && sim
            ? "ed_untrusted"
            : "ok";
    report(sim, "access", claims?.wallet, reason);
    if (reason !== "ok") return refused();
    const { wallet, pqVerified, edVerified, sessionId } = claims!;
    return { wallet, pqVerified, edVerified: edVerified && !sim, sessionId };
  }

  return { handle, authenticate };
}

export type QAuthEngine = ReturnType<typeof createQAuthEngine>;
