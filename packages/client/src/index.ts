import { ed25519 } from "@noble/curves/ed25519.js";
import {
  assertKats, buildEnrollRequest, buildLegacyRequest, buildSessionRequest, type Commitment, DEFAULT_KEY_SET,
  deriveCommitment, deriveCommitmentFor, deriveKey, getScheme, KeySet, ML_DSA_44, type OnchainRegistry, passphraseSecret,
  type RegistryRecord, signSessionRequest, toBase58, toTransaction, walletBytes, walletFromKeypair,
} from "@syra-q-auth/core";

export interface ClientOptions {
  baseUrl: string;
  /**
   * The service you mean to sign in to, "api.syraa.fun" by default. The client refuses a challenge
   * for any other audience, so a server you visit cannot pass your signature on to another one.
   */
  aud?: string;
  fetch?: typeof fetch;
  /** Extra headers, for example the simulation switch on a demo server. */
  headers?: Record<string, string>;
}

export interface QAuthSession {
  token: string;
  expiresAt: string;
  pqVerified: boolean;
  edVerified: boolean;
  simulation: boolean;
}

export class QAuthError extends Error {
  constructor(readonly status: number, path: string) {
    super(`${path} was refused with HTTP ${status}`);
  }
}

async function call<T>(o: ClientOptions, path: string, body?: object): Promise<T> {
  const res = await (o.fetch ?? fetch)(new URL(path, o.baseUrl), {
    method: body ? "POST" : "GET",
    headers: { ...o.headers, ...(body ? { "content-type": "application/json" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) throw new QAuthError(res.status, path.split("?")[0]!);
  return (await res.json()) as T;
}

async function challenge(o: ClientOptions, wallet: string) {
  const c = await call<{ nonce: string; aud: string }>(o, `/pq/challenge?wallet=${wallet}`);
  const expected = o.aud ?? "api.syraa.fun";
  if (c.aud !== expected) throw new Error(`the server asked for a signature for "${c.aud}", expected "${expected}"`);
  return { nonce: c.nonce, aud: c.aud, issuedAt: new Date().toISOString() };
}

/**
 * Runs the known-answer tests, derives every key, self-checks each one and returns the public
 * commitment. Signing with SLH-DSA makes this the slow step. Keep the result: it holds no secrets.
 */
export function prepareCommitment(keypair: Uint8Array, keySet = DEFAULT_KEY_SET): Commitment {
  assertKats(KeySet.parse(keySet).entries.map((e) => e.schemeId));
  return deriveCommitment(keypair, keySet, { selfCheck: true });
}

export interface EnrollOptions extends ClientOptions {
  keypair: Uint8Array;
  commitment: Commitment;
  /** The commitment enrolled now, when replacing it. Its ML-DSA-44 key authorizes the change. */
  replaces?: Commitment;
}

export async function enroll(o: EnrollOptions): Promise<{ wallet: string; root: string; keySet: string; enrolledAt: string }> {
  const c = await challenge(o, walletFromKeypair(o.keypair).address);
  return call(
    o,
    "/pq/enroll",
    buildEnrollRequest({
      keypair: o.keypair,
      commitment: o.commitment,
      ...c,
      replaces: o.replaces && { keypair: o.keypair, commitment: o.replaces },
    }),
  );
}

export interface SessionOptions extends ClientOptions {
  keypair: Uint8Array;
  /** Pass the enrolled commitment to skip deriving every key again. */
  commitment?: Commitment;
  schemeId?: number;
  keyIndex?: number;
}

/** Signs a fresh challenge with the PQ key and the Ed25519 key and returns a bearer session. */
export async function createQAuthSession(o: SessionOptions): Promise<QAuthSession> {
  const commitment = o.commitment ?? deriveCommitment(o.keypair);
  const c = await challenge(o, walletFromKeypair(o.keypair).address);
  return call(
    o,
    "/pq/session",
    buildSessionRequest({ keypair: o.keypair, commitment, ...c, schemeId: o.schemeId, keyIndex: o.keyIndex }),
  );
}

/** The Ed25519-only login, for the demo's contrast. */
export async function createLegacySession(
  o: ClientOptions & { wallet: Uint8Array; sign: (message: Uint8Array) => Uint8Array },
): Promise<QAuthSession> {
  const c = await challenge(o, toBase58(o.wallet));
  return call(o, "/legacy/session", buildLegacyRequest({ wallet: o.wallet, sign: o.sign, ...c }));
}

// ── Wallets that keep their seed to themselves ──────────────────────────────

/** What a browser wallet offers. `signMessage` returns the 64-byte signature. */
export interface WalletSigner {
  publicKey: Uint8Array;
  signMessage(message: Uint8Array): Promise<Uint8Array>;
  /** Takes and returns the whole serialized transaction. */
  signTransaction(transaction: Uint8Array): Promise<Uint8Array>;
}

/** The same interface for a keypair file, for agents and tests. */
export function keypairSigner(keypair: Uint8Array): WalletSigner {
  const { seed, publicKey } = walletFromKeypair(keypair);
  return {
    publicKey,
    signMessage: async (m) => ed25519.sign(m, seed),
    signTransaction: async (tx) => toTransaction(tx.slice(65), ed25519.sign(tx.subarray(65), seed)),
  };
}

/** PQ keys that live next to a wallet instead of inside it. */
export interface DeviceKeys {
  commitment: Commitment;
  /** 32 random bytes in base58. Every PQ key and the registry's update lock come from it. */
  recoveryCode: string;
}

/** Makes a new recovery code, or opens keys from a saved one. The user must back the code up. */
export function openDeviceKeys(
  wallet: Uint8Array,
  recoveryCode = toBase58(crypto.getRandomValues(new Uint8Array(32))),
  keySet = DEFAULT_KEY_SET,
): DeviceKeys {
  assertKats(KeySet.parse(keySet).entries.map((e) => e.schemeId));
  return { commitment: deriveCommitmentFor(wallet, walletBytes(recoveryCode), keySet, { selfCheck: true }), recoveryCode };
}

export interface RegisterOptions {
  registry: OnchainRegistry;
  wallet: WalletSigner;
  commitment: Commitment;
  /** The wallet seed, or omit it and pass the recovery code, which then is the registry's passphrase. */
  lock: { seed: Uint8Array } | { passphrase: string };
}

/**
 * Registers the root in the Solana PQ Key Registry with one wallet signature. The wallet pays the
 * refundable deposit. Returns once the transaction is sent, see `OnchainRegistry.waitForRoot`.
 */
export async function registerOnchain(o: RegisterOptions): Promise<{ signature: string; registry: RegistryRecord["address"] }> {
  const wallet = o.wallet.publicKey;
  if (toBase58(wallet) !== toBase58(o.commitment.wallet)) throw new Error("the commitment belongs to another wallet");
  const lockSecret = "seed" in o.lock ? o.lock.seed : passphraseSecret(o.lock.passphrase, wallet);
  const { transaction, registry } = await o.registry.prepareCreate({ wallet, root: o.commitment.root, lockSecret });
  return { signature: await o.registry.send(await o.wallet.signTransaction(transaction)), registry };
}

/** Signs in with a wallet's `signMessage` and the device's PQ key. The wallet shows readable text. */
export async function signInWithWallet(
  o: ClientOptions & { wallet: WalletSigner; keys: DeviceKeys; schemeId?: number },
): Promise<QAuthSession> {
  const schemeId = o.schemeId ?? ML_DSA_44;
  const { secretKey } = deriveKey(walletBytes(o.keys.recoveryCode), schemeId, 0);
  const c = await challenge(o, toBase58(o.wallet.publicKey));
  return call(
    o,
    "/pq/session",
    await signSessionRequest({
      commitment: o.keys.commitment, ...c, schemeId,
      signPq: (m) => getScheme(schemeId).sign(m, secretKey),
      signEd: (text) => o.wallet.signMessage(text),
    }),
  );
}
