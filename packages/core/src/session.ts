/**
 * Messages and proofs of Syra Q-Auth v1. This layer is ours, not part of the registry spec.
 *
 * Every signed message starts with its own domain string or, for the text a wallet shows, its own
 * first line, so a signature made for one purpose cannot be used for another.
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import {
  ascii, equalBytes, fromBase64, fromHex, H, tag, toBase64, toBase58, toHex, u16le, walletBytes,
} from "./bytes.ts";
import {
  type Commitment, deriveKey, getScheme, KeySet, ML_DSA_44, SCHEMES, TREE_HEIGHT, verifyProof, walletFromKeypair,
} from "./registry.ts";

export const NONCE_LENGTH = 32;
export const ISSUED_AT_WINDOW_MS = 2 * 60_000;

/** Strict RFC 8032 verification (zip215: false also refuses small-order keys). */
export function verifyEd25519(signature: Uint8Array, message: Uint8Array, wallet: Uint8Array): boolean {
  if (signature.length !== 64 || wallet.length !== 32) return false;
  try {
    return ed25519.verify(signature, message, wallet, { zip215: false });
  } catch {
    return false;
  }
}

/** `issuedAt` has one accepted form, the one Date.prototype.toISOString prints. */
export function parseIssuedAt(text: unknown): number {
  if (typeof text !== "string" || text.length !== 24) throw new Error("invalid issuedAt");
  const ms = Date.parse(text);
  if (!Number.isFinite(ms) || new Date(ms).toISOString() !== text) throw new Error("invalid issuedAt");
  return ms;
}

// ── Enrollment ──────────────────────────────────────────────────────────────

export interface EnrollFields {
  wallet: string;
  keySet: string;
  /** hex */
  root: string;
  /** hex */
  nonce: string;
  issuedAt: string;
}

/** What a replaced root's ML-DSA-44 key signs, so that Ed25519 alone can never replace a root. */
export interface RotationProof {
  keySet: string;
  keyIndex: number;
  pk: string;
  proof: string[];
  sigPq: string;
}

export interface EnrollRequest extends EnrollFields {
  edSig: string;
  rotation?: RotationProof;
}

export const enrollMessage = (f: EnrollFields): Uint8Array =>
  ascii(
    `syra-q-auth/v1/enroll\nwallet:${f.wallet}\nroot:${f.root}\nkeyset:${f.keySet}\nnonce:${f.nonce}\nissuedAt:${f.issuedAt}`,
  );

/** Binds the rotation to this enrollment, to the root it replaces and to one server. */
export const rotationMessage = (f: EnrollFields, aud: string, currentRoot: Uint8Array): Uint8Array =>
  H(tag("syra-q-auth/v1/rotate"), tag(aud), currentRoot, H(enrollMessage(f)));

export interface BuildEnrollArgs {
  keypair: Uint8Array;
  commitment: Commitment;
  nonce: string;
  issuedAt: string;
  aud: string;
  /** The commitment enrolled now, when this request replaces it. */
  replaces?: { keypair: Uint8Array; commitment: Commitment };
}

export function buildEnrollRequest(a: BuildEnrollArgs): EnrollRequest {
  const w = walletFromKeypair(a.keypair);
  if (!equalBytes(w.publicKey, a.commitment.wallet)) throw new Error("the commitment belongs to another wallet");
  const fields: EnrollFields = {
    wallet: w.address,
    keySet: a.commitment.keySet.toString(),
    root: toHex(a.commitment.root),
    nonce: a.nonce,
    issuedAt: a.issuedAt,
  };
  const request: EnrollRequest = { ...fields, edSig: toBase64(ed25519.sign(enrollMessage(fields), w.seed)) };
  if (a.replaces) {
    const current = a.replaces.commitment;
    const key = deriveKey(walletFromKeypair(a.replaces.keypair).seed, ML_DSA_44, 0);
    const message = rotationMessage(fields, a.aud, current.root);
    request.rotation = {
      keySet: current.keySet.toString(),
      keyIndex: 0,
      pk: toBase64(key.publicKey),
      proof: current.proof(ML_DSA_44, 0).map(toHex),
      sigPq: toBase64(getScheme(ML_DSA_44).sign(message, key.secretKey)),
    };
  }
  return request;
}

export function verifyRotation(r: RotationProof, fields: EnrollFields, aud: string, currentRoot: Uint8Array): boolean {
  try {
    const s = getScheme(ML_DSA_44);
    const publicKey = fromBase64(r.pk, s.publicKeyLength);
    const included = verifyProof({
      root: currentRoot,
      wallet: walletBytes(fields.wallet),
      keySet: KeySet.parse(r.keySet),
      schemeId: ML_DSA_44,
      keyIndex: r.keyIndex,
      publicKey,
      proof: parseProof(r.proof),
    });
    return included && s.verify(fromBase64(r.sigPq, s.signatureLength), rotationMessage(fields, aud, currentRoot), publicKey);
  } catch {
    return false;
  }
}

// ── Sessions ────────────────────────────────────────────────────────────────

export interface SessionRequest {
  wallet: string;
  keySet: string;
  scheme: number;
  keyIndex: number;
  /** base64 */
  pk: string;
  /** five 32-byte siblings, hex */
  proof: string[];
  /** base64 */
  sigPq: string;
  /** base64 */
  sigEd: string;
  /** hex */
  nonce: string;
  issuedAt: string;
}

/**
 * M = SHA-256(tag("syra-q-auth/v1/session") || wallet || tag(aud) || nonce || tag(issuedAt)
 *             || scheme:u16le || SHA-256(pk))
 *
 * `aud` and `issuedAt` are length-prefixed like the registry's tags, because plain concatenation
 * of variable-length fields would let two different requests share one message.
 */
export function sessionMessage(a: {
  wallet: Uint8Array;
  aud: string;
  nonce: Uint8Array;
  issuedAt: string;
  schemeId: number;
  publicKey: Uint8Array;
}): Uint8Array {
  return H(
    tag("syra-q-auth/v1/session"), a.wallet, tag(a.aud), a.nonce, tag(a.issuedAt), u16le(a.schemeId), H(a.publicKey),
  );
}

/**
 * What the Ed25519 key signs: a Sign-In With Solana message a person can read in their wallet. Its
 * Request ID is M, so this one signature covers everything the PQ key signed.
 */
export const signInText = (a: { aud: string; wallet: Uint8Array; nonce: Uint8Array; issuedAt: string; message: Uint8Array }) =>
  ascii(
    `${a.aud} wants you to sign in with your Solana account:\n${toBase58(a.wallet)}\n\n` +
      "Sign in together with your registered post-quantum key. This is not a transaction.\n\n" +
      `Version: 1\nNonce: ${toHex(a.nonce)}\nIssued At: ${a.issuedAt}\nRequest ID: ${toHex(a.message)}`,
  );

export interface SessionSigners {
  commitment: Commitment;
  nonce: string;
  issuedAt: string;
  aud: string;
  schemeId?: number;
  keyIndex?: number;
  signPq: (message: Uint8Array) => Uint8Array | Promise<Uint8Array>;
  /** Signs the text above, for example a browser wallet's `signMessage`. */
  signEd: (text: Uint8Array) => Uint8Array | Promise<Uint8Array>;
}

function prepareSession(a: Omit<SessionSigners, "signPq" | "signEd">) {
  const schemeId = a.schemeId ?? ML_DSA_44;
  const keyIndex = a.keyIndex ?? 0;
  const { wallet, keySet, keys } = a.commitment;
  const proof = a.commitment.proof(schemeId, keyIndex);
  const { publicKey } = keys.find((k) => k.schemeId === schemeId && k.keyIndex === keyIndex)!;
  const signed = { wallet, aud: a.aud, nonce: fromHex(a.nonce, NONCE_LENGTH), issuedAt: a.issuedAt };
  const message = sessionMessage({ ...signed, schemeId, publicKey });
  return {
    schemeId,
    keyIndex,
    message,
    text: signInText({ ...signed, message }),
    request: (sigPq: Uint8Array, sigEd: Uint8Array): SessionRequest => ({
      wallet: toBase58(wallet), keySet: keySet.toString(), scheme: schemeId, keyIndex, pk: toBase64(publicKey),
      proof: proof.map(toHex), sigPq: toBase64(sigPq), sigEd: toBase64(sigEd), nonce: a.nonce, issuedAt: a.issuedAt,
    }),
  };
}

/** Builds a session request with any signers, such as a browser wallet and a key kept on this device. */
export async function signSessionRequest(a: SessionSigners): Promise<SessionRequest> {
  const s = prepareSession(a);
  const sigPq = await a.signPq(s.message);
  return s.request(sigPq, await a.signEd(s.text));
}

export interface BuildSessionArgs {
  keypair: Uint8Array;
  commitment: Commitment;
  nonce: string;
  issuedAt: string;
  aud: string;
  schemeId?: number;
  keyIndex?: number;
}

export function buildSessionRequest(a: BuildSessionArgs): SessionRequest {
  const w = walletFromKeypair(a.keypair);
  if (!equalBytes(w.publicKey, a.commitment.wallet)) throw new Error("the commitment belongs to another wallet");
  const s = prepareSession(a);
  const key = deriveKey(w.seed, s.schemeId, s.keyIndex);
  return s.request(getScheme(s.schemeId).sign(s.message, key.secretKey), ed25519.sign(s.text, w.seed));
}

export interface ParsedSession {
  wallet: Uint8Array;
  keySet: KeySet;
  schemeId: number;
  keyIndex: number;
  publicKey: Uint8Array;
  proof: Uint8Array[];
  sigPq: Uint8Array;
  sigEd: Uint8Array;
  nonce: Uint8Array;
  issuedAt: string;
}

function parseProof(proof: unknown): Uint8Array[] {
  if (!Array.isArray(proof) || proof.length !== TREE_HEIGHT) throw new Error("invalid proof");
  return proof.map((p) => fromHex(p, 32));
}

/** Checks every type, encoding and length before any cryptography runs. Throws if malformed. */
export function parseSessionRequest(body: unknown): ParsedSession {
  const b = (body ?? {}) as Record<string, unknown>;
  const s = typeof b.scheme === "number" ? SCHEMES.get(b.scheme) : undefined;
  if (!s) throw new Error("unsupported scheme");
  if (!Number.isInteger(b.keyIndex) || (b.keyIndex as number) < 0 || (b.keyIndex as number) > 31) {
    throw new Error("invalid key index");
  }
  parseIssuedAt(b.issuedAt);
  return {
    wallet: walletBytes(b.wallet),
    keySet: KeySet.parse(b.keySet),
    schemeId: s.id,
    keyIndex: b.keyIndex as number,
    publicKey: fromBase64(b.pk, s.publicKeyLength),
    proof: parseProof(b.proof),
    sigPq: fromBase64(b.sigPq, s.signatureLength),
    sigEd: fromBase64(b.sigEd, 64),
    nonce: fromHex(b.nonce, NONCE_LENGTH),
    issuedAt: b.issuedAt as string,
  };
}

export interface SessionChecks {
  proof: boolean;
  pq: boolean;
  ed: boolean;
}

/** Runs the cryptographic checks in order, stopping at the first that fails. */
export function verifySession(p: ParsedSession, enrolledRoot: Uint8Array, aud: string): SessionChecks {
  const checks: SessionChecks = { proof: false, pq: false, ed: false };
  checks.proof = verifyProof({ ...p, root: enrolledRoot });
  if (!checks.proof) return checks;
  const message = sessionMessage({ ...p, aud });
  checks.pq = getScheme(p.schemeId).verify(p.sigPq, message, p.publicKey);
  if (!checks.pq) return checks;
  checks.ed = verifyEd25519(p.sigEd, signInText({ ...p, aud, message }), p.wallet);
  return checks;
}

// ── Legacy (Ed25519 only), for contrast ─────────────────────────────────────

export interface LegacyRequest {
  wallet: string;
  nonce: string;
  issuedAt: string;
  sigEd: string;
}

export const legacyMessage = (f: Omit<LegacyRequest, "sigEd"> & { aud: string }): Uint8Array =>
  ascii(`syra-q-auth/v1/legacy\nwallet:${f.wallet}\naud:${f.aud}\nnonce:${f.nonce}\nissuedAt:${f.issuedAt}`);

/** `sign` is a callback so that a wallet, or the simulated attacker, can provide the signature. */
export function buildLegacyRequest(a: {
  wallet: Uint8Array;
  sign: (message: Uint8Array) => Uint8Array;
  nonce: string;
  issuedAt: string;
  aud: string;
}): LegacyRequest {
  const fields = { wallet: toBase58(a.wallet), nonce: a.nonce, issuedAt: a.issuedAt };
  return { ...fields, sigEd: toBase64(a.sign(legacyMessage({ ...fields, aud: a.aud }))) };
}
