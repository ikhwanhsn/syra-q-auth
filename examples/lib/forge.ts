/** SIMULATION helpers: requests the simulated attacker sends. See broken-curve.ts. */
import { QAuthError } from "@syra-q-auth/client";
import {
  type Commitment, commitmentFromPublicKeys, deriveKey, enrollMessage, fromHex, getScheme, ML_DSA_44, sessionMessage, signInText,
  toBase58, toBase64, toHex,
} from "@syra-q-auth/core";

export interface ForgeArgs {
  baseUrl: string;
  victim: Uint8Array;
  forge: (message: Uint8Array) => Uint8Array;
  /** The attacker's own PQ keys. */
  mallory: Commitment;
  headers?: Record<string, string>;
  fetch?: typeof fetch;
}

async function challenge({ baseUrl, victim, fetch: f = fetch }: ForgeArgs) {
  const res = await f(new URL(`/pq/challenge?wallet=${toBase58(victim)}`, baseUrl));
  const { nonce, aud } = (await res.json()) as { nonce: string; aud: string };
  return { nonce, aud, issuedAt: new Date().toISOString() };
}

async function post({ baseUrl, headers, fetch: f = fetch }: ForgeArgs, path: string, body: object) {
  const res = await f(new URL(path, baseUrl), {
    method: "POST", headers: { ...headers, "content-type": "application/json" }, body: JSON.stringify(body),
  });
  if (!res.ok) throw new QAuthError(res.status, path);
}

/** The attacker's keys in a correct tree for the victim's address. Only the enrolled root stops it. */
const rebind = (a: ForgeArgs) => commitmentFromPublicKeys(a.victim, a.mallory.keySet, a.mallory.keys);

/** A fully valid PQ and Ed25519 signature pair, by a key that is not in the victim's enrolled root. */
export async function forgedPqSession(a: ForgeArgs) {
  const c = await challenge(a);
  const key = deriveKey(crypto.getRandomValues(new Uint8Array(32)), ML_DSA_44, 0);
  const tree = commitmentFromPublicKeys(
    a.victim, a.mallory.keySet, a.mallory.keys.map((k, i) => (i === 0 ? { ...k, publicKey: key.publicKey } : k)),
  );
  const message = sessionMessage({
    wallet: a.victim, aud: c.aud, nonce: fromHex(c.nonce, 32), issuedAt: c.issuedAt, schemeId: ML_DSA_44, publicKey: key.publicKey,
  });
  await post(a, "/pq/session", {
    wallet: toBase58(a.victim), keySet: tree.keySet.toString(), scheme: ML_DSA_44, keyIndex: 0, pk: toBase64(key.publicKey),
    proof: tree.proof(ML_DSA_44, 0).map(toHex), sigPq: toBase64(getScheme(ML_DSA_44).sign(message, key.secretKey)),
    sigEd: toBase64(a.forge(signInText({ wallet: a.victim, aud: c.aud, nonce: fromHex(c.nonce, 32), issuedAt: c.issuedAt, message }))),
    nonce: c.nonce, issuedAt: c.issuedAt,
  });
}

/** An enrollment with a valid forged Ed25519 signature. */
export async function forgedEnrollment(a: ForgeArgs) {
  const { nonce, issuedAt } = await challenge(a);
  const tree = rebind(a);
  const fields = { wallet: toBase58(a.victim), keySet: tree.keySet.toString(), root: toHex(tree.root), nonce, issuedAt };
  await post(a, "/pq/enroll", { ...fields, edSig: toBase64(a.forge(enrollMessage(fields))) });
}
