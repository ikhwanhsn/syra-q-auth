/**
 * SIMULATION. Nothing here attacks Ed25519 and no quantum computer is involved.
 *
 * A quantum computer able to run Shor's algorithm would recover the secret scalar behind a Solana
 * address. We stand in for that step by computing the scalar from the seed of a throwaway wallet
 * made for the demo. The simulated attacker is given the scalar and nothing else. It never sees the
 * seed, because SHA-512 hides the seed even from someone who knows the scalar, and that is the
 * reason the registry derives post-quantum keys from the seed.
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { concat } from "@syra-q-auth/core";

const { Point } = ed25519;
const L = Point.Fn.ORDER;

/** Stand-in for a recovered scalar. Test wallets only. */
export function standInForRecoveredScalar(testOnlySeed: Uint8Array): bigint {
  return ed25519.utils.getExtendedPublicKey(testOnlySeed).scalar;
}

const littleEndian = (bytes: Uint8Array): bigint => bytes.reduceRight((n, b) => (n << 8n) | BigInt(b), 0n);

function scalarBytes(n: bigint): Uint8Array {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++, n >>= 8n) out[i] = Number(n & 0xffn);
  return out;
}

/** Makes a valid Ed25519 signature from the scalar and the public address alone. */
export function forgeWithScalar(message: Uint8Array, scalar: bigint, publicKey: Uint8Array): Uint8Array {
  const r = (littleEndian(crypto.getRandomValues(new Uint8Array(64))) % (L - 1n)) + 1n;
  const R = Point.BASE.multiply(r).toBytes();
  const k = littleEndian(sha512(concat(R, publicKey, message))) % L;
  return concat(R, scalarBytes((r + k * scalar) % L));
}
