/**
 * TypeScript implementation of the derivation and key tree of the Solana PQ Key Registry v1.
 * Normative text: https://github.com/solana-program/pq-key-registry/blob/main/docs/PROTOCOL.md
 *
 * Key sets may name any scheme the registry defines, because a root can commit to schemes this
 * library cannot run. Keys are derived, signed with and verified for the three schemes of the
 * registry's default key set: ML-DSA-44, FN-DSA-R3-512 (round-3 Falcon) and SLH-DSA-SHA2-128s.
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { expand, extract } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { falcon512padded } from "@noble/post-quantum/falcon.js";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";
import { ascii, concat, equalBytes, H, tag, toBase58, u16le } from "./bytes.ts";

const NS = "solana-pq-key-registry/v1";
export const TAGS = {
  master: `${NS}/master`,
  keygen: `${NS}/keygen`,
  leaf: `${NS}/leaf`,
  node: `${NS}/node`,
  root: `${NS}/root`,
} as const;
export const SELF_CHECK_MESSAGE = ascii(`${NS}/self-check`);

export const TREE_HEIGHT = 5;
export const NUM_LEAVES = 1 << TREE_HEIGHT;

export const ML_DSA_44 = 0x0101;
export const FN_DSA_R3_512 = 0x0201;
export const SLH_DSA_SHA2_128S = 0x0301;

/** Every scheme ID in registry v1. */
const REGISTRY_SCHEME_IDS = new Set([
  0x0101, 0x0102, 0x0103, 0x0201, 0x0202, 0x0301, 0x0302, 0x0303, 0x0304, 0x0305, 0x0306,
]);

export interface Scheme {
  id: number;
  name: string;
  publicKeyLength: number;
  signatureLength: number;
  seedLength: number;
  keygen(seed: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array;
  verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean;
}

const scheme = (
  id: number,
  name: string,
  publicKeyLength: number,
  signatureLength: number,
  seedLength: number,
  impl: typeof ml_dsa44 | typeof slh_dsa_sha2_128s | typeof falcon512padded,
): Scheme => ({
  id,
  name,
  publicKeyLength,
  signatureLength,
  seedLength,
  keygen(seed) {
    if (seed.length !== seedLength) throw new Error(`${name} keygen needs a ${seedLength}-byte seed`);
    return impl.keygen(seed);
  },
  sign: (message, secretKey) => impl.sign(message, secretKey),
  verify(signature, message, publicKey) {
    if (signature.length !== signatureLength || publicKey.length !== publicKeyLength) return false;
    try {
      return impl.verify(signature, message, publicKey);
    } catch {
      return false;
    }
  },
});

/** The schemes this library can run. */
export const SCHEMES: ReadonlyMap<number, Scheme> = new Map([
  // FIPS 204: the 32-byte seed is xi of ML-DSA.KeyGen_internal.
  [ML_DSA_44, scheme(ML_DSA_44, "ML-DSA-44", 1312, 2420, 32, ml_dsa44)],
  // Round-3 Falcon: the 48-byte seed starts the reference PRNG. Signatures use the padded format,
  // which has one fixed length. Both formats share their keys.
  [FN_DSA_R3_512, scheme(FN_DSA_R3_512, "FN-DSA-R3-512", 897, 666, 48, falcon512padded)],
  // FIPS 205: the 48-byte seed is SK.seed || SK.prf || PK.seed, 16 bytes each.
  [SLH_DSA_SHA2_128S, scheme(SLH_DSA_SHA2_128S, "SLH-DSA-SHA2-128s", 32, 7856, 48, slh_dsa_sha2_128s)],
]);

export function getScheme(id: number): Scheme {
  const s = SCHEMES.get(id);
  if (!s) throw new Error(`scheme ${schemeIdText(id)} is not supported`);
  return s;
}

export const schemeIdText = (id: number): string => `0x${id.toString(16).padStart(4, "0")}`;

// ── Key sets ────────────────────────────────────────────────────────────────

export interface KeySetEntry {
  schemeId: number;
  count: number;
}

/** Canonical: sorted by scheme ID, ML-DSA-44 first, no duplicates, 1 to 32 keys in all. */
export class KeySet {
  readonly entries: readonly KeySetEntry[];

  constructor(entries: Iterable<KeySetEntry>) {
    const sorted = [...entries].map((e) => ({ ...e })).sort((a, b) => a.schemeId - b.schemeId);
    if (sorted[0]?.schemeId !== ML_DSA_44) throw new Error("a key set must contain ML-DSA-44 (0x0101)");
    let total = 0;
    sorted.forEach((e, i) => {
      if (!REGISTRY_SCHEME_IDS.has(e.schemeId)) throw new Error("unknown scheme ID in the key set");
      if (i > 0 && sorted[i - 1]!.schemeId === e.schemeId) throw new Error("duplicate scheme ID in the key set");
      if (!Number.isInteger(e.count) || e.count < 1) throw new Error("key counts must be at least 1");
      total += e.count;
    });
    if (total > NUM_LEAVES) throw new Error(`a key set holds at most ${NUM_LEAVES} keys`);
    this.entries = sorted;
  }

  /**
   * Parses the canonical text form, for example `0x0101=1,0x0301=1`. Stricter than the Rust CLI,
   * which also accepts spaces and any order: one key set has one text here, so the text a wallet
   * signs cannot differ from the text a server stores.
   */
  static parse(text: unknown): KeySet {
    if (typeof text !== "string" || text.length > 256) throw new Error("invalid key set");
    const set = new KeySet(
      text.split(",").map((item) => {
        const m = /^0x([0-9a-f]{4})=([1-9][0-9]?)$/.exec(item);
        if (!m) throw new Error("invalid key set");
        return { schemeId: Number.parseInt(m[1]!, 16), count: Number(m[2]) };
      }),
    );
    if (set.toString() !== text) throw new Error("key set is not in canonical order");
    return set;
  }

  toString(): string {
    return this.entries.map((e) => `${schemeIdText(e.schemeId)}=${e.count}`).join(",");
  }

  /** `n:u8 || n x (scheme_id:u16le || count:u8)` */
  encode(): Uint8Array {
    return concat(
      Uint8Array.of(this.entries.length),
      ...this.entries.map((e) => concat(u16le(e.schemeId), Uint8Array.of(e.count))),
    );
  }

  /** Every committed key in leaf order. */
  leaves(): { leafIndex: number; schemeId: number; keyIndex: number }[] {
    return this.entries
      .flatMap((e) => Array.from({ length: e.count }, (_, keyIndex) => ({ schemeId: e.schemeId, keyIndex })))
      .map((k, leafIndex) => ({ leafIndex, ...k }));
  }

  /** The only leaf where the set allows this key, or undefined if the set does not list it. */
  leafIndex(schemeId: number, keyIndex: number): number | undefined {
    return this.leaves().find((l) => l.schemeId === schemeId && l.keyIndex === keyIndex)?.leafIndex;
  }
}

/** The registry's own default, so a wallet registered with its CLI signs in here unchanged. */
export const DEFAULT_KEY_SET = "0x0101=1,0x0201=1,0x0301=1";

// ── Derivation ──────────────────────────────────────────────────────────────

/**
 * Accepts a 32-byte Ed25519 seed or a 64-byte Solana keypair (seed || public key) and returns the
 * seed and address. A 64-byte input whose halves do not belong together is refused, which also
 * catches an expanded secret key passed by mistake.
 */
export function walletFromKeypair(keypair: Uint8Array): { seed: Uint8Array; publicKey: Uint8Array; address: string } {
  if (keypair.length !== 32 && keypair.length !== 64) {
    throw new Error("expected a 32-byte Ed25519 seed or a 64-byte Solana keypair");
  }
  const seed = keypair.slice(0, 32);
  const publicKey = ed25519.getPublicKey(seed);
  if (keypair.length === 64 && !equalBytes(publicKey, keypair.subarray(32))) {
    throw new Error("the keypair's public key does not belong to its seed");
  }
  return { seed, publicKey, address: toBase58(publicKey) };
}

export function deriveKeygenSeed(walletSeed: Uint8Array, schemeId: number, keyIndex: number): Uint8Array {
  if (walletSeed.length !== 32) throw new Error("expected a 32-byte wallet seed");
  const prk = extract(sha256, walletSeed, tag(TAGS.master));
  const info = concat(tag(TAGS.keygen), u16le(schemeId), u16le(keyIndex));
  return expand(sha256, prk, info, getScheme(schemeId).seedLength);
}

export function deriveKey(walletSeed: Uint8Array, schemeId: number, keyIndex: number) {
  return getScheme(schemeId).keygen(deriveKeygenSeed(walletSeed, schemeId, keyIndex));
}

// ── Tree ────────────────────────────────────────────────────────────────────

export const EMPTY_LEAF = new Uint8Array(32);

export const leafHash = (schemeId: number, keyIndex: number, publicKeyHash: Uint8Array): Uint8Array =>
  H(tag(TAGS.leaf), u16le(schemeId), u16le(keyIndex), publicKeyHash);

export const nodeHash = (left: Uint8Array, right: Uint8Array): Uint8Array => H(tag(TAGS.node), left, right);

export const registeredRoot = (wallet: Uint8Array, keySet: KeySet, treeRoot: Uint8Array): Uint8Array =>
  H(tag(TAGS.root), wallet, keySet.encode(), treeRoot);

export interface CommittedKey {
  schemeId: number;
  keyIndex: number;
  publicKey: Uint8Array;
}

/** Public data only: a root, the keys it commits to and their proofs. */
export interface Commitment {
  wallet: Uint8Array;
  keySet: KeySet;
  root: Uint8Array;
  keys: CommittedKey[];
  /** Five siblings, from the leaf level up. */
  proof(schemeId: number, keyIndex: number): Uint8Array[];
}

/** Builds the tree from public keys, which must be exactly the key set in canonical order. */
export function commitmentFromPublicKeys(wallet: Uint8Array, keySet: KeySet, keys: CommittedKey[]): Commitment {
  if (wallet.length !== 32) throw new Error("expected a 32-byte wallet");
  const slots = keySet.leaves();
  if (keys.length !== slots.length) throw new Error("the keys do not match the key set");
  const leaves: Uint8Array[] = Array.from({ length: NUM_LEAVES }, () => EMPTY_LEAF);
  slots.forEach((slot, i) => {
    const k = keys[i]!;
    if (k.schemeId !== slot.schemeId || k.keyIndex !== slot.keyIndex) throw new Error("the keys do not match the key set");
    leaves[slot.leafIndex] = leafHash(k.schemeId, k.keyIndex, H(k.publicKey));
  });
  const layers = [leaves];
  for (let level = 0; level < TREE_HEIGHT; level++) {
    const below = layers[level]!;
    layers.push(Array.from({ length: below.length / 2 }, (_, i) => nodeHash(below[2 * i]!, below[2 * i + 1]!)));
  }
  return {
    wallet,
    keySet,
    keys,
    root: registeredRoot(wallet, keySet, layers[TREE_HEIGHT]![0]!),
    proof(schemeId, keyIndex) {
      let index = keySet.leafIndex(schemeId, keyIndex);
      if (index === undefined) throw new Error("the key set does not list this key");
      const path: Uint8Array[] = [];
      for (let level = 0; level < TREE_HEIGHT; level++) {
        path.push(layers[level]![index ^ 1]!);
        index >>= 1;
      }
      return path;
    },
  };
}

export interface DeriveOptions {
  /** Sign and verify the registry's self-check message with every key. Required before enrolling. */
  selfCheck?: boolean;
}

/** Derives every key in the set from the wallet seed and builds the root. */
export function deriveCommitment(keypair: Uint8Array, keySetText = DEFAULT_KEY_SET, options: DeriveOptions = {}): Commitment {
  const { seed, publicKey } = walletFromKeypair(keypair);
  return deriveCommitmentFor(publicKey, seed, keySetText, options);
}

/**
 * The same derivation from a separate 32-byte secret, for wallets that do not export their seed. To
 * the registry these are imported keys: the root binds the wallet, but the wallet's own backup does
 * not cover them, so the secret needs a backup of its own.
 */
export function deriveCommitmentFor(
  wallet: Uint8Array, seed: Uint8Array, keySetText = DEFAULT_KEY_SET, options: DeriveOptions = {},
): Commitment {
  const keySet = KeySet.parse(keySetText);
  const keys = keySet.leaves().map(({ schemeId, keyIndex }) => {
    const s = getScheme(schemeId);
    const pair = s.keygen(deriveKeygenSeed(seed, schemeId, keyIndex));
    if (
      pair.publicKey.length !== s.publicKeyLength ||
      (options.selfCheck && !s.verify(s.sign(SELF_CHECK_MESSAGE, pair.secretKey), SELF_CHECK_MESSAGE, pair.publicKey))
    ) {
      throw new Error(`self-check failed for ${s.name} key ${keyIndex}`);
    }
    return { schemeId, keyIndex, publicKey: pair.publicKey };
  });
  return commitmentFromPublicKeys(wallet, keySet, keys);
}

export interface KeyClaim {
  root: Uint8Array;
  wallet: Uint8Array;
  keySet: KeySet;
  schemeId: number;
  keyIndex: number;
  publicKey: Uint8Array;
  proof: Uint8Array[];
}

/**
 * The registry's `verify_key`: true only if the key set lists (scheme, keyIndex) and that key's
 * leaf, at the index the key set assigns, leads through the proof to the registered root. The
 * caller never supplies a leaf index.
 */
export function verifyProof(c: KeyClaim): boolean {
  let index = c.keySet.leafIndex(c.schemeId, c.keyIndex);
  if (index === undefined) return false;
  if (c.wallet.length !== 32 || c.root.length !== 32) return false;
  if (c.proof.length !== TREE_HEIGHT || c.proof.some((p) => p.length !== 32)) return false;
  let node = leafHash(c.schemeId, c.keyIndex, H(c.publicKey));
  for (const sibling of c.proof) {
    node = index & 1 ? nodeHash(sibling, node) : nodeHash(node, sibling);
    index >>= 1;
  }
  return equalBytes(registeredRoot(c.wallet, c.keySet, node), c.root);
}
