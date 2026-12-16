import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  commitmentFromPublicKeys, deriveCommitment, EMPTY_LEAF, fromBase64, KeySet, type KeyClaim, ML_DSA_44, nodeHash,
  SLH_DSA_SHA2_128S, toBase58, toBase64, verifyProof, walletBytes, walletFromKeypair,
} from "../src/index.ts";

interface KeyFile {
  wallet: string;
  keySet: string;
  root: string;
  keys: { schemeId: string; keyIndex: number; publicKey: string }[];
}
/** Written by the registry's Rust CLI for the wallet seed [7; 32]. */
const fixture = (name: string) =>
  JSON.parse(readFileSync(new URL(`./fixtures/${name}.keys.json`, import.meta.url), "utf8")) as KeyFile;

const SEED = new Uint8Array(32).fill(7);
const flip = (b: Uint8Array, at = 0) => {
  const out = b.slice();
  out[at]! ^= 1;
  return out;
};

describe("agreement with the registry's Rust implementation", () => {
  it("derives the same wallet, public keys and root from the same seed", () => {
    const rust = fixture("rust-seed07");
    const ours = deriveCommitment(SEED, rust.keySet, { selfCheck: true });
    expect(toBase58(ours.wallet)).toBe(rust.wallet);
    expect(ours.keys.map((k) => toBase64(k.publicKey))).toEqual(rust.keys.map((k) => k.publicKey));
    expect(toBase64(ours.root)).toBe(rust.root);
  });

  it("derives and proves the registry's default root, Falcon included", () => {
    const rust = fixture("rust-seed07-default");
    expect(toBase64(deriveCommitment(SEED, undefined, { selfCheck: true }).root)).toBe(rust.root);
    const c = commitmentFromPublicKeys(
      walletBytes(rust.wallet),
      KeySet.parse(rust.keySet),
      rust.keys.map((k) => ({
        schemeId: Number(k.schemeId),
        keyIndex: k.keyIndex,
        publicKey: fromBase64(k.publicKey, { "0x0101": 1312, "0x0201": 897, "0x0301": 32 }[k.schemeId]!),
      })),
    );
    expect(toBase64(c.root)).toBe(rust.root);
    for (const k of c.keys) expect(verifyProof({ ...c, ...k, proof: c.proof(k.schemeId, k.keyIndex) })).toBe(true);
  });
});

describe("key sets", () => {
  it("encodes canonically", () => {
    expect([...KeySet.parse("0x0101=1,0x0201=1,0x0301=1").encode()]).toEqual([3, 1, 1, 1, 1, 2, 1, 1, 3, 1]);
    expect([...KeySet.parse("0x0101=1,0x0301=1").encode()]).toEqual([2, 1, 1, 1, 1, 3, 1]);
    expect(KeySet.parse("0x0101=3,0x0301=2").leafIndex(SLH_DSA_SHA2_128S, 0)).toBe(3);
  });

  it.each([
    "", "0x0301=1", "0x0301=1,0x0101=1", "0x0101=1,0x0101=1", "0x0101=0", "0x0101=33", "0x0101=20,0x0301=20",
    "0x0101=01", "0x0101=1, 0x0301=1", "0x9999=1", "0x0101=1,0x9999=1", "0x0101", "0X0101=1", "0x0101=1\n",
  ])("refuses %j", (text) => {
    expect(() => KeySet.parse(text)).toThrow();
  });
});

describe("tree and proofs", () => {
  const c = deriveCommitment(SEED, "0x0101=3,0x0301=2");
  const claim = (schemeId: number, keyIndex: number): KeyClaim => ({
    ...c, schemeId, keyIndex, proof: c.proof(schemeId, keyIndex),
    publicKey: c.keys.find((k) => k.schemeId === schemeId && k.keyIndex === keyIndex)!.publicKey,
  });

  it("verifies every committed key", () => {
    expect(c.keys).toHaveLength(5);
    for (const k of c.keys) expect(verifyProof(claim(k.schemeId, k.keyIndex))).toBe(true);
  });

  it("hashes pairs of empty leaves instead of leaving them zero", () => {
    // Five keys fill leaves 0 to 4, so the sibling at level 3 covers leaves 8 to 15, all empty.
    const pairs = nodeHash(EMPTY_LEAF, EMPTY_LEAF);
    const fours = nodeHash(pairs, pairs);
    expect(c.proof(ML_DSA_44, 0)[3]).toEqual(nodeHash(fours, fours));
  });

  it("rejects one changed byte anywhere, and any other slot", () => {
    const good = claim(ML_DSA_44, 1);
    const bad: Record<string, KeyClaim> = {
      "public key": { ...good, publicKey: flip(good.publicKey, 700) },
      wallet: { ...good, wallet: flip(good.wallet, 31) },
      root: { ...good, root: flip(good.root, 5) },
      "key set": { ...good, keySet: KeySet.parse("0x0101=3,0x0301=1") },
      "key index": { ...good, keyIndex: 0 },
      "unlisted key index": { ...good, keyIndex: 3 },
      scheme: { ...good, schemeId: SLH_DSA_SHA2_128S },
      "unlisted scheme": { ...good, schemeId: 0x0102 },
      "short proof": { ...good, proof: good.proof.slice(0, 4) },
      "long proof": { ...good, proof: [...good.proof, EMPTY_LEAF] },
    };
    good.proof.forEach((p, i) => {
      bad[`proof sibling ${i}`] = { ...good, proof: good.proof.with(i, flip(p, i)) };
    });
    expect(Object.entries(bad).filter(([, b]) => verifyProof(b)).map(([name]) => name)).toEqual([]);
  });
});

describe("wallet input", () => {
  it("refuses a 64-byte key whose halves do not match, such as an expanded secret key", () => {
    expect(() => walletFromKeypair(new Uint8Array(64).fill(7))).toThrow(/does not belong/);
    expect(() => walletFromKeypair(new Uint8Array(31))).toThrow();
  });

  it("refuses to derive keys of a scheme it cannot run", () => {
    expect(() => deriveCommitment(SEED, "0x0101=1,0x0202=1")).toThrow(/0x0202 is not supported/);
  });
});
