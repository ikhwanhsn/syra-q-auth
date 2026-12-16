import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { FN_DSA_R3_512, fromHex, getScheme, H, ML_DSA_44, runKats, SLH_DSA_SHA2_128S, toHex } from "../src/index.ts";

it.each([
  [ML_DSA_44, "ML-DSA-44"],
  [FN_DSA_R3_512, "FN-DSA-R3-512"],
  [SLH_DSA_SHA2_128S, "SLH-DSA-SHA2-128s"],
])("scheme %i (%s) reproduces the registry's key generation vectors byte for byte", (id) => {
  const results = runKats([id]);
  expect(results).toHaveLength(2);
  expect(results.filter((r) => !r.ok)).toEqual([]);
});

it("matches all 100 round-3 Falcon-512 key pairs the registry ships, public and secret", () => {
  const file = JSON.parse(readFileSync(new URL("./fixtures/fn_dsa_r3.json", import.meta.url), "utf8")) as {
    sets: { scheme_id: string; keys: { count: number; keygen_seed: string; pk_sha256: string; sk_sha256: string }[] }[];
  };
  const { keys } = file.sets.find((s) => Number(s.scheme_id) === FN_DSA_R3_512)!;
  const wrong = keys.filter((k) => {
    const pair = getScheme(FN_DSA_R3_512).keygen(fromHex(k.keygen_seed, 48));
    return toHex(H(pair.publicKey)) !== k.pk_sha256 || toHex(H(pair.secretKey)) !== k.sk_sha256;
  });
  expect(keys).toHaveLength(100);
  expect(wrong.map((k) => k.count)).toEqual([]);
});
