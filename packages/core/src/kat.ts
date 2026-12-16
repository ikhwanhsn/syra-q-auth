/** Known-answer tests. The registry requires a client to run them for every scheme it derives. */
import falcon from "./kat/fn_dsa_r3_512.json" with { type: "json" };
import vectors from "./kat/nist_acvp_keygen.json" with { type: "json" };
import { equalBytes, fromHex, H } from "./bytes.ts";
import { FN_DSA_R3_512, SCHEMES } from "./registry.ts";

export interface KatResult {
  schemeId: number;
  parameterSet: string;
  tcId: number;
  ok: boolean;
}

export function runKats(schemeIds: Iterable<number> = SCHEMES.keys()): KatResult[] {
  const wanted = new Set(schemeIds);
  const results: KatResult[] = [];
  for (const v of vectors.vectors) {
    const schemeId = Number(v.scheme_id);
    if (!wanted.has(schemeId)) continue;
    const s = SCHEMES.get(schemeId);
    if (!s) throw new Error(`no implementation for ${v.parameter_set}`);
    const { publicKey } = s.keygen(fromHex(v.seed.toLowerCase(), s.seedLength));
    results.push({
      schemeId,
      parameterSet: v.parameter_set,
      tcId: v.tc_id,
      ok: equalBytes(publicKey, fromHex(v.pk.toLowerCase(), s.publicKeyLength)),
    });
  }
  // The registry lists hashes for Falcon. The secret key is compared too.
  if (wanted.has(FN_DSA_R3_512)) {
    for (const v of falcon.keys) {
      const pair = SCHEMES.get(FN_DSA_R3_512)!.keygen(fromHex(v.keygen_seed, 48));
      const ok = equalBytes(H(pair.publicKey), fromHex(v.pk_sha256, 32)) && equalBytes(H(pair.secretKey), fromHex(v.sk_sha256, 32));
      results.push({ schemeId: FN_DSA_R3_512, parameterSet: falcon.parameter_set, tcId: v.count, ok });
    }
  }
  for (const id of wanted) {
    if (!results.some((r) => r.schemeId === id)) throw new Error("a scheme has no known-answer vector");
  }
  return results;
}

/** Throws unless every vector of every given scheme matches. */
export function assertKats(schemeIds?: Iterable<number>): void {
  if (runKats(schemeIds).some((r) => !r.ok)) throw new Error("a known-answer test failed: do not derive keys with this build");
}
