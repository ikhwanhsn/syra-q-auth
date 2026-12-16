/**
 * SIMULATION of a world where Ed25519 can no longer be trusted. It runs against a local demo server
 * with a throwaway wallet. No quantum computer is used and no real key is attacked.
 *
 *   npm run attacker
 */
import { createLegacySession, createQAuthSession, enroll, prepareCommitment, QAuthError } from "@syra-q-auth/client";
import { deriveCommitment, toBase58 } from "@syra-q-auth/core";
import { forgeWithScalar, standInForRecoveredScalar } from "./lib/broken-curve.ts";
import { DEMO_AUD as aud, getJson, setMockBalance, startLocalDemo, throwawaySeed } from "./lib/local-demo.ts";
import { forgedEnrollment, forgedPqSession } from "./lib/forge.ts";

const SIM = { "x-qauth-sim": "ed_untrusted" };
const demo = await startLocalDemo();
const { baseUrl } = demo;
let unexpected = 0;

const step = (who: string, what: string, passed: boolean, shouldPass: boolean) => {
  if (passed !== shouldPass) unexpected++;
  console.log(`   ${passed ? "ACCEPTED" : "REFUSED "}  ${who}: ${what}${passed === shouldPass ? "" : "   <-- UNEXPECTED"}`);
};
const accepted = async (p: Promise<unknown>) => {
  try {
    await p;
    return true;
  } catch (e) {
    if (e instanceof QAuthError) return false;
    throw e;
  }
};

try {
  console.log("SIMULATION: no real quantum computer is used. The wallet is a throwaway made for this run.\n");
  const victimSeed = throwawaySeed();
  const real = prepareCommitment(victimSeed);
  const victim = real.wallet;
  const address = toBase58(victim);
  await enroll({ baseUrl, aud, keypair: victimSeed, commitment: real });
  await setMockBalance(baseUrl, address, 12_000_000);

  // Everything the attacker has: the public address and a stand-in for the recovered scalar.
  // The seed stays with the victim, as it would after a real break of the curve.
  const scalar = standInForRecoveredScalar(victimSeed);
  const forge = (message: Uint8Array) => forgeWithScalar(message, scalar, victim);

  console.log("A. Today's login: one Ed25519 signature");
  const forged = await createLegacySession({ baseUrl, aud, wallet: victim, sign: forge });
  const stolen = await getJson(baseUrl, "/demo/legacy-quote", forged.token);
  step("attacker", `claims the victim's holder tier on the legacy route (tier=${stolen.body?.tier})`, stolen.status === 200, true);

  console.log("\nB. The same forged signature on hybrid routes");
  step("attacker", "legacy session on the hybrid route", (await getJson(baseUrl, "/demo/hybrid-quote", forged.token)).status === 200, false);
  const mallory = deriveCommitment(throwawaySeed());
  step("attacker", "hybrid session with own PQ key and the victim's address", await accepted(forgedPqSession({ baseUrl, victim, forge, mallory })), false);
  step("attacker", "re-enroll the victim's wallet with own root", await accepted(forgedEnrollment({ baseUrl, victim, forge, mallory })), false);
  const agent = await createQAuthSession({ baseUrl, aud, keypair: victimSeed, commitment: real });
  step("owner   ", "hybrid session from the wallet seed", (await getJson(baseUrl, "/demo/hybrid-quote", agent.token)).status === 200, true);

  console.log("\nC. X-QAuth-Sim: ed_untrusted, the server gives Ed25519 no authority");
  step("attacker", "forge a new legacy session", await accepted(createLegacySession({ baseUrl, aud, wallet: victim, sign: forge, headers: SIM })), false);
  step("attacker", "reuse the old legacy session", (await getJson(baseUrl, "/demo/legacy-quote", forged.token, SIM)).status === 200, false);
  step("owner   ", "existing hybrid session", (await getJson(baseUrl, "/demo/hybrid-quote", agent.token, SIM)).status === 200, true);
  const fresh = await createQAuthSession({ baseUrl, aud, keypair: victimSeed, commitment: real, headers: SIM });
  step("owner   ", "new session, PQ signature only", (await getJson(baseUrl, "/demo/hybrid-quote", fresh.token, SIM)).status === 200, true);

  console.log("\nD. The limit: a wallet that never enrolled is open");
  const lateSeed = throwawaySeed();
  const late = deriveCommitment(lateSeed, "0x0101=1").wallet;
  const lateScalar = standInForRecoveredScalar(lateSeed);
  step(
    "attacker", "enroll own root for a wallet that has none",
    await accepted(forgedEnrollment({ baseUrl, victim: late, forge: (m) => forgeWithScalar(m, lateScalar, late), mallory })), true,
  );
} finally {
  demo.close();
}
if (unexpected) {
  console.error(`\n${unexpected} step(s) did not behave as expected`);
  process.exitCode = 1;
}
