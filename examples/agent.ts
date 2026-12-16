/**
 * An agent derives its PQ keys, enrolls the root, signs a hybrid session and calls a protected route.
 *
 *   npm run agent                                          local demo server, throwaway wallet
 *   npm run agent -- --base-url http://127.0.0.1:8787      a running demo server
 *   npm run agent -- --base-url <url> --aud <host name>    a server that signs in for another name
 *   npm run agent -- --keypair <file.json>                 your own test wallet
 *   npm run agent -- --probe https://host/route            also ask a real route for its price
 *
 * Dry run only: it never pays. --probe sends one GET with the session and prints the x402 offer.
 */
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { createQAuthSession, enroll, prepareCommitment } from "@syra-q-auth/client";
import { ML_DSA_44, schemeIdText, toBase58, toHex } from "@syra-q-auth/core";
import { DEMO_AUD, getJson, setMockBalance, startLocalDemo, throwawaySeed } from "./lib/local-demo.ts";

const { values: args } = parseArgs({
  options: { "base-url": { type: "string" }, aud: { type: "string", default: DEMO_AUD }, keypair: { type: "string" }, probe: { type: "string" } },
});
const { aud } = args;
const local = args["base-url"] ? null : await startLocalDemo();
const baseUrl = args["base-url"] ?? local!.baseUrl;
const keypair = args.keypair
  ? Uint8Array.from(JSON.parse(readFileSync(args.keypair, "utf8")) as number[])
  : throwawaySeed();

try {
  console.log("1. Derive PQ keys from the wallet seed (registry v1), run the known answers and self-check each key");
  const commitment = prepareCommitment(keypair);
  const wallet = toBase58(commitment.wallet);
  console.log(`   wallet   ${wallet}\n   key set  ${commitment.keySet}`);
  for (const k of commitment.keys) console.log(`   key      ${schemeIdText(k.schemeId)}/${k.keyIndex}  ${k.publicKey.length}-byte public key`);
  console.log(`   root     ${toHex(commitment.root)}`);
  commitment.proof(ML_DSA_44, 0).forEach((p, i) => console.log(`   proof[${i}] ${toHex(p)}`));

  console.log("\n2. Enroll the root with the demo server (see examples/onchain.test.ts for the registry itself)");
  const known = await getJson(baseUrl, `/pq/enrollment/${wallet}`);
  if (known.body?.root === toHex(commitment.root)) console.log("   already enrolled with this root");
  else console.log(`   enrolled at ${(await enroll({ baseUrl, aud, keypair, commitment })).enrolledAt}`);

  console.log("\n3. Sign a fresh challenge with ML-DSA-44 and Ed25519");
  const session = await createQAuthSession({ baseUrl, aud, keypair, commitment });
  console.log(`   session until ${session.expiresAt}  pqVerified=${session.pqVerified}  edVerified=${session.edVerified}`);

  console.log("\n4. Ask a hybrid route for its price (mock balance and price, no payment)");
  await setMockBalance(baseUrl, wallet, 1_500_000);
  const quote = await getJson(baseUrl, "/demo/hybrid-quote", session.token);
  console.log(`   HTTP ${quote.status}  tier=${quote.body?.tier}  list=$${quote.body?.listPriceUsd}  price=$${quote.body?.priceUsd}`);

  if (args.probe) {
    console.log(`\n5. Dry run: GET ${args.probe} with the session, without paying`);
    const url = new URL(args.probe);
    if (url.protocol !== "https:" && url.hostname !== "127.0.0.1" && url.hostname !== "localhost") {
      throw new Error("--probe needs https, because the request carries a bearer token");
    }
    const r = await getJson(url.origin, url.pathname + url.search, session.token);
    console.log(`   HTTP ${r.status}${r.status === 402 ? "  payment required, nothing was paid" : ""}`);
    const accepts = (r.body?.accepts ?? []) as { network?: string; amount?: string }[];
    for (const a of accepts) console.log(`   offer  ${a.network}  ${a.amount}`);
  }
} finally {
  local?.close();
}
