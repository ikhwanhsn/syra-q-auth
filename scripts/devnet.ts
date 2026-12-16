/**
 * Registers a wallet's root on devnet and signs in against it. The only script here that uses the
 * network. It sends one devnet transaction if the wallet is not registered yet.
 *   npm run devnet -- --program <registry program ID> --keypair <devnet keypair.json>
 * The RPC is https://api.devnet.solana.com, or QAUTH_RPC_URL.
 */
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { createQAuthSession, keypairSigner, prepareCommitment, registerOnchain } from "@syra-q-auth/client";
import { equalBytes, FN_DSA_R3_512, ML_DSA_44, OnchainRegistry, SCHEMES, SLH_DSA_SHA2_128S, toBase58, toHex, walletFromKeypair } from "@syra-q-auth/core";
import { createQAuthEngine, MemoryStore } from "@syra-q-auth/server/web";

const { values } = parseArgs({ options: { program: { type: "string" }, keypair: { type: "string" } } });
if (!values.program || !values.keypair) throw new Error("usage: npm run devnet -- --program <id> --keypair <file.json>");
const rpcUrl = process.env.QAUTH_RPC_URL ?? "https://api.devnet.solana.com";
const genesis = await (await fetch(rpcUrl, {
  method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getGenesisHash" }),
})).json() as { result?: string };
if (genesis.result !== "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG") throw new Error("this RPC is not devnet");

const keypair = Uint8Array.from(JSON.parse(readFileSync(values.keypair, "utf8")) as number[]);
const registry = new OnchainRegistry({ rpcUrl, programId: values.program });
const commitment = prepareCommitment(keypair);
console.log(`wallet    ${toBase58(commitment.wallet)}\nroot      ${toHex(commitment.root)}`);

const found = await registry.lookup(commitment.wallet);
if (found && !equalBytes(found.root, commitment.root)) throw new Error("this wallet is registered with another root");
if (!found) {
  const lock = { seed: walletFromKeypair(keypair).seed };
  const sent = await registerOnchain({ registry, wallet: keypairSigner(keypair), commitment, lock });
  console.log(`tx        ${sent.signature}\nwaiting for finality`);
}
const record = found ?? (await registry.waitForRoot(commitment.wallet, commitment.root));
console.log(`registry  ${toBase58(record.address)}`);

const aud = "devnet.example";
const engine = createQAuthEngine({
  store: new MemoryStore(), registry, aud, sessionSecret: toHex(crypto.getRandomValues(new Uint8Array(32))),
});
const inProcess: typeof fetch = async (url, init) => (await engine.handle(new Request(url, init)))!;
for (const schemeId of [ML_DSA_44, FN_DSA_R3_512, SLH_DSA_SHA2_128S]) {
  const s = await createQAuthSession({ baseUrl: `https://${aud}`, aud, fetch: inProcess, keypair, commitment, schemeId });
  console.log(`signed in with ${SCHEMES.get(schemeId)!.name} and Ed25519, pqVerified=${s.pqVerified}`);
}
