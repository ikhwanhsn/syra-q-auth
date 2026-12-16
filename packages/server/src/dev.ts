/**
 * Demo server. Listens on localhost only, because it honours the simulation header. Set
 * QAUTH_REGISTRY_PROGRAM (and QAUTH_RPC_URL, devnet by default) to read roots from Solana.
 */
import { randomBytes } from "node:crypto";
import { OnchainRegistry } from "@syra-q-auth/core";
import { createDemoApp } from "./app.ts";
import { SqliteStore } from "./sqlite.ts";

let secret = process.env.QAUTH_SESSION_SECRET;
if (!secret) {
  secret = randomBytes(32).toString("hex");
  console.log("QAUTH_SESSION_SECRET is not set: using a random one, so sessions end when this process does.");
}
const programId = process.env.QAUTH_REGISTRY_PROGRAM;
const registry = programId
  ? new OnchainRegistry({ programId, rpcUrl: process.env.QAUTH_RPC_URL ?? "https://api.devnet.solana.com" })
  : undefined;
const port = Number(process.env.PORT ?? 8787);
const app = createDemoApp({
  aud: process.env.QAUTH_AUD ?? "app.example", store: new SqliteStore(process.env.QAUTH_DB ?? "qauth-demo.db"), sessionSecret: secret, registry,
});
app.listen(port, "127.0.0.1", () =>
  console.log(`Syra Q-Auth demo server on http://127.0.0.1:${port} (simulation enabled, roots from ${registry ? "Solana" : "this server"})`),
);
