/**
 * Compares this library with the registry's own Rust CLI: same keypair, same key set, same root and
 * public keys. Needs a build of https://github.com/solana-program/pq-key-registry:
 *   cargo build --release --locked -p solana-pq-keys
 *   REGISTRY_CLI=<repo>/target/release/solana-pq-keys npm run compare:rust
 */
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { concat, deriveCommitment, toBase64, walletFromKeypair } from "@syra-q-auth/core";

const cli = process.env.REGISTRY_CLI;
if (!cli) throw new Error("set REGISTRY_CLI to the path of the solana-pq-keys binary");

const dir = mkdtempSync(join(tmpdir(), "q-auth-compare-"));
let failed = 0;
try {
  // One fixed test seed, then random throwaway wallets.
  const seeds = [new Uint8Array(32).fill(7), ...Array.from({ length: 4 }, () => new Uint8Array(randomBytes(32)))];
  for (const [i, seed] of seeds.entries()) {
    const w = walletFromKeypair(seed);
    const keypair = concat(seed, w.publicKey);
    const keypairFile = join(dir, `${i}.json`);
    writeFileSync(keypairFile, JSON.stringify([...keypair]), { mode: 0o600 });
    for (const [j, keySet] of ["0x0101=1,0x0201=1,0x0301=1", "0x0101=1", "0x0101=3,0x0201=2,0x0301=2"].entries()) {
      const keyFile = join(dir, `${i}-${j}.keys.json`);
      execFileSync(cli, ["root", "--keypair", keypairFile, "--keys", keySet, "--key-file", keyFile], { stdio: "ignore" });
      const rust = JSON.parse(readFileSync(keyFile, "utf8")) as { wallet: string; root: string; keys: { publicKey: string }[] };
      const ours = deriveCommitment(keypair, keySet);
      const ok =
        rust.wallet === w.address &&
        rust.root === toBase64(ours.root) &&
        rust.keys.length === ours.keys.length &&
        rust.keys.every((k, n) => k.publicKey === toBase64(ours.keys[n]!.publicKey));
      if (!ok) failed++;
      console.log(`${ok ? "match   " : "MISMATCH"} ${i === 0 ? "fixed seed " : "random seed"} ${keySet} ${toBase64(ours.root)}`);
    }
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}
if (failed) process.exit(1);
