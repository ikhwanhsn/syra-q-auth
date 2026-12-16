/**
 * Prints the root, keys and proofs of a Solana keypair file, to compare with the registry's Rust CLI:
 *   npm run root -- <keypair.json> [key set]
 * Prints public data only.
 */
import { readFileSync } from "node:fs";
import { prepareCommitment } from "@syra-q-auth/client";
import { DEFAULT_KEY_SET, schemeIdText, toBase58, toBase64, toHex } from "@syra-q-auth/core";

const [file, keySet = DEFAULT_KEY_SET] = process.argv.slice(2);
if (!file) throw new Error("usage: npm run root -- <keypair.json> [key set]");
const c = prepareCommitment(Uint8Array.from(JSON.parse(readFileSync(file, "utf8")) as number[]), keySet);
console.log(
  JSON.stringify(
    {
      wallet: toBase58(c.wallet),
      keySet,
      root: toBase64(c.root),
      rootHex: toHex(c.root),
      keys: c.keys.map((k) => ({
        schemeId: schemeIdText(k.schemeId),
        keyIndex: k.keyIndex,
        publicKey: toBase64(k.publicKey),
        proof: c.proof(k.schemeId, k.keyIndex).map(toHex),
      })),
    },
    null,
    2,
  ),
);
