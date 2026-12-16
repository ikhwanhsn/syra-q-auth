/**
 * A Solana VM inside this process with the official registry program loaded, behind the few JSON-RPC
 * methods that `OnchainRegistry` calls. No network and no validator.
 */
import { readFileSync } from "node:fs";
import { address, getTransactionDecoder, lamports, type Lamports } from "@solana/kit";
import { FailedTransactionMetadata, LiteSVM } from "litesvm";
import { base58, base64 } from "@scure/base";
import { toBase58 } from "@syra-q-auth/core";

const PROGRAM = new URL("../fixtures/pq_key_registry.so", import.meta.url);

export function startLocalSolana() {
  const svm = new LiteSVM();
  const programId = toBase58(crypto.getRandomValues(new Uint8Array(32)));
  svm.addProgram(address(programId), readFileSync(PROGRAM));
  let down = false;

  const methods: Record<string, (params: any[]) => unknown> = {
    getAccountInfo([key]) {
      const a = svm.getAccount(address(key));
      return {
        value: a.exists
          ? { owner: a.programAddress, lamports: Number(a.lamports), data: [base64.encode(new Uint8Array(a.data)), "base64"] }
          : null,
      };
    },
    getMinimumBalanceForRentExemption: ([size]) => Number(svm.minimumBalanceForRentExemption(BigInt(size))),
    getLatestBlockhash: () => ({ value: { blockhash: svm.latestBlockhash() } }),
    getBalance: ([key]) => ({ value: Number(svm.getBalance(address(key)) ?? 0n) }),
    requestAirdrop([key, amount]) {
      svm.airdrop(address(key), lamports(BigInt(amount)) as Lamports);
      return key;
    },
    sendTransaction([encoded]) {
      const bytes = base64.decode(encoded);
      const result = svm.sendTransaction(getTransactionDecoder().decode(bytes) as Parameters<LiteSVM["sendTransaction"]>[0]);
      if (result instanceof FailedTransactionMetadata) throw new Error(`${result.err()}`);
      return base58.encode(bytes.slice(1, 65));
    },
  };

  const rpc: typeof fetch = async (_url, init) => {
    if (down) throw new Error("connection refused");
    const { method, params } = JSON.parse(String(init?.body));
    try {
      return Response.json({ result: methods[method]!(params) });
    } catch (e) {
      return Response.json({ error: { message: (e as Error).message } });
    }
  };

  return {
    programId,
    fetch: rpc,
    airdrop: (wallet: Uint8Array, sol: number) =>
      void svm.airdrop(address(toBase58(wallet)), lamports(BigInt(sol * 1e9)) as Lamports),
    setDown: (value: boolean) => void (down = value),
  };
}
