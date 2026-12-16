/** Finds browser wallets through the Wallet Standard and adapts them to the client's `WalletSigner`. */
import type { WalletSigner } from "@syra-q-auth/client";
import { equalBytes } from "@syra-q-auth/core";

interface Account {
  address: string;
  publicKey: Uint8Array;
}
type Feature<In, Out> = { [method: string]: (input: In) => Promise<Out> };
interface Wallet {
  name: string;
  chains: readonly string[];
  features: Record<string, unknown>;
}

const DEVNET = "solana:devnet";
const NEEDED = ["standard:connect", "solana:signMessage", "solana:signTransaction"];
const wallets: Wallet[] = [];

/** Calls back now and whenever another usable wallet appears. */
export function watchWallets(onChange: (names: string[]) => void) {
  const api = {
    register(...found: Wallet[]) {
      for (const w of found) {
        if (!wallets.includes(w) && NEEDED.every((f) => f in w.features) && w.chains.some((c) => c.startsWith("solana:"))) wallets.push(w);
      }
      onChange(wallets.map((w) => w.name));
    },
  };
  window.addEventListener("wallet-standard:register-wallet", (e) => (e as CustomEvent<(a: typeof api) => void>).detail(api));
  window.dispatchEvent(new CustomEvent("wallet-standard:app-ready", { detail: api }));
  onChange(wallets.map((w) => w.name));
}

export async function connectWallet(name: string): Promise<WalletSigner> {
  const wallet = wallets.find((w) => w.name === name)!;
  const call = <In, Out>(feature: string, method: string, input: In) => (wallet.features[feature] as Feature<In, Out>)[method]!(input);
  const { accounts } = await call<object, { accounts: Account[] }>("standard:connect", "connect", {});
  const account = accounts[0];
  if (!account) throw new Error("the wallet shared no account");
  return {
    publicKey: new Uint8Array(account.publicKey),
    async signMessage(message) {
      const [out] = await call<object, { signature: Uint8Array; signedMessage: Uint8Array }[]>(
        "solana:signMessage", "signMessage", { account, message },
      );
      if (!out || !equalBytes(new Uint8Array(out.signedMessage), message)) throw new Error("the wallet signed a different message");
      return new Uint8Array(out.signature);
    },
    async signTransaction(transaction) {
      const [out] = await call<object, { signedTransaction: Uint8Array }[]>(
        "solana:signTransaction", "signTransaction", { account, transaction, chain: DEVNET },
      );
      if (!out) throw new Error("the wallet returned no transaction");
      return new Uint8Array(out.signedTransaction);
    },
  };
}
