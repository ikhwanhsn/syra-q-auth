/** Registration and sign-in on devnet, with the visitor's own wallet or a throwaway one. */
import {
  type DeviceKeys, keypairSigner, openDeviceKeys, QAuthError, registerOnchain, signInWithWallet, type WalletSigner,
} from "@syra-q-auth/client";
import { equalBytes, OnchainRegistry, toBase58, toHex, walletBytes } from "@syra-q-auth/core";
import { createQAuthEngine, MemoryStore } from "@syra-q-auth/server/web";
import { DEVNET } from "./config.ts";
import { $, el, paint } from "./dom.ts";
import { connectWallet, watchWallets } from "./wallets.ts";

const explorer = (kind: "tx" | "address", id: string) => {
  const a = el("a", kind === "tx" ? "View transaction" : id) as HTMLAnchorElement;
  a.href = `https://explorer.solana.com/${kind}/${id}?cluster=devnet`;
  a.rel = "noreferrer";
  a.target = "_blank";
  return a;
};

export function startDevnet() {
  if (!DEVNET.programId) {
    $("devnet-closed").hidden = false;
    $("devnet-open").hidden = true;
    return;
  }
  const registry = new OnchainRegistry({ rpcUrl: DEVNET.rpcUrl, programId: DEVNET.programId });
  const aud = location.host;
  const engine = createQAuthEngine({
    store: new MemoryStore(), registry, aud, sessionSecret: toHex(crypto.getRandomValues(new Uint8Array(32))),
  });
  const client = {
    baseUrl: location.origin, aud,
    fetch: (async (url, init) => (await engine.handle(new Request(url, init))) ?? new Response("{}", { status: 404 })) as typeof fetch,
  };

  let wallet: WalletSigner | undefined;
  let keys: DeviceKeys | undefined;
  /** Null until the chain has been read. */
  let registered: Uint8Array | null | undefined;
  let busy = false;

  const status = (text: string, kind: "" | "good" | "bad" = "", link?: HTMLElement) => {
    $("status").className = kind;
    $("status").replaceChildren(text, ...(link ? [" ", link] : []));
  };
  const matches = () => !!keys && !!registered && equalBytes(registered, keys.commitment.root);
  const refresh = () => {
    const on = (id: string, ok: boolean) => (($(id) as HTMLButtonElement).disabled = busy || !ok);
    $("wallets").querySelectorAll("button").forEach((b) => (b.disabled = busy));
    on("new-keys", !!wallet && registered === null && !keys);
    $("open-keys").querySelectorAll<HTMLButtonElement | HTMLInputElement>("button, input").forEach((x) => (x.disabled = busy || !wallet));
    on("register", !!keys && registered === null);
    on("sign", matches());
    for (const [id, done] of [["wallet", !!wallet], ["keys", !!keys], ["register", matches()]] as const) {
      $(`step-${id}`).classList.toggle("done", done);
    }
  };

  /** Runs one step, with every button disabled and a readable error if it fails. */
  const act = (working: string, f: () => Promise<void>) => async () => {
    if (busy) return;
    busy = true;
    refresh();
    status(working);
    await paint();
    try {
      await f();
    } catch (e) {
      status(
        e instanceof QAuthError
          ? e.status === 503 ? "Devnet did not answer, so the sign-in was refused. Try again." : "The server refused the sign-in."
          : `Did not work: ${e instanceof Error ? e.message : "the wallet refused"}.`,
        "bad",
      );
    }
    busy = false;
    refresh();
  };

  async function use(signer: WalletSigner, name: string) {
    const found = await registry.lookup(signer.publicKey);
    wallet = signer;
    keys = undefined;
    registered = found?.root ?? null;
    $("keys").hidden = true;
    const address = toBase58(signer.publicKey);
    $("wallet-note").replaceChildren(`${name}: `, explorer("address", address));
    ($("address") as HTMLInputElement).value = address;
    status(found ? "This wallet is already registered. Enter its recovery code to sign in." : "Connected. This wallet has no root on devnet yet.");
  }

  const throwaway = el("button", "Use a throwaway wallet", "btn ghost") as HTMLButtonElement;
  throwaway.type = "button";
  throwaway.addEventListener("click", act("Making a wallet and asking the devnet faucet for SOL…", async () => {
    const signer = keypairSigner(crypto.getRandomValues(new Uint8Array(32)));
    const address = toBase58(signer.publicKey);
    await use(signer, "Throwaway wallet");
    status((await fund(address)) ? "Your throwaway wallet has devnet SOL." : `The devnet faucet is busy. Send 0.01 devnet SOL to ${address}, or connect a wallet that has some.`);
  }));

  async function fund(address: string): Promise<boolean> {
    const rpc = async (method: string, params: unknown[]) =>
      (await (await fetch(DEVNET.rpcUrl, {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      })).json()) as { result?: { value?: number } };
    try {
      if (!(await rpc("requestAirdrop", [address, 10_000_000])).result) return false;
      for (let i = 0; i < 15; i++) {
        await new Promise((r) => setTimeout(r, 1_500));
        if ((await rpc("getBalance", [address, { commitment: "confirmed" }])).result?.value) return true;
      }
    } catch {
      // Reported by the caller.
    }
    return false;
  }

  watchWallets((names) => {
    $("wallets").replaceChildren(
      ...names.map((name) => {
        const b = el("button", name, "btn flare") as HTMLButtonElement;
        b.type = "button";
        b.addEventListener("click", act(`Waiting for ${name}…`, async () => use(await connectWallet(name), name)));
        return b;
      }),
      throwaway,
    );
    if (!wallet) $("wallet-note").textContent = names.length ? "Set your wallet to devnet first." : "No Solana wallet found in this browser.";
    refresh();
  });

  const showKeys = () => {
    $("recovery").textContent = keys!.recoveryCode;
    $("root").textContent = toHex(keys!.commitment.root);
    $("keys").hidden = false;
  };
  $("new-keys").addEventListener("click", act("Making three keys and testing each one…", async () => {
    keys = openDeviceKeys(wallet!.publicKey);
    showKeys();
    status("Keys ready. Save the recovery code, then register.");
  }));
  $("open-keys").addEventListener("submit", (e) => {
    e.preventDefault();
    void act("Opening your keys…", async () => {
      const opened = openDeviceKeys(wallet!.publicKey, $<HTMLInputElement>("code").value.trim());
      if (registered && !equalBytes(registered, opened.commitment.root)) throw new Error("this code does not match the registered root");
      keys = opened;
      showKeys();
      status(registered ? "Keys match the root on Solana. You can sign in." : "Keys ready. Register them next.");
    })();
  });
  $("copy").addEventListener("click", () => void navigator.clipboard.writeText(keys!.recoveryCode).then(() => status("Recovery code copied.")));

  $("register").addEventListener("click", act("Locking the registration, then asking your wallet to sign…", async () => {
    const { signature } = await registerOnchain({
      registry, wallet: wallet!, commitment: keys!.commitment, lock: { passphrase: keys!.recoveryCode },
    });
    status("Sent. Waiting for Solana to finalize it, usually under 30 seconds.", "", explorer("tx", signature));
    registered = (await registry.waitForRoot(wallet!.publicKey, keys!.commitment.root)).root;
    status("Registered and finalized. You can sign in now.", "good", explorer("tx", signature));
  }));

  $("sign").addEventListener("click", act("Waiting for your wallet…", async () => {
    const s = await signInWithWallet({ ...client, wallet: wallet!, keys: keys! });
    status(`Signed in until ${new Date(s.expiresAt).toLocaleTimeString("en-GB")}. Both signatures verified against the root on Solana.`, "good");
  }));

  const lookup = async (address: string) => {
    const show = (rows: [string, string | HTMLElement][]) =>
      $("found").replaceChildren(...rows.flatMap(([k, v]) => {
        const dd = el("dd");
        dd.append(v);
        return [el("dt", k), dd];
      }));
    let bytes: Uint8Array;
    try {
      bytes = walletBytes(address);
    } catch {
      return show([["Not a wallet address", "Enter a Solana address."]]);
    }
    try {
      const r = await registry.lookup(bytes);
      show(r
        ? [["Root", toHex(r.root)], ["Registry account", explorer("address", toBase58(r.address))]]
        : [["Not registered", "Whoever can forge this wallet's Ed25519 signature could register it first."]]);
    } catch {
      show([["Devnet did not answer", "Try again in a moment."]]);
    }
  };
  $("lookup").addEventListener("submit", (e) => {
    e.preventDefault();
    void lookup($<HTMLInputElement>("address").value.trim());
  });
  if (DEVNET.exampleWallet) ($("address") as HTMLInputElement).value = DEVNET.exampleWallet;
  refresh();
}
