/** The whole flow against the official registry program: register onchain, then sign in with the root it holds. */
import { beforeEach, describe, expect, it } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";
import {
  createQAuthSession, type DeviceKeys, keypairSigner, openDeviceKeys, prepareCommitment, QAuthError, registerOnchain,
  signInWithWallet, type WalletSigner,
} from "@syra-q-auth/client";
import {
  buildCreateMessage, deriveCommitment, FN_DSA_R3_512, ML_DSA_44, OnchainRegistry, SLH_DSA_SHA2_128S, toBase58, toHex,
  toTransaction, walletBytes,
} from "@syra-q-auth/core";
import { type Attempt, createQAuthEngine, MemoryStore } from "@syra-q-auth/server/web";
import { forgeWithScalar, standInForRecoveredScalar } from "./lib/broken-curve.ts";
import { startLocalSolana } from "./lib/local-solana.ts";

const AUD = "app.example.com";
const baseUrl = `https://${AUD}`;
const seed = new Uint8Array(32).fill(42);
const commitment = prepareCommitment(seed);
const address = toBase58(commitment.wallet);

let chain: ReturnType<typeof startLocalSolana>;
let registry: OnchainRegistry;
let attempts: Attempt[];
let engine: ReturnType<typeof createQAuthEngine>;
let o: { baseUrl: string; aud: string; fetch: typeof fetch };

beforeEach(() => {
  chain = startLocalSolana();
  registry = new OnchainRegistry({ rpcUrl: "http://local", programId: chain.programId, fetch: chain.fetch });
  attempts = [];
  engine = createQAuthEngine({
    store: new MemoryStore(), registry, aud: AUD, sessionSecret: "test-only-session-secret-0123456789abcdef",
    onAttempt: (a) => attempts.push(a),
  });
  o = { baseUrl, aud: AUD, fetch: async (url, init) => (await engine.handle(new Request(url, init))) ?? new Response("{}", { status: 404 }) };
});

const register = async () => {
  chain.airdrop(commitment.wallet, 1);
  return registerOnchain({ registry, wallet: keypairSigner(seed), commitment, lock: { seed } });
};

describe("an agent with its keypair", () => {
  it("registers its root in the official program and signs in with each default scheme", async () => {
    await expect(createQAuthSession({ ...o, keypair: seed, commitment })).rejects.toThrow(QAuthError);
    expect(attempts.at(-1)?.reason).toBe("not_enrolled");

    const { registry: account } = await register();
    expect((await registry.lookup(commitment.wallet))?.root).toEqual(commitment.root);
    for (const schemeId of [ML_DSA_44, FN_DSA_R3_512, SLH_DSA_SHA2_128S]) {
      const s = await createQAuthSession({ ...o, keypair: seed, commitment, schemeId });
      expect(s).toMatchObject({ pqVerified: true, edVerified: true });
      const auth = engine.authenticate(new Headers({ authorization: `Bearer ${s.token}` }), { pq: true });
      expect(auth).toMatchObject({ wallet: address });
    }
    const shown = await (await o.fetch(`${baseUrl}/pq/enrollment/${address}`)).json();
    expect(shown).toEqual({ wallet: address, root: toHex(commitment.root), source: "solana", registry: toBase58(account) });
  });

  it("takes no enrollment of its own when roots come from the registry", async () => {
    expect((await o.fetch(`${baseUrl}/pq/enroll`, { method: "POST", body: "{}" })).status).toBe(404);
  });

  it("refuses sign-ins, instead of guessing, while the RPC is down", async () => {
    await register();
    chain.setDown(true);
    await expect(createQAuthSession({ ...o, keypair: seed, commitment })).rejects.toMatchObject({ status: 503 });
    expect(attempts.at(-1)?.reason).toBe("registry_unavailable");
    chain.setDown(false);
    await expect(createQAuthSession({ ...o, keypair: seed, commitment })).resolves.toMatchObject({ pqVerified: true });
  });
});

describe("SIMULATION: an attacker who can forge the wallet's Ed25519 signature", () => {
  const scalar = standInForRecoveredScalar(seed);
  const forge = (m: Uint8Array) => forgeWithScalar(m, scalar, commitment.wallet);
  const attacker: WalletSigner = {
    publicKey: commitment.wallet,
    signMessage: async (m) => forge(m),
    signTransaction: async (tx) => toTransaction(tx.slice(65), forge(tx.subarray(65))),
  };

  it("cannot sign in with keys that are not registered", async () => {
    await register();
    await expect(signInWithWallet({ ...o, wallet: attacker, keys: openDeviceKeys(commitment.wallet) })).rejects.toThrow(QAuthError);
    expect(attempts.at(-1)?.reason).toBe("proof");
  });

  it("cannot register over an existing root: the official program refuses", async () => {
    await register();
    const mallory = openDeviceKeys(commitment.wallet);
    const lock = { passphrase: mallory.recoveryCode };
    await expect(registerOnchain({ registry, wallet: attacker, commitment: mallory.commitment, lock })).rejects.toThrow(/already has/);
    // Skip our own check and send it anyway. The forged signature is valid, so only the program can refuse.
    const { result } = (await (await chain.fetch("", { body: JSON.stringify({ method: "getLatestBlockhash", params: [] }) })).json()) as any;
    const message = buildCreateMessage({
      programId: registry.programId, wallet: commitment.wallet, root: mallory.commitment.root, lockSecret: new Uint8Array(32).fill(1),
      deposit: 0n, blockhash: walletBytes(result.value.blockhash),
    });
    expect(ed25519.verify(forge(message), message, commitment.wallet)).toBe(true);
    await expect(registry.send(toTransaction(message, forge(message)))).rejects.toThrow(/sendTransaction failed/);
    expect((await registry.lookup(commitment.wallet))?.root).toEqual(commitment.root);
  });

  it("can register first if the owner never did, which is the registry's own limit", async () => {
    chain.airdrop(commitment.wallet, 1);
    const mallory = openDeviceKeys(commitment.wallet);
    await registerOnchain({ registry, wallet: attacker, commitment: mallory.commitment, lock: { passphrase: mallory.recoveryCode } });
    await expect(signInWithWallet({ ...o, wallet: attacker, keys: mallory })).resolves.toMatchObject({ pqVerified: true });
  });
});

describe("a browser wallet, which does not export its seed", () => {
  it("registers device keys, shows readable text, and comes back with the recovery code", async () => {
    const inner = keypairSigner(seed);
    const shown: string[] = [];
    const wallet: WalletSigner = {
      ...inner,
      signMessage: (m) => {
        shown.push(new TextDecoder().decode(m));
        return inner.signMessage(m);
      },
    };
    chain.airdrop(wallet.publicKey, 1);
    const keys = openDeviceKeys(wallet.publicKey);
    expect(keys.commitment.root).not.toEqual(commitment.root);
    await registerOnchain({ registry, wallet, commitment: keys.commitment, lock: { passphrase: keys.recoveryCode } });
    await expect(signInWithWallet({ ...o, wallet, keys })).resolves.toMatchObject({ pqVerified: true, edVerified: true });
    expect(shown[0]).toContain(`${AUD} wants you to sign in with your Solana account:\n${address}\n`);

    const restored: DeviceKeys = openDeviceKeys(wallet.publicKey, keys.recoveryCode);
    expect(restored.commitment.root).toEqual(keys.commitment.root);
    await expect(signInWithWallet({ ...o, wallet, keys: restored })).resolves.toMatchObject({ pqVerified: true });
  });

  it("needs the wallet too: the recovery code alone does not sign in", async () => {
    chain.airdrop(commitment.wallet, 1);
    const keys = openDeviceKeys(commitment.wallet);
    await registerOnchain({ registry, wallet: keypairSigner(seed), commitment: keys.commitment, lock: { passphrase: keys.recoveryCode } });
    const thief = { ...keypairSigner(new Uint8Array(32).fill(66)), publicKey: commitment.wallet };
    await expect(signInWithWallet({ ...o, wallet: thief, keys })).rejects.toThrow(QAuthError);
    expect(attempts.at(-1)?.reason).toBe("ed_signature");
  });
});

it("does not sign for another app, even if a server asks", async () => {
  await expect(createQAuthSession({ ...o, aud: "bank.example", keypair: seed, commitment })).rejects.toThrow(/expected "bank.example"/);
});

it("keeps the browser and agent key sets on the registry's default", () => {
  expect(deriveCommitment(seed).keySet.toString()).toBe("0x0101=1,0x0201=1,0x0301=1");
});
