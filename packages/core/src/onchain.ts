/**
 * The onchain half of the Solana PQ Key Registry v1: the registry account, the update lock and the
 * `Create` transaction. Normative text: docs/PROTOCOL.md in solana-program/pq-key-registry.
 *
 * Only `Create` is built here. `Update` and `Close` reveal the lock's secret, so leave them to the
 * registry's own CLI.
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { argon2id } from "@noble/hashes/argon2.js";
import { expand, extract } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ascii, concat, equalBytes, fromBase64, H, tag, toBase58, toBase64, walletBytes } from "./bytes.ts";
import { TAGS } from "./registry.ts";

export const REGISTRY_ACCOUNT_LENGTH = 114;
const SYSTEM_PROGRAM = new Uint8Array(32);

// ── Addresses ───────────────────────────────────────────────────────────────

function isOnCurve(address: Uint8Array): boolean {
  try {
    ed25519.Point.fromBytes(address, true);
    return true;
  } catch {
    return false;
  }
}

/** The registry PDA of a wallet: seeds `[b"registry", wallet]`. */
export function registryAddress(programId: Uint8Array, wallet: Uint8Array): { address: Uint8Array; bump: number } {
  if (programId.length !== 32 || wallet.length !== 32) throw new Error("expected 32-byte addresses");
  for (let bump = 255; bump >= 0; bump--) {
    const address = H(ascii("registry"), wallet, Uint8Array.of(bump), programId, ascii("ProgramDerivedAddress"));
    if (!isOnCurve(address)) return { address, bump };
  }
  throw new Error("no registry address for this wallet");
}

// ── Account ─────────────────────────────────────────────────────────────────

export interface RegistryRecord {
  wallet: Uint8Array;
  root: Uint8Array;
  lockNonce: Uint8Array;
  lock: Uint8Array;
  /** The registry account this was read from. */
  address: Uint8Array;
}

/** Decodes a registry account and checks that it belongs to `wallet`. Throws on anything unexpected. */
export function decodeRegistryAccount(data: Uint8Array, programId: Uint8Array, wallet: Uint8Array): RegistryRecord {
  const { address, bump } = registryAddress(programId, wallet);
  if (data.length !== REGISTRY_ACCOUNT_LENGTH || data[0] !== 1) throw new Error("not a v1 registry account");
  if (data[1] !== bump || !equalBytes(data.subarray(2, 34), wallet)) throw new Error("the registry belongs to another wallet");
  const root = data.slice(34, 66);
  if (equalBytes(root, new Uint8Array(32))) throw new Error("the registry holds no root");
  return { wallet, root, lockNonce: data.slice(66, 82), lock: data.slice(82, 114), address };
}

// ── Update lock ─────────────────────────────────────────────────────────────

const UNLOCK_TAG = "solana-pq-key-registry/v1/unlock";
const LOCK_TAG = "solana-pq-key-registry/v1/lock";
const PASSPHRASE_TAG = "solana-pq-key-registry/v1/passphrase";

/** `secret` is the wallet seed, or what `passphraseSecret` returns. */
export function deriveUnlock(secret: Uint8Array, lockNonce: Uint8Array): Uint8Array {
  if (secret.length !== 32 || lockNonce.length !== 16) throw new Error("expected a 32-byte secret and a 16-byte nonce");
  return expand(sha256, extract(sha256, secret, tag(TAGS.master)), concat(tag(UNLOCK_TAG), lockNonce), 32);
}

export const lockOf = (unlock: Uint8Array): Uint8Array => H(tag(LOCK_TAG), unlock);

/** The registry's passphrase lock, for wallets that do not export their seed. Takes about a second. */
export function passphraseSecret(passphrase: string, wallet: Uint8Array): Uint8Array {
  return argon2id(new TextEncoder().encode(passphrase.normalize("NFKC")), concat(tag(PASSPHRASE_TAG), wallet), {
    m: 65_536, t: 3, p: 1, version: 0x13, dkLen: 32,
  });
}

// ── Create ──────────────────────────────────────────────────────────────────

const compact = (n: number): Uint8Array => {
  if (n > 0x7f) throw new Error("too long for this transaction builder");
  return Uint8Array.of(n);
};
const list = (items: Uint8Array[]) => concat(compact(items.length), ...items);

export interface CreateArgs {
  programId: Uint8Array;
  wallet: Uint8Array;
  root: Uint8Array;
  /** The wallet seed or a passphrase secret. Opens the lock later. */
  lockSecret: Uint8Array;
  /** What the registry account still lacks of its rent-exempt minimum. */
  deposit: bigint;
  blockhash: Uint8Array;
  /** Tests only. A wallet must never set the same lock twice. */
  lockNonce?: Uint8Array;
}

/** The message of one transaction: fund the registry account, then register the root. The wallet pays. */
export function buildCreateMessage(a: CreateArgs): Uint8Array {
  if (equalBytes(a.root, new Uint8Array(32)) || a.root.length !== 32) throw new Error("invalid root");
  const lockNonce = a.lockNonce ?? crypto.getRandomValues(new Uint8Array(16));
  const lock = lockOf(deriveUnlock(a.lockSecret, lockNonce));
  const transfer = new Uint8Array(12);
  const view = new DataView(transfer.buffer);
  view.setUint32(0, 2, true);
  view.setBigUint64(4, a.deposit, true);
  const create = concat(Uint8Array.of(0), a.root, lockNonce, lock);
  const instruction = (program: number, accounts: number[], data: Uint8Array) =>
    concat(Uint8Array.of(program), compact(accounts.length), Uint8Array.from(accounts), compact(data.length), data);
  return concat(
    Uint8Array.of(1, 0, 2), // one signer, two read-only programs
    list([a.wallet, registryAddress(a.programId, a.wallet).address, SYSTEM_PROGRAM, a.programId]),
    a.blockhash,
    list([...(a.deposit > 0n ? [instruction(2, [0, 1], transfer)] : []), instruction(3, [0, 1, 2], create)]),
  );
}

/** A one-signer transaction. Without a signature it is the form wallets expect to sign. */
export const toTransaction = (message: Uint8Array, signature: Uint8Array = new Uint8Array(64)): Uint8Array =>
  concat(Uint8Array.of(1), signature, message);

// ── RPC ─────────────────────────────────────────────────────────────────────

export interface RegistryOptions {
  /** Keep it secret if it carries a key: errors thrown here never contain it. */
  rpcUrl: string;
  /** The registry has no official program ID yet, so there is no default. */
  programId: string;
  fetch?: typeof fetch;
  timeoutMs?: number;
}

export class RegistryUnavailable extends Error {}

/** Reads and creates registry accounts through a Solana RPC endpoint. */
export class OnchainRegistry {
  readonly programId: Uint8Array;

  constructor(private readonly options: RegistryOptions) {
    this.programId = walletBytes(options.programId);
  }

  private async rpc<T>(method: string, params: unknown[]): Promise<T> {
    let body: { result?: T; error?: { message?: string } };
    try {
      const res = await (this.options.fetch ?? fetch)(this.options.rpcUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
        signal: AbortSignal.timeout(this.options.timeoutMs ?? 10_000),
      });
      if (!res.ok) throw new Error();
      body = (await res.json()) as typeof body;
    } catch {
      throw new RegistryUnavailable(`the Solana RPC did not answer ${method}`);
    }
    if (body.error || body.result === undefined) {
      throw new RegistryUnavailable(`${method} failed: ${body.error?.message ?? "no result"}`);
    }
    return body.result;
  }

  private async account(address: Uint8Array) {
    // Finalized, so a root cannot be rolled back after a login relied on it.
    const { value } = await this.rpc<{ value: { owner: string; lamports: number; data: [string, string] } | null }>(
      "getAccountInfo", [toBase58(address), { encoding: "base64", commitment: "finalized" }],
    );
    return value;
  }

  /** The wallet's registered root, or null if it has none. Throws `RegistryUnavailable` if the RPC fails. */
  async lookup(wallet: Uint8Array): Promise<RegistryRecord | null> {
    const value = await this.account(registryAddress(this.programId, wallet).address);
    // Anyone can send lamports to the address before it is registered.
    if (!value || value.owner !== toBase58(this.programId)) return null;
    try {
      return decodeRegistryAccount(fromBase64(value.data[0], REGISTRY_ACCOUNT_LENGTH), this.programId, wallet);
    } catch {
      return null;
    }
  }

  /** An unsigned `Create` transaction for the wallet to sign, with the deposit and blockhash filled in. */
  async prepareCreate(a: { wallet: Uint8Array; root: Uint8Array; lockSecret: Uint8Array }) {
    const { address } = registryAddress(this.programId, a.wallet);
    const [existing, rent, latest] = await Promise.all([
      this.account(address),
      this.rpc<number>("getMinimumBalanceForRentExemption", [REGISTRY_ACCOUNT_LENGTH]),
      this.rpc<{ value: { blockhash: string } }>("getLatestBlockhash", [{ commitment: "confirmed" }]),
    ]);
    if (existing && existing.owner === toBase58(this.programId)) throw new Error("this wallet already has a registered root");
    const message = buildCreateMessage({
      ...a,
      programId: this.programId,
      deposit: BigInt(Math.max(0, rent - (existing?.lamports ?? 0))),
      blockhash: walletBytes(latest.value.blockhash),
    });
    return { message, transaction: toTransaction(message), registry: address };
  }

  async send(transaction: Uint8Array): Promise<string> {
    return this.rpc<string>("sendTransaction", [toBase64(transaction), { encoding: "base64", preflightCommitment: "confirmed" }]);
  }

  /** Waits until `lookup` returns this root, which needs finality: usually 15 to 30 seconds. */
  async waitForRoot(wallet: Uint8Array, root: Uint8Array, timeoutMs = 90_000): Promise<RegistryRecord> {
    const until = Date.now() + timeoutMs;
    while (Date.now() < until) {
      const found = await this.lookup(wallet).catch(() => null);
      if (found && equalBytes(found.root, root)) return found;
      await new Promise((r) => setTimeout(r, 2_000));
    }
    throw new Error("the registration was sent but is not finalized yet, so look it up again in a minute");
  }
}
