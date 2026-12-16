# Syra Q-Auth

Post-quantum Sign-In with Solana, backed by the Solana PQ Key Registry.

**Live demo: [syra-q-auth.vercel.app](https://syra-q-auth.vercel.app)** · Built by [Syra](https://syraa.fun)

> **Experimental and unaudited.** This uses young cryptography libraries and has had no security review. Do not use it to guard anything of value.

A Solana address is an Ed25519 public key. When a wallet signs in to an app, the app's own server checks an Ed25519 signature. Solana's post-quantum upgrade changes what the chain accepts. It does not change that server, so every app with a wallet login has to upgrade on its own.

Q-Auth is that upgrade:

1. A wallet registers the root of its post-quantum keys once, in the [Solana PQ Key Registry](https://github.com/solana-program/pq-key-registry/blob/main/docs/PROTOCOL.md).
2. To sign in, the wallet signs a readable Sign-In with Solana message, and a registered post-quantum key signs the same challenge.
3. The server reads the root from Solana, checks both signatures and returns a 15-minute session.

Someone who can forge the wallet's Ed25519 signature still cannot sign in, and the owner still can.

## Try it

Needs Node 22.13 or later.

```bash
npm install
npm test              # 75 tests, no network
npm run web           # the demo page, on http://127.0.0.1:5178
npm run attacker      # the Q-Day simulation in a terminal
npm run agent         # an agent signs in with its keypair
```

The devnet part of the page uses our own deployment of the registry's unmodified program, see [docs/devnet.md](docs/devnet.md). To try it without devnet, `npm run local-solana` runs that program locally and prints the command that starts the page with it.

## The Q-Day simulation

No quantum computer is used, and this is not an attack on Ed25519. The simulated attacker gets the Ed25519 **scalar** of a throwaway wallet, standing in for what Shor's algorithm would recover from the address. It never gets the **seed**, which SHA-512 hides. The scalar is enough to forge any Ed25519 signature.

| | Today's wallet login | Q-Auth |
|---|---|---|
| Owner signs in today | signed in | signed in |
| Attacker signs in with a forged signature | **attacker gets in** | refused |
| Attacker registers own keys over the owner's | nothing registered | refused |
| The app stops trusting Ed25519, owner signs in | **locked out** | signed in |
| Attacker registers a wallet whose owner never did | nothing registered | **attacker gets in** |

The last row is a real limit of the registry design: a wallet must register before Ed25519 breaks.

[examples/onchain.test.ts](examples/onchain.test.ts) repeats the attacks against the registry's own program, unmodified, in an in-process Solana VM. There the program itself refuses a forged transaction that tries to register a second root.

## Add it to an app

The engine takes a web-standard `Request` and returns a `Response`. It imports nothing from Node, so it fits Next.js route handlers, Hono, edge runtimes and a browser tab.

```ts
import { OnchainRegistry } from "@syra-q-auth/core";
import { createQAuthEngine } from "@syra-q-auth/server/web";

const qauth = createQAuthEngine({
  store, // one-time challenges, shared by every instance of your server
  registry: new OnchainRegistry({ rpcUrl: process.env.RPC_URL!, programId }),
  sessionSecret: process.env.QAUTH_SESSION_SECRET!, // at least 32 random bytes
  aud: "app.example", // your host name
});

const response = await qauth.handle(request); // null if the path is not ours
const auth = qauth.authenticate(request.headers, { pq: true }); // { wallet } or a 401
```

In Express, `createQAuth(options)` returns a `router` and the guards `requirePqSession()` and `requireAnySession()`.

A browser wallet:

```ts
import { openDeviceKeys, registerOnchain, signInWithWallet } from "@syra-q-auth/client";

const keys = openDeviceKeys(wallet.publicKey); // show keys.recoveryCode to the user once
await registerOnchain({ registry, wallet, commitment: keys.commitment, lock: { passphrase: keys.recoveryCode } });
const { token } = await signInWithWallet({ baseUrl, aud, wallet, keys });
```

An agent with a keypair needs no recovery code, because its keys come from the wallet seed:

```ts
const commitment = prepareCommitment(keypair);
await registerOnchain({ registry, wallet: keypairSigner(keypair), commitment, lock: { seed } });
const { token } = await createQAuthSession({ baseUrl, aud, keypair, commitment });
```

Without `registry`, the server keeps its own list of roots instead, through `POST /pq/enroll`. The packages are not published to npm. Add a rate limit in front of these routes: anyone can ask for a challenge, and each one is stored for 60 seconds.

## Two kinds of wallet

| | Keypair (agents, servers) | Browser or hardware wallet |
|---|---|---|
| PQ keys come from | the wallet seed, as the registry specifies | a random 32-byte recovery code |
| Covered by the wallet's backup | yes | no, the user saves the code |
| Registry term | derived keys | imported keys |
| Update lock opens with | the wallet seed | the recovery code, as the registry's passphrase |

Wallets do not export their seed, so only a wallet itself could offer the first kind in a browser.

## Does it match the registry?

- **Key generation.** Byte for byte on the registry's four NIST ACVP vectors for ML-DSA-44 and SLH-DSA-SHA2-128s, and on all 100 of its round-3 Falcon-512 key pairs, public and secret.
- **Roots.** For 5 wallets and 3 key sets, all 15 roots and every public key match the registry's Rust CLI at commit `359cd0b`. See [bench/rust-comparison.txt](bench/rust-comparison.txt), or repeat it with `npm run compare:rust`.
- **Addresses and update locks.** The same values as the registry's Rust crates, for seeds and for passphrases.
- **The program.** Our transaction registers a root in the registry's own compiled program, and our reader gets it back.

The default key set is the registry's own, `0x0101=1,0x0201=1,0x0301=1`.

## Size and time

| | ML-DSA-44 | FN-DSA-R3-512 | SLH-DSA-SHA2-128s |
|---|---:|---:|---:|
| Public key | 1312 B | 897 B | 32 B |
| Signature | 2420 B | 666 B | 7856 B |
| Merkle proof | 160 B | 160 B | 160 B |
| Session request (JSON) | 5676 B | 2781 B | 11217 B |
| Key generation | 0.09 ms | 50.51 ms | 43.12 ms |
| Sign | 0.24 ms | 1.05 ms | 354.07 ms |
| Verify | 0.08 ms | 0.27 ms | 0.86 ms |
| Full server check (proof, PQ, Ed25519) | 0.9 ms | 1.14 ms | 2 ms |

Apple M5, Node v24.19.0, pure JavaScript, one thread, median after warm-up. The RPC call that reads the root is not included. Repeat it with `npm run bench`.

## Protocol

| Route | Purpose |
|---|---|
| `GET /pq/challenge?wallet=` | One-time nonce for this wallet, valid for 60 seconds |
| `POST /pq/session` | Exchange the PQ and Ed25519 signatures for a bearer session |
| `GET /pq/enrollment/:wallet` | The wallet's root, which is public |
| `POST /pq/enroll` | Store a root on the server. Only without `registry` |
| `POST /legacy/session` | Ed25519-only login, here for contrast |

The PQ key signs

```text
M = SHA-256( tag("syra-q-auth/v1/session") || wallet || tag(aud) || nonce || tag(issuedAt)
             || scheme:u16le || SHA-256(pk) )
```

where `tag(s)` is the registry's length-prefixed encoding. The wallet signs text a person can read, whose Request ID is `M`:

```text
app.example wants you to sign in with your Solana account:
<address>

Sign in together with your registered post-quantum key. This is not a transaction.

Version: 1
Nonce: <nonce>
Issued At: <time>
Request ID: <M>
```

The server checks, in order: the nonce is fresh and unused, the wallet has a root, the Merkle proof leads to that root at the leaf the key set assigns to this key, the PQ signature, the Ed25519 signature. Roots are read at `finalized`. If the RPC does not answer, sign-in fails. Every refusal gets the same response, and the reason goes only to the server's own log.

Nothing has to be switched on when Ed25519 breaks, because a Q-Auth session always needs the PQ signature. The app only has to turn its old login off.

## Threat model and limits

**Covered:** an attacker who can forge Ed25519 signatures for a registered wallet, replayed or redirected requests, a server asking for a signature meant for another server, and tampered or cross-wallet proofs.

**Not covered:**

- **Funds and payments.** This covers sign-in only. A payment is still an Ed25519 transaction until Solana accepts PQ signatures.
- **Wallets that have not registered.** Whoever can sign with Ed25519 can register them.
- **A stolen seed**, or a stolen recovery code together with the ability to forge Ed25519.
- **Stolen bearer tokens.** A token works until it expires, up to 15 minutes, including after its root is replaced. TLS must protect it.
- **A lying RPC.** The server trusts its RPC endpoint for the root. Use one you trust.
- **Response timing.** Refusals look the same but do not take the same time.

**Also worth knowing:**

- The registry is itself a demo: unaudited and without an official program ID. A root in our devnet deployment does not count anywhere else.
- We build only the registry's `Create`. `Update` and `Close` reveal the lock's secret in the transaction. The registry warns against sending them once Ed25519 forgery is plausible. Use its own CLI for them.
- The demo page runs the server code in the visitor's tab, so it proves the protocol and not a deployment. `npm run server` runs the same engine over HTTP.
- With server-side enrollment, the enrollment text names no audience. A malicious server could pass a wallet's first enrollment on to another one, but only for the root the wallet signed.
- `SqliteStore` works for several processes on one host. Several hosts need a shared database behind the same `QAuthStore` interface.
- JavaScript cannot promise constant-time code or wiped memory.
- The simulation header works only with `allowSimulation: true`. Sessions made under it are marked and refused everywhere else. Keep it off in production.

## Roadmap

Plans, in order and without dates. The registry's schedule is Solana's to set, and no audit is booked yet.

1. **Built for the hackathon:** the registry client, sign-in with two keys, support for browser wallets and agents, and the devnet demo.
2. **Next:** packages on npm, a challenge store for apps on many servers, and tests with the most used wallets.
3. **When Solana ships the official registry:** move from our devnet copy to its program ID, and follow any change to the specification.
4. **Before production:** an independent audit. Then Syra plans to be the first app to sign its users in with Q-Auth.

## What is new here

Everything in this repository was built for the Quantum Solana hackathon: the TypeScript registry client, the sign-in protocol, the server, the client, the simulation and the page. The exceptions are the files listed under License.

[Syra](https://syraa.fun)'s API, SDK and MCP server existed before and are not part of it. A small integration that is off by default lives in Syra's private repository and is not part of this submission either.

Built on [@noble/post-quantum](https://github.com/paulmillr/noble-post-quantum) and the [Solana PQ Key Registry](https://github.com/solana-program/pq-key-registry).

## License

MIT. These files come from the Solana PQ Key Registry under Apache-2.0: the vectors in [packages/core/src/kat](packages/core/src/kat/README.md), the fixtures in `packages/core/test/fixtures`, and its compiled program in [examples/fixtures](examples/fixtures/README.md).

The page uses Commit Mono, under the [SIL Open Font License](web/public/fonts/CommitMono-OFL.txt), and loads General Sans from Fontshare. The Syra name and logo are not covered by the MIT license.
