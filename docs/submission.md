# Submission draft

Fill in the [brackets]. Every number comes from `npm test`, `npm run compare:rust` or `npm run bench`.

**Name:** Syra Q-Auth
**Category:** Developer tools
**One line:** Post-quantum Sign-In with Solana, backed by the Solana PQ Key Registry.

## Description

Solana's post-quantum upgrade will not fix wallet logins. When a wallet signs in to an app, the app's own server checks an Ed25519 signature, and no change to the chain reaches that check.

Q-Auth is a drop-in upgrade for that login. A wallet registers the root of its post-quantum keys once, in the Solana PQ Key Registry. To sign in, the wallet signs a readable Sign-In with Solana message and a registered post-quantum key signs the same challenge. The server reads the root from Solana and checks both. Someone who can forge the wallet's Ed25519 signature cannot sign in. The owner still can.

Try it: the page plays Q-Day against today's login and Q-Auth side by side, running the real server code. With a devnet wallet you can register a root and sign in.

Built during the hackathon, all of it new:

- TypeScript client for the PQ Key Registry: ML-DSA-44, round-3 Falcon-512 and SLH-DSA keys, Merkle proofs, update locks and the onchain account. It matches the registry's Rust CLI on 15 of 15 roots and its key vectors byte for byte, including 100 of 100 Falcon key pairs.
- The sign-in protocol and a server for any Request/Response runtime, plus Express.
- Support for ordinary browser wallets, which do not export their seed, and for agents with a keypair.
- 74 tests without network. They include forged-signature attacks against the registry's own compiled program.

Not ours: the PQ Key Registry program and its test vectors (Solana, Apache-2.0) and the @noble cryptography libraries. Pre-existing and not part of this submission: Syra's API, SDK and MCP server.

Limits: experimental and unaudited. It covers sign-in, not funds or payments. A wallet must register before Ed25519 breaks. The registry has no official program ID, so our devnet copy is an unmodified build of it. The Q-Day demo is a simulation and uses no quantum computer.

Live demo: [page link]
Repo: [public repo link]
Video: [video link]
X post (required): [post link]

## X post

Attach the video. Put the repo and demo links in the first reply.

> Solana's quantum upgrade won't fix your login.
>
> Apps check wallet sign-ins on their own servers, with Ed25519.
>
> Syra Q-Auth adds a post-quantum key to that check, read from the PQ Key Registry.
>
> Built for Quantum Solana. Experimental, unaudited. @solana
>
> $SYRA
