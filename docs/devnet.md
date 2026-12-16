# Devnet deployment

The Solana PQ Key Registry has no official program ID yet. To try the onchain flow we deploy its
**unmodified** program ourselves. It is not an official deployment, and a root registered there does
not count anywhere else.

- Source: [solana-program/pq-key-registry](https://github.com/solana-program/pq-key-registry), commit `359cd0b`
- Build: `cargo build-sbf --tools-version v1.57 --arch v3 --manifest-path program/Cargo.toml`
- SHA-256 of the program: `7bc88ffab7bbb5169b501eee2c84f4e822f4438697b976734a65a3649417f2df`
- Program ID: [`Fv3m35DRm6NEU3QKWkKwQefF48fYJQzYJZbu27tPeurS`](https://explorer.solana.com/address/Fv3m35DRm6NEU3QKWkKwQefF48fYJQzYJZbu27tPeurS?cluster=devnet), upgradeable by our deploy wallet
- Devnet refuses new sBPF v0 programs, the default of older build tools, so this is an sBPF v3 build

```bash
# Deploy your own copy. Needs a Solana CLI that knows sBPF v3. The deposit is about 0.03 devnet SOL.
solana program deploy examples/fixtures/pq_key_registry.so --url devnet

# Register a devnet wallet and sign in with all three schemes.
npm run devnet -- --program Fv3m35DRm6NEU3QKWkKwQefF48fYJQzYJZbu27tPeurS --keypair <devnet keypair.json>

# Compare what is onchain with the file in this repository.
solana program dump Fv3m35DRm6NEU3QKWkKwQefF48fYJQzYJZbu27tPeurS onchain.so --url devnet
head -c 11760 onchain.so | shasum -a 256
```

The page reads its program ID from `web/src/config.ts`.

To try the page without devnet, run `npm run local-solana` and start the page with the command it prints.
