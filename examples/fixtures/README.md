# Registry program

`pq_key_registry.so` is the unmodified onchain program of the
[Solana PQ Key Registry](https://github.com/solana-program/pq-key-registry) (Apache-2.0), built from
commit `359cd0b` with `cargo build-sbf --tools-version v1.57 --arch v3 --manifest-path program/Cargo.toml`.
SHA-256 `7bc88ffab7bbb5169b501eee2c84f4e822f4438697b976734a65a3649417f2df`.

It is not our work. The tests run it in an in-process Solana VM, so every test needs no network.
