# Known-answer vectors

From the [Solana PQ Key Registry](https://github.com/solana-program/pq-key-registry) (Apache-2.0),
commit `359cd0b`, directory `clients/keys/kat`.

- `nist_acvp_keygen.json` is an unmodified copy. The registry took the vectors from the NIST
  ACVP-Server repository; the file's `source` field names the originals. We run the ones for
  `0x0101` (ML-DSA-44) and `0x0301` (SLH-DSA-SHA2-128s).
- `fn_dsa_r3_512.json` holds the first two of the 100 `0x0201` (FN-DSA-R3-512) key pairs of
  `fn_dsa_r3.json`. Clients run these two before they derive keys. The tests run all 100, from an
  unmodified copy in `packages/core/test/fixtures`.
