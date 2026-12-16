| | ML-DSA-44 | SLH-DSA-SHA2-128s |
|---|---:|---:|
| Public key | 1312 B | 32 B |
| Signature | 2420 B | 7856 B |
| Merkle proof | 160 B | 160 B |
| Session request (JSON) | 5668 B | 11208 B |
| Key generation | 0.07 ms | 36.84 ms |
| Sign | 0.16 ms | 284.26 ms |
| Verify | 0.08 ms | 0.31 ms |
| Full server check (proof, PQ, Ed25519) | 0.8 ms | 1.09 ms |

Apple M5, darwin arm64, Node v24.19.0. median after warm-up, new key and message for every run, pure JavaScript (@noble/post-quantum 0.8.0), single thread.
