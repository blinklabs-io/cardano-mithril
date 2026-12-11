# Mithril reference vectors

Run this from `reference/` on Apple Silicon. The target pins the width of Rust's signer index and the platform used by its floating-point logarithm.

```sh
cargo run --locked --release --target aarch64-apple-darwin -- ../testdata/compatibility.json
```

The published `mithril-stm` 0.13.0 crate signs and verifies each case with its num-integer lottery backend. Each record contains the exact message bytes, parameters, a serde JSON key and proof, and the hex representation of the same objects' versioned CBOR bytes.

`valid` records whether the Rust verifier accepted the proof. For accepted proofs, `aggregation` contains `coefficients`, `key`, and `signature`. A single-signer proof has an empty `coefficients` array because it skips weighting. For rejected proofs, `aggregation` is `null`.

The seed, stake amounts, initial message draw and expected weighted signature for the two-signer case come from the [IBC signer-weight regression](https://github.com/cardano-foundation/cardano-ibc-incubator/pull/1277). The intermediate 16-byte coefficients are BLAKE2b digests interpreted as little-endian scalars. The generator computes the weighted points separately with Rust blst.
