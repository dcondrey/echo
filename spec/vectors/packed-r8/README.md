# r8 packed proof vectors

`manifest.json` fixes all inputs, statement/description/proof/trace digests and
generator commands. The three small proofs, public inputs and traces are
committed. The two typing proofs are recorded by digest and regeneration
command. Histories and checkpoint values are unchanged from `../packed/`.

r8 adds 48 active record-trailer constraints, repeats all twelve lookup
fingerprints with independent challenges and masks (all 48 challenges precede
the first lookup message), salts the first Merkle
tree, and enforces the joint pad-rank condition. Its statement has zero padding
before `ECHO-r8-salted-opening-1`, so its length is a multiple of 16. These
changes explain the new proof and description digests. The exact rank check
does not add proof bytes.

Regenerate and check all five vectors:

```sh
uv run --no-project python spec/ietf/vectors/regenerate-packed.py \
  --profile r8 --trace --out build/ietf-r8-regenerated
```

For already generated r8 exports, add `--exports /Volumes/C/echo-export/r8`.
The script checks every proof and trace digest. The default Rust verifier
derives r8 and checks signatures, all linear weights, the opening and the exact
rank guard. Run its non-ignored vector integration tests with:

```sh
CARGO_TARGET_DIR=/Volumes/C/rust-target-cleanroom cargo +1.99.0 test \
  --release --locked --manifest-path experiments/wave62-verifier/Cargo.toml \
  --test packed_vectors
```

The standard-library Python transcript checker independently reproduces
messages, challenges, claims, ring switching, Merkle authentication and FRI.
It does not derive the ECHO weights, verify signatures or perform the rank
guard; the independent Rust verifier covers those checks.

Seed 1 and `--mask parrand` are public test randomness. Production r8 proving
uses `--salted-opening` without `--seed`; its default algebraic mask is a fresh
ChaCha20 stream and its leaf salts use a separate fresh AES-256 key. Repeating
test randomness provides no privacy. The archived r7 format and its original
digests remain in `../packed/` and require an explicit verifier `--legacy-r7`.
