# Contributing

Contributions that strengthen AnTT proofs, widen RFC 8446 support, or add interoperability and adversarial test cases are welcome.

## Verification requirements

Every pull request must pass the full CI suite:

- No `unsafe` blocks in `.rt` sources.
- No `proved = False` or `unproved` attributes in `BUILD.bazel`.
- No `axiom` declarations or `?` holes in `.antt` files.
- All targets build and pass `bazel test //...` cleanly under `#![total]`.
- Library crates stay free of heap allocation, system calls, clocks and random number generators.
- OpenSSL 3 interop, RFC 8448, adversarial, and fuzz tests (`tools/diff_test.py`) pass with zero mismatches and zero panics.
