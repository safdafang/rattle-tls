<p align="center">
  <img src="docs/assets/banner.png" alt="rattle-tls: formally verified TLS 1.3 client and server for Rattle and AnTT" width="100%">
</p>

<p align="center">
  <a href="https://github.com/safdafang/rattle-tls/actions/workflows/ci.yml"><img src="https://github.com/safdafang/rattle-tls/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/safdafang/rattle-tls/releases"><img src="https://img.shields.io/github/v/release/safdafang/rattle-tls?color=58a6ff" alt="Release"></a>
  <img src="https://img.shields.io/badge/rattle-0.1.0-b84a27" alt="Rattle 0.1.0">
  <img src="https://img.shields.io/badge/proved-8%2F8%20targets-1b7a4b" alt="Proved 8/8">
  <img src="https://img.shields.io/badge/unsafe%20%2F%20axioms-0%20%2F%200-1b7a4b" alt="Zero unsafe, zero axioms">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-334ec2" alt="Apache-2.0"></a>
</p>

<p align="center">
  <b>End-to-end verified, zero-allocation, sans-IO TLS 1.3 client and server for Rattle.</b><br>
  RFC 8446 with hybrid post-quantum <code>X25519MLKEM768</code> key exchange (RFC 10024) over<br>
  <a href="https://github.com/safdafang/rattle-crypto">rattle-crypto</a> and <a href="https://github.com/safdafang/rattle-x509">rattle-x509</a>, compiled under <code>#![total]</code> and checked in AnTT down to x86-64 verdicts with zero <code>unsafe</code> and zero axioms.
</p>

<p align="center">
  <a href="#crates">Crates</a> &middot;
  <a href="#formal-guarantees">Formal guarantees</a> &middot;
  <a href="#benchmarks">Benchmarks</a> &middot;
  <a href="#interoperability-and-testing">Interop &amp; testing</a> &middot;
  <a href="#usage">Usage</a> &middot;
  <a href="#building-and-proving">Build &amp; prove</a> &middot;
  <a href="#security">Security</a>
</p>

## Why

The worst TLS bugs were rarely broken ciphers. They were state machines that skipped a message, length fields that were trusted, nonces that repeated, and sessions that went on after an error. Those are properties of a program, so they can be proved.

**rattle-tls** is a small TLS 1.3 stack in [Rattle](https://github.com/anthropics/rattle) that proves them. It has no sockets, clock, random number generator or heap. The caller moves records and passes in entropy, time and buffers.

It supports exactly one modern profile:

| | |
|---|---|
| Cipher suite | `TLS_CHACHA20_POLY1305_SHA256` |
| Key exchange | `X25519MLKEM768` and `x25519` |
| Authentication | Ed25519 server certificates, chains of 2 or 3 certificates, RFC 6125 name check |
| After the handshake | Application data, `KeyUpdate` both ways, `close_notify`; session tickets are checked and dropped |
| Left out | HelloRetryRequest, PSK resumption, 0-RTT, client certificates, TLS 1.2 and older |

## Crates

| Target | Standard | Highlights |
|---|---|---|
| `//record:tls_record` | RFC 8446 §5 | Record headers, `RecordProtection` with per-record nonces, 64-bit sequence numbers that stop at the limit, padding removal, zeroed output on every failure |
| `//keyschedule:tls_keyschedule` | RFC 8446 §7 | `HkdfLabel` encoding, the whole secret schedule, Finished, KeyUpdate, and a running transcript hash with snapshots |
| `//handshake:tls_handshake` | RFC 8446 §4, RFC 10024 | Parsers and encoders for all handshake messages, duplicate extension and downgrade rejection, hybrid key exchange, CertificateVerify, certificate chain and name check |
| `//session:tls_session` | RFC 8446 §2, §6, App. A | `ClientSession` and `ServerSession`: sans-IO state machines with message reassembly, alerts, and terminal `FAILED` and `CLOSED` phases |
| `//:rattle_tls` | Umbrella | Re-exports the four crates, with end-to-end session tests |
| `//testdata:tls_testdata` | Fixtures | A fixed Ed25519 chain and an in-memory handshake for tests and benchmarks |
| `//benches:tls_bench` | O3 binary | Proved `o3 = True` single-threaded benchmark |
| `//tools/diff_oracle:tls_oracle` | O3 binary | Proved `o3 = True` stdin/stdout oracle that CI bridges to OpenSSL over TCP |

## Formal guarantees

Every target gets a machine-code verdict with no `unsafe`, no AnTT `axiom`, no `?` hole and no `proved = False`. [CI](.github/workflows/ci.yml) enforces this. `#![total]` adds that library functions always end and never panic.

| Property | Where proved | Guarantee |
|---|---|---|
| Record lengths | `protect`, `unprotect` in `//record` | Plaintext is at most 16384 bytes, a record is exactly 22 bytes longer, and removing the padding stays inside the record |
| Nonce injectivity | `nonce_injective`, `nonce_never_reused` | Different sequence numbers give different nonces. Each record raises the number by one, and `2^64 - 1` is refused |
| Record round trip | `record_round_trip`, `wire_round_trip`, the contract of `loopback` | If the receiver accepts a sealed record, it gets exactly the content and type that were sent |
| Key schedule labels | `encode_hkdf_label` | The encoding equals the RFC's `HkdfLabel`, and its length can't overflow |
| Extension walks | `read_extension`, `SeenExtensions`, `walk_terminates` | Each step moves at least 4 bytes forward, recorded types are pairwise different, and every walk ends |
| Encodings | `header_round_trip`, `message_header_round_trip`, `alert_round_trip`, `key_update_round_trip` | Decoding gives back what was encoded |
| No downgrade | `is_downgrade`, `sentinels_marked`, `parse_server_hello` | A `ServerHello` whose random ends in a TLS 1.2 or 1.1 sentinel is never accepted |
| `NoAppDataBeforeConnected` | `encrypt_app_data`, `decrypt_app_data` | They succeed only in `CONNECTED`. In any other phase the phase stays the same, `encrypt_app_data` writes nothing and `decrypt_app_data` zeroes its output |
| `AuthBeforeConnected` | Type invariant `ClientEvidence`, `auth_before_connected` | A connected client has passed the downgrade check, EncryptedExtensions, the chain, validity and name checks, the Ed25519 signature, and the Finished comparison |
| `FailedIsAbsorbing` | Contract `Step` of every operation, `failed_is_absorbing` | A failed session stays failed, a closed one stays closed, and no session goes back to an earlier phase |
| Zeroization | Type invariants of `Channel` and `ClientSession` | Once a session has ended, its traffic keys and secrets are zero. The X25519 and ML-KEM keys are zero as soon as the handshake keys exist |

What the proofs leave open matters just as much. The round trip is conditional on the tag being accepted, and the X25519, ML-KEM, Ed25519 and HMAC code has no functional specification, so authentication is proved up to the answers of those functions. [SECURITY.md](SECURITY.md) has the full list.

## Benchmarks

Measured with `bazel run //benches:tls_bench` (`o3 = True`, single thread, Intel Core i7-10750H inside a Linux container). Each number is the median of three runs. A handshake covers the work of both sides, from the ClientHello to the client's Finished, including the server's signature and the client's certificate checks.

| Operation | Result |
|---|---:|
| Record encrypt, 1 KiB | 295.0 MiB/s |
| Record decrypt, 1 KiB | 290.7 MiB/s |
| Record encrypt, 16 KiB | 329.6 MiB/s |
| Record decrypt, 16 KiB | 333.3 MiB/s |
| Handshake `x25519`, client and server | 1.38 ms (723/s) |
| Handshake `X25519MLKEM768`, client and server | 1.60 ms (624/s) |
| `KeyUpdate`, sent and received | 7.67 us (130,287/s) |

## Interoperability and testing

CI runs [tools/diff_test.py](tools/diff_test.py), which drives the proved oracle:

```sh
bazel build //tools/diff_oracle:tls_oracle
python3 tools/diff_test.py --binary "$(bazel info bazel-bin)/tools/diff_oracle/tls_oracle" --cases 500
```

| Suite | What it covers |
|---|---|
| Live OpenSSL 3 over TCP | rattle client with `openssl s_server`, and `openssl s_client` with rattle server: full handshakes with fresh Ed25519 chains, data from 1 to 50,000 bytes in both directions, KeyUpdates started by either side, and `close_notify` |
| Live `X25519MLKEM768` | The same against OpenSSL 3.5, in a container in CI |
| RFC 8448 | Secrets, finished key, and traffic key and IV of the simple 1-RTT handshake |
| Reference implementation | [tools/reference.py](tools/reference.py) has its own FIPS 203, key schedule, parsers and TLS peers. Keys, records, ciphertexts and transcripts have to match byte for byte |
| Adversarial | Over 200 hostile handshakes: downgrades, wrong names, expired and broken chains, changed signatures and Finished messages, every wrong order of the server's flight, early application data, duplicate extensions, oversized and corrupted records. Each one has to end in the right alert, with zeroed output and a session that stays failed |
| Fuzzing | Mutated messages, which the parsers and the reference have to judge alike, and mutated records, which must never connect a session |

## Usage

Add the modules to `MODULE.bazel`. Bazel only reads overrides from the root module, so the two dependencies need theirs as well:

```starlark
bazel_dep(name = "rattle")
bazel_dep(name = "rattle_tls", version = "0.1.0")

git_override(
    module_name = "rattle_tls",
    remote = "https://github.com/safdafang/rattle-tls.git",
    tag = "v0.1.0",
)

git_override(
    module_name = "rattle_x509",
    commit = "d30989c00548fd90301cf5318e64be1f63b81ef6",
    remote = "https://github.com/safdafang/rattle-x509.git",
)

git_override(
    module_name = "rattle_crypto",
    commit = "f8c04ae78eb9a23abd0f68c13692b89665d924f8",
    remote = "https://github.com/safdafang/rattle-crypto.git",
)
```

Then depend on it in `BUILD.bazel`:

```starlark
load("@rattle//bazel:rules.bzl", "rattle_binary")

rattle_binary(
    name = "tls_demo",
    deps = [
        "@rattle//library/std",
        "@rattle_tls//:rattle_tls",
    ],
)
```

A client handshake, where `send` and `receive_record` stand for your own transport:

```rust
use rattle_tls::session::{ClientEntropy, ClientSession, Event, PHASE_SEND_CLIENT_FINISHED};

// Offer only the hybrid group. Each field of `entropy` is fresh randomness.
let mut tls = ClientSession::new(b"example.com", true, false, &entropy)?;

let n = tls.write_client_hello(&mut out)?;
send(&out[0..n]);

while tls.phase() != PHASE_SEND_CLIENT_FINISHED {
    let record = receive_record();
    tls.read_handshake_record(record, root_der, now_unix, &mut scratch)?;
}

let n = tls.write_client_finished(&mut out)?;
send(&out[0..n]);

// Connected. One record carries up to 16384 bytes.
let n = tls.encrypt_app_data(b"hello", &mut out)?;
send(&out[0..n]);

let received = tls.decrypt_app_data(receive_record(), &mut plain)?;
if received.event == Event::Data {
    handle(&plain[0..received.len]);
}
```

A server calls `read_handshake_record` with the ClientHello, then `write_server_flight` with its certificates and signing seed, then `read_handshake_record` until `is_connected`. `record_length` finds record boundaries in a byte stream. After an error or a close, send what `take_alert` returns.

## Building and proving

With the prebuilt Docker toolchain (Linux x86-64):

```sh
docker run --rm -v "$PWD":/workspace -w /workspace ghcr.io/rattle-tools/rattle:0.1.0 \
  bazel test --override_module=rattle=/opt/rattle/rattle //...
```

With a local Rattle checkout configured in `user.bazelrc`:

```sh
echo "common --override_module=rattle=/path/to/rattle/rattle" > user.bazelrc
bazel test //...
```

## Security

Upstream Rattle and AnTT are unmaintained research previews, and neither they nor this library have had an independent security audit. Do not rely on compiled outputs in high-stakes production environments without independent review. [SECURITY.md](SECURITY.md) lists what the caller has to provide, what the proofs do not cover, and how to report a vulnerability.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
