# Security Policy

## Scope and status

`rattle-tls` is a formally verified zero-allocation sans-IO TLS 1.3 client and server built on Anthropic's research-preview Rattle compiler and AnTT proof assistant, backed by `safdafang/rattle-crypto` and `safdafang/rattle-x509`. Neither upstream Rattle nor this crate collection has undergone an independent third-party security audit. Do not rely on compiled outputs in high-stakes production environments without independent review.

## What the caller has to provide

- Fresh, unpredictable entropy for every session. `ClientEntropy` and `ServerEntropy` must never be used twice, and the caller wipes its own copies.
- The current time as a Unix timestamp, and the one root certificate to trust.
- Whole records. `record_length` tells how many bytes the next one has.
- Delivery of `take_alert` after an error or a close. A connection that ends without `Event::Closed` was cut off, so its data may be incomplete.

## Known limits

- The proofs cover memory safety, termination, encodings, nonces, state transitions and wiping. They do not cover the secrecy or unforgeability of the protocol, and the round trip of a record is proved for records whose tag is accepted.
- `rattle-crypto` has no functional specification for X25519, ML-KEM, Ed25519 and HMAC. `AuthBeforeConnected` therefore proves that the checks ran and succeeded, not that the primitives are correct. Tests against OpenSSL, RFC 8448 and a FIPS 203 reference cover that part.
- Wiping is proved for the fields of a session. Rattle moves values by copying them, so a session that is moved, or a returned key, may leave bytes on the stack that no proof mentions. Destructors wipe too, but an optimizer may remove writes to memory that is about to go away.
- The extended key usage of a certificate is not checked unless it is critical, and a critical one is refused. There is no revocation check.
- Constant-time behavior is a property of how the code is written, not a theorem.

## Reporting a vulnerability

If you discover a soundness bug, a way around a check, a state machine flaw, or a mismatch against OpenSSL 3, please open a private security advisory on GitHub rather than filing a public issue.
