# The Renaissance Protocol: A Hybrid Framework for Passive Survivability

Lewis James Seals Jr. and Laila Star Seals

## Abstract
A payload is hashed (SHA-256), encrypted with a one-time pad, and the pad key is split with Shamir's scheme (3 of 5, GF(256)) so any three custodians can recover it after a lockout. A Dead Man's Float decides when recovery is allowed to proceed if the owner is incapacitated. A post-quantum key-encapsulation layer (ML-KEM) is specified but left to an audited library.

## Cryptographic architecture
- **Layer 1, OTP.** `C = P xor K`, K uniform, as long as P, never reused. Perfect secrecy holds only while K stays secret. Reusing K leaks `P1 xor P2`.
- **Layer 2, PQC (specified, not implemented).** Wrap K to an heir's ML-KEM public key via liboqs. From that point total secrecy is bounded by the KEM, not by the pad.
- **Layer 3, Shamir.** f(x) = K + a1 x + a2 x^2 over GF(256) (polynomial 0x11b, generator 3). Any 3 points determine f, 2 points give no information about K. Share = x byte followed by f(x) bytes.
- **Layer 4, Dead Man's Float.** Heartbeat older than the threshold starts a sequential SHA-256 chain. A hash chain is not a verifiable delay function: it has no short proof and the verifier must redo the work. Delay alone cannot hide a secret, so release must be enforced by a custodian.

## Threat model (abstracted)
Maintained as data in `src/threat_model.hpp`. Each entry is {adversary, asset, control, status}. Status is IMPLEMENTED, SIMULATED or NOT COVERED, and the UI prints it straight from the Wasm module. Current gaps: quantum attacker on the key in transit, share forgery, cache timing, malicious browser extension or XSS, and early release by a custodian.

## Limitations
No audit. Not constant-time. Binary-option regulatory and counterparty risk is unaffected by the cryptography.

## References
Shannon (1949); Shamir (1979); NIST FIPS 180-4 and FIPS 203; Boneh, Bunz and Fisch (2018).
