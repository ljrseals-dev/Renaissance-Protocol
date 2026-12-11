# The Renaissance Protocol: Loss-Resilient Encryption with Post-Quantum Heir Escrow

Lewis James Seals Jr. and Laila Star Seals

## Abstract
A payload is encrypted once under a random AES-256-GCM key. That key is protected two ways: split into five Shamir shares (any three recover it) for lockout recovery, and encapsulated to an heir's ML-KEM-768 public key for passive survivability. A heartbeat-driven "Dead Man's Float" decides when a custodian may release the heir's blob.

## Architecture
1. **Encrypt.** Fresh 256-bit key `K`, random 96-bit nonce, AES-256-GCM with associated data `renaissance-v3`. Tampering fails authentication.
2. **Split.** `K` is split with Shamir (3,5) over GF(256). Fewer than three shares reveal nothing about `K` (information-theoretic).
3. **Heir escrow.** ML-KEM-768 encapsulation to the heir's public key gives a shared secret, which wraps `K` with AES-GCM. Only the heir's secret key opens it. Security rests on Module-LWE, believed quantum-resistant.
4. **Float.** `ACTIVE` while a heartbeat arrived within the period (default 24 h). `FLOATING` during the grace window (default 12 h). `RELEASED` afterward, when the custodian may hand the heir blob over.

## Why not a one-time pad or VDF
- An OTP key must be as long as the message and is itself a secret needing protection. Wrapping it with a KEM caps total security at the KEM, so the "information-theoretic" claim would not hold.
- A verifiable delay function proves elapsed sequential time. It cannot keep a secret hidden, and public contract state cannot hold one. Release timing must be enforced by a custodian, or by a time-lock encryption scheme with its own assumptions.

## Threat model
| Threat | Handling |
|---|---|
| Ciphertext theft | AES-256-GCM |
| Loss of device or user | 3-of-5 shares, heir escrow |
| Quantum adversary on the heir path | ML-KEM-768 |
| Share tampering or substitution | Not covered; add signed shares |
| Premature release by custodian | Not covered; use multi-party or on-chain custodian |
| Malicious extension or XSS | Not covered; use a desktop shell with strict CSP |
| Side channels | WebCrypto and noble are the best available in-browser |

## Limitations
No independent audit. Heartbeat authenticity is not modeled. Shares are unauthenticated. Regulatory and counterparty risk of binary options is unaffected by the cryptography.

## References
Shamir (1979), How to Share a Secret. NIST FIPS 203 (2024), ML-KEM. NIST SP 800-38D, AES-GCM.
