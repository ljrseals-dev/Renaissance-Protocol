# The Renaissance Protocol v3: Authenticated Shares and Post-Quantum Heir Escrow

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

## v3 additions

### Share authentication (implemented)
Each share is signed with Ed25519 over `renaissance-v3-share | package id | share`. The signing secret key is erased right after sealing and the public key travels in the package. Recovery verifies every share before any interpolation and aborts with `TamperError` naming the bad shares. Binding the package id stops a share from another package being substituted.

Why a signature and not an HMAC: an HMAC needs a secret key at verification time. The people who recover after the owner is gone (the heir, the custodians) would not have it, and giving it to them lets them forge shares. A public-key signature can be checked by anyone and forged by no one.

Trade-off: the signing key is gone, so shares can never be re-issued under the same package. Re-sealing creates a new package.

AES-GCM already rejects a wrong key, so a bad share cannot silently produce wrong plaintext. Signatures add something different: they say which share is bad, so a rogue custodian can be identified and the other valid shares used.

### Premature custodian release (open)
A custodian who holds the heir blob can hand it over early, and nothing in this code prevents that. A tempting fix is to derive a "time key" from the release timestamp. That adds no security: the timestamp is public, so anyone can compute the key. A time lock must depend on something nobody can compute early. Real options:
1. **Threshold time-lock encryption** against a randomness beacon such as drand (the `tlock` scheme). The key becomes derivable only when the beacon publishes a round at the release time. This trusts the beacon's threshold of operators and needs network access.
2. **Time-lock puzzles** (repeated squaring). They need no third party, but the delay depends on the solver's hardware speed and is hard to calibrate.
3. **Multi-party custody**: several independent custodians must each agree before the blob is released.

None is implemented here. The Float state machine is still advisory until one of these is added.

### Threat model delta
| Threat | v2 | v3 |
|---|---|---|
| Forged or swapped share | open | mitigated (Ed25519) |
| Share from another package | open | mitigated (package id bound) |
| Early release by custodian | open | open (see above) |

## Limitations
No independent audit. Heartbeat authenticity is not modeled. Shares are unauthenticated. Regulatory and counterparty risk of binary options is unaffected by the cryptography.

## References
Shamir (1979), How to Share a Secret. NIST FIPS 203 (2024), ML-KEM. NIST SP 800-38D, AES-GCM.
