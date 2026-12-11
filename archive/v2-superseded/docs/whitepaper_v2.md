# The Renaissance Protocol v2.0
## Loss-Resilient Encryption with Post-Quantum Heir Escrow

**Authors:** Lewis James Seals Jr. & Laila Star Seals  
**Status:** Reference architecture (educational / research)  
**Primitives:** AES-256-GCM · ML-KEM-768 (FIPS 203) · Shamir (3,5) · Custodian State Machine

---

### Abstract

A payload is encrypted once under a fresh 256-bit key \(K\) using AES-256-GCM.  
That single key is protected by two independent paths:

1. **Lockout recovery** — \(K\) is split into five Shamir shares over GF(256); any three reconstruct it (information-theoretic).
2. **Passive survivability** — \(K\) is encapsulated to an heir’s ML-KEM-768 public key. Only the matching secret key can open the heir blob.

A heartbeat-driven custodian state machine (ACTIVE → FLOATING → RELEASED) decides when the heir blob may be released. No verifiable delay function or pure one-time pad is required.

---

### Architecture

| Layer | Mechanism | Security basis |
|-------|-----------|----------------|
| Payload confidentiality & integrity | AES-256-GCM (96-bit nonce, AAD = `"renaissance-v3"`) | Computational (AES) + authenticity |
| Threshold recovery | Shamir (3,5) over GF(256) | Information-theoretic (≤ 2 shares → zero knowledge of \(K\)) |
| Heir escrow | ML-KEM-768 encapsulation of \(K\) | Module-LWE (quantum-resistant under current cryptanalysis) |
| Release timing | Custodian state machine | Operational / contractual |

#### Custodian State Machine

```
let idle = now − last_heartbeat
if idle ≤ period          → ACTIVE
else if idle ≤ period+grace → FLOATING
else                      → RELEASED
```

Default: period = 24 h, grace = 12 h.  
Real enforcement requires a custodian (human, multi-sig, or contract) that withholds the heir blob until the RELEASED state.

---

### Why this is superior to the original OTP / VDF design

- An OTP key is as long as the message and itself becomes a secret that must be protected; wrapping it under any KEM collapses the claim of perfect secrecy to the KEM’s computational assumption.
- A VDF proves sequential time but cannot hide a secret. Public state cannot store a secret. Release timing is therefore an operational problem, solved cleanly by the custodian state machine.

---

### Threat Model (realistic boundaries)

| Threat | Mitigation |
|--------|------------|
| Ciphertext theft | AES-256-GCM |
| Loss of primary device | 3-of-5 shares |
| Death / permanent lock-out | Heir ML-KEM path after RELEASED |
| Quantum adversary on heir path | ML-KEM-768 |
| Share forgery / substitution | Out of scope (add signatures) |
| Premature custodian release | Out of scope (use multi-party or on-chain custodian) |
| XSS / malicious extension | Out of scope (desktop shell + strict CSP) |

---

### Limitations

No independent audit. Shares are unauthenticated. Heartbeat authenticity is not cryptographically bound. Cryptography does not remove regulatory or counterparty risk of any financial instrument that may use the payload format.

---

### References

- Shamir, A. (1979). How to Share a Secret.  
- NIST FIPS 203 (2024). Module-Lattice-Based Key-Encapsulation Mechanism Standard.  
- NIST SP 800-38D. Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode.
