# The Renaissance Protocol: Hybrid Recovery and Passive Survivability

Lewis James Seals Jr. and Laila Star Seals

## Scope

This document describes the JavaScript reference implementation in `reference-js/`. It is not a security certification or an independent cryptographic audit. The C++ engine, web UI, and reference implementation are separate artifacts; passing the JavaScript tests does not establish that the C++ or browser build has equivalent behavior.

## Implemented reference path

1. **Payload encryption:** a fresh 256-bit random content key encrypts the UTF-8 payload with AES-256-GCM using a fresh 96-bit nonce and fixed protocol AAD (`renaissance-v3`). The GCM tag is part of the ciphertext.
2. **Threshold recovery:** the content key is split with the `shamir-secret-sharing` package. The default is 3-of-5. Any three distinct shares reconstruct the key; fewer than three are rejected by the recovery API.
3. **Share integrity:** each share is signed with an ephemeral Ed25519 key. The signature covers the protocol version, random package identifier, threshold, AES-GCM nonce and ciphertext, embedded signer public key, and complete share bytes. The verifier rejects malformed signatures, altered envelope metadata, invalid signatures, and duplicate share material.
4. **Heir escrow:** when an heir ML-KEM-768 public key is supplied, the content key is encrypted under a key derived from the ML-KEM shared secret using AES-256-GCM. The heir path requires the corresponding ML-KEM private key.

## Trust boundary and limitations

The Ed25519 public key is embedded in the package and is not authenticated out-of-band. Therefore, these signatures provide package-relative integrity: they detect accidental or partial alteration and prevent a party from changing a share while retaining its signature. They do **not** prove who created the package against an attacker able to replace the entire package, signer key, and shares together. A production deployment needs an independently authenticated package fingerprint or an owner signing key whose public key is provisioned through a trusted channel.

The package identifier is a random 128-bit identifier, not a substitute for an authenticated package manifest. The heir escrow is a separate recovery route; it does not require Shamir shares. The application or custodian must protect and release the heir blob according to its own policy.

## Dead Man's Float

`floatStatus` is a deterministic timing state machine with ACTIVE, FLOATING, and RELEASED states. It does not monitor a heartbeat, run a delay function, prove incapacitation, or enforce release. Those responsibilities belong to an external, explicitly trusted custodian. A client-side clock is not a trustworthy release authority.

## Threat model and non-goals

The reference code uses standard cryptographic libraries rather than a custom GF(256) implementation. It does not claim constant-time behavior at the application layer, resistance to compromised endpoints, browser extensions, XSS, malicious custodians, early escrow release, denial of service, coercion, or compromise of the heir private key. Key zeroization in JavaScript is best-effort and cannot guarantee removal of copies made by the runtime.

The protocol does not make financial products, counterparties, or transactions safe or compliant. Do not use this reference implementation to protect production assets until it has undergone independent design review, implementation review, dependency review, and deployment-specific testing.

## Verification

Run the reference suite from this directory:

```sh
cd reference-js
npm ci
npm test
```

The suite exercises all ten 3-of-5 combinations, heir recovery, invalid and duplicate shares, cross-package replay, package-envelope tampering, and timing-state boundaries. A passing test suite is regression evidence only, not proof of cryptographic security.

## References

- A. Shamir, “How to Share a Secret,” Communications of the ACM, 1979.
- NIST FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard.
- NIST FIPS 186-5, Digital Signature Standard.
- NIST FIPS 197, Advanced Encryption Standard.
