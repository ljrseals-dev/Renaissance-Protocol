# The Renaissance Protocol
## Hybrid Payload Protection, Threshold Recovery, and Passive Survivability

**Research and implementation:** Lewis James Seals Jr. and Laila Star Seals  
**Document status:** RC1 engineering paper — implementation-aligned, not a security certification  
**Reference implementation:** `reference-js/`  
**Review branch:** `rc1.0-authenticated-recovery`

---

## Abstract

The Renaissance Protocol explores a layered approach to protecting a payload against loss of its primary decryption key. A randomly generated content-encryption key protects the payload with AES-256-GCM. A threshold-sharing mechanism distributes recovery material among custodians. An optional heir escrow uses ML-KEM-768 to establish a shared secret with a designated heir key, then AES-GCM to protect a copy of the content key. Ed25519 owner signatures authenticate the package manifest and bind each share to that authenticated manifest.

The implementation deliberately separates three ideas that are often conflated: confidentiality of the payload, recoverability through a threshold of custodians, and a separately governed heir-recovery route. A deterministic heartbeat-state helper is also provided, but it is not itself a monitoring or release service.

This paper describes the current JavaScript reference path and its limits. It does not claim production readiness, regulatory compliance, cryptographic certification, or equivalence with the repository's separate C++ and web artifacts.

## 1. Design goals

- Protect payload confidentiality with an authenticated-encryption construction.
- Avoid inventing a custom Shamir finite-field implementation when a maintained library is available.
- Permit recovery from a configured threshold of distinct shares.
- Provide an optional post-quantum key-establishment route for a designated heir.
- Detect modification, substitution, and cross-package reuse of individual signed shares.
- Make trust assumptions and operational responsibilities explicit.
- Keep automatic release policy outside the cryptographic primitive.

## 2. Architecture and data flow

### 2.1 Payload encryption

The reference implementation generates a fresh 256-bit content key using the platform cryptographic random-number generator. It encrypts the UTF-8 payload with AES-256-GCM and a fresh 96-bit nonce. The protocol uses fixed additional authenticated data, `renaissance-v3`, to domain-separate this ciphertext from unrelated AES-GCM uses. The authentication tag is carried as part of the ciphertext output.

The content key is transient working material. The implementation attempts to overwrite key buffers after use, but JavaScript runtimes may create internal copies; zeroization is best-effort, not a guaranteed memory-erasure property.

### 2.2 Threshold recovery

The reference path uses the `shamir-secret-sharing` package. The default policy is a 3-of-5 split: five shares are generated and any three valid, distinct shares are sufficient to reconstruct the content key. The threshold and share count are configurable subject to the implementation's parameter validation.

Each share is encoded as share bytes plus an Ed25519 signature. The signature is calculated over a domain-separated message containing:

- protocol version;
- random 128-bit package identifier;
- threshold;
- AES-GCM nonce;
- complete payload ciphertext;
- embedded Ed25519 signer public key; and
- complete share bytes.

This binds an individual share to the package envelope and makes a share from another package fail verification. The verifier also rejects malformed records and duplicate share material. It does not turn the embedded signer key into a trusted identity; that limitation is central to the trust model below.

### 2.3 Optional heir escrow

When an heir ML-KEM-768 public key is supplied, the implementation encapsulates to that public key and obtains an ML-KEM shared secret. AES-256-GCM, with the same protocol AAD domain, encrypts the content key under that shared secret. The heir escrow record contains the KEM ciphertext and AES-GCM nonce/ciphertext, plus an Ed25519 owner signature binding those fields to the package identifier and owner identity. The heir recovery path verifies this signature before attempting decapsulation, preventing silent escrow-record substitution.

The heir path requires the matching ML-KEM private key. It decapsulates the KEM ciphertext, decrypts the escrowed content key, and then decrypts the payload. This is an independent recovery route: **the heir path does not require the custodians' Shamir shares**. Conversely, the Shamir recovery path does not require the heir private key. A deployment that intends to require both routes must enforce that policy in its external custody workflow; it is not the behavior of the current API.

### 2.4 Dead Man's Float

The `floatStatus` helper maps supplied timestamps and configured heartbeat/grace periods to three states:

- **ACTIVE:** the heartbeat is within the configured period.
- **FLOATING:** the heartbeat period has elapsed, but the grace period has not.
- **RELEASED:** both periods have elapsed.

This helper is a pure state calculation. It does not collect heartbeats, authenticate a device, establish that a person is incapacitated, run a timer, contact custodians, or release a secret. A client-provided clock is not a trusted release authority.

## 3. Security properties and trust boundaries

### 3.1 Properties the reference path is designed to provide

- AES-GCM authenticated encryption of the payload and the heir-escrowed content key.
- Threshold reconstruction using the selected Shamir implementation.
- Detection of changes to a share or to the package envelope when the attacker does not also replace the signing key and all associated signed records.
- Rejection of insufficient shares, duplicate share material, malformed signed records, and cross-package share substitution.
- A distinct ML-KEM-based heir escrow mechanism, when configured.

These are design intentions and testable implementation behaviors, not a substitute for independent cryptographic review.

### 3.2 Package-relative signatures are not publisher authentication

The current reference implementation generates an ephemeral Ed25519 signing key for a package and embeds the corresponding public key in that package. The signatures therefore establish internal consistency between the package envelope and its shares.

They do **not** establish the real-world identity of the package creator. An attacker able to replace the package, embedded signer key, and all shares together can create a new internally consistent package. The random package identifier does not solve this problem.

The owner public key supplied to verification is the independent trust anchor; the package's embedded key is only a claimed identity. Suitable design directions include:

1. a long-lived owner signing key whose public key is provisioned or pinned through a trusted, authenticated channel; or
2. a signed manifest whose digest is independently communicated and verified by custodians before accepting shares.

Key rotation, revocation, recovery after owner-key loss, signer compromise, and authenticated enrollment of custodians must be specified before production deployment. The current reference implementation does not implement these controls.

### 3.3 Custody and release are separate security domains

The cryptographic library does not determine whether a custodian is authorized, whether a heartbeat is genuine, whether a grace period should be extended, or whether a release is lawful and appropriate. Those decisions require a separately designed service, documented policy, authenticated audit trail, and human governance.

The heir escrow is particularly sensitive: possession of the heir private key and escrow record is sufficient for that recovery route. A production system must protect the heir private key, define how it is backed up, and specify who can authorize access to the escrow record.

## 4. Threat model and non-goals

The reference implementation does not claim protection against:

- a compromised host, browser, operating system, runtime, or cryptographic dependency;
- XSS, malicious browser extensions, keyloggers, memory disclosure, or endpoint malware;
- wholesale replacement of a package and its embedded ephemeral signer key;
- a malicious or coerced custodian, early escrow release, collusion beyond the threshold assumptions, or denial of service;
- loss, theft, or compromise of the heir private key;
- insecure enrollment, key rotation, revocation, or recovery procedures not implemented here;
- timing, side-channel, or memory-remanence properties beyond those provided by the underlying libraries and runtime; or
- incorrect clocks or dishonest heartbeat sources in an external Float service.

The protocol does not make a financial product, counterparty, transaction, or investment safe or compliant. Do not use this reference implementation to protect production assets until the design, implementation, dependencies, key lifecycle, custody model, and deployment have received independent review.

## 5. Implementation scope

The JavaScript reference implementation, C++ engine, and web UI are separate artifacts. Their existence in one repository does not prove feature parity. A passing JavaScript test suite does not establish that the C++ engine or browser UI implements the same cryptographic protocol.

The current RC1 work adds a pinned Ed25519 owner identity to the JavaScript reference path, its regression tests, and this paper. The C++ engine and web UI remain separate and are not shown to have parity. It does not constitute a release candidate certification or a production deployment.

## 6. Verification and reproducibility

From the reference implementation directory:

```sh
cd reference-js
npm install
npm test
```

The expanded regression suite is intended to exercise all ten possible 3-of-5 combinations, heir recovery, wrong-heir rejection, altered or forged heir escrow records, insufficient shares, invalid and duplicate shares, cross-package replay, altered share bytes, package-envelope tampering, invalid threshold parameters, and Float state boundaries.

At the time this paper was updated, the suite had **not been executed in this environment**. The owner-authentication tests include wrong-key rejection, manifest tampering, and a wholesale replacement package signed by an attacker key. The directory did not contain a package lockfile, so `npm ci` was not yet a reproducible installation path. A lockfile should be generated and reviewed in a network-enabled environment, dependencies audited, and tests run against the exact commit before treating the result as verified. No test pass is claimed here.

A passing test suite is regression evidence only. It does not prove cryptographic security, correct key custody, or production suitability.

## 7. Required work before production consideration

1. Specify owner-key enrollment and pinning, key rotation, revocation, backup, and compromise recovery.
2. Define authenticated custodian enrollment and distribution of the owner public key.
3. Define custodian authorization, quorum policy, audit logging, and release governance.
4. Specify heartbeat authenticity, clock authority, grace-period changes, and dispute handling.
5. Pin dependency versions with a reviewed lockfile; record software provenance and perform dependency/security review.
6. Run the complete test suite and add fuzzing, malformed-input, interoperability, and independent implementation tests.
7. Conduct independent cryptographic and application-security reviews.
8. Demonstrate parity—or explicitly document non-parity—between JavaScript, C++, and web implementations.
9. Complete deployment-specific threat modeling, operational exercises, backup/restore tests, and incident response procedures.

## 8. API changes in this milestone\n\n- `generateOwnerKeys()` returns an Ed25519 owner key pair. Store `secretKey` offline; distribute `publicKey` out of band.\n- `seal(text, heirPublicKeyHex, { ownerSecretKeyHex, threshold, shares })` requires the owner secret key and signs the optional heir escrow record.\n- `verifyShares(pkg, shares, trustedOwnerPublicKeyHex)` verifies the manifest against the caller's pinned key and then checks each share.\n- `openWithShares(pkg, shares, trustedOwnerPublicKeyHex)` and `openAsHeir(pkg, heirBlob, heirSecretKeyHex, trustedOwnerPublicKeyHex)` both require that same trust anchor.\n\nThe API is intentionally incompatible with the previous ephemeral-signer call pattern. Existing packages created before this change do not contain an owner-authenticated manifest and are not accepted by the new verification path. Preserve old recovery material and use the matching prior implementation for legacy packages; do not rewrite or discard them as part of this upgrade.\n\n## 9. References

- A. Shamir, “How to Share a Secret,” *Communications of the ACM*, 1979.
- NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*.
- NIST FIPS 186-5, *Digital Signature Standard*.
- NIST FIPS 197, *Advanced Encryption Standard*.
