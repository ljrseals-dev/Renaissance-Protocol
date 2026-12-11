# The Renaissance Protocol
## Hybrid Payload Protection, Threshold Recovery, and Passive Survivability

**Research and implementation:** Lewis James Seals Jr. and Laila Star Seals  
**Document status:** RC1 engineering paper — implementation-aligned, not a security certification  
**JavaScript reference:** `reference-js/`  
**Native C++ runtime:** `engine-cpp/`  
**Current milestone:** RC1.6 bidirectional randomized Shamir primitive exchange passed GitHub Actions on PR #9 head `fe814c3b693ca704a9ba2f0740b987bba3e73ffd`. Interoperability run `48693169445` (#9), JavaScript run `48693169454` (#20), native C++ run `48693169463` (#29), and legacy WASM hardening run `48693169576` (#18) all succeeded. The interoperability job log records both directions recovering all ten 3-of-5 subsets. Actions checked out PR merge ref `8d9176e5033f11777a61cfddfe7b3087cff1aad1`.

---

## Abstract

The Renaissance Protocol explores loss-resilient payload protection through a randomly generated content-encryption key, threshold recovery shares, and an optional heir-recovery route. The JavaScript reference uses AES-256-GCM, Shamir secret sharing, ML-KEM-768 heir escrow, and Ed25519 owner-authenticated manifests and shares.

The new native C++17 runtime implements AES-256-GCM, CSPRNG-backed Shamir splitting/reconstruction, and Ed25519 owner authentication through OpenSSL EVP. It is a native recovery core, not yet a complete cross-platform engine: native ML-KEM-768, persistent package storage, authenticated custodian services, and the live Dead Man's Float service are not implemented.

The repository's earlier C++/WebAssembly application is a separate research artifact. It uses a legacy OTP/share format and simulated Float behavior. It must not be confused with the v3 authenticated runtime or used interchangeably with v3 packages.

No implementation described here is production-certified or independently audited.

## 1. Design goals

- Encrypt payloads using authenticated encryption rather than a reversible placeholder cipher.
- Split a fresh content key across a configurable threshold of custodians.
- Authenticate package metadata and individual shares to a long-lived owner identity.
- Require an independently provisioned owner public key during verification and recovery.
- Provide an optional post-quantum heir recovery route in the JavaScript reference.
- Make implementation boundaries, trust assumptions, and operational responsibilities explicit.
- Keep real-world release governance outside the cryptographic library.

## 2. JavaScript reference architecture

### 2.1 Payload encryption

The reference generates a fresh 256-bit content key and encrypts UTF-8 payload bytes with AES-256-GCM using a fresh 96-bit nonce. The additional authenticated data is the fixed byte string `renaissance-v3`. The ciphertext representation includes the GCM authentication tag.

Key-buffer clearing is best-effort. JavaScript runtimes may create internal copies, so overwriting a typed array is not a guarantee of memory erasure.

### 2.2 Threshold recovery

The JavaScript reference uses the maintained `shamir-secret-sharing` package. Its default policy is 3-of-5. The owner signs the package manifest and each share using Ed25519.

The manifest signature covers a domain-separated message containing protocol version, package identifier, threshold, AES-GCM nonce, complete ciphertext, and owner public key. Each share signature binds the share bytes to that manifest and its owner signature.

### 2.3 Optional heir escrow

When an ML-KEM-768 heir public key is supplied, the reference encapsulates to that key and uses the shared secret to AES-GCM encrypt a copy of the content key. A separate Ed25519 owner signature binds the KEM ciphertext and escrow AES-GCM fields to the package identifier and owner identity. The heir route verifies this signature before decapsulation.

The heir route is independent of Shamir recovery: it does not require custodian shares. Conversely, threshold recovery does not require the heir private key. A policy that requires both must be enforced by a separately governed custody service.

### 2.4 Owner identity and trust anchor

`generateOwnerKeys()` creates a long-lived Ed25519 key pair. The owner secret key must be kept offline or in an appropriately protected signing system. The public key must be distributed to verifiers through an authenticated channel.

The embedded public key is only a claimed identity. Verification must compare it with the independently pinned owner public key supplied by the caller, then verify the manifest signature. A package and all its shares replaced by an attacker cannot pass this check unless the verifier's trust anchor is also replaced or compromised.

The implementation does not provide a certificate authority, authenticated owner directory, key rotation, revocation, backup, recovery after owner-key loss, or compromise-response workflow.

## 3. Native C++17 runtime

The new `engine-cpp/` target is a separate native library. It requires C++17, CMake 3.16+, and OpenSSL 3.0+.

### 3.1 Implemented native operations

- AES-256-GCM encryption/decryption using OpenSSL EVP, with the same AAD string as the JavaScript reference.
- Ed25519 owner key generation, manifest signing, and share signing using OpenSSL EVP.
- Cryptographically random Shamir coefficients from OpenSSL `RAND_bytes`.
- Threshold recovery with duplicate-coordinate and malformed-share rejection.
- Verification against an independently supplied owner public key.
- Native regression tests for all ten 3-of-5 subsets, wrong-owner rejection, manifest tampering, share tampering, duplicate shares, invalid threshold parameters, and serialized-envelope round trips/rejection cases.
- A bounded `RNPACK3` envelope for package metadata and signed shares.

Build and test commands:

```sh
cmake -S engine-cpp -B build/engine-cpp -DCMAKE_BUILD_TYPE=Release
cmake --build build/engine-cpp --parallel
ctest --test-dir build/engine-cpp --output-on-failure
```

### 3.2 Native limitations and interoperability

The native target does **not** yet implement ML-KEM-768 heir escrow. That recovery route is currently implemented only in the JavaScript reference.

The native Shamir share representation is `[y-bytes | x]`, matching the JavaScript `shamir-secret-sharing` layout. Both implementations target GF(256) with polynomial x^8 + x^4 + x^3 + x + 1. The JavaScript implementation chooses unique nonzero coordinates; the native implementation chooses distinct nonzero coordinates. RC1.6 adds a real bidirectional randomized exchange workflow: native-generated shares are passed to the JavaScript package's `combine()` function, and JavaScript-generated shares are passed to the native runtime's internal reconstruction path. Each direction checks all ten 3-of-5 subsets against the originating 32-byte secret. The native test hooks are compiled into a dedicated test executable and are not part of the normal runtime library.

The passing RC1.6 workflow establishes Shamir primitive wire compatibility for these implementations and tested 3-of-5 parameters. It would not establish compatibility of Ed25519 signed-share envelopes, package manifests, AES-GCM ciphertext, ML-KEM heir escrow, or complete package recovery. Those require separate fixtures and tests.

The native runtime includes a bounded, versioned `RNPACK3` binary envelope for package metadata and signed shares, with strict decoding limits and malformed/trailing-input rejection. This is serialization framing, not encryption at rest. The API remains in-memory UTF-8; bounded streaming payload I/O, crash-safe storage, persistent key custody, native heir escrow, and a production service layer remain future work.

### 3.3 Earlier C++/WebAssembly application

The existing `src/`, `web/`, and `test/` paths predate the new native runtime. They contain an educational OTP/Shamir/WASM workflow and a simulated Dead Man's Float. They do not implement the v3 AES-GCM + Ed25519 + ML-KEM design. The earlier UI and its shares are not interchangeable with either v3 reference packages or the new native package representation.

## 4. Threat model and non-goals

The current implementations do not claim protection against:

- compromised hosts, operating systems, runtimes, browser extensions, XSS, endpoint malware, or memory disclosure;
- compromised or improperly enrolled owner keys;
- owner-key loss, theft, rotation, revocation, or recovery procedures not yet implemented;
- malicious, coerced, or colluding custodians beyond the configured threshold assumptions;
- early release, dishonest heartbeat sources, clock manipulation, or denial of service;
- insecure storage or transport of heir private keys and custodian shares;
- timing and side-channel leakage from the native Shamir finite-field implementation, which has not received constant-time review; or
- vulnerabilities in OpenSSL, JavaScript dependencies, build tools, or deployment infrastructure.

The cryptographic library does not decide whether a custodian is authorized, whether a heartbeat is genuine, whether a grace period should be extended, or whether a release is lawful and appropriate. Those decisions require authenticated services, documented policy, audit trails, and human governance.

The protocol does not make a financial product, counterparty, transaction, or investment safe or compliant.

## 5. Key API contracts

JavaScript reference:

- `generateOwnerKeys()` creates an owner key pair.
- `seal(text, heirPublicKeyHex, { ownerSecretKeyHex, threshold, shares })` requires the owner secret key.
- `verifyShares(pkg, shares, trustedOwnerPublicKeyHex)` verifies the manifest and shares against the caller's pinned key.
- `openWithShares(pkg, shares, trustedOwnerPublicKeyHex)` requires the same trust anchor.
- `openAsHeir(pkg, heirBlob, heirSecretKeyHex, trustedOwnerPublicKeyHex)` verifies the owner-authenticated escrow record before decrypting.

Native C++ API:

- `generate_owner_keys()` creates an Ed25519 owner key pair.
- `seal(plaintext, owner_secret_key_hex, threshold, share_count)` returns a signed package and signed shares.
- `verify_shares(package, shares, trusted_owner_public_key_hex)` checks the owner identity and each share.
- `open_with_shares(package, shares, trusted_owner_public_key_hex)` reconstructs and decrypts the payload.

The native and JavaScript APIs share the owner-manifest concept and AES-GCM AAD. Share byte layout has been aligned in code, but cross-language share recovery has not yet been proven; heir support is not at parity.

The owner-authenticated JavaScript API is intentionally incompatible with the earlier ephemeral-signer API. Preserve legacy recovery material and use the matching prior implementation for legacy packages; do not rewrite or discard those packages during migration.

## 6. Verification and reproducibility

The following commands are defined but were **not run locally in the authoring environment** for this milestone:

```sh
# Native C++
cmake -S engine-cpp -B build/engine-cpp -DCMAKE_BUILD_TYPE=Release
cmake --build build/engine-cpp --parallel
ctest --test-dir build/engine-cpp --output-on-failure

# JavaScript reference
cd reference-js
npm install
npm test
```

RC1.3 JavaScript workflow run #1 (`48688926023`) failed because the fixture's x=3 share was wrong: it used `0xe3`, but evaluating `f(x) = 0x42 + 0x13*x + 0x37*x^2` in GF(256) with reduction polynomial `0x11b` gives `f(3) = 0x9c`. RC1.5 updates the fixture to `[0x9c, 0x03]` and continues to exercise all four 3-of-4 subsets through the actual `shamir-secret-sharing` `combine()` implementation. Exact-head JavaScript CI run #14 (`48692255047`) passed; native C++ run #24 (`48692255165`) and WASM hardening run #13 (`48692255093`) also passed. Native C++ tests and JavaScript fixture tests have not yet demonstrated end-to-end runtime exchange; a deterministic decoder vector alone is not a complete interoperability proof.

A passing test suite is regression evidence only. It does not prove cryptographic security, implementation parity, correct key custody, or production suitability.

## 7. Required work before production consideration

1. Add native ML-KEM-768 using a maintained, reviewed implementation and test against published vectors.
2. Define and test a stable package serialization format with strict size limits and versioning.
3. Verify the RC1.6 bidirectional randomized Shamir workflow on the exact head; then produce cross-language fixtures for package manifests, signed shares, and complete recovery.
4. Add authenticated owner-key enrollment, rotation, revocation, backup, and compromise recovery.
5. Define authenticated custodian enrollment, quorum policy, audit logging, and release governance.
6. Build the heartbeat service with authenticated heartbeats, trusted time, grace-period policy, and dispute handling.
7. Pin and audit dependencies; generate and review lockfiles and software provenance.
8. Obtain passing JavaScript, native, and RC1.6 interoperability CI on the exact reviewed commit; fuzz malformed inputs and add failure-injection tests.
9. Conduct independent cryptographic and application-security reviews.
10. Complete deployment threat modeling, backup/restore exercises, and incident response procedures.

## 8. References

- A. Shamir, “How to Share a Secret,” *Communications of the ACM*, 1979.
- NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*.
- NIST FIPS 186-5, *Digital Signature Standard*.
- NIST FIPS 197, *Advanced Encryption Standard*.
