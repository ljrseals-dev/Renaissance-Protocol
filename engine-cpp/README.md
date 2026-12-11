# Renaissance Protocol — native C++ runtime

Authors: Lewis James Seals Jr. and Laila Star Seals.

This directory is the first native C++ runtime for the owner-authenticated v3 package flow. It is separate from the existing C++/WASM research engine and deliberately does not replace or silently reinterpret that engine's older OTP/share artifacts.

## Implemented in this milestone

- AES-256-GCM payload encryption/decryption using OpenSSL EVP.
- Ed25519 owner key generation, package-manifest signatures, and signed shares using OpenSSL EVP.
- CSPRNG-backed Shamir threshold splitting and reconstruction.
- Independent owner-public-key pinning on verification and recovery.
- Package/share tamper checks and native round-trip tests.
- Versioned `RNPACK3` binary envelope for package metadata and signed shares, with strict length limits and trailing-data rejection.

## Build

Requires a C++17 compiler, CMake 3.16+, and OpenSSL 3.0+ development headers/libraries.

```sh
cmake -S engine-cpp -B build/engine-cpp -DCMAKE_BUILD_TYPE=Release
cmake --build build/engine-cpp --parallel
ctest --test-dir build/engine-cpp --output-on-failure
```

## Package envelope

`serialize_package()` and `deserialize_package()` encode the package and signed shares in a deterministic, versioned binary envelope. Integer fields use big-endian 32-bit lengths; all fields are length-prefixed; the magic is `RNPACK3` followed by a NUL byte. The decoder enforces a 64 MiB total limit, field-specific limits, share-count/shape checks, and rejects truncated or trailing data. The envelope is framing only: it is not encryption at rest, and callers must still verify the owner signature and shares against a separately pinned owner public key after loading.

## Deliberate limitations

- ML-KEM-768 heir escrow is **not implemented in this native target yet**. The JS reference remains the only implementation in this repository currently providing that route.
- Native share bytes use `[y-bytes | x]`, matching the JavaScript `shamir-secret-sharing` wire layout. The JavaScript test suite checks a deterministic GF(256) golden vector using the library's `combine()` implementation. The corrected vector evaluates the documented polynomial at x = 1, 2, 3, and 4 and exercises all four 3-of-4 subsets. This verifies the JavaScript decoder against the fixed reference values; it does **not** yet prove that a share emitted by the native runtime can be consumed by JS, or vice versa. End-to-end native↔JS package/share exchange remains unverified.
- This is not yet a drop-in replacement for the existing WASM UI and is not a security certification.
- Owner-key enrollment, secure storage, rotation, revocation, backup, and custodian policy remain external responsibilities.
- Shamir finite-field operations are a correctness-oriented implementation and have not received constant-time review or independent cryptographic audit. The deterministic JavaScript golden vector is an interoperability prerequisite, not an independent cryptographic validation.
- The native API currently handles in-memory UTF-8 strings. Bounded streaming payload I/O, crash-safe storage, and durable key custody are future work.

Never use this research runtime as the sole protection for irreplaceable or high-value data before independent review.
