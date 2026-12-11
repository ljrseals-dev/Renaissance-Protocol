# The Renaissance Protocol

**Research and implementation:** Lewis James Seals Jr. and Laila Star Seals.

Renaissance Protocol is a research project for protecting payloads against loss of their primary decryption key. The repository contains distinct implementations at different maturity levels; they are not yet interchangeable or production-certified.

## Implementation map

| Path | Scope | Current status |
|---|---|---|
| `reference-js/` | AES-256-GCM, Shamir recovery, ML-KEM-768 heir escrow, Ed25519 owner-authenticated manifests | Reference implementation; tests written, not yet run for the current owner-authenticated branch |
| `engine-cpp/` | Native C++17 AES-256-GCM, Ed25519 owner signatures, CSPRNG-backed Shamir split/recovery | New native runtime milestone; OpenSSL 3.0+ required; CI validation pending |
| `src/`, `web/`, `test/` | Earlier C++/WebAssembly research engine: SHA-256, OTP, Shamir, simulated Dead Man's Float | Legacy browser/WASM path; not cryptographically equivalent to the v3 reference |
| `docs/whitepaper.md` | Architecture, trust model, limitations, and verification requirements | Engineering paper; not a security certification |
| `archive/` | Superseded scaffolds and original project materials | Preserved for provenance; not the active runtime |

## Native C++ build

Requires C++17, CMake 3.16+, and OpenSSL 3.0+ development headers and libraries.

```sh
cmake -S engine-cpp -B build/engine-cpp -DCMAKE_BUILD_TYPE=Release
cmake --build build/engine-cpp --parallel
ctest --test-dir build/engine-cpp --output-on-failure
```

The native runtime implements AES-256-GCM, Ed25519 owner-authenticated package manifests and shares, and threshold reconstruction. Its Shamir share encoding has not yet been demonstrated byte-for-byte compatible with the JavaScript dependency. Do not exchange shares between the implementations until cross-language fixtures prove compatibility.

## Important security boundaries

- The native C++ runtime does not yet implement ML-KEM-768 heir escrow. That route currently exists only in the JavaScript reference.
- The native engine does not yet provide authenticated owner-key enrollment, key rotation/revocation, persistent secure storage, custodian authorization, heartbeat monitoring, or an automated release service.
- The earlier WASM UI still uses its legacy OTP and share format; it is not the native v3 runtime.
- No implementation in this repository has been independently security audited or certified. Do not use it as the sole protection for irreplaceable or high-value data.
- Test results must be evaluated against the exact commit. A test suite being present is not evidence that it has passed.
