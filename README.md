# The Renaissance Protocol

**Research and implementation:** Lewis James Seals Jr. and Laila Star Seals.

Renaissance Protocol is a research implementation for protecting encrypted payloads against loss of a primary decryption key, while making package ownership and recovery material verifiable. It combines authenticated encryption, threshold key recovery, signed package metadata, and (in the JavaScript reference only) post-quantum heir escrow.

> **Status:** research / engineering work in progress. The native C++ and JavaScript implementations are not yet interchangeable, the Dead Man's Float is currently a state calculation rather than an operational release service, and this repository has not received an independent security audit. Do not use it as the sole protection for irreplaceable or high-value data.

## Why this protocol exists

A normal encrypted file can become permanently inaccessible if its only decryption key is lost. A recovery design also creates a second danger: anyone who can alter the ciphertext, substitute a recovery share, impersonate the owner, or manipulate the recovery process may cause data loss or unauthorized disclosure.

Renaissance Protocol separates the data-encryption key from the long-lived owner identity:

1. Generate a random 256-bit content-encryption key (CEK).
2. Encrypt the payload with AES-256-GCM and bind it to the protocol context using the `renaissance-v3` additional authenticated data (AAD).
3. Split the CEK into threshold shares (the default native configuration is 3-of-5).
4. Sign the package manifest and each share with the owner's Ed25519 identity.
5. During recovery, require an independently trusted/pinned owner public key, verify the manifest and supplied shares, reconstruct the CEK, and let AES-GCM authenticate the recovered plaintext.

The intent is not to make a compromised computer safe. It is to make stored packages and recovery material harder to silently substitute, corrupt, or recover with an unauthorized owner identity.

## Implementation map

| Path | Scope | Current status |
|---|---|---|
| `reference-js/` | AES-256-GCM, Shamir recovery, ML-KEM-768 heir escrow, Ed25519 owner-authenticated manifests, Dead Man's Float status calculation | Reference implementation; corrected deterministic Shamir fixture passed JavaScript CI on RC1.5 head |
| `engine-cpp/` | Native C++17 AES-256-GCM, Ed25519 owner signatures, CSPRNG-backed Shamir split/recovery, bounded package serialization | Native C++ runtime; RC1.6 bidirectional Shamir exchange passed GitHub Actions on PR #9 head `fe814c3` |
| `src/`, `web/`, `test/` | Earlier C++/WebAssembly research engine, including SHA-256, OTP, Shamir and simulated Float concepts | Legacy browser/WASM path; not cryptographically equivalent to the v3 reference |
| `docs/whitepaper.md` | Architecture, trust model, limitations and verification requirements | Engineering paper; not a security certification |
| `archive/` | Superseded scaffolds and original project materials | Preserved for provenance; not the active v3 runtime |

## System architecture

The following diagrams describe the intended package lifecycle. They are architecture explanations, not evidence that every depicted service is implemented.

### 1. Seal and recovery data flow

```mermaid
flowchart TD
    A[Plaintext payload] --> B[Generate random 256-bit CEK]
    B --> C[AES-256-GCM encrypt]
    C --> D[Ciphertext + nonce + GCM tag]
    B --> E[Shamir threshold split]
    E --> F[Recovery shares]
    D --> G[Versioned package manifest]
    G --> H[Ed25519 owner signature]
    F --> I[Ed25519 signature per share]
    H --> J[Package + signed shares]
    I --> J
    J --> K[Store / distribute through trusted channels]
    K --> L[Recovery request]
    L --> M[Pin trusted owner public key]
    M --> N[Verify manifest and each share]
    N --> O{At least threshold valid shares?}
    O -- No --> P[Reject; do not decrypt]
    O -- Yes --> Q[Reconstruct CEK]
    Q --> R[AES-GCM authenticate and decrypt]
    R --> S[Recovered plaintext]
```

The CEK is the key split into shares; the plaintext is not split. AES-GCM provides confidentiality and ciphertext integrity when used correctly. Ed25519 signatures bind the manifest and shares to an owner key. Shamir thresholding provides availability against the loss of some shares, but it does not itself authenticate share origin—hence the separate signatures.

### 2. Trust boundaries and environment exposure

```mermaid
flowchart LR
    subgraph OWNER["Owner-controlled trust domain"]
      A[Owner signing key]
      B[Trusted owner public-key pin]
      C[Package creation]
    end
    subgraph UNTRUSTED["Storage / transport / automation boundary"]
      D[Encrypted package]
      E[Signed recovery shares]
      F[CI artifacts / backups / sync]
    end
    subgraph RECOVERY["Recovery trust domain"]
      G[Recovery operator]
      H[Threshold share verification]
      I[CEK reconstruction]
      J[Authenticated decryption]
    end
    A --> C
    B --> H
    C --> D
    C --> E
    D --> F
    E --> F
    F --> G
    G --> H
    H --> I
    I --> J
```

Treat storage, transport, build artifacts, backups, and automation workspaces as potentially exposed. A public-key pin must arrive through a channel independent of the package being checked. If the attacker can replace both the package and the supposedly trusted public key, signature verification no longer establishes the intended owner identity.

### 3. Dead Man's Float state machine

```mermaid
stateDiagram-v2
    [*] --> ACTIVE
    ACTIVE --> ACTIVE: heartbeat age <= heartbeat period
    ACTIVE --> FLOATING: heartbeat missed; grace period begins
    FLOATING --> ACTIVE: valid heartbeat received before deadline
    FLOATING --> RELEASED: heartbeat age > period + grace
    RELEASED --> [*]
```

The JavaScript `floatStatus({ lastHeartbeatMs, nowMs, heartbeatPeriodMs, graceMs })` function currently calculates three states:

- **ACTIVE:** elapsed time since the last heartbeat is within the configured heartbeat period.
- **FLOATING:** the heartbeat period has elapsed, but the grace window has not.
- **RELEASED:** the heartbeat period plus grace window has elapsed.

**Critical distinction:** `floatStatus()` returns a status object. It does not send or authenticate heartbeats, establish trusted time, contact custodians, release a key, enforce a quorum, or execute a recovery. No operational Dead Man's Float service is implemented by that function. A real service needs authenticated heartbeats, replay protection, trusted time, outage/dispute handling, explicit release governance, audit records, and a safe manual override. A machine clock change or a network outage must not independently trigger irreversible release.

## Why these controls matter in an execution environment

This project may be built or used on a developer workstation, a temporary cloud workspace, a CI runner, or an automated agent's execution environment. Those environments have different lifetimes and trust boundaries. Temporary workspaces can disappear; CI jobs can expose logs and artifacts; dependencies and build actions can change; and a process running with access to a secret can read or misuse that secret. The protocol is designed to reduce specific package and recovery risks, not to remove those environmental risks.

| Environment threat | What can happen | Relevant control | What remains out of scope |
|---|---|---|---|
| Workspace loss / ephemeral disk cleanup | A local key or sole recovery copy disappears with the session | Threshold shares allow recovery when enough separately held shares survive | The protocol does not create backups or guarantee that custodians retain shares |
| Package or backup tampering | Ciphertext, metadata, or a share is altered in storage or transit | AES-GCM authentication; Ed25519 manifest/share signatures; strict package parsing | Compromise of the trusted signing key or recovery host |
| Owner impersonation / key substitution | An attacker supplies a package signed by a different key | Compare embedded owner key to an independently pinned trusted public key | Secure initial enrollment, rotation, revocation and pin distribution are not yet implemented |
| Partial share loss | One or more recovery shares become unavailable | Threshold reconstruction (for example, 3 valid shares out of 5) | Collusion by a threshold number of share holders; share distribution policy |
| Malicious or malformed input | Truncated, oversized, duplicated or malformed package fields stress parsers | Native versioned envelope, size limits, shape checks, duplicate-coordinate checks and trailing-byte rejection | Full fuzzing, formal verification and independent parser review |
| Dependency / build supply-chain compromise | A modified package, compiler, action or dependency inserts malicious code | Use maintained cryptographic libraries; pin and audit dependencies; reproducible builds and provenance are planned | Current JS workflow installs without a committed lockfile; dependency and runner compromise remain possible |
| Secret exposure in logs, environment variables or artifacts | Long-lived signing or heir private keys leak | Keep private keys out of source control and CI logs; provision offline or through a dedicated secret manager | The code does not provide a complete key vault, hardware-backed custody or host isolation |
| Compromised runtime / administrator | Malware or a privileged attacker reads plaintext or keys while in use | Minimize secret lifetime and use vetted crypto APIs | Encryption cannot protect plaintext or keys from a fully compromised endpoint at the moment of use |
| Clock manipulation / network outage | A naive heartbeat timeout could release recovery material too early | Float is only a state calculation today; a future service must use trusted time and dispute handling | No trusted-time or release service currently exists |
| Replay / rollback | An older package or heartbeat state is replayed | Package IDs and signatures provide identity/integrity inputs | Monotonic versioning, revocation, replay windows and durable audit state need implementation |

### What the protocol can and cannot protect

**It is intended to help with:**
- Confidentiality and tamper detection for payloads protected by AES-256-GCM.
- Detection of package-manifest and share substitution when the trusted owner public key is pinned correctly.
- Recovery after loss of some shares, provided at least the threshold number of valid shares remain.
- Rejection of malformed native package envelopes within the implemented bounds.

**It does not currently protect against:**
- Malware, a hostile administrator, debugger, memory dump, or compromised host reading plaintext or keys during use.
- A compromised owner private key or a malicious owner who signs an attacker-controlled package.
- Collusion by enough share holders to meet the threshold.
- Loss of all copies of the package or too many recovery shares.
- A compromised dependency, compiler, CI runner, release workflow, or update channel.
- A denial-of-service attack or a dishonest/unavailable heartbeat service.
- Incorrect initial trust in the owner public key.
- A real-world legal, governance, or custodian dispute.

Do not interpret a passing unit test as proof against these threats. Tests establish only the behavior they actually exercise on the exact tested commit.

## Cryptographic and format details

- **Payload encryption:** AES-256-GCM through OpenSSL EVP in native C++, and Web Crypto in the JavaScript reference.
- **Authentication context:** `renaissance-v3` AAD is supplied to AES-GCM.
- **Owner and share authentication:** Ed25519 signatures.
- **Threshold recovery:** Shamir Secret Sharing over GF(256); native implementation uses the AES-field reduction polynomial `0x11b`.
- **Native package framing:** `RNPACK3\0`, versioned fields with big-endian 32-bit lengths, a 64 MiB total envelope cap, field-specific limits, share-count/shape checks, and trailing-data rejection.
- **Post-quantum heir escrow:** ML-KEM-768 exists in the JavaScript reference only; it is not implemented in the native C++ target.

The native envelope is serialization framing, **not encryption at rest**. Loading a package must still be followed by owner-signature and share verification against the independently pinned owner public key. The current native API handles in-memory UTF-8 strings; durable storage, crash-safe writes and streaming I/O remain future work.

## Native C++ build

Requires a C++17 compiler, CMake 3.16+, and OpenSSL 3.0+ development headers and libraries.

```sh
cmake -S engine-cpp -B build/engine-cpp -DCMAKE_BUILD_TYPE=Release
cmake --build build/engine-cpp --parallel
ctest --test-dir build/engine-cpp --output-on-failure
```

## JavaScript reference tests

From `reference-js/`:

```sh
npm install
npm test
```

The current CI workflow uses Node 22 and currently installs dependencies with `npm install --no-package-lock`. A committed lockfile and a reproducible dependency installation are still required.

## Current verification snapshot

This implementation CI snapshot is tied to PR #5 head `9e378420ed3c5e154ab0c6ec73242524bbbd729c` on branch `rc1.3-cross-language-shamir-fixtures`. PR #5 has since merged into `rc1.0-authenticated-recovery`; it did not merge to `main`.

| Workflow | Run | Result | Meaning |
|---|---:|---|---|
| Native C++ engine | `48689103616` (run 17) | **Success** | Configure, build and CTest completed successfully on this head |
| Reference JavaScript tests | `48689103491` (run 4) | **Failure** | Dependency installation succeeded; the test step failed |

RC1.3's first JavaScript golden-vector run failed because the x=3 fixture value was incorrect; RC1.5 corrected it. RC1.6 adds a separate end-to-end Shamir interchange workflow: the native C++ runtime creates randomized shares that JavaScript reconstructs across all ten 3-of-5 subsets, then JavaScript creates randomized shares that the native C++ test harness reconstructs across all ten subsets. The harness uses the same GF(256) split/combine implementation paths as the runtimes. Its helper symbols are compiled only into a dedicated test executable, not the normal `renaissance_engine` library.

The RC1.6 workflow is the required evidence for bidirectional Shamir primitive compatibility. It does not prove signed-share, package-manifest, AES-GCM, ML-KEM, or complete-package interoperability. GitHub Actions passed on PR #9 head `fe814c3b693ca704a9ba2f0740b987bba3e73ffd`: interoperability run `48693169445` (#9), JavaScript run `48693169454` (#20), native C++ run `48693169463` (#29), and WASM hardening run `48693169576` (#18). The interoperability job log records successful recovery in both directions across all ten 3-of-5 subsets. The PR merge ref checked out by Actions was `8d9176e5033f11777a61cfddfe7b3087cff1aad1`. Local npm/CMake commands in the authoring environment were **NOT RUN**. Local npm/CMake commands in the authoring environment were **NOT RUN**.

## Required work before production consideration

1. Verify the RC1.6 bidirectional native↔JavaScript Shamir workflow on the exact reviewed head.
2. Add native↔JavaScript package-manifest, signed-share, and complete-recovery fixtures; Shamir primitive exchange alone is not full package interoperability.
3. Commit and review a dependency lockfile; pin or otherwise verify build actions and dependency provenance.
4. Implement native ML-KEM-768 using a maintained, reviewed implementation and published test vectors.
5. Define owner-key enrollment, rotation, revocation, backup and compromise recovery.
6. Define custodian enrollment, quorum policy, audit logging, and explicit release governance.
7. Implement a real heartbeat/Dead Man's Float service with authenticated heartbeats, trusted time, grace-period policy, replay resistance, outage handling and dispute procedures.
8. Add durable, crash-safe storage and bounded streaming payload I/O.
9. Fuzz parsers and cryptographic boundaries; add failure-injection and recovery drills.
10. Obtain independent cryptographic and application-security reviews, then complete deployment threat modeling and incident response exercises.

## Deliberate limitations

- Native ML-KEM-768 heir escrow is not implemented.
- Bidirectional Shamir primitive interoperability has a dedicated RC1.6 workflow; do not treat this as proof of signed-share or complete-package interoperability until those additional fixtures exist.
- The legacy WASM engine is not a drop-in replacement for the v3 package flow.
- Owner-key enrollment, secure storage, rotation, revocation, backup, and custodian policy are not complete.
- Shamir finite-field operations have not received a constant-time review or independent cryptographic audit.
- The JavaScript Dead Man's Float function is a state calculator, not an enforced release mechanism.
- The native API is currently in-memory; durable storage and streaming are future work.
- No implementation here is independently security audited or certified.

Never use this research runtime as the sole protection for irreplaceable or high-value data before the outstanding engineering and independent-review work is complete.
