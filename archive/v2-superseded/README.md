# Renaissance Protocol v2.0

**Loss-Resilient Encryption with Post-Quantum Heir Escrow**

Authors: Lewis James Seals Jr. & Laila Star Seals

## What it is

A practical hybrid design that replaces the earlier pure-OTP / VDF proposal:

| Concern | Mechanism |
|---------|-----------|
| Payload secrecy + integrity | AES-256-GCM |
| Lock-out recovery | Shamir Secret Sharing (3-of-5) over GF(256) |
| Passive survivability (“Dead Man’s Switch”) | ML-KEM-768 encapsulation to an heir |
| Release timing | Custodian state machine (ACTIVE → FLOATING → RELEASED) |

## Repository layout

```
renaissance-protocol-v2/
├── src/
│   ├── renaissance.cpp   # C++ structural core (state machine + GF(256) + stubs)
│   └── build.sh          # Emscripten build
├── web/
│   ├── index.html        # UI with state-machine dashboard
│   ├── app.js            # WebCrypto + Shamir + demo KEM
│   └── styles.css
├── docs/
│   └── whitepaper_v2.md
└── README.md
```

## Quick start (browser demo)

```bash
cd web
python3 -m http.server 8080
# open http://localhost:8080
```

1. Click **New Heir Keys**
2. Click **Seal & 5 Shares**
3. Copy any three shares into the Recover tab
4. Use the time slider on the Float tab to watch the state machine move ACTIVE → FLOATING → RELEASED

## Building the C++ Wasm scaffold

```bash
cd src
chmod +x build.sh
./build.sh          # requires emsdk
```

The C++ crypto routines are **stubs**. Production deployments must:

- Call Web Crypto (or mbedtls / BoringSSL) for AES-256-GCM
- Use `@noble/post-quantum` or liboqs for real ML-KEM-768
- Replace the deterministic share fill with a CSPRNG

## Mathematical validation

See the two challenges solved in the accompanying response:

1. Closed-form cash-or-nothing binary option under Black-Scholes.
2. Explicit GF(256) evaluation of a degree-2 Shamir polynomial for secret `0x4A`.

## Licence & disclaimer

Research / educational reference only. No independent audit. Not production cryptography. Binary-option payloads carry regulatory and counterparty risk independent of the encryption layer.
