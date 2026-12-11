# Renaissance Protocol (unified)

By Lewis James Seals Jr. and Laila Star Seals.

Loss-resilient protection for a payload: encrypt, split the key among custodians (3 of 5), and release to an heir if the owner goes silent. The threat model lives in code (`src/threat_model.hpp`) and is shown live in the UI.

## What is where
| Path | What | Status |
|---|---|---|
| `src/`, `web/`, `test/` | C++ engine to WebAssembly: SHA-256, OTP, Shamir GF(256), Dead Man's Float, threat model | Tested (NIST vectors, ASan/UBSan, browser run) |
| `reference-js/` | JavaScript version on audited libraries: AES-256-GCM, Shamir, ML-KEM-768 | Tested; this is the one with a real post-quantum layer |
| `docs/whitepaper.md` | Architecture and threat model | |
| `archive/` | v1 prompt materials; v2 stub scaffold (superseded) | History only |
| `companion/equation-solver/` | Separate SymPy / TI-84 project | Unrelated to the crypto |

## Quickstart
```bash
npm test                       # C++ engine tests (needs g++)
./src/build.sh && npm start    # build wasm, serve http://localhost:8080
cd reference-js && npm install && npm test
```
Open `reference-js/standalone_demo.html` for a no-install demo of the JavaScript version.

## Security warning
Reference code, never audited. The C++ engine is not constant-time, has no real post-quantum layer, no share authentication, and a simulated delay. The JavaScript version has real AES-GCM and ML-KEM but also unauthenticated shares, and its Float needs a custodian to enforce release. Get an independent review before protecting anything of value. The two implementations use different share formats and are not interchangeable.
