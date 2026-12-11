# Reference JavaScript implementation
AES-256-GCM (WebCrypto), Shamir 3-of-5 (`shamir-secret-sharing`) with Ed25519-signed shares (`@noble/curves`), ML-KEM-768 (`@noble/post-quantum`), plus a heartbeat float state machine.
`npm install && npm test` runs the tests. `npm run build` bundles the web UI into `web/dist`. `standalone_demo.html` is a prebuilt single-file copy.
