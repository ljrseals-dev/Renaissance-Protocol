#!/usr/bin/env bash
# Build the C++ structural core to Wasm (scaffold only)
set -euo pipefail

emcc renaissance.cpp -O3 -s WASM=1 \
  -s EXPORTED_FUNCTIONS='["_check_custodian_state","_split_secret","_recover_secret","_aes_256_gcm_encrypt","_ml_kem_768_encapsulate","_state_name"]' \
  -s EXPORTED_RUNTIME_METHODS='["ccall","cwrap","UTF8ToString"]' \
  -s ALLOW_MEMORY_GROWTH=1 \
  -s MODULARIZE=1 \
  -s EXPORT_NAME='createRenaissanceModule' \
  -o ../web/renaissance.js

echo "Built web/renaissance.js + web/renaissance.wasm"
echo "NOTE: Crypto routines are stubs. Production must use WebCrypto + @noble/post-quantum or liboqs."
