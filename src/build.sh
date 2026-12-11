#!/bin/bash
# Builds web/renaissance.wasm. Uses Emscripten if present, else clang's wasm32 target.
# OBFUSCATE=1 adds Obfuscator-LLVM flags; they only work with an O-LLVM toolchain, not stock emcc/clang.
set -e
cd "$(dirname "$0")/.."
mkdir -p web
EXPORTS="fast_inv_sqrt,sha256,otp_xor,split_secret,recover_secret,execute_dead_mans_float,threat_model_report,rp_alloc,rp_reset"
OBF=""
[ "$OBFUSCATE" = "1" ] && OBF="-mllvm -enable-bcfobf -mllvm -bcf_prob 100 -mllvm -bcf_loop 2"
if command -v emcc >/dev/null 2>&1; then
  EXP=$(echo "$EXPORTS" | sed 's/\([a-z_0-9]*\)/"_\1"/g')
  emcc src/renaissance.cpp -O3 --no-entry -s STANDALONE_WASM=1 \
    -s EXPORTED_FUNCTIONS="[$EXP]" -s ALLOW_MEMORY_GROWTH=1 $OBF -o web/renaissance.wasm
elif command -v clang++ >/dev/null 2>&1 && command -v wasm-ld >/dev/null 2>&1; then
  clang++ --target=wasm32 -std=c++17 -O3 -nostdlib -ffreestanding -fno-exceptions -fno-rtti \
    -Wl,--no-entry -Wl,--export-memory \
    $(echo "$EXPORTS" | tr ',' '\n' | sed 's/^/-Wl,--export=/') $OBF src/renaissance.cpp src/wasm_shim.cpp -o web/renaissance.wasm
else
  echo "Install the Emscripten SDK (https://emscripten.org) or clang + wasm-ld." >&2; exit 1
fi
echo "built web/renaissance.wasm"
