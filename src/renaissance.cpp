// renaissance.cpp - Renaissance Protocol reference engine.
// Authors: Lewis James Seals Jr. & Laila Star Seals.
// REFERENCE CODE: not audited, not constant-time. See threat_model.hpp for what is and is not covered.
#include <stdint.h>
#include <stddef.h>

#include "threat_model.hpp"

#ifdef __EMSCRIPTEN__
#include <emscripten.h>
#define KEEP EMSCRIPTEN_KEEPALIVE
#else
#define KEEP
#endif

// ---------- Module A: Quake III fast inverse square root ----------
extern "C" KEEP float fast_inv_sqrt(float number) {
    if (number <= 0.0f) return 0.0f;
    float x2 = number * 0.5f, y = number;
    uint32_t i; __builtin_memcpy(&i, &y, sizeof i);
    i = 0x5f3759df - (i >> 1);
    __builtin_memcpy(&y, &i, sizeof y);
    return y * (1.5f - x2 * y * y);
}

// ---------- Module B: SHA-256 (FIPS 180-4), any length ----------
static const uint32_t K256[64] = {
 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
static inline uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void sha_block(uint32_t h[8], const uint8_t b[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = (uint32_t)b[4*i]<<24 | (uint32_t)b[4*i+1]<<16 | (uint32_t)b[4*i+2]<<8 | b[4*i+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15] >> 3);
        uint32_t s1 = rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=h[0],bb=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = hh + (rotr(e,6)^rotr(e,11)^rotr(e,25)) + ((e&f)^(~e&g)) + K256[i] + w[i];
        uint32_t t2 = (rotr(a,2)^rotr(a,13)^rotr(a,22)) + ((a&bb)^(a&c)^(bb&c));
        hh=g; g=f; f=e; e=d+t1; d=c; c=bb; bb=a; a=t1+t2;
    }
    h[0]+=a;h[1]+=bb;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
}

extern "C" KEEP void sha256(const uint8_t* data, size_t len, uint8_t out[32]) {
    uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    size_t full = len / 64;
    for (size_t i = 0; i < full; i++) sha_block(h, data + 64 * i);
    uint8_t tail[128] = {0};
    size_t rem = len - full * 64;
    if (rem) __builtin_memcpy(tail, data + full * 64, rem);
    tail[rem] = 0x80;
    size_t tlen = (rem < 56) ? 64 : 128;           // 56 = room for 0x80 plus 8-byte length
    uint64_t bits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) tail[tlen - 1 - i] = (uint8_t)(bits >> (8 * i));
    sha_block(h, tail);
    if (tlen == 128) sha_block(h, tail + 64);
    for (int i = 0; i < 8; i++) for (int j = 0; j < 4; j++) out[4*i+j] = (uint8_t)(h[i] >> (24 - 8*j));
}

// ---------- Layer 1: one-time pad ----------
// Key must be uniformly random (supply from crypto.getRandomValues), as long as data, used once.
extern "C" KEEP void otp_xor(const uint8_t* data, const uint8_t* key, size_t len, uint8_t* out) {
    for (size_t i = 0; i < len; i++) out[i] = data[i] ^ key[i];
}

// ---------- Module C: Shamir over GF(256), log/antilog tables ----------
// Field: AES polynomial 0x11b. Generator is 3 (2 is NOT primitive for 0x11b).
static uint8_t gf_exp[510], gf_log[256];
static bool gf_ready = false;
static void gf_init() {
    if (gf_ready) return;
    uint8_t x = 1;
    for (int i = 0; i < 255; i++) {
        gf_exp[i] = gf_exp[i + 255] = x;
        gf_log[x] = (uint8_t)i;
        uint8_t x2 = (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0));
        x = x2 ^ x;                                    // x *= 3
    }
    gf_ready = true;
}
static inline uint8_t gmul(uint8_t a, uint8_t b) { return (a && b) ? gf_exp[gf_log[a] + gf_log[b]] : 0; }
static inline uint8_t gdiv(uint8_t a, uint8_t b) { return a ? gf_exp[gf_log[a] + 255 - gf_log[b]] : 0; }

// coeffs: len*(k-1) random bytes from the caller. out: n shares of (1 + len) bytes: [x | y...], x = 1..n.
// Returns 0 on success, -1 on bad parameters.
extern "C" KEEP int split_secret(const uint8_t* secret, size_t len, int k, int n, const uint8_t* coeffs, uint8_t* out) {
    if (!secret || !coeffs || !out || k < 2 || n < k || n > 255 || !len || len > 4000) return -1;
    gf_init();
    for (int s = 0; s < n; s++) {
        uint8_t x = (uint8_t)(s + 1);
        uint8_t* sh = out + (size_t)s * (1 + len);
        sh[0] = x;
        for (size_t b = 0; b < len; b++) {
            uint8_t y = 0;                              // Horner: ((a_{k-1}x + ... )x + secret)
            for (int d = k - 1; d >= 1; d--) y = gmul(y, x) ^ coeffs[b * (k - 1) + (d - 1)];
            sh[1 + b] = gmul(y, x) ^ secret[b];
        }
    }
    return 0;
}

// shares: k shares of (1 + len) bytes each, distinct x. Returns 0 on success, -1 on bad/duplicate x.
extern "C" KEEP int recover_secret(const uint8_t* shares, int k, size_t len, uint8_t* out) {
    if (!shares || !out || k < 2 || k > 255 || !len || len > 4000) return -1;
    gf_init();
    for (int i = 0; i < k; i++) {
        uint8_t xi = shares[(size_t)i * (1 + len)];
        if (!xi) return -1;
        for (int j = i + 1; j < k; j++) if (xi == shares[(size_t)j * (1 + len)]) return -1;
    }
    for (size_t b = 0; b < len; b++) {
        uint8_t acc = 0;
        for (int i = 0; i < k; i++) {
            uint8_t xi = shares[(size_t)i * (1 + len)], num = 1, den = 1;
            for (int j = 0; j < k; j++) if (j != i) {
                uint8_t xj = shares[(size_t)j * (1 + len)];
                num = gmul(num, xj); den = gmul(den, xi ^ xj);
            }
            acc ^= gmul(shares[(size_t)i * (1 + len) + 1 + b], gdiv(num, den));
        }
        out[b] = acc;
    }
    return 0;
}

// ---------- Module D / Layer 4: Dead Man's Float (SIMULATION) ----------
// Sequential SHA-256 chain stands in for a VDF: each step needs the previous output.
// It is NOT a verifiable delay function (no succinct proof), and nothing here hides a secret by itself.
// Returns 0 = LOCKED (heartbeat fresh), 1 = FLOATING (delay not yet elapsed), 2 = RELEASED.
// out_digest receives the chain head so the UI can show work was done.
extern "C" KEEP int execute_dead_mans_float(uint32_t now, uint32_t last_heartbeat,
                                            uint32_t grace_seconds, uint32_t delay_seconds) {
    // State calculation only. No VDF, trusted clock, heartbeat service, custodian, or release.
    if (now <= last_heartbeat) return 0;
    const uint64_t idle = (uint64_t)now - (uint64_t)last_heartbeat;
    const uint64_t release_at = (uint64_t)grace_seconds + (uint64_t)delay_seconds;
    if (idle <= grace_seconds) return 0;
    if (idle <= release_at) return 1;
    return 2;
}

// ---------- Wasm memory helpers: tiny bump arena so JS needs no malloc ----------
static uint8_t arena[1 << 16];
static size_t arena_used = 0;
extern "C" KEEP uint8_t* rp_alloc(size_t n) {
    if (n > sizeof arena || n > SIZE_MAX - 15) return nullptr;
    n = (n + 15) & ~(size_t)15;
    if (arena_used > sizeof arena || n > sizeof arena - arena_used) return nullptr;
    uint8_t* p = arena + arena_used; arena_used += n; return p;
}
extern "C" KEEP void rp_reset() {\n    volatile uint8_t* p = arena;\n    for (size_t i = 0; i < arena_used; ++i) p[i] = 0;\n    arena_used = 0;\n}

// ---------- Threat model export ----------
extern "C" KEEP int threat_model_report(char* out, size_t cap) { return (int)rp::report(out, cap); }
