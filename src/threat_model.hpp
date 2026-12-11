// threat_model.hpp - the Renaissance threat model as data, so code, UI and docs cannot drift apart.
// Each threat maps to a control and an honest status.
#pragma once
#include <stddef.h>

namespace rp {

enum class Status { Implemented, Simulated, NotCovered };

struct Threat {
    const char* id;
    const char* adversary;   // who
    const char* asset;       // what they want
    const char* control;     // what we do about it
    Status      status;
};

static const Threat THREATS[] = {
    {"T1", "Ciphertext thief",          "payload",          "L1 one-time pad XOR; key never reused",                  Status::Implemented},
    {"T2", "Payload tamperer",          "integrity",        "unkeyed SHA-256 can be replaced; no authenticated integrity", Status::NotCovered},
    {"T3", "Quantum attacker on key",   "OTP key in transit","L2 ML-KEM wrap: needs liboqs, not in this core",          Status::NotCovered},
    {"T4", "Lockout (user lost)",       "availability",     "L3 Shamir 3-of-5 over GF(256), Lagrange recovery",       Status::Implemented},
    {"T5", "User incapacitated",        "availability",     "L4 grace + delay state calculation only; no VDF or release service", Status::Simulated},
    {"T6", "Fewer than k colluders",    "root secret",      "Shamir threshold: k-1 shares leak nothing",              Status::Implemented},
    {"T7", "Share forgery",             "root secret",      "no share authentication in this legacy WASM engine",                            Status::NotCovered},
    {"T8", "Cache-timing observer",     "root secret",      "table-based GF(256) leaks; needs bitsliced version",     Status::NotCovered},
    {"T9", "Malicious extension / XSS", "Wasm memory",      "out of scope: use desktop shell + strict CSP",           Status::NotCovered},
    {"T10","Early-release custodian",   "heir blob",        "delay is simulated; real enforcement needs a custodian", Status::NotCovered},
};
static const size_t THREAT_COUNT = sizeof(THREATS) / sizeof(THREATS[0]);

inline const char* status_name(Status s) {
    return s == Status::Implemented ? "IMPLEMENTED" : s == Status::Simulated ? "SIMULATED" : "NOT COVERED";
}

// Writes a plain-text report into out (NUL terminated). Returns bytes written (excluding NUL).
// No libc formatting: keeps the module usable in a freestanding Wasm build.
inline size_t report(char* out, size_t cap) {
    size_t used = 0;
    auto put = [&](const char* s) { while (*s && used + 1 < cap) out[used++] = *s++; };
    for (size_t i = 0; i < THREAT_COUNT; i++) {
        const Threat& t = THREATS[i];
        put(t.id); put(" ["); put(status_name(t.status)); put("] ");
        put(t.adversary); put(" vs "); put(t.asset); put(": "); put(t.control); put("\n");
    }
    if (cap) out[used] = 0;
    return used;
}

} // namespace rp
