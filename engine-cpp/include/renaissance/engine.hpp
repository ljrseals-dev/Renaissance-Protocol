// Renaissance Protocol native runtime API
// Authors: Lewis James Seals Jr. and Laila Star Seals.
// Native C++17 implementation; OpenSSL supplies AES-GCM, Ed25519 and CSPRNG.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace renaissance {

struct OwnerKeyPair {
    std::string public_key_hex;
    std::string secret_key_hex; // 32-byte Ed25519 seed; protect offline.
};

struct Package {
    std::uint32_t version = 3;
    std::string package_id_hex;       // 16 random bytes
    std::uint32_t threshold = 0;
    std::string iv_hex;               // 12-byte AES-GCM nonce
    std::string ciphertext_hex;       // ciphertext || 16-byte GCM tag
    std::string owner_public_key_hex; // 32-byte Ed25519 public key
    std::string owner_signature_hex;  // 64-byte Ed25519 signature
};

struct SealedPackage {
    Package package;
    std::vector<std::string> signed_shares; // share_hex:signature_hex
};

struct Verification {
    std::vector<std::string> valid_shares;
    std::vector<std::string> errors;
};

OwnerKeyPair generate_owner_keys();
SealedPackage seal(const std::string& plaintext,
                   const std::string& owner_secret_key_hex,
                   std::uint32_t threshold = 3,
                   std::uint32_t share_count = 5);
Verification verify_shares(const Package& package,
                           const std::vector<std::string>& signed_shares,
                           const std::string& trusted_owner_public_key_hex);
std::string open_with_shares(const Package& package,
                             const std::vector<std::string>& signed_shares,
                             const std::string& trusted_owner_public_key_hex);

// Versioned binary envelope for a package and its signed shares.
// The envelope is transport/storage framing, not encryption at rest.
std::string serialize_package(const SealedPackage& sealed);
SealedPackage deserialize_package(const std::string& encoded);

} // namespace renaissance
