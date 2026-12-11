// Renaissance Protocol native C++17 runtime.
// Authors: Lewis James Seals Jr. and Laila Star Seals.
// Cryptographic primitives are provided by OpenSSL; no toy cipher fallback exists.
#include "renaissance/engine.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <climits>
#include <array>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>

namespace renaissance {
namespace {

using Bytes = std::vector<std::uint8_t>;
using CipherCtx = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
using PKey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using PKeyCtx = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

constexpr std::uint8_t kAesReduction = 0x1b;
constexpr char kHex[] = "0123456789abcdef";
constexpr std::size_t kMaxEnvelopeBytes = 64U * 1024U * 1024U;
constexpr std::size_t kMaxCiphertextHex = 60U * 1024U * 1024U;
constexpr char kEnvelopeMagic[] = {'R','N','P','A','C','K','3','\0'};

struct WipeOnExit {
    Bytes& bytes;
    ~WipeOnExit() { if (!bytes.empty()) OPENSSL_cleanse(bytes.data(), bytes.size()); }
};
const std::string kAad = "renaissance-v3";

std::string to_hex(const Bytes& bytes) {
    std::string out;
    out.reserve(bytes.size() * 2);
    for (const auto byte : bytes) {
        out.push_back(kHex[byte >> 4]);
        out.push_back(kHex[byte & 0x0f]);
    }
    return out;
}

Bytes from_hex(const std::string& value) {
    if (value.empty() || value.size() % 2 != 0) throw std::invalid_argument("invalid hex");
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    Bytes out(value.size() / 2);
    for (std::size_t i = 0; i < out.size(); ++i) {
        const int hi = nibble(value[2 * i]), lo = nibble(value[2 * i + 1]);
        if (hi < 0 || lo < 0) throw std::invalid_argument("invalid hex");
        out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    return out;
}

void append_u32(std::string& out, std::uint32_t value) {
    out.push_back(static_cast<char>((value >> 24) & 0xff));
    out.push_back(static_cast<char>((value >> 16) & 0xff));
    out.push_back(static_cast<char>((value >> 8) & 0xff));
    out.push_back(static_cast<char>(value & 0xff));
}

std::uint32_t read_u32(const std::string& input, std::size_t& offset) {
    if (input.size() - offset < 4) throw std::invalid_argument("truncated package envelope");
    const auto* p = reinterpret_cast<const unsigned char*>(input.data() + offset);
    offset += 4;
    return (static_cast<std::uint32_t>(p[0]) << 24) |
           (static_cast<std::uint32_t>(p[1]) << 16) |
           (static_cast<std::uint32_t>(p[2]) << 8) |
           static_cast<std::uint32_t>(p[3]);
}

void append_field(std::string& out, const std::string& value) {
    if (value.size() > kMaxEnvelopeBytes || value.size() > UINT32_MAX)
        throw std::length_error("package field exceeds serialization limit");
    append_u32(out, static_cast<std::uint32_t>(value.size()));
    out.append(value);
}

std::string read_field(const std::string& input, std::size_t& offset, std::size_t maximum) {
    const auto length = static_cast<std::size_t>(read_u32(input, offset));
    if (length > maximum || length > input.size() - offset)
        throw std::invalid_argument("invalid or truncated package field");
    std::string value(input.data() + offset, length);
    offset += length;
    return value;
}

void validate_serializable(const SealedPackage& sealed) {
    const auto& pkg = sealed.package;
    if (pkg.version != 3 || pkg.threshold < 2 || pkg.threshold > 255 ||
        sealed.signed_shares.size() < pkg.threshold || sealed.signed_shares.size() > 255)
        throw std::invalid_argument("invalid package envelope metadata");
    if (from_hex(pkg.package_id_hex).size() != 16 ||
        from_hex(pkg.iv_hex).size() != 12 ||
        from_hex(pkg.ciphertext_hex).size() < 16 ||
        pkg.ciphertext_hex.size() > kMaxCiphertextHex ||
        from_hex(pkg.owner_public_key_hex).size() != 32 ||
        from_hex(pkg.owner_signature_hex).size() != 64)
        throw std::invalid_argument("invalid package envelope field size");
    std::set<unsigned> coordinates;
    for (const auto& entry : sealed.signed_shares) {
        const auto separator = entry.find(':');
        if (separator == std::string::npos || entry.find(':', separator + 1) != std::string::npos)
            throw std::invalid_argument("malformed serialized share");
        const auto share_bytes = from_hex(entry.substr(0, separator));
        const auto signature = from_hex(entry.substr(separator + 1));
        if (share_bytes.size() != 33 || signature.size() != 64 ||
            !coordinates.insert(share_bytes.back()).second || share_bytes.back() == 0)
            throw std::invalid_argument("invalid or duplicate serialized share");
    }
}

Bytes random_bytes(std::size_t count) {
    if (count > static_cast<std::size_t>(INT_MAX)) throw std::length_error("random request too large");
    Bytes out(count);
    if (count && RAND_bytes(out.data(), static_cast<int>(count)) != 1)
        throw std::runtime_error("OpenSSL CSPRNG failed");
    return out;
}

std::uint8_t gf_mul(std::uint8_t a, std::uint8_t b) {
    std::uint8_t result = 0;
    for (int i = 0; i < 8; ++i) {
        if (b & 1) result ^= a;
        const bool high = (a & 0x80) != 0;
        a = static_cast<std::uint8_t>(a << 1);
        if (high) a ^= kAesReduction;
        b = static_cast<std::uint8_t>(b >> 1);
    }
    return result;
}

std::uint8_t gf_pow(std::uint8_t a, unsigned exponent) {
    std::uint8_t result = 1;
    while (exponent) {
        if (exponent & 1U) result = gf_mul(result, a);
        a = gf_mul(a, a);
        exponent >>= 1U;
    }
    return result;
}

std::uint8_t gf_inv(std::uint8_t a) {
    if (a == 0) throw std::invalid_argument("duplicate or zero Shamir coordinate");
    return gf_pow(a, 254);
}

Bytes aes_gcm_encrypt(const Bytes& key, const Bytes& plaintext, const Bytes& iv) {
    if (key.size() != 32 || iv.size() != 12 || plaintext.size() > static_cast<std::size_t>(INT_MAX)) throw std::invalid_argument("AES-256-GCM key/IV/plaintext size invalid");
    CipherCtx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx || EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(iv.size()), nullptr) != 1 ||
        EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), iv.data()) != 1)
        throw std::runtime_error("AES-GCM initialization failed");
    int written = 0;
    if (EVP_EncryptUpdate(ctx.get(), nullptr, &written,
                         reinterpret_cast<const unsigned char*>(kAad.data()),
                         static_cast<int>(kAad.size())) != 1)
        throw std::runtime_error("AES-GCM AAD failed");
    Bytes out(plaintext.size() + 16);
    int total = 0;
    if (!plaintext.empty() && EVP_EncryptUpdate(ctx.get(), out.data(), &written, plaintext.data(),
                                               static_cast<int>(plaintext.size())) != 1)
        throw std::runtime_error("AES-GCM encryption failed");
    total += written;
    if (EVP_EncryptFinal_ex(ctx.get(), out.data() + total, &written) != 1)
        throw std::runtime_error("AES-GCM finalization failed");
    total += written;
    std::array<std::uint8_t, 16> tag{};
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16, tag.data()) != 1)
        throw std::runtime_error("AES-GCM tag extraction failed");
    out.resize(static_cast<std::size_t>(total));
    out.insert(out.end(), tag.begin(), tag.end());
    return out;
}

Bytes aes_gcm_decrypt(const Bytes& key, const Bytes& ciphertext_and_tag, const Bytes& iv) {
    if (key.size() != 32 || iv.size() != 12 || ciphertext_and_tag.size() < 16 || ciphertext_and_tag.size() > static_cast<std::size_t>(INT_MAX))
        throw std::invalid_argument("AES-256-GCM input size invalid");
    const std::size_t cipher_len = ciphertext_and_tag.size() - 16;
    CipherCtx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx || EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(iv.size()), nullptr) != 1 ||
        EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), iv.data()) != 1)
        throw std::runtime_error("AES-GCM initialization failed");
    int written = 0;
    if (EVP_DecryptUpdate(ctx.get(), nullptr, &written,
                         reinterpret_cast<const unsigned char*>(kAad.data()),
                         static_cast<int>(kAad.size())) != 1)
        throw std::runtime_error("AES-GCM AAD failed");
    Bytes out(cipher_len + 16);
    int total = 0;
    if (cipher_len && EVP_DecryptUpdate(ctx.get(), out.data(), &written, ciphertext_and_tag.data(),
                                        static_cast<int>(cipher_len)) != 1)
        throw std::runtime_error("AES-GCM decryption failed");
    total += written;
    std::array<std::uint8_t, 16> tag{};
    std::copy(ciphertext_and_tag.end() - 16, ciphertext_and_tag.end(), tag.begin());
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 16, tag.data()) != 1 ||
        EVP_DecryptFinal_ex(ctx.get(), out.data() + total, &written) != 1)
        throw std::runtime_error("AES-GCM authentication failed");
    total += written;
    out.resize(static_cast<std::size_t>(total));
    return out;
}

PKey raw_private_key(const Bytes& secret) {
    if (secret.size() != 32) throw std::invalid_argument("Ed25519 secret key must be 32 bytes");
    PKey key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, secret.data(), secret.size()), EVP_PKEY_free);
    if (!key) throw std::runtime_error("Ed25519 private-key import failed");
    return key;
}

Bytes public_from_private(const Bytes& secret) {
    auto key = raw_private_key(secret);
    Bytes pub(32);
    std::size_t len = pub.size();
    if (EVP_PKEY_get_raw_public_key(key.get(), pub.data(), &len) != 1 || len != 32)
        throw std::runtime_error("Ed25519 public-key derivation failed");
    return pub;
}

Bytes sign_message(const Bytes& secret, const std::string& message) {
    auto key = raw_private_key(secret);
    EVP_MD_CTX* raw = EVP_MD_CTX_new();
    if (!raw) throw std::runtime_error("Ed25519 context allocation failed");
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(raw, EVP_MD_CTX_free);
    std::size_t sig_len = 64;
    Bytes sig(sig_len);
    if (EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1 ||
        EVP_DigestSign(ctx.get(), sig.data(), &sig_len,
                       reinterpret_cast<const unsigned char*>(message.data()), message.size()) != 1 ||
        sig_len != 64)
        throw std::runtime_error("Ed25519 signing failed");
    return sig;
}

bool verify_message(const Bytes& public_key, const std::string& message, const Bytes& signature) {
    if (public_key.size() != 32 || signature.size() != 64) return false;
    PKey key(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, public_key.data(), public_key.size()), EVP_PKEY_free);
    if (!key) return false;
    EVP_MD_CTX* raw = EVP_MD_CTX_new();
    if (!raw) return false;
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(raw, EVP_MD_CTX_free);
    if (EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1) return false;
    return EVP_DigestVerify(ctx.get(), signature.data(), signature.size(),
                            reinterpret_cast<const unsigned char*>(message.data()), message.size()) == 1;
}

std::string manifest_message(const Package& pkg) {
    return "renaissance-v3-owner-manifest|" + std::to_string(pkg.version) + "|" +
        pkg.package_id_hex + "|" + std::to_string(pkg.threshold) + "|" +
        pkg.iv_hex + "|" + pkg.ciphertext_hex + "|" + pkg.owner_public_key_hex;
}

std::string share_message(const Package& pkg, const std::string& share_hex) {
    const auto manifest = manifest_message(pkg);
    return "renaissance-v3-owner-share|" + to_hex(Bytes(manifest.begin(), manifest.end())) +
        "|" + pkg.owner_signature_hex + "|" + share_hex;
}

void validate_package(const Package& pkg, const std::string& trusted_public_hex) {
    const auto id = from_hex(pkg.package_id_hex);
    const auto iv = from_hex(pkg.iv_hex);
    const auto ciphertext = from_hex(pkg.ciphertext_hex);
    const auto embedded = from_hex(pkg.owner_public_key_hex);
    const auto signature = from_hex(pkg.owner_signature_hex);
    const auto trusted = from_hex(trusted_public_hex);
    if (pkg.version != 3 || id.size() != 16 || pkg.threshold < 2 || pkg.threshold > 255 ||
        iv.size() != 12 || ciphertext.size() < 16 || embedded.size() != 32 ||
        signature.size() != 64 || trusted.size() != 32)
        throw std::invalid_argument("invalid package metadata");
    if (embedded != trusted) throw std::invalid_argument("untrusted package owner");
    if (!verify_message(trusted, manifest_message(pkg), signature))
        throw std::invalid_argument("invalid owner manifest signature");
}

struct ParsedShare {
    std::string share_hex;
    Bytes bytes;
    Bytes signature;
};

ParsedShare parse_share(const std::string& entry) {
    if (entry.size() != 195) throw std::invalid_argument("signed share must be exactly 195 hex characters");
    const auto colon = entry.find(':');
    if (colon == std::string::npos || entry.find(':', colon + 1) != std::string::npos)
        throw std::invalid_argument("malformed signed share");
    ParsedShare parsed;
    parsed.share_hex = entry.substr(0, colon);
    parsed.bytes = from_hex(parsed.share_hex);
    parsed.signature = from_hex(entry.substr(colon + 1));
    if (parsed.bytes.size() != 33 || parsed.signature.size() != 64)
        throw std::invalid_argument("share must contain 32 data bytes and a 64-byte signature");
    parsed.share_hex = to_hex(parsed.bytes);
    return parsed;
}

std::vector<Bytes> split_key(const Bytes& secret, std::uint32_t threshold, std::uint32_t count) {
    const auto len = secret.size();
    Bytes coeffs((threshold - 1) * len);
    if (RAND_bytes(coeffs.data(), static_cast<int>(coeffs.size())) != 1)
        throw std::runtime_error("Shamir coefficient generation failed");
    std::vector<Bytes> shares(count, Bytes(len + 1));
    for (std::uint32_t i = 0; i < count; ++i) {
        const auto x = static_cast<std::uint8_t>(i + 1);
        shares[i][len] = x;
        for (std::size_t b = 0; b < len; ++b) {
            std::uint8_t y = secret[b], power = x;
            for (std::uint32_t degree = 1; degree < threshold; ++degree) {
                y ^= gf_mul(coeffs[(degree - 1) * len + b], power);
                power = gf_mul(power, x);
            }
            shares[i][b] = y;
        }
    }
    OPENSSL_cleanse(coeffs.data(), coeffs.size());
    return shares;
}

Bytes combine_shares(const std::vector<Bytes>& shares, std::uint32_t threshold) {
    if (shares.size() < threshold) throw std::invalid_argument("insufficient valid shares");
    const auto len = shares.front().size() - 1;
    Bytes secret(len, 0);
    for (std::size_t i = 0; i < threshold; ++i) {
        const auto xi = shares[i].back();
        std::uint8_t numerator = 1, denominator = 1;
        for (std::size_t j = 0; j < threshold; ++j) {
            if (i == j) continue;
            const auto xj = shares[j].back();
            numerator = gf_mul(numerator, xj);
            denominator = gf_mul(denominator, static_cast<std::uint8_t>(xi ^ xj));
        }
        const auto lambda = gf_mul(numerator, gf_inv(denominator));
        for (std::size_t b = 0; b < len; ++b)
            secret[b] ^= gf_mul(shares[i][b], lambda);
    }
    return secret;
}

} // namespace

#ifdef RENAISSANCE_INTEROP_TESTING
// Test-only hooks: compiled into the interoperability harness, never the runtime library.
std::vector<std::string> interop_test_split(const std::string& secret_hex,
                                            std::uint32_t threshold,
                                            std::uint32_t count) {
    if (threshold < 2 || count < threshold || count > 255)
        throw std::invalid_argument("invalid interoperability split parameters");
    auto secret = from_hex(secret_hex);
    WipeOnExit wipe_secret{secret};
    auto shares = split_key(secret, threshold, count);
    std::vector<std::string> encoded;
    encoded.reserve(shares.size());
    for (const auto& share : shares) encoded.push_back(to_hex(share));
    for (auto& share : shares) if (!share.empty()) OPENSSL_cleanse(share.data(), share.size());
    return encoded;
}

std::string interop_test_combine(const std::vector<std::string>& encoded,
                                 std::uint32_t threshold) {
    if (threshold < 2 || encoded.size() < threshold || encoded.size() > 255)
        throw std::invalid_argument("invalid interoperability combine parameters");
    std::vector<Bytes> shares;
    shares.reserve(encoded.size());
    std::set<unsigned> coordinates;
    std::size_t share_size = 0;
    for (const auto& value : encoded) {
        auto share = from_hex(value);
        if (share.size() < 2 || (share_size && share.size() != share_size) ||
            share.back() == 0 || !coordinates.insert(share.back()).second)
            throw std::invalid_argument("invalid or duplicate interoperability share");
        share_size = share.size();
        shares.push_back(std::move(share));
    }
    auto secret = combine_shares(shares, threshold);
    WipeOnExit wipe_secret{secret};
    for (auto& share : shares) if (!share.empty()) OPENSSL_cleanse(share.data(), share.size());
    return to_hex(secret);
}
#endif

OwnerKeyPair generate_owner_keys() {
    PKeyCtx ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr), EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) <= 0) throw std::runtime_error("Ed25519 keygen init failed");
    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_keygen(ctx.get(), &raw) <= 0) throw std::runtime_error("Ed25519 keygen failed");
    PKey key(raw, EVP_PKEY_free);
    Bytes secret(32), pub(32);
    WipeOnExit wipe_secret{secret};
    std::size_t secret_len = secret.size(), pub_len = pub.size();
    if (EVP_PKEY_get_raw_private_key(key.get(), secret.data(), &secret_len) != 1 || secret_len != 32 ||
        EVP_PKEY_get_raw_public_key(key.get(), pub.data(), &pub_len) != 1 || pub_len != 32)
        throw std::runtime_error("Ed25519 key export failed");
    return {to_hex(pub), to_hex(secret)};
}

SealedPackage seal(const std::string& plaintext, const std::string& owner_secret_key_hex,
                   std::uint32_t threshold, std::uint32_t share_count) {
    if (threshold < 2 || share_count < threshold || share_count > 255)
        throw std::invalid_argument("require 2 <= threshold <= share_count <= 255");
    auto owner_secret = from_hex(owner_secret_key_hex);
    if (owner_secret.size() != 32) throw std::invalid_argument("owner secret key must be 32 bytes");
    WipeOnExit wipe_owner{owner_secret};
    auto content_key = random_bytes(32);
    WipeOnExit wipe_content_key{content_key};
    try {
        auto iv = random_bytes(12);
        Bytes plain(plaintext.begin(), plaintext.end());
        WipeOnExit wipe_plain{plain};
        auto ciphertext = aes_gcm_encrypt(content_key, plain, iv);
        auto shares = split_key(content_key, threshold, share_count);
        Package pkg;
        pkg.package_id_hex = to_hex(random_bytes(16));
        pkg.threshold = threshold;
        pkg.iv_hex = to_hex(iv);
        pkg.ciphertext_hex = to_hex(ciphertext);
        pkg.owner_public_key_hex = to_hex(public_from_private(owner_secret));
        pkg.owner_signature_hex = to_hex(sign_message(owner_secret, manifest_message(pkg)));
        SealedPackage result;
        result.package = pkg;
        result.signed_shares.reserve(shares.size());
        for (const auto& share : shares) {
            const auto share_hex = to_hex(share);
            result.signed_shares.push_back(share_hex + ":" +
                to_hex(sign_message(owner_secret, share_message(pkg, share_hex))));
        }
        for (auto& share : shares) if (!share.empty()) OPENSSL_cleanse(share.data(), share.size());
        return result;
    } catch (...) {
        throw;
    }
}

Verification verify_shares(const Package& pkg, const std::vector<std::string>& signed_shares,
                           const std::string& trusted_owner_public_key_hex) {
    Verification result;
    if (signed_shares.size() > 255) {
        result.errors.push_back("share count exceeds 255");
        return result;
    }
    try {
        validate_package(pkg, trusted_owner_public_key_hex);
        const auto trusted = from_hex(trusted_owner_public_key_hex);
        std::set<std::string> seen_shares;
        std::set<unsigned> seen_coordinates;
        std::size_t expected_size = 0;
        for (const auto& entry : signed_shares) {
            try {
                const auto parsed = parse_share(entry);
                if (!expected_size) expected_size = parsed.bytes.size();
                if (parsed.bytes.size() != expected_size) throw std::invalid_argument("inconsistent share length");
                if (!seen_shares.insert(parsed.share_hex).second) throw std::invalid_argument("duplicate share");
                if (!seen_coordinates.insert(parsed.bytes.back()).second || parsed.bytes.back() == 0)
                    throw std::invalid_argument("duplicate or zero share coordinate");
                if (!verify_message(trusted, share_message(pkg, parsed.share_hex), parsed.signature))
                    throw std::invalid_argument("bad owner share signature");
                result.valid_shares.push_back(parsed.share_hex);
            } catch (const std::exception& e) {
                result.errors.push_back(e.what());
            }
        }
    } catch (const std::exception& e) {
        result.errors.push_back(e.what());
    }
    return result;
}

std::string open_with_shares(const Package& pkg, const std::vector<std::string>& signed_shares,
                             const std::string& trusted_owner_public_key_hex) {
    const auto verification = verify_shares(pkg, signed_shares, trusted_owner_public_key_hex);
    if (!verification.errors.empty()) throw std::invalid_argument("share verification failed: " + verification.errors.front());
    if (verification.valid_shares.size() < pkg.threshold)
        throw std::invalid_argument("need " + std::to_string(pkg.threshold) + " valid shares");
    std::vector<Bytes> shares;
    shares.reserve(pkg.threshold);
    for (std::size_t i = 0; i < pkg.threshold; ++i)
        shares.push_back(from_hex(verification.valid_shares[i]));
    auto key = combine_shares(shares, pkg.threshold);
    WipeOnExit wipe_key{key};
    try {
        const auto iv = from_hex(pkg.iv_hex);
        const auto ciphertext = from_hex(pkg.ciphertext_hex);
        auto plaintext = aes_gcm_decrypt(key, ciphertext, iv);
        WipeOnExit wipe_plaintext{plaintext};
        std::string result(plaintext.begin(), plaintext.end());
        for (auto& share : shares) if (!share.empty()) OPENSSL_cleanse(share.data(), share.size());
        return result;
    } catch (...) {
        for (auto& share : shares) if (!share.empty()) OPENSSL_cleanse(share.data(), share.size());
        throw;
    }
}

std::string serialize_package(const SealedPackage& sealed) {
    validate_serializable(sealed);
    std::string out(kEnvelopeMagic, sizeof(kEnvelopeMagic));
    append_u32(out, sealed.package.version);
    append_u32(out, sealed.package.threshold);
    append_field(out, sealed.package.package_id_hex);
    append_field(out, sealed.package.iv_hex);
    append_field(out, sealed.package.ciphertext_hex);
    append_field(out, sealed.package.owner_public_key_hex);
    append_field(out, sealed.package.owner_signature_hex);
    append_u32(out, static_cast<std::uint32_t>(sealed.signed_shares.size()));
    for (const auto& share : sealed.signed_shares) append_field(out, share);
    if (out.size() > kMaxEnvelopeBytes) throw std::length_error("package envelope exceeds 64 MiB");
    return out;
}

SealedPackage deserialize_package(const std::string& encoded) {
    if (encoded.size() < sizeof(kEnvelopeMagic) || encoded.size() > kMaxEnvelopeBytes)
        throw std::invalid_argument("invalid package envelope size");
    if (!std::equal(std::begin(kEnvelopeMagic), std::end(kEnvelopeMagic), encoded.begin()))
        throw std::invalid_argument("invalid package envelope magic");
    std::size_t offset = sizeof(kEnvelopeMagic);
    SealedPackage sealed;
    sealed.package.version = read_u32(encoded, offset);
    sealed.package.threshold = read_u32(encoded, offset);
    sealed.package.package_id_hex = read_field(encoded, offset, 32);
    sealed.package.iv_hex = read_field(encoded, offset, 24);
    sealed.package.ciphertext_hex = read_field(encoded, offset, kMaxCiphertextHex);
    sealed.package.owner_public_key_hex = read_field(encoded, offset, 64);
    sealed.package.owner_signature_hex = read_field(encoded, offset, 128);
    const auto share_count = read_u32(encoded, offset);
    if (share_count > 255 || share_count < sealed.package.threshold)
        throw std::invalid_argument("invalid serialized share count");
    sealed.signed_shares.reserve(share_count);
    for (std::uint32_t i = 0; i < share_count; ++i)
        sealed.signed_shares.push_back(read_field(encoded, offset, 195));
    if (offset != encoded.size()) throw std::invalid_argument("trailing bytes in package envelope");
    validate_serializable(sealed);
    return sealed;
}

} // namespace renaissance
