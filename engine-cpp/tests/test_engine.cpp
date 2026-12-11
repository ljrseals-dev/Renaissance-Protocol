// Renaissance Protocol native runtime tests.
// Authors: Lewis James Seals Jr. and Laila Star Seals.
#include "renaissance/engine.hpp"

#include <array>
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using renaissance::Package;
using renaissance::SealedPackage;

template <typename Fn>
bool throws(Fn&& fn) {
    try { fn(); } catch (const std::exception&) { return true; }
    return false;
}

int main() {
    const auto owner = renaissance::generate_owner_keys();
    const auto unrelated = renaissance::generate_owner_keys();
    const std::string message = "Renaissance native runtime round-trip";

    const auto sealed = renaissance::seal(message, owner.secret_key_hex, 3, 5);
    assert(sealed.package.version == 3);
    assert(sealed.signed_shares.size() == 5);
    // SSS reference encoding stores the x-coordinate as the final byte.
    const auto first_share_hex = sealed.signed_shares.front().substr(0, sealed.signed_shares.front().find(':'));
    assert(first_share_hex.size() == 66);
    assert(first_share_hex.substr(64, 2) != "00");
    assert(sealed.package.owner_public_key_hex == owner.public_key_hex);

    const auto verified = renaissance::verify_shares(
        sealed.package, sealed.signed_shares, owner.public_key_hex);
    assert(verified.errors.empty());
    assert(verified.valid_shares.size() == 5);

    // Every 3-of-5 combination must recover the same plaintext.
    int combinations = 0;
    for (std::size_t a = 0; a < 5; ++a) {
        for (std::size_t b = a + 1; b < 5; ++b) {
            for (std::size_t c = b + 1; c < 5; ++c) {
                const std::vector<std::string> subset{
                    sealed.signed_shares[a], sealed.signed_shares[b], sealed.signed_shares[c]};
                assert(renaissance::open_with_shares(
                    sealed.package, subset, owner.public_key_hex) == message);
                ++combinations;
            }
        }
    }
    assert(combinations == 10);

    // The versioned envelope preserves package fields and signed shares.
    const auto envelope = renaissance::serialize_package(sealed);
    const auto restored = renaissance::deserialize_package(envelope);
    assert(restored.package.version == sealed.package.version);
    assert(restored.package.package_id_hex == sealed.package.package_id_hex);
    assert(restored.package.threshold == sealed.package.threshold);
    assert(restored.package.iv_hex == sealed.package.iv_hex);
    assert(restored.package.ciphertext_hex == sealed.package.ciphertext_hex);
    assert(restored.package.owner_public_key_hex == sealed.package.owner_public_key_hex);
    assert(restored.package.owner_signature_hex == sealed.package.owner_signature_hex);
    assert(restored.signed_shares == sealed.signed_shares);
    assert(renaissance::open_with_shares(
        restored.package,
        {restored.signed_shares[0], restored.signed_shares[2], restored.signed_shares[4]},
        owner.public_key_hex) == message);

    assert(throws([&] {
        renaissance::deserialize_package(envelope.substr(0, envelope.size() - 1));
    }));
    auto bad_magic = envelope;
    bad_magic[0] ^= 0x01;
    assert(throws([&] { renaissance::deserialize_package(bad_magic); }));
    auto trailing_data = envelope;
    trailing_data.push_back('x');
    assert(throws([&] { renaissance::deserialize_package(trailing_data); }));
    auto oversized = envelope;
    oversized.append(64U * 1024U * 1024U, 'x');
    assert(throws([&] { renaissance::deserialize_package(oversized); }));


    assert(throws([&] {
        renaissance::open_with_shares(
            sealed.package,
            {sealed.signed_shares[0], sealed.signed_shares[1]},
            owner.public_key_hex);
    }));

    const auto wrong_owner = renaissance::verify_shares(
        sealed.package, sealed.signed_shares, unrelated.public_key_hex);
    assert(wrong_owner.valid_shares.empty());
    assert(!wrong_owner.errors.empty());
    assert(throws([&] {
        renaissance::open_with_shares(
            sealed.package, sealed.signed_shares, unrelated.public_key_hex);
    }));

    auto altered_package = sealed.package;
    altered_package.ciphertext_hex[0] = altered_package.ciphertext_hex[0] == '0' ? '1' : '0';
    assert(renaissance::verify_shares(
        altered_package, sealed.signed_shares, owner.public_key_hex).valid_shares.empty());

    auto altered_share = sealed.signed_shares[0];
    altered_share[0] = altered_share[0] == '0' ? '1' : '0';
    const auto bad_share = renaissance::verify_shares(
        sealed.package, {altered_share}, owner.public_key_hex);
    assert(bad_share.valid_shares.empty());
    assert(!bad_share.errors.empty());
    const auto short_share = renaissance::verify_shares(
        sealed.package, {sealed.signed_shares[0].substr(0, 20)}, owner.public_key_hex);
    assert(short_share.valid_shares.empty());
    assert(!short_share.errors.empty());

    const auto duplicate = renaissance::verify_shares(
        sealed.package, {sealed.signed_shares[0], sealed.signed_shares[0]}, owner.public_key_hex);
    assert(duplicate.valid_shares.size() == 1);
    assert(duplicate.errors.size() == 1);

    assert(throws([&] { renaissance::seal(message, owner.secret_key_hex, 1, 5); }));
    assert(throws([&] { renaissance::seal(message, owner.secret_key_hex, 6, 5); }));
    assert(throws([&] { renaissance::seal(message, "00", 3, 5); }));

    std::cout << "all native engine tests passed (" << combinations
              << " threshold combinations)\n";
    return 0;
}
