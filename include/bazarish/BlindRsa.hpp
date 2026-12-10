// Bazarish project (c) 2026
#pragma once

#include "bazarish/Bytes.hpp"
#include "bazarish/Crypto.hpp"
#include "bazarish/SecretBytes.hpp"

#include <cstddef>

namespace bazarish::blindrsa {

// RFC 9474, RSABSSA-SHA384-PSS-Randomized.
inline constexpr int kModulusBits = 4096;
inline constexpr std::size_t kModulusBytes = kModulusBits / 8;
inline constexpr std::size_t kPrefixBytes = 32;
inline constexpr std::size_t kSaltBytes = 48;

class PublicKey {
public:
    static PublicKey fromDer(const Bytes& spkiDer);

    Bytes der() const;
    EVP_PKEY* raw() const;

private:
    explicit PublicKey(KeyPtr key);

    KeyPtr key_;
};

class SigningKey {
public:
    static SigningKey generate();
    static SigningKey fromPrivateDer(const SecretBytes& der);

    SecretBytes privateDer() const;
    PublicKey publicKey() const;
    EVP_PKEY* raw() const;

private:
    explicit SigningKey(KeyPtr key);

    KeyPtr key_;
};

struct Blinded {
    // The random prefix, then the message: what the signature covers.
    Bytes prepared;
    Bytes message;
    SecretBytes inverse;
};

Blinded blind(const PublicKey& key, ByteView message);
Bytes blindSign(const SigningKey& key, ByteView blindedMessage);
Bytes finalize(const PublicKey& key, const Blinded& blinded, ByteView blindSignature);
bool verify(const PublicKey& key, ByteView prepared, ByteView signature);
ByteView messageOf(ByteView prepared);

}  // namespace bazarish::blindrsa
