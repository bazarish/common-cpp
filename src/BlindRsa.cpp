// Bazarish project (c) 2026
// RSA_padding_add_PKCS1_PSS_mgf1 is OpenSSL's only EMSA-PSS-ENCODE that needs no private key.
#define OPENSSL_SUPPRESS_DEPRECATED

#include "bazarish/BlindRsa.hpp"

#include "OpenSslHandles.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>

namespace bazarish::blindrsa {

namespace {

using BnCtxPtr = std::unique_ptr<BN_CTX, ossl::Freer<&BN_CTX_free>>;
using RsaPtr = std::unique_ptr<RSA, ossl::Freer<&RSA_free>>;
using SecretBignumPtr = std::unique_ptr<BIGNUM, ossl::Freer<&BN_clear_free>>;

constexpr const char* kDigestName = "SHA384";

KeyPtr requireRsa4096(KeyPtr key)
{
    if (key == nullptr || EVP_PKEY_is_a(key.get(), "RSA") != 1 || EVP_PKEY_get_bits(key.get()) != kModulusBits) {
        throw std::runtime_error("a blind-signing key is not RSA-4096");
    }
    return key;
}

Bytes publicDerOf(EVP_PKEY* const key)
{
    unsigned char* encoded = nullptr;
    const int length = i2d_PUBKEY(key, &encoded);
    const ossl::BlockPtr owned(encoded);
    if (length <= 0) {
        throw std::runtime_error("i2d_PUBKEY failed");
    }
    return Bytes(encoded, encoded + length);
}

BnCtxPtr makeContext()
{
    BnCtxPtr context(BN_CTX_secure_new());
    if (context == nullptr) {
        throw std::runtime_error("BN_CTX_secure_new failed");
    }
    return context;
}

ossl::BignumPtr makeBignum()
{
    ossl::BignumPtr value(BN_new());
    if (value == nullptr) {
        throw std::runtime_error("BN_new failed");
    }
    return value;
}

SecretBignumPtr makeSecretBignum()
{
    SecretBignumPtr value(BN_secure_new());
    if (value == nullptr) {
        throw std::runtime_error("BN_secure_new failed");
    }
    BN_set_flags(value.get(), BN_FLG_CONSTTIME);
    return value;
}

ossl::BignumPtr keyParameter(const EVP_PKEY* const key, const char* const name)
{
    BIGNUM* value = nullptr;
    if (EVP_PKEY_get_bn_param(key, name, &value) != 1) {
        throw std::runtime_error(std::string("the key has no ") + name);
    }
    return ossl::BignumPtr(value);
}

ossl::BignumPtr toBignum(const ByteView bytes)
{
    ossl::BignumPtr value(BN_bin2bn(bytes.data(), static_cast<int>(bytes.size()), nullptr));
    if (value == nullptr) {
        throw std::runtime_error("BN_bin2bn failed");
    }
    return value;
}

SecretBignumPtr toSecretBignum(const SecretBytes& bytes)
{
    SecretBignumPtr value = makeSecretBignum();
    if (BN_bin2bn(bytes.bytes().data(), static_cast<int>(bytes.size()), value.get()) == nullptr) {
        throw std::runtime_error("BN_bin2bn failed");
    }
    return value;
}

void writeModulusBytes(const BIGNUM* const value, unsigned char* const out)
{
    if (BN_bn2binpad(value, out, static_cast<int>(kModulusBytes)) != static_cast<int>(kModulusBytes)) {
        throw std::runtime_error("a value does not fit the modulus size");
    }
}

void requireModulusSize(const ByteView bytes, const char* const what)
{
    if (bytes.size() != kModulusBytes) {
        throw std::runtime_error(std::string(what) + " is not the size of the modulus");
    }
}

Bytes sha384(const ByteView data)
{
    Bytes digest(EVP_MAX_MD_SIZE);
    unsigned int size = 0;
    if (EVP_Digest(data.data(), data.size(), digest.data(), &size, EVP_sha384(), nullptr) != 1) {
        throw std::runtime_error("SHA-384 failed");
    }
    digest.resize(size);
    return digest;
}

Bytes encodePss(EVP_PKEY* const key, const ByteView prepared)
{
    const RsaPtr rsa(EVP_PKEY_get1_RSA(key));
    if (rsa == nullptr) {
        throw std::runtime_error("EVP_PKEY_get1_RSA failed");
    }
    const Bytes digest = sha384(prepared);
    Bytes encoded(kModulusBytes);
    if (RSA_padding_add_PKCS1_PSS_mgf1(rsa.get(), encoded.data(), digest.data(), EVP_sha384(), EVP_sha384(),
            static_cast<int>(kSaltBytes))
        != 1) {
        throw std::runtime_error("EMSA-PSS encoding failed");
    }
    return encoded;
}

}  // namespace

PublicKey::PublicKey(KeyPtr key)
    : key_(requireRsa4096(std::move(key)))
{
}

PublicKey PublicKey::fromDer(const Bytes& spkiDer)
{
    const unsigned char* cursor = spkiDer.data();
    KeyPtr key(d2i_PUBKEY(nullptr, &cursor, static_cast<long>(spkiDer.size())));
    if (key == nullptr || cursor != spkiDer.data() + spkiDer.size()) {
        throw std::runtime_error("a blind-signing public key does not parse as exactly one DER key");
    }
    if (publicDerOf(key.get()) != spkiDer) {
        throw std::runtime_error("a blind-signing public key is not in its canonical DER encoding");
    }
    return PublicKey(std::move(key));
}

Bytes PublicKey::der() const
{
    return publicDerOf(key_.get());
}

EVP_PKEY* PublicKey::raw() const
{
    return key_.get();
}

SigningKey::SigningKey(KeyPtr key)
    : key_(requireRsa4096(std::move(key)))
{
}

SigningKey SigningKey::generate()
{
    KeyPtr key(EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<std::size_t>(kModulusBits)));
    if (key == nullptr) {
        throw std::runtime_error("RSA-4096 keygen failed");
    }
    return SigningKey(std::move(key));
}

SigningKey SigningKey::fromPrivateDer(const SecretBytes& der)
{
    const unsigned char* cursor = der.bytes().data();
    KeyPtr key(d2i_AutoPrivateKey(nullptr, &cursor, static_cast<long>(der.size())));
    if (key == nullptr || cursor != der.bytes().data() + der.size()) {
        throw std::runtime_error("a blind-signing private key does not parse as exactly one DER key");
    }
    return SigningKey(std::move(key));
}

SecretBytes SigningKey::privateDer() const
{
    const int length = i2d_PrivateKey(key_.get(), nullptr);
    if (length <= 0) {
        throw std::runtime_error("i2d_PrivateKey failed");
    }
    SecretBytes der(static_cast<std::size_t>(length));
    unsigned char* cursor = der.data();
    if (i2d_PrivateKey(key_.get(), &cursor) != length) {
        throw std::runtime_error("i2d_PrivateKey failed");
    }
    return der;
}

PublicKey SigningKey::publicKey() const
{
    return PublicKey::fromDer(publicDerOf(key_.get()));
}

EVP_PKEY* SigningKey::raw() const
{
    return key_.get();
}

Blinded blind(const PublicKey& key, const ByteView message)
{
    Blinded blinded;
    blinded.prepared = randomBytes(kPrefixBytes);
    blinded.prepared.insert(blinded.prepared.end(), message.begin(), message.end());
    const ossl::BignumPtr encoded = toBignum(encodePss(key.raw(), blinded.prepared));

    const BnCtxPtr context = makeContext();
    const ossl::BignumPtr modulus = keyParameter(key.raw(), OSSL_PKEY_PARAM_RSA_N);
    const ossl::BignumPtr exponent = keyParameter(key.raw(), OSSL_PKEY_PARAM_RSA_E);

    const ossl::BignumPtr divisor = makeBignum();
    if (BN_gcd(divisor.get(), encoded.get(), modulus.get(), context.get()) != 1) {
        throw std::runtime_error("BN_gcd failed");
    }
    if (BN_is_one(divisor.get()) != 1) {
        throw std::runtime_error("the encoded message is not coprime with the modulus");
    }

    const SecretBignumPtr factor = makeSecretBignum();
    do {
        if (BN_priv_rand_range_ex(factor.get(), modulus.get(), 0, context.get()) != 1) {
            throw std::runtime_error("BN_priv_rand_range_ex failed");
        }
    } while (BN_is_zero(factor.get()) == 1);

    const SecretBignumPtr inverse = makeSecretBignum();
    if (BN_mod_inverse(inverse.get(), factor.get(), modulus.get(), context.get()) == nullptr) {
        throw std::runtime_error("the blinding factor has no inverse");
    }

    const SecretBignumPtr mask = makeSecretBignum();
    if (BN_mod_exp(mask.get(), factor.get(), exponent.get(), modulus.get(), context.get()) != 1) {
        throw std::runtime_error("BN_mod_exp failed");
    }
    const ossl::BignumPtr masked = makeBignum();
    if (BN_mod_mul(masked.get(), encoded.get(), mask.get(), modulus.get(), context.get()) != 1) {
        throw std::runtime_error("BN_mod_mul failed");
    }

    blinded.message.resize(kModulusBytes);
    writeModulusBytes(masked.get(), blinded.message.data());
    blinded.inverse = SecretBytes(kModulusBytes);
    writeModulusBytes(inverse.get(), blinded.inverse.data());
    return blinded;
}

Bytes blindSign(const SigningKey& key, const ByteView blindedMessage)
{
    requireModulusSize(blindedMessage, "a blinded message");
    const BnCtxPtr context = makeContext();
    const ossl::BignumPtr modulus = keyParameter(key.raw(), OSSL_PKEY_PARAM_RSA_N);
    const ossl::BignumPtr exponent = keyParameter(key.raw(), OSSL_PKEY_PARAM_RSA_E);
    const ossl::BignumPtr representative = toBignum(blindedMessage);
    if (BN_cmp(representative.get(), modulus.get()) >= 0) {
        throw std::runtime_error("a blinded message is not below the modulus");
    }

    const ossl::PkeyCtxPtr signer(EVP_PKEY_CTX_new_from_pkey(nullptr, key.raw(), nullptr));
    if (signer == nullptr || EVP_PKEY_sign_init(signer.get()) != 1
        || EVP_PKEY_CTX_set_rsa_padding(signer.get(), RSA_NO_PADDING) != 1) {
        throw std::runtime_error("raw RSA signing setup failed");
    }
    Bytes signature(kModulusBytes);
    std::size_t size = signature.size();
    if (EVP_PKEY_sign(signer.get(), signature.data(), &size, blindedMessage.data(), blindedMessage.size()) != 1
        || size != kModulusBytes) {
        throw std::runtime_error("raw RSA signing failed");
    }

    // RFC 9474 7.1: the private operation is checked against fault attacks.
    const ossl::BignumPtr recovered = makeBignum();
    if (BN_mod_exp(recovered.get(), toBignum(signature).get(), exponent.get(), modulus.get(), context.get()) != 1) {
        throw std::runtime_error("BN_mod_exp failed");
    }
    if (BN_cmp(recovered.get(), representative.get()) != 0) {
        throw std::runtime_error("the blind signature does not invert the blinded message");
    }
    return signature;
}

Bytes finalize(const PublicKey& key, const Blinded& blinded, const ByteView blindSignature)
{
    requireModulusSize(blindSignature, "a blind signature");
    requireModulusSize(blinded.inverse.bytes(), "a blinding inverse");
    const BnCtxPtr context = makeContext();
    const ossl::BignumPtr modulus = keyParameter(key.raw(), OSSL_PKEY_PARAM_RSA_N);
    const ossl::BignumPtr masked = toBignum(blindSignature);
    const SecretBignumPtr inverse = toSecretBignum(blinded.inverse);
    const ossl::BignumPtr unmasked = makeBignum();
    if (BN_mod_mul(unmasked.get(), masked.get(), inverse.get(), modulus.get(), context.get()) != 1) {
        throw std::runtime_error("BN_mod_mul failed");
    }
    Bytes signature(kModulusBytes);
    writeModulusBytes(unmasked.get(), signature.data());
    if (!verify(key, blinded.prepared, signature)) {
        throw std::runtime_error("the blind signature does not verify");
    }
    return signature;
}

bool verify(const PublicKey& key, const ByteView prepared, const ByteView signature)
{
    if (signature.size() != kModulusBytes) {
        return false;
    }
    const ossl::MdCtxPtr context(EVP_MD_CTX_new());
    EVP_PKEY_CTX* parameters = nullptr;
    if (context == nullptr
        || EVP_DigestVerifyInit_ex(context.get(), &parameters, kDigestName, nullptr, nullptr, key.raw(), nullptr) != 1
        || EVP_PKEY_CTX_set_rsa_padding(parameters, RSA_PKCS1_PSS_PADDING) != 1
        || EVP_PKEY_CTX_set_rsa_mgf1_md_name(parameters, kDigestName, nullptr) != 1
        || EVP_PKEY_CTX_set_rsa_pss_saltlen(parameters, static_cast<int>(kSaltBytes)) != 1) {
        throw std::runtime_error("RSA-PSS verification setup failed");
    }
    return EVP_DigestVerify(context.get(), signature.data(), signature.size(), prepared.data(), prepared.size()) == 1;
}

ByteView messageOf(const ByteView prepared)
{
    if (prepared.size() < kPrefixBytes) {
        throw std::runtime_error("a prepared message is shorter than its prefix");
    }
    return prepared.subspan(kPrefixBytes);
}

}  // namespace bazarish::blindrsa
