// Bazarish project (c) 2026
#include "bazarish/Crypto.hpp"
#include "bazarish/PathText.hpp"
#include "bazarish/SecretBytes.hpp"

#include "OpenSslHandles.hpp"
#include "bazarish/JsonRead.hpp"

#include <openssl/bio.h>
#include <nlohmann/json.hpp>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <memory>
#include <stdexcept>
#include <vector>

namespace {

constexpr std::size_t kHashChunkBytes = 64 * 1024;

using bazarish::Bytes;

// pem_password_cb: a negative length refuses, so an encrypted PEM fails instead of asking a terminal.
constexpr int kNoPassphrase = -1;

int refusePassphrase(char*, int, int, void*)
{
    return kNoPassphrase;
}

bool blank(const bazarish::ByteView text)
{
    return std::all_of(text.begin(), text.end(), [](const unsigned char c) { return std::isspace(c) != 0; });
}

bazarish::KeyPtr generateNamed(const char* const algorithm)
{
    EVP_PKEY* const key = EVP_PKEY_Q_keygen(nullptr, nullptr, algorithm);
    if (key == nullptr) {
        throw std::runtime_error(std::string(algorithm) + " keygen failed");
    }
    return bazarish::KeyPtr(key);
}

using bazarish::ossl::BioPtr;
using bazarish::ossl::CipherCtxPtr;

BioPtr makeMemoryBio()
{
    BioPtr bio(BIO_new(BIO_s_mem()));
    if (bio == nullptr) {
        throw std::runtime_error("BIO_new failed");
    }
    return bio;
}

Bytes bioToBytes(BIO* const bio)
{
    char* data = nullptr;
    const long size = BIO_get_mem_data(bio, &data);
    if (size < 0 || data == nullptr) {
        throw std::runtime_error("BIO_get_mem_data failed");
    }
    return Bytes(data, data + size);
}

}  // namespace

namespace bazarish {

void EvpPkeyDeleter::operator()(EVP_PKEY* const key) const
{
    EVP_PKEY_free(key);
}

Key::Key(KeyPtr classical, KeyPtr kem, const bool hasPrivate)
    : key_(std::move(classical))
    , kem_(std::make_shared<Key>(Key(std::move(kem), hasPrivate)))
    , hasPrivate_(hasPrivate)
{
}

Key::Key(KeyPtr key, const bool hasPrivate)
    : key_(std::move(key))
    , hasPrivate_(hasPrivate)
{
}

Key Key::generateSigning()
{
    return Key(generateNamed(kClassicalSigningAlgorithm), true);
}

Key Key::generateSigningPq()
{
    return Key(generateNamed(kPqSigningAlgorithm), true);
}

Key Key::generateSealing()
{
    return Key(generateNamed(kClassicalSealingAlgorithm), generateNamed(kPqKemAlgorithm), true);
}

Key Key::generateX25519()
{
    return Key(generateNamed(kClassicalSealingAlgorithm), true);
}

Key Key::fromRawX25519Private(const Bytes& rawPrivate)
{
    EVP_PKEY* const key = EVP_PKEY_new_raw_private_key(
        EVP_PKEY_X25519, nullptr, rawPrivate.data(), rawPrivate.size());
    if (key == nullptr) {
        throw std::runtime_error("EVP_PKEY_new_raw_private_key failed");
    }
    return Key(KeyPtr(key), true);
}

Key Key::fromRawEd25519Private(const SecretBytes& rawPrivate)
{
    EVP_PKEY* const key = EVP_PKEY_new_raw_private_key(
        EVP_PKEY_ED25519, nullptr, rawPrivate.bytes().data(), rawPrivate.size());
    if (key == nullptr) {
        throw std::runtime_error("EVP_PKEY_new_raw_private_key failed");
    }
    return Key(KeyPtr(key), true);
}

Key Key::fromMlDsa65Seed(const SecretBytes& seed)
{
    const ossl::PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, kPqSigningAlgorithm, nullptr));
    if (ctx == nullptr || EVP_PKEY_fromdata_init(ctx.get()) != 1) {
        throw std::runtime_error("ML-DSA-65 is unavailable");
    }
    SecretBytes seedCopy(seed);
    const OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, seedCopy.data(), seedCopy.size()),
        OSSL_PARAM_construct_end(),
    };
    EVP_PKEY* key = nullptr;
    if (EVP_PKEY_fromdata(ctx.get(), &key, EVP_PKEY_KEYPAIR, const_cast<OSSL_PARAM*>(params)) != 1
        || key == nullptr) {
        throw std::runtime_error("ML-DSA-65 key from seed failed");
    }
    return Key(KeyPtr(key), true);
}

Key Key::fromPrivatePem(const std::string& pem)
{
    return fromPemBuffer(viewOf(pem));
}

Key Key::fromPrivatePem(const SecretBytes& pem)
{
    return fromPemBuffer(pem.bytes());
}

Key Key::fromPemBuffer(const ByteView pem)
{
    const BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    if (bio == nullptr) {
        throw std::runtime_error("BIO_new_mem_buf failed");
    }
    KeyPtr first(PEM_read_bio_PrivateKey(bio.get(), nullptr, refusePassphrase, nullptr));
    if (first == nullptr) {
        throw std::runtime_error("PEM_read_bio_PrivateKey failed");
    }
    const int left = BIO_pending(bio.get());
    if (left < 0) {
        throw std::runtime_error("BIO_pending failed");
    }
    if (blank(pem.last(static_cast<std::size_t>(left)))) {
        return Key(std::move(first), true);
    }
    KeyPtr second(PEM_read_bio_PrivateKey(bio.get(), nullptr, refusePassphrase, nullptr));
    if (second == nullptr) {
        throw std::runtime_error("PEM: the key after the first one does not read");
    }
    return Key(std::move(first), std::move(second), true);
}

namespace {

constexpr const char* kSealingPairTag = "bzsk1";

}  // namespace

namespace {

// One key has one encoding: anything but its canonical DER would give it a second fingerprint.
KeyPtr exactPublicKey(const ByteView der)
{
    const unsigned char* cursor = der.data();
    KeyPtr key(d2i_PUBKEY(nullptr, &cursor, static_cast<long>(der.size())));
    if (key == nullptr || cursor != der.data() + der.size()) {
        throw std::runtime_error("a public key does not parse as exactly one DER key");
    }
    unsigned char* encoded = nullptr;
    const int length = i2d_PUBKEY(key.get(), &encoded);
    const ossl::BlockPtr owned(encoded);
    if (length <= 0 || static_cast<std::size_t>(length) != der.size()
        || std::memcmp(encoded, der.data(), der.size()) != 0) {
        throw std::runtime_error("a public key is not in its canonical DER encoding");
    }
    return key;
}

}  // namespace

Key Key::fromPublicDer(const Bytes& spkiDer)
{
    // The pair form is CBOR; a bare SPKI is DER.
    if (!spkiDer.empty()) {
        const nlohmann::json pair
            = parseCborOrDiscarded(spkiDer);
        {
            if (pair.is_object() && pair.value("t", std::string()) == kSealingPairTag) {
                const nlohmann::json::binary_t& classical = pair.at("c").get_binary();
                const nlohmann::json::binary_t& kem = pair.at("q").get_binary();
                return Key(exactPublicKey(classical), exactPublicKey(kem), false);
            }
        }
    }
    return Key(exactPublicKey(spkiDer), false);
}

std::string Key::privatePem() const
{
    if (!hasPrivate_) {
        throw std::logic_error("key has no private part");
    }
    const BioPtr bio = makeMemoryBio();
    if (PEM_write_bio_PrivateKey(bio.get(), key_.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1) {
        throw std::runtime_error("PEM_write_bio_PrivateKey failed");
    }
    const Bytes data = bioToBytes(bio.get());
    return std::string(data.begin(), data.end()) + (kem_ ? kem_->privatePem() : "");
}

SecretBytes Key::privatePemSecret() const
{
    if (!hasPrivate_) {
        throw std::logic_error("key has no private part");
    }
    const BioPtr bio(BIO_new(BIO_s_secmem()));
    if (bio == nullptr) {
        throw std::runtime_error("BIO_new failed");
    }
    if (PEM_write_bio_PrivateKey(bio.get(), key_.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1) {
        throw std::runtime_error("PEM_write_bio_PrivateKey failed");
    }
    char* data = nullptr;
    const long size = BIO_get_mem_data(bio.get(), &data);
    if (size < 0 || data == nullptr) {
        throw std::runtime_error("BIO_get_mem_data failed");
    }
    SecretBytes pem(static_cast<std::size_t>(size));
    std::copy(data, data + size, pem.data());
    if (kem_) {
        pem.append(kem_->privatePemSecret().bytes());
    }
    return pem;
}

Bytes Key::publicDer() const
{
    const BioPtr bio = makeMemoryBio();
    if (i2d_PUBKEY_bio(bio.get(), key_.get()) != 1) {
        throw std::runtime_error("i2d_PUBKEY_bio failed");
    }
    const Bytes classical = bioToBytes(bio.get());
    if (!kem_) {
        return classical;
    }
    const nlohmann::json pair = {
        {"t", kSealingPairTag},
        {"c", nlohmann::json::binary(classical)},
        {"q", nlohmann::json::binary(kem_->publicDer())},
    };
    return nlohmann::json::to_cbor(pair);
}

bool Key::hasKem() const
{
    return static_cast<bool>(kem_);
}

const Key& Key::kem() const
{
    if (!kem_) {
        throw std::logic_error("key carries no ML-KEM half");
    }
    return *kem_;
}

Bytes Key::rawPublic() const
{
    std::size_t size = 0;
    if (EVP_PKEY_get_raw_public_key(key_.get(), nullptr, &size) != 1) {
        throw std::runtime_error("key has no raw public form");
    }
    Bytes raw(size);
    if (EVP_PKEY_get_raw_public_key(key_.get(), raw.data(), &size) != 1) {
        throw std::runtime_error("EVP_PKEY_get_raw_public_key failed");
    }
    return raw;
}

Bytes Key::rawPrivate() const
{
    if (!hasPrivate_) {
        throw std::logic_error("key has no private part");
    }
    std::size_t size = 0;
    if (EVP_PKEY_get_raw_private_key(key_.get(), nullptr, &size) != 1) {
        throw std::runtime_error("key has no raw private form");
    }
    Bytes raw(size);
    if (EVP_PKEY_get_raw_private_key(key_.get(), raw.data(), &size) != 1) {
        throw std::runtime_error("EVP_PKEY_get_raw_private_key failed");
    }
    return raw;
}

std::string Key::fingerprint() const
{
    return toBase32(keyDigest(publicDer()));
}

bool Key::hasPrivate() const
{
    return hasPrivate_;
}

bool Key::isA(const char* const algorithmName) const
{
    return EVP_PKEY_is_a(key_.get(), algorithmName) == 1;
}

EVP_PKEY* Key::raw() const
{
    return key_.get();
}

Bytes sign(const Key& key, const Bytes& data)
{
    if (!key.hasPrivate()) {
        throw std::logic_error("signing requires a private key");
    }
    const bazarish::ossl::MdCtxPtr ctx(EVP_MD_CTX_new());
    if (ctx == nullptr) {
        throw std::runtime_error("EVP_MD_CTX_new failed");
    }
    Bytes signature;
    bool ok = EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, key.raw()) == 1;
    if (ok) {
        std::size_t size = 0;
        ok = EVP_DigestSign(ctx.get(), nullptr, &size, data.data(), data.size()) == 1;
        if (ok) {
            signature.resize(size);
            ok = EVP_DigestSign(ctx.get(), signature.data(), &size, data.data(), data.size()) == 1;
            signature.resize(size);
        }
    }
    if (!ok) {
        throw std::runtime_error("EVP_DigestSign failed");
    }
    return signature;
}

bool verify(const Key& key, const Bytes& data, const Bytes& signature)
{
    const bazarish::ossl::MdCtxPtr ctx(EVP_MD_CTX_new());
    if (ctx == nullptr) {
        throw std::runtime_error("EVP_MD_CTX_new failed");
    }
    bool ok = EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, key.raw()) == 1;
    if (ok) {
        ok = EVP_DigestVerify(
                 ctx.get(), signature.data(), signature.size(), data.data(), data.size())
            == 1;
    }
    return ok;
}

namespace {

Bytes digestWith(const Bytes& data, const EVP_MD* const algorithm)
{
    Bytes digest(kFingerprintBytes);
    unsigned int size = 0;
    if (EVP_Digest(data.data(), data.size(), digest.data(), &size, algorithm, nullptr) != 1
        || size != kFingerprintBytes) {
        throw std::runtime_error("EVP_Digest failed");
    }
    return digest;
}

}  // namespace

Bytes sha256(const Bytes& data)
{
    return digestWith(data, EVP_sha256());
}

Bytes keyDigest(const Bytes& data)
{
    Bytes digest = digestWith(data, EVP_sha256());
    const Bytes keccak = digestWith(data, EVP_sha3_256());
    for (std::size_t at = 0; at < digest.size(); ++at) {
        digest[at] ^= keccak[at];
    }
    return digest;
}

namespace {

constexpr int kBitsPerByte = 8;
constexpr unsigned kByteMask = 0xFF;
// EVP_EncryptUpdate takes an int length.
constexpr std::size_t kMaxCipherStepBytes = std::numeric_limits<int>::max();

AesCounter counterAt(const AesCounter& start, const std::uint64_t block)
{
    AesCounter counter = start;
    unsigned carry = 0;
    for (std::size_t i = 0; i < counter.size(); ++i) {
        const std::size_t at = counter.size() - 1 - i;
        const unsigned add = i < sizeof(block) ? static_cast<unsigned>((block >> (i * kBitsPerByte)) & kByteMask) : 0;
        const unsigned sum = counter[at] + add + carry;
        counter[at] = static_cast<unsigned char>(sum & kByteMask);
        carry = sum >> kBitsPerByte;
    }
    return counter;
}

}  // namespace

void aes256CtrAt(const SecretBytes& key, const AesCounter& start, const std::uint64_t offset, const ByteBuffer data)
{
    if (key.size() != kAesCtrKeyBytes) {
        throw std::invalid_argument("AES-256-CTR takes a 32-byte key");
    }
    const AesCounter counter = counterAt(start, offset / kAesBlockBytes);
    const CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (ctx == nullptr
        || EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_ctr(), nullptr, key.bytes().data(), counter.data()) != 1) {
        throw std::runtime_error("AES-CTR setup failed");
    }
    int written = 0;
    AesCounter skip{};
    const auto lead = static_cast<int>(offset % kAesBlockBytes);
    if (lead > 0 && EVP_EncryptUpdate(ctx.get(), skip.data(), &written, skip.data(), lead) != 1) {
        throw std::runtime_error("AES-CTR failed");
    }
    for (ByteBuffer rest = data; !rest.empty();) {
        const ByteBuffer step = rest.first(std::min(rest.size(), kMaxCipherStepBytes));
        if (EVP_EncryptUpdate(ctx.get(), step.data(), &written, step.data(), static_cast<int>(step.size())) != 1) {
            throw std::runtime_error("AES-CTR failed");
        }
        rest = rest.subspan(step.size());
    }
}

namespace {

Bytes sealWith(const EVP_CIPHER* const cipher, const Bytes& key, const Bytes& nonce,
    const Bytes& plaintext, const Bytes& associated)
{
    if (key.size() != kAeadKeyBytes || nonce.size() != kAeadNonceBytes) {
        throw std::invalid_argument("aead seal: wrong key or nonce size");
    }
    const CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (ctx == nullptr || EVP_EncryptInit_ex(ctx.get(), cipher, nullptr, nullptr, nullptr) != 1
        || EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN,
               static_cast<int>(kAeadNonceBytes), nullptr)
            != 1
        || EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) != 1) {
        throw std::runtime_error("aead seal: init failed");
    }
    int len = 0;
    if (!associated.empty()
        && EVP_EncryptUpdate(ctx.get(), nullptr, &len, associated.data(),
               static_cast<int>(associated.size()))
            != 1) {
        throw std::runtime_error("aead seal: associated data refused");
    }
    Bytes out(plaintext.size() + kAeadTagBytes);
    if (EVP_EncryptUpdate(ctx.get(), out.data(), &len, plaintext.data(),
            static_cast<int>(plaintext.size()))
        != 1) {
        throw std::runtime_error("aead seal: encrypt failed");
    }
    int finalLen = 0;
    if (EVP_EncryptFinal_ex(ctx.get(), out.data() + len, &finalLen) != 1) {
        throw std::runtime_error("aead seal: finalize failed");
    }
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG, static_cast<int>(kAeadTagBytes),
            out.data() + plaintext.size())
        != 1) {
        throw std::runtime_error("aead seal: get tag failed");
    }
    return out;
}

std::optional<SecretBytes> openWith(const EVP_CIPHER* const cipher, const Bytes& key,
    const Bytes& nonce, const Bytes& sealed, const Bytes& associated)
{
    if (key.size() != kAeadKeyBytes || nonce.size() != kAeadNonceBytes) {
        throw std::invalid_argument("aead open: wrong key or nonce size");
    }
    if (sealed.size() < kAeadTagBytes) {
        return std::nullopt;
    }
    const std::size_t cipherLen = sealed.size() - kAeadTagBytes;
    const CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (ctx == nullptr || EVP_DecryptInit_ex(ctx.get(), cipher, nullptr, nullptr, nullptr) != 1
        || EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN,
               static_cast<int>(kAeadNonceBytes), nullptr)
            != 1
        || EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) != 1) {
        throw std::runtime_error("aead open: init failed");
    }
    int len = 0;
    if (!associated.empty()
        && EVP_DecryptUpdate(ctx.get(), nullptr, &len, associated.data(),
               static_cast<int>(associated.size()))
            != 1) {
        throw std::runtime_error("aead open: associated data refused");
    }
    SecretBytes out(cipherLen);
    if (EVP_DecryptUpdate(ctx.get(), out.data(), &len, sealed.data(),
            static_cast<int>(cipherLen))
        != 1) {
        throw std::runtime_error("aead open: decrypt failed");
    }
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, static_cast<int>(kAeadTagBytes),
            const_cast<unsigned char*>(sealed.data() + cipherLen))
        != 1) {
        throw std::runtime_error("aead open: set tag failed");
    }
    int finalLen = 0;
    if (EVP_DecryptFinal_ex(ctx.get(), out.data() + len, &finalLen) != 1) {
        return std::nullopt;
    }
    return out;
}

}  // namespace

Bytes aeadSeal(const Bytes& key, const Bytes& nonce, const Bytes& plaintext)
{
    return sealWith(EVP_aes_256_gcm(), key, nonce, plaintext, {});
}

Bytes aeadSeal(
    const Bytes& key, const Bytes& nonce, const Bytes& plaintext, const Bytes& associated)
{
    return sealWith(EVP_aes_256_gcm(), key, nonce, plaintext, associated);
}

std::optional<SecretBytes> aeadOpen(const Bytes& key, const Bytes& nonce, const Bytes& sealed)
{
    return openWith(EVP_aes_256_gcm(), key, nonce, sealed, {});
}

std::optional<SecretBytes> aeadOpen(
    const Bytes& key, const Bytes& nonce, const Bytes& sealed, const Bytes& associated)
{
    return openWith(EVP_aes_256_gcm(), key, nonce, sealed, associated);
}

Bytes chachaSeal(const Bytes& key, const Bytes& nonce, const Bytes& plaintext)
{
    return sealWith(EVP_chacha20_poly1305(), key, nonce, plaintext, {});
}

std::optional<SecretBytes> chachaOpen(const Bytes& key, const Bytes& nonce, const Bytes& sealed)
{
    return openWith(EVP_chacha20_poly1305(), key, nonce, sealed, {});
}

Bytes hkdfSha256(const Bytes& secret, const Bytes& salt, const std::string& info,
    const std::size_t size)
{
    const ossl::KdfPtr kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr));
    if (kdf == nullptr) {
        throw std::runtime_error("HKDF unavailable");
    }
    const ossl::KdfCtxPtr ctx(EVP_KDF_CTX_new(kdf.get()));
    if (ctx == nullptr) {
        throw std::runtime_error("EVP_KDF_CTX_new failed");
    }
    SecretBytes secretCopy(secret);
    Bytes saltCopy = salt;
    std::string infoCopy = info;
    char digest[] = "SHA256";
    SecretBytes derived(size);
    std::vector<OSSL_PARAM> params = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, secretCopy.data(), secretCopy.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, infoCopy.data(), infoCopy.size()),
    };
    // RFC 5869: no salt is a salt of zeros, which is what HKDF takes when none is given.
    if (!saltCopy.empty()) {
        params.push_back(OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_SALT, saltCopy.data(), saltCopy.size()));
    }
    params.push_back(OSSL_PARAM_construct_end());
    if (EVP_KDF_derive(ctx.get(), derived.data(), derived.size(), params.data()) != 1) {
        throw std::runtime_error("HKDF derive failed");
    }
    return derived.release();
}

Bytes sha256File(const std::filesystem::path& path)
{
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw std::runtime_error("cannot open file for hashing: " + utf8OfPath(path));
    }
    Sha256 hash;
    std::array<unsigned char, kHashChunkBytes> buffer;
    while (input) {
        input.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()));
        hash.update(ByteView(buffer).first(static_cast<std::size_t>(input.gcount())));
    }
    if (input.bad()) {
        throw std::runtime_error("read error while hashing: " + utf8OfPath(path));
    }
    return hash.digest();
}

void Sha256::ContextDeleter::operator()(EVP_MD_CTX* const context) const
{
    EVP_MD_CTX_free(context);
}

Sha256::Sha256()
    : context_(EVP_MD_CTX_new())
{
    if (context_ == nullptr || EVP_DigestInit_ex(context_.get(), EVP_sha256(), nullptr) != 1) {
        throw std::runtime_error("EVP_DigestInit_ex failed");
    }
}

void Sha256::update(const ByteView data)
{
    if (!data.empty() && EVP_DigestUpdate(context_.get(), data.data(), data.size()) != 1) {
        throw std::runtime_error("EVP_DigestUpdate failed");
    }
}

Bytes Sha256::digest()
{
    Bytes digest(kFingerprintBytes);
    unsigned int size = 0;
    if (EVP_DigestFinal_ex(context_.get(), digest.data(), &size) != 1
        || size != kFingerprintBytes) {
        throw std::runtime_error("EVP_DigestFinal_ex failed");
    }
    return digest;
}

Identity::Identity(Key classical, Key pq)
    : classical_(std::move(classical))
    , pq_(std::move(pq))
{
    if (!classical_.isA(kClassicalSigningAlgorithm)) {
        throw std::invalid_argument("classical identity key must be Ed25519");
    }
    if (!pq_.isA(kPqSigningAlgorithm)) {
        throw std::invalid_argument("post-quantum identity key must be ML-DSA-65");
    }
}

Identity Identity::generate()
{
    return Identity(Key::generateSigning(), Key::generateSigningPq());
}

Identity Identity::fromPrivatePem(const std::string& pem)
{
    return fromPemBuffer(viewOf(pem));
}

Identity Identity::fromPrivatePem(const SecretBytes& pem)
{
    return fromPemBuffer(pem.bytes());
}

Identity Identity::fromPemBuffer(const ByteView pem)
{
    const BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    if (bio == nullptr) {
        throw std::runtime_error("BIO_new_mem_buf failed");
    }
    EVP_PKEY* const first = PEM_read_bio_PrivateKey(bio.get(), nullptr, refusePassphrase, nullptr);
    if (first == nullptr) {
        throw std::runtime_error("identity PEM: first key unreadable");
    }
    Key classical(KeyPtr(first), true);
    EVP_PKEY* const second = PEM_read_bio_PrivateKey(bio.get(), nullptr, refusePassphrase, nullptr);
    if (second == nullptr) {
        throw std::runtime_error("identity PEM: second key unreadable");
    }
    Key pq(KeyPtr(second), true);
    return Identity(std::move(classical), std::move(pq));
}

const Key& Identity::classical() const
{
    return classical_;
}

const Key& Identity::pq() const
{
    return pq_;
}

std::string Identity::privatePem() const
{
    return classical_.privatePem() + pq_.privatePem();
}

SecretBytes Identity::privatePemSecret() const
{
    SecretBytes pem = classical_.privatePemSecret();
    pem.append(pq_.privatePemSecret().bytes());
    return pem;
}

std::string Identity::fingerprint() const
{
    return hybridFingerprint(classical_.publicDer(), pq_.publicDer());
}

std::string hybridFingerprint(const Bytes& classicalPublicDer, const Bytes& pqPublicDer)
{
    Bytes joined = classicalPublicDer;
    joined.insert(joined.end(), pqPublicDer.begin(), pqPublicDer.end());
    return toBase32(keyDigest(joined));
}

}  // namespace bazarish
