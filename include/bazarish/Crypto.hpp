// Bazarish project (c) 2026
#pragma once

#include "bazarish/Bytes.hpp"
#include "bazarish/SecretBytes.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>

typedef struct evp_pkey_st EVP_PKEY;
typedef struct evp_md_ctx_st EVP_MD_CTX;

namespace bazarish {

inline constexpr const char* kClassicalSigningAlgorithm = "ED25519";
inline constexpr const char* kClassicalSealingAlgorithm = "X25519";
inline constexpr const char* kPqSigningAlgorithm = "ML-DSA-65";
inline constexpr const char* kPqKemAlgorithm = "ML-KEM-768";

inline constexpr std::size_t kFingerprintBytes = 32;
// Base32 of kFingerprintBytes, no padding.
inline constexpr std::size_t kFingerprintTextLength = 52;

struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* key) const;
};
using KeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;

class Key {
public:
    static Key generateSigning();
    static Key generateSigningPq();
    static Key generateSealing();
    static Key generateX25519();
    static Key fromRawX25519Private(const Bytes& rawPrivate);
    static Key fromRawEd25519Private(const SecretBytes& rawPrivate);
    // FIPS 204 ML-DSA.KeyGen from the 32-byte seed xi.
    static Key fromMlDsa65Seed(const SecretBytes& seed);

    static Key fromPrivatePem(const std::string& pem);
    static Key fromPrivatePem(const SecretBytes& pem);
    static Key fromPublicDer(const Bytes& spkiDer);

    std::string privatePem() const;
    // The PEM in a buffer that is wiped, written through OpenSSL's secure-memory BIO.
    SecretBytes privatePemSecret() const;
    Bytes publicDer() const;
    std::string fingerprint() const;
    bool hasPrivate() const;
    bool isA(const char* algorithmName) const;
    bool hasKem() const;
    const Key& kem() const;
    Bytes rawPublic() const;
    Bytes rawPrivate() const;

    EVP_PKEY* raw() const;

private:
    friend class Identity;

    explicit Key(KeyPtr key, bool hasPrivate);
    static Key fromPemBuffer(ByteView pem);
    Key(KeyPtr classical, KeyPtr kem, bool hasPrivate);

    KeyPtr key_;
    std::shared_ptr<Key> kem_;
    bool hasPrivate_;
};

Bytes sign(const Key& key, const Bytes& data);
bool verify(const Key& key, const Bytes& data, const Bytes& signature);

Bytes sha256(const Bytes& data);
// SHA-256(data) XOR SHA3-256(data) (FIPS 180-4, FIPS 202): what names a key.
Bytes keyDigest(const Bytes& data);
inline constexpr std::size_t kKeyDigestBytes = 32;

inline constexpr std::size_t kAeadKeyBytes = 32;
inline constexpr std::size_t kAeadNonceBytes = 12;
inline constexpr std::size_t kAeadTagBytes = 16;
Bytes aeadSeal(const Bytes& key, const Bytes& nonce, const Bytes& plaintext);
std::optional<SecretBytes> aeadOpen(const Bytes& key, const Bytes& nonce, const Bytes& sealed);
Bytes aeadSeal(
    const Bytes& key, const Bytes& nonce, const Bytes& plaintext, const Bytes& associated);
std::optional<SecretBytes> aeadOpen(
    const Bytes& key, const Bytes& nonce, const Bytes& sealed, const Bytes& associated);
Bytes chachaSeal(const Bytes& key, const Bytes& nonce, const Bytes& plaintext);
std::optional<SecretBytes> chachaOpen(const Bytes& key, const Bytes& nonce, const Bytes& sealed);

inline constexpr std::size_t kAesCtrKeyBytes = 32;
inline constexpr std::size_t kAesBlockBytes = 16;
using AesCounter = std::array<unsigned char, kAesBlockBytes>;
// NIST SP 800-38A CTR, the 128-bit big-endian counter at start + offset / 16.
void aes256CtrAt(const SecretBytes& key, const AesCounter& start, std::uint64_t offset, ByteBuffer data);

Bytes hkdfSha256(
    const Bytes& secret, const Bytes& salt, const std::string& info, std::size_t size);

Bytes sha256File(const std::filesystem::path& path);

class Sha256 {
public:
    Sha256();
    void update(ByteView data);
    Bytes digest();

private:
    struct ContextDeleter {
        void operator()(EVP_MD_CTX* context) const;
    };
    std::unique_ptr<EVP_MD_CTX, ContextDeleter> context_;
};

class Identity {
public:
    static Identity generate();
    // Two PEM blocks: Ed25519 first, ML-DSA second.
    static Identity fromPrivatePem(const std::string& pem);
    static Identity fromPrivatePem(const SecretBytes& pem);
    Identity(Key classical, Key pq);

    const Key& classical() const;
    const Key& pq() const;
    std::string privatePem() const;
    SecretBytes privatePemSecret() const;
    std::string fingerprint() const;

private:
    static Identity fromPemBuffer(ByteView pem);

    Key classical_;
    Key pq_;
};

std::string hybridFingerprint(const Bytes& classicalPublicDer, const Bytes& pqPublicDer);

}  // namespace bazarish
