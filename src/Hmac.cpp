// Bazarish project (c) 2026
#include "bazarish/Hmac.hpp"

#include "bazarish/Bytes.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include <cstddef>
#include <memory>
#include <stdexcept>

namespace bazarish::service {

namespace {

SecretBytes hmacOf(const ByteView key, const ByteView data)
{
    const std::unique_ptr<EVP_MAC, decltype(&EVP_MAC_free)> mac(
        EVP_MAC_fetch(nullptr, "HMAC", nullptr), &EVP_MAC_free);
    if (mac == nullptr) {
        throw std::runtime_error("HMAC: EVP_MAC_fetch failed");
    }
    const std::unique_ptr<EVP_MAC_CTX, decltype(&EVP_MAC_CTX_free)> ctx(
        EVP_MAC_CTX_new(mac.get()), &EVP_MAC_CTX_free);
    if (ctx == nullptr) {
        throw std::runtime_error("HMAC: EVP_MAC_CTX_new failed");
    }
    char digest[] = "SHA256";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string("digest", digest, 0),
        OSSL_PARAM_construct_end(),
    };
    SecretBytes out(EVP_MAX_MD_SIZE);
    std::size_t outLen = 0;
    const bool ok
        = EVP_MAC_init(ctx.get(), key.data(), key.size(), params)
            == 1
        && EVP_MAC_update(ctx.get(), data.data(), data.size()) == 1
        && EVP_MAC_final(ctx.get(), out.data(), &outLen, out.size()) == 1;
    if (!ok) {
        throw std::runtime_error("HMAC computation failed");
    }
    out.resize(outLen);
    return out;
}

std::string hmacHex(const ByteView key, const std::string& data)
{
    return toHex(hmacOf(key, viewOf(data)).bytes());
}

}  // namespace

std::string hmacSha256Hex(const std::string& key, const std::string& data)
{
    return hmacHex(viewOf(key), data);
}

std::string hmacSha256Hex(const SecretBytes& key, const std::string& data)
{
    return hmacHex(key.bytes(), data);
}

SecretBytes hmacSha256(const SecretBytes& key, const ByteView data)
{
    return hmacOf(key.bytes(), data);
}

bool constantTimeEqual(const std::string& a, const std::string& b)
{
    if (a.size() != b.size()) {
        return false;
    }
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

}  // namespace bazarish::service
