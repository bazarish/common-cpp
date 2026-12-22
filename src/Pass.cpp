// Bazarish project (c) 2026
#include "bazarish/Pass.hpp"

#include "bazarish/Crypto.hpp"
#include "bazarish/Hmac.hpp"
#include "bazarish/SecretBytes.hpp"

#include <stdexcept>

namespace bazarish {

namespace {

constexpr char kPassLabel[] = "bazarish delivery pass v1";

}  // namespace

Bytes deliveryPass(const Bytes& deliverySecret, const std::string& peerFingerprint)
{
    if (deliverySecret.size() != kDeliverySecretSize) {
        throw std::invalid_argument("delivery secret has wrong size");
    }
    if (peerFingerprint.empty()) {
        throw std::invalid_argument("a delivery pass needs a correspondent");
    }
    Bytes message(kPassLabel, kPassLabel + sizeof(kPassLabel) - 1);
    message.insert(message.end(), peerFingerprint.begin(), peerFingerprint.end());
    const SecretBytes pass = service::hmacSha256(SecretBytes(deliverySecret), message);
    return Bytes(pass.bytes().begin(), pass.bytes().end());
}

Bytes deliveryPassHandle(const Bytes& pass)
{
    if (pass.size() != kDeliveryPassSize) {
        throw std::invalid_argument("delivery pass has wrong size");
    }
    return keyDigest(pass);
}

}  // namespace bazarish
