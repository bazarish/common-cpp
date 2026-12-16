// Bazarish project (c) 2026
#pragma once

#include "bazarish/Bytes.hpp"
#include "bazarish/Crypto.hpp"

#include <optional>
#include <string>

namespace bazarish {

struct DeliveryEnvelope {
    std::string deliveryClass;
    std::string mailbox;
    std::string deliveryId;
    // A content delivery carries the mailbox's pass; a contact request carries none.
    std::optional<Bytes> pass;
    // keyDigest of the payload the envelope travels with.
    Bytes payloadDigest;
    // The answer to this delivery is a MAC under this key.
    Bytes answerKey;
};

inline constexpr std::size_t kDeliveryAnswerKeyBytes = 32;

Bytes sealDeliveryEnvelope(const DeliveryEnvelope& envelope, const Key& recipientSealingKey);
// Throws when it does not open or names a field wrongly.
DeliveryEnvelope openDeliveryEnvelope(const Bytes& sealed, const Key& sealingKey);

}  // namespace bazarish
