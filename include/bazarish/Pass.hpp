// Bazarish project (c) 2026
#pragma once

#include "bazarish/Bytes.hpp"

#include <string>

namespace bazarish {

inline constexpr std::size_t kDeliveryPassSize = 32;
inline constexpr std::size_t kDeliverySecretSize = 32;

Bytes deliveryPass(const Bytes& deliverySecret, const std::string& peerFingerprint);

Bytes deliveryPassHandle(const Bytes& pass);

// TEMP until 2026-12-25: the SHA-256 handle a server from before keyDigest looks a pass up by.
Bytes legacyDeliveryPassHandle(const Bytes& pass);

}  // namespace bazarish
