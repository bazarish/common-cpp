// Bazarish project (c) 2026
#pragma once

#include "bazarish/Bytes.hpp"
#include "bazarish/SecretBytes.hpp"

#include <string>

namespace bazarish::service {

// Lowercase hex.
std::string hmacSha256Hex(const std::string& key, const std::string& data);
std::string hmacSha256Hex(const SecretBytes& key, const std::string& data);
SecretBytes hmacSha256(const SecretBytes& key, ByteView data);

bool constantTimeEqual(const std::string& a, const std::string& b);

}  // namespace bazarish::service
