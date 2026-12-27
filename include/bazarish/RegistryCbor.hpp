// Bazarish project (c) 2026
#pragma once

#include "bazarish/Bytes.hpp"
#include "bazarish/JsonRead.hpp"

#include <nlohmann/json.hpp>

#include <cstddef>

namespace bazarish::registry {

// RFC 8949 4.2.1 deterministic encoding; refuses floats and tagged byte strings.
Bytes canonicalCbor(const nlohmann::json& value);

// Refuses any input that canonicalCbor would not have written byte for byte.
nlohmann::json parseCanonicalCbor(const Bytes& bytes, std::size_t maxValues = kMaxCborValues);

}  // namespace bazarish::registry
