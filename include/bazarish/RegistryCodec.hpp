// Bazarish project (c) 2026
#pragma once

#include "bazarish/Bytes.hpp"
#include "bazarish/RegistryKeys.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <initializer_list>
#include <string>

namespace bazarish::registry {

inline constexpr std::uint64_t kFormatVersion = 1;
inline constexpr std::size_t kEd25519SignatureBytes = 64;
inline constexpr std::size_t kMlDsa65SignatureBytes = 3309;
inline constexpr std::size_t kDigestBytes = 32;

const nlohmann::json& requireMap(const nlohmann::json& value, std::initializer_list<const char*> required,
    std::initializer_list<const char*> optional = {});
Bytes binaryOf(const nlohmann::json& map, const char* key);
Bytes binaryOf(const nlohmann::json& map, const char* key, std::size_t exactBytes);
std::uint64_t numberOf(const nlohmann::json& map, const char* key);
std::string textOf(const nlohmann::json& map, const char* key);
nlohmann::json binary(const Bytes& bytes);
void requireVersion(const nlohmann::json& map);

HybridSignature readSignature(const nlohmann::json& map, const char* key);

}  // namespace bazarish::registry
