// Bazarish project (c) 2026
#include "bazarish/RegistryCodec.hpp"

#include <algorithm>
#include <stdexcept>

namespace bazarish::registry {

const nlohmann::json& requireMap(const nlohmann::json& value, const std::initializer_list<const char*> required,
    const std::initializer_list<const char*> optional)
{
    if (!value.is_object()) {
        throw std::invalid_argument("registry: a map was expected");
    }
    for (const char* const key : required) {
        if (!value.contains(key)) {
            throw std::invalid_argument(std::string("registry: missing ") + key);
        }
    }
    for (const auto& [key, item] : value.items()) {
        const auto named = [&key](const char* const candidate) { return key == candidate; };
        if (std::none_of(required.begin(), required.end(), named)
            && std::none_of(optional.begin(), optional.end(), named)) {
            throw std::invalid_argument("registry: unknown field " + key);
        }
    }
    return value;
}

Bytes binaryOf(const nlohmann::json& map, const char* const key)
{
    const nlohmann::json& value = map.at(key);
    if (!value.is_binary()) {
        throw std::invalid_argument(std::string("registry: ") + key + " is not a byte string");
    }
    return Bytes(value.get_binary().begin(), value.get_binary().end());
}

Bytes binaryOf(const nlohmann::json& map, const char* const key, const std::size_t exactBytes)
{
    Bytes out = binaryOf(map, key);
    if (out.size() != exactBytes) {
        throw std::invalid_argument(std::string("registry: ") + key + " has the wrong size");
    }
    return out;
}

std::uint64_t numberOf(const nlohmann::json& map, const char* const key)
{
    const nlohmann::json& value = map.at(key);
    if (!value.is_number_unsigned()) {
        throw std::invalid_argument(std::string("registry: ") + key + " is not an unsigned number");
    }
    return value.get<std::uint64_t>();
}

std::string textOf(const nlohmann::json& map, const char* const key)
{
    const nlohmann::json& value = map.at(key);
    if (!value.is_string()) {
        throw std::invalid_argument(std::string("registry: ") + key + " is not text");
    }
    return value.get<std::string>();
}

nlohmann::json binary(const Bytes& bytes)
{
    return nlohmann::json::binary(bytes);
}

void requireVersion(const nlohmann::json& map)
{
    if (numberOf(map, "v") != kFormatVersion) {
        throw std::invalid_argument("registry: unknown format version");
    }
}

HybridSignature readSignature(const nlohmann::json& map, const char* const key)
{
    const nlohmann::json& value = requireMap(map.at(key), {"c", "q"});
    return HybridSignature{
        binaryOf(value, "c", kEd25519SignatureBytes), binaryOf(value, "q", kMlDsa65SignatureBytes)};
}

}  // namespace bazarish::registry
