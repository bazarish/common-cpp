// Bazarish project (c) 2026
#pragma once

#include "bazarish/Bytes.hpp"
#include "bazarish/Descriptor.hpp"

#include <nlohmann/json.hpp>

#include <string>

namespace bazarish {

struct CardFetchQuery {
    std::string fingerprint;
};

nlohmann::json toJson(const CardFetchQuery& query);
CardFetchQuery cardFetchQueryFromJson(const nlohmann::json& body);

nlohmann::json descriptorToJson(const Descriptor& descriptor);
Descriptor descriptorFromJson(const nlohmann::json& body);

}  // namespace bazarish
