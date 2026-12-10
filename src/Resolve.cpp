// Bazarish project (c) 2026
#include "bazarish/Resolve.hpp"

#include "bazarish/Address.hpp"
#include "bazarish/Certificates.hpp"
#include "bazarish/Hybrid.hpp"
#include "bazarish/I2pAddress.hpp"
#include "bazarish/KeyedSeal.hpp"

#include <stdexcept>

namespace {

void requireVersion(const nlohmann::json& body, const char* what)
{
    if (body.at("v").get<int>() != 1) {
        throw std::invalid_argument(std::string("unsupported ") + what + " version");
    }
}

}  // namespace

namespace bazarish {

nlohmann::json descriptorToJson(const Descriptor& descriptor)
{
    return {
        {"fp", descriptor.fingerprint},
        {"dest", descriptor.dest},
        {"key", descriptor.cardKey.empty() ? std::string() : linkKeyText(descriptor.cardKey)},
    };
}

Descriptor descriptorFromJson(const nlohmann::json& body)
{
    Descriptor descriptor;
    descriptor.fingerprint = body.at("fp").get<std::string>();
    descriptor.dest = body.at("dest").get<std::string>();
    const std::string key = body.at("key").get<std::string>();
    if (descriptor.fingerprint.empty() && descriptor.dest.empty() && key.empty()) {
        return descriptor;
    }
    if (!isFingerprint(descriptor.fingerprint)) {
        throw std::invalid_argument("descriptor: that is not a fingerprint");
    }
    validateB32I2pHost(descriptor.dest);
    descriptor.cardKey = linkKeyFromText(key);
    return descriptor;
}

nlohmann::json toJson(const CardFetchQuery& query)
{
    return {
        {"v", 1},
        {"fp", query.fingerprint},
    };
}

CardFetchQuery cardFetchQueryFromJson(const nlohmann::json& body)
{
    requireVersion(body, "card-fetch query");
    CardFetchQuery query;
    query.fingerprint = body.at("fp").get<std::string>();
    return query;
}

}  // namespace bazarish
