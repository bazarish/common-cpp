// Bazarish project (c) 2026
#pragma once

#include "bazarish/Crypto.hpp"

#include <nlohmann/json.hpp>

#include <optional>
#include <string>

namespace bazarish::registry {

// Every sealed message is padded to the smallest of these that holds it.
inline constexpr std::size_t kChannelBuckets[] = {4 * 1024, 16 * 1024, 128 * 1024};
inline constexpr std::size_t kOpIdBytes = 32;

Bytes padMessage(const Bytes& message);
Bytes unpadMessage(const Bytes& padded);

struct ChannelRequest {
    std::string op;
    nlohmann::json body;
    Bytes replyKey;
};

Bytes encodeChannelRequest(const ChannelRequest& request);
ChannelRequest decodeChannelRequest(const Bytes& bytes);

struct ChannelAnswer {
    std::optional<nlohmann::json> ok;
    std::string error;
    std::string message;
    nlohmann::json detail;
};

Bytes encodeChannelAnswer(const ChannelAnswer& answer);
ChannelAnswer decodeChannelAnswer(const Bytes& bytes);

// The op's body hash: what an opId is bound to.
Bytes opHash(const std::string& op, const nlohmann::json& body);

}  // namespace bazarish::registry
