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
// Greedy splits into kDenominationsUsd: the dearest purchase with its change is 12 tokens, 55 000 USD is 64.
inline constexpr std::size_t kMaxTokensPerOp = 64;
inline constexpr char kReceiptDomain[] = "bazarish registry receipt v1";
inline constexpr char kDepositDomain[] = "bazarish registry deposit v1";
inline constexpr char kCreditDomain[] = "bazarish registry credit v1";

inline constexpr std::size_t kDepositIdBytes = 16;
inline constexpr std::size_t kChannelKidBytes = 16;
inline constexpr std::size_t kClaimSecretBytes = 32;
inline constexpr std::size_t kSerialBytes = 32;
inline constexpr std::uint32_t kDepositPuzzleBits = 10;
inline constexpr std::uint64_t kMicroUsdPerUsd = 1'000'000;
inline constexpr std::uint64_t kPiconeroPerXmr = 1'000'000'000'000;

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

// A sealed op names its channel key: a master that rotated it still opens older seals.
Bytes channelKid(const Bytes& channelPublicDer);

}  // namespace bazarish::registry
