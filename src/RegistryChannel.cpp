// Bazarish project (c) 2026
#include "bazarish/RegistryChannel.hpp"
#include "bazarish/RegistryCodec.hpp"

#include "bazarish/RegistryCbor.hpp"

#include <stdexcept>

namespace bazarish::registry {

namespace {

constexpr std::size_t kLengthBytes = 4;
constexpr unsigned kByteBits = 8;

}  // namespace

Bytes padMessage(const Bytes& message)
{
    const std::size_t needed = kLengthBytes + message.size();
    for (const std::size_t bucket : kChannelBuckets) {
        if (needed <= bucket) {
            Bytes padded(bucket, 0);
            for (std::size_t i = 0; i < kLengthBytes; ++i) {
                padded[i] = static_cast<std::uint8_t>(message.size() >> (kByteBits * (kLengthBytes - 1 - i)));
            }
            std::copy(message.begin(), message.end(), padded.begin() + kLengthBytes);
            return padded;
        }
    }
    throw std::invalid_argument("registry: a message too large for the channel");
}

Bytes unpadMessage(const Bytes& padded)
{
    bool bucketSize = false;
    for (const std::size_t bucket : kChannelBuckets) {
        bucketSize = bucketSize || padded.size() == bucket;
    }
    if (!bucketSize) {
        throw std::invalid_argument("registry: a channel message is one of the bucket sizes");
    }
    std::size_t length = 0;
    for (std::size_t i = 0; i < kLengthBytes; ++i) {
        length = (length << kByteBits) | padded[i];
    }
    if (length > padded.size() - kLengthBytes) {
        throw std::invalid_argument("registry: a channel message longer than its bucket");
    }
    for (std::size_t i = kLengthBytes + length; i < padded.size(); ++i) {
        if (padded[i] != 0) {
            throw std::invalid_argument("registry: a channel message's padding is zeros");
        }
    }
    return Bytes(padded.begin() + kLengthBytes, padded.begin() + kLengthBytes + length);
}

Bytes encodeChannelRequest(const ChannelRequest& request)
{
    return canonicalCbor(
        {{"v", kFormatVersion}, {"op", request.op}, {"body", request.body}, {"replyKey", binary(request.replyKey)}});
}

ChannelRequest decodeChannelRequest(const Bytes& bytes)
{
    const nlohmann::json value = parseCanonicalCbor(bytes);
    const nlohmann::json& map = requireMap(value, {"v", "op", "body", "replyKey"});
    requireVersion(map);
    if (!map.at("body").is_object()) {
        throw std::invalid_argument("registry: an op's body is a map");
    }
    return ChannelRequest{textOf(map, "op"), map.at("body"), binaryOf(map, "replyKey")};
}

Bytes encodeChannelAnswer(const ChannelAnswer& answer)
{
    if (answer.ok.has_value()) {
        return canonicalCbor({{"v", kFormatVersion}, {"ok", *answer.ok}});
    }
    nlohmann::json body = {{"v", kFormatVersion}, {"error", answer.error}, {"message", answer.message}};
    if (!answer.detail.is_null()) {
        body["detail"] = answer.detail;
    }
    return canonicalCbor(body);
}

ChannelAnswer decodeChannelAnswer(const Bytes& bytes)
{
    const nlohmann::json value = parseCanonicalCbor(bytes);
    ChannelAnswer answer;
    if (value.is_object() && value.contains("ok")) {
        const nlohmann::json& map = requireMap(value, {"v", "ok"});
        requireVersion(map);
        answer.ok = map.at("ok");
        return answer;
    }
    const nlohmann::json& map = requireMap(value, {"v", "error", "message"}, {"detail"});
    requireVersion(map);
    answer.error = textOf(map, "error");
    answer.message = textOf(map, "message");
    if (map.contains("detail")) {
        answer.detail = map.at("detail");
    }
    return answer;
}

Bytes opHash(const std::string& op, const nlohmann::json& body)
{
    return keyDigest(canonicalCbor({{"op", op}, {"body", body}}));
}

Bytes channelKid(const Bytes& channelPublicDer)
{
    const Bytes digest = keyDigest(channelPublicDer);
    return Bytes(digest.begin(), digest.begin() + kChannelKidBytes);
}

}  // namespace bazarish::registry
