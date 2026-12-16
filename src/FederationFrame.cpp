// Bazarish project (c) 2026
#include <bazarish/FederationFrame.hpp>
#include <bazarish/Hmac.hpp>
#include <bazarish/JsonRead.hpp>
#include <bazarish/SecretBytes.hpp>

#include <openssl/crypto.h>

#include <nlohmann/json.hpp>

namespace bazarish {

namespace {
constexpr char kDeliveryAnswerLabel[] = "bazarish delivery answer v1\n";
}  // namespace

std::string buildFederationDeliverHeader(const Bytes& sealed, const std::size_t payloadLen)
{
    const nlohmann::json header = {
        {"op", "deliver"},
        {"sealed", toBase64(sealed)},
        {"len", payloadLen},
    };
    return header.dump();
}

FederationDeliverResult parseFederationDeliverReply(const std::string& line)
{
    const nlohmann::json reply = parseJson(line);
    FederationDeliverResult result;
    result.delivered = reply.at("delivered").get<bool>();
    if (reply.contains("errorCode")) {
        result.errorCode = reply.at("errorCode").get<std::string>();
    }
    if (reply.contains("errorMessage")) {
        result.errorMessage = reply.at("errorMessage").get<std::string>();
    }
    if (reply.contains("deliveryId")) {
        result.deliveryId = reply.at("deliveryId").get<std::string>();
    }
    if (reply.contains("mac")) {
        result.mac = reply.at("mac").get<std::string>();
    }
    return result;
}

std::string buildFederationFetchHeader(const std::string& op, const Bytes& sealed)
{
    const nlohmann::json header = {{"op", op}, {"sealed", toBase64(sealed)}};
    return header.dump();
}

FederationFetchResult parseFederationFetchReply(const std::string& line)
{
    const nlohmann::json reply = parseJson(line);
    FederationFetchResult result;
    result.ok = reply.at("ok").get<bool>();
    if (reply.contains("sealed")) {
        result.sealed = fromBase64(reply.at("sealed").get<std::string>());
    }
    if (reply.contains("errorCode")) {
        result.errorCode = reply.at("errorCode").get<std::string>();
    }
    if (reply.contains("errorMessage")) {
        result.errorMessage = reply.at("errorMessage").get<std::string>();
    }
    return result;
}

std::string deliveryAnswerMac(const Bytes& answerKey, const std::string& deliveryId, const bool delivered,
    const std::string& errorCode)
{
    return service::hmacSha256Hex(SecretBytes(answerKey),
        std::string(kDeliveryAnswerLabel) + deliveryId + "\n" + (delivered ? "1" : "0") + "\n" + errorCode + "\n");
}

bool deliveryAnswerHolds(const Bytes& answerKey, const FederationDeliverResult& reply)
{
    const std::string expected = deliveryAnswerMac(answerKey, reply.deliveryId, reply.delivered, reply.errorCode);
    return reply.mac.size() == expected.size()
        && CRYPTO_memcmp(reply.mac.data(), expected.data(), expected.size()) == 0;
}

}  // namespace bazarish
