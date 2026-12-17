// Bazarish project (c) 2026
#include "bazarish/Portal.hpp"
#include "bazarish/JsonRead.hpp"

#include <bazarish/Auth.hpp>
#include <bazarish/Bytes.hpp>
#include <bazarish/I2pAddress.hpp>
#include <bazarish/KeyedSeal.hpp>
#include <bazarish/Links.hpp>
#include <bazarish/PlainText.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <stdexcept>
#include <string_view>

namespace bazarish::service {

namespace {

std::string challengeNonceOf(const std::string& challenge)
{
    return parseJson(decodeLoginChallenge(challenge)).at("nonce").get<std::string>();
}

void requireField(const std::string& value, const std::size_t limit, const std::string& what)
{
    if (value.empty()) {
        throw std::runtime_error("the consumer's " + what + " is missing");
    }
    if (value.size() > limit) {
        throw std::runtime_error("the consumer's " + what + " is too long");
    }
    std::string_view left = value;
    while (!left.empty()) {
        const std::optional<Utf8CodePoint> codePoint = nextUtf8CodePoint(left);
        if (!codePoint) {
            throw std::runtime_error("the consumer's " + what + " is not UTF-8");
        }
        if (isForbiddenCodePoint(codePoint->value)) {
            throw std::runtime_error("the consumer's " + what + " carries control characters");
        }
        left.remove_prefix(codePoint->length);
    }
}

// RFC 3986: unreserved, sub-delims, ':', '@', '/', '?' and the percent sign.
constexpr char kCallbackPathMarks[] = "-._~!$&'()*+,;=:@/?%";

LoginCallback parseI2pPlace(const std::string& address, const std::string& what)
{
    if (address.size() > kLoginCallbackMax) {
        throw std::runtime_error("the " + what + " is too long");
    }
    if (!address.starts_with(kLoginCallbackScheme)) {
        throw std::runtime_error("the " + what + " is not an http address");
    }
    const std::string rest = address.substr(std::string(kLoginCallbackScheme).size());
    const std::size_t slash = rest.find('/');
    if (slash == std::string::npos) {
        throw std::runtime_error("the " + what + " has no path");
    }
    LoginCallback parsed{rest.substr(0, slash), rest.substr(slash)};
    if (!isB32I2pHost(parsed.host)) {
        throw std::runtime_error("the " + what + " is not a .b32.i2p address");
    }
    for (const char c : parsed.path) {
        const bool allowed = std::isalnum(static_cast<unsigned char>(c))
            || std::string_view(kCallbackPathMarks).find(c) != std::string_view::npos;
        if (!allowed) {
            throw std::runtime_error("the " + what + "'s path carries characters it may not");
        }
    }
    return parsed;
}

}  // namespace

std::string encodeLoginChallenge(const std::string& envelope)
{
    return schemeLink(std::string(kSignKind) + kLoginChallengeField
        + toBase64Url(Bytes(envelope.begin(), envelope.end())));
}

std::string decodeLoginChallenge(const std::string& challenge)
{
    const std::string query = linkQuery(splitLoginKey(challenge).link, kSignKind);
    if (!query.starts_with(kLoginChallengeField)) {
        throw std::runtime_error("it is not a sign link");
    }
    const std::string encoded = query.substr(std::string_view(kLoginChallengeField).size());
    const bool base64Url = !encoded.empty()
        && std::all_of(encoded.begin(), encoded.end(), [](const char c) {
               return std::isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '_';
           });
    if (!base64Url) {
        throw std::runtime_error("the link carries something other than one challenge");
    }
    const Bytes raw = fromBase64Url(encoded);
    return std::string(raw.begin(), raw.end());
}

LoginCallback parseLoginCallback(const std::string& callback)
{
    return parseI2pPlace(callback, "callback");
}

void requireUsableConsumer(const LoginConsumer& consumer)
{
    requireField(consumer.name, kConsumerNameMax, "name");
    if (consumer.place.empty()) {
        throw std::runtime_error("the consumer names no place");
    }
    if (consumer.place.size() > kConsumerPlacesMax) {
        throw std::runtime_error("the consumer names more than "
            + std::to_string(kConsumerPlacesMax) + " places");
    }
    for (const std::string& place : consumer.place) {
        requireField(place, kConsumerPlaceMax, "place");
    }
    requireField(consumer.role, kConsumerRoleMax, "role");
}

std::string canonicalConsumer(const LoginConsumer& consumer)
{
    requireUsableConsumer(consumer);
    const nlohmann::json object = {
        {"name", consumer.name},
        {"place", consumer.place},
        {"role", consumer.role},
    };
    return object.dump();
}

LoginConsumer readLoginConsumer(const std::string& challenge)
{
    LoginConsumer consumer;
    try {
        const nlohmann::json envelope = parseJson(decodeLoginChallenge(challenge));
        if (!envelope.contains("v") || !envelope.at("v").is_number_integer()
            || envelope.at("v").get<std::int64_t>() != kLoginChallengeVersion) {
            throw std::runtime_error("it is of a version this client does not know");
        }
        if (!envelope.contains("consumer")) {
            throw std::runtime_error("it does not say who consumes the signature");
        }
        const nlohmann::json& object = envelope.at("consumer");
        consumer.name = object.value("name", std::string());
        consumer.place = object.value("place", std::vector<std::string>());
        consumer.role = object.value("role", std::string());
    } catch (const std::exception& error) {
        throw std::runtime_error(
            std::string("this is not a Bazarish login challenge: ") + error.what());
    }
    requireUsableConsumer(consumer);
    return consumer;
}

std::optional<LoginCallback> readLoginCallback(const std::string& challenge)
{
    const nlohmann::json envelope = parseJson(decodeLoginChallenge(challenge));
    if (!envelope.contains("callback")) {
        return std::nullopt;
    }
    if (!envelope.at("callback").is_string()) {
        throw std::runtime_error("this login challenge's callback is not text");
    }
    return parseLoginCallback(envelope.at("callback").get<std::string>());
}

std::optional<LoginCallback> readLoginChallengeLink(const std::string& link)
{
    const std::string query = linkQuery(splitLoginKey(link).link, kSignKind);
    if (!query.starts_with(kLoginLinkField)) {
        return std::nullopt;
    }
    return parseI2pPlace(
        kLoginCallbackScheme + query.substr(std::string_view(kLoginLinkField).size()), "link");
}

void requireChallengeReturnsTo(const std::string& challenge, const std::string& host)
{
    const std::optional<LoginCallback> callback = readLoginCallback(challenge);
    if (!callback || callback->host != host) {
        throw std::runtime_error("the challenge does not send its signature back to " + host);
    }
}

std::int64_t loginChallengeExpiresAt(const std::string& challenge)
{
    const nlohmann::json envelope = parseJson(decodeLoginChallenge(challenge));
    if (!envelope.contains("ts") || !envelope.at("ts").is_number_integer()) {
        throw std::runtime_error("this login challenge does not say when it was made");
    }
    return envelope.at("ts").get<std::int64_t>() + kLoginWindowSeconds;
}

std::string signLoginBlob(
    const Identity& identity, const std::int64_t timestamp, const std::string& challenge)
{
    const std::string issued = canonicalLink(splitLoginKey(challenge).link);
    const auth::Headers headers = auth::signRequest(
        identity, timestamp, kLoginMethod, kLoginPath, Bytes(issued.begin(), issued.end()));
    const nlohmann::json blob = {
        {"k", headers.at(auth::kHeaderKeys)},
        {"t", headers.at(auth::kHeaderTimestamp)},
        {"n", headers.at(auth::kHeaderNonce)},
        {"c", headers.at(auth::kHeaderSignatureClassical)},
        {"p", headers.at(auth::kHeaderSignaturePq)},
        {"c2", headers.at(auth::kHeaderSignatureClassicalNext)},
        {"p2", headers.at(auth::kHeaderSignaturePqNext)},
    };
    const std::string text = blob.dump();
    return toBase64(Bytes(text.begin(), text.end()));
}

std::string verifyLoginBlob(
    const std::string& blob, const std::int64_t now, const std::string& challenge)
{
    const char* const kNotASignature
        = "this is not a signature: the field wants what your client's Signature window copied";
    if (!linkTail(blob).empty()) {
        throw std::runtime_error(
            "this is the challenge, not the signature: paste what your client copied");
    }
    nlohmann::json parsed;
    try {
        const Bytes raw = fromBase64(blob);
        parsed = parseJson(raw);
    } catch (const std::exception&) {
        throw std::runtime_error(kNotASignature);
    }
    auth::Headers headers;
    try {
        headers[auth::kHeaderKeys] = parsed.at("k").get<std::string>();
        headers[auth::kHeaderTimestamp] = parsed.at("t").get<std::string>();
        headers[auth::kHeaderNonce] = parsed.at("n").get<std::string>();
        headers[auth::kHeaderSignatureClassical] = parsed.at("c").get<std::string>();
        headers[auth::kHeaderSignaturePq] = parsed.at("p").get<std::string>();
        if (parsed.contains("c2") || parsed.contains("p2")) {
            headers[auth::kHeaderSignatureClassicalNext] = parsed.at("c2").get<std::string>();
            headers[auth::kHeaderSignaturePqNext] = parsed.at("p2").get<std::string>();
        }
    } catch (const nlohmann::json::exception&) {
        throw std::runtime_error(kNotASignature);
    }
    const std::string issued = canonicalLink(splitLoginKey(challenge).link);
    return auth::verifyRequest(
        headers, now, kLoginMethod, kLoginPath, Bytes(issued.begin(), issued.end()));
}

KeyedLoginLink splitLoginKey(const std::string& link)
{
    const std::size_t at = link.rfind(kLoginKeyField);
    if (at == std::string::npos) {
        return KeyedLoginLink{link, std::nullopt};
    }
    return KeyedLoginLink{link.substr(0, at),
        linkKeyFromText(link.substr(at + std::string_view(kLoginKeyField).size()))};
}

std::string withLoginKey(const std::string& link, const Bytes& key)
{
    return link + kLoginKeyField + linkKeyText(key);
}

Bytes sealLoginChallenge(const Bytes& key, const std::string& challenge)
{
    return KeyedSeal(key, kLoginChallengeLabel).seal(Bytes(challenge.begin(), challenge.end()));
}

std::string openLoginChallenge(const Bytes& key, const Bytes& sealed)
{
    const std::optional<SecretBytes> opened = KeyedSeal(key, kLoginChallengeLabel).open(sealed);
    if (!opened.has_value()) {
        throw std::runtime_error("the challenge came sealed under another key than the link's");
    }
    return std::string(opened->bytes().begin(), opened->bytes().end());
}

std::string sealLoginAnswer(const Bytes& key, const LoginAnswer& answer)
{
    const std::string plain
        = nlohmann::json{{"challenge", answer.challenge}, {"blob", answer.blob}}.dump();
    const Bytes sealed = KeyedSeal(key, kLoginAnswerLabel).seal(Bytes(plain.begin(), plain.end()));
    return nlohmann::json{{"nonce", challengeNonceOf(answer.challenge)}, {"sealed", toBase64(sealed)}}
        .dump();
}

std::string loginAnswerNonce(const std::string& body)
{
    return parseJson(body).at("nonce").get<std::string>();
}

std::optional<LoginAnswer> openLoginAnswer(const Bytes& key, const std::string& body)
{
    const nlohmann::json outer = parseJson(body);
    const std::optional<SecretBytes> opened = KeyedSeal(key, kLoginAnswerLabel)
                                            .open(fromBase64(outer.at("sealed").get<std::string>()));
    if (!opened.has_value()) {
        return std::nullopt;
    }
    const nlohmann::json inner = parseJson(opened->bytes());
    LoginAnswer answer{
        inner.at("challenge").get<std::string>(), inner.at("blob").get<std::string>()};
    if (challengeNonceOf(answer.challenge) != outer.at("nonce").get<std::string>()) {
        return std::nullopt;
    }
    return answer;
}

std::string loginReceipt(const Bytes& key, const std::string& answerBody)
{
    const std::string nonce = loginAnswerNonce(answerBody);
    const Bytes sealed = KeyedSeal(key, kLoginReceiptLabel).seal(Bytes(nonce.begin(), nonce.end()));
    return nlohmann::json{{"receipt", toBase64(sealed)}}.dump();
}

bool loginReceiptHolds(const Bytes& key, const std::string& nonce, const std::string& receiptBody)
{
    const nlohmann::json outer = nlohmann::json::parse(receiptBody, nullptr, false);
    if (outer.is_discarded() || !outer.is_object() || !outer.contains("receipt")
        || !outer.at("receipt").is_string()) {
        return false;
    }
    const std::optional<SecretBytes> opened
        = KeyedSeal(key, kLoginReceiptLabel).open(fromBase64(outer.at("receipt").get<std::string>()));
    return opened.has_value() && std::string(opened->bytes().begin(), opened->bytes().end()) == nonce;
}

}  // namespace bazarish::service
