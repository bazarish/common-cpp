// Bazarish project (c) 2026
#include "bazarish/SealedPeer.hpp"

#include "bazarish/Address.hpp"
#include "bazarish/Auth.hpp"
#include "bazarish/PrivateFile.hpp"
#include "bazarish/Hybrid.hpp"
#include "bazarish/HttpResponses.hpp"
#include "bazarish/JsonRead.hpp"
#include "bazarish/Log.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <ctime>
#include <memory>
#include <string_view>
#include <utility>

namespace bazarish::peer {

namespace {

constexpr int kCardVersion = 1;
constexpr int kNoVersion = 0;
constexpr char kCardKind[] = "bazarish peer card";
constexpr std::size_t kKidBytes = 16;
constexpr std::size_t kLengthBytes = 4;
constexpr unsigned kByteBits = 8;
constexpr char kPemEnd[] = "-----END ";
constexpr char kPemDashes[] = "-----";
constexpr int kIdentityPemBlocks = 2;
constexpr std::size_t kRequestFields = 5;
constexpr std::size_t kNonceBytes = 16;
constexpr int kStatusBadRequest = 400;
constexpr int kStatusUnavailable = 503;
constexpr char kOctetStream[] = "application/octet-stream";

Bytes kidOf(const Key& key)
{
    const Bytes digest = keyDigest(key.publicDer());
    return Bytes(digest.begin(), digest.begin() + kKidBytes);
}

Bytes binaryOf(const nlohmann::json& value)
{
    const auto& held = value.get_binary();
    return Bytes(held.begin(), held.end());
}

SecretBytes secretSlice(const SecretBytes& whole, const std::size_t from, const std::size_t to)
{
    SecretBytes part(to - from);
    std::copy(whole.bytes().begin() + static_cast<std::ptrdiff_t>(from),
        whole.bytes().begin() + static_cast<std::ptrdiff_t>(to), part.data());
    return part;
}

std::size_t endOfPemBlocks(const std::string_view pem, const int blocks)
{
    std::size_t at = 0;
    for (int i = 0; i < blocks; ++i) {
        const std::size_t end = pem.find(kPemEnd, at);
        if (end == std::string_view::npos) {
            throw std::runtime_error("peer: the node key has too few PEM blocks");
        }
        const std::size_t close = pem.find(kPemDashes, end + std::char_traits<char>::length(kPemEnd));
        if (close == std::string_view::npos) {
            throw std::runtime_error("peer: a PEM block of the node key does not end");
        }
        at = close + std::char_traits<char>::length(kPemDashes);
    }
    return at;
}

std::size_t bucketFor(const std::size_t needed)
{
    const auto bucket
        = std::find_if(std::begin(kBuckets), std::end(kBuckets), [needed](std::size_t size) { return needed <= size; });
    if (bucket != std::end(kBuckets)) {
        return *bucket;
    }
    const std::size_t largest = std::end(kBuckets)[-1];
    return (needed + largest - 1) / largest * largest;
}

}  // namespace

Address parseAddress(const std::string& text)
{
    const std::size_t mark = text.find(kAddressSeparator);
    if (mark == std::string::npos || mark == 0) {
        throw std::invalid_argument("peer address is <host>#<fingerprint>: " + text);
    }
    Address address{text.substr(0, mark), text.substr(mark + 1)};
    if (!isFingerprint(address.fingerprint)) {
        throw std::invalid_argument("peer address names no fingerprint after #: " + text);
    }
    return address;
}

std::string formatAddress(const Address& address)
{
    return address.host + kAddressSeparator + address.fingerprint;
}

NodeKey makeNodeKey()
{
    return NodeKey{Identity::generate(), Key::generateSealing()};
}

NodeKey loadOrMakeNodeKey(const std::filesystem::path& file)
{
    if (std::filesystem::exists(file)) {
        return nodeKeyFromPem(SecretBytes(readFileBytes(file)));
    }
    NodeKey made = makeNodeKey();
    writePrivateFile(file, nodeKeyPem(made));
    return made;
}

SecretBytes nodeKeyPem(const NodeKey& key)
{
    SecretBytes pem = key.identity.privatePemSecret();
    pem.append(key.sealing.privatePemSecret().bytes());
    return pem;
}

NodeKey nodeKeyFromPem(const SecretBytes& pem)
{
    const std::string_view text(reinterpret_cast<const char*>(pem.bytes().data()), pem.size());
    const std::size_t split = endOfPemBlocks(text, kIdentityPemBlocks);
    NodeKey key{Identity::fromPrivatePem(secretSlice(pem, 0, split)),
        Key::fromPrivatePem(secretSlice(pem, split, pem.size()))};
    if (!hybrid::isSealingKey(key.sealing)) {
        throw std::runtime_error("peer: the node key's second half is not a sealing key");
    }
    return key;
}

Bytes issueCard(const NodeKey& key)
{
    return hybrid::signJson(
        {{"v", kCardVersion}, {"kind", kCardKind}, {"sealing", toBase64(key.sealing.publicDer())}}, key.identity);
}

std::string cardFingerprint(const Bytes& card)
{
    const std::string fingerprint = hybrid::verifyJson(card).identityFingerprint;
    (void)cardSealingKey(card, fingerprint);
    return fingerprint;
}

Key cardSealingKey(const Bytes& card, const std::string& fingerprint)
{
    const hybrid::VerifiedJson verified = hybrid::verifyJson(card);
    if (verified.identityFingerprint != fingerprint) {
        throw WrongPeer("key " + verified.identityFingerprint + " is not the pinned " + fingerprint);
    }
    if (verified.body.value("v", kNoVersion) != kCardVersion
        || verified.body.value("kind", std::string()) != kCardKind) {
        throw std::runtime_error("peer: the card is of another kind or version");
    }
    Key sealing = Key::fromPublicDer(fromBase64(verified.body.at("sealing").get<std::string>()));
    if (!hybrid::isSealingKey(sealing)) {
        throw std::runtime_error("peer: the card names no sealing key");
    }
    return sealing;
}

namespace {

SecretBytes framedUpTo(const SecretBytes& message, const Padding padding, const std::size_t limit)
{
    if (message.size() > limit) {
        throw std::invalid_argument("peer: a message larger than the channel carries");
    }
    const std::size_t needed = kLengthBytes + message.size();
    SecretBytes framed(padding == Padding::eBuckets ? bucketFor(needed) : needed);
    for (std::size_t i = 0; i < kLengthBytes; ++i) {
        framed.data()[i] = static_cast<std::uint8_t>(message.size() >> (kByteBits * (kLengthBytes - 1 - i)));
    }
    std::copy(message.bytes().begin(), message.bytes().end(), framed.data() + kLengthBytes);
    return framed;
}

}  // namespace

SecretBytes frame(const SecretBytes& message, const Padding padding)
{
    return framedUpTo(message, padding, kMaxMessageBytes);
}

SecretBytes unframe(const SecretBytes& framed)
{
    const Bytes& held = framed.bytes();
    if (held.size() < kLengthBytes) {
        throw std::invalid_argument("peer: a message shorter than its length");
    }
    std::size_t length = 0;
    for (std::size_t i = 0; i < kLengthBytes; ++i) {
        length = (length << kByteBits) | held[i];
    }
    if (length > held.size() - kLengthBytes) {
        throw std::invalid_argument("peer: a message longer than its frame");
    }
    const auto end = held.begin() + static_cast<std::ptrdiff_t>(kLengthBytes + length);
    if (std::any_of(end, held.end(), [](std::uint8_t byte) { return byte != 0; })) {
        throw std::invalid_argument("peer: padding that is not zeros");
    }
    return secretSlice(framed, kLengthBytes, kLengthBytes + length);
}

SealedRequest sealRequest(const tunnel::Request& request, const Key& nodeSealing, const Padding padding)
{
    Key reply = Key::generateSealing();
    const SecretBytes inner = tunnel::encodeRequest(request);
    const SecretJson message(nlohmann::json::array({nlohmann::json::binary(inner.bytes()),
        nlohmann::json::binary(reply.publicDer()), padding == Padding::eBuckets,
        static_cast<std::int64_t>(std::time(nullptr)), nlohmann::json::binary(randomBytes(kNonceBytes))}));
    const SecretBytes encoded(nlohmann::json::to_cbor(message.value));
    return SealedRequest{
        hybrid::seal(frame(encoded, padding).bytes(), nodeSealing, kidOf(nodeSealing)), std::move(reply)};
}

tunnel::Response openAnswer(const Bytes& frame, const Key& reply)
{
    return tunnel::decodeResponse(unframe(hybrid::unseal(frame, reply)));
}

OpenedRequest openRequest(const Bytes& frame, const Key& nodeSealing)
{
    if (hybrid::sealedKid(frame) != kidOf(nodeSealing)) {
        throw std::runtime_error("peer: a request sealed to another key");
    }
    const SecretJson held(parseCbor(unframe(hybrid::unseal(frame, nodeSealing)).bytes()));
    const nlohmann::json& message = held.value;
    if (!message.is_array() || message.size() != kRequestFields || !message[0].is_binary() || !message[1].is_binary()
        || !message[2].is_boolean() || !message[3].is_number_integer() || !message[4].is_binary()
        || message[4].get_binary().size() != kNonceBytes) {
        throw std::runtime_error("peer: a request of another shape");
    }
    Key reply = Key::fromPublicDer(binaryOf(message[1]));
    if (!hybrid::isSealingKey(reply)) {
        throw std::runtime_error("peer: a request whose reply key is not a sealing key");
    }
    return OpenedRequest{tunnel::decodeRequest(SecretBytes(binaryOf(message[0]))), std::move(reply),
        message[2].get<bool>() ? Padding::eBuckets : Padding::eNone, message[3].get<std::int64_t>(),
        binaryOf(message[4])};
}

Bytes sealAnswer(const tunnel::Response& response, const Key& reply, const Padding padding)
{
    return hybrid::seal(framedUpTo(tunnel::encodeResponse(response), padding, kMaxAnswerBytes).bytes(), reply, kidOf(reply));
}

Client::Client(const Padding padding) : padding_(padding)
{
}

std::optional<Key> Client::sealingOf(const Address& address, const RawAsk& raw)
{
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (const auto known = keys_.find(formatAddress(address)); known != keys_.end()) {
            return Key::fromPublicDer(known->second);
        }
    }
    const std::optional<Bytes> card = raw(address.host, "GET", kCardPath, {});
    if (!card.has_value()) {
        return std::nullopt;
    }
    try {
        Key sealing = cardSealingKey(*card, address.fingerprint);
        const std::lock_guard<std::mutex> lock(mutex_);
        keys_.insert_or_assign(formatAddress(address), sealing.publicDer());
        return sealing;
    } catch (const std::exception& error) {
        log::warn("peer {}: {}, refused", log::redact(address.host), error.what());
        return std::nullopt;
    }
}

std::optional<tunnel::Response> Client::ask(const Address& address, const tunnel::Request& request, const RawAsk& raw)
{
    const std::optional<Key> sealing = sealingOf(address, raw);
    if (!sealing.has_value()) {
        return std::nullopt;
    }
    const SealedRequest sealed = sealRequest(request, *sealing, padding_);
    const std::optional<Bytes> answer = raw(address.host, "POST", kSealedPath, sealed.frame);
    if (!answer.has_value()) {
        return std::nullopt;
    }
    try {
        return openAnswer(*answer, sealed.reply);
    } catch (const std::exception& error) {
        log::warn("peer {}: an answer that does not open: {}", log::redact(address.host), error.what());
        return std::nullopt;
    }
}

tunnel::Request requestFor(const std::string& method, const std::string& target, const Bytes& body)
{
    tunnel::Request request;
    request.method = method;
    const std::size_t mark = target.find('?');
    request.path = target.substr(0, mark);
    request.query = mark == std::string::npos ? std::string() : target.substr(mark + 1);
    request.body = SecretBytes(body);
    return request;
}

void serve(http::Server& face, KeySource key, http::Server& inner)
{
    const auto seen = std::make_shared<auth::ReplayCache>();
    face.get(kCardPath, [key](const http::Request&) {
        const std::shared_ptr<const NodeKey> held = key();
        if (!held) {
            return http::errorResponse(kStatusUnavailable, ErrorCode::eUpstreamUnavailable, "the node holds no key yet");
        }
        const Bytes card = issueCard(*held);
        http::Response response;
        response.contentType = kOctetStream;
        response.body.assign(card.begin(), card.end());
        return response;
    });
    face.routeAsync("POST", kSealedPath,
        [key, &inner, seen](const http::Request& request, http::Responder respond) -> std::optional<http::Response> {
            const std::shared_ptr<const NodeKey> held = key();
            if (!held) {
                return http::errorResponse(kStatusUnavailable, ErrorCode::eUpstreamUnavailable, "the node holds no key yet");
            }
            std::optional<OpenedRequest> opened;
            try {
                opened = openRequest(Bytes(request.body.begin(), request.body.end()), held->sealing);
            } catch (const std::exception& error) {
                log::debug("peer: a sealed request did not open: {}", error.what());
                return http::errorResponse(kStatusBadRequest, ErrorCode::eRequestFailed, "the request does not open");
            }
            const std::int64_t now = static_cast<std::int64_t>(std::time(nullptr));
            if (opened->sentAt < now - auth::kAuthFreshnessWindowSeconds
                || opened->sentAt > now + auth::kAuthFreshnessWindowSeconds
                || !seen->checkAndRecord(toHex(opened->nonce), opened->sentAt, now)) {
                log::debug("peer: a sealed request out of its time or seen before");
                return http::errorResponse(kStatusBadRequest, ErrorCode::eRequestFailed, "the request is stale or repeated");
            }
            http::Request routed;
            routed.method = opened->request.method;
            routed.path = opened->request.path;
            routed.target = opened->request.query.empty() ? routed.path : routed.path + "?" + opened->request.query;
            for (const auto& [name, value] : opened->request.headers) {
                std::string lower = name;
                std::transform(lower.begin(), lower.end(), lower.begin(),
                    [](const unsigned char c) { return static_cast<char>(std::tolower(c)); });
                routed.headers[lower] = value;
            }
            routed.body.assign(opened->request.body.bytes().begin(), opened->request.body.bytes().end());
            if (!opened->request.contentType.empty()) {
                routed.headers["content-type"] = opened->request.contentType;
            }
            const auto reply = std::make_shared<const Key>(std::move(opened->reply));
            inner.dispatch(routed, [respond, reply, padding = opened->answerPadding](http::Response answer) {
                const Bytes sealed = sealAnswer(
                    tunnel::Response{answer.status, answer.contentType, Bytes(answer.body.begin(), answer.body.end())},
                    *reply, padding);
                http::Response response;
                response.contentType = kOctetStream;
                response.body.assign(sealed.begin(), sealed.end());
                respond(std::move(response));
            });
            return std::nullopt;
        });
}

}  // namespace bazarish::peer
