// Bazarish project (c) 2026
#pragma once

#include "bazarish/Bytes.hpp"
#include "bazarish/Crypto.hpp"
#include "bazarish/HttpServer.hpp"
#include "bazarish/SecretBytes.hpp"
#include "bazarish/Tunnel.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>

namespace bazarish::peer {

inline constexpr char kCardPath[] = "/peer/card";
inline constexpr char kSealedPath[] = "/peer";
inline constexpr char kAddressSeparator = '#';

// Through a gateway only; past the last bucket a message is padded to a multiple of it.
inline constexpr std::size_t kBuckets[] = {4 * 1024, 16 * 1024, 32 * 1024, 64 * 1024, 128 * 1024};
inline constexpr std::size_t kMaxMessageBytes = 64 * 1024 * 1024;
inline constexpr std::size_t kMaxAnswerBytes = 256 * 1024 * 1024;

class WrongPeer : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

struct Address {
    std::string host;
    std::string fingerprint;
};

Address parseAddress(const std::string& text);
std::string formatAddress(const Address& address);

struct NodeKey {
    Identity identity;
    Key sealing;
};

NodeKey makeNodeKey();
NodeKey loadOrMakeNodeKey(const std::filesystem::path& file);
SecretBytes nodeKeyPem(const NodeKey& key);
NodeKey nodeKeyFromPem(const SecretBytes& pem);

Bytes issueCard(const NodeKey& key);
Key cardSealingKey(const Bytes& card, const std::string& fingerprint);
// The fingerprint a node card is signed by, for a node found by its host alone.
std::string cardFingerprint(const Bytes& card);

enum class Padding { eNone, eBuckets };

SecretBytes frame(const SecretBytes& message, Padding padding);
SecretBytes unframe(const SecretBytes& framed);

struct SealedRequest {
    Bytes frame;
    Key reply;
};
SealedRequest sealRequest(const tunnel::Request& request, const Key& nodeSealing, Padding padding);
tunnel::Response openAnswer(const Bytes& frame, const Key& reply);

struct OpenedRequest {
    tunnel::Request request;
    Key reply;
    Padding answerPadding = Padding::eNone;
    std::int64_t sentAt = 0;
    Bytes nonce;
};
OpenedRequest openRequest(const Bytes& frame, const Key& nodeSealing);
Bytes sealAnswer(const tunnel::Response& response, const Key& reply, Padding padding);

using RawAsk = std::function<std::optional<Bytes>(
    const std::string& host, const std::string& method, const std::string& path, const Bytes& body)>;

class Client {
public:
    explicit Client(Padding padding);
    std::optional<tunnel::Response> ask(const Address& address, const tunnel::Request& request, const RawAsk& raw);

private:
    std::optional<Key> sealingOf(const Address& address, const RawAsk& raw);

    const Padding padding_;
    std::mutex mutex_;
    std::map<std::string, Bytes> keys_;
};

tunnel::Request requestFor(const std::string& method, const std::string& target, const Bytes& body);

using KeySource = std::function<std::shared_ptr<const NodeKey>()>;

void serve(http::Server& face, KeySource key, http::Server& inner);

}  // namespace bazarish::peer
