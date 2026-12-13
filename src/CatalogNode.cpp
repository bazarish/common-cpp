// Bazarish project (c) 2026
#include "bazarish/CatalogNode.hpp"

#include "bazarish/HttpResponses.hpp"
#include "bazarish/I2pAddress.hpp"
#include "bazarish/Log.hpp"
#include "bazarish/PrivateFile.hpp"
#include "bazarish/JsonRead.hpp"
#include "bazarish/RegistryCodec.hpp"

#include <algorithm>
#include <chrono>
#include <stdexcept>
#include <utility>

namespace bazarish::catalog {

namespace {

constexpr char kOctetStream[] = "application/octet-stream";
constexpr char kLocalHost[] = "127.0.0.1";
constexpr char kTorrentsLabel[] = "catalog";
constexpr char kStartedEvent[] = "started";
constexpr int kStatusBadRequest = 400;
constexpr int kStatusUnavailable = 503;
constexpr std::size_t kMaxPending = kMaxPeers;
constexpr std::chrono::seconds kReadyWait{30};
constexpr char kNodeField[] = "node";
constexpr char kDestinationField[] = "i2p";

class Slot {
public:
    Slot(std::atomic<std::size_t>& inUse, const std::size_t most) : inUse_(inUse)
    {
        held_ = inUse_.fetch_add(1) < most;
        if (!held_) {
            inUse_.fetch_sub(1);
        }
    }
    ~Slot()
    {
        if (held_) {
            inUse_.fetch_sub(1);
        }
    }
    Slot(const Slot&) = delete;
    Slot& operator=(const Slot&) = delete;

    bool held() const { return held_; }

private:
    std::atomic<std::size_t>& inUse_;
    bool held_ = false;
};

http::Response binaryResponse(const Bytes& body)
{
    http::Response response;
    response.contentType = kOctetStream;
    response.body.assign(body.begin(), body.end());
    return response;
}

Bytes bodyOf(const http::Request& request)
{
    return Bytes(request.body.begin(), request.body.end());
}

http::Response busy(const char* what)
{
    return http::errorResponse(kStatusUnavailable, ErrorCode::eUpstreamUnavailable, what);
}

http::Handler guarded(std::function<http::Response(const http::Request&)> handler)
{
    return [handler = std::move(handler)](const http::Request& request) {
        try {
            return handler(request);
        } catch (const std::invalid_argument& error) {
            return http::errorResponse(kStatusBadRequest, ErrorCode::eRequestFailed, error.what());
        } catch (const nlohmann::json::exception& error) {
            return http::errorResponse(kStatusBadRequest, ErrorCode::eRequestFailed, error.what());
        }
    };
}

std::vector<std::string> addressesOf(const std::vector<Peer>& peers)
{
    std::vector<std::string> addresses;
    for (const Peer& peer : peers) {
        addresses.push_back(peer.address);
    }
    return addresses;
}

i2p::EndpointConfig nodeEndpoint(const i2p::Keys& keys)
{
    i2p::EndpointConfig config;
    config.keys = keys;
    config.privacy = i2p::Privacy::eMax;
    config.tunnelQuantity = i2p::kServerTunnelQuantity;
    config.published = true;
    config.blinded = false;
    return config;
}

}  // namespace

NodeConfig loadOrMakeNodeKeys(const std::filesystem::path& file)
{
    if (!std::filesystem::exists(file)) {
        NodeConfig made{std::make_shared<const peer::NodeKey>(peer::makeNodeKey()), i2p::Keys::generate(), {}};
        const std::vector<std::uint8_t> encoded = nlohmann::json::to_cbor(
            {{kNodeField, peer::nodeKeyPem(*made.key)}, {kDestinationField, registry::binary(made.destination.blob())}});
        writePrivateFile(file, std::string(encoded.begin(), encoded.end()));
        return made;
    }
    const nlohmann::json held = parseCbor(readFileBytes(file));
    const auto& blob = held.at(kDestinationField).get_binary();
    return NodeConfig{
        std::make_shared<const peer::NodeKey>(peer::nodeKeyFromPem(held.at(kNodeField).get<std::string>())),
        i2p::Keys::fromBlob(Bytes(blob.begin(), blob.end())), {}};
}

CatalogApi::CatalogApi(CatalogStore& store, Clock now, Self self)
    : store_(store), now_(std::move(now)), self_(std::move(self))
{
}

void CatalogApi::mount(http::Server& inner)
{
    inner.get(kSummaryPath, guarded([this](const http::Request&) { return binaryResponse(encodeSummary(store_.summary())); }));
    inner.post(kIdsPath, guarded([this](const http::Request& request) {
        return binaryResponse(encodeIds(store_.items(decodeIdsRequest(bodyOf(request)), now_())));
    }));
    inner.post(kFetchPath, guarded([this](const http::Request& request) {
        return binaryResponse(encodeListings(store_.listings(decodeFetchRequest(bodyOf(request)), now_())));
    }));
    inner.post(kPublishPath, guarded([this](const http::Request& request) {
        const Slot slot(publishChecks_, kMaxPublishChecks);
        if (!slot.held()) {
            return busy("the node checks as many listings as it can at once");
        }
        return binaryResponse(encodePublishAnswer(store_.take(bodyOf(request), now_())));
    }));
    inner.post(kSearchPath, guarded([this](const http::Request& request) {
        const Slot slot(searches_, kMaxSearches);
        if (!slot.held()) {
            return busy("the node runs as many searches as it can at once");
        }
        const SearchRequest asked = decodeSearchRequest(bodyOf(request));
        const std::uint64_t now = now_();
        SearchAnswer answer;
        answer.results = store_.search(queryTerms(asked.query), asked.limit, now);
        answer.nodes = addressesOf(store_.peers(kNodesInAnswer, now));
        return binaryResponse(encodeSearchAnswer(answer));
    }));
    inner.post(kHelloPath, guarded([this](const http::Request& request) {
        const Hello hello = decodeHello(bodyOf(request));
        const std::string host = peer::parseAddress(hello.address).host;
        if (!isB32I2pHost(host)) {
            throw std::invalid_argument("a node is at a .b32.i2p host");
        }
        self_.heard(host);
        const HelloAnswer answer{addressesOf(store_.peers(kNodesInAnswer, now_())), self_.dht()};
        return binaryResponse(encodeHelloAnswer(answer));
    }));
}

CatalogNode::CatalogNode(i2p::Router& router, CatalogStore& store, NodeConfig config, Clock now)
    : store_(store)
    , config_(std::move(config))
    , now_(std::move(now))
    , endpoint_(router.createEndpoint(nodeEndpoint(config_.destination)))
    , address_(peer::formatAddress(peer::Address{endpoint_->routingHost(), config_.key->identity.fingerprint()}))
    , raw_(rawAskOver(endpoint_))
    , api_(store, now_,
          CatalogApi::Self{[this]() -> std::optional<i2p::DhtNode> {
                               return torrents_ ? torrents_->dhtNode() : std::nullopt;
                           },
              [this](const std::string& host) { heard(host); }})
    , inner_(http::Server::Options{})
    , face_(http::Server::Options{})
{
    api_.mount(inner_);
    const std::shared_ptr<const peer::NodeKey> key = config_.key;
    peer::serve(face_, [key] { return key; }, inner_);
    front_.emplace(endpoint_, kLocalHost, face_.start());
    if (router.capabilities().torrents) {
        i2p::TorrentHostConfig torrents;
        torrents.label = kTorrentsLabel;
        torrents.dht = true;
        torrents_ = router.openTorrentsOn(torrents, *endpoint_);
    }
    worker_ = std::jthread([this](const std::stop_token& stop) { run(stop); });
}

CatalogNode::~CatalogNode()
{
    stop();
}

std::string CatalogNode::address() const
{
    return address_;
}

bool CatalogNode::ready() const
{
    return endpoint_->ready();
}

void CatalogNode::stop()
{
    if (worker_.joinable()) {
        worker_.request_stop();
        wake_.notify_all();
        worker_.join();
    }
    if (torrents_) {
        torrents_->stop();
    }
    if (front_.has_value()) {
        front_->stop();
    }
    face_.stop();
}

void CatalogNode::heard(const std::string& host)
{
    if (!isB32I2pHost(host) || host == endpoint_->routingHost()) {
        return;
    }
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (pending_.size() >= kMaxPending || !queued_.insert(host).second) {
            return;
        }
        pending_.push_back(host);
    }
    wake_.notify_all();
}

void CatalogNode::run(const std::stop_token& stop)
{
    while (!endpoint_->waitReady(kReadyWait, stop)) {
        if (stop.stop_requested()) {
            return;
        }
    }
    const std::optional<i2p::DhtNode> dht = torrents_ ? torrents_->dhtNode() : std::nullopt;
    log::info("catalog: node {} is up, {}", address_, dht.has_value() ? "DHT on port " + std::to_string(dht->port) : "no DHT");
    for (const Peer& peer : store_.peers(kMaxPeers, now_())) {
        heard(peer::parseAddress(peer.address).host);
    }
    bool first = true;
    std::uint64_t nextAnnounce = 0;
    std::uint64_t nextSync = 0;
    while (!stop.stop_requested()) {
        const std::uint64_t now = now_();
        if (now >= nextAnnounce) {
            announce(first);
            first = false;
            nextAnnounce = now + kAnnounceSeconds;
        }
        if (now >= nextSync) {
            static_cast<void>(store_.sweep(now));
            reconcile();
            nextSync = now + kSyncSeconds;
        }
        std::optional<std::string> host;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            const std::uint64_t until = std::min(nextAnnounce, nextSync);
            wake_.wait_for(lock, stop, std::chrono::seconds(until - std::min(until, now_())),
                [this] { return !pending_.empty(); });
            if (!pending_.empty()) {
                host = pending_.front();
                pending_.pop_front();
                queued_.erase(*host);
            }
        }
        if (host.has_value()) {
            probe(*host);
        }
    }
}

void CatalogNode::announce(const bool first)
{
    for (const Tracker& tracker : config_.trackers) {
        try {
            for (const std::string& host : joinTracker(*endpoint_, tracker, first ? kStartedEvent : "", peerId_)) {
                heard(host);
            }
        } catch (const std::exception& error) {
            log::info("catalog: tracker {}: {}", log::redact(tracker.host), error.what());
        }
    }
    if (torrents_) {
        torrents_->announceAndFind(catalogHash(), [this](const std::vector<std::string>& hosts) {
            for (const std::string& host : hosts) {
                heard(host);
            }
        });
    }
}

std::optional<tunnel::Response> CatalogNode::ask(const std::string& address, const std::string& path, const Bytes& body)
{
    const std::string method = body.empty() ? "GET" : "POST";
    std::optional<tunnel::Response> answer
        = client_.ask(peer::parseAddress(address), peer::requestFor(method, path, body), raw_);
    if (answer.has_value() && answer->status != http::kStatusOk) {
        log::info("catalog: {} answered {} to {}", log::redact(address), answer->status, path);
        return std::nullopt;
    }
    return answer;
}

void CatalogNode::probe(const std::string& host)
{
    const std::optional<Bytes> card = raw_(host, "GET", peer::kCardPath, {});
    if (!card.has_value()) {
        return;
    }
    std::string address;
    try {
        address = peer::formatAddress(peer::Address{host, peer::cardFingerprint(*card)});
    } catch (const std::exception& error) {
        log::info("catalog: {} shows no node card: {}", log::redact(host), error.what());
        return;
    }
    const std::optional<i2p::DhtNode> ownDht = torrents_ ? torrents_->dhtNode() : std::nullopt;
    const std::optional<tunnel::Response> answer = ask(address, kHelloPath, encodeHello(Hello{address_, ownDht}));
    if (!answer.has_value()) {
        return;
    }
    try {
        const HelloAnswer hello = decodeHelloAnswer(answer->body);
        const std::uint64_t now = now_();
        store_.notePeer(Peer{address, hello.dht}, now);
        store_.peerAnswered(address, now);
        if (hello.dht.has_value() && torrents_) {
            torrents_->pingDhtNode(*hello.dht);
        }
        for (const std::string& node : hello.nodes) {
            heard(peer::parseAddress(node).host);
        }
    } catch (const std::exception& error) {
        log::info("catalog: {} said hello badly: {}", log::redact(address), error.what());
    }
}

void CatalogNode::reconcile()
{
    const std::vector<Peer> chosen = store_.peers(1, now_());
    if (chosen.empty()) {
        return;
    }
    const std::string address = chosen.front().address;
    const Ask askPeer = [this, &address](const std::string& path, const Bytes& body) -> std::optional<Bytes> {
        std::optional<tunnel::Response> answer = ask(address, path, body);
        if (!answer.has_value()) {
            return std::nullopt;
        }
        return std::move(answer->body);
    };
    const Reconciled round = reconcileWith(store_, askPeer, now_);
    switch (round.end) {
    case ReconcileEnd::eDone:
        store_.peerAnswered(address, now_());
        log::info("catalog: reconciled with {}: {} buckets differ, {} listings taken, {} held", log::redact(address),
            round.differ, round.taken, store_.count());
        break;
    case ReconcileEnd::eFailed:
        log::info("catalog: reconciling with {} failed: {}", log::redact(address), round.reason);
        store_.peerFailed(address);
        break;
    case ReconcileEnd::eServedBad:
        log::info("catalog: {} served a bad listing: {}", log::redact(address), round.reason);
        store_.peerServedBad(address, now_());
        break;
    }
}

Reconciled reconcileWith(CatalogStore& store, const Ask& ask, const Clock& now)
{
    Reconciled round;
    const auto failed = [&round](std::string reason) {
        round.end = ReconcileEnd::eFailed;
        round.reason = std::move(reason);
        return round;
    };
    try {
        const std::optional<Bytes> summaryBody = ask(kSummaryPath, {});
        if (!summaryBody.has_value()) {
            return failed("no summary");
        }
        const Summary theirs = decodeSummary(*summaryBody);
        const Summary ours = store.summary();
        std::vector<std::size_t> differ;
        for (std::size_t i = 0; i < kBuckets; ++i) {
            if (theirs.buckets[i] != ours.buckets[i]) {
                differ.push_back(i);
            }
        }
        round.differ = differ.size();
        if (differ.empty()) {
            return round;
        }
        const std::optional<Bytes> idsBody = ask(kIdsPath, encodeIdsRequest(differ));
        if (!idsBody.has_value()) {
            return failed("no ids");
        }
        std::vector<Bytes> wanted;
        for (const Item& item : decodeIds(*idsBody)) {
            if (store.wants(item)) {
                wanted.push_back(item.account);
            }
        }
        for (std::size_t at = 0; at < wanted.size(); at += kFetchBatch) {
            const std::vector<Bytes> batch(wanted.begin() + static_cast<std::ptrdiff_t>(at),
                wanted.begin() + static_cast<std::ptrdiff_t>(std::min(at + kFetchBatch, wanted.size())));
            const std::optional<Bytes> fetched = ask(kFetchPath, encodeFetchRequest(batch));
            if (!fetched.has_value()) {
                return failed("no listings");
            }
            for (const Bytes& wire : decodeListings(*fetched)) {
                const PublishAnswer answer = store.take(wire, now());
                if (answer.refused == kRefusedBad) {
                    round.end = ReconcileEnd::eServedBad;
                    round.reason = answer.reason;
                    return round;
                }
                round.taken += answer.taken ? 1 : 0;
            }
        }
        return round;
    } catch (const std::exception& error) {
        return failed(error.what());
    }
}

}  // namespace bazarish::catalog
