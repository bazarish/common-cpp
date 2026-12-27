// Bazarish project (c) 2026
#pragma once

#include "bazarish/Bytes.hpp"
#include "bazarish/I2p.hpp"
#include "bazarish/I2pTorrents.hpp"
#include "bazarish/SealedPeer.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace bazarish::catalog {

inline constexpr char kSummaryPath[] = "/catalog/v1/summary";
inline constexpr char kIdsPath[] = "/catalog/v1/ids";
inline constexpr char kFetchPath[] = "/catalog/v1/fetch";
inline constexpr char kPublishPath[] = "/catalog/v1/publish";
inline constexpr char kSearchPath[] = "/catalog/v1/search";
inline constexpr char kHelloPath[] = "/catalog/v1/hello";

inline constexpr std::size_t kBuckets = 256;
inline constexpr std::size_t kBucketBytes = 32;
inline constexpr std::size_t kFetchBatch = 64;
inline constexpr std::size_t kSearchResults = 50;
inline constexpr std::size_t kQueryMaxTerms = 8;
inline constexpr std::size_t kQueryMinChars = 2;
inline constexpr std::size_t kNodesInAnswer = 8;
inline constexpr std::size_t kMaxPublishChecks = 2;
inline constexpr std::size_t kMaxSearches = 4;
inline constexpr std::uint64_t kSyncSeconds = 10 * 60;
inline constexpr std::uint64_t kBadNodeSeconds = 24 * 60 * 60;
inline constexpr std::uint64_t kAnnounceSeconds = 30 * 60;
inline constexpr std::size_t kKnownNodes = 32;
inline constexpr std::size_t kNodeFailures = 3;
inline constexpr std::size_t kPublishNodes = 3;
inline constexpr std::size_t kSearchNodes = 3;
inline constexpr std::size_t kInfoHashBytes = 20;

inline constexpr char kRefusedBad[] = "bad";
inline constexpr char kRefusedStale[] = "stale";
inline constexpr char kRefusedSoon[] = "soon";
inline constexpr char kRefusedEarly[] = "early";
inline constexpr char kRefusedFull[] = "full";

i2p::TorrentHash catalogHash();

struct Floor {
    std::uint64_t weight = 0;
    Bytes pow;
};

struct Summary {
    std::uint64_t count = 0;
    std::array<Bytes, kBuckets> buckets;
    std::optional<Floor> floor;
};
Bytes encodeSummary(const Summary& summary);
Summary decodeSummary(const Bytes& bytes);

struct Item {
    Bytes account;
    std::uint64_t seq = 0;
    Bytes hash;
};
Bytes encodeIdsRequest(const std::vector<std::size_t>& buckets);
std::vector<std::size_t> decodeIdsRequest(const Bytes& bytes);
Bytes encodeIds(const std::vector<Item>& items);
std::vector<Item> decodeIds(const Bytes& bytes);

Bytes encodeFetchRequest(const std::vector<Bytes>& accounts);
std::vector<Bytes> decodeFetchRequest(const Bytes& bytes);
Bytes encodeListings(const std::vector<Bytes>& listings);
std::vector<Bytes> decodeListings(const Bytes& bytes);

struct PublishAnswer {
    bool taken = false;
    std::string refused;
    std::string reason;
    std::optional<Floor> floor;
};
Bytes encodePublishAnswer(const PublishAnswer& answer);
PublishAnswer decodePublishAnswer(const Bytes& bytes);

struct SearchRequest {
    std::string query;
    std::size_t limit = kSearchResults;
};
Bytes encodeSearchRequest(const SearchRequest& request);
SearchRequest decodeSearchRequest(const Bytes& bytes);

struct Found {
    Bytes listing;
    std::uint64_t age = 0;
};
struct SearchAnswer {
    std::vector<Found> results;
    std::vector<std::string> nodes;
};
Bytes encodeSearchAnswer(const SearchAnswer& answer);
SearchAnswer decodeSearchAnswer(const Bytes& bytes);

struct Hello {
    std::string address;
};
struct HelloAnswer {
    std::vector<std::string> nodes;
};
Bytes encodeHello(const Hello& hello);
Hello decodeHello(const Bytes& bytes);
Bytes encodeHelloAnswer(const HelloAnswer& answer);
HelloAnswer decodeHelloAnswer(const Bytes& bytes);

// Throws std::invalid_argument for a query the nodes refuse.
std::vector<std::string> queryTerms(std::string_view query);

// An I2P tracker hears only localhost: a node joins the swarm by naming its base64 destination, a reader names none.
std::string announceTarget(const std::string& announcePath, const i2p::TorrentHash& infoHash, const Bytes& peerId,
    std::string_view event, std::string_view ownBase64);
// BEP 3 with BEP 23 compact peers, each a 32-byte destination hash on I2P.
std::vector<std::string> announcedPeers(const Bytes& body);

struct Tracker {
    std::string host;
    std::string path;
};

std::vector<Tracker> trackers();

std::vector<std::string> joinTracker(
    i2p::Endpoint& endpoint, const Tracker& tracker, std::string_view event, const Bytes& peerId);
// Reads the swarm without joining it, for a client that is no node.
std::vector<std::string> peekTracker(i2p::Endpoint& endpoint, const Tracker& tracker);

enum class AskStep { eConnecting, eWaiting };
using AskWatch = std::function<void(AskStep step, const std::string& host)>;

inline constexpr std::chrono::seconds kExchangeTimeout{600};

peer::RawAsk rawAskOver(std::shared_ptr<i2p::Endpoint> endpoint, AskWatch watch = {},
    std::chrono::seconds exchangeTimeout = kExchangeTimeout);

}  // namespace bazarish::catalog
