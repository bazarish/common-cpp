// Bazarish project (c) 2026
#include "CatalogSearch.hpp"

#include "I2pRouter.hpp"
#include "LinkFailure.hpp"
#include "PresenceSeed.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/Clock.hpp>
#include <bazarish/I2pAddress.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/RegistryAnchors.hpp>
#include <bazarish/SealedPeer.hpp>

#include <algorithm>
#include <future>
#include <map>
#include <utility>
#include <vector>

namespace bazarish::client {

namespace {

template <typename T>
void shuffleSecurely(std::vector<T>& items)
{
    for (std::size_t i = items.size(); i > 1; --i) {
        std::swap(items[i - 1], items[static_cast<std::size_t>(randomBelow(i))]);
    }
}

constexpr char kCatalogLabel[] = "catalog search";
constexpr int kStatusOk = 200;
constexpr std::size_t kHalf = 2;

std::uint64_t medianOf(std::vector<std::uint64_t> values)
{
    std::sort(values.begin(), values.end());
    const std::size_t middle = values.size() / kHalf;
    if (values.size() % kHalf == 1) {
        return values[middle];
    }
    return (values[middle - 1] + values[middle]) / kHalf;
}

std::shared_ptr<i2p::Endpoint> searchEndpoint(
    i2p::Router& router, const i2p::Privacy privacy, const std::string& accountLabel)
{
    std::shared_ptr<i2p::Endpoint> endpoint = acquireWarmDest(privacy);
    if (endpoint) {
        router.retagEndpoint(*endpoint, kCatalogLabel, accountLabel);
        return endpoint;
    }
    i2p::EndpointConfig config;
    config.privacy = privacy;
    config.published = false;
    config.label = kCatalogLabel;
    config.accountLabel = accountLabel;
    endpoint = router.createEndpoint(config);
    if (!endpoint->waitReady(std::chrono::seconds(kOwnTunnelsSeconds))) {
        throw LinkError(LinkFailure::eTunnelsBuilding, "catalog: this device has no I2P tunnels yet");
    }
    return endpoint;
}

std::vector<std::string> nodesAtTrackers(i2p::Endpoint& endpoint, const peer::RawAsk& raw,
    const std::atomic<bool>& cancelled)
{
    std::vector<std::string> addresses;
    for (const catalog::Tracker& tracker : catalog::trackers()) {
        if (cancelled) {
            break;
        }
        std::vector<std::string> hosts;
        try {
            hosts = catalog::peekTracker(endpoint, tracker);
        } catch (const std::exception& error) {
            log::info("catalog: tracker {}: {}", log::redact(tracker.host), error.what());
            continue;
        }
        for (const std::string& host : hosts) {
            if (cancelled || addresses.size() == catalog::kKnownNodes) {
                break;
            }
            const std::optional<Bytes> card = raw(host, "GET", peer::kCardPath, {});
            if (!card.has_value()) {
                continue;
            }
            try {
                addresses.push_back(peer::formatAddress(peer::Address{host, peer::cardFingerprint(*card)}));
            } catch (const std::exception& error) {
                log::info("catalog: {} shows no node card: {}", log::redact(host), error.what());
            }
        }
    }
    return addresses;
}

}  // namespace

nlohmann::json knownNodesJson(const std::vector<KnownNode>& nodes)
{
    nlohmann::json list = nlohmann::json::array();
    for (const KnownNode& node : nodes) {
        list.push_back({{"address", node.address}, {"failures", node.failures}});
    }
    return list;
}

std::vector<KnownNode> knownNodesFrom(const nlohmann::json& value)
{
    std::vector<KnownNode> nodes;
    if (!value.is_array()) {
        return nodes;
    }
    for (const nlohmann::json& item : value) {
        nodes.push_back(KnownNode{item.at("address").get<std::string>(), item.at("failures").get<std::size_t>()});
    }
    return nodes;
}

std::vector<CatalogHit> rankHits(
    const std::vector<catalog::SearchAnswer>& answers, const registry::OwnerKey& registryRoot, const std::uint64_t now)
{
    std::map<std::string, catalog::CheckedListing> newest;
    std::map<std::string, std::vector<std::uint64_t>> ages;
    for (const catalog::SearchAnswer& answer : answers) {
        for (const catalog::Found& found : answer.results) {
            std::optional<catalog::CheckedListing> checked;
            try {
                checked = catalog::checkListing(found.listing, registryRoot, now);
            } catch (const catalog::BadListing& error) {
                log::info("catalog: a node gave a listing that does not check out: {}", error.what());
                continue;
            } catch (const catalog::EarlyListing& error) {
                log::info("catalog: a node gave a listing ahead of this clock: {}", error.what());
                continue;
            }
            const std::string fingerprint = checked->fingerprint;
            const auto held = newest.find(fingerprint);
            if (held == newest.end()) {
                newest.emplace(fingerprint, std::move(*checked));
            } else if (catalog::compareArrival(
                           catalog::Held{held->second.body.seq, held->second.hash, held->second.body.issuedAt}, *checked)
                == catalog::Arrival::eNewer) {
                held->second = std::move(*checked);
            }
            ages[fingerprint].push_back(found.age);
        }
    }
    std::vector<CatalogHit> hits;
    for (auto& [fingerprint, listing] : newest) {
        if (!listing.body.removed) {
            hits.push_back(CatalogHit{std::move(listing), medianOf(ages[fingerprint])});
        }
    }
    shuffleSecurely(hits);
    std::stable_sort(hits.begin(), hits.end(), [](const CatalogHit& a, const CatalogHit& b) {
        if (a.listing.aliasWeight != b.listing.aliasWeight) {
            return a.listing.aliasWeight > b.listing.aliasWeight;
        }
        if (a.age != b.age) {
            return a.age < b.age;
        }
        return a.listing.pow < b.listing.pow;
    });
    if (hits.size() > catalog::kSearchResults) {
        hits.resize(catalog::kSearchResults);
    }
    return hits;
}

std::vector<KnownNode> keepKnown(std::vector<KnownNode> known, const std::vector<std::string>& heard)
{
    std::erase_if(known, [](const KnownNode& node) { return node.failures >= catalog::kNodeFailures; });
    for (const std::string& address : heard) {
        if (known.size() >= catalog::kKnownNodes) {
            break;
        }
        const bool held = std::any_of(
            known.begin(), known.end(), [&address](const KnownNode& node) { return node.address == address; });
        if (!held) {
            try {
                if (!isB32I2pHost(peer::parseAddress(address).host)) {
                    throw std::invalid_argument("a catalog node is reached at a .b32.i2p host: " + address);
                }
            } catch (const std::invalid_argument& error) {
                log::info("catalog: a node is named badly: {}", error.what());
                continue;
            }
            known.push_back(KnownNode{address, 0});
        }
    }
    return known;
}

CatalogSearch searchCatalogOverI2p(i2p::Router& router, const i2p::Privacy privacy, const std::string& accountLabel,
    const std::string& query, std::vector<KnownNode> known, const std::atomic<bool>& cancelled)
{
    const catalog::SearchRequest request{query, catalog::kSearchResults};
    static_cast<void>(catalog::queryTerms(request.query));
    const std::shared_ptr<i2p::Endpoint> endpoint = searchEndpoint(router, privacy, accountLabel);
    const peer::RawAsk raw = catalog::rawAskOver(endpoint);
    if (known.empty()) {
        known = keepKnown(std::move(known), nodesAtTrackers(*endpoint, raw, cancelled));
    }
    std::vector<std::size_t> order(known.size());
    for (std::size_t i = 0; i < order.size(); ++i) {
        order[i] = i;
    }
    shuffleSecurely(order);
    order.erase(order.begin() + static_cast<std::ptrdiff_t>(std::min(order.size(), catalog::kSearchNodes)), order.end());

    peer::Client client(router.backend() == i2p::Backend::eGateway ? peer::Padding::eBuckets : peer::Padding::eNone);
    std::vector<std::future<std::optional<catalog::SearchAnswer>>> asked;
    for (const std::size_t index : order) {
        const std::string address = known[index].address;
        asked.push_back(std::async(std::launch::async, [&client, &raw, &request, address]() -> std::optional<catalog::SearchAnswer> {
            try {
                const std::optional<tunnel::Response> answer = client.ask(peer::parseAddress(address),
                    peer::requestFor("POST", catalog::kSearchPath, catalog::encodeSearchRequest(request)), raw);
                if (!answer.has_value() || answer->status != kStatusOk) {
                    return std::nullopt;
                }
                return catalog::decodeSearchAnswer(answer->body);
            } catch (const std::exception& error) {
                log::info("catalog: a search at {} failed: {}", log::redact(address), error.what());
                return std::nullopt;
            }
        }));
    }
    CatalogSearch result;
    result.asked = order.size();
    std::vector<catalog::SearchAnswer> answers;
    std::vector<std::string> heard;
    for (std::size_t i = 0; i < order.size(); ++i) {
        std::optional<catalog::SearchAnswer> answer = asked[i].get();
        KnownNode& node = known[order[i]];
        if (!answer.has_value()) {
            ++node.failures;
            continue;
        }
        node.failures = 0;
        heard.insert(heard.end(), answer->nodes.begin(), answer->nodes.end());
        answers.push_back(std::move(*answer));
    }
    endpoint->stop();
    result.answered = answers.size();
    result.hits = rankHits(answers, registry::builtInRoot(), static_cast<std::uint64_t>(systemUtcSeconds()));
    result.known = keepKnown(std::move(known), heard);
    return result;
}

}  // namespace bazarish::client
