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
#include <condition_variable>
#include <future>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <thread>
#include <utility>
#include <vector>

namespace bazarish::client {

namespace {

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

class NodeHunt {
public:
    NodeHunt(i2p::Endpoint& endpoint, const peer::RawAsk& raw)
        : endpoint_(endpoint)
        , raw_(raw)
    {
        for (const catalog::Tracker& tracker : catalog::trackers()) {
            start([this, tracker] { askTracker(tracker); });
        }
    }

    ~NodeHunt()
    {
        {
            std::unique_lock<std::mutex> lock(mutex_);
            changed_.wait(lock, [this] { return running_ == 0; });
        }
        threads_.clear();
    }

    NodeHunt(const NodeHunt&) = delete;
    NodeHunt& operator=(const NodeHunt&) = delete;

    std::vector<std::string> waitForNode()
    {
        std::unique_lock<std::mutex> lock(mutex_);
        changed_.wait(lock, [this] { return !nodes_.empty() || running_ == 0; });
        return nodes_;
    }

    std::vector<std::string> nodes() const
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        return nodes_;
    }

private:
    void start(std::function<void()> work)
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        ++running_;
        threads_.emplace_back([this, work = std::move(work)] {
            work();
            const std::lock_guard<std::mutex> held(mutex_);
            --running_;
            changed_.notify_all();
        });
    }

    void askTracker(const catalog::Tracker& tracker)
    {
        try {
            for (const std::string& host : catalog::peekTracker(endpoint_, tracker)) {
                if (firstTimeNamed(host)) {
                    start([this, host] { askCard(host); });
                }
            }
        } catch (const std::exception& error) {
            log::info("catalog: tracker {}: {}", log::redact(tracker.host), error.what());
        }
    }

    bool firstTimeNamed(const std::string& host)
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        return named_.size() < catalog::kKnownNodes && named_.insert(host).second;
    }

    void askCard(const std::string& host)
    {
        const std::optional<Bytes> card = raw_(host, "GET", peer::kCardPath, {});
        if (!card.has_value()) {
            return;
        }
        try {
            const std::string address = peer::formatAddress(peer::Address{host, peer::cardFingerprint(*card)});
            const std::lock_guard<std::mutex> lock(mutex_);
            nodes_.push_back(address);
            changed_.notify_all();
        } catch (const std::exception& error) {
            log::info("catalog: {} shows no node card: {}", log::redact(host), error.what());
        }
    }

    i2p::Endpoint& endpoint_;
    const peer::RawAsk& raw_;
    mutable std::mutex mutex_;
    std::condition_variable changed_;
    std::size_t running_ = 0;
    std::set<std::string> named_;
    std::vector<std::string> nodes_;
    std::vector<std::jthread> threads_;
};

class StopAtExit {
public:
    explicit StopAtExit(i2p::Endpoint& endpoint)
        : endpoint_(endpoint)
    {
    }
    ~StopAtExit() { endpoint_.stop(); }
    StopAtExit(const StopAtExit&) = delete;
    StopAtExit& operator=(const StopAtExit&) = delete;

private:
    i2p::Endpoint& endpoint_;
};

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

namespace {

// FTS5: a query term is a phrase of words, the last of them a prefix.
bool holdsPhrase(const std::vector<std::string>& words, const std::vector<std::string>& phrase)
{
    return std::search(words.begin(), words.end(), phrase.begin(), phrase.end(),
               [&phrase](const std::string& word, const std::string& wanted) {
                   return &wanted == &phrase.back() ? word.starts_with(wanted) : word == wanted;
               })
        != words.end();
}

bool answersQuery(const std::vector<std::string>& name, const std::vector<std::string>& about,
    const std::vector<std::vector<std::string>>& phrases)
{
    return std::all_of(phrases.begin(), phrases.end(), [&](const std::vector<std::string>& phrase) {
        return phrase.empty() || holdsPhrase(name, phrase) || holdsPhrase(about, phrase);
    });
}

}  // namespace

std::vector<CatalogHit> rankHits(const std::vector<catalog::SearchAnswer>& answers,
    const std::vector<std::string>& queryTerms, const WordsOf& wordsOf, const registry::OwnerKey& registryRoot,
    const std::uint64_t now)
{
    std::vector<std::vector<std::string>> phrases;
    for (const std::string& term : queryTerms) {
        phrases.push_back(wordsOf(term));
    }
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
        if (!listing.body.removed && answersQuery(wordsOf(listing.body.name), wordsOf(listing.body.about), phrases)) {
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

void noteOutcome(KnownNode& node, const NodeOutcome outcome, const bool anyAnswered)
{
    if (outcome == NodeOutcome::eAnswered) {
        node.failures = 0;
    } else if (outcome == NodeOutcome::eFailed || anyAnswered) {
        ++node.failures;
    }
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
    const std::string& query, const WordsOf& wordsOf, std::vector<KnownNode> known, const CatalogWatch& watch,
    const std::stop_token& stop)
{
    const catalog::SearchRequest request{query, catalog::kSearchResults};
    const std::vector<std::string> terms = catalog::queryTerms(request.query);
    const std::shared_ptr<i2p::Endpoint> endpoint = searchEndpoint(router, privacy, accountLabel);
    const std::stop_callback onStop(stop, [&endpoint] { endpoint->stop(); });
    const peer::RawAsk raw = catalog::rawAskOver(endpoint, watch.step);
    std::optional<NodeHunt> hunt;
    const StopAtExit stopAtExit(*endpoint);
    if (known.empty()) {
        hunt.emplace(*endpoint, raw);
        known = keepKnown(std::move(known), hunt->waitForNode());
    }
    std::vector<std::size_t> order(known.size());
    for (std::size_t i = 0; i < order.size(); ++i) {
        order[i] = i;
    }
    shuffleSecurely(order);
    order.erase(order.begin() + static_cast<std::ptrdiff_t>(std::min(order.size(), catalog::kSearchNodes)), order.end());

    const auto rank = [&terms, &wordsOf](const std::vector<catalog::SearchAnswer>& answers) {
        return rankHits(answers, terms, wordsOf, registry::builtInRoot(), static_cast<std::uint64_t>(systemUtcSeconds()));
    };
    peer::Client client(router.backend() == i2p::Backend::eGateway ? peer::Padding::eBuckets : peer::Padding::eNone);
    std::mutex mutex;
    std::vector<catalog::SearchAnswer> answers;
    std::vector<std::future<NodeOutcome>> asked;
    for (const std::size_t index : order) {
        const std::string address = known[index].address;
        asked.push_back(std::async(std::launch::async, [&client, &raw, &request, &mutex, &answers, &rank, &watch, &stop, address] {
            const auto unanswered
                = [&stop] { return stop.stop_requested() ? NodeOutcome::eCut : NodeOutcome::eFailed; };
            try {
                const std::optional<tunnel::Response> response = client.ask(peer::parseAddress(address),
                    peer::requestFor("POST", catalog::kSearchPath, catalog::encodeSearchRequest(request)), raw);
                if (!response.has_value() || response->status != kStatusOk) {
                    return unanswered();
                }
                catalog::SearchAnswer answer = catalog::decodeSearchAnswer(response->body);
                const std::lock_guard<std::mutex> lock(mutex);
                answers.push_back(std::move(answer));
                watch.found(rank(answers));
                return NodeOutcome::eAnswered;
            } catch (const std::exception& error) {
                log::info("catalog: a search at {} failed: {}", log::redact(address), error.what());
                return unanswered();
            }
        }));
    }
    CatalogSearch result;
    result.asked = order.size();
    std::vector<NodeOutcome> outcomes;
    for (std::future<NodeOutcome>& one : asked) {
        outcomes.push_back(one.get());
    }
    for (std::size_t i = 0; i < order.size(); ++i) {
        noteOutcome(known[order[i]], outcomes[i], !answers.empty());
    }
    std::vector<std::string> heard;
    if (hunt.has_value()) {
        heard = hunt->nodes();
    }
    for (const catalog::SearchAnswer& answer : answers) {
        heard.insert(heard.end(), answer.nodes.begin(), answer.nodes.end());
    }
    result.answered = answers.size();
    result.hits = rank(answers);
    result.known = keepKnown(std::move(known), heard);
    return result;
}

}  // namespace bazarish::client
