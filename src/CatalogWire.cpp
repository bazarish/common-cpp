// Bazarish project (c) 2026
#include "bazarish/CatalogWire.hpp"

#include "bazarish/Catalog.hpp"
#include "bazarish/Crypto.hpp"
#include "bazarish/I2pHttp.hpp"
#include "bazarish/Log.hpp"
#include "bazarish/Percent.hpp"
#include "bazarish/PlainText.hpp"
#include "bazarish/RegistryCbor.hpp"
#include "bazarish/RegistryCodec.hpp"
#include "bazarish/StopWake.hpp"
#include "bazarish/Trackers.hpp"

#include <algorithm>
#include <bitset>
#include <condition_variable>
#include <mutex>
#include <stdexcept>
#include <stop_token>
#include <thread>

namespace bazarish::catalog {

namespace {

using nlohmann::json;
using registry::binary;
using registry::binaryOf;
using registry::numberOf;
using registry::requireMap;
using registry::textOf;

constexpr char kCatalogHashLabel[] = "bazarish catalog v1";
constexpr std::size_t kI2pHashBytes = 32;
constexpr char kB32Suffix[] = ".b32.i2p";
constexpr char kI2pSuffix[] = ".i2p";
constexpr std::uint16_t kAnnouncedPort = 6881;
constexpr std::chrono::seconds kDialTimeout{90};
constexpr std::chrono::seconds kReadTimeout{120};
constexpr std::size_t kMaxAnswerBytes = 16 * 1024 * 1024;
constexpr std::size_t kMaxIdsValues = 2 + 4 * kCatalogMaxRecords;
constexpr std::size_t kMaxTrackerAnswerBytes = 64 * 1024;
constexpr int kStatusOk = 200;
constexpr std::size_t kMaxBencodeDepth = 32;

json floorJson(const Floor& floor)
{
    return {{"weight", floor.weight}, {"pow", binary(floor.pow)}};
}

Floor floorFrom(const json& value)
{
    const json& map = requireMap(value, {"weight", "pow"});
    return Floor{numberOf(map, "weight"), binaryOf(map, "pow", kBucketBytes)};
}

const json& arrayOf(const json& map, const char* key)
{
    const json& value = map.at(key);
    if (!value.is_array()) {
        throw std::invalid_argument(std::string(key) + " is a list");
    }
    return value;
}

Bytes bytesOf(const json& value)
{
    if (!value.is_binary()) {
        throw std::invalid_argument("expected bytes");
    }
    return Bytes(value.get_binary().begin(), value.get_binary().end());
}

json textList(const std::vector<std::string>& texts)
{
    json list = json::array();
    for (const std::string& text : texts) {
        list.push_back(text);
    }
    return list;
}

std::vector<std::string> textsOf(const json& map, const char* key)
{
    std::vector<std::string> texts;
    for (const json& item : arrayOf(map, key)) {
        texts.push_back(item.get<std::string>());
    }
    return texts;
}

class Bencode {
public:
    explicit Bencode(const Bytes& bytes) : bytes_(bytes) {}

    // The value of key in the top dictionary, as raw string bytes; none if absent.
    std::optional<Bytes> topString(std::string_view key)
    {
        expect('d');
        while (peek() != 'e') {
            const Bytes name = string();
            if (std::string_view(reinterpret_cast<const char*>(name.data()), name.size()) == key && peek() != 'd'
                && peek() != 'l' && peek() != 'i') {
                return string();
            }
            skip(1);
        }
        return std::nullopt;
    }

private:
    char peek() const
    {
        if (at_ >= bytes_.size()) {
            throw std::invalid_argument("bencode: cut short");
        }
        return static_cast<char>(bytes_[at_]);
    }

    void expect(const char c)
    {
        if (peek() != c) {
            throw std::invalid_argument("bencode: not what the tracker answers");
        }
        ++at_;
    }

    std::uint64_t digits(const char end)
    {
        std::uint64_t value = 0;
        bool any = false;
        while (peek() != end) {
            const char c = peek();
            if (c < '0' || c > '9' || value > (UINT64_MAX - 9) / 10) {
                throw std::invalid_argument("bencode: a bad number");
            }
            value = value * 10 + static_cast<std::uint64_t>(c - '0');
            any = true;
            ++at_;
        }
        if (!any) {
            throw std::invalid_argument("bencode: an empty number");
        }
        ++at_;
        return value;
    }

    Bytes string()
    {
        const std::uint64_t length = digits(':');
        if (length > bytes_.size() - at_) {
            throw std::invalid_argument("bencode: a string past the end");
        }
        Bytes value(bytes_.begin() + static_cast<std::ptrdiff_t>(at_),
            bytes_.begin() + static_cast<std::ptrdiff_t>(at_ + length));
        at_ += length;
        return value;
    }

    void skip(const std::size_t depth)
    {
        if (depth > kMaxBencodeDepth) {
            throw std::invalid_argument("bencode: nested too deep");
        }
        const char c = peek();
        if (c == 'i') {
            ++at_;
            if (peek() == '-') {
                ++at_;
            }
            (void)digits('e');
        } else if (c == 'l' || c == 'd') {
            ++at_;
            while (peek() != 'e') {
                if (c == 'd') {
                    (void)string();
                }
                skip(depth + 1);
            }
            ++at_;
        } else {
            (void)string();
        }
    }

    const Bytes& bytes_;
    std::size_t at_ = 0;
};

std::string percentBytes(const Bytes& bytes)
{
    return percentEncode(std::string(bytes.begin(), bytes.end()));
}

}  // namespace

i2p::TorrentHash catalogHash()
{
    const Bytes digest = sha256(Bytes(kCatalogHashLabel, kCatalogHashLabel + sizeof(kCatalogHashLabel) - 1));
    i2p::TorrentHash hash{};
    std::copy_n(digest.begin(), hash.size(), hash.begin());
    return hash;
}

Bytes encodeSummary(const Summary& summary)
{
    json buckets = json::array();
    for (const Bytes& bucket : summary.buckets) {
        buckets.push_back(binary(bucket));
    }
    json value = {{"count", summary.count}, {"buckets", buckets}};
    if (summary.floor.has_value()) {
        value["floor"] = floorJson(*summary.floor);
    }
    return registry::canonicalCbor(value);
}

Summary decodeSummary(const Bytes& bytes)
{
    const json value = registry::parseCanonicalCbor(bytes);
    const json& map = requireMap(value, {"count", "buckets"}, {"floor"});
    const json& buckets = arrayOf(map, "buckets");
    if (buckets.size() != kBuckets) {
        throw std::invalid_argument("a summary has 256 buckets");
    }
    Summary summary;
    summary.count = numberOf(map, "count");
    for (std::size_t i = 0; i < kBuckets; ++i) {
        summary.buckets[i] = bytesOf(buckets[i]);
        if (summary.buckets[i].size() != kBucketBytes) {
            throw std::invalid_argument("a bucket is 32 bytes");
        }
    }
    if (map.contains("floor")) {
        summary.floor = floorFrom(map.at("floor"));
    }
    return summary;
}

Bytes encodeIdsRequest(const std::vector<std::size_t>& buckets)
{
    json list = json::array();
    for (const std::size_t bucket : buckets) {
        list.push_back(bucket);
    }
    return registry::canonicalCbor({{"buckets", list}});
}

std::vector<std::size_t> decodeIdsRequest(const Bytes& bytes)
{
    const json value = registry::parseCanonicalCbor(bytes);
    const json& list = arrayOf(requireMap(value, {"buckets"}), "buckets");
    if (list.size() > kBuckets) {
        throw std::invalid_argument("an ids request names at most 256 buckets");
    }
    std::bitset<kBuckets> seen;
    std::vector<std::size_t> buckets;
    for (const json& item : list) {
        const std::uint64_t bucket = item.get<std::uint64_t>();
        if (bucket >= kBuckets) {
            throw std::invalid_argument("a bucket is 0 to 255");
        }
        if (seen.test(static_cast<std::size_t>(bucket))) {
            throw std::invalid_argument("an ids request names a bucket twice");
        }
        seen.set(static_cast<std::size_t>(bucket));
        buckets.push_back(static_cast<std::size_t>(bucket));
    }
    return buckets;
}

Bytes encodeIds(const std::vector<Item>& items)
{
    json list = json::array();
    for (const Item& item : items) {
        list.push_back(json::array({binary(item.account), item.seq, binary(item.hash)}));
    }
    return registry::canonicalCbor({{"items", list}});
}

std::vector<Item> decodeIds(const Bytes& bytes)
{
    const json value = registry::parseCanonicalCbor(bytes, kMaxIdsValues);
    std::vector<Item> items;
    for (const json& item : arrayOf(requireMap(value, {"items"}), "items")) {
        if (!item.is_array() || item.size() != 3) {
            throw std::invalid_argument("an item is account, seq and hash");
        }
        items.push_back(Item{bytesOf(item[0]), item[1].get<std::uint64_t>(), bytesOf(item[2])});
    }
    return items;
}

Bytes encodeFetchRequest(const std::vector<Bytes>& accounts)
{
    json list = json::array();
    for (const Bytes& account : accounts) {
        list.push_back(binary(account));
    }
    return registry::canonicalCbor({{"accounts", list}});
}

std::vector<Bytes> decodeFetchRequest(const Bytes& bytes)
{
    const json value = registry::parseCanonicalCbor(bytes);
    std::vector<Bytes> accounts;
    for (const json& item : arrayOf(requireMap(value, {"accounts"}), "accounts")) {
        accounts.push_back(bytesOf(item));
    }
    if (accounts.size() > kFetchBatch) {
        throw std::invalid_argument("a fetch asks for at most 64 accounts");
    }
    return accounts;
}

Bytes encodeListings(const std::vector<Bytes>& listings)
{
    json list = json::array();
    for (const Bytes& listing : listings) {
        list.push_back(binary(listing));
    }
    return registry::canonicalCbor({{"listings", list}});
}

std::vector<Bytes> decodeListings(const Bytes& bytes)
{
    const json value = registry::parseCanonicalCbor(bytes);
    std::vector<Bytes> listings;
    for (const json& item : arrayOf(requireMap(value, {"listings"}), "listings")) {
        listings.push_back(bytesOf(item));
    }
    return listings;
}

Bytes encodePublishAnswer(const PublishAnswer& answer)
{
    json value = {{"taken", answer.taken}};
    if (!answer.refused.empty()) {
        value["refused"] = answer.refused;
        value["reason"] = answer.reason;
    }
    if (answer.floor.has_value()) {
        value["floor"] = floorJson(*answer.floor);
    }
    return registry::canonicalCbor(value);
}

PublishAnswer decodePublishAnswer(const Bytes& bytes)
{
    const json value = registry::parseCanonicalCbor(bytes);
    const json& map = requireMap(value, {"taken"}, {"refused", "reason", "floor"});
    PublishAnswer answer;
    answer.taken = map.at("taken").get<bool>();
    if (map.contains("refused")) {
        answer.refused = textOf(map, "refused");
        answer.reason = map.contains("reason") ? textOf(map, "reason") : std::string();
    }
    if (map.contains("floor")) {
        answer.floor = floorFrom(map.at("floor"));
    }
    return answer;
}

Bytes encodeSearchRequest(const SearchRequest& request)
{
    return registry::canonicalCbor({{"q", request.query}, {"limit", request.limit}});
}

SearchRequest decodeSearchRequest(const Bytes& bytes)
{
    const json value = registry::parseCanonicalCbor(bytes);
    const json& map = requireMap(value, {"q"}, {"limit"});
    SearchRequest request;
    request.query = textOf(map, "q");
    if (map.contains("limit")) {
        request.limit = static_cast<std::size_t>(std::min<std::uint64_t>(numberOf(map, "limit"), kSearchResults));
    }
    return request;
}

Bytes encodeSearchAnswer(const SearchAnswer& answer)
{
    json results = json::array();
    for (const Found& found : answer.results) {
        results.push_back({{"listing", binary(found.listing)}, {"age", found.age}});
    }
    return registry::canonicalCbor({{"results", results}, {"nodes", textList(answer.nodes)}});
}

SearchAnswer decodeSearchAnswer(const Bytes& bytes)
{
    const json value = registry::parseCanonicalCbor(bytes);
    const json& map = requireMap(value, {"results", "nodes"});
    SearchAnswer answer;
    for (const json& item : arrayOf(map, "results")) {
        const json& found = requireMap(item, {"listing", "age"});
        answer.results.push_back(Found{binaryOf(found, "listing"), numberOf(found, "age")});
    }
    answer.nodes = textsOf(map, "nodes");
    return answer;
}

Bytes encodeHello(const Hello& hello)
{
    return registry::canonicalCbor(json{{"address", hello.address}});
}

Hello decodeHello(const Bytes& bytes)
{
    const json value = registry::parseCanonicalCbor(bytes);
    const json& map = requireMap(value, {"address"});
    return Hello{textOf(map, "address")};
}

Bytes encodeHelloAnswer(const HelloAnswer& answer)
{
    return registry::canonicalCbor(json{{"nodes", textList(answer.nodes)}});
}

HelloAnswer decodeHelloAnswer(const Bytes& bytes)
{
    const json value = registry::parseCanonicalCbor(bytes);
    const json& map = requireMap(value, {"nodes"});
    return HelloAnswer{textsOf(map, "nodes")};
}

std::vector<std::string> queryTerms(const std::string_view query)
{
    std::vector<std::string> terms;
    std::string_view rest = query;
    while (!rest.empty()) {
        const std::size_t start = rest.find_first_not_of(' ');
        if (start == std::string_view::npos) {
            break;
        }
        rest.remove_prefix(start);
        const std::size_t end = rest.find(' ');
        const std::string_view term = rest.substr(0, end);
        rest = end == std::string_view::npos ? std::string_view() : rest.substr(end);
        const std::optional<std::size_t> chars = plainCodePoints(term);
        if (!chars.has_value()) {
            throw std::invalid_argument("a query is plain text");
        }
        if (*chars < kQueryMinChars) {
            throw std::invalid_argument("a word of a query is at least 2 characters");
        }
        terms.emplace_back(term);
    }
    if (terms.empty() || terms.size() > kQueryMaxTerms) {
        throw std::invalid_argument("a query is 1 to 8 words");
    }
    return terms;
}

std::string announceTarget(const std::string& announcePath, const i2p::TorrentHash& infoHash, const Bytes& peerId,
    const std::string_view event, const std::string_view ownBase64)
{
    std::string target = announcePath + (announcePath.find('?') == std::string::npos ? "?" : "&");
    target += "info_hash=" + percentBytes(Bytes(infoHash.begin(), infoHash.end()));
    target += "&peer_id=" + percentBytes(peerId);
    target += "&port=" + std::to_string(kAnnouncedPort);
    target += "&uploaded=0&downloaded=0&left=0&compact=1";
    if (!ownBase64.empty()) {
        target += "&ip=" + percentEncode(std::string(ownBase64) + kI2pSuffix);
    }
    if (!event.empty()) {
        target += "&event=" + std::string(event);
    }
    return target;
}

std::vector<std::string> announcedPeers(const Bytes& body)
{
    Bencode reader(body);
    const std::optional<Bytes> peers = reader.topString("peers");
    if (!peers.has_value()) {
        throw std::invalid_argument("the tracker named no peers");
    }
    if (peers->size() % kI2pHashBytes != 0) {
        throw std::invalid_argument("compact I2P peers are 32 bytes each");
    }
    std::vector<std::string> hosts;
    for (std::size_t at = 0; at < peers->size(); at += kI2pHashBytes) {
        hosts.push_back(toBase32(Bytes(peers->begin() + static_cast<std::ptrdiff_t>(at),
                            peers->begin() + static_cast<std::ptrdiff_t>(at + kI2pHashBytes)))
            + kB32Suffix);
    }
    return hosts;
}

std::vector<Tracker> trackers()
{
    constexpr std::string_view kScheme = "http://";
    std::vector<Tracker> found;
    for (const std::string_view url : kTrackers) {
        const std::size_t pathAt = url.find('/', kScheme.size());
        if (!url.starts_with(kScheme) || pathAt == std::string_view::npos) {
            throw std::logic_error("a tracker is not an http announce URL");
        }
        found.push_back(Tracker{std::string(url.substr(kScheme.size(), pathAt - kScheme.size())),
            std::string(url.substr(pathAt))});
    }
    return found;
}

namespace {

class ExchangeDeadline {
public:
    ExchangeDeadline(i2p::Stream& stream, const std::chrono::seconds limit)
        : watch_([&stream, limit](const std::stop_token& stop) {
            std::mutex mutex;
            std::condition_variable_any done;
            const StopWake wake(stop, mutex, done);
            std::unique_lock<std::mutex> lock(mutex);
            if (!done.wait_for(lock, stop, limit, [&stop]() { return stop.stop_requested(); })) {
                log::info("catalog: an exchange took longer than {} s and was ended", limit.count());
                stream.close();
            }
        })
    {
    }

private:
    std::jthread watch_;
};

std::vector<std::string> askTracker(i2p::Endpoint& endpoint, const Tracker& tracker, const std::string_view event,
    const Bytes& peerId, const std::string_view ownBase64)
{
    const std::unique_ptr<i2p::Stream> stream = endpoint.connect(tracker.host, kDialTimeout);
    if (!stream) {
        throw std::runtime_error("the tracker's lease set was not found");
    }
    stream->setReadTimeout(kReadTimeout);
    const ExchangeDeadline deadline(*stream, kExchangeTimeout);
    const std::string request = buildI2pHttpRequest(
        "GET", tracker.host, announceTarget(tracker.path, catalogHash(), peerId, event, ownBase64), {}, 0);
    stream->writeAll(viewOf(request));
    const I2pHttpResponse response = readI2pHttpResponse(*stream, kMaxTrackerAnswerBytes);
    if (response.status != kStatusOk) {
        throw std::runtime_error("the tracker answered " + std::to_string(response.status));
    }
    return announcedPeers(Bytes(response.body.begin(), response.body.end()));
}

}  // namespace

std::vector<std::string> joinTracker(
    i2p::Endpoint& endpoint, const Tracker& tracker, const std::string_view event, const Bytes& peerId)
{
    return askTracker(endpoint, tracker, event, peerId, endpoint.publicBase64());
}

std::vector<std::string> peekTracker(i2p::Endpoint& endpoint, const Tracker& tracker)
{
    return askTracker(endpoint, tracker, "", randomBytes(kInfoHashBytes), {});
}

peer::RawAsk rawAskOver(
    std::shared_ptr<i2p::Endpoint> endpoint, AskWatch watch, const std::chrono::seconds exchangeTimeout)
{
    return [endpoint = std::move(endpoint), watch = std::move(watch), exchangeTimeout](const std::string& host, const std::string& method, const std::string& path,
               const Bytes& body) -> std::optional<Bytes> {
        const auto tell = [&watch, &host](const AskStep step) {
            if (watch) {
                watch(step, host);
            }
        };
        try {
            tell(AskStep::eConnecting);
            const std::unique_ptr<i2p::Stream> stream = endpoint->connect(host, kDialTimeout);
            if (!stream) {
                log::info("catalog: {} has no lease set", log::redact(host));
                return std::nullopt;
            }
            stream->setReadTimeout(kReadTimeout);
            const ExchangeDeadline deadline(*stream, exchangeTimeout);
            const std::string head = buildI2pHttpRequest(method, host, path, {}, body.size());
            stream->writeAll(viewOf(head));
            if (!body.empty()) {
                stream->writeAll(ByteView(body.data(), body.size()));
            }
            tell(AskStep::eWaiting);
            const I2pHttpResponse response = readI2pHttpResponse(*stream, kMaxAnswerBytes);
            if (response.status != kStatusOk) {
                log::info("catalog: {} answered {} to {}", log::redact(host), response.status, path);
                return std::nullopt;
            }
            return Bytes(response.body.begin(), response.body.end());
        } catch (const std::exception& error) {
            log::info("catalog: {} for {}: {}", path, log::redact(host), error.what());
            return std::nullopt;
        }
    };
}

}  // namespace bazarish::catalog
