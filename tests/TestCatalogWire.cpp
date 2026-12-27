// Bazarish project (c) 2026
#include "bazarish/CatalogWire.hpp"

#include "bazarish/Crypto.hpp"
#include "bazarish/I2pAddress.hpp"
#include "bazarish/Trackers.hpp"

#include "FakeGateway.hpp"
#include "TestUtil.hpp"

#include <chrono>
#include <string>
#include <thread>

using namespace bazarish;
using namespace bazarish::catalog;

namespace {

constexpr std::size_t kHashBytes = 32;
constexpr std::uint64_t kSeq = 4;
constexpr std::chrono::seconds kShortExchange{2};
constexpr std::chrono::seconds kEndedWithin{3};
constexpr std::chrono::milliseconds kDripEvery{100};
constexpr std::uint64_t kAge = 1'900'000'000;

std::string text(const Bytes& bytes)
{
    return std::string(bytes.begin(), bytes.end());
}

Bytes bytes(const std::string& text)
{
    return Bytes(text.begin(), text.end());
}

void checkTrackerAnswer()
{
    const Bytes first(kHashBytes, 0x11);
    const Bytes second(kHashBytes, 0x22);
    const std::string peers = text(first) + text(second);
    const std::string body = "d8:completei2e10:incompletei0e8:intervali1800e5:peers"
        + std::to_string(peers.size()) + ":" + peers + "e";
    const std::vector<std::string> hosts = announcedPeers(bytes(body));
    CHECK(hosts.size() == 2);
    CHECK(hosts[0] == toBase32(first) + ".b32.i2p");
    CHECK(hosts[1] == toBase32(second) + ".b32.i2p");

    CHECK(announcedPeers(bytes("d8:intervali1800e5:peers0:e")).empty());
    CHECK_THROWS(announcedPeers(bytes("d14:failure reason6:closede")));
    CHECK_THROWS(announcedPeers(bytes("d5:peers3:abce")));
    CHECK_THROWS(announcedPeers(bytes("d5:peers40:short")));
    CHECK_THROWS(announcedPeers(bytes("d5:peersl")));
    CHECK_THROWS(announcedPeers(bytes("")));
}

void checkTrackers()
{
    const std::vector<catalog::Tracker> parsed = catalog::trackers();
    CHECK(parsed.size() == kTrackers.size());
    for (std::size_t i = 0; i < parsed.size(); ++i) {
        CHECK(isB32I2pHost(parsed[i].host));
        CHECK("http://" + parsed[i].host + parsed[i].path == kTrackers[i]);
    }
}

void checkAnnounceTarget()
{
    const Bytes peerId(kInfoHashBytes, 'A');
    const std::string target = announceTarget("/announce.php", catalogHash(), peerId, "stopped", "Ab-~");
    CHECK(target.starts_with("/announce.php?info_hash=%"));
    CHECK(target.find("&peer_id=AAAAAAAAAAAAAAAAAAAA") != std::string::npos);
    CHECK(target.find("&compact=1") != std::string::npos);
    CHECK(target.find("&ip=Ab-~.i2p&") != std::string::npos);
    CHECK(target.ends_with("&event=stopped"));
    CHECK(announceTarget("/a?passkey=x", catalogHash(), peerId, "", "Ab-~").starts_with("/a?passkey=x&info_hash="));
    CHECK(announceTarget("/a", catalogHash(), peerId, "", "Ab-~").find("event") == std::string::npos);
    CHECK(announceTarget("/a", catalogHash(), peerId, "", "").find("&ip=") == std::string::npos);

    const Bytes label = sha256(bytes("bazarish catalog v1"));
    const i2p::TorrentHash hash = catalogHash();
    CHECK(Bytes(hash.begin(), hash.end()) == Bytes(label.begin(), label.begin() + kInfoHashBytes));
}

void checkRoundTrips()
{
    Summary summary;
    summary.count = 2;
    for (std::size_t i = 0; i < kBuckets; ++i) {
        summary.buckets[i] = Bytes(kBucketBytes, static_cast<unsigned char>(i));
    }
    summary.floor = Floor{1500, Bytes(kBucketBytes, 1)};
    const Summary back = decodeSummary(encodeSummary(summary));
    CHECK(back.count == 2);
    CHECK(back.buckets == summary.buckets);
    CHECK(back.floor.has_value() && back.floor->weight == 1500 && back.floor->pow == summary.floor->pow);
    summary.floor.reset();
    CHECK(!decodeSummary(encodeSummary(summary)).floor.has_value());

    CHECK(decodeIdsRequest(encodeIdsRequest({0, 7, 255})) == std::vector<std::size_t>({0, 7, 255}));
    CHECK_THROWS(decodeIdsRequest(encodeIdsRequest({kBuckets})));

    const std::vector<Item> items = decodeIds(encodeIds({Item{Bytes(kHashBytes, 3), kSeq, Bytes(kHashBytes, 4)}}));
    CHECK(items.size() == 1 && items[0].account == Bytes(kHashBytes, 3) && items[0].seq == kSeq);

    const std::vector<Bytes> accounts(kFetchBatch, Bytes(kHashBytes, 5));
    CHECK(decodeFetchRequest(encodeFetchRequest(accounts)) == accounts);
    std::vector<Bytes> tooMany = accounts;
    tooMany.push_back(Bytes(kHashBytes, 6));
    CHECK_THROWS(decodeFetchRequest(encodeFetchRequest(tooMany)));
    CHECK(decodeListings(encodeListings({bytes("one"), bytes("two")})).size() == 2);

    PublishAnswer full;
    full.refused = kRefusedFull;
    full.reason = "the catalog is full";
    full.floor = Floor{0, Bytes(kBucketBytes, 9)};
    const PublishAnswer fullBack = decodePublishAnswer(encodePublishAnswer(full));
    CHECK(!fullBack.taken && fullBack.refused == kRefusedFull && fullBack.floor.has_value());
    CHECK(decodePublishAnswer(encodePublishAnswer(PublishAnswer{true, {}, {}, std::nullopt})).taken);

    CHECK(decodeSearchRequest(encodeSearchRequest({"tea club", kSearchResults + 1})).limit == kSearchResults);
    SearchAnswer found;
    found.results.push_back(Found{bytes("listing"), kAge});
    found.nodes = {"a.b32.i2p#fp"};
    const SearchAnswer foundBack = decodeSearchAnswer(encodeSearchAnswer(found));
    CHECK(foundBack.results.size() == 1 && foundBack.results[0].age == kAge && foundBack.nodes == found.nodes);

    CHECK(decodeHello(encodeHello(Hello{"a.b32.i2p#fp"})).address == "a.b32.i2p#fp");
    const HelloAnswer answer = decodeHelloAnswer(encodeHelloAnswer(HelloAnswer{{"b.b32.i2p#fp"}}));
    CHECK(answer.nodes == std::vector<std::string>({"b.b32.i2p#fp"}));
}

void checkQueryTerms()
{
    CHECK(queryTerms("tea club") == std::vector<std::string>({"tea", "club"}));
    CHECK(queryTerms("  чай   клуб ") == std::vector<std::string>({"чай", "клуб"}));
    CHECK_THROWS(queryTerms(""));
    CHECK_THROWS(queryTerms("   "));
    CHECK_THROWS(queryTerms("a club"));
    CHECK_THROWS(queryTerms("tea\nclub"));
    CHECK_THROWS(queryTerms("aa bb cc dd ee ff gg hh ii"));
    CHECK(queryTerms("aa bb cc dd ee ff gg hh").size() == kQueryMaxTerms);
}

void checkSlowAnswer()
{
    http::Server server(http::Server::Options{});
    test::FakeGateway fake;
    fake.answerStreams();
    i2p::RouterConfig config;
    config.backend = i2p::Backend::eGateway;
    config.gatewayHost = "127.0.0.1";
    config.gatewayPort = fake.start(server);
    config.gatewayPath = test::kFakeGatewayPath;
    config.gatewayFingerprint = fake.fingerprint();
    config.gatewayTls = false;
    i2p::Router router(config);
    router.start();
    i2p::EndpointConfig asking;
    asking.published = false;
    const peer::RawAsk ask = rawAskOver(router.createEndpoint(asking), {}, kShortExchange);
    {
        const std::jthread drip([&fake](const std::stop_token& stop) {
            while (!stop.stop_requested()) {
                fake.sayToStreams(bytes("H"));
                std::this_thread::sleep_for(kDripEvery);
            }
        });
        const auto asked = std::chrono::steady_clock::now();
        CHECK(!ask(test::kFakeGatewayHost, "GET", kSummaryPath, {}).has_value());
        CHECK(std::chrono::steady_clock::now() - asked < kShortExchange + kEndedWithin);
    }
    router.stop();
    server.stop();
}

}  // namespace

int main()
try {
    checkTrackerAnswer();
    checkTrackers();
    checkAnnounceTarget();
    checkRoundTrips();
    checkQueryTerms();
    checkSlowAnswer();
    return 0;
} catch (...) {
    return testutil::failed();
}
