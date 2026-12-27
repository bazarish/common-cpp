// Bazarish project (c) 2026
#include "bazarish/CatalogNode.hpp"

#include "bazarish/HttpClient.hpp"
#include "bazarish/HttpResponses.hpp"

#include "CatalogFixture.hpp"
#include "FakeSamRouter.hpp"
#include "TestUtil.hpp"

#include <sys/resource.h>

#include <chrono>
#include <csignal>
#include <filesystem>

using namespace catalogtest;

namespace {

constexpr char kLocalHost[] = "127.0.0.1";
constexpr std::size_t kFileTagBytes = 8;
constexpr std::chrono::seconds kStopsWithin{3};

struct TempStore {
    explicit TempStore(const Registry& registry)
        : file(std::filesystem::temp_directory_path() / ("bazarish-node-" + toHex(randomBytes(kFileTagBytes))))
        , store(file, registry.root())
    {
    }
    ~TempStore()
    {
        for (const char* suffix : {"", "-wal", "-shm"}) {
            std::filesystem::remove(file.string() + suffix);
        }
    }
    std::filesystem::path file;
    CatalogStore store;
};

Bytes listingOf(const Account& account, const std::string& name)
{
    ListingParts parts = account.parts();
    parts.body.name = name;
    return issueListing(account.root, parts);
}

class Served {
public:
    explicit Served(CatalogStore& store)
        : api_(store, [] { return kNow; },
              CatalogApi::Self{[this](const std::string& host) { heard.push_back(host); }})
        , server_(http::Server::Options{})
    {
        api_.mount(server_);
        port_ = server_.start();
    }
    ~Served() { server_.stop(); }

    std::optional<Bytes> ask(const std::string& path, const Bytes& body) const
    {
        const http::ClientRequest request{body.empty() ? "GET" : "POST", path, {}, std::string(body.begin(), body.end()),
            "application/octet-stream"};
        const http::ClientResponse response = http::request(kLocalHost, port_, request, http::ClientOptions{});
        if (response.status != http::kStatusOk) {
            return std::nullopt;
        }
        return Bytes(response.body.begin(), response.body.end());
    }

    std::vector<std::string> heard;

private:
    CatalogApi api_;
    http::Server server_;
    int port_ = 0;
};

void checkApi(const Registry& registry)
{
    TempStore held(registry);
    Served served(held.store);
    const Account tea(kFirstAccount);

    const std::optional<Bytes> published = served.ask(kPublishPath, listingOf(tea, "Tea lovers"));
    CHECK(published.has_value() && decodePublishAnswer(*published).taken);
    const std::optional<Bytes> refused = served.ask(kPublishPath, Bytes{1, 2, 3});
    CHECK(refused.has_value() && decodePublishAnswer(*refused).refused == kRefusedBad);

    const std::optional<Bytes> found = served.ask(kSearchPath, encodeSearchRequest({"tea", kSearchResults}));
    CHECK(found.has_value() && decodeSearchAnswer(*found).results.size() == 1);
    CHECK(!served.ask(kSearchPath, encodeSearchRequest({"t", kSearchResults})).has_value());
    CHECK(!served.ask(kSearchPath, Bytes{0xff}).has_value());

    const std::string other = peer::formatAddress(peer::Address{kDest, tea.root.fingerprint()});
    CHECK(!served.ask(kHelloPath, encodeHello(Hello{"other#" + tea.root.fingerprint()})).has_value());
    const std::optional<Bytes> hello = served.ask(kHelloPath, encodeHello(Hello{other}));
    CHECK(hello.has_value());
    CHECK(decodeHelloAnswer(*hello).nodes.empty());
    CHECK(served.heard == std::vector<std::string>({kDest}));
}

void checkReconcile(const Registry& registry)
{
    TempStore ours(registry);
    TempStore theirs(registry);
    const Account tea(kFirstAccount);
    const Account chess(kSecondAccount);
    const Bytes teaWire = listingOf(tea, "Tea lovers");
    CHECK(ours.store.take(teaWire, kNow).taken);
    CHECK(theirs.store.take(teaWire, kNow).taken);
    CHECK(theirs.store.take(listingOf(chess, "Chess club"), kNow).taken);

    const Served served(theirs.store);
    const Ask ask = [&served](const std::string& path, const Bytes& body) { return served.ask(path, body); };
    const Clock now = [] { return kNow; };
    const Reconciled first = reconcileWith(ours.store, ask, now);
    CHECK(first.end == ReconcileEnd::eDone && first.differ == 1 && first.taken == 1);
    CHECK(ours.store.summary().buckets == theirs.store.summary().buckets);
    const Reconciled second = reconcileWith(ours.store, ask, now);
    CHECK(second.end == ReconcileEnd::eDone && second.differ == 0 && second.taken == 0);

    TempStore fresh(registry);
    const Ask lying = [&served](const std::string& path, const Bytes& body) -> std::optional<Bytes> {
        if (path != kFetchPath) {
            return served.ask(path, body);
        }
        std::vector<Bytes> listings = decodeListings(*served.ask(path, body));
        listings.front()[listings.front().size() / 2] ^= 1;
        return encodeListings(listings);
    };
    CHECK(reconcileWith(fresh.store, lying, now).end == ReconcileEnd::eServedBad);

    const Ask silent = [](const std::string&, const Bytes&) { return std::optional<Bytes>(); };
    CHECK(reconcileWith(fresh.store, silent, now).end == ReconcileEnd::eFailed);
    const Ask garbled = [](const std::string&, const Bytes&) { return std::optional<Bytes>(Bytes{0xff}); };
    CHECK(reconcileWith(fresh.store, garbled, now).end == ReconcileEnd::eFailed);
}

void checkKeyFile()
{
    const std::filesystem::path file
        = std::filesystem::temp_directory_path() / ("bazarish-node-key-" + toHex(randomBytes(kFileTagBytes)));
    const NodeConfig made = loadOrMakeNodeKeys(file);
    const NodeConfig loaded = loadOrMakeNodeKeys(file);
    std::filesystem::remove(file);
    CHECK(made.key->identity.fingerprint() == loaded.key->identity.fingerprint());
    CHECK(made.destination.publicBase64() == loaded.destination.publicBase64());
}

i2p::RouterConfig samAt(const samtest::FakeRouter& router)
{
    i2p::RouterConfig config;
    config.backend = i2p::Backend::eSam;
    config.samHost = kLocalHost;
    config.samControlPort = router.address().controlPort;
    return config;
}

NodeConfig nodeConfig()
{
    return NodeConfig{std::make_shared<const peer::NodeKey>(peer::makeNodeKey()), i2p::Keys::generate(), {}};
}

void checkStopWhileAPeerIsSilent(const Registry& registry)
{
    samtest::FakeRouter sam;
    sam.muteOn("STREAM CONNECT");
    i2p::Router router(samAt(sam));
    TempStore held(registry);
    held.store.notePeer(Peer{peer::formatAddress(peer::Address{kDest, Account(kFirstAccount).root.fingerprint()})}, kNow);
    CatalogNode node(router, held.store, nodeConfig(), [] { return kNow; });
    CHECK(!sam.waitForCommand("STREAM CONNECT").empty());
    const auto stopping = std::chrono::steady_clock::now();
    node.stop();
    CHECK(std::chrono::steady_clock::now() - stopping < kStopsWithin);
    CHECK(!node.failed());
}

// Past RLIMIT_FSIZE a write fails as it does on a full disk.
class NoRoomForFiles {
public:
    NoRoomForFiles()
    {
        CHECK(::getrlimit(RLIMIT_FSIZE, &before_) == 0);
        const rlimit none{0, before_.rlim_max};
        CHECK(::setrlimit(RLIMIT_FSIZE, &none) == 0);
    }
    ~NoRoomForFiles() { static_cast<void>(::setrlimit(RLIMIT_FSIZE, &before_)); }
    NoRoomForFiles(const NoRoomForFiles&) = delete;
    NoRoomForFiles& operator=(const NoRoomForFiles&) = delete;

private:
    rlimit before_{};
};

void checkFullDisk(const Registry& registry)
{
    samtest::FakeRouter sam;
    sam.setStreamStatus("STREAM STATUS RESULT=CANT_REACH_PEER\n");
    i2p::Router router(samAt(sam));
    TempStore held(registry);
    held.store.notePeer(Peer{peer::formatAddress(peer::Address{kDest, Account(kFirstAccount).root.fingerprint()})}, kNow);
    const NodeConfig config = nodeConfig();
    const NoRoomForFiles full;
    CatalogNode node(router, held.store, config, [] { return kNow; });
    CHECK(testutil::waitFor([&node]() { return node.failed(); }));
    CHECK(!node.ready());
    node.stop();
}

}  // namespace

int main()
try {
    ::signal(SIGXFSZ, SIG_IGN);
    const Registry registry;
    checkApi(registry);
    checkReconcile(registry);
    checkKeyFile();
    checkStopWhileAPeerIsSilent(registry);
    checkFullDisk(registry);
    return 0;
} catch (...) {
    return testutil::failed();
}
