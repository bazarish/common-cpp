// Bazarish project (c) 2026
#include "bazarish/CatalogStore.hpp"

#include "CatalogFixture.hpp"
#include "TestUtil.hpp"

#include <filesystem>

using namespace catalogtest;

namespace {

constexpr std::size_t kSmallCapacity = 2;
constexpr std::uint64_t kLater = kNow + kMinReissueSeconds;
constexpr std::uint16_t kDhtPort = 7001;
constexpr std::size_t kFileTagBytes = 8;

std::filesystem::path freshFile(const std::string& name)
{
    const std::filesystem::path file = std::filesystem::temp_directory_path() / ("bazarish-" + name + "-" + toHex(randomBytes(kFileTagBytes)));
    std::filesystem::remove(file);
    return file;
}

struct FileGuard {
    std::filesystem::path file;
    ~FileGuard()
    {
        for (const char* suffix : {"", "-wal", "-shm"}) {
            std::filesystem::remove(file.string() + suffix);
        }
    }
};

Bytes listingOf(const Account& account, const std::string& name, const std::string& about,
    const std::uint64_t seq = 1, const std::uint64_t issuedAt = kNow)
{
    ListingParts parts = account.parts(seq, issuedAt);
    parts.body.name = name;
    parts.body.about = about;
    return issueListing(account.root, parts);
}

Bytes accountRaw(const Account& account)
{
    return keyIdOf(publicKeyOf(account.root));
}

void checkTakeAndSearch(const Registry& registry)
{
    const FileGuard guard{freshFile("store")};
    const Account tea(kFirstAccount);
    const Account chess(kSecondAccount);
    {
        CatalogStore store(guard.file, registry.root());
        const Bytes teaWire = listingOf(tea, "Tea lovers", "Green and black");
        CHECK(store.take(teaWire, kNow).taken);
        CHECK(store.take(listingOf(chess, "Chess club", "Blitz every night"), kNow).taken);
        CHECK(store.count() == 2);
        CHECK(store.take(teaWire, kNow).taken);
        CHECK(store.count() == 2);

        CHECK(store.search({"tea"}, kSearchResults, kNow).size() == 1);
        CHECK(store.search({"BLI"}, kSearchResults, kNow).size() == 1);
        CHECK(store.search({"chess", "night"}, kSearchResults, kNow).size() == 1);
        CHECK(store.search({"chess", "green"}, kSearchResults, kNow).empty());
        CHECK(store.search({"\"quoted"}, kSearchResults, kNow).empty());

        const PublishAnswer soon = store.take(listingOf(tea, "Tea lovers", "Oolong", 2, kLater - 1), kLater - 1);
        CHECK(!soon.taken && soon.refused == kRefusedSoon);
        CHECK(store.take(listingOf(tea, "TEA LOVERS", "Oolong", 2, kLater), kLater).taken);
        CHECK(store.search({"green"}, kSearchResults, kNow).empty());
        const std::vector<Found> renamedSame = store.search({"oolong"}, kSearchResults, kNow);
        CHECK(renamedSame.size() == 1 && renamedSame[0].age == kNow);

        const PublishAnswer stale = store.take(teaWire, kLater);
        CHECK(!stale.taken && stale.refused == kRefusedStale);
        const PublishAnswer bad = store.take(Bytes{1, 2, 3}, kLater);
        CHECK(!bad.taken && bad.refused == kRefusedBad);

        CHECK(store.take(listingOf(tea, "Coffee lovers", "Oolong", 3, kLater + kMinReissueSeconds),
            kLater + kMinReissueSeconds).taken);
        const std::vector<Found> renamed = store.search({"coffee"}, kSearchResults, kNow);
        CHECK(renamed.size() == 1 && renamed[0].age == kLater + kMinReissueSeconds);
    }

    CatalogStore reopened(guard.file, registry.root());
    CHECK(reopened.count() == 2);
    CHECK(reopened.search({"coffee"}, kSearchResults, kNow).size() == 1);
}

void checkRemovalAndSweep(const Registry& registry)
{
    const FileGuard guard{freshFile("sweep")};
    const Account tea(kFirstAccount);
    CatalogStore store(guard.file, registry.root());
    const Bytes wire = listingOf(tea, "Tea lovers", "Green");
    CHECK(store.take(wire, kNow).taken);
    CHECK(store.summary().buckets[accountRaw(tea).front()] == checkListing(wire, registry.root(), kNow).hash);
    ListingParts removal = tea.parts(2, kNow + 1);
    removal.body = ListingBody{Kind::eGroup, "", "", "", {}, 2, kNow + 1, true};
    CHECK(store.take(issueListing(tea.root, removal), kNow + 1).taken);
    CHECK(store.count() == 1);
    CHECK(store.search({"tea"}, kSearchResults, kNow).empty());
    CHECK(store.sweep(kNow + kRemovalKeepSeconds) == 0);
    CHECK(store.sweep(kNow + 1 + kRemovalKeepSeconds) == 1);
    CHECK(store.count() == 0);
    for (const Bytes& bucket : store.summary().buckets) {
        CHECK(bucket == Bytes(kBucketBytes, 0));
    }
}

void checkReconciliation(const Registry& registry)
{
    const FileGuard first{freshFile("first")};
    const FileGuard second{freshFile("second")};
    CatalogStore a(first.file, registry.root());
    CatalogStore b(second.file, registry.root());
    const Account tea(kFirstAccount);
    const Account chess(kSecondAccount);
    const Bytes teaWire = listingOf(tea, "Tea lovers", "Green");
    CHECK(a.take(teaWire, kNow).taken);
    CHECK(a.take(listingOf(chess, "Chess club", "Blitz"), kNow).taken);
    CHECK(b.take(teaWire, kNow).taken);

    const Summary sa = a.summary();
    const Summary sb = b.summary();
    std::vector<std::size_t> differ;
    for (std::size_t i = 0; i < kBuckets; ++i) {
        if (sa.buckets[i] != sb.buckets[i]) {
            differ.push_back(i);
        }
    }
    CHECK(differ.size() == 1);
    CHECK(differ[0] == accountRaw(chess).front());
    std::vector<Bytes> wanted;
    for (const Item& item : a.items(differ, kNow)) {
        if (b.wants(item)) {
            wanted.push_back(item.account);
        }
    }
    CHECK(wanted.size() == 1);
    for (const Bytes& wire : a.listings(wanted, kNow)) {
        CHECK(b.take(wire, kNow).taken);
    }
    CHECK(a.summary().buckets == b.summary().buckets);
    CHECK(a.items(differ, kNow + kListingLifetimeSeconds - catalog::kClockSkewSeconds).empty());
    CHECK(a.listings(wanted, kNow + kListingLifetimeSeconds - catalog::kClockSkewSeconds).empty());
    CHECK(a.search({"tea"}, kSearchResults, kNow + kListingLifetimeSeconds).empty());
    CHECK(!b.wants(Item{accountRaw(tea), 1, Bytes(kBucketBytes, 0xff)}));
    CHECK(b.wants(Item{accountRaw(tea), 1, Bytes(kBucketBytes, 0)}));
    CHECK(b.wants(Item{accountRaw(tea), 2, Bytes(kBucketBytes, 0xff)}));
}

void checkFullCatalog()
{
    Registry registry;
    const FileGuard guard{freshFile("full")};
    const Account first(kFirstAccount);
    const Account second(kSecondAccount);
    const Account third(kThirdAccount);
    const Account named(kFourthAccount);
    CatalogStore store(guard.file, registry.root(), kSmallCapacity);

    const CheckedListing a = checkListing(listingOf(first, "First", ""), registry.root(), kNow);
    const CheckedListing b = checkListing(listingOf(second, "Second", ""), registry.root(), kNow);
    const CheckedListing c = checkListing(listingOf(third, "Third", ""), registry.root(), kNow);
    CHECK(store.take(a.wire, kNow).taken);
    CHECK(store.take(b.wire, kNow).taken);
    CHECK(store.summary().floor.has_value());

    const KeptKey lastKey = keptBefore(keptKeyOf(a), keptKeyOf(b)) ? keptKeyOf(b) : keptKeyOf(a);
    const PublishAnswer answer = store.take(c.wire, kNow);
    if (keptBefore(keptKeyOf(c), lastKey)) {
        CHECK(answer.taken);
    } else {
        CHECK(!answer.taken && answer.refused == kRefusedFull);
        CHECK(answer.floor.has_value() && answer.floor->pow == lastKey.pow);
    }
    CHECK(store.count() == kSmallCapacity);

    const AliasQuery alias{"tea"};
    registry.bind(alias, named.invite());
    ListingParts parts = named.parts();
    parts.body.aliases = {alias};
    parts.heads = {registry.head(kNow)};
    parts.proofs = {registry.proof(alias, 0)};
    CHECK(store.take(issueListing(named.root, parts), kNow).taken);
    CHECK(store.count() == kSmallCapacity);
    const Summary summary = store.summary();
    CHECK(summary.floor.has_value() && summary.floor->weight == 0);
    const std::vector<Found> top = store.search({"tea"}, kSearchResults, kNow);
    CHECK(top.size() == 1);
}

void checkPeers(const Registry& registry)
{
    const FileGuard guard{freshFile("peers")};
    CatalogStore store(guard.file, registry.root());
    store.notePeer(Peer{"a.b32.i2p#fa", i2p::DhtNode{"a.b32.i2p", kDhtPort}}, kNow);
    store.notePeer(Peer{"b.b32.i2p#fb", std::nullopt}, kNow);
    store.notePeer(Peer{"a.b32.i2p#fa", std::nullopt}, kNow);
    std::vector<Peer> peers = store.peers(kKnownNodes, kNow);
    CHECK(peers.size() == 2);
    for (const Peer& peer : peers) {
        CHECK((peer.address == "a.b32.i2p#fa") == peer.dht.has_value());
    }
    store.peerServedBad("a.b32.i2p#fa", kNow);
    CHECK(store.peers(kKnownNodes, kNow).size() == 1);
    CHECK(store.peers(kKnownNodes, kNow + kBadNodeSeconds).size() == 2);
    for (std::size_t i = 0; i < kNodeFailures; ++i) {
        store.peerFailed("b.b32.i2p#fb");
    }
    CHECK(store.peers(kKnownNodes, kNow + kBadNodeSeconds).size() == 1);
}

void checkSkeleton()
{
    CHECK(nameSkeleton("Tea Club") == nameSkeleton("tea club"));
    CHECK(nameSkeleton("Cоffее") == nameSkeleton("Coffee"));
    CHECK(nameSkeleton("Tea") != nameSkeleton("Coffee"));
}

}  // namespace

int main()
try {
    const Registry registry;
    checkSkeleton();
    checkTakeAndSearch(registry);
    checkRemovalAndSweep(registry);
    checkReconciliation(registry);
    checkFullCatalog();
    checkPeers(registry);
    return 0;
} catch (...) {
    return testutil::failed();
}
