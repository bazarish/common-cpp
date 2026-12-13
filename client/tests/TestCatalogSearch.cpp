// Bazarish project (c) 2026
#include "CatalogSearch.hpp"

#include "CatalogFixture.hpp"
#include "TestUtil.hpp"

using namespace catalogtest;
using bazarish::client::CatalogHit;
using bazarish::client::KnownNode;

namespace {

constexpr std::uint64_t kOlder = kNow - 3000;
constexpr std::uint64_t kMiddle = kNow - 2000;
constexpr std::uint64_t kYounger = kNow - 1000;

Bytes listingOf(const Account& account, const std::string& name, const std::uint64_t seq = 1,
    const std::uint64_t issuedAt = kNow - kMinReissueSeconds)
{
    ListingParts parts = account.parts(seq, issuedAt);
    parts.body.name = name;
    return issueListing(account.root, parts);
}

void checkRanking()
{
    Registry registry;
    const Account first(kFirstAccount);
    const Account second(kSecondAccount);
    const Account aliased(kThirdAccount);
    const Account gone(kFourthAccount);

    const AliasQuery alias{"tea"};
    registry.bind(alias, aliased.invite());
    ListingParts parts = aliased.parts();
    parts.body.aliases = {alias};
    attachAliasProofs(parts, {registry.slotAnswer(alias, kNow)});
    const Bytes aliasedWire = issueListing(aliased.root, parts);

    ListingParts removal = gone.parts(2);
    removal.body = ListingBody{Kind::eGroup, "", "", "", {}, 2, kNow, true};

    SearchAnswer one;
    one.results = {{listingOf(first, "First"), kYounger}, {listingOf(second, "Second"), kMiddle},
        {aliasedWire, kYounger}, {issueListing(gone.root, removal), kOlder}, {Bytes{1, 2, 3}, kOlder}};
    SearchAnswer two;
    two.results = {{listingOf(first, "First renamed", 2, kNow), kOlder}, {listingOf(second, "Second"), kMiddle},
        {listingOf(gone, "Gone"), kOlder}};
    SearchAnswer three;
    three.results = {{listingOf(first, "First"), kOlder}};

    const std::vector<CatalogHit> hits = client::rankHits({one, two, three}, registry.root(), kNow);
    CHECK(hits.size() == 3);
    CHECK(hits[0].listing.fingerprint == aliased.root.fingerprint());
    CHECK(hits[1].listing.fingerprint == first.root.fingerprint());
    CHECK(hits[1].age == kOlder);
    CHECK(hits[1].listing.body.name == "First renamed");
    CHECK(hits[2].listing.fingerprint == second.root.fingerprint());
}

void checkKnown()
{
    const std::string a = "aaaa.b32.i2p#" + Account(kFirstAccount).root.fingerprint();
    const std::string b = "bbbb.b32.i2p#" + Account(kSecondAccount).root.fingerprint();
    std::vector<KnownNode> known = client::keepKnown({}, {a, a, "not an address", b});
    CHECK(known.size() == 2);
    known[0].failures = kNodeFailures;
    known = client::keepKnown(known, {});
    CHECK(known.size() == 1 && known[0].address == b);
    CHECK(client::knownNodesFrom(client::knownNodesJson(known)).front().address == b);
    CHECK(client::knownNodesFrom(nlohmann::json()).empty());

    std::vector<std::string> many;
    for (std::size_t i = 0; i < kKnownNodes + 1; ++i) {
        many.push_back(std::to_string(i) + ".b32.i2p#" + Account(kFirstAccount).root.fingerprint());
    }
    CHECK(client::keepKnown({}, many).size() == kKnownNodes);
}

}  // namespace

int main()
try {
    checkRanking();
    checkKnown();
    return 0;
} catch (...) {
    return testutil::failed();
}
