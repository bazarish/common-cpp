// Bazarish project (c) 2026
#include "CatalogSearch.hpp"

#include "CatalogFixture.hpp"
#include "TestUtil.hpp"

#include <algorithm>
#include <cctype>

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

std::vector<std::string> lowerWords(const std::string& text)
{
    std::vector<std::string> words(1);
    for (const char c : text) {
        if (std::isalnum(static_cast<unsigned char>(c)) != 0) {
            words.back().push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        } else if (!words.back().empty()) {
            words.emplace_back();
        }
    }
    std::erase(words, std::string());
    return words;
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

    const std::vector<CatalogHit> hits
        = client::rankHits({one, two, three}, {}, lowerWords, registry.root(), kNow);
    CHECK(hits.size() == 3);
    CHECK(hits[0].listing.fingerprint == aliased.root.fingerprint());
    CHECK(hits[1].listing.fingerprint == first.root.fingerprint());
    CHECK(hits[1].age == kOlder);
    CHECK(hits[1].listing.body.name == "First renamed");
    CHECK(hits[2].listing.fingerprint == second.root.fingerprint());

    const auto found = [&](const std::vector<std::string>& terms) {
        return client::rankHits({one, two, three}, terms, lowerWords, registry.root(), kNow).size();
    };
    CHECK(found({"REN", "first"}) == 1);
    CHECK(found({"first-ren"}) == 1);
    CHECK(found({"fir-renamed"}) == 0);
    CHECK(found({"named"}) == 0);
    CHECK(found({"first", "second"}) == 0);
}

constexpr std::size_t kB32Label = 52;
constexpr std::size_t kBase32Letters = 26;

std::string b32Host(const char first, const std::size_t second = 0)
{
    std::string label(kB32Label, 'q');
    label[0] = first;
    label[1] = static_cast<char>('a' + second);
    return label + ".b32.i2p";
}

void checkKnown()
{
    const std::string a = b32Host('a') + "#" + Account(kFirstAccount).root.fingerprint();
    const std::string b = b32Host('b') + "#" + Account(kSecondAccount).root.fingerprint();
    const std::string clear = "node.example#" + Account(kSecondAccount).root.fingerprint();
    std::vector<KnownNode> known = client::keepKnown({}, {a, a, "not an address", clear, b});
    CHECK(known.size() == 2);
    known[0].failures = kNodeFailures;
    known = client::keepKnown(known, {});
    CHECK(known.size() == 1 && known[0].address == b);
    CHECK(client::knownNodesFrom(client::knownNodesJson(known)).front().address == b);
    CHECK(client::knownNodesFrom(nlohmann::json()).empty());

    std::vector<std::string> many;
    for (std::size_t i = 0; i < kKnownNodes + 1; ++i) {
        many.push_back(b32Host(static_cast<char>('a' + i % kBase32Letters), i / kBase32Letters) + "#"
            + Account(kFirstAccount).root.fingerprint());
    }
    CHECK(client::keepKnown({}, many).size() == kKnownNodes);
}

void checkOutcomes()
{
    KnownNode node{"node", 1};
    client::noteOutcome(node, client::NodeOutcome::eCut, false);
    CHECK(node.failures == 1);
    client::noteOutcome(node, client::NodeOutcome::eCut, true);
    CHECK(node.failures == 2);
    client::noteOutcome(node, client::NodeOutcome::eFailed, false);
    CHECK(node.failures == 3);
    client::noteOutcome(node, client::NodeOutcome::eAnswered, true);
    CHECK(node.failures == 0);
}

}  // namespace

int main()
try {
    checkRanking();
    checkKnown();
    checkOutcomes();
    return 0;
} catch (...) {
    return testutil::failed();
}
