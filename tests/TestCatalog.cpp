// Bazarish project (c) 2026
#include "CatalogFixture.hpp"
#include "TestUtil.hpp"

#include <limits>
#include <string>
#include <vector>

using namespace bazarish;
using namespace bazarish::catalog;
using namespace bazarish::registry;

using namespace catalogtest;

namespace {

void checkPlainListing(const Registry& registry)
{
    const Account account(kFirstAccount);
    const Bytes wire = issueListing(account.root, account.parts());
    const CheckedListing checked = checkListing(wire, registry.root(), kNow);
    CHECK(checked.fingerprint == account.root.fingerprint());
    CHECK(checked.body.name == "Tea lovers");
    CHECK(checked.body.kind == Kind::eGroup);
    CHECK(checked.aliasWeight == 0);
    CHECK(leadingZeroBytes(checked.pow) >= kPowMinZeroBytes);

    Bytes tampered = wire;
    tampered[tampered.size() / 2] ^= 1;
    CHECK_THROWS(checkListing(tampered, registry.root(), kNow));

    ListingParts weak = account.parts();
    while (leadingZeroBytes(powDigest(keyIdOf(publicKeyOf(account.root)), weak.nonce)) >= kPowMinZeroBytes) {
        ++weak.nonce;
    }
    CHECK_THROWS(checkListing(issueListing(account.root, weak), registry.root(), kNow));

    CHECK_THROWS(checkListing(wire, registry.root(), kNow + kListingLifetimeSeconds));
    bool early = false;
    try {
        static_cast<void>(checkListing(wire, registry.root(), kNow - catalog::kClockSkewSeconds - 1));
    } catch (const EarlyListing&) {
        early = true;
    }
    CHECK(early);

    ListingParts foreign = account.parts();
    foreign.body.invite = Account(kSecondAccount).invite();
    CHECK_THROWS(checkListing(issueListing(account.root, foreign), registry.root(), kNow));

    ListingParts noName = account.parts();
    noName.body.name.clear();
    CHECK_THROWS(checkListing(issueListing(account.root, noName), registry.root(), kNow));

    ListingParts control = account.parts();
    control.body.about = "line\nbreak";
    CHECK_THROWS(checkListing(issueListing(account.root, control), registry.root(), kNow));
}

void checkRemoval(const Registry& registry)
{
    const Account account(kSecondAccount);
    ListingParts removal = account.parts(2);
    removal.body = ListingBody{Kind::eBot, "", "", "", {}, 2, kNow, true};
    const CheckedListing checked = checkListing(issueListing(account.root, removal), registry.root(), kNow);
    CHECK(checked.body.removed);
    CHECK(expiresAt(checked.body) == kNow + kRemovalKeepSeconds);
    CHECK(checkListing(issueListing(account.root, removal), registry.root(), kNow + kListingLifetimeSeconds).body.removed);

    removal.body.name = "Still here";
    CHECK_THROWS(checkListing(issueListing(account.root, removal), registry.root(), kNow));
}

void checkAttachedProofs()
{
    Registry registry;
    const Account account(kThirdAccount);
    const AliasQuery tea{"tea"};
    const AliasQuery worded{"greenteaclub", "leaf"};
    registry.bind(tea, account.invite());
    registry.bind(worded, account.invite());

    ListingParts parts = account.parts();
    parts.body.aliases = {tea, worded};
    const Bytes sharedHead = registry.slotAnswer(tea, kNow);
    attachAliasProofs(parts, {sharedHead, registry.slotAnswer(worded, kNow - 1)});
    CHECK(parts.heads.size() == 2);
    CHECK(parts.proofs[0].head == 0 && parts.proofs[1].head == 1);
    CHECK(checkListing(issueListing(account.root, parts), registry.root(), kNow).aliasWeight
        == aliasWeightOf(parts.body.aliases));

    ListingParts sameHead = account.parts();
    sameHead.body.aliases = {tea, tea};
    attachAliasProofs(sameHead, {sharedHead, sharedHead});
    CHECK(sameHead.heads.size() == 1 && sameHead.proofs[1].head == 0);

    CHECK_THROWS(attachAliasProofs(parts, {sharedHead}));
    CHECK_THROWS(attachAliasProofs(parts, {sharedHead, Bytes{0xff}}));
}

void checkAliases()
{
    Registry registry;
    const Account account(kThirdAccount);
    const AliasQuery tea{"tea"};
    const AliasQuery worded{"greenteaclub", "leaf"};
    const AliasQuery elsewhere{"oolong"};
    registry.bind(tea, account.invite());
    registry.bind(worded, account.invite());
    registry.bind(elsewhere, account.invite(kOtherDest));

    ListingParts parts = account.parts();
    parts.body.aliases = {tea, worded};
    parts.heads = {registry.head(kNow)};
    parts.proofs = {registry.proof(tea, 0), registry.proof(worded, 0)};
    const CheckedListing checked = checkListing(issueListing(account.root, parts), registry.root(), kNow);
    CHECK(checked.aliasWeight == priceOf(kFirstPrices, 3) + priceOf(kFirstPrices, 12));
    CHECK(checked.aliasWeight == aliasWeightOf(parts.body.aliases));

    ListingParts twoHeads = parts;
    twoHeads.heads = {registry.head(kNow), registry.head(kNow - 1)};
    twoHeads.proofs = {registry.proof(tea, 0), registry.proof(worded, 1)};
    CHECK(checkListing(issueListing(account.root, twoHeads), registry.root(), kNow).aliasWeight == checked.aliasWeight);

    ListingParts idleHead = parts;
    idleHead.heads.push_back(registry.head(kNow));
    CHECK_THROWS(checkListing(issueListing(account.root, idleHead), registry.root(), kNow));

    ListingParts wrongTarget = parts;
    wrongTarget.body.aliases = {elsewhere};
    wrongTarget.proofs = {registry.proof(elsewhere, 0)};
    CHECK_THROWS(checkListing(issueListing(account.root, wrongTarget), registry.root(), kNow));

    ListingParts noWord = parts;
    noWord.body.aliases = {tea, AliasQuery{"greenteaclub"}};
    CHECK_THROWS(checkListing(issueListing(account.root, noWord), registry.root(), kNow));

    ListingParts unbound = parts;
    unbound.body.aliases = {AliasQuery{"matcha"}};
    unbound.proofs = {registry.proof(AliasQuery{"matcha"}, 0)};
    CHECK_THROWS(checkListing(issueListing(account.root, unbound), registry.root(), kNow));

    ListingParts stale = parts;
    stale.heads = {registry.head(kNow - kAliasProofMaxAgeSeconds - 1)};
    CHECK_THROWS(checkListing(issueListing(account.root, stale), registry.root(), kNow));

    CHECK_THROWS(checkListing(issueListing(account.root, parts), Registry().root(), kNow));

    ListingParts six = parts;
    six.body.aliases.clear();
    six.proofs.clear();
    for (const char* name : {"a", "b", "c", "d", "e", "f"}) {
        registry.bind(AliasQuery{name}, account.invite());
    }
    six.heads = {registry.head(kNow)};
    for (const char* name : {"a", "b", "c", "d", "e", "f"}) {
        six.body.aliases.push_back(AliasQuery{name});
        six.proofs.push_back(registry.proof(AliasQuery{name}, 0));
    }
    CHECK_THROWS(checkListing(issueListing(account.root, six), registry.root(), kNow));
    six.body.aliases.pop_back();
    six.proofs.pop_back();
    const CheckedListing five = checkListing(issueListing(account.root, six), registry.root(), kNow);
    CHECK(five.aliasWeight == 5 * priceOf(kFirstPrices, 1));
    CHECK(issueListing(account.root, six).size() <= kListingMaxBytes);
}

void checkOrder(const Registry& registry)
{
    const Account a(kFirstAccount);
    const Account b(kSecondAccount);
    const CheckedListing first = checkListing(issueListing(a.root, a.parts()), registry.root(), kNow);
    const CheckedListing second = checkListing(issueListing(b.root, b.parts()), registry.root(), kNow);
    KeptKey firstKey = keptKeyOf(first);
    KeptKey secondKey = keptKeyOf(second);
    CHECK(keptBefore(firstKey, secondKey) != keptBefore(secondKey, firstKey));
    CHECK(keptBefore(firstKey, secondKey) == (first.pow < second.pow));
    secondKey.aliasWeight = 1;
    CHECK(keptBefore(secondKey, firstKey));
    CHECK(!keptBefore(firstKey, secondKey));
    firstKey.pow = secondKey.pow;
    firstKey.aliasWeight = 1;
    CHECK(keptBefore(firstKey, secondKey) == (firstKey.account < secondKey.account));
}

Held heldOf(const CheckedListing& listing)
{
    return Held{listing.body.seq, listing.hash, listing.body.issuedAt};
}

void checkArrival(const Registry& registry)
{
    const Account account(kFourthAccount);
    const CheckedListing held = checkListing(issueListing(account.root, account.parts(1)), registry.root(), kNow);
    const std::uint64_t later = kNow + kMinReissueSeconds;
    CHECK(compareArrival(heldOf(held), held) == Arrival::eSame);
    CHECK(compareArrival(heldOf(held), checkListing(issueListing(account.root, account.parts(2, later)), registry.root(), later))
        == Arrival::eNewer);
    CHECK(compareArrival(heldOf(held), checkListing(issueListing(account.root, account.parts(2, later - 1)), registry.root(), later))
        == Arrival::eTooSoon);
    const CheckedListing newer
        = checkListing(issueListing(account.root, account.parts(2, later)), registry.root(), later);
    CHECK(compareArrival(heldOf(newer), held) == Arrival::eOlder);

    ListingParts twinParts = account.parts(1);
    twinParts.body.about = "Another about";
    const CheckedListing twin = checkListing(issueListing(account.root, twinParts), registry.root(), kNow);
    CHECK(twin.hash != held.hash);
    const Bytes resigned = issueListing(account.root, account.parts(1));
    CHECK(resigned != held.wire);
    CHECK(compareArrival(heldOf(held), checkListing(resigned, registry.root(), kNow)) == Arrival::eSame);
    CHECK(compareArrival(heldOf(held), twin) == (twin.hash < held.hash ? Arrival::eNewer : Arrival::eOlder));
    CHECK(compareArrival(heldOf(twin), held) == (held.hash < twin.hash ? Arrival::eNewer : Arrival::eOlder));

    ListingParts removal = account.parts(2, kNow + 1);
    removal.body = ListingBody{Kind::eBot, "", "", "", {}, 2, kNow + 1, true};
    CHECK(compareArrival(heldOf(held), checkListing(issueListing(account.root, removal), registry.root(), kNow + 1))
        == Arrival::eNewer);
}

}  // namespace

int main()
try {
    const Registry registry;
    checkPlainListing(registry);
    checkRemoval(registry);
    checkAliases();
    checkAttachedProofs();
    checkOrder(registry);
    checkArrival(registry);
    return 0;
} catch (...) {
    return testutil::failed();
}
