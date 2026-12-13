// Bazarish project (c) 2026
#include "bazarish/Catalog.hpp"

#include "bazarish/Descriptor.hpp"
#include "bazarish/KeyedSeal.hpp"
#include "bazarish/RegistryBox.hpp"
#include "bazarish/RegistryCodec.hpp"
#include "bazarish/RegistryRules.hpp"
#include "bazarish/RegistryTypes.hpp"
#include "bazarish/SparseMerkle.hpp"

#include "TestUtil.hpp"

#include <limits>
#include <string>
#include <vector>

using namespace bazarish;
using namespace bazarish::catalog;
using namespace bazarish::registry;

namespace {

constexpr std::uint64_t kNow = 1'900'000'000;
constexpr std::uint64_t kTermYears = 1;
constexpr std::uint64_t kRecordSeq = 1;
constexpr char kDest[] = "elkbeyqjykssca6o7qlbwgq4fr2hry7kw2ursn2sh3lt3acox6gq.b32.i2p";
constexpr char kOtherDest[] = "flkbeyqjykssca6o7qlbwgq4fr2hry7kw2ursn2sh3lt3acox6gq.b32.i2p";

class Registry {
public:
    Registry() : root_(Identity::generate()), headKey_(Identity::generate())
    {
        const Bytes body = encodeHeadCert(
            HeadCert{publicKeyOf(headKey_), Key::generateSealing().publicDer(), 0, std::numeric_limits<std::uint64_t>::max()});
        cert_ = RootSigned{body, signBody(root_, kHeadKeyDomain, body)};
    }

    OwnerKey root() const
    {
        return publicKeyOf(root_);
    }

    void bind(const AliasQuery& alias, const std::optional<std::string>& descriptor)
    {
        const NameSlot slot = deriveSlot(alias);
        const Identity owner = Identity::generate();
        Leaf leaf;
        leaf.slot = slot.slot;
        leaf.lastSeq = kRecordSeq;
        leaf.term = Term{publicKeyOf(owner), priceOf(kFirstPrices, slot.slot.length),
            kNow + kTermYears * kYearSeconds, 0};
        const SealedBox box = sealRecord(slot.bindingKey, slot.slot, kRecordSeq, keyIdOf(publicKeyOf(owner)), descriptor);
        leaf.record = Record{kRecordSeq, box, signBody(owner, kRecordDomain, recordSigned(slot.slot, kRecordSeq, box))};
        const Bytes leafBytes = encodeLeaf(leaf);
        tree_.set(slotKey(slot.slot), sparseLeafHash(slotKey(slot.slot), leafBytes));
        leaves_[toHex(slotKey(slot.slot))] = leafBytes;
    }

    Bytes head(const std::uint64_t time) const
    {
        Head head;
        head.seq = 1;
        head.time = time;
        head.logRoot = Bytes(kDigestBytes, 0);
        head.stateRoot = tree_.root();
        head.cellRoot = sparseEmptyHash(kSparseDepth);
        const Bytes bytes = encodeHead(head);
        return encodeSignedHead(SignedHead{bytes, signBody(headKey_, kHeadDomain, bytes), cert_});
    }

    AliasProof proof(const AliasQuery& alias, const std::size_t head) const
    {
        const Bytes key = slotKey(deriveSlot(alias).slot);
        AliasProof proof{head, proofJson(tree_.prove(key)), std::nullopt};
        if (const auto found = leaves_.find(toHex(key)); found != leaves_.end()) {
            proof.leaf = found->second;
        }
        return proof;
    }

private:
    Identity root_;
    Identity headKey_;
    RootSigned cert_;
    SparseTree tree_;
    std::map<std::string, Bytes> leaves_;
};

// Fixed keys with nonces mined ahead: a fresh nonce costs about a minute of work.
struct Seeds {
    char ed;
    char mlDsa;
    std::uint64_t nonce;
};
constexpr Seeds kFirstAccount{'1', 'a', 2199024474454};
constexpr Seeds kSecondAccount{'2', 'b', 5718775};
constexpr Seeds kThirdAccount{'3', 'c', 2199024811223};
constexpr Seeds kFourthAccount{'4', 'd', 2199025748411};
constexpr std::size_t kSeedHexChars = 64;

Identity identityOf(const Seeds& seeds)
{
    return Identity(Key::fromRawEd25519Private(SecretBytes(fromHex(std::string(kSeedHexChars, seeds.ed)))),
        Key::fromMlDsa65Seed(SecretBytes(fromHex(std::string(kSeedHexChars, seeds.mlDsa)))));
}

struct Account {
    explicit Account(const Seeds& seeds) : root(identityOf(seeds)), mined(seeds.nonce) {}

    Identity root;
    std::uint64_t mined;
    Bytes cardKey = newLinkKey();

    std::string invite(const char* dest = kDest) const
    {
        return encodeDescriptor(Descriptor{root.fingerprint(), dest, cardKey});
    }

    std::uint64_t nonce() const
    {
        return mined;
    }

    ListingParts parts(const std::uint64_t seq = 1, const std::uint64_t issuedAt = kNow) const
    {
        ListingParts parts;
        parts.body = ListingBody{Kind::eGroup, "Tea lovers", "Green and black", invite(), {}, seq, issuedAt, false};
        parts.nonce = nonce();
        return parts;
    }
};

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
    CHECK_THROWS(checkListing(wire, registry.root(), kNow - catalog::kClockSkewSeconds - 1));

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
    CheckedListing first = checkListing(issueListing(a.root, a.parts()), registry.root(), kNow);
    CheckedListing second = checkListing(issueListing(b.root, b.parts()), registry.root(), kNow);
    CHECK(keptBefore(first, second) != keptBefore(second, first));
    CHECK(keptBefore(first, second) == (first.pow < second.pow));
    second.aliasWeight = 1;
    CHECK(keptBefore(second, first));
    CHECK(!keptBefore(first, second));
}

void checkArrival(const Registry& registry)
{
    const Account account(kFourthAccount);
    const CheckedListing held = checkListing(issueListing(account.root, account.parts(1)), registry.root(), kNow);
    const std::uint64_t later = kNow + kMinReissueSeconds;
    CHECK(compareArrival(held, held) == Arrival::eSame);
    CHECK(compareArrival(held, checkListing(issueListing(account.root, account.parts(2, later)), registry.root(), later))
        == Arrival::eNewer);
    CHECK(compareArrival(held, checkListing(issueListing(account.root, account.parts(2, later - 1)), registry.root(), later))
        == Arrival::eTooSoon);
    const CheckedListing newer
        = checkListing(issueListing(account.root, account.parts(2, later)), registry.root(), later);
    CHECK(compareArrival(newer, held) == Arrival::eOlder);

    ListingParts twinParts = account.parts(1);
    twinParts.body.about = "Another about";
    const CheckedListing twin = checkListing(issueListing(account.root, twinParts), registry.root(), kNow);
    CHECK(twin.hash != held.hash);
    CHECK(compareArrival(held, twin) == (twin.hash < held.hash ? Arrival::eNewer : Arrival::eOlder));
    CHECK(compareArrival(twin, held) == (held.hash < twin.hash ? Arrival::eNewer : Arrival::eOlder));

    ListingParts removal = account.parts(2, kNow + 1);
    removal.body = ListingBody{Kind::eBot, "", "", "", {}, 2, kNow + 1, true};
    CHECK(compareArrival(held, checkListing(issueListing(account.root, removal), registry.root(), kNow + 1))
        == Arrival::eNewer);
}

}  // namespace

int main()
try {
    const Registry registry;
    checkPlainListing(registry);
    checkRemoval(registry);
    checkAliases();
    checkOrder(registry);
    checkArrival(registry);
    return 0;
} catch (...) {
    return testutil::failed();
}
