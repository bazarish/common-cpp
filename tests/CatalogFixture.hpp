// Bazarish project (c) 2026
#pragma once

#include "bazarish/Catalog.hpp"

#include "bazarish/Descriptor.hpp"
#include "bazarish/KeyedSeal.hpp"
#include "bazarish/RegistryBox.hpp"
#include "bazarish/RegistryCbor.hpp"
#include "bazarish/RegistryCodec.hpp"
#include "bazarish/RegistryRules.hpp"
#include "bazarish/RegistryTypes.hpp"
#include "bazarish/SparseMerkle.hpp"

#include <limits>
#include <map>
#include <string>

namespace catalogtest {

using namespace bazarish;
using namespace bazarish::catalog;
using namespace bazarish::registry;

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

    Bytes slotAnswer(const AliasQuery& alias, const std::uint64_t time) const
    {
        const AliasProof pieces = proof(alias, 0);
        nlohmann::json answer = {{"head", registry::binary(head(time))}, {"proof", pieces.proof}};
        if (pieces.leaf.has_value()) {
            answer["leaf"] = registry::binary(*pieces.leaf);
        }
        return registry::canonicalCbor(answer);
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

inline Identity identityOf(const Seeds& seeds)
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

}  // namespace catalogtest
