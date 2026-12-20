// Bazarish project (c) 2026
#pragma once

#include "bazarish/RegistryRules.hpp"

#include "bazarish/Bytes.hpp"
#include "bazarish/RegistryBox.hpp"
#include "bazarish/RegistryKeys.hpp"
#include "bazarish/SparseMerkle.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace bazarish::registry {

inline constexpr char kRecordDomain[] = "bazarish registry record v1";
inline constexpr char kOfferDomain[] = "bazarish registry offer v1";
inline constexpr char kAcceptDomain[] = "bazarish registry accept v1";
inline constexpr char kRevokeDomain[] = "bazarish registry revoke v1";
inline constexpr char kCellDomain[] = "bazarish registry cell v1";
inline constexpr std::size_t kReceiptIdBytes = 32;

inline constexpr char kHeadDomain[] = "bazarish registry head v1";
inline constexpr char kHeadKeyDomain[] = "bazarish registry head key v1";
inline constexpr char kDenomKeyDomain[] = "bazarish registry denom key v1";
inline constexpr char kDenomStopDomain[] = "bazarish registry denom stop v1";
inline constexpr char kRulesDomain[] = "bazarish registry rules v1";
inline constexpr char kViewDomain[] = "bazarish registry view v1";

struct Term {
    OwnerKey owner;
    std::uint64_t priceUsd = 0;
    std::uint64_t expiresAt = 0;
    std::uint64_t logIndex = 0;

    bool operator==(const Term&) const = default;
};

struct Record {
    std::uint64_t seq = 0;
    SealedBox box;
    HybridSignature sig;

    bool operator==(const Record& other) const;
};

struct OfferBody {
    SlotRef slot;
    std::uint64_t termIndex = 0;
    Bytes from;
    OwnerKey to;
    std::uint64_t expiresAt = 0;
    // One more than the slot's offerSeq when made; a revoked offer cannot come back.
    std::uint64_t seq = 0;
};

// `body` is kept as signed, so the bytes checked are the bytes stored.
struct Offer {
    Bytes body;
    HybridSignature sig;

    bool operator==(const Offer&) const = default;
};

struct Leaf {
    SlotRef slot;
    std::uint64_t lastSeq = 0;
    std::optional<Term> term;
    std::optional<Record> record;
    std::optional<Offer> offer;
    // Grows by one with each offer made or revoked.
    std::uint64_t offerSeq = 0;

    bool operator==(const Leaf&) const = default;
};

enum class SlotState { eNever, eActive, eFrozen, eFree };
SlotState slotState(const Leaf& leaf, std::uint64_t now);

Bytes recordSigned(const SlotRef& slot, std::uint64_t seq, const SealedBox& box);
Bytes encodeOfferBody(const OfferBody& body);
OfferBody decodeOfferBody(const Bytes& bytes);
Bytes revokeSigned(const SlotRef& slot, std::uint64_t termIndex, std::uint64_t offerSeq);

nlohmann::json leafJson(const Leaf& leaf);
Leaf leafFromJson(const nlohmann::json& value);
Bytes encodeLeaf(const Leaf& leaf);
nlohmann::json withSlot(nlohmann::json map, const SlotRef& slot);
SlotRef slotFromJson(const nlohmann::json& map);
nlohmann::json recordToJson(const Record& record);
Record recordFromJson(const nlohmann::json& value);
nlohmann::json offerToJson(const Offer& offer);
Offer offerFromJson(const nlohmann::json& value);
Leaf decodeLeaf(const Bytes& bytes);

struct RootSigned {
    Bytes body;
    HybridSignature sig;

    bool operator==(const RootSigned&) const = default;
};

struct DenomKeyBody {
    Bytes keyId;
    std::uint64_t valueUsd = 0;
    Bytes spki;
    std::uint64_t issueFrom = 0;
    std::uint64_t issueUntil = 0;
    std::uint64_t acceptUntil = 0;
};
nlohmann::json rootDocToJson(const RootSigned& doc);
RootSigned rootDocFromJson(const nlohmann::json& value);
Bytes encodeDenomKeyBody(const DenomKeyBody& body);
DenomKeyBody decodeDenomKeyBody(const Bytes& bytes);

struct RulesBody {
    std::uint64_t version = 0;
    std::uint64_t fromHeadSeq = 0;
    PriceTable prices{};
};
Bytes encodeRulesBody(const RulesBody& body);
RulesBody decodeRulesBody(const Bytes& bytes);

Bytes encodeDenomStopBody(const Bytes& keyId);
Bytes decodeDenomStopBody(const Bytes& bytes);

struct Grant {
    SlotRef slot;
    OwnerKey owner;
    std::uint64_t priceUsd = 0;
    std::uint64_t expiresAt = 0;
    Bytes receiptId;
};

struct Renew {
    SlotRef slot;
    std::uint64_t expiresAt = 0;
    Bytes receiptId;
};

struct Transfer {
    SlotRef slot;
    Offer offer;
    HybridSignature accept;
    std::uint64_t priceUsd = 0;
};

struct DenomKey {
    RootSigned doc;
};

struct DenomStop {
    RootSigned doc;
};

struct RulesChange {
    RootSigned doc;
};

using EntryBody = std::variant<Grant, Renew, Transfer, DenomKey, DenomStop, RulesChange>;

struct Entry {
    std::uint64_t at = 0;
    EntryBody body;
};

Bytes encodeEntry(const Entry& entry);
Entry decodeEntry(const Bytes& bytes);

struct Head {
    std::uint64_t rules = kFirstRulesVersion;
    std::uint64_t epoch = 0;
    std::uint64_t seq = 0;
    std::uint64_t time = 0;
    std::uint64_t logSize = 0;
    Bytes logRoot;
    Bytes stateRoot;
    Bytes cellRoot;

    bool operator==(const Head&) const = default;
};

Bytes encodeHead(const Head& head);
Head decodeHead(const Bytes& bytes);

struct HeadCert {
    OwnerKey key;
    // The master's sealing key (X25519 with ML-KEM-768, SPKI DER): writes are sealed to it.
    Bytes channel;
    std::uint64_t notBefore = 0;
    std::uint64_t notAfter = 0;
};
Bytes encodeHeadCert(const HeadCert& cert);
HeadCert decodeHeadCert(const Bytes& bytes);

struct SignedHead {
    Bytes head;
    HybridSignature sig;
    RootSigned cert;

    bool operator==(const SignedHead&) const = default;
};

Bytes encodeSignedHead(const SignedHead& head);
SignedHead decodeSignedHead(const Bytes& bytes);
Bytes headHash(const SignedHead& head);

struct Cell {
    OwnerKey key;
    std::uint64_t seq = 0;
    std::uint64_t writtenAt = 0;
    SealedBox box;
    HybridSignature sig;

    bool operator==(const Cell& other) const;
};

Bytes cellIdOf(const Cell& cell);
Bytes cellSigned(const Bytes& cellId, std::uint64_t seq, const SealedBox& box);
Bytes encodeCell(const Cell& cell);
Cell decodeCell(const Bytes& bytes);

struct Update {
    SignedHead head;
    std::uint64_t fromLogSize = 0;
    std::vector<Bytes> entries;
    std::vector<Bytes> leaves;
    std::vector<Bytes> cells;
};

nlohmann::json proofJson(const SparseProof& proof);
SparseProof proofFromJson(const nlohmann::json& value);

Bytes encodeUpdate(const Update& update);
Update decodeUpdate(const Bytes& bytes);

}  // namespace bazarish::registry
