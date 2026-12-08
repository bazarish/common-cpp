// Bazarish project (c) 2026
#include "bazarish/RegistryTypes.hpp"
#include "bazarish/RegistryCodec.hpp"

#include "bazarish/Crypto.hpp"
#include "bazarish/Hybrid.hpp"
#include "bazarish/RegistryCbor.hpp"

#include <stdexcept>

namespace bazarish::registry {

namespace {

nlohmann::json number(const std::uint64_t value)
{
    return nlohmann::json(value);
}

nlohmann::json slotFields(nlohmann::json map, const SlotRef& slot)
{
    map["L"] = number(slot.length);
    map["slot"] = binary(slot.id);
    return map;
}

SlotRef readSlot(const nlohmann::json& map)
{
    const std::uint64_t length = numberOf(map, "L");
    if (length < kAliasMinLength || length > kAliasMaxLength) {
        throw std::invalid_argument("registry: no name has that length");
    }
    return SlotRef{static_cast<std::uint8_t>(length), binaryOf(map, "slot", kSlotIdBytes)};
}

nlohmann::json docJson(const RootSigned& doc)
{
    return {{"body", binary(doc.body)}, {"sig", signatureJson(doc.sig)}};
}

RootSigned readDoc(const nlohmann::json& map, const char* const key)
{
    const nlohmann::json& doc = requireMap(map.at(key), {"body", "sig"});
    return RootSigned{binaryOf(doc, "body"), readSignature(doc, "sig")};
}

nlohmann::json offerJson(const Offer& offer)
{
    return {{"body", binary(offer.body)}, {"sig", signatureJson(offer.sig)}};
}

Offer readOffer(const nlohmann::json& map, const char* const key)
{
    const nlohmann::json& offer = requireMap(map.at(key), {"body", "sig"});
    Offer out{binaryOf(offer, "body"), readSignature(offer, "sig")};
    (void)decodeOfferBody(out.body);
    return out;
}

nlohmann::json versioned(nlohmann::json map)
{
    map["v"] = number(kFormatVersion);
    return map;
}

const nlohmann::json& readVersioned(const nlohmann::json& value, std::initializer_list<const char*> required,
    std::initializer_list<const char*> optional = {})
{
    requireMap(value, required, optional);
    requireVersion(value);
    return value;
}

nlohmann::json bytesArray(const std::vector<Bytes>& items)
{
    nlohmann::json out = nlohmann::json::array();
    for (const Bytes& item : items) {
        out.push_back(binary(item));
    }
    return out;
}

std::vector<Bytes> readBytesArray(const nlohmann::json& map, const char* const key)
{
    const nlohmann::json& items = map.at(key);
    if (!items.is_array()) {
        throw std::invalid_argument(std::string("registry: ") + key + " is not a list");
    }
    std::vector<Bytes> out;
    out.reserve(items.size());
    for (const nlohmann::json& item : items) {
        if (!item.is_binary()) {
            throw std::invalid_argument(std::string("registry: ") + key + " holds a non-byte item");
        }
        out.emplace_back(item.get_binary().begin(), item.get_binary().end());
    }
    return out;
}

}  // namespace

bool Record::operator==(const Record& other) const
{
    return seq == other.seq && box.salt == other.box.salt && box.ct == other.box.ct && sig == other.sig;
}

bool Cell::operator==(const Cell& other) const
{
    return key == other.key && seq == other.seq && writtenAt == other.writtenAt && box.salt == other.box.salt
        && box.ct == other.box.ct && sig == other.sig;
}

SlotState slotState(const Leaf& leaf, const std::uint64_t now)
{
    if (!leaf.term.has_value()) {
        return SlotState::eNever;
    }
    if (now < leaf.term->expiresAt) {
        return SlotState::eActive;
    }
    if (now < leaf.term->expiresAt + kFreezeSeconds) {
        return SlotState::eFrozen;
    }
    return SlotState::eFree;
}

Bytes recordSigned(const SlotRef& slot, const std::uint64_t seq, const SealedBox& box)
{
    return canonicalCbor(slotFields(
        {{"seq", number(seq)}, {"salt", binary(box.salt)}, {"ct", binary(box.ct)}}, slot));
}

Bytes encodeOfferBody(const OfferBody& body)
{
    return canonicalCbor(versioned(slotFields({{"termIndex", number(body.termIndex)},
        {"from", binary(body.from)}, {"to", ownerKeyJson(body.to)}, {"expiresAt", number(body.expiresAt)}},
        body.slot)));
}

OfferBody decodeOfferBody(const Bytes& bytes)
{
    const nlohmann::json map = parseCanonicalCbor(bytes);
    readVersioned(map, {"v", "L", "slot", "termIndex", "from", "to", "expiresAt"});
    return OfferBody{readSlot(map), numberOf(map, "termIndex"), binaryOf(map, "from", kDigestBytes),
        ownerKeyFromJson(map.at("to")), numberOf(map, "expiresAt")};
}

Bytes revokeSigned(const SlotRef& slot, const std::uint64_t termIndex)
{
    return canonicalCbor(slotFields({{"termIndex", number(termIndex)}, {"revoke", true}}, slot));
}

nlohmann::json withSlot(nlohmann::json map, const SlotRef& slot)
{
    return slotFields(std::move(map), slot);
}

SlotRef slotFromJson(const nlohmann::json& map)
{
    return readSlot(map);
}

nlohmann::json recordToJson(const Record& record)
{
    return {{"seq", number(record.seq)}, {"salt", binary(record.box.salt)}, {"ct", binary(record.box.ct)},
        {"sig", signatureJson(record.sig)}};
}

Record recordFromJson(const nlohmann::json& value)
{
    const nlohmann::json& record = requireMap(value, {"seq", "salt", "ct", "sig"});
    return Record{numberOf(record, "seq"),
        SealedBox{binaryOf(record, "salt", kBoxSaltBytes), binaryOf(record, "ct", kRecordPadBytes + kAeadTagBytes)},
        readSignature(record, "sig")};
}

nlohmann::json offerToJson(const Offer& offer)
{
    return offerJson(offer);
}

Offer offerFromJson(const nlohmann::json& value)
{
    return readOffer(nlohmann::json{{"offer", value}}, "offer");
}

nlohmann::json rootDocToJson(const RootSigned& doc)
{
    return docJson(doc);
}

RootSigned rootDocFromJson(const nlohmann::json& value)
{
    return readDoc(nlohmann::json{{"doc", value}}, "doc");
}

nlohmann::json leafJson(const Leaf& leaf)
{
    nlohmann::json map = versioned(slotFields({{"lastSeq", number(leaf.lastSeq)}}, leaf.slot));
    if (leaf.term.has_value()) {
        map["term"] = {{"owner", ownerKeyJson(leaf.term->owner)}, {"priceUsd", number(leaf.term->priceUsd)},
            {"expiresAt", number(leaf.term->expiresAt)}, {"logIndex", number(leaf.term->logIndex)}};
    }
    if (leaf.record.has_value()) {
        map["record"] = recordToJson(*leaf.record);
    }
    if (leaf.offer.has_value()) {
        map["offer"] = offerJson(*leaf.offer);
    }
    return map;
}

Leaf leafFromJson(const nlohmann::json& value)
{
    readVersioned(value, {"v", "L", "slot", "lastSeq"}, {"term", "record", "offer"});
    Leaf leaf{readSlot(value), numberOf(value, "lastSeq"), std::nullopt, std::nullopt, std::nullopt};
    if (value.contains("term")) {
        const nlohmann::json& term = requireMap(value.at("term"), {"owner", "priceUsd", "expiresAt", "logIndex"});
        leaf.term = Term{ownerKeyFromJson(term.at("owner")), numberOf(term, "priceUsd"),
            numberOf(term, "expiresAt"), numberOf(term, "logIndex")};
    }
    if (value.contains("record")) {
        leaf.record = recordFromJson(value.at("record"));
    }
    if (value.contains("offer")) {
        leaf.offer = readOffer(value, "offer");
    }
    return leaf;
}

Bytes encodeLeaf(const Leaf& leaf)
{
    return canonicalCbor(leafJson(leaf));
}

Leaf decodeLeaf(const Bytes& bytes)
{
    return leafFromJson(parseCanonicalCbor(bytes));
}

Bytes encodeDenomKeyBody(const DenomKeyBody& body)
{
    return canonicalCbor(versioned({{"keyId", binary(body.keyId)}, {"valueUsd", number(body.valueUsd)},
        {"spki", binary(body.spki)}, {"issueFrom", number(body.issueFrom)},
        {"issueUntil", number(body.issueUntil)}, {"acceptUntil", number(body.acceptUntil)}}));
}

DenomKeyBody decodeDenomKeyBody(const Bytes& bytes)
{
    const nlohmann::json map = parseCanonicalCbor(bytes);
    readVersioned(map, {"v", "keyId", "valueUsd", "spki", "issueFrom", "issueUntil", "acceptUntil"});
    DenomKeyBody body{binaryOf(map, "keyId", kDigestBytes), numberOf(map, "valueUsd"), binaryOf(map, "spki"),
        numberOf(map, "issueFrom"), numberOf(map, "issueUntil"), numberOf(map, "acceptUntil")};
    if (body.keyId != keyDigest(body.spki)) {
        throw std::invalid_argument("registry: a token key's id is not its digest");
    }
    return body;
}

Bytes encodeRulesBody(const RulesBody& body)
{
    nlohmann::json prices = nlohmann::json::array();
    for (const std::uint64_t price : body.prices) {
        prices.push_back(number(price));
    }
    return canonicalCbor(versioned(
        {{"version", number(body.version)}, {"fromHeadSeq", number(body.fromHeadSeq)}, {"prices", prices}}));
}

RulesBody decodeRulesBody(const Bytes& bytes)
{
    const nlohmann::json map = parseCanonicalCbor(bytes);
    readVersioned(map, {"v", "version", "fromHeadSeq", "prices"});
    RulesBody body{numberOf(map, "version"), numberOf(map, "fromHeadSeq"), {}};
    const nlohmann::json& prices = map.at("prices");
    if (!prices.is_array() || prices.size() != body.prices.size()) {
        throw std::invalid_argument("registry: a price list names every length");
    }
    for (std::size_t i = 0; i < body.prices.size(); ++i) {
        if (!prices[i].is_number_unsigned()) {
            throw std::invalid_argument("registry: a price is a whole number of dollars");
        }
        body.prices[i] = prices[i].get<std::uint64_t>();
    }
    return body;
}

Bytes encodeDenomStopBody(const Bytes& keyId)
{
    return canonicalCbor(versioned({{"keyId", binary(keyId)}}));
}

Bytes decodeDenomStopBody(const Bytes& bytes)
{
    const nlohmann::json map = parseCanonicalCbor(bytes);
    readVersioned(map, {"v", "keyId"});
    return binaryOf(map, "keyId", kDigestBytes);
}

Bytes encodeEntry(const Entry& entry)
{
    nlohmann::json map = std::visit(
        [](const auto& body) -> nlohmann::json {
            using Kind = std::decay_t<decltype(body)>;
            if constexpr (std::is_same_v<Kind, Grant>) {
                return slotFields({{"t", "grant"}, {"owner", ownerKeyJson(body.owner)},
                    {"priceUsd", number(body.priceUsd)}, {"expiresAt", number(body.expiresAt)},
                    {"receiptId", binary(body.receiptId)}}, body.slot);
            } else if constexpr (std::is_same_v<Kind, Renew>) {
                return slotFields({{"t", "renew"}, {"expiresAt", number(body.expiresAt)},
                    {"receiptId", binary(body.receiptId)}}, body.slot);
            } else if constexpr (std::is_same_v<Kind, Transfer>) {
                return slotFields({{"t", "transfer"}, {"offer", offerJson(body.offer)},
                    {"accept", signatureJson(body.accept)}, {"priceUsd", number(body.priceUsd)}}, body.slot);
            } else if constexpr (std::is_same_v<Kind, DenomKey>) {
                return {{"t", "denom-key"}, {"doc", docJson(body.doc)}};
            } else if constexpr (std::is_same_v<Kind, DenomStop>) {
                return {{"t", "denom-stop"}, {"doc", docJson(body.doc)}};
            } else {
                return {{"t", "rules"}, {"doc", docJson(body.doc)}};
            }
        },
        entry.body);
    map["at"] = number(entry.at);
    return canonicalCbor(versioned(std::move(map)));
}

Entry decodeEntry(const Bytes& bytes)
{
    const nlohmann::json map = parseCanonicalCbor(bytes);
    if (!map.is_object() || !map.contains("t")) {
        throw std::invalid_argument("registry: an entry names its kind");
    }
    const std::string kind = textOf(map, "t");
    Entry entry;
    if (kind == "grant") {
        readVersioned(map, {"v", "t", "at", "L", "slot", "owner", "priceUsd", "expiresAt", "receiptId"});
        entry.body = Grant{readSlot(map), ownerKeyFromJson(map.at("owner")), numberOf(map, "priceUsd"),
            numberOf(map, "expiresAt"), binaryOf(map, "receiptId", kReceiptIdBytes)};
    } else if (kind == "renew") {
        readVersioned(map, {"v", "t", "at", "L", "slot", "expiresAt", "receiptId"});
        entry.body = Renew{readSlot(map), numberOf(map, "expiresAt"), binaryOf(map, "receiptId", kReceiptIdBytes)};
    } else if (kind == "transfer") {
        readVersioned(map, {"v", "t", "at", "L", "slot", "offer", "accept", "priceUsd"});
        entry.body = Transfer{readSlot(map), readOffer(map, "offer"), readSignature(map, "accept"),
            numberOf(map, "priceUsd")};
    } else if (kind == "denom-key") {
        readVersioned(map, {"v", "t", "at", "doc"});
        DenomKey key{readDoc(map, "doc")};
        (void)decodeDenomKeyBody(key.doc.body);
        entry.body = std::move(key);
    } else if (kind == "denom-stop") {
        readVersioned(map, {"v", "t", "at", "doc"});
        DenomStop stop{readDoc(map, "doc")};
        (void)decodeDenomStopBody(stop.doc.body);
        entry.body = std::move(stop);
    } else if (kind == "rules") {
        readVersioned(map, {"v", "t", "at", "doc"});
        RulesChange rules{readDoc(map, "doc")};
        (void)decodeRulesBody(rules.doc.body);
        entry.body = std::move(rules);
    } else {
        throw std::invalid_argument("registry: unknown entry kind " + kind);
    }
    entry.at = numberOf(map, "at");
    return entry;
}

Bytes encodeHead(const Head& head)
{
    nlohmann::json tokens = nlohmann::json::array();
    for (const TokenCount& count : head.tokens) {
        tokens.push_back({{"keyId", binary(count.keyId)}, {"issued", number(count.issued)},
            {"spent", number(count.spent)}});
    }
    return canonicalCbor(versioned({{"rules", number(head.rules)}, {"epoch", number(head.epoch)},
        {"seq", number(head.seq)}, {"time", number(head.time)}, {"logSize", number(head.logSize)},
        {"logRoot", binary(head.logRoot)}, {"stateRoot", binary(head.stateRoot)},
        {"cellRoot", binary(head.cellRoot)}, {"tokens", tokens}}));
}

Head decodeHead(const Bytes& bytes)
{
    const nlohmann::json map = parseCanonicalCbor(bytes);
    readVersioned(map, {"v", "rules", "epoch", "seq", "time", "logSize", "logRoot", "stateRoot", "cellRoot", "tokens"});
    Head head{numberOf(map, "rules"), numberOf(map, "epoch"), numberOf(map, "seq"), numberOf(map, "time"),
        numberOf(map, "logSize"), binaryOf(map, "logRoot", kDigestBytes), binaryOf(map, "stateRoot", kDigestBytes),
        binaryOf(map, "cellRoot", kDigestBytes), {}};
    const nlohmann::json& tokens = map.at("tokens");
    if (!tokens.is_array()) {
        throw std::invalid_argument("registry: tokens is a list");
    }
    for (const nlohmann::json& item : tokens) {
        requireMap(item, {"keyId", "issued", "spent"});
        head.tokens.push_back(
            TokenCount{binaryOf(item, "keyId", kDigestBytes), numberOf(item, "issued"), numberOf(item, "spent")});
    }
    return head;
}

Bytes encodeHeadCert(const HeadCert& cert)
{
    return canonicalCbor(versioned({{"key", ownerKeyJson(cert.key)}, {"channel", binary(cert.channel)},
        {"notBefore", number(cert.notBefore)}, {"notAfter", number(cert.notAfter)}}));
}

HeadCert decodeHeadCert(const Bytes& bytes)
{
    const nlohmann::json map = parseCanonicalCbor(bytes);
    readVersioned(map, {"v", "key", "channel", "notBefore", "notAfter"});
    HeadCert cert{ownerKeyFromJson(map.at("key")), binaryOf(map, "channel"), numberOf(map, "notBefore"),
        numberOf(map, "notAfter")};
    if (!hybrid::isSealingKey(Key::fromPublicDer(cert.channel))) {
        throw std::invalid_argument("registry: the master's channel is a sealing key");
    }
    return cert;
}

Bytes encodeSignedHead(const SignedHead& head)
{
    return canonicalCbor(versioned(
        {{"head", binary(head.head)}, {"sig", signatureJson(head.sig)}, {"cert", docJson(head.cert)}}));
}

SignedHead decodeSignedHead(const Bytes& bytes)
{
    const nlohmann::json map = parseCanonicalCbor(bytes);
    readVersioned(map, {"v", "head", "sig", "cert"});
    SignedHead head{binaryOf(map, "head"), readSignature(map, "sig"), readDoc(map, "cert")};
    (void)decodeHead(head.head);
    (void)decodeHeadCert(head.cert.body);
    return head;
}

Bytes headHash(const SignedHead& head)
{
    return sha256(head.head);
}

Bytes cellIdOf(const Cell& cell)
{
    return keyIdOf(cell.key);
}

Bytes cellSigned(const Bytes& cellId, const std::uint64_t seq, const SealedBox& box)
{
    return canonicalCbor({{"cellId", binary(cellId)}, {"seq", number(seq)}, {"salt", binary(box.salt)},
        {"ct", binary(box.ct)}});
}

Bytes encodeCell(const Cell& cell)
{
    return canonicalCbor(versioned({{"key", ownerKeyJson(cell.key)}, {"seq", number(cell.seq)},
        {"writtenAt", number(cell.writtenAt)}, {"salt", binary(cell.box.salt)}, {"ct", binary(cell.box.ct)},
        {"sig", signatureJson(cell.sig)}}));
}

Cell decodeCell(const Bytes& bytes)
{
    const nlohmann::json map = parseCanonicalCbor(bytes);
    readVersioned(map, {"v", "key", "seq", "writtenAt", "salt", "ct", "sig"});
    return Cell{ownerKeyFromJson(map.at("key")), numberOf(map, "seq"), numberOf(map, "writtenAt"),
        SealedBox{binaryOf(map, "salt", kBoxSaltBytes), binaryOf(map, "ct", kCellBytes)},
        readSignature(map, "sig")};
}

nlohmann::json proofJson(const SparseProof& proof)
{
    nlohmann::json siblings = nlohmann::json::array();
    for (const Bytes& sibling : proof.siblings) {
        siblings.push_back(binary(sibling));
    }
    return {{"empty", binary(proof.empty)}, {"siblings", siblings}};
}

SparseProof proofFromJson(const nlohmann::json& value)
{
    requireMap(value, {"empty", "siblings"});
    SparseProof proof{binaryOf(value, "empty", kSparseKeyBytes), {}};
    const nlohmann::json& siblings = value.at("siblings");
    if (!siblings.is_array() || siblings.size() > kSparseDepth) {
        throw std::invalid_argument("registry: a proof has at most one sibling a level");
    }
    for (const nlohmann::json& sibling : siblings) {
        if (!sibling.is_binary() || sibling.get_binary().size() != kDigestBytes) {
            throw std::invalid_argument("registry: a sibling is a hash");
        }
        proof.siblings.emplace_back(sibling.get_binary().begin(), sibling.get_binary().end());
    }
    return proof;
}

Bytes encodeUpdate(const Update& update)
{
    return canonicalCbor(versioned({{"head", binary(encodeSignedHead(update.head))},
        {"fromLogSize", number(update.fromLogSize)}, {"entries", bytesArray(update.entries)},
        {"leaves", bytesArray(update.leaves)}, {"cells", bytesArray(update.cells)}}));
}

Update decodeUpdate(const Bytes& bytes)
{
    const nlohmann::json map = parseCanonicalCbor(bytes);
    readVersioned(map, {"v", "head", "fromLogSize", "entries", "leaves", "cells"});
    return Update{decodeSignedHead(binaryOf(map, "head")), numberOf(map, "fromLogSize"),
        readBytesArray(map, "entries"), readBytesArray(map, "leaves"), readBytesArray(map, "cells")};
}

}  // namespace bazarish::registry
