// Bazarish project (c) 2026
#include "bazarish/Catalog.hpp"

#include "bazarish/Descriptor.hpp"
#include "bazarish/PlainText.hpp"
#include "bazarish/RegistryCbor.hpp"
#include "bazarish/RegistryCodec.hpp"
#include "bazarish/RegistryReader.hpp"
#include "bazarish/RegistryRules.hpp"

#include <algorithm>
#include <set>

namespace bazarish::catalog {

namespace {

using nlohmann::json;

constexpr char kKindBot[] = "bot";
constexpr char kKindGroup[] = "group";
constexpr std::size_t kNonceBytes = 8;
constexpr std::uint64_t kPowCheckEvery = 1 << 16;

Kind kindOf(const std::string& text)
{
    if (text == kKindBot) {
        return Kind::eBot;
    }
    if (text == kKindGroup) {
        return Kind::eGroup;
    }
    throw BadListing("a listing names a bot or a group");
}

json aliasJson(const AliasQuery& alias)
{
    json value = {{"name", alias.name}};
    if (!alias.word.empty()) {
        value["word"] = alias.word;
    }
    return value;
}

AliasQuery aliasFrom(const json& value)
{
    const json& map = registry::requireMap(value, {"name"}, {"word"});
    AliasQuery alias{registry::textOf(map, "name"), map.contains("word") ? registry::textOf(map, "word") : ""};
    if (normalizeAlias(alias.name) != alias.name
        || (!alias.word.empty() && normalizeAliasWord(alias.word) != alias.word)) {
        throw BadListing("an alias is not in its canonical form");
    }
    return alias;
}

Bytes encodeBody(const ListingBody& body)
{
    json aliases = json::array();
    for (const AliasQuery& alias : body.aliases) {
        aliases.push_back(aliasJson(alias));
    }
    json value = {{"v", kListingVersion}, {"kind", kindName(body.kind)}, {"name", body.name}, {"about", body.about},
        {"invite", body.invite}, {"aliases", aliases}, {"seq", body.seq}, {"issuedAt", body.issuedAt}};
    if (body.removed) {
        value["removed"] = true;
    }
    return registry::canonicalCbor(value);
}

ListingBody decodeBody(const Bytes& bytes)
{
    const json value = registry::parseCanonicalCbor(bytes);
    const json& map = registry::requireMap(
        value, {"v", "kind", "name", "about", "invite", "aliases", "seq", "issuedAt"}, {"removed"});
    if (registry::numberOf(map, "v") != kListingVersion) {
        throw BadListing("a listing of another version");
    }
    ListingBody body;
    body.kind = kindOf(registry::textOf(map, "kind"));
    body.name = registry::textOf(map, "name");
    body.about = registry::textOf(map, "about");
    body.invite = registry::textOf(map, "invite");
    if (!map.at("aliases").is_array()) {
        throw BadListing("aliases are a list");
    }
    for (const json& alias : map.at("aliases")) {
        body.aliases.push_back(aliasFrom(alias));
    }
    body.seq = registry::numberOf(map, "seq");
    body.issuedAt = registry::numberOf(map, "issuedAt");
    if (map.contains("removed")) {
        if (!map.at("removed").is_boolean() || !map.at("removed").get<bool>()) {
            throw BadListing("removed is true or absent");
        }
        body.removed = true;
    }
    return body;
}

void checkText(const ListingBody& body)
{
    if (body.removed) {
        if (!body.name.empty() || !body.about.empty() || !body.invite.empty() || !body.aliases.empty()) {
            throw BadListing("a removal carries nothing but the account and its seq");
        }
        return;
    }
    const std::optional<std::size_t> nameChars = plainCodePoints(body.name);
    if (!nameChars.has_value() || *nameChars == 0 || *nameChars > kNameMaxChars) {
        throw BadListing("a name is 1 to 64 plain characters");
    }
    const std::optional<std::size_t> aboutChars = plainCodePoints(body.about);
    if (!aboutChars.has_value() || *aboutChars > kAboutMaxChars || body.about.size() > kAboutMaxBytes) {
        throw BadListing("an about text is plain and within the status limits");
    }
    if (body.aliases.size() > kMaxAliases) {
        throw BadListing("a listing shows at most 5 aliases");
    }
    std::set<std::string> names;
    for (const AliasQuery& alias : body.aliases) {
        if (!names.insert(alias.name).second) {
            throw BadListing("an alias is shown twice");
        }
    }
}

bool sameAddress(const Descriptor& a, const Descriptor& b)
{
    return a.fingerprint == b.fingerprint && a.dest == b.dest && a.cardKey == b.cardKey;
}

void checkAliases(const ListingBody& body, const Descriptor& invite, const std::vector<Bytes>& heads,
    const std::vector<AliasProof>& proofs, const registry::OwnerKey& registryRoot, const std::uint64_t now)
{
    if (proofs.size() != body.aliases.size() || heads.size() > proofs.size()) {
        throw BadListing("every alias has one proof and every head serves one");
    }
    std::vector<bool> headUsed(heads.size(), false);
    for (std::size_t i = 0; i < proofs.size(); ++i) {
        const AliasProof& proof = proofs[i];
        if (proof.head >= heads.size()) {
            throw BadListing("a proof names no head");
        }
        headUsed[proof.head] = true;
        const registry::NameSlot slot = registry::deriveSlot(body.aliases[i]);
        json answer = {{"head", registry::binary(heads[proof.head])}, {"proof", proof.proof}};
        if (proof.leaf.has_value()) {
            answer["leaf"] = registry::binary(*proof.leaf);
        }
        registry::NameAnswer name;
        try {
            name = registry::nameFrom(slot,
                registry::checkProvenAnswer(
                    {}, registry::canonicalCbor(answer), "leaf", registry::slotKey(slot.slot), true, registryRoot, now));
        } catch (const std::exception& error) {
            throw BadListing(std::string("an alias proof does not hold: ") + error.what());
        }
        const std::uint64_t headTime = name.head.head.time;
        if (headTime + kAliasProofMaxAgeSeconds < body.issuedAt || headTime > body.issuedAt + kClockSkewSeconds) {
            throw BadListing("an alias proof is not from the time of the listing");
        }
        if (name.state != registry::NameState::eDescriptor || !sameAddress(parseDescriptor(name.descriptor), invite)) {
            throw BadListing("an alias does not point at this listing's account");
        }
    }
    if (std::find(headUsed.begin(), headUsed.end(), false) != headUsed.end()) {
        throw BadListing("a head no proof uses");
    }
}

}  // namespace

void attachAliasProofs(ListingParts& parts, const std::vector<Bytes>& slotAnswers)
{
    if (slotAnswers.size() != parts.body.aliases.size()) {
        throw std::invalid_argument("catalog: one slot answer per alias");
    }
    parts.heads.clear();
    parts.proofs.clear();
    for (const Bytes& answer : slotAnswers) {
        const json value = registry::parseCanonicalCbor(answer);
        const json& map = registry::requireMap(value, {"head", "proof"}, {"leaf"});
        const Bytes head = registry::binaryOf(map, "head");
        const auto held = std::find(parts.heads.begin(), parts.heads.end(), head);
        const std::size_t index = static_cast<std::size_t>(held - parts.heads.begin());
        if (held == parts.heads.end()) {
            parts.heads.push_back(head);
        }
        AliasProof proof{index, map.at("proof"), std::nullopt};
        if (map.contains("leaf")) {
            proof.leaf = registry::binaryOf(map, "leaf");
        }
        parts.proofs.push_back(std::move(proof));
    }
}

std::string kindName(const Kind kind)
{
    return kind == Kind::eBot ? kKindBot : kKindGroup;
}

Bytes powDigest(const Bytes& fingerprintRaw, const std::uint64_t nonce)
{
    constexpr std::size_t kDomainBytes = sizeof(kPowDomain) - 1;
    Bytes input(kDomainBytes + fingerprintRaw.size());
    std::copy(kPowDomain, kPowDomain + kDomainBytes, input.begin());
    std::copy(fingerprintRaw.begin(), fingerprintRaw.end(), input.begin() + kDomainBytes);
    appendBigEndian(input, nonce, kNonceBytes);
    return keyDigest(input);
}

std::size_t leadingZeroBytes(const Bytes& digest)
{
    return static_cast<std::size_t>(
        std::find_if(digest.begin(), digest.end(), [](const unsigned char b) { return b != 0; }) - digest.begin());
}

std::optional<std::uint64_t> minePow(
    const Bytes& fingerprintRaw, const std::size_t zeroBytes, const std::function<bool()>& stop)
{
    const Bytes start = randomBytes(kNonceBytes);
    for (std::uint64_t nonce = getBigEndian(start);; ++nonce) {
        if (nonce % kPowCheckEvery == 0 && stop()) {
            return std::nullopt;
        }
        if (leadingZeroBytes(powDigest(fingerprintRaw, nonce)) >= zeroBytes) {
            return nonce;
        }
    }
}

Bytes issueListing(const Identity& root, const ListingParts& parts)
{
    const Bytes body = encodeBody(parts.body);
    json heads = json::array();
    for (const Bytes& head : parts.heads) {
        heads.push_back(registry::binary(head));
    }
    json proofs = json::array();
    for (const AliasProof& proof : parts.proofs) {
        json value = {{"head", proof.head}, {"proof", proof.proof}};
        if (proof.leaf.has_value()) {
            value["leaf"] = registry::binary(*proof.leaf);
        }
        proofs.push_back(value);
    }
    return registry::canonicalCbor({{"v", kListingVersion}, {"body", registry::binary(body)},
        {"key", registry::ownerKeyJson(registry::publicKeyOf(root))},
        {"sig", registry::signatureJson(registry::signBody(root, kListingDomain, body))}, {"pow", parts.nonce},
        {"heads", heads}, {"proofs", proofs}});
}

CheckedListing checkListing(const Bytes& wire, const registry::OwnerKey& registryRoot, const std::uint64_t now)
{
    if (wire.size() > kListingMaxBytes) {
        throw BadListing("a listing is at most 64 KiB");
    }
    CheckedListing checked;
    json value;
    registry::OwnerKey key;
    registry::HybridSignature sig;
    Bytes body;
    std::uint64_t nonce = 0;
    std::vector<Bytes> heads;
    std::vector<AliasProof> proofs;
    try {
        value = registry::parseCanonicalCbor(wire);
        const json& map = registry::requireMap(value, {"v", "body", "key", "sig", "pow", "heads", "proofs"});
        if (registry::numberOf(map, "v") != kListingVersion) {
            throw BadListing("a listing of another version");
        }
        body = registry::binaryOf(map, "body");
        key = registry::ownerKeyFromJson(map.at("key"));
        sig = registry::signatureFromJson(map.at("sig"));
        nonce = registry::numberOf(map, "pow");
        if (!map.at("heads").is_array() || !map.at("proofs").is_array()) {
            throw BadListing("heads and proofs are lists");
        }
        for (const json& head : map.at("heads")) {
            if (!head.is_binary()) {
                throw BadListing("a head is bytes");
            }
            heads.emplace_back(head.get_binary().begin(), head.get_binary().end());
        }
        for (const json& item : map.at("proofs")) {
            const json& proofMap = registry::requireMap(item, {"head", "proof"}, {"leaf"});
            AliasProof proof{registry::numberOf(proofMap, "head"), proofMap.at("proof"), std::nullopt};
            if (proofMap.contains("leaf")) {
                proof.leaf = registry::binaryOf(proofMap, "leaf");
            }
            proofs.push_back(std::move(proof));
        }
        checked.body = decodeBody(body);
    } catch (const BadListing&) {
        throw;
    } catch (const std::exception& error) {
        throw BadListing(std::string("a listing does not parse: ") + error.what());
    }
    if (!registry::verifyBody(key, kListingDomain, body, sig)) {
        throw BadListing("a listing's signature does not hold");
    }
    checked.wire = wire;
    checked.hash = keyDigest(body);
    checked.fingerprintRaw = registry::keyIdOf(key);
    checked.fingerprint = toBase32(checked.fingerprintRaw);
    checked.pow = powDigest(checked.fingerprintRaw, nonce);
    if (leadingZeroBytes(checked.pow) < kPowMinZeroBytes) {
        throw BadListing("a listing's work falls short");
    }
    const ListingBody& listed = checked.body;
    if (listed.seq == 0) {
        throw BadListing("a listing's seq starts at 1");
    }
    if (listed.issuedAt > now + kClockSkewSeconds) {
        throw EarlyListing("a listing from the future");
    }
    if (expiresAt(listed) <= now) {
        throw BadListing("a listing past its life");
    }
    checkText(listed);
    if (listed.removed) {
        if (!heads.empty() || !proofs.empty()) {
            throw BadListing("a removal carries no proofs");
        }
        return checked;
    }
    Descriptor invite;
    try {
        invite = parseDescriptor(listed.invite);
    } catch (const std::exception& error) {
        throw BadListing(std::string("a listing's invite does not parse: ") + error.what());
    }
    if (invite.fingerprint != checked.fingerprint) {
        throw BadListing("a listing's invite names another account");
    }
    checkAliases(listed, invite, heads, proofs, registryRoot, now);
    checked.aliasWeight = aliasWeightOf(listed.aliases);
    return checked;
}

std::uint64_t expiresAt(const ListingBody& body)
{
    return body.issuedAt + (body.removed ? kRemovalKeepSeconds : kListingLifetimeSeconds);
}

std::uint64_t aliasWeightOf(const std::vector<AliasQuery>& aliases)
{
    std::uint64_t weight = 0;
    for (const AliasQuery& alias : aliases) {
        weight += registry::priceOf(registry::kFirstPrices, static_cast<std::uint8_t>(alias.name.size()));
    }
    return weight;
}

KeptKey keptKeyOf(const CheckedListing& listing)
{
    return KeptKey{listing.aliasWeight, listing.pow, listing.fingerprintRaw};
}

bool keptBefore(const KeptKey& a, const KeptKey& b)
{
    if (a.aliasWeight != b.aliasWeight) {
        return a.aliasWeight > b.aliasWeight;
    }
    if (a.pow != b.pow) {
        return a.pow < b.pow;
    }
    return a.account < b.account;
}

Arrival compareArrival(const Held& held, const CheckedListing& arrived)
{
    if (arrived.body.seq < held.seq) {
        return Arrival::eOlder;
    }
    if (arrived.body.seq == held.seq) {
        if (arrived.hash == held.hash) {
            return Arrival::eSame;
        }
        return arrived.hash < held.hash ? Arrival::eNewer : Arrival::eOlder;
    }
    if (!arrived.body.removed && arrived.body.issuedAt < held.issuedAt + kMinReissueSeconds) {
        return Arrival::eTooSoon;
    }
    return Arrival::eNewer;
}

}  // namespace bazarish::catalog
