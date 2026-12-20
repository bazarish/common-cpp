// Bazarish project (c) 2026
#include "bazarish/RegistryKeys.hpp"

#include <algorithm>
#include <stdexcept>
#include <string>
#include <utility>

namespace {

using bazarish::Bytes;
using bazarish::Identity;
using bazarish::Key;
using bazarish::SecretBytes;

constexpr char kSlotLabel[] = "bazarish registry slot v1";
constexpr char kStateKeyLabel[] = "bazarish registry state key v1";
constexpr char kBindingInfo[] = "bazarish registry binding v1";
constexpr char kOwnerInfo[] = "bazarish registry owner v1";
constexpr char kCellKeyInfo[] = "bazarish registry cell key v1";
constexpr char kCellSealInfo[] = "bazarish registry cell seal v1";
constexpr char kNameSeedInfo[] = "bazarish registry name seed v1";
constexpr char kEd25519Info[] = "ed25519";
constexpr char kMlDsaInfo[] = "ml-dsa-65";
constexpr std::size_t kCounterBytes = 4;
constexpr std::size_t kNameHashBytes = 32;
constexpr unsigned char kDomainEnd = 0x00;

void append(Bytes& target, const Bytes& tail)
{
    target.insert(target.end(), tail.begin(), tail.end());
}

Bytes textBytes(const std::string_view text)
{
    return Bytes(text.begin(), text.end());
}

SecretBytes nameHash(const std::string& pass)
{
    return SecretBytes(bazarish::argon2id(textBytes(pass), textBytes(bazarish::registry::kNameSalt),
        bazarish::registry::kNameArgon2, kNameHashBytes));
}

SecretBytes derive(const SecretBytes& secret, const Bytes& salt, const std::string& info)
{
    return SecretBytes(
        bazarish::hkdfSha256(secret.bytes(), salt, info, bazarish::registry::kKeySeedBytes));
}

Identity identityFromSeed(const SecretBytes& seed)
{
    return Identity(Key::fromRawEd25519Private(derive(seed, {}, kEd25519Info)),
        Key::fromMlDsa65Seed(derive(seed, {}, kMlDsaInfo)));
}

Bytes signedMessage(const bazarish::registry::OwnerKey& key, const std::string_view domain,
    const Bytes& body)
{
    Bytes message = textBytes(domain);
    message.push_back(kDomainEnd);
    append(message, bazarish::registry::keyIdOf(key));
    append(message, body);
    return message;
}

Bytes binaryField(const nlohmann::json& value, const char* const name)
{
    const nlohmann::json::binary_t& binary = value.at(name).get_binary();
    return Bytes(binary.begin(), binary.end());
}

}  // namespace

namespace bazarish::registry {

Bytes slotBytes(const SlotRef& slot)
{
    if (slot.id.size() != kSlotIdBytes) {
        throw std::invalid_argument("a slot id is " + std::to_string(kSlotIdBytes) + " bytes");
    }
    Bytes out(1 + slot.id.size());
    out[0] = slot.length;
    std::copy(slot.id.begin(), slot.id.end(), out.begin() + 1);
    return out;
}

Bytes slotKey(const SlotRef& slot)
{
    Bytes input = textBytes(kStateKeyLabel);
    append(input, slotBytes(slot));
    return keyDigest(input);
}

NameSlot deriveSlot(const AliasQuery& query)
{
    const std::string name = normalizeAlias(query.name);
    const std::string word = normalizeAliasWord(query.word);
    const SecretBytes s = nameHash(name);
    const std::uint8_t length = static_cast<std::uint8_t>(name.size());

    Bytes slotInput = textBytes(kSlotLabel);
    slotInput.push_back(length);
    append(slotInput, s.bytes());
    SlotRef slot{length, keyDigest(slotInput)};

    const SecretBytes bindingSource
        = word.empty() ? s : nameHash(name + kAliasWordSeparator + word);
    SecretBytes bindingKey(
        hkdfSha256(bindingSource.bytes(), slot.id, kBindingInfo, kBindingKeyBytes));
    return NameSlot{std::move(slot), std::move(bindingKey)};
}

OwnerKey publicKeyOf(const Identity& identity)
{
    return OwnerKey{identity.classical().publicDer(), identity.pq().publicDer()};
}

Bytes keyIdOf(const OwnerKey& key)
{
    Bytes both = key.classical;
    append(both, key.pq);
    return keyDigest(both);
}

OwnerKey ownerKeyFromJson(const nlohmann::json& value)
{
    OwnerKey key{binaryField(value, "c"), binaryField(value, "q")};
    if (!Key::fromPublicDer(key.classical).isA(kClassicalSigningAlgorithm)
        || !Key::fromPublicDer(key.pq).isA(kPqSigningAlgorithm)) {
        throw std::invalid_argument("an owner key is Ed25519 with ML-DSA-65");
    }
    return key;
}

nlohmann::json ownerKeyJson(const OwnerKey& key)
{
    return {{"c", nlohmann::json::binary(key.classical)}, {"q", nlohmann::json::binary(key.pq)}};
}

SecretBytes nameSeedOf(const Identity& accountRoot)
{
    SecretBytes both(accountRoot.classical().rawPrivate());
    both.append(SecretBytes(accountRoot.pq().rawPrivate()).bytes());
    return SecretBytes(hkdfSha256(both.bytes(), {}, kNameSeedInfo, kNameSeedBytes));
}

Identity ownerIdentity(const SecretBytes& nameSeed, const SlotRef& slot, const std::uint32_t n)
{
    if (nameSeed.size() != kNameSeedBytes) {
        throw std::invalid_argument("a name seed is " + std::to_string(kNameSeedBytes) + " bytes");
    }
    std::string info = kOwnerInfo;
    Bytes counter;
    appendBigEndian(counter, n, kCounterBytes);
    info.append(counter.begin(), counter.end());
    return identityFromSeed(derive(nameSeed, slot.id, info));
}

CellKeys cellKeys(const SecretBytes& nameSeed)
{
    if (nameSeed.size() != kNameSeedBytes) {
        throw std::invalid_argument("a name seed is " + std::to_string(kNameSeedBytes) + " bytes");
    }
    Identity signer = identityFromSeed(derive(nameSeed, {}, kCellKeyInfo));
    Bytes cellId = keyIdOf(publicKeyOf(signer));
    return CellKeys{std::move(signer), std::move(cellId), derive(nameSeed, {}, kCellSealInfo)};
}

HybridSignature signBody(const Identity& signer, const std::string_view domain, const Bytes& body)
{
    const Bytes message = signedMessage(publicKeyOf(signer), domain, body);
    return HybridSignature{sign(signer.classical(), message), sign(signer.pq(), message)};
}

bool verifyBody(const OwnerKey& key, const std::string_view domain, const Bytes& body,
    const HybridSignature& signature)
{
    const Key classical = Key::fromPublicDer(key.classical);
    const Key pq = Key::fromPublicDer(key.pq);
    if (!classical.isA(kClassicalSigningAlgorithm) || !pq.isA(kPqSigningAlgorithm)) {
        return false;
    }
    const Bytes message = signedMessage(key, domain, body);
    return verify(classical, message, signature.classical) && verify(pq, message, signature.pq);
}

nlohmann::json signatureJson(const HybridSignature& signature)
{
    return {{"c", nlohmann::json::binary(signature.classical)},
        {"q", nlohmann::json::binary(signature.pq)}};
}

HybridSignature signatureFromJson(const nlohmann::json& value)
{
    return HybridSignature{binaryField(value, "c"), binaryField(value, "q")};
}

}  // namespace bazarish::registry
