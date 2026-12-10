// Bazarish project (c) 2026
#pragma once

#include "bazarish/Address.hpp"
#include "bazarish/Argon2.hpp"
#include "bazarish/Bytes.hpp"
#include "bazarish/Crypto.hpp"
#include "bazarish/SecretBytes.hpp"

#include <nlohmann/json.hpp>

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace bazarish::registry {

inline constexpr std::size_t kSlotIdBytes = 32;
inline constexpr std::size_t kNameSeedBytes = 32;
inline constexpr std::size_t kBindingKeyBytes = 32;
inline constexpr std::size_t kKeySeedBytes = 32;
inline constexpr char kNameSalt[] = "bazarish registry name v1";
inline constexpr Argon2Cost kNameArgon2{4096, 1, 1};

struct SlotRef {
    std::uint8_t length = 0;
    Bytes id;

    bool operator==(const SlotRef&) const = default;
};

Bytes slotBytes(const SlotRef& slot);
Bytes slotKey(const SlotRef& slot);

struct NameSlot {
    SlotRef slot;
    SecretBytes bindingKey;
};

NameSlot deriveSlot(const AliasQuery& query);

struct OwnerKey {
    Bytes classical;
    Bytes pq;

    bool operator==(const OwnerKey&) const = default;
};

OwnerKey publicKeyOf(const Identity& identity);
// keyDigest(Ed25519 SPKI || ML-DSA-65 SPKI).
Bytes keyIdOf(const OwnerKey& key);
OwnerKey ownerKeyFromJson(const nlohmann::json& value);
nlohmann::json ownerKeyJson(const OwnerKey& key);

SecretBytes nameSeedOf(const Identity& accountRoot);
Identity ownerIdentity(const SecretBytes& nameSeed, const SlotRef& slot, std::uint32_t n);

struct CellKeys {
    Identity signer;
    Bytes cellId;
    SecretBytes sealSeed;
};

CellKeys cellKeys(const SecretBytes& nameSeed);

struct HybridSignature {
    Bytes classical;
    Bytes pq;

    bool operator==(const HybridSignature&) const = default;
};

HybridSignature signBody(const Identity& signer, std::string_view domain, const Bytes& body);
bool verifyBody(
    const OwnerKey& key, std::string_view domain, const Bytes& body, const HybridSignature& signature);
nlohmann::json signatureJson(const HybridSignature& signature);
HybridSignature signatureFromJson(const nlohmann::json& value);

}  // namespace bazarish::registry
