// Bazarish project (c) 2026
#include "bazarish/RegistryKeys.hpp"
#include "bazarish/RegistryReader.hpp"

#include "TestUtil.hpp"

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

using namespace bazarish;
using namespace bazarish::registry;

namespace {

constexpr std::uint32_t kVectorCounter = 3;
constexpr std::size_t kEd25519SpkiPrefixBytes = 12;

SecretBytes vectorSeed()
{
    Bytes seed(kNameSeedBytes);
    for (std::size_t i = 0; i < seed.size(); ++i) {
        seed[i] = static_cast<unsigned char>(i);
    }
    return SecretBytes(seed);
}

Bytes rawEd25519(const Bytes& spki)
{
    return Bytes(spki.begin() + kEd25519SpkiPrefixBytes, spki.end());
}

// Against an independent implementation; s is Argon2id of "alice" and of "alice-blue".
void checkSlotVectors()
{
    const NameSlot plain = deriveSlot(AliasQuery{"Alice"});
    CHECK(plain.slot.length == 5);
    CHECK(toHex(plain.slot.id) == "ba3ffd7b9b0125b09cf62ff78564d3aad742dc62e7b6fc9d641d3aac6f8b1420");
    CHECK(toHex(plain.bindingKey.bytes()) == "daf52cf1ebfe0ff63faf63e658567c426e0588bb3dd6cf0ac888d4a5714f80b0");

    const NameSlot worded = deriveSlot(AliasQuery{"alice", "Blue"});
    CHECK(worded.slot == plain.slot);
    CHECK(toHex(worded.bindingKey.bytes()) == "a21efd4031d940def54aa8a55a81f9389e2c452a880efbb617509ed612e68509");

    CHECK(deriveSlot(AliasQuery{"alicf"}).slot != plain.slot);
    CHECK_THROWS(deriveSlot(AliasQuery{"al ce"}));
    CHECK_THROWS(deriveSlot(AliasQuery{std::string(kAliasMaxLength + 1, 'a')}));
}

void checkOwnerKeys()
{
    const SlotRef slot = deriveSlot(AliasQuery{"alice"}).slot;
    const Identity owner = ownerIdentity(vectorSeed(), slot, kVectorCounter);
    CHECK(toHex(rawEd25519(owner.classical().publicDer()))
        == "881c5e5251dc8101d3f9baeb7588b20632afe178679ec322dfaae16b5b2b159c");
    CHECK(owner.pq().isA(kPqSigningAlgorithm));

    const Identity again = ownerIdentity(vectorSeed(), slot, kVectorCounter);
    CHECK(publicKeyOf(again) == publicKeyOf(owner));
    CHECK(publicKeyOf(ownerIdentity(vectorSeed(), slot, kVectorCounter + 1)).pq != publicKeyOf(owner).pq);
    CHECK(publicKeyOf(ownerIdentity(vectorSeed(), deriveSlot(AliasQuery{"bob"}).slot, kVectorCounter))
        != publicKeyOf(owner));
    CHECK_THROWS(ownerIdentity(SecretBytes(Bytes(kNameSeedBytes - 1, 0)), slot, 0));

    const CellKeys cell = cellKeys(vectorSeed());
    CHECK(toHex(rawEd25519(cell.signer.classical().publicDer()))
        == "d5ce8be90048fcc999801093bad87e6cb5997500bab77ac7d786b8ae0b566d34");
    CHECK(cell.cellId == keyIdOf(publicKeyOf(cell.signer)));
    CHECK(cell.sealSeed.size() == kKeySeedBytes);
}

void checkNameSeed()
{
    const Identity root = Identity::generate();
    const SecretBytes seed = nameSeedOf(root);
    CHECK(seed.size() == kNameSeedBytes);
    CHECK(nameSeedOf(Identity::fromPrivatePem(root.privatePem())) == seed);

    const Identity other = Identity::generate();
    const auto half = [](const Key& key) { return Key::fromPrivatePem(key.privatePem()); };
    CHECK(nameSeedOf(Identity(half(root.classical()), half(other.pq()))) != seed);
    CHECK(nameSeedOf(Identity(half(other.classical()), half(root.pq()))) != seed);
}

void checkSignatures()
{
    const Identity signer = ownerIdentity(vectorSeed(), deriveSlot(AliasQuery{"alice"}).slot, 0);
    const OwnerKey key = publicKeyOf(signer);
    const Bytes body{1, 2, 3};
    const HybridSignature signature = signBody(signer, "bazarish registry record v1", body);
    CHECK(verifyBody(key, "bazarish registry record v1", body, signature));
    CHECK(!verifyBody(key, "bazarish registry offer v1", body, signature));
    CHECK(!verifyBody(key, "bazarish registry record v1", Bytes{1, 2, 4}, signature));

    HybridSignature halfForged = signature;
    halfForged.pq[0] ^= 1;
    CHECK(!verifyBody(key, "bazarish registry record v1", body, halfForged));
    halfForged = signature;
    halfForged.classical[0] ^= 1;
    CHECK(!verifyBody(key, "bazarish registry record v1", body, halfForged));

    const OwnerKey other = publicKeyOf(ownerIdentity(vectorSeed(), deriveSlot(AliasQuery{"bob"}).slot, 0));
    const OwnerKey spliced{key.classical, other.pq};
    CHECK(!verifyBody(spliced, "bazarish registry record v1", body, signature));

    CHECK(ownerKeyFromJson(ownerKeyJson(key)) == key);
    CHECK(signatureFromJson(signatureJson(signature)) == signature);
    CHECK_THROWS(ownerKeyFromJson(ownerKeyJson(OwnerKey{key.pq, key.classical})));
}

void checkHeadFloor()
{
    std::vector<std::pair<std::uint64_t, std::uint64_t>> saved;
    HeadFloor floor(1, 5, [&saved](const std::uint64_t epoch, const std::uint64_t seq) { saved.emplace_back(epoch, seq); });
    Head head;
    head.epoch = 1;
    head.seq = 5;
    floor.admit(head);
    CHECK(saved.empty());
    head.seq = 4;
    CHECK_THROWS(floor.admit(head));
    head.seq = 7;
    floor.admit(head);
    head.epoch = 2;
    head.seq = 1;
    floor.admit(head);
    head.epoch = 1;
    head.seq = 9;
    CHECK_THROWS(floor.admit(head));
    CHECK((saved == std::vector<std::pair<std::uint64_t, std::uint64_t>>{{1, 7}, {2, 1}}));
}

}  // namespace

int main()
try {
    checkSlotVectors();
    checkOwnerKeys();
    checkNameSeed();
    checkSignatures();
    checkHeadFloor();
    return 0;
} catch (...) {
    return testutil::failed();
}
