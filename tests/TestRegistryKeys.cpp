// Bazarish project (c) 2026
#include "bazarish/RegistryKeys.hpp"

#include "TestUtil.hpp"

#include <string>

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
    CHECK(toHex(plain.slot.id) == "fab2737c256b7621b3d1826fad2aed6083d3d304cd2c968a4a06294d87e1faee");
    CHECK(toHex(plain.bindingKey.bytes()) == "8d36c41944b43a007ba3dacb1c08d13acf1132a570cc085c6944d71adf798be8");

    const NameSlot worded = deriveSlot(AliasQuery{"alice", "Blue"});
    CHECK(worded.slot == plain.slot);
    CHECK(toHex(worded.bindingKey.bytes()) == "56315ea5cec390ff30a8d5daa031d303f257e878316b9daabad4a717ef0c0bb0");

    CHECK(deriveSlot(AliasQuery{"alicf"}).slot != plain.slot);
    CHECK_THROWS(deriveSlot(AliasQuery{"al ce"}));
    CHECK_THROWS(deriveSlot(AliasQuery{std::string(kAliasMaxLength + 1, 'a')}));
}

void checkOwnerKeys()
{
    const SlotRef slot = deriveSlot(AliasQuery{"alice"}).slot;
    const Identity owner = ownerIdentity(vectorSeed(), slot, kVectorCounter);
    CHECK(toHex(rawEd25519(owner.classical().publicDer()))
        == "33805ff85b245389fffd520f37cda85a5dc23d38ca5ba8afa6dbb1e4afbbc10e");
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

}  // namespace

int main()
try {
    checkSlotVectors();
    checkOwnerKeys();
    checkSignatures();
    return 0;
} catch (...) {
    return testutil::failed();
}
