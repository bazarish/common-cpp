// Bazarish project (c) 2026
#include "bazarish/Crypto.hpp"
#include "bazarish/Descriptor.hpp"
#include "bazarish/KeyedSeal.hpp"
#include "bazarish/Limits.hpp"
#include "bazarish/RegistryBox.hpp"

#include "TestUtil.hpp"

#include <string>

using namespace bazarish;
using namespace bazarish::registry;

namespace {

constexpr std::uint64_t kVectorSeq = 5;
constexpr unsigned char kVectorSaltByte = 7;
constexpr unsigned char kVectorOwnerByte = 9;
constexpr std::size_t kB32Chars = 52;
constexpr char kTwoByteLetter[] = "\xd1\x8f";

// Sealed by an independent implementation for alice, seq 5, owner id 09.., salt 07...
const std::string kVectorCt =
    "6f8f9d5fa3fce982e1d3d08a97331077512fb58a8170f54721ddf820f966964654046c94f40ef13baea6ec1256d30859"
    "fe404494087bdc964525394f76bbd4e6b4ce1e89ffda496731573dbdeb68245e24ff91353c9f85ed0f60f4b66b2c74bd"
    "9e6ae22435538d713787d7c71d5ab7e8562a0366ad0875e7edaae449e957f244ae0d80878738384c3dda09ae37dba89b"
    "58ebddaaf5c01c1fd21aa9a387c9b8a3cd298d5373c36bdf45dd70c132bfcc7353a8c0cf8e582948ae5bae36ffe474d2"
    "814b13c129c75927a6e9cfda4d930f38bb638c228a6f9d882b6937a8faea24b0ab1cb26555956a092d621063c6a4c2d9"
    "ad1ce58ccae9ac54b726bdae61b9cd4eeab2f624a00c1eef14fbfb80eb86b2410c692cefbe34b9109a7d114dd04f24e1"
    "8f040da4ef8fad5be93d05acfdb678daaf1d3135d224136781888cabb8bfdf5643771a2868f3320fed28fd63afe685c6"
    "2d9432e846dcb90537c5662ff32b132367304c9ee7c033bfb598d15aa6567e5799591c7acba79e71959fb4e19dfe1304"
    "644237db8f414eb42c032e9e047dd5a83d9305a9c4441e1c6a0492b2628469e96e346ce676a1893f1a8f93d2fc4874d3"
    "6a20b3c93202bb153fcca10cef5f1f1f99aa5af9bbc7fe550a848fe15d6b8e754a56ec39b3d4a6d78eeeb94223af9c6d"
    "787b7c20549e34b8f6322abcd98650d4f31a6e939032ff39573e38f0daeb9e70cfb534c7203d8c39863a5e0805217c4e"
    "9532d5c350c828fffeb3eeae9ab95418e094507e26875381bce6f9637367949148585ee63223761d29afa49a6f10f2a5"
    "ef58147281358bab880d91cc3d9e300a628bdd99bf76e034ca24dac0121b45aaf8af24d9dabca560ec528b4e78b5c3b1"
    "404444d522a622c1290cc401681c56d52c15bb311373c0cc30a008c3ba4ddab5d0bf49bc593b92ba622b82d2a51a8aa6"
    "389bfac9e22680cf969429a7fafd3ebe92b61a5899993303ca8192c8ff5465f554172840a2e645520456ee34314007b5"
    "8debc4a3ad9b9c4a849c3ba4b396084d0b4afa84b134788acdec36d1df2c34977c18b923e3db9a1dadad2fbfa8cc6597"
    "240a43007f311c7041fd45710cbb0a17c5cdbb9fb41d096ba13fc2459e8657306f854e7592e5fb502bb93099e46843c1"
    "92a17f932d988770b36da6959b4660b6a86f5cc07b36e99371f7e94398af42072e7d5ee7a7aea8c74f7406225bca46de"
    "b2ed268fb544bf16dcde42df8cef5f4875045cfb0ae4bd0b3f29b1a7750b057fd7004f89af6cc6a0a4a56d3fdd9b23e8"
    "b41ede80d317fe244b1959f1708b04b06d829e7b40d9e8744b0582c4ea27e9470423b41a8407e1176ef436bd568932f9"
    "fd72c73f4771c83c7670978e31c6a5c9e0e4b1e410b3f50f2cbdf4674a959eb24d7e4d11c31844f6b9dc164e8561b01a"
    "3feeed1062555218d3de6b140a565840aff90ad15bfa37afb41b58370b62ef2d";

void checkVector()
{
    const NameSlot name = deriveSlot(AliasQuery{"alice"});
    const SealedBox box{Bytes(kBoxSaltBytes, kVectorSaltByte), fromHex(kVectorCt)};
    const Bytes ownerId(kSlotIdBytes, kVectorOwnerByte);
    const std::optional<RecordContent> opened = openRecord(name.bindingKey, name.slot, kVectorSeq, ownerId, box);
    CHECK(opened.has_value());
    CHECK(opened->descriptor == "https://bazari.sh/#invite?v=1");

    CHECK(!openRecord(deriveSlot(AliasQuery{"alice", "blue"}).bindingKey, name.slot, kVectorSeq, ownerId, box));
    CHECK(!openRecord(name.bindingKey, name.slot, kVectorSeq + 1, ownerId, box));
    CHECK(!openRecord(name.bindingKey, name.slot, kVectorSeq, Bytes(kSlotIdBytes, 0), box));
}

void checkRoundTrip()
{
    const NameSlot name = deriveSlot(AliasQuery{"bob"});
    const Bytes ownerId = randomBytes(kSlotIdBytes);
    const SealedBox pointing = sealRecord(name.bindingKey, name.slot, 1, ownerId, std::string("x"));
    const SealedBox nowhere = sealRecord(name.bindingKey, name.slot, 1, ownerId, std::nullopt);
    CHECK(pointing.ct.size() == kRecordPadBytes + kAeadTagBytes);
    CHECK(nowhere.ct.size() == pointing.ct.size());
    CHECK(openRecord(name.bindingKey, name.slot, 1, ownerId, pointing)->descriptor == "x");
    CHECK(!openRecord(name.bindingKey, name.slot, 1, ownerId, nowhere)->descriptor.has_value());

    const SealedBox twin = sealRecord(name.bindingKey, name.slot, 1, ownerId, std::string("x"));
    CHECK(twin.salt != pointing.salt);
    CHECK(twin.ct != pointing.ct);

    SealedBox cut = pointing;
    cut.ct.pop_back();
    CHECK(!openRecord(name.bindingKey, name.slot, 1, ownerId, cut));
    SealedBox shortSalt = pointing;
    shortSalt.salt.pop_back();
    CHECK(!openRecord(name.bindingKey, name.slot, 1, ownerId, shortSalt));
    CHECK_THROWS(sealRecord(name.bindingKey, name.slot, 1, ownerId, std::string(kRecordPadBytes, 'x')));
}

void checkLargestDescriptor()
{
    std::string name;
    while (name.size() + 2 <= kMaxAccountNameBytes) {
        name += kTwoByteLetter;
    }
    const Descriptor descriptor{
        Identity::generate().fingerprint(),
        std::string(kB32Chars, 'a') + ".b32.i2p",
        randomBytes(kLinkKeyBytes),
        name,
    };
    const std::string text = encodeDescriptor(descriptor);
    const NameSlot slot = deriveSlot(AliasQuery{"carol"});
    const Bytes ownerId = randomBytes(kSlotIdBytes);
    const SealedBox box = sealRecord(slot.bindingKey, slot.slot, 1, ownerId, text);
    CHECK(openRecord(slot.bindingKey, slot.slot, 1, ownerId, box)->descriptor == text);
}

void checkCell()
{
    const Bytes cellId = randomBytes(kSlotIdBytes);
    const SecretBytes seed(randomBytes(kKeySeedBytes));
    const Bytes content{1, 2, 3};
    const SealedBox box = sealCell(seed, cellId, 2, content);
    CHECK(box.ct.size() == kCellBytes);
    CHECK(openCell(seed, cellId, 2, box)->bytes() == content);
    CHECK(!openCell(seed, cellId, 3, box));
    CHECK(!openCell(SecretBytes(randomBytes(kKeySeedBytes)), cellId, 2, box));
    CHECK(sealCell(seed, cellId, 2, content).ct != box.ct);
    CHECK_THROWS(sealCell(seed, cellId, 2, Bytes(kCellPadBytes, 0)));
}

}  // namespace

int main()
try {
    checkVector();
    checkRoundTrip();
    checkLargestDescriptor();
    checkCell();
    return 0;
} catch (...) {
    return testutil::failed();
}
