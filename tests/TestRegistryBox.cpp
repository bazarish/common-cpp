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
    "878e9718ceb444f73d715cc9ef7c182094570c5e48e9520748952abc0054a9cfb7532269eabd5a4547e33fc9315593f6"
    "fcf8b92aca1ad3214f976ad5a00adbc8f2d53d6f4f7b6e727224dce7adaf5f4bf2ba31e7ef4b3ca90eaf4d14ce1e298f"
    "775af94478c5473818d6876a56855fe462fe85e47b756ef9d1404d81c74d677fbd6bc95043ed9e93d66845049044d1ac"
    "7e940c5c22e0c7c27f87832add706a092e428963ad366b5561cd5c7d934fcbd483fbd36082302ad64a9d7143cf27e980"
    "480c214e0b45effa1b4b34f6c6ee1ebfcfbc992e9329e5ca93e861b380c59480b22c36caaf40035f9a4b2cefa6911e23"
    "4a9c8071763bfc3ebab2292d42c0a6a10f50c583c14b33db83c6e0f6139aee06af88a338f3aab40bb4c21bc21b22555c"
    "ae55052e99173c7c23171ab2267c1af66fb8bdc31255860e66f1aa1d9d8e85f8b4a1fa9c8ef0b0826c47a173977dae10"
    "d7efb62f1e302d03c63793a826836fe6b5cd2508acd4512a4bef436b61fb7761184917d10b246bde343b2da292ad98dc"
    "9822f0b43bcbde7b1613699af9e700154e18921caedd3889ad42632f9a6c0252cd29129ad4c657e21acd0948ee9aa0cf"
    "63994f063fca9fdbcce5e90465ecc2b9321ca0649fc4f87736104dba59bcd510f0ccbb90815b4a6a646044462a9b60e2"
    "bd48e6f51f92141badefa5f30b922af1cb0bbdc88943f9a8933b5d81066e530818aa45d4fc43f63b0b22e3b30d866b43"
    "fd3e8790bd12a5f5a14a4bc3135d1ebddfd743d948fc8125bf6d0f555273cc21f31c7808d278ff5e5c78ccdb1a95fc99"
    "1be5b2654dde4a7110787f425e90e33d1a7ad31386b0bd019c03395f4f60c90f2666c39ea44d3d3532e2051b9df262f6"
    "4862888b59e42039bdf5f5e32108a20304b3dcffbc897bec719bee4f4e3bf1b68bded565b303cb12890837a4294d4437"
    "168bf6cb86554e9e619adea740ae06837b411d287f77ca2e7630270343087ad606c780fd4b19363aa919789ad144e790"
    "dbac546dada5ab2ed9d4dcdc0840bbf677c905eab0f1214f09c48d7d9832416e42254bfcad149641fcbc0e56dd76544f"
    "c1e095c32cc34d3d76dfdd1e2add0a7174573ff0f631f2a04185b60966c9402c1c787ed83d8ac829489474cc74ea5197"
    "722332e130134e24d46ea7f93ef85d85b0abef3a590a4a5e86cbc796283f4d7dfc4128e7b6c948426d97f03bd96540ca"
    "3fab8f2395428133fcb9d39e6dea2df40a33ce6fc6c66008e6fcb3c76075fc4470311e200b2ddc82ed6da5433c815614"
    "5c46104d90daff53853ee09225780d48e0fb838a0a2764c480c4ac6612c360e1722d9fa44929768b312206aa64972946"
    "3f50b1f2d452c12567f82e241a8cb7e2a96bdf163dda869c36bfee6a1de721e35d867b4d09e78f56610bee133c6ae9c7"
    "21a0b9fa16062c7316186af3073999beb9927f702af0ba04cd512d3165b7c999";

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
