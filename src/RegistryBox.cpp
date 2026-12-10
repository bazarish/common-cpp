// Bazarish project (c) 2026
#include "bazarish/RegistryBox.hpp"
#include "bazarish/Crypto.hpp"
#include "bazarish/JsonRead.hpp"
#include "bazarish/RegistryCbor.hpp"

#include <algorithm>
#include <stdexcept>

namespace {

using bazarish::Bytes;
using bazarish::SecretBytes;
using bazarish::registry::SealedBox;

constexpr char kRecordKeyInfo[] = "bazarish registry record key v1";
constexpr char kCellBoxInfo[] = "bazarish registry cell box v1";
constexpr std::size_t kSeqBytes = 8;
constexpr std::size_t kLengthBytes = 4;

struct BoxKey {
    Bytes key;
    Bytes nonce;
};

BoxKey boxKey(const SecretBytes& secret, const Bytes& salt, const char* const info)
{
    if (salt.size() != bazarish::registry::kBoxSaltBytes) {
        throw std::invalid_argument("a box salt is " + std::to_string(bazarish::registry::kBoxSaltBytes) + " bytes");
    }
    const SecretBytes both(bazarish::hkdfSha256(
        secret.bytes(), salt, info, bazarish::kAeadKeyBytes + bazarish::kAeadNonceBytes));
    const auto split = both.bytes().begin() + static_cast<std::ptrdiff_t>(bazarish::kAeadKeyBytes);
    return BoxKey{Bytes(both.bytes().begin(), split), Bytes(split, both.bytes().end())};
}

void wipe(BoxKey& key)
{
    std::fill(key.key.begin(), key.key.end(), 0);
}

// A big-endian length, the payload, zeros up to exactly `size`.
SecretBytes padExact(const Bytes& payload, const std::size_t size)
{
    if (payload.size() + kLengthBytes > size) {
        throw std::length_error("the registry box does not hold that much");
    }
    SecretBytes out(size);
    bazarish::putBigEndian(bazarish::ByteBuffer(out.data(), kLengthBytes), payload.size());
    std::copy(payload.begin(), payload.end(), out.data() + kLengthBytes);
    return out;
}

std::optional<SecretBytes> unpadExact(const SecretBytes& padded)
{
    if (padded.size() < kLengthBytes) {
        return std::nullopt;
    }
    const std::uint64_t length = bazarish::getBigEndian(bazarish::ByteView(padded.bytes().data(), kLengthBytes));
    if (length > padded.size() - kLengthBytes) {
        return std::nullopt;
    }
    const auto begin = padded.bytes().begin() + static_cast<std::ptrdiff_t>(kLengthBytes);
    const auto end = begin + static_cast<std::ptrdiff_t>(length);
    if (!std::all_of(end, padded.bytes().end(), [](const unsigned char b) { return b == 0; })) {
        return std::nullopt;
    }
    return SecretBytes(Bytes(begin, end));
}

Bytes withSeq(Bytes prefix, const std::uint64_t seq)
{
    bazarish::appendBigEndian(prefix, seq, kSeqBytes);
    return prefix;
}

SealedBox seal(const SecretBytes& secret, const char* const info, const Bytes& associated,
    const Bytes& payload, const std::size_t padBytes)
{
    Bytes salt = bazarish::randomBytes(bazarish::registry::kBoxSaltBytes);
    BoxKey key = boxKey(secret, salt, info);
    const SecretBytes padded = padExact(payload, padBytes);
    Bytes ct = bazarish::aeadSeal(key.key, key.nonce, padded.bytes(), associated);
    wipe(key);
    return SealedBox{std::move(salt), std::move(ct)};
}

std::optional<SecretBytes> open(const SecretBytes& secret, const char* const info,
    const Bytes& associated, const SealedBox& box, const std::size_t padBytes)
{
    if (box.salt.size() != bazarish::registry::kBoxSaltBytes
        || box.ct.size() != padBytes + bazarish::kAeadTagBytes) {
        return std::nullopt;
    }
    BoxKey key = boxKey(secret, box.salt, info);
    const std::optional<SecretBytes> padded = bazarish::aeadOpen(key.key, key.nonce, box.ct, associated);
    wipe(key);
    if (!padded.has_value()) {
        return std::nullopt;
    }
    return unpadExact(*padded);
}

Bytes recordAssociated(const bazarish::registry::SlotRef& slot, const std::uint64_t seq, const Bytes& ownerId)
{
    Bytes out = withSeq(bazarish::registry::slotBytes(slot), seq);
    out.insert(out.end(), ownerId.begin(), ownerId.end());
    return out;
}

}  // namespace

namespace bazarish::registry {

SealedBox sealRecord(const SecretBytes& bindingKey, const SlotRef& slot, const std::uint64_t seq,
    const Bytes& ownerId, const std::optional<std::string>& descriptor)
{
    nlohmann::json content = nlohmann::json::object();
    if (descriptor.has_value()) {
        content["d"] = *descriptor;
    }
    return seal(bindingKey, kRecordKeyInfo, recordAssociated(slot, seq, ownerId),
        canonicalCbor(content), kRecordPadBytes);
}

std::optional<RecordContent> openRecord(const SecretBytes& bindingKey, const SlotRef& slot,
    const std::uint64_t seq, const Bytes& ownerId, const SealedBox& box)
{
    const std::optional<SecretBytes> payload
        = open(bindingKey, kRecordKeyInfo, recordAssociated(slot, seq, ownerId), box, kRecordPadBytes);
    if (!payload.has_value()) {
        return std::nullopt;
    }
    const nlohmann::json content = parseCanonicalCbor(payload->bytes());
    if (!content.is_object()) {
        throw std::invalid_argument("a record holds a map");
    }
    RecordContent out;
    for (const auto& [key, value] : content.items()) {
        if (key != "d") {
            throw std::invalid_argument("a record holds only its descriptor");
        }
        out.descriptor = value.get<std::string>();
    }
    return out;
}

SealedBox sealCell(const SecretBytes& sealSeed, const Bytes& cellId, const std::uint64_t seq,
    const Bytes& content)
{
    return seal(sealSeed, kCellBoxInfo, withSeq(cellId, seq), content, kCellPadBytes);
}

std::optional<SecretBytes> openCell(
    const SecretBytes& sealSeed, const Bytes& cellId, const std::uint64_t seq, const SealedBox& box)
{
    return open(sealSeed, kCellBoxInfo, withSeq(cellId, seq), box, kCellPadBytes);
}

}  // namespace bazarish::registry
