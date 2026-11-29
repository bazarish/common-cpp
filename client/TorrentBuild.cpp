// Bazarish project (c) 2026
#include "TorrentBuild.hpp"

#include "FailureCause.hpp"

#include <bazarish/Crypto.hpp>
#include <bazarish/KeyedSeal.hpp>

#include <openssl/evp.h>
#include <openssl/sha.h>

#include <algorithm>
#include <bit>
#include <fstream>
#include <functional>
#include <memory>
#include <stdexcept>
#include <vector>

namespace bazarish::client {

namespace {

constexpr char kContentKeyInfo[] = "bazarish torrent content v1";
constexpr char kNameSealLabel[] = "bazarish torrent name v1";
constexpr std::size_t kAesBlockBytes = 16;
constexpr std::size_t kCounterBytes = 16;
constexpr int kBitsPerByte = 8;
constexpr std::size_t kMinPieceBytes = 256 * 1024;
constexpr std::size_t kMaxPieceBytes = 16 * 1024 * 1024;
constexpr std::uint64_t kTargetPieces = 2048;
// The sealed name lands in a file name: 255 bytes leave room for the prefix, the nonce, the tag and base64.
constexpr std::size_t kMaxSealedNameBytes = 120;
constexpr unsigned char kUtf8ContinuationMask = 0xC0;
constexpr unsigned char kUtf8Continuation = 0x80;

using CipherCtx = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

using Transform = std::function<void(std::uint64_t, std::uint8_t*, std::size_t)>;

std::string shortenUtf8(const std::string& text, const std::size_t limit)
{
    if (text.size() <= limit) {
        return text;
    }
    std::size_t end = limit;
    while (end > 0
        && (static_cast<unsigned char>(text[end]) & kUtf8ContinuationMask) == kUtf8Continuation) {
        --end;
    }
    return text.substr(0, end);
}

void appendBencodedText(std::string& out, const std::string_view text)
{
    out += std::to_string(text.size());
    out += ':';
    out += text;
}

void appendBencodedNumber(std::string& out, const std::uint64_t value)
{
    out += 'i';
    out += std::to_string(value);
    out += 'e';
}

BuiltTorrent build(const std::filesystem::path& file, const std::string& name,
    const Transform& transform, const bool padded, const std::stop_token& stop,
    const BuildProgressFn& progress)
{
    const std::uint64_t stored = std::filesystem::file_size(file);
    const std::uint64_t length = padded ? paddedTorrentLength(stored) : stored;
    const std::size_t pieceBytes = torrentPieceBytes(length);
    std::ifstream in(file, std::ios::binary);
    if (!in) {
        throw std::runtime_error("cannot read the file to share");
    }
    std::string hashes;
    Sha256 plainDigest;
    std::vector<std::uint8_t> piece(pieceBytes);
    for (std::uint64_t offset = 0; offset < length; offset += pieceBytes) {
        if (stop.stop_requested()) {
            throw LocalError(LocalFailure::eStopped, "sharing the file was stopped");
        }
        const auto size = static_cast<std::size_t>(std::min<std::uint64_t>(pieceBytes, length - offset));
        const auto real = static_cast<std::size_t>(
            offset < stored ? std::min<std::uint64_t>(size, stored - offset) : 0);
        in.read(reinterpret_cast<char*>(piece.data()), static_cast<std::streamsize>(real));
        if (static_cast<std::size_t>(in.gcount()) != real) {
            throw std::runtime_error("the file to share changed while it was read");
        }
        plainDigest.update(ByteView(piece.data(), real));
        std::fill(piece.begin() + static_cast<std::ptrdiff_t>(real),
            piece.begin() + static_cast<std::ptrdiff_t>(size), std::uint8_t{0});
        if (transform) {
            transform(offset, piece.data(), size);
        }
        std::array<unsigned char, SHA_DIGEST_LENGTH> digest{};
        SHA1(piece.data(), size, digest.data());
        hashes.append(reinterpret_cast<const char*>(digest.data()), digest.size());
        if (progress) {
            progress(std::min(offset + size, stored), stored);
        }
    }
    // BEP 3: an info dictionary's keys in sorted order.
    std::string info = "d";
    appendBencodedText(info, "length");
    appendBencodedNumber(info, length);
    appendBencodedText(info, "name");
    appendBencodedText(info, name);
    appendBencodedText(info, "piece length");
    appendBencodedNumber(info, pieceBytes);
    appendBencodedText(info, "pieces");
    appendBencodedText(info, hashes);
    info += 'e';

    BuiltTorrent built;
    built.sha256 = toHex(plainDigest.digest());
    SHA1(reinterpret_cast<const unsigned char*>(info.data()), info.size(), built.infoHash.data());
    std::string content = "d";
    appendBencodedText(content, "info");
    content += info;
    content += 'e';
    built.content.assign(content.begin(), content.end());
    return built;
}

}  // namespace

TorrentCipher::TorrentCipher(const SecretBytes& fileKey)
    : key_(hkdfSha256(fileKey.bytes(), {}, kContentKeyInfo, kTorrentKeyBytes))
{
    if (fileKey.size() != kTorrentKeyBytes) {
        throw std::invalid_argument("a torrent key is 32 bytes");
    }
}

void TorrentCipher::apply(const std::uint64_t offset, std::uint8_t* const data,
    const std::size_t size) const
{
    std::array<unsigned char, kCounterBytes> counter{};
    std::uint64_t block = offset / kAesBlockBytes;
    for (std::size_t i = 0; i < sizeof(block); ++i) {
        counter[kCounterBytes - 1 - i] = static_cast<unsigned char>(block >> (i * kBitsPerByte));
    }
    const CipherCtx ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (ctx == nullptr
        || EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_ctr(), nullptr, key_.bytes().data(),
               counter.data()) != 1) {
        throw std::runtime_error("AES-CTR setup failed");
    }
    int written = 0;
    std::array<unsigned char, kAesBlockBytes> skip{};
    const auto lead = static_cast<int>(offset % kAesBlockBytes);
    if (lead > 0 && EVP_EncryptUpdate(ctx.get(), skip.data(), &written, skip.data(), lead) != 1) {
        throw std::runtime_error("AES-CTR failed");
    }
    if (size > 0
        && EVP_EncryptUpdate(ctx.get(), data, &written, data, static_cast<int>(size)) != 1) {
        throw std::runtime_error("AES-CTR failed");
    }
}

std::string encryptedTorrentName(const SecretBytes& fileKey, const std::string& name)
{
    const std::string shown = shortenUtf8(name, kMaxSealedNameBytes);
    const KeyedSeal seal(fileKey.bytes(), kNameSealLabel);
    return std::string(kEncryptedTorrentPrefix) + toBase64Url(seal.seal(Bytes(shown.begin(), shown.end())));
}

std::optional<std::string> decryptedTorrentName(
    const SecretBytes& fileKey, const std::string_view torrentName)
{
    if (!torrentName.starts_with(kEncryptedTorrentPrefix)) {
        return std::nullopt;
    }
    Bytes sealed;
    try {
        sealed = fromBase64Url(std::string(torrentName.substr(kEncryptedTorrentPrefix.size())));
    } catch (const std::invalid_argument&) {
        return std::nullopt;
    }
    const KeyedSeal seal(fileKey.bytes(), kNameSealLabel);
    const std::optional<SecretBytes> opened = seal.open(sealed);
    if (!opened) {
        return std::nullopt;
    }
    return std::string(opened->bytes().begin(), opened->bytes().end());
}

std::size_t torrentPieceBytes(const std::uint64_t fileBytes)
{
    const std::uint64_t wanted = (fileBytes + kTargetPieces - 1) / kTargetPieces;
    return static_cast<std::size_t>(
        std::clamp<std::uint64_t>(std::bit_ceil(wanted), kMinPieceBytes, kMaxPieceBytes));
}

BuiltTorrent buildTorrent(const std::filesystem::path& file, const std::string& name,
    const std::stop_token& stop, const BuildProgressFn& progress)
{
    return build(file, name, {}, false, stop, progress);
}

BuiltTorrent buildTorrent(const std::filesystem::path& file, const std::string& name,
    const TorrentCipher& cipher, const std::stop_token& stop, const BuildProgressFn& progress)
{
    return build(file, name,
        [&cipher](const std::uint64_t offset, std::uint8_t* const data, const std::size_t size) {
            cipher.apply(offset, data, size);
        },
        true, stop, progress);
}

std::uint64_t paddedTorrentLength(const std::uint64_t length)
{
    if (length < 2) {
        return length;
    }
    const auto exponent = static_cast<std::uint64_t>(std::bit_width(length) - 1);
    const auto kept = static_cast<std::uint64_t>(std::bit_width(exponent));
    const std::uint64_t mask = (std::uint64_t{1} << (exponent - kept)) - 1;
    return (length + mask) & ~mask;
}

}  // namespace bazarish::client
