// Bazarish project (c) 2026
#include "TorrentBuild.hpp"

#include "FailureCause.hpp"

#include <bazarish/Crypto.hpp>
#include <bazarish/KeyedSeal.hpp>
#include <bazarish/PathText.hpp>

#include <openssl/evp.h>
#include <openssl/sha.h>

#include <algorithm>
#include <array>
#include <bit>
#include <fstream>
#include <functional>
#include <limits>
#include <memory>
#include <utility>
#include <stdexcept>
#include <vector>

namespace bazarish::client {

namespace {

constexpr char kContentKeyInfo[] = "bazarish torrent content v1";
constexpr char kNameSealLabel[] = "bazarish torrent name v1";
constexpr std::size_t kAesBlockBytes = 16;
constexpr std::size_t kCounterBytes = 16;
constexpr int kBitsPerByte = 8;
// EVP_EncryptUpdate takes an int length.
constexpr std::size_t kMaxCipherStepBytes = std::numeric_limits<int>::max();
constexpr std::size_t kMinPieceBytes = 256 * 1024;
constexpr std::size_t kMaxPieceBytes = 16 * 1024 * 1024;
constexpr std::uint64_t kTargetPieces = 2048;
// The sealed name lands in a file name: 255 bytes leave room for the prefix, the nonce, the tag and base64.
constexpr std::size_t kMaxSealedNameBytes = 120;
constexpr unsigned char kUtf8ContinuationMask = 0xC0;
constexpr unsigned char kUtf8Continuation = 0x80;

using CipherCtx = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

using Transform = std::function<void(std::uint64_t, ByteBuffer)>;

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

class FileChain {
public:
    FileChain(const std::filesystem::path& root, const std::vector<FolderFile>& files)
    {
        if (files.empty()) {
            parts_.emplace_back(root, std::filesystem::file_size(root));
            return;
        }
        for (const FolderFile& file : files) {
            const std::filesystem::path path = folderFilePath(root, file);
            if (std::filesystem::file_size(path) != file.size) {
                throw std::runtime_error("a file to share changed while it was read");
            }
            parts_.emplace_back(path, file.size);
        }
    }

    std::uint64_t length() const
    {
        std::uint64_t total = 0;
        for (const auto& [path, size] : parts_) {
            total += size;
        }
        return total;
    }

    void read(ByteBuffer out)
    {
        while (!out.empty()) {
            if (!in_.is_open() || left_ == 0) {
                if (next_ == parts_.size()) {
                    throw std::runtime_error("a file to share changed while it was read");
                }
                in_ = std::ifstream(parts_[next_].first, std::ios::binary);
                left_ = parts_[next_].second;
                ++next_;
                if (!in_) {
                    throw std::runtime_error("cannot read a file to share");
                }
            }
            const auto take = static_cast<std::size_t>(std::min<std::uint64_t>(out.size(), left_));
            in_.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(take));
            if (static_cast<std::size_t>(in_.gcount()) != take) {
                throw std::runtime_error("a file to share changed while it was read");
            }
            out = out.subspan(take);
            left_ -= take;
        }
    }

private:
    std::vector<std::pair<std::filesystem::path, std::uint64_t>> parts_;
    std::size_t next_ = 0;
    std::uint64_t left_ = 0;
    std::ifstream in_;
};

std::string bencodedFiles(const std::vector<FolderFile>& files)
{
    std::string out = "l";
    for (const FolderFile& file : files) {
        out += 'd';
        appendBencodedText(out, "length");
        appendBencodedNumber(out, file.size);
        appendBencodedText(out, "path");
        out += 'l';
        for (std::size_t start = 0; start <= file.path.size();) {
            const std::size_t end = std::min(file.path.find('/', start), file.path.size());
            appendBencodedText(out, std::string_view(file.path).substr(start, end - start));
            start = end + 1;
        }
        out += "ee";
    }
    out += 'e';
    return out;
}

BuiltTorrent build(const std::filesystem::path& root, const std::vector<FolderFile>& files,
    const std::string& name, const Transform& transform, const std::stop_token& stop,
    const BuildProgressFn& progress)
{
    FileChain chain(root, files);
    const std::uint64_t stored = chain.length();
    const bool single = files.empty() || transform;
    const std::uint64_t length = transform ? paddedTorrentLength(stored) : stored;
    const std::size_t pieceBytes = torrentPieceBytes(length);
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
        chain.read(ByteBuffer(piece).first(real));
        plainDigest.update(ByteView(piece.data(), real));
        std::fill(piece.begin() + static_cast<std::ptrdiff_t>(real),
            piece.begin() + static_cast<std::ptrdiff_t>(size), std::uint8_t{0});
        if (transform) {
            transform(offset, ByteBuffer(piece).first(size));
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
    if (single) {
        appendBencodedText(info, "length");
        appendBencodedNumber(info, length);
    } else {
        appendBencodedText(info, "files");
        info += bencodedFiles(files);
    }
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

void TorrentCipher::apply(const std::uint64_t offset, const ByteBuffer data) const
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
    for (ByteBuffer rest = data; !rest.empty();) {
        const ByteBuffer step = rest.first(std::min(rest.size(), kMaxCipherStepBytes));
        if (EVP_EncryptUpdate(ctx.get(), step.data(), &written, step.data(), static_cast<int>(step.size())) != 1) {
            throw std::runtime_error("AES-CTR failed");
        }
        rest = rest.subspan(step.size());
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

std::vector<FolderFile> listFolder(const std::filesystem::path& folder)
{
    std::vector<FolderFile> files;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(folder)) {
        if (!std::filesystem::is_regular_file(entry.symlink_status()) || entry.file_size() == 0) {
            continue;
        }
        if (files.size() == kMaxFolderFiles) {
            throw LocalError(LocalFailure::eFolderTooBig, "a folder holds too many files to share");
        }
        std::string path;
        for (const std::filesystem::path& part : entry.path().lexically_relative(folder)) {
            if (!path.empty()) {
                path += '/';
            }
            path += utf8OfPath(part);
        }
        files.push_back(FolderFile{std::move(path), entry.file_size()});
    }
    if (files.empty()) {
        throw LocalError(LocalFailure::eFolderEmpty, "a folder with no files is not shared");
    }
    std::sort(files.begin(), files.end(),
        [](const FolderFile& a, const FolderFile& b) { return a.path < b.path; });
    return files;
}

std::filesystem::path folderFilePath(const std::filesystem::path& folder, const FolderFile& file)
{
    return folder / pathFromUtf8(file.path);
}

BuiltTorrent buildTorrent(const std::filesystem::path& root, const std::vector<FolderFile>& files,
    const std::string& name, const std::stop_token& stop, const BuildProgressFn& progress)
{
    return build(root, files, name, {}, stop, progress);
}

BuiltTorrent buildTorrent(const std::filesystem::path& root, const std::vector<FolderFile>& files,
    const std::string& name, const TorrentCipher& cipher, const std::stop_token& stop,
    const BuildProgressFn& progress)
{
    return build(root, files, name,
        [&cipher](const std::uint64_t offset, const ByteBuffer data) { cipher.apply(offset, data); },
        stop, progress);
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
