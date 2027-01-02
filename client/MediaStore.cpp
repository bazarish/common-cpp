// Bazarish project (c) 2026
#include "MediaStore.hpp"

#include "FailureCause.hpp"
#include "FileTransfer.hpp"
#include "Mp4Faststart.hpp"

#include <bazarish/Crypto.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/PathText.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <optional>
#include <initializer_list>
#include <stdexcept>
#include <system_error>
#include <vector>

namespace bazarish::client {

namespace {

namespace fs = std::filesystem;

constexpr std::size_t kChunkBytes = 1024 * 1024;
constexpr std::size_t kHaveBytes = sizeof(std::uint64_t);
// SHA-256 as hex.
constexpr std::size_t kDigestHexChars = 64;

fs::path withSuffix(const fs::path& file, const std::string_view suffix)
{
    fs::path out = file;
    out += suffix;
    return out;
}

bool removeEachPart(const fs::path& file)
{
    bool any = false;
    for (const std::string_view suffix : std::initializer_list<std::string_view>{"", kHaveSuffix, kAtSuffix, kSharedSuffix}) {
        std::error_code ignored;
        any = fs::remove(withSuffix(file, suffix), ignored) || any;
    }
    return any;
}

std::uint64_t keptBytes(const fs::path& file)
{
    std::error_code absent;
    const std::uintmax_t size = fs::file_size(file, absent);
    return absent ? 0 : size;
}

class Output {
public:
    Output(const FileVault& vault, const fs::path& dest, const SecretBytes& key)
        : vault_(vault)
        , dest_(dest)
        , kept_(keptBytes(dest))
    {
        if (!key.empty()) {
            cipher_.emplace(key);
        }
    }

    void put(const ByteBuffer chunk, const bool plain)
    {
        if (plain) {
            digest_.update(chunk);
        }
        if (cipher_.has_value()) {
            cipher_->apply(written_, chunk);
        }
        requireAsKept(chunk);
        if (!vault_.write(dest_, written_, chunk)) {
            throw LocalError(LocalFailure::eFileUnwritable, "the media store cannot be written");
        }
        written_ += chunk.size();
    }

    std::uint64_t written() const { return written_; }
    std::string digest() { return toHex(digest_.digest()); }

private:
    void requireAsKept(const ByteView sealed) const
    {
        if (written_ >= kept_) {
            return;
        }
        const auto overlap = static_cast<std::size_t>(std::min<std::uint64_t>(kept_ - written_, sealed.size()));
        Bytes before(overlap);
        if (!vault_.read(dest_, written_, before)) {
            throw LocalError(LocalFailure::eFileUnreadable, "the media store cannot be read back");
        }
        if (!std::equal(before.begin(), before.end(), sealed.begin())) {
            throw LocalError(LocalFailure::eFileChanged, "the media differs from what was stored under its key");
        }
    }

    const FileVault& vault_;
    const fs::path dest_;
    std::optional<TorrentCipher> cipher_;
    const std::uint64_t kept_;
    Sha256 digest_;
    std::uint64_t written_ = 0;
};

void noteSharedContent(const FileVault& vault, const fs::path& file, const StoredMedia& content)
{
    Bytes note(kHaveBytes);
    putBigEndian(note, content.size);
    note.insert(note.end(), content.sha256.begin(), content.sha256.end());
    vault.putNote(withSuffix(file, kSharedSuffix), note);
}

bool readEach(const FileVault& vault, const fs::path& file, const SecretBytes& key, const std::uint64_t size,
    const std::stop_token& stop, const std::function<void(ByteView chunk)>& sink)
{
    std::optional<TorrentCipher> cipher;
    if (!key.empty()) {
        cipher.emplace(key);
    }
    std::vector<std::uint8_t> chunk(kChunkBytes);
    for (std::uint64_t at = 0; at < size;) {
        if (stop.stop_requested()) {
            throw LocalError(LocalFailure::eStopped, "reading the media was stopped");
        }
        const auto take = static_cast<std::size_t>(std::min<std::uint64_t>(size - at, chunk.size()));
        const ByteBuffer read = ByteBuffer(chunk).first(take);
        if (!vault.read(file, at, read)) {
            return false;
        }
        if (cipher.has_value()) {
            cipher->apply(at, read);
        }
        sink(read);
        at += take;
    }
    return true;
}

}  // namespace

StoredMedia storeMedia(const FileVault& vault, std::istream& source, const SecretBytes& key, const fs::path& dest,
    const bool faststart, const std::stop_token& stop, const BuildProgressFn& progress)
{
    const std::uint64_t sourceLength = streamLength(source);
    std::optional<std::vector<Mp4Part>> parts = faststart ? mp4FaststartParts(source, sourceLength) : std::nullopt;
    if (!parts) {
        parts = std::vector<Mp4Part>{Mp4Part{{}, 0, sourceLength}};
    }
    source.clear();
    const std::uint64_t length = partsLength(*parts);
    Output out(vault, dest, key);
    std::vector<std::uint8_t> chunk(kChunkBytes);
    for (Mp4Part& part : *parts) {
        if (!part.bytes.empty()) {
            std::vector<std::uint8_t> own(part.bytes.begin(), part.bytes.end());
            out.put(own, true);
            continue;
        }
        source.seekg(static_cast<std::streamoff>(part.offset));
        for (std::uint64_t left = part.length; left > 0;) {
            if (stop.stop_requested()) {
                throw LocalError(LocalFailure::eStopped, "sending the media was stopped");
            }
            const auto size = static_cast<std::size_t>(std::min<std::uint64_t>(left, chunk.size()));
            source.read(reinterpret_cast<char*>(chunk.data()), static_cast<std::streamsize>(size));
            if (static_cast<std::size_t>(source.gcount()) != size) {
                throw LocalError(LocalFailure::eFileUnreadable, "the media file changed while it was read");
            }
            out.put(ByteBuffer(chunk).first(size), true);
            left -= size;
            if (progress) {
                progress(out.written(), length);
            }
        }
    }
    const std::uint64_t padded = key.empty() ? length : paddedTorrentLength(length);
    while (out.written() < padded) {
        const auto size = static_cast<std::size_t>(std::min<std::uint64_t>(padded - out.written(), chunk.size()));
        std::fill(chunk.begin(), chunk.begin() + static_cast<std::ptrdiff_t>(size), std::uint8_t{0});
        out.put(ByteBuffer(chunk).first(size), false);
    }
    return StoredMedia{length, out.digest()};
}

bool storedMediaMatches(const FileVault& vault, const fs::path& file, const SecretBytes& key,
    const std::uint64_t size, const std::string& sha256Hex, const std::stop_token& stop)
{
    Sha256 digest;
    return readEach(vault, file, key, size, stop, [&](const ByteView chunk) { digest.update(chunk); })
        && toHex(digest.digest()) == sha256Hex;
}

void readStoredMedia(const FileVault& vault, const fs::path& file, const SecretBytes& key, const std::uint64_t size,
    const std::function<void(ByteView chunk)>& sink)
{
    if (!readEach(vault, file, key, size, {}, sink)) {
        throw LocalError(LocalFailure::eFileUnreadable, "the media is not whole here");
    }
}

bool hasStoredMedia(const fs::path& file)
{
    std::error_code ignored;
    return fs::is_regular_file(file, ignored);
}

std::optional<StoredMedia> sharedContent(const FileVault& vault, const fs::path& file)
{
    const std::optional<Bytes> note = vault.note(withSuffix(file, kSharedSuffix));
    if (!note.has_value()) {
        return std::nullopt;
    }
    if (note->size() != kHaveBytes + kDigestHexChars) {
        throw LocalError(LocalFailure::eFileUnreadable, "the content a key was first used on is noted malformed");
    }
    return StoredMedia{getBigEndian(ByteView(*note).first(kHaveBytes)),
        std::string(note->begin() + kHaveBytes, note->end())};
}

void bindSharedContent(const FileVault& vault, const fs::path& file, const StoredMedia& content)
{
    const std::optional<StoredMedia> first = sharedContent(vault, file);
    if (!first.has_value()) {
        noteSharedContent(vault, file, content);
        return;
    }
    if (first->sha256 != content.sha256) {
        throw LocalError(LocalFailure::eFileChanged, "the file differs from what was first sent under its key");
    }
}

std::uint64_t storedMediaHave(const FileVault& vault, const fs::path& file)
{
    const std::optional<Bytes> note = vault.note(withSuffix(file, kHaveSuffix));
    if (!note.has_value()) {
        return 0;
    }
    if (note->size() != kHaveBytes) {
        throw LocalError(LocalFailure::eFileUnreadable, "how much of the media is in is noted malformed");
    }
    return getBigEndian(*note);
}

void noteStoredMediaHave(const FileVault& vault, const fs::path& file, const std::uint64_t have)
{
    Bytes note(kHaveBytes);
    putBigEndian(note, have);
    vault.putNote(withSuffix(file, kHaveSuffix), note);
}

void noteStreamedAt(const FileVault& vault, const fs::path& note, const fs::path& data)
{
    vault.putNote(withSuffix(note, kAtSuffix), viewOf(utf8OfPath(data)));
}

std::optional<fs::path> streamedAt(const FileVault& vault, const fs::path& note)
{
    const std::optional<Bytes> text = vault.note(withSuffix(note, kAtSuffix));
    if (!text.has_value()) {
        return std::nullopt;
    }
    return pathFromUtf8(std::string(text->begin(), text->end()));
}

bool knownMediaHead(const std::string_view head)
{
    // ISO/IEC 14496-12 boxes: the type follows a 4-byte size.
    static constexpr std::size_t kBoxTypeAt = 4;
    static constexpr std::array<std::string_view, 5> kBoxes{"ftyp", "moov", "mdat", "wide", "free"};
    static constexpr std::array<std::string_view, 4> kMagic{"\x1a\x45\xdf\xa3", "OggS", "fLaC", "ID3"};
    // RFC 2361 RIFF: the form type sits past the chunk size.
    static constexpr std::size_t kRiffFormAt = 8;
    // An MPEG audio frame (MP3, ADTS AAC) opens with 11 set sync bits.
    static constexpr unsigned char kSyncFirst = 0xff;
    static constexpr unsigned char kSyncSecondMask = 0xe0;
    if (head.size() < kMediaHeadBytes) {
        return false;
    }
    const std::string_view box = head.substr(kBoxTypeAt, kBoxes.front().size());
    if (std::find(kBoxes.begin(), kBoxes.end(), box) != kBoxes.end()) {
        return true;
    }
    if (std::any_of(kMagic.begin(), kMagic.end(), [&](const std::string_view magic) { return head.starts_with(magic); })) {
        return true;
    }
    if (head.starts_with("RIFF") && head.substr(kRiffFormAt).starts_with("WAVE")) {
        return true;
    }
    return static_cast<unsigned char>(head[0]) == kSyncFirst
        && (static_cast<unsigned char>(head[1]) & kSyncSecondMask) == kSyncSecondMask;
}

namespace {

std::string extensionOf(const std::string_view name)
{
    const std::size_t dot = name.rfind('.');
    std::string extension(dot == std::string_view::npos ? std::string_view() : name.substr(dot));
    std::transform(extension.begin(), extension.end(), extension.begin(),
        [](const unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return extension;
}

}  // namespace

bool drawnAsPicture(const std::string_view name, const std::uint64_t size)
{
    return size > 0 && size <= kMaxDrawnFileBytes
        && std::find(kPictureExtensions.begin(), kPictureExtensions.end(), extensionOf(name)) != kPictureExtensions.end();
}

Playable playableKind(const std::string_view name)
{
    static constexpr std::array<std::string_view, 9> kAudio{
        ".mp3", ".m4a", ".aac", ".flac", ".ogg", ".oga", ".opus", ".wav", ".weba"};
    static constexpr std::array<std::string_view, 6> kVideo{".mp4", ".m4v", ".mov", ".webm", ".mkv", ".ogv"};
    const std::string extension = extensionOf(name);
    if (std::find(kAudio.begin(), kAudio.end(), extension) != kAudio.end()) {
        return Playable::eAudio;
    }
    return std::find(kVideo.begin(), kVideo.end(), extension) != kVideo.end() ? Playable::eVideo : Playable::eNone;
}

void removeStoredMedia(const fs::path& file)
{
    if (!removeEachPart(file)) {
        log::info("the media file {} was already gone", utf8OfPath(file.filename()));
    }
}

void clearStoredMedia(const fs::path& file)
{
    if (removeEachPart(file)) {
        log::info("what was left of the media file {} is cleared", utf8OfPath(file.filename()));
    }
}

std::uint64_t mediaDirBytes(const fs::path& mediaDir)
{
    std::error_code failed;
    std::uint64_t total = 0;
    for (fs::directory_iterator it(mediaDir, failed); !failed && it != fs::directory_iterator(); it.increment(failed)) {
        std::error_code sized;
        const std::uint64_t size = it->is_regular_file(sized) ? it->file_size(sized) : 0;
        total += sized ? 0 : size;
    }
    return total;
}

}  // namespace bazarish::client
