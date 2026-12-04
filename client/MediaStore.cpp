// Bazarish project (c) 2026
#include "MediaStore.hpp"

#include "FailureCause.hpp"
#include "Mp4Faststart.hpp"

#include <bazarish/Crypto.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/PathText.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <iterator>
#include <fstream>
#include <stdexcept>
#include <system_error>
#include <vector>

namespace bazarish::client {

namespace {

namespace fs = std::filesystem;

constexpr std::size_t kChunkBytes = 1024 * 1024;
constexpr char kMediaDirSuffix[] = ".media";
constexpr char kNameLabel[] = "bazarish media ";
constexpr std::size_t kNameBytes = 16;

fs::path withSuffix(const fs::path& file, const char* suffix)
{
    fs::path out = file;
    out += suffix;
    return out;
}

bool removeEachPart(const fs::path& file)
{
    bool any = false;
    for (const char* suffix : {"", kPartSuffix, kHaveSuffix, kAtSuffix}) {
        std::error_code ignored;
        any = fs::remove(withSuffix(file, suffix), ignored) || any;
    }
    return any;
}

class Output {
public:
    Output(const fs::path& dest, const SecretBytes& key)
        : out_(dest, std::ios::binary | std::ios::trunc)
        , cipher_(key)
    {
        if (!out_) {
            throw LocalError(LocalFailure::eFileUnwritable, "the media store cannot be written");
        }
    }

    void put(std::vector<std::uint8_t>& chunk, const std::size_t size, const bool plain)
    {
        if (plain) {
            digest_.update(ByteView(chunk.data(), size));
        }
        cipher_.apply(written_, chunk.data(), size);
        out_.write(reinterpret_cast<const char*>(chunk.data()), static_cast<std::streamsize>(size));
        if (!out_) {
            throw LocalError(LocalFailure::eFileUnwritable, "the media store cannot be written");
        }
        written_ += size;
    }

    std::uint64_t written() const { return written_; }
    std::string digest() { return toHex(digest_.digest()); }

private:
    std::ofstream out_;
    TorrentCipher cipher_;
    Sha256 digest_;
    std::uint64_t written_ = 0;
};

}  // namespace

fs::path mediaDirOf(const fs::path& accountDb)
{
    return withSuffix(accountDb, kMediaDirSuffix);
}

std::string mediaFileName(const std::string& e2eId)
{
    const std::string labelled = kNameLabel + e2eId;
    const Bytes digest = sha256(Bytes(labelled.begin(), labelled.end()));
    return toHex(Bytes(digest.begin(), digest.begin() + kNameBytes));
}

fs::path mediaPathOf(const fs::path& mediaDir, const std::string& e2eId)
{
    return mediaDir / mediaFileName(e2eId);
}

StoredMedia storeMedia(const fs::path& source, const SecretBytes& key, const fs::path& dest,
    const std::stop_token& stop, const BuildProgressFn& progress)
{
    std::optional<std::vector<Mp4Part>> parts = mp4FaststartParts(source);
    if (!parts) {
        parts = std::vector<Mp4Part>{Mp4Part{{}, 0, fs::file_size(source)}};
    }
    const std::uint64_t length = partsLength(*parts);
    std::ifstream in(source, std::ios::binary);
    if (!in) {
        throw LocalError(LocalFailure::eFileUnreadable, "the media file cannot be read");
    }
    fs::create_directories(dest.parent_path());
    Output out(dest, key);
    std::vector<std::uint8_t> chunk(kChunkBytes);
    for (Mp4Part& part : *parts) {
        if (!part.bytes.empty()) {
            std::vector<std::uint8_t> own(part.bytes.begin(), part.bytes.end());
            out.put(own, own.size(), true);
            continue;
        }
        in.seekg(static_cast<std::streamoff>(part.offset));
        for (std::uint64_t left = part.length; left > 0;) {
            if (stop.stop_requested()) {
                throw LocalError(LocalFailure::eStopped, "sending the media was stopped");
            }
            const auto size = static_cast<std::size_t>(std::min<std::uint64_t>(left, chunk.size()));
            in.read(reinterpret_cast<char*>(chunk.data()), static_cast<std::streamsize>(size));
            if (static_cast<std::size_t>(in.gcount()) != size) {
                throw LocalError(LocalFailure::eFileUnreadable, "the media file changed while it was read");
            }
            out.put(chunk, size, true);
            left -= size;
            if (progress) {
                progress(out.written(), length);
            }
        }
    }
    const std::uint64_t padded = paddedTorrentLength(length);
    while (out.written() < padded) {
        const auto size = static_cast<std::size_t>(std::min<std::uint64_t>(padded - out.written(), chunk.size()));
        std::fill(chunk.begin(), chunk.begin() + static_cast<std::ptrdiff_t>(size), std::uint8_t{0});
        out.put(chunk, size, false);
    }
    return StoredMedia{length, out.digest()};
}

bool storedMediaMatches(const fs::path& file, const SecretBytes& key, const std::uint64_t size,
    const std::string& sha256Hex, const std::stop_token& stop)
{
    std::ifstream in(file, std::ios::binary);
    if (!in) {
        return false;
    }
    const TorrentCipher cipher(key);
    Sha256 digest;
    std::vector<std::uint8_t> chunk(kChunkBytes);
    for (std::uint64_t at = 0; at < size;) {
        if (stop.stop_requested()) {
            throw LocalError(LocalFailure::eStopped, "checking the media was stopped");
        }
        const auto take = static_cast<std::size_t>(std::min<std::uint64_t>(size - at, chunk.size()));
        in.read(reinterpret_cast<char*>(chunk.data()), static_cast<std::streamsize>(take));
        if (static_cast<std::size_t>(in.gcount()) != take) {
            return false;
        }
        cipher.apply(at, chunk.data(), take);
        digest.update(ByteView(chunk.data(), take));
        at += take;
    }
    return toHex(digest.digest()) == sha256Hex;
}

void readStoredMedia(const fs::path& file, const SecretBytes& key, const std::uint64_t size,
    const std::function<void(const std::uint8_t* data, std::size_t size)>& sink)
{
    std::ifstream in(file, std::ios::binary);
    if (!in) {
        throw LocalError(LocalFailure::eFileUnreadable, "the media is not here");
    }
    const TorrentCipher cipher(key);
    std::vector<std::uint8_t> chunk(kChunkBytes);
    for (std::uint64_t at = 0; at < size;) {
        const auto take = static_cast<std::size_t>(std::min<std::uint64_t>(size - at, chunk.size()));
        in.read(reinterpret_cast<char*>(chunk.data()), static_cast<std::streamsize>(take));
        if (static_cast<std::size_t>(in.gcount()) != take) {
            throw LocalError(LocalFailure::eFileUnreadable, "the media is not whole yet");
        }
        cipher.apply(at, chunk.data(), take);
        sink(chunk.data(), take);
        at += take;
    }
}

void decryptStoredMedia(const fs::path& file, const SecretBytes& key, const std::uint64_t size, const fs::path& dest)
{
    std::ofstream out(dest, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw LocalError(LocalFailure::eFileUnwritable, "the media cannot be saved there");
    }
    readStoredMedia(file, key, size, [&](const std::uint8_t* data, const std::size_t take) {
        out.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(take));
    });
    if (!out) {
        throw LocalError(LocalFailure::eFileUnwritable, "the media cannot be saved there");
    }
}

std::optional<fs::path> storedMediaData(const fs::path& file)
{
    std::error_code ignored;
    if (fs::is_regular_file(file, ignored)) {
        return file;
    }
    const fs::path part = withSuffix(file, kPartSuffix);
    if (fs::is_regular_file(part, ignored)) {
        return part;
    }
    return std::nullopt;
}

std::uint64_t storedMediaHave(const fs::path& file)
{
    std::ifstream in(withSuffix(file, kHaveSuffix));
    std::uint64_t have = 0;
    if (in >> have) {
        return have;
    }
    return 0;
}

void noteStoredMediaHave(const fs::path& file, const std::uint64_t have)
{
    const fs::path note = withSuffix(file, kHaveSuffix);
    const fs::path fresh = withSuffix(note, ".new");
    {
        std::ofstream out(fresh, std::ios::trunc);
        out << have;
        if (!out) {
            return;
        }
    }
    std::error_code failed;
    fs::rename(fresh, note, failed);
}

void noteStreamedAt(const fs::path& note, const fs::path& data)
{
    const fs::path at = withSuffix(note, kAtSuffix);
    const fs::path fresh = withSuffix(at, ".new");
    {
        std::ofstream out(fresh, std::ios::binary | std::ios::trunc);
        out << utf8OfPath(data);
        if (!out) {
            return;
        }
    }
    std::error_code failed;
    fs::rename(fresh, at, failed);
}

std::optional<fs::path> streamedAt(const fs::path& note)
{
    std::ifstream in(withSuffix(note, kAtSuffix), std::ios::binary);
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (text.empty()) {
        return std::nullopt;
    }
    return pathFromUtf8(text);
}

Playable playableKind(const std::string_view name)
{
    static constexpr std::array<std::string_view, 9> kAudio{
        ".mp3", ".m4a", ".aac", ".flac", ".ogg", ".oga", ".opus", ".wav", ".weba"};
    static constexpr std::array<std::string_view, 6> kVideo{".mp4", ".m4v", ".mov", ".webm", ".mkv", ".ogv"};
    const std::size_t dot = name.rfind('.');
    if (dot == std::string_view::npos) {
        return Playable::eNone;
    }
    std::string extension(name.substr(dot));
    std::transform(extension.begin(), extension.end(), extension.begin(),
        [](const unsigned char c) { return static_cast<char>(std::tolower(c)); });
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
