// Bazarish project (c) 2026
#include "FailureCause.hpp"
#include "MediaStore.hpp"
#include "Mp4Faststart.hpp"

#include "TestUtil.hpp"

#include <bazarish/Crypto.hpp>

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <optional>
#include <string>
#include <vector>

using namespace bazarish;
using namespace bazarish::client;
namespace fs = std::filesystem;

namespace {

constexpr std::size_t kKeyBytes = 32;
constexpr std::uint32_t kChunkAt = 40;
constexpr std::size_t kMediaBytes = 64;
constexpr std::size_t kBigBytes = 3 * 1024 * 1024 + 17;
constexpr int kBitsPerByte = 8;
constexpr std::size_t kWordBytes = 4;
// Past the first chunk storeMedia writes, short of the whole file: a preparation cut off midway.
constexpr std::uint64_t kCutAt = 3 * 1024 * 1024 / 2;

void putWord(std::string& out, std::uint32_t value)
{
    for (int shift = static_cast<int>(kWordBytes - 1) * kBitsPerByte; shift >= 0; shift -= kBitsPerByte) {
        out.push_back(static_cast<char>((value >> shift) & 0xff));
    }
}

std::string box(const std::string& type, const std::string& body)
{
    std::string out;
    putWord(out, static_cast<std::uint32_t>(body.size() + 2 * kWordBytes));
    return out + type + body;
}

std::uint32_t wordAt(const std::string& data, const std::size_t at)
{
    std::uint32_t value = 0;
    for (std::size_t i = 0; i < kWordBytes; ++i) {
        value = (value << kBitsPerByte) | static_cast<unsigned char>(data[at + i]);
    }
    return value;
}

std::string readAll(const fs::path& file)
{
    std::ifstream in(file, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), {});
}

void write(const fs::path& file, const std::string& data)
{
    std::ofstream(file, std::ios::binary) << data;
}

void decryptTo(const FileVault& vault, const fs::path& stored, const SecretBytes& key, const std::uint64_t size,
    const fs::path& dest)
{
    std::ofstream out(dest, std::ios::binary | std::ios::trunc);
    readStoredMedia(vault, stored, key, size, [&](const ByteView chunk) {
        out.write(reinterpret_cast<const char*>(chunk.data()), static_cast<std::streamsize>(chunk.size()));
    });
    CHECK(static_cast<bool>(out));
}

std::optional<std::vector<Mp4Part>> faststartOf(const fs::path& file)
{
    std::ifstream in(file, std::ios::binary);
    return mp4FaststartParts(in, fs::file_size(file));
}

StoredMedia store(const FileVault& vault, const fs::path& source, const SecretBytes& key, const fs::path& dest,
    const bool faststart = true)
{
    std::ifstream in(source, std::ios::binary);
    return storeMedia(vault, in, key, dest, faststart);
}

bool failsAsChanged(const std::function<void()>& run)
{
    try {
        run();
    } catch (const LocalError& error) {
        return error.failure == LocalFailure::eFileChanged;
    }
    return false;
}

}  // namespace

int main()
try {
    const testutil::ScratchDir scratch("media");
    const fs::path& dir = scratch.path();

    std::string stco;
    putWord(stco, 0);
    putWord(stco, 1);
    putWord(stco, kChunkAt);
    const std::string moov = box("moov", box("trak", box("mdia", box("minf", box("stbl", box("stco", stco))))));
    const std::string ftyp = box("ftyp", "isom");
    const std::string mdat = box("mdat", std::string(kMediaBytes, 'm'));
    const fs::path late = dir / "late.mp4";
    write(late, ftyp + mdat + moov);

    const std::optional<std::vector<Mp4Part>> parts = faststartOf(late);
    CHECK(parts.has_value());
    CHECK(partsLength(*parts) == ftyp.size() + mdat.size() + moov.size());
    const SecretBytes key(randomBytes(kKeyBytes));
    const FileVault vault(fileVaultDirOf(dir / "account.db"), SecretBytes(randomBytes(kKeyBytes)));
    const fs::path stored = vault.fileFor("e2e-1");
    const StoredMedia media = store(vault, late, key, stored);
    CHECK(media.size == ftyp.size() + mdat.size() + moov.size());
    CHECK(fs::file_size(stored) == paddedTorrentLength(media.size));
    CHECK(storedMediaMatches(vault, stored, key, media.size, media.sha256));
    CHECK(!storedMediaMatches(vault, stored, SecretBytes(randomBytes(kKeyBytes)), media.size, media.sha256));
    const FileVault stranger(vault.dir(), SecretBytes(randomBytes(kKeyBytes)));
    CHECK(!storedMediaMatches(stranger, stored, key, media.size, media.sha256));

    const fs::path plain = dir / "plain.mp4";
    decryptTo(vault, stored, key, media.size, plain);
    const std::string out = readAll(plain);
    CHECK(out.substr(0, ftyp.size()) == ftyp);
    CHECK(out.substr(ftyp.size(), kWordBytes * 2).substr(kWordBytes) == "moov");
    CHECK(out.substr(ftyp.size() + moov.size()) == mdat);
    const std::size_t entry = ftyp.size() + moov.size() - kWordBytes;
    CHECK(wordAt(out, entry) == kChunkAt + moov.size());
    CHECK(toHex(sha256(Bytes(out.begin(), out.end()))) == media.sha256);

    CHECK(!faststartOf(plain).has_value());
    const fs::path asIs = vault.fileFor("e2e-as-is");
    const StoredMedia untouched = store(vault, late, SecretBytes(), asIs, false);
    CHECK(untouched.size == fs::file_size(late) && fs::file_size(asIs) == untouched.size);
    const fs::path asIsOut = dir / "as-is.mp4";
    decryptTo(vault, asIs, SecretBytes(), untouched.size, asIsOut);
    CHECK(readAll(asIsOut) == readAll(late) && readAll(asIs) != readAll(late));
    std::printf("TestMediaStore: with no key and no faststart a file is kept as it is, unpadded\n");
    const fs::path notMp4 = dir / "song.flac";
    write(notMp4, "fLaC" + std::string(kBigBytes, 'x'));
    CHECK(!faststartOf(notMp4).has_value());
    const fs::path storedSong = vault.fileFor("e2e-2");
    const StoredMedia song = store(vault, notMp4, key, storedSong);
    CHECK(song.size == fs::file_size(notMp4));
    const fs::path songOut = dir / "song-out.flac";
    decryptTo(vault, storedSong, key, song.size, songOut);
    CHECK(readAll(songOut) == readAll(notMp4));

    CHECK(hasStoredMedia(storedSong));
    noteStoredMediaHave(vault, storedSong, kMediaBytes);
    CHECK(storedMediaHave(vault, storedSong) == kMediaBytes);
    CHECK(readAll(fs::path(storedSong).concat(kHaveSuffix)).find(std::to_string(kMediaBytes)) == std::string::npos);
    CHECK(mediaDirBytes(vault.dir()) > song.size);
    removeStoredMedia(storedSong);
    CHECK(!hasStoredMedia(storedSong));
    CHECK(storedMediaHave(vault, storedSong) == 0);
    CHECK(vault.fileFor("e2e-1") != vault.fileFor("e2e-2"));

    CHECK(playableKind("Song.MP3") == Playable::eAudio);
    CHECK(playableKind("clip.webm") == Playable::eVideo);
    CHECK(playableKind("notes.txt") == Playable::eNone);
    CHECK(playableKind("mp3") == Playable::eNone);
    using namespace std::string_view_literals;
    CHECK(knownMediaHead("\0\0\0\x20" "ftypisom\0\0"sv));
    CHECK(knownMediaHead("\x1a\x45\xdf\xa3\x9f\x42\x86\x81\x01\x42\xf7\x81"sv));
    CHECK(knownMediaHead("OggS\0\x02\0\0\0\0\0\0"sv));
    CHECK(knownMediaHead("RIFF\x24\0\0\0WAVE"sv));
    CHECK(knownMediaHead("\xff\xfb\x90\x64\0\0\0\0\0\0\0\0"sv));
    CHECK(!knownMediaHead("#EXTM3U\n#EXT-X"sv));
    CHECK(!knownMediaHead("ffconcat ver"sv));
    CHECK(!knownMediaHead("RIFF\x24\0\0\0AVI "sv));
    CHECK(!knownMediaHead("OggS"sv));
    const fs::path note = vault.fileFor("e2e-3");
    const fs::path saving = dir / "Загрузки" / "song.mp3";
    CHECK(!streamedAt(vault, note).has_value());
    noteStreamedAt(vault, note, saving);
    CHECK(streamedAt(vault, note) == saving);
    CHECK(readAll(fs::path(note).concat(kAtSuffix)).find("song.mp3") == std::string::npos);
    removeStoredMedia(note);
    CHECK(!streamedAt(vault, note).has_value());

    const fs::path cut = vault.fileFor("e2e-4");
    const StoredMedia whole = store(vault, notMp4, key, cut);
    fs::resize_file(cut, kCutAt);
    const std::string kept = readAll(cut);
    const fs::path other = dir / "other.flac";
    write(other, "fLaC" + std::string(kBigBytes, 'y'));
    CHECK(failsAsChanged([&]() { store(vault, other, key, cut); }));
    CHECK(readAll(cut) == kept);
    const StoredMedia resumed = store(vault, notMp4, key, cut);
    CHECK(resumed.sha256 == whole.sha256 && fs::file_size(cut) == paddedTorrentLength(whole.size));
    const fs::path resumedOut = dir / "resumed.flac";
    decryptTo(vault, cut, key, resumed.size, resumedOut);
    CHECK(readAll(resumedOut) == readAll(notMp4));
    std::printf("TestMediaStore: a cut-off copy is finished only from the same source\n");

    const fs::path bound = vault.fileFor("e2e-5");
    CHECK(!sharedContent(vault, bound).has_value());
    bindSharedContent(vault, bound, whole);
    bindSharedContent(vault, bound, whole);
    CHECK(sharedContent(vault, bound)->size == whole.size && sharedContent(vault, bound)->sha256 == whole.sha256);
    CHECK(failsAsChanged([&]() { bindSharedContent(vault, bound, StoredMedia{whole.size, media.sha256}); }));
    CHECK(sharedContent(vault, bound)->sha256 == whole.sha256);
    CHECK(readAll(fs::path(bound).concat(kSharedSuffix)).find(whole.sha256) == std::string::npos);
    removeStoredMedia(bound);
    CHECK(!fs::exists(fs::path(bound).concat(kSharedSuffix)));
    std::printf("TestMediaStore: a key stays bound to the content it was first used on\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
