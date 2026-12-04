// Bazarish project (c) 2026
#include "MediaStore.hpp"
#include "Mp4Faststart.hpp"

#include "TestUtil.hpp"

#include <bazarish/Crypto.hpp>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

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

void decryptTo(const fs::path& stored, const SecretBytes& key, const std::uint64_t size, const fs::path& dest)
{
    std::ofstream out(dest, std::ios::binary | std::ios::trunc);
    readStoredMedia(stored, key, size, [&](const ByteView chunk) {
        out.write(reinterpret_cast<const char*>(chunk.data()), static_cast<std::streamsize>(chunk.size()));
    });
    CHECK(static_cast<bool>(out));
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

    const std::optional<std::vector<Mp4Part>> parts = mp4FaststartParts(late);
    CHECK(parts.has_value());
    CHECK(partsLength(*parts) == ftyp.size() + mdat.size() + moov.size());
    const SecretBytes key(randomBytes(kKeyBytes));
    const fs::path stored = mediaPathOf(mediaDirOf(dir / "account.db"), "e2e-1");
    const StoredMedia media = storeMedia(late, key, stored);
    CHECK(media.size == ftyp.size() + mdat.size() + moov.size());
    CHECK(fs::file_size(stored) == paddedTorrentLength(media.size));
    CHECK(storedMediaMatches(stored, key, media.size, media.sha256));
    CHECK(!storedMediaMatches(stored, SecretBytes(randomBytes(kKeyBytes)), media.size, media.sha256));

    const fs::path plain = dir / "plain.mp4";
    decryptTo(stored, key, media.size, plain);
    const std::string out = readAll(plain);
    CHECK(out.substr(0, ftyp.size()) == ftyp);
    CHECK(out.substr(ftyp.size(), kWordBytes * 2).substr(kWordBytes) == "moov");
    CHECK(out.substr(ftyp.size() + moov.size()) == mdat);
    const std::size_t entry = ftyp.size() + moov.size() - kWordBytes;
    CHECK(wordAt(out, entry) == kChunkAt + moov.size());
    CHECK(toHex(sha256(Bytes(out.begin(), out.end()))) == media.sha256);

    CHECK(!mp4FaststartParts(plain).has_value());
    const fs::path notMp4 = dir / "song.flac";
    write(notMp4, "fLaC" + std::string(kBigBytes, 'x'));
    CHECK(!mp4FaststartParts(notMp4).has_value());
    const fs::path storedSong = mediaPathOf(mediaDirOf(dir / "account.db"), "e2e-2");
    const StoredMedia song = storeMedia(notMp4, key, storedSong);
    CHECK(song.size == fs::file_size(notMp4));
    const fs::path songOut = dir / "song-out.flac";
    decryptTo(storedSong, key, song.size, songOut);
    CHECK(readAll(songOut) == readAll(notMp4));

    CHECK(storedMediaData(storedSong) == storedSong);
    noteStoredMediaHave(storedSong, kMediaBytes);
    CHECK(storedMediaHave(storedSong) == kMediaBytes);
    CHECK(mediaDirBytes(mediaDirOf(dir / "account.db")) > song.size);
    removeStoredMedia(storedSong);
    CHECK(!storedMediaData(storedSong).has_value());
    CHECK(storedMediaHave(storedSong) == 0);
    CHECK(mediaFileName("e2e-1") != mediaFileName("e2e-2"));

    CHECK(playableKind("Song.MP3") == Playable::eAudio);
    CHECK(playableKind("clip.webm") == Playable::eVideo);
    CHECK(playableKind("notes.txt") == Playable::eNone);
    CHECK(playableKind("mp3") == Playable::eNone);
    const fs::path note = mediaPathOf(mediaDirOf(dir / "account.db"), "e2e-3");
    const fs::path saving = dir / "Загрузки" / "song.mp3";
    CHECK(!streamedAt(note).has_value());
    noteStreamedAt(note, saving);
    CHECK(streamedAt(note) == saving);
    removeStoredMedia(note);
    CHECK(!streamedAt(note).has_value());
    CHECK(mediaFileName("e2e-1").find("e2e") == std::string::npos);
    return 0;
} catch (...) {
    return testutil::failed();
}
