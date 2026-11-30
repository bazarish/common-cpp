// Bazarish project (c) 2026
#include "FailureCause.hpp"
#include "TorrentBuild.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/Crypto.hpp>
#include <bazarish/SecretBytes.hpp>

#include "TestUtil.hpp"

#include <utility>

#include <Torrents.h>

#include <openssl/sha.h>

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <functional>
#include <iterator>
#include <stop_token>
#include <string>
#include <vector>

using namespace bazarish;
using namespace bazarish::client;

namespace {

constexpr std::size_t kFileBytes = 700 * 1024 + 123;
constexpr std::size_t kOddOffset = 7;
constexpr std::size_t kMidOffset = 50;
constexpr std::size_t kSmallBytes = 100;
constexpr std::uint64_t kHugeFile = 1ULL << 40;
constexpr std::size_t kMinPiece = 256 * 1024;
constexpr std::size_t kMaxPiece = 16 * 1024 * 1024;
constexpr std::size_t kSha1Bytes = 20;
constexpr std::size_t kFolderFileBytes = 300 * 1024 + 11;
constexpr std::size_t kNestedFileBytes = 5 * 1024 + 3;
constexpr std::uint64_t kPadmeSmall = 614400;
constexpr std::uint64_t kPadmeSmallPadded = 622592;
constexpr std::uint64_t kPadmeMid = 10000000;
constexpr std::uint64_t kPadmeMidPadded = 10223616;
constexpr std::uint64_t kPadmeLarge = 1181116006;
constexpr std::uint64_t kPadmeLargePadded = 1207959552;
constexpr std::uint64_t kMaxMediaBytesHere = 504733;
// Over 2^19 bytes Padme keeps five bits: the padding stays under a sixteenth.
constexpr std::uint64_t kPadmeMaxOverheadDivisor = 16;

Bytes readAll(const std::filesystem::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

void writeAll(const std::filesystem::path& path, const Bytes& data)
{
    std::ofstream out(path, std::ios::binary);
    out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    CHECK(out.good());
}

bool failsWith(const std::function<void()>& run, const LocalFailure failure)
{
    try {
        run();
    } catch (const LocalError& error) {
        return error.failure == failure;
    }
    return false;
}

std::string piecesOf(const Bytes& content)
{
    const std::string text(content.begin(), content.end());
    const std::string key = "6:pieces";
    const std::size_t at = text.find(key);
    CHECK(at != std::string::npos);
    const std::size_t colon = text.find(':', at + key.size());
    const std::size_t length = std::stoul(text.substr(at + key.size(), colon - at - key.size()));
    return text.substr(colon + 1, length);
}

}  // namespace

int main()
try {
    const SecretBytes key(randomBytes(kTorrentKeyBytes));
    const TorrentCipher cipher(key);

    {
        const Bytes plain = randomBytes(kSmallBytes);
        Bytes whole = plain;
        cipher.apply(0, whole.data(), whole.size());
        CHECK(whole != plain);
        Bytes split = plain;
        cipher.apply(0, split.data(), kOddOffset);
        cipher.apply(kMidOffset, split.data() + kMidOffset, kSmallBytes - kMidOffset);
        cipher.apply(kOddOffset, split.data() + kOddOffset, kMidOffset - kOddOffset);
        CHECK(split == whole);
        cipher.apply(0, whole.data(), whole.size());
        CHECK(whole == plain);
        Bytes other = plain;
        TorrentCipher(SecretBytes(randomBytes(kTorrentKeyBytes))).apply(0, other.data(), other.size());
        CHECK(other != split);
    }
    CHECK_THROWS(TorrentCipher(SecretBytes(randomBytes(kTorrentKeyBytes - 1))));

    {
        const std::string name = "Отчёт за ноябрь.pdf";
        const std::string sealed = encryptedTorrentName(key, name);
        CHECK(sealed.starts_with(kEncryptedTorrentPrefix));
        CHECK(sealed.find(name) == std::string::npos);
        CHECK(decryptedTorrentName(key, sealed) == name);
        CHECK(!decryptedTorrentName(SecretBytes(randomBytes(kTorrentKeyBytes)), sealed).has_value());
        CHECK(!decryptedTorrentName(key, name).has_value());
        CHECK(!decryptedTorrentName(key, std::string(kEncryptedTorrentPrefix) + "*").has_value());
        const std::string longName(400, 'x');
        CHECK(encryptedTorrentName(key, longName).size() < 255);
    }

    CHECK(paddedTorrentLength(0) == 0);
    CHECK(paddedTorrentLength(1) == 1);
    CHECK(paddedTorrentLength(kPadmeSmall) == kPadmeSmallPadded);
    CHECK(paddedTorrentLength(kPadmeMid) == kPadmeMidPadded);
    CHECK(paddedTorrentLength(kPadmeLarge) == kPadmeLargePadded);
    CHECK(paddedTorrentLength(kHugeFile) == kHugeFile);
    for (std::uint64_t length = kMaxMediaBytesHere; length < kHugeFile; length = length * 3 / 2 + 7) {
        const std::uint64_t padded = paddedTorrentLength(length);
        CHECK(padded >= length);
        CHECK(padded - length <= length / kPadmeMaxOverheadDivisor);
        CHECK(paddedTorrentLength(padded) == padded);
    }
    CHECK(torrentPieceBytes(1) == kMinPiece);
    CHECK(torrentPieceBytes(kHugeFile) == kMaxPiece);

    const testutil::ScratchDir dir("torrent-build");
    const std::filesystem::path source = dir.path() / "source.bin";
    const Bytes plain = randomBytes(kFileBytes);
    writeAll(source, plain);

    {
        const std::uint64_t padded = paddedTorrentLength(kFileBytes);
        CHECK(padded > kFileBytes);
        const std::string name = encryptedTorrentName(key, "source.bin");
        std::uint64_t lastRead = 0;
        const BuiltTorrent built = buildTorrent(source, {}, name, cipher, {},
            [&lastRead](const std::uint64_t read, const std::uint64_t total) {
                CHECK(read > lastRead && read <= total && total == kFileBytes);
                lastRead = read;
            });
        CHECK(lastRead == kFileBytes);
        CHECK(built.sha256 == toHex(sha256(plain)));
        {
            std::stop_source stopping;
            stopping.request_stop();
            CHECK_THROWS(buildTorrent(source, {}, name, cipher, stopping.get_token()));
        }
        const std::string content(built.content.begin(), built.content.end());
        auto torrent = std::make_shared<i2p::torrents::Torrent>(std::string_view(content));
        CHECK(torrent->IsValid());
        CHECK(std::equal(built.infoHash.begin(), built.infoHash.end(), torrent->GetInfoHash().begin()));
        CHECK(torrent->GetName() == name);
        CHECK(torrent->GetLength() == padded);
        const std::size_t pieceBytes = torrent->GetPieceLength();
        CHECK(pieceBytes == torrentPieceBytes(padded));

        Bytes wire = plain;
        wire.resize(padded, 0);
        cipher.apply(0, wire.data(), wire.size());

        torrent->SetCipher([&cipher](const std::size_t offset, std::uint8_t* const data,
                               const std::size_t size) { cipher.apply(offset, data, size); });
        torrent->SetLayout({{"source.bin", kFileBytes}});
        CHECK(torrent->GetFiles().size() == 1);
        const auto& seeded = torrent->GetFiles().front();
        seeded->SetFullPath(source);
        seeded->SetIsPart(false);
        const std::string hashes = piecesOf(built.content);
        const std::size_t pieces = (padded + pieceBytes - 1) / pieceBytes;
        CHECK(hashes.size() == pieces * kSha1Bytes);
        for (std::size_t i = 0; i < pieces; ++i) {
            const std::size_t size = std::min<std::size_t>(pieceBytes, padded - i * pieceBytes);
            std::vector<std::uint8_t> loaded(size);
            CHECK(seeded->Load(i * pieceBytes, loaded.data(), size));
            CHECK(std::equal(loaded.begin(), loaded.end(), wire.begin() + static_cast<long>(i * pieceBytes)));
            std::array<unsigned char, SHA_DIGEST_LENGTH> digest{};
            SHA1(loaded.data(), size, digest.data());
            CHECK(std::equal(digest.begin(), digest.end(),
                reinterpret_cast<const unsigned char*>(hashes.data() + i * kSha1Bytes)));
        }
        CHECK(std::filesystem::file_size(source) == kFileBytes);

        const std::filesystem::path received = dir.path() / "received.bin";
        const std::filesystem::path part = std::filesystem::path(received).concat(".part");
        writeAll(part, Bytes(kFileBytes));
        i2p::torrents::TorrentFile sink(received, padded);
        sink.SetCipher([&cipher](const std::size_t offset, std::uint8_t* const data,
                           const std::size_t size) { cipher.apply(offset, data, size); },
            0);
        sink.SetDataLength(kFileBytes);
        for (std::size_t i = pieces; i-- > 0;) {
            const std::size_t size = std::min<std::size_t>(pieceBytes, padded - i * pieceBytes);
            CHECK(sink.Save(i * pieceBytes, wire.data() + i * pieceBytes, size));
        }
        sink.Complete();
        CHECK(readAll(part) == plain);
    }

    {
        const BuiltTorrent open = buildTorrent(source, {}, "source.bin");
        const std::string content(open.content.begin(), open.content.end());
        const i2p::torrents::Torrent torrent{std::string_view(content)};
        CHECK(torrent.IsValid());
        CHECK(torrent.GetName() == "source.bin");
        std::array<unsigned char, SHA_DIGEST_LENGTH> digest{};
        SHA1(plain.data(), torrent.GetPieceLength(), digest.data());
        CHECK(piecesOf(open.content).substr(0, kSha1Bytes)
            == std::string(reinterpret_cast<const char*>(digest.data()), digest.size()));
    }

    const std::filesystem::path folder = dir.path() / "folder";
    std::filesystem::create_directories(folder / "a");
    const Bytes first = randomBytes(kFolderFileBytes);
    const Bytes second = randomBytes(kNestedFileBytes);
    const Bytes third = randomBytes(kFileBytes);
    writeAll(folder / "b.bin", first);
    writeAll(folder / "a" / "y.bin", second);
    writeAll(folder / "a" / "x.bin", third);
    writeAll(folder / "empty.txt", Bytes());
    std::filesystem::create_symlink(source, folder / "link.bin");
    const std::vector<FolderFile> files = listFolder(folder);
    CHECK((files
        == std::vector<FolderFile>{{"a/x.bin", kFileBytes}, {"a/y.bin", kNestedFileBytes}, {"b.bin", kFolderFileBytes}}));
    Bytes joined = third;
    joined.insert(joined.end(), second.begin(), second.end());
    joined.insert(joined.end(), first.begin(), first.end());

    {
        const BuiltTorrent open = buildTorrent(folder, files, "folder");
        CHECK(open.sha256 == toHex(sha256(joined)));
        const std::string content(open.content.begin(), open.content.end());
        const i2p::torrents::Torrent torrent{std::string_view(content)};
        CHECK(torrent.IsValid());
        CHECK(!torrent.IsSingleFile());
        CHECK(torrent.GetName() == "folder");
        CHECK(torrent.GetLength() == joined.size());
        std::vector<std::filesystem::path> named;
        for (const auto& file : torrent.GetFiles()) {
            named.push_back(file->GetFullFilePath());
        }
        CHECK((named == std::vector<std::filesystem::path>{"a/x.bin", "a/y.bin", "b.bin"}));
        std::array<unsigned char, SHA_DIGEST_LENGTH> digest{};
        SHA1(joined.data(), torrent.GetPieceLength(), digest.data());
        CHECK(piecesOf(open.content).substr(0, kSha1Bytes)
            == std::string(reinterpret_cast<const char*>(digest.data()), digest.size()));
    }

    {
        const BuiltTorrent sealed = buildTorrent(folder, files, encryptedTorrentName(key, "folder"), cipher);
        CHECK(sealed.sha256 == toHex(sha256(joined)));
        const std::string content(sealed.content.begin(), sealed.content.end());
        auto torrent = std::make_shared<i2p::torrents::Torrent>(std::string_view(content));
        CHECK(torrent->IsValid());
        CHECK(torrent->IsSingleFile());
        const std::uint64_t padded = paddedTorrentLength(joined.size());
        CHECK(torrent->GetLength() == padded);
        Bytes wire = joined;
        wire.resize(padded, 0);
        cipher.apply(0, wire.data(), wire.size());
        torrent->SetCipher([&cipher](const std::size_t offset, std::uint8_t* const data,
                               const std::size_t size) { cipher.apply(offset, data, size); });
        std::vector<std::pair<std::filesystem::path, std::size_t>> layout;
        for (const FolderFile& file : files) {
            layout.emplace_back(file.path, file.size);
        }
        torrent->SetLayout(layout);
        CHECK(!torrent->IsSingleFile());
        CHECK(torrent->GetFiles().size() == files.size());
        std::size_t offset = 0;
        for (const auto& file : torrent->GetFiles()) {
            file->UpdateFullPath(folder);
            file->SetIsPart(false);
            std::vector<std::uint8_t> loaded(file->GetFileLength());
            CHECK(file->Load(0, loaded.data(), loaded.size()));
            CHECK(std::equal(loaded.begin(), loaded.end(), wire.begin() + static_cast<long>(offset)));
            offset += loaded.size();
        }
        CHECK(offset == padded);
        CHECK(torrent->GetFiles().back()->GetDataLength() == kFolderFileBytes);

        auto broken = std::make_shared<i2p::torrents::Torrent>(std::string_view(content));
        broken->SetLayout({{"a.bin", padded + 1}});
        CHECK(broken->GetError() != i2p::torrents::eTorrentErrorNoError);
    }

    std::filesystem::create_directories(dir.path() / "hollow" / "inner");
    writeAll(dir.path() / "hollow" / "inner" / "zero.bin", Bytes());
    CHECK(failsWith([&] { listFolder(dir.path() / "hollow"); }, LocalFailure::eFolderEmpty));

    std::fprintf(stderr, "TestTorrentBuild passed\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
