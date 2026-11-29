// Bazarish project (c) 2026
#include "TorrentBuild.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/SecretBytes.hpp>

#include "TestUtil.hpp"

#include <utility>

#include <Torrents.h>

#include <openssl/sha.h>

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <iterator>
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

    CHECK(torrentPieceBytes(1) == kMinPiece);
    CHECK(torrentPieceBytes(kHugeFile) == kMaxPiece);

    const testutil::ScratchDir dir("torrent-build");
    const std::filesystem::path source = dir.path() / "source.bin";
    const Bytes plain = randomBytes(kFileBytes);
    writeAll(source, plain);

    {
        const std::string name = encryptedTorrentName(key, "source.bin");
        const BuiltTorrent built = buildTorrent(source, name, cipher);
        const std::string content(built.content.begin(), built.content.end());
        auto torrent = std::make_shared<i2p::torrents::Torrent>(std::string_view(content));
        CHECK(torrent->IsValid());
        CHECK(std::equal(built.infoHash.begin(), built.infoHash.end(), torrent->GetInfoHash().begin()));
        CHECK(torrent->GetName() == name);
        CHECK(torrent->GetLength() == kFileBytes);
        const std::size_t pieceBytes = torrent->GetPieceLength();
        CHECK(pieceBytes == torrentPieceBytes(kFileBytes));

        torrent->SetCipher([&cipher](const std::size_t offset, std::uint8_t* const data,
                               const std::size_t size) { cipher.apply(offset, data, size); });
        CHECK(torrent->GetFiles().size() == 1);
        const auto& seeded = torrent->GetFiles().front();
        seeded->SetFullPath(source);
        seeded->SetIsPart(false);
        const std::string hashes = piecesOf(built.content);
        const std::size_t pieces = (kFileBytes + pieceBytes - 1) / pieceBytes;
        CHECK(hashes.size() == pieces * kSha1Bytes);
        for (std::size_t i = 0; i < pieces; ++i) {
            const std::size_t size = std::min(pieceBytes, kFileBytes - i * pieceBytes);
            std::vector<std::uint8_t> wire(size);
            CHECK(seeded->Load(i * pieceBytes, wire.data(), size));
            CHECK(!std::equal(wire.begin(), wire.end(), plain.begin() + static_cast<long>(i * pieceBytes)));
            std::array<unsigned char, SHA_DIGEST_LENGTH> digest{};
            SHA1(wire.data(), size, digest.data());
            CHECK(std::equal(digest.begin(), digest.end(),
                reinterpret_cast<const unsigned char*>(hashes.data() + i * kSha1Bytes)));
        }

        Bytes wire = plain;
        cipher.apply(0, wire.data(), wire.size());
        const std::filesystem::path received = dir.path() / "received.bin";
        writeAll(std::filesystem::path(received).concat(".part"), Bytes(kFileBytes));
        i2p::torrents::TorrentFile sink(received, kFileBytes);
        sink.SetCipher([&cipher](const std::size_t offset, std::uint8_t* const data,
                           const std::size_t size) { cipher.apply(offset, data, size); });
        for (std::size_t i = pieces; i-- > 0;) {
            const std::size_t size = std::min(pieceBytes, kFileBytes - i * pieceBytes);
            CHECK(sink.Save(i * pieceBytes, wire.data() + i * pieceBytes, size));
        }
        sink.Complete();
        CHECK(readAll(std::filesystem::path(received).concat(".part")) == plain);
    }

    {
        const BuiltTorrent open = buildTorrent(source, "source.bin");
        const std::string content(open.content.begin(), open.content.end());
        const i2p::torrents::Torrent torrent{std::string_view(content)};
        CHECK(torrent.IsValid());
        CHECK(torrent.GetName() == "source.bin");
        std::array<unsigned char, SHA_DIGEST_LENGTH> digest{};
        SHA1(plain.data(), torrent.GetPieceLength(), digest.data());
        CHECK(piecesOf(open.content).substr(0, kSha1Bytes)
            == std::string(reinterpret_cast<const char*>(digest.data()), digest.size()));
    }

    std::fprintf(stderr, "TestTorrentBuild passed\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
