// Bazarish project (c) 2026
#include "AccountDb.hpp"
#include "FileVault.hpp"
#include "MediaStore.hpp"
#include "TorrentBuild.hpp"
#include "TorrentShelf.hpp"

#include "LocalTree.hpp"
#include "TestUtil.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/Crypto.hpp>
#include <bazarish/I2p.hpp>
#include <bazarish/I2pTorrents.hpp>
#include <bazarish/PathText.hpp>
#include <bazarish/SecretBytes.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

using namespace bazarish;
using namespace bazarish::client;
namespace fs = std::filesystem;

namespace {

constexpr std::size_t kSecretBytes = 32;
constexpr std::size_t kPieceBytes = 256 * 1024;
constexpr std::size_t kSourceBytes = 5 * kPieceBytes + 1234;
constexpr std::size_t kHeldPieces = 3;
// The pieces travel over I2P itself.
constexpr std::chrono::minutes kTransferLimit{10};
constexpr std::size_t kWindowBytes = 32;
constexpr std::size_t kWindowStep = 16 * 1024;
// Random bytes match at about one place in 256; a stream repeating at a period matches at every place.
constexpr std::size_t kMatchesAllowedOneIn = 64;
constexpr std::size_t kLongestPeriod = 64;
constexpr char kPassphrase[] = "profile passphrase";
constexpr char kTorrentsRow[] = "torrents";
constexpr char kFileId[] = "clip-1";
constexpr char kPlainId[] = "plain-1";
constexpr char kTreeId[] = "tree-1";
constexpr unsigned kTopBit = 0x80;
constexpr int kBitsPerByte = 8;

Bytes readAll(const fs::path& file)
{
    std::ifstream in(file, std::ios::binary);
    return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

bool holds(const Bytes& haystack, const Bytes& needle)
{
    return std::search(haystack.begin(), haystack.end(), needle.begin(), needle.end()) != haystack.end();
}

bool periodic(const Bytes& a, const Bytes& b, const std::size_t period)
{
    std::size_t same = 0;
    for (std::size_t i = 0; i + period < a.size(); ++i) {
        same += (a[i] ^ b[i]) == (a[i + period] ^ b[i + period]) ? 1 : 0;
    }
    return same > a.size() / kMatchesAllowedOneIn;
}

Bytes bitfieldOfFirst(const std::size_t pieces, const std::size_t total)
{
    Bytes bits((total + kBitsPerByte - 1) / kBitsPerByte, 0);
    for (std::size_t piece = 0; piece < pieces; ++piece) {
        bits[piece / kBitsPerByte] |= static_cast<unsigned char>(kTopBit >> (piece % kBitsPerByte));
    }
    return bits;
}

bool holdsPiece(const Bytes& bits, const std::size_t piece)
{
    return (bits[piece / kBitsPerByte] & (kTopBit >> (piece % kBitsPerByte))) != 0;
}

std::size_t piecesIn(const Bytes& bits)
{
    std::size_t count = 0;
    for (std::size_t piece = 0; piece < bits.size() * kBitsPerByte; ++piece) {
        count += holdsPiece(bits, piece) ? 1 : 0;
    }
    return count;
}

bool holdsEvery(const Bytes& bits, const Bytes& wanted)
{
    if (bits.size() != wanted.size()) {
        return false;
    }
    for (std::size_t i = 0; i < bits.size(); ++i) {
        if ((bits[i] & wanted[i]) != wanted[i]) {
            return false;
        }
    }
    return true;
}

class Events {
public:
    TransferEventFn sink()
    {
        return [this](const TransferEvent& event) {
            const std::lock_guard<std::mutex> lock(mutex_);
            if (event.state == TransferState::eDone || event.state == TransferState::eFailed) {
                ended_[event.e2eId] = event.state;
                if (event.state == TransferState::eFailed) {
                    std::fprintf(stderr, "TestStoredTorrents: %s failed: %s\n", event.e2eId.c_str(), event.error.c_str());
                }
            }
        };
    }

    std::optional<TransferState> ended(const std::string& id)
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = ended_.find(id);
        return found == ended_.end() ? std::nullopt : std::optional<TransferState>(found->second);
    }

private:
    std::mutex mutex_;
    std::map<std::string, TransferState> ended_;
};

class Shared {
public:
    TorrentShelf::SharedFn sink()
    {
        return [this](const std::string&, const std::optional<SharedFile>& shared) {
            const std::lock_guard<std::mutex> lock(mutex_);
            shared_ = shared;
            told_ = true;
        };
    }

    bool told()
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        return told_;
    }

    std::optional<SharedFile> shared()
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        return shared_;
    }

private:
    std::mutex mutex_;
    bool told_ = false;
    std::optional<SharedFile> shared_;
};

struct Profile {
    explicit Profile(const fs::path& dir)
        : dir(dir)
        , db(dir / "account.db", kPassphrase)
        , vault(std::make_shared<const FileVault>(fileVaultDirOf(dir / "account.db"),
              SecretBytes(randomBytes(kSecretBytes))))
    {
    }

    std::unique_ptr<TorrentShelf> shelf(i2p::Router& router, Events& events, Shared& shared,
        std::shared_ptr<const FileSource> files = localFiles())
    {
        return std::make_unique<TorrentShelf>(router, vault, std::move(files), dir.filename().string(), events.sink(),
            [this](const std::string& text) { db.putText(kTorrentsRow, text); }, shared.sink(),
            [](const std::string&, const std::string&) {});
    }

    const fs::path dir;
    AccountDb db;
    const std::shared_ptr<const FileVault> vault;
};

std::optional<TorrentItem> itemOf(TorrentShelf& shelf, const std::string& id)
{
    for (const TorrentItem& item : shelf.items()) {
        if (item.id == id) {
            return item;
        }
    }
    return std::nullopt;
}

Bytes storedBytes(const FileVault& vault, const std::string& id, const SecretBytes& key, const std::uint64_t size)
{
    Bytes plain;
    readStoredMedia(vault, vault.fileFor(id), key, size,
        [&](const ByteView chunk) { plain.insert(plain.end(), chunk.begin(), chunk.end()); });
    return plain;
}

void requireNothingKnown(const fs::path& profile, const std::string& infoHash, const Bytes& ciphertext)
{
    const Bytes rawHash = fromHex(infoHash);
    const Bytes hexHash(infoHash.begin(), infoHash.end());
    std::size_t files = 0;
    for (const fs::directory_entry& entry : fs::recursive_directory_iterator(profile)) {
        CHECK(entry.path().filename().string().find(infoHash) == std::string::npos);
        if (!entry.is_regular_file()) {
            continue;
        }
        ++files;
        const Bytes bytes = readAll(entry.path());
        CHECK(!holds(bytes, rawHash) && !holds(bytes, hexHash));
        for (std::size_t at = 0; at + kWindowBytes <= ciphertext.size(); at += kWindowStep) {
            const auto from = ciphertext.begin() + static_cast<std::ptrdiff_t>(at);
            CHECK(std::search(bytes.begin(), bytes.end(), from, from + kWindowBytes) == bytes.end());
        }
    }
    CHECK(files > 0);
}

TorrentShelf::SourceFn streamOf(const fs::path& file)
{
    return [file]() { return std::make_unique<std::ifstream>(file, std::ios::binary); };
}

void requireNoEngineFiles(const fs::path& root)
{
    for (const fs::directory_entry& entry : fs::recursive_directory_iterator(root)) {
        const fs::path extension = entry.path().extension();
        CHECK(extension != ".torrent" && extension != ".magnet" && extension != ".resume");
    }
}

}  // namespace

int main()
try {
    i2p::windowActive(true);
    i2p::userActed();
    const testutil::ScratchDir scratch("stored-torrents");
    const fs::path& root = scratch.path();
    const fs::path source = root / "outside" / "clip.bin";
    fs::create_directories(source.parent_path());
    const Bytes plain = randomBytes(kSourceBytes);
    std::ofstream(source, std::ios::binary)
        .write(reinterpret_cast<const char*>(plain.data()), static_cast<std::streamsize>(plain.size()));
    const SecretBytes key(randomBytes(kTorrentKeyBytes));

    i2p::RouterConfig config;
    config.dataDir = root / "router";
    i2p::Router router(config);
    router.start();

    for (const char* const name : {"alice", "bob", "carol"}) {
        fs::create_directories(root / name);
    }
    Profile alice(root / "alice");
    Profile bob(root / "bob");
    Profile carol(root / "carol");
    Events events;
    Shared aliceShared;
    Shared none;

    Events aliceEvents;
    std::unique_ptr<TorrentShelf> sharer = alice.shelf(router, aliceEvents, aliceShared);
    sharer->shareStored(
        kFileId, "bob", streamOf(source), "clip.bin", key, alice.vault->fileFor(kFileId), true, TorrentReach::ePublic);
    CHECK(testutil::waitFor([&]() { return aliceShared.told(); }, kTransferLimit));
    const SharedFile shared = *aliceShared.shared();
    CHECK(shared.size == kSourceBytes && shared.sha256 == toHex(sha256(plain)));

    const std::uint64_t length = paddedTorrentLength(kSourceBytes);
    Bytes ciphertext(length);
    CHECK(alice.vault->read(alice.vault->fileFor(kFileId), 0, ciphertext));
    const BuiltTorrent rebuilt = buildTorrent(length,
        [&](const std::uint64_t offset, const ByteBuffer out) {
            std::copy_n(ciphertext.begin() + static_cast<std::ptrdiff_t>(offset), out.size(), out.begin());
        },
        i2p::readTorrentFile(shared.torrentFile).name);
    CHECK(i2p::torrentHashText(rebuilt.infoHash) == shared.ticket.infoHash);
    std::printf("TestStoredTorrents: the vault holds the torrent's public ciphertext under its own stream\n");

    std::unique_ptr<TorrentShelf> fetcher = bob.shelf(router, events, none);
    fetcher->fetchMedia(kFileId, "alice", shared.ticket, "clip.bin", shared.sha256, shared.size,
        bob.vault->fileFor(kFileId), TorrentReach::ePublic);
    CHECK(testutil::waitFor([&]() { return events.ended(kFileId).has_value(); }, kTransferLimit));
    CHECK(events.ended(kFileId) == TransferState::eDone);
    CHECK(storedMediaMatches(*bob.vault, bob.vault->fileFor(kFileId), key, kSourceBytes, shared.sha256));
    CHECK(storedBytes(*bob.vault, kFileId, key, kSourceBytes) == plain);
    CHECK(storedMediaHave(*bob.vault, bob.vault->fileFor(kFileId)) == kSourceBytes);
    std::printf("TestStoredTorrents: a fetch into the vault reads back as the sender's file\n");

    const Bytes disk = readAll(bob.vault->fileFor(kFileId));
    CHECK(disk.size() == ciphertext.size() && disk != ciphertext);
    for (std::size_t period = 1; period <= kLongestPeriod; ++period) {
        CHECK(!periodic(disk, ciphertext, period));
    }
    std::printf("TestStoredTorrents: disk XOR public ciphertext repeats at no period up to %zu\n", kLongestPeriod);

    sharer.reset();
    fetcher.reset();
    std::unique_ptr<TorrentShelf> reopened = bob.shelf(router, events, none);
    reopened->restore(bob.db.text(kTorrentsRow));
    std::optional<SharedFile> passed;
    CHECK(testutil::waitFor(
        [&]() {
            passed = reopened->pass(kFileId);
            return passed.has_value();
        },
        kTransferLimit));
    CHECK(passed->ticket.infoHash == shared.ticket.infoHash && passed->ticket.key == shared.ticket.key);

    const std::size_t pieces = (length + kPieceBytes - 1) / kPieceBytes;
    const fs::path carolFile = carol.vault->fileFor(kFileId);
    CHECK(carol.vault->write(carolFile, 0, ByteView(ciphertext).first(kHeldPieces * kPieceBytes)));
    nlohmann::json resumed = nlohmann::json::parse(bob.db.text(kTorrentsRow));
    CHECK(resumed.size() == 1);
    resumed[0]["peer"] = "bob";
    resumed[0]["ticket"] = torrentTicketToJson(passed->ticket);
    resumed[0]["path"] = carolFile.string();
    resumed[0]["done"] = false;
    resumed[0]["stopped"] = false;
    resumed[0]["have"] = toBase64(bitfieldOfFirst(kHeldPieces, pieces));
    resumed[0]["keys"] = toBase64(i2p::Keys::generate().blob());
    Events carolEvents;
    std::unique_ptr<TorrentShelf> resuming = carol.shelf(router, carolEvents, none);
    resuming->restore(resumed.dump());
    CHECK(testutil::waitFor(
        [&]() {
            const std::optional<TorrentItem> item = itemOf(*resuming, kFileId);
            return item.has_value() && item->state.length > 0
                && std::any_of(item->state.have.begin(), item->state.have.end(),
                    [](const std::uint8_t bits) { return bits != 0; });
        },
        kTransferLimit));
    const TorrentItem started = *itemOf(*resuming, kFileId);
    CHECK(holdsEvery(started.state.have, bitfieldOfFirst(kHeldPieces, pieces)));
    CHECK(started.state.left <= length - kHeldPieces * kPieceBytes);
    std::printf("TestStoredTorrents: a fetch opens again with the pieces its saved state names\n");
    CHECK(testutil::waitFor([&]() { return carolEvents.ended(kFileId).has_value(); }, kTransferLimit));
    CHECK(carolEvents.ended(kFileId) == TransferState::eDone);
    CHECK(storedBytes(*carol.vault, kFileId, key, kSourceBytes) == plain);
    std::printf("TestStoredTorrents: a file kept in the vault is seeded after a restart and passed on\n");

    for (const Profile* profile : {&alice, &bob, &carol}) {
        requireNothingKnown(profile->dir, shared.ticket.infoHash, ciphertext);
    }
    requireNoEngineFiles(root);
    std::printf("TestStoredTorrents: no profile names the torrent or holds its public bytes, the engine keeps no file\n");

    resuming->dropAllFor("bob");
    CHECK(carol.db.text(kTorrentsRow) == "[]");
    reopened.reset();
    resuming.reset();

    for (const char* const name : {"dave", "erin"}) {
        fs::create_directories(root / name);
    }
    Profile dave(root / "dave");
    Profile erin(root / "erin");
    const std::size_t partialPieces = pieces - 1;
    const ByteView partialBytes = ByteView(ciphertext).first(partialPieces * kPieceBytes);
    CHECK(dave.vault->write(dave.vault->fileFor(kFileId), 0, partialBytes));
    nlohmann::json partialRow = resumed;
    partialRow[0]["path"] = dave.vault->fileFor(kFileId).string();
    partialRow[0]["ticket"]["peers"] = nlohmann::json::array();
    partialRow[0]["have"] = toBase64(bitfieldOfFirst(partialPieces, pieces));
    partialRow[0]["keys"] = toBase64(i2p::Keys::generate().blob());
    Events daveEvents;
    std::unique_ptr<TorrentShelf> partial = dave.shelf(router, daveEvents, none);
    partial->restore(partialRow.dump());
    std::optional<SharedFile> fromDave;
    CHECK(testutil::waitFor(
        [&]() {
            fromDave = partial->pass(kFileId);
            return fromDave.has_value();
        },
        kTransferLimit));

    const auto savedHave = [&]() {
        return fromBase64(nlohmann::json::parse(erin.db.text(kTorrentsRow))[0]["have"].get<std::string>());
    };
    Events erinEvents;
    std::unique_ptr<TorrentShelf> fetching = erin.shelf(router, erinEvents, none);
    fetching->fetchMedia(kFileId, "dave", fromDave->ticket, "clip.bin", shared.sha256, shared.size,
        erin.vault->fileFor(kFileId), TorrentReach::ePublic);
    Bytes caught;
    CHECK(testutil::waitFor(
        [&]() {
            const std::optional<TorrentItem> item = itemOf(*fetching, kFileId);
            if (!item.has_value() || piecesIn(item->state.have) == 0 || item->state.have == savedHave()) {
                return false;
            }
            caught = item->state.have;
            return true;
        },
        kTransferLimit));
    fetching.reset();
    const Bytes kept = savedHave();
    CHECK(holdsEvery(kept, caught));
    for (std::size_t piece = 0; piece < pieces; ++piece) {
        if (!holdsPiece(kept, piece)) {
            continue;
        }
        Bytes stored(kPieceBytes);
        CHECK(erin.vault->read(erin.vault->fileFor(kFileId), piece * kPieceBytes, stored));
        const auto from = ciphertext.begin() + static_cast<std::ptrdiff_t>(piece * kPieceBytes);
        CHECK(std::equal(stored.begin(), stored.end(), from));
    }
    std::printf("TestStoredTorrents: a fetch closed between saves keeps the pieces its store holds: %zu\n",
        piecesIn(kept));

    partial.reset();
    std::unique_ptr<TorrentShelf> reopenedFetch = erin.shelf(router, erinEvents, none);
    reopenedFetch->restore(erin.db.text(kTorrentsRow));
    CHECK(testutil::waitFor(
        [&]() {
            const std::optional<TorrentItem> item = itemOf(*reopenedFetch, kFileId);
            return item.has_value() && item->state.phase == i2p::TorrentPhase::eDownloading;
        },
        kTransferLimit));
    CHECK(itemOf(*reopenedFetch, kFileId)->state.left == length - piecesIn(kept) * kPieceBytes);
    std::printf("TestStoredTorrents: with no peer left it opens again holding those pieces\n");
    reopenedFetch.reset();

    Events plainEvents;
    std::unique_ptr<TorrentShelf> plainSharer = alice.shelf(router, plainEvents, none);
    const fs::path plainCopy = alice.vault->fileFor(kPlainId);
    plainSharer->shareStored(
        kPlainId, {}, streamOf(source), "clip.bin", SecretBytes(), plainCopy, false, TorrentReach::ePublic);
    CHECK(testutil::waitFor(
        [&]() {
            const std::optional<TorrentItem> item = itemOf(*plainSharer, kPlainId);
            return item.has_value() && item->state.phase == i2p::TorrentPhase::eSeeding;
        },
        kTransferLimit));
    const TorrentItem plainItem = *itemOf(*plainSharer, kPlainId);
    CHECK(plainItem.stored && !plainItem.encrypted && plainItem.key.empty() && plainItem.size == kSourceBytes);
    const i2p::TorrentMeta plainMeta = i2p::readTorrentFile(plainSharer->torrentFile(kPlainId));
    const BuiltTorrent plainBuilt = buildTorrent(kSourceBytes,
        [&](const std::uint64_t offset, const ByteBuffer out) {
            std::copy_n(plain.begin() + static_cast<std::ptrdiff_t>(offset), out.size(), out.begin());
        },
        "clip.bin");
    CHECK(plainMeta.name == "clip.bin" && plainMeta.infoHash == plainBuilt.infoHash);
    CHECK(storedBytes(*alice.vault, kPlainId, SecretBytes(), kSourceBytes) == plain);
    CHECK(readAll(plainCopy).size() == kSourceBytes && readAll(plainCopy) != plain);
    std::printf("TestStoredTorrents: a plain torrent of a stored copy is the file's own, kept encrypted on disk\n");
    plainSharer->drop(kPlainId);
    CHECK(!fs::exists(plainCopy));
    std::printf("TestStoredTorrents: a stored copy seeded from Downloads goes with its row\n");
    plainSharer.reset();

    const fs::path album = root / "outside" / "album";
    fs::create_directories(album / "inner");
    const Bytes inner = randomBytes(kSourceBytes);
    std::ofstream(album / "inner" / "a.bin", std::ios::binary)
        .write(reinterpret_cast<const char*>(inner.data()), static_cast<std::streamsize>(inner.size()));
    fs::copy_file(source, album / "b.bin");
    for (const char* const name : {"frank", "grace"}) {
        fs::create_directories(root / name);
    }
    Profile frank(root / "frank");
    Profile grace(root / "grace");
    Events frankEvents;
    Shared frankShared;
    std::unique_ptr<TorrentShelf> lender
        = frank.shelf(router, frankEvents, frankShared, std::make_shared<const testutil::LocalTree>());
    lender->share(kTreeId, "grace", pathFromUtf8(testutil::LocalTree::at(album)), "album", key);
    CHECK(testutil::waitFor([&]() { return frankShared.told(); }, kTransferLimit));
    const SharedFile lent = *frankShared.shared();
    CHECK(lent.files.size() == 2 && lent.size == 2 * kSourceBytes);
    Events graceEvents;
    std::unique_ptr<TorrentShelf> taker = grace.shelf(router, graceEvents, none);
    const fs::path into = root / "grace" / "album";
    taker->fetch(kTreeId, "frank", lent.ticket, "album", lent.sha256, lent.size, lent.files, into, false);
    CHECK(testutil::waitFor([&]() { return graceEvents.ended(kTreeId).has_value(); }, kTransferLimit));
    CHECK(graceEvents.ended(kTreeId) == TransferState::eDone);
    CHECK(readAll(into / "inner" / "a.bin") == inner && readAll(into / "b.bin") == plain);
    std::printf("TestStoredTorrents: a lent tree's encrypted torrent is fetched over I2P as its files\n");
    lender.reset();
    taker.reset();
    router.stop();
    std::printf("TestStoredTorrents passed\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
