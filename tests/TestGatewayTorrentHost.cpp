// Bazarish project (c) 2026
#include "GatewayTorrentHost.hpp"

#include "TestUtil.hpp"

#include <bazarish/GatewayProtocol.hpp>

#include <openssl/evp.h>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <future>
#include <iterator>
#include <mutex>
#include <string>
#include <vector>

using namespace bazarish;
using namespace bazarish::gateway;

namespace {

// i2pd takes no piece shorter than its 16 KiB request block.
constexpr std::size_t kPieceBytes = 16 * 1024;
constexpr std::chrono::milliseconds kAtOnce{2000};
constexpr std::size_t kFirstBytes = 20000;
constexpr std::size_t kSecondBytes = 10000;
// The torrent is longer than its files: past the last one it reads as zeros.
constexpr std::size_t kTorrentBytes = 40000;
constexpr std::uint32_t kHostId = 2;
constexpr std::uint32_t kReadRef = 7;
constexpr std::uint32_t kShareWriteRef = 8;
constexpr std::uint32_t kWriteRef = 9;
constexpr std::size_t kReadAt = 19000;
constexpr std::size_t kReadLength = 12000;
// BEP 3 bitfield: the first piece is the high bit of the first byte.
constexpr unsigned char kFirstPieceBit = 0x80;
// The third piece lies past the files, so its zeros are there from the start.
constexpr unsigned char kThirdPieceBit = 0x20;

void shuffle(const std::uint64_t offset, const ByteBuffer data)
{
    for (std::size_t i = 0; i < data.size(); ++i) {
        data[i] ^= static_cast<std::uint8_t>((offset + i) * 7 + 3);
    }
}

std::string sha1(const unsigned char* data, const std::size_t size)
{
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length = 0;
    CHECK(EVP_Digest(data, size, digest, &length, EVP_sha1(), nullptr) == 1);
    return std::string(reinterpret_cast<const char*>(digest), length);
}

// BEP 3: a single-file torrent of these bytes.
Bytes torrentOf(const std::string& name, const Bytes& content)
{
    std::string pieces;
    for (std::size_t at = 0; at < content.size(); at += kPieceBytes) {
        pieces += sha1(content.data() + at, std::min(kPieceBytes, content.size() - at));
    }
    const std::string info = "d6:lengthi" + std::to_string(content.size()) + "e4:name" + std::to_string(name.size())
        + ":" + name + "12:piece lengthi" + std::to_string(kPieceBytes) + "e6:pieces"
        + std::to_string(pieces.size()) + ":" + pieces + "e";
    const std::string torrent = "d4:info" + info + "e";
    return Bytes(torrent.begin(), torrent.end());
}

// BEP 3: a torrent of two files, a.bin and b.bin.
Bytes twoFileTorrentOf(const Bytes& first, const Bytes& second)
{
    Bytes content = first;
    content.insert(content.end(), second.begin(), second.end());
    std::string pieces;
    for (std::size_t at = 0; at < content.size(); at += kPieceBytes) {
        pieces += sha1(content.data() + at, std::min(kPieceBytes, content.size() - at));
    }
    const std::string info = "d5:filesld6:lengthi" + std::to_string(first.size()) + "e4:pathl5:a.bineed6:lengthi"
        + std::to_string(second.size()) + "e4:pathl5:b.bineee4:name4:pair12:piece lengthi"
        + std::to_string(kPieceBytes) + "e6:pieces" + std::to_string(pieces.size()) + ":" + pieces + "e";
    const std::string torrent = "d4:info" + info + "e";
    return Bytes(torrent.begin(), torrent.end());
}

Bytes filled(const std::size_t size, const unsigned char seed)
{
    Bytes bytes(size);
    for (std::size_t i = 0; i < size; ++i) {
        bytes[i] = static_cast<unsigned char>(seed + i * 13);
    }
    return bytes;
}

void write(const std::filesystem::path& path, const Bytes& bytes)
{
    std::filesystem::create_directories(path.parent_path());
    std::ofstream(path, std::ios::binary)
        .write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}

Bytes read(const std::filesystem::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

// The gateway's side of the channel: answers the host's calls and keeps what it sends.
class FakeGateway {
public:
    i2p::GatewayCalls calls()
    {
        i2p::GatewayCalls made;
        made.nextId = [this]() { return next_ += 2; };
        made.call = [this](const Bytes& wire, const std::uint32_t ref, const std::stop_token&) {
            const Frame frame = decode(wire);
            const std::lock_guard<std::mutex> lock(mutex_);
            asked_.push_back(frame);
            nlohmann::json body = nlohmann::json::object();
            if (frame.type == FrameType::eTorrentsOpen) {
                body["host"] = std::string(52, 'a') + ".b32.i2p";
            }
            return decode(encodeJson(FrameType::eOk, ref, body));
        };
        made.send = [this](const Bytes& wire) {
            const std::lock_guard<std::mutex> lock(mutex_);
            sent_.push_back(decode(wire));
            changed_.notify_all();
        };
        return made;
    }

    Frame answerTo(const std::uint32_t ref)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        Frame found;
        CHECK(changed_.wait_for(lock, testutil::kWaitLimit, [&]() {
            for (const Frame& frame : sent_) {
                if (frame.ref == ref) {
                    found = frame;
                    return true;
                }
            }
            return false;
        }));
        return found;
    }

    std::size_t asked(const FrameType type)
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        return static_cast<std::size_t>(
            std::count_if(asked_.begin(), asked_.end(), [type](const Frame& frame) { return frame.type == type; }));
    }

    nlohmann::json addAfter(const std::size_t before)
    {
        CHECK(testutil::waitFor([&]() { return asked(FrameType::eTorrentAdd) > before; }));
        return lastAdd();
    }

    nlohmann::json lastAdd()
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (auto at = asked_.rbegin(); at != asked_.rend(); ++at) {
            if (at->type == FrameType::eTorrentAdd) {
                return bodyJson(*at);
            }
        }
        CHECK(false);
        return {};
    }

private:
    std::mutex mutex_;
    std::condition_variable changed_;
    std::uint32_t next_ = 0;
    std::vector<Frame> asked_;
    std::vector<Frame> sent_;
};

}  // namespace

int main()
try {
    const testutil::ScratchDir scratch("gateway-torrent-host-test");
    const std::filesystem::path& root = scratch.path();

    const Bytes first = filled(kFirstBytes, 1);
    const Bytes second = filled(kSecondBytes, 2);
    Bytes stream = first;
    stream.insert(stream.end(), second.begin(), second.end());
    stream.resize(kTorrentBytes, 0);
    Bytes sealed = stream;
    shuffle(0, sealed);
    const Bytes torrent = torrentOf("sealed", sealed);
    const i2p::TorrentHash hash = i2p::readTorrentFile(torrent).infoHash;

    FakeGateway gateway;
    i2p::GatewayTorrentHost host(gateway.calls(), i2p::TorrentHostConfig{}, i2p::Keys::generate());
    CHECK(host.open() == kHostId);

    const std::filesystem::path kept = root / "kept";
    write(kept / "a.bin", first);
    write(kept / "b.bin", second);
    i2p::TorrentAdd share;
    share.torrentFile = torrent;
    share.infoHash = hash;
    share.dataPath = kept;
    share.layout = {{"a.bin", kFirstBytes}, {"b.bin", kSecondBytes}};
    share.cipher = shuffle;
    host.add(share);
    CHECK(gateway.lastAdd().at("whole").get<bool>());

    host.tookStorageRead(decode(encodeJson(FrameType::eStorageRead, kReadRef,
        {{"host", kHostId}, {"infohash", i2p::torrentHashText(hash)}, {"offset", kReadAt},
            {"length", kReadLength}})));
    const Frame data = gateway.answerTo(kReadRef);
    CHECK(data.type == FrameType::eStorageData);
    CHECK(data.body == Bytes(sealed.begin() + kReadAt, sealed.begin() + kReadAt + kReadLength));
    std::printf("TestGatewayTorrentHost: a read across laid-out files and past them is ciphered here\n");

    {
        StorageWrite over;
        over.host = kHostId;
        over.infoHash = hash;
        over.data = Bytes(kReadLength, 0);
        host.tookStorageWrite(decode(encodeStorageWrite(kShareWriteRef, over)));
        CHECK(bodyJson(gateway.answerTo(kShareWriteRef)).value("fault", std::string()) == kStorageFaultUnwritable);
        CHECK(read(kept / "a.bin") == first);
    }
    std::printf("TestGatewayTorrentHost: the gateway cannot write over a file that is already whole\n");

    const std::filesystem::path wanted = root / "wanted";
    i2p::GatewayTorrentHost fetching(gateway.calls(), i2p::TorrentHostConfig{}, i2p::Keys::generate());
    const std::uint32_t fetchingId = fetching.open();
    i2p::TorrentAdd fetch = share;
    fetch.dataPath = wanted;
    fetching.add(fetch);
    CHECK(!gateway.lastAdd().at("whole").get<bool>());
    CHECK(std::filesystem::file_size(wanted / "a.bin.part") == kFirstBytes);
    CHECK(std::filesystem::file_size(wanted / "b.bin.part") == kSecondBytes);

    std::uint32_t writeRef = kWriteRef;
    const auto readBack = [&](const std::size_t at) {
        writeRef += 2;
        fetching.tookStorageRead(decode(encodeJson(FrameType::eStorageRead, writeRef,
            {{"host", fetchingId}, {"infohash", i2p::torrentHashText(hash)}, {"offset", at},
                {"length", kReadLength}})));
        return gateway.answerTo(writeRef);
    };
    CHECK(bodyJson(readBack(0)).value("fault", std::string()) == kStorageFaultMissing);
    CHECK(bodyJson(readBack(kTorrentBytes)).value("fault", std::string()) == kStorageFaultMissing);
    std::printf("TestGatewayTorrentHost: bytes the gateway never wrote are not read back to it\n");
    {
        for (std::size_t at = 0; at < kPieceBytes; at += kStorageChunkBytes) {
            StorageWrite chunk;
            chunk.host = fetchingId;
            chunk.infoHash = hash;
            chunk.offset = at;
            chunk.data = Bytes(sealed.begin() + static_cast<std::ptrdiff_t>(at),
                sealed.begin() + static_cast<std::ptrdiff_t>(std::min(at + kStorageChunkBytes, kPieceBytes)));
            writeRef += 2;
            fetching.tookStorageWrite(decode(encodeStorageWrite(writeRef, chunk)));
            CHECK(!bodyJson(gateway.answerTo(writeRef)).contains("fault"));
        }
        const Frame echoed = readBack(0);
        CHECK(echoed.type == FrameType::eStorageData && echoed.body == Bytes(sealed.begin(), sealed.begin() + kReadLength));
        i2p::GatewayTorrentHost restarted(gateway.calls(), i2p::TorrentHostConfig{}, i2p::Keys::generate());
        CHECK(restarted.open() != 0);
        const std::size_t adds = gateway.asked(FrameType::eTorrentAdd);
        restarted.add(fetch);
        const nlohmann::json resumed = gateway.addAfter(adds);
        CHECK(!resumed.at("whole").get<bool>());
        CHECK(fromBase64(resumed.at("have").get<std::string>()) == Bytes{kFirstPieceBit | kThirdPieceBit});
    }
    std::printf("TestGatewayTorrentHost: a fetch added again names the pieces its parts already hold\n");

    for (std::size_t at = 0; at < kFirstBytes + kSecondBytes; at += kStorageChunkBytes) {
        const std::size_t end = std::min(at + kStorageChunkBytes, kFirstBytes + kSecondBytes);
        StorageWrite chunk;
        chunk.host = fetchingId;
        chunk.infoHash = hash;
        chunk.offset = at;
        chunk.data = Bytes(sealed.begin() + static_cast<std::ptrdiff_t>(at),
            sealed.begin() + static_cast<std::ptrdiff_t>(end));
        writeRef += 2;
        fetching.tookStorageWrite(decode(encodeStorageWrite(writeRef, chunk)));
        const Frame done = gateway.answerTo(writeRef);
        CHECK(done.type == FrameType::eStorageDone && !bodyJson(done).contains("fault"));
    }
    CHECK(read(wanted / "a.bin.part") == first);
    CHECK(read(wanted / "b.bin.part") == second);
    {
        const std::filesystem::path again = root / "again";
        std::filesystem::create_directories(again);
        std::filesystem::copy(wanted / "a.bin.part", again / "a.bin.part");
        std::filesystem::copy(wanted / "b.bin.part", again / "b.bin.part");
        i2p::GatewayTorrentHost restarted(gateway.calls(), i2p::TorrentHostConfig{}, i2p::Keys::generate());
        CHECK(restarted.open() != 0);
        i2p::TorrentAdd fetched = fetch;
        fetched.dataPath = again;
        const std::size_t adds = gateway.asked(FrameType::eTorrentAdd);
        restarted.add(fetched);
        const nlohmann::json resumed = gateway.addAfter(adds);
        CHECK(resumed.at("whole").get<bool>() && !resumed.contains("have"));
        CHECK(read(again / "a.bin") == first && read(again / "b.bin") == second);
    }
    std::printf("TestGatewayTorrentHost: parts that hold every piece become the files and are seeded\n");

    i2p::TorrentState state;
    state.infoHash = hash;
    state.name = "sealed";
    state.length = kTorrentBytes;
    state.phase = i2p::TorrentPhase::eSeeding;
    fetching.tookStates({{"ready", true}, {"torrents", nlohmann::json::array({torrentStateJson(state)})}});
    CHECK(testutil::waitFor([&]() { return std::filesystem::exists(wanted / "b.bin"); }));
    CHECK(read(wanted / "a.bin") == first && read(wanted / "b.bin") == second);
    CHECK(fetching.ready());
    const std::vector<i2p::TorrentState> states = fetching.states();
    CHECK(states.size() == 1 && states.front().files.size() == 2 && states.front().folder);
    std::printf("TestGatewayTorrentHost: a write is deciphered into the parts, which become the files once whole\n");

    {
        const std::filesystem::path forged = root / "forged";
        i2p::GatewayTorrentHost tampered(gateway.calls(), i2p::TorrentHostConfig{}, i2p::Keys::generate());
        const std::uint32_t tamperedId = tampered.open();
        i2p::TorrentAdd lied = share;
        lied.dataPath = forged;
        tampered.add(lied);
        for (std::size_t at = 0; at < kFirstBytes + kSecondBytes; at += kStorageChunkBytes) {
            const std::size_t end = std::min(at + kStorageChunkBytes, kFirstBytes + kSecondBytes);
            StorageWrite chunk;
            chunk.host = tamperedId;
            chunk.infoHash = hash;
            chunk.offset = at;
            chunk.data = Bytes(sealed.begin() + static_cast<std::ptrdiff_t>(at),
                sealed.begin() + static_cast<std::ptrdiff_t>(end));
            if (at <= kPieceBytes && kPieceBytes < end) {
                chunk.data[kPieceBytes - at] ^= 0x01;
            }
            writeRef += 2;
            tampered.tookStorageWrite(decode(encodeStorageWrite(writeRef, chunk)));
        }
        i2p::TorrentState claimed = state;
        claimed.phase = i2p::TorrentPhase::eDownloading;
        claimed.left = 1;
        claimed.prefix = kTorrentBytes;
        tampered.tookStates({{"ready", true}, {"torrents", nlohmann::json::array({torrentStateJson(claimed)})}});
        CHECK(testutil::waitFor([&]() { return tampered.states().front().prefix == kPieceBytes; }));
        tampered.tookStates({{"ready", true}, {"torrents", nlohmann::json::array({torrentStateJson(state)})}});
        CHECK(testutil::waitFor([&]() {
            tampered.tookStates({{"ready", true}, {"torrents", nlohmann::json::array({torrentStateJson(state)})}});
            return tampered.states().front().phase == i2p::TorrentPhase::eFailed;
        }));
        CHECK(!std::filesystem::exists(forged / "a.bin") && !std::filesystem::exists(forged / "b.bin"));
    }
    std::printf("TestGatewayTorrentHost: bytes the gateway forged neither reach a reader nor become the files\n");

    {
        const auto vault = std::make_shared<Bytes>(kTorrentBytes, 0);
        const auto vaultMutex = std::make_shared<std::mutex>();
        auto store = std::make_shared<i2p::TorrentStore>();
        store->read = [vault, vaultMutex](const std::uint64_t offset, const ByteBuffer out) {
            const std::lock_guard<std::mutex> lock(*vaultMutex);
            std::copy_n(vault->begin() + static_cast<std::ptrdiff_t>(offset), out.size(), out.begin());
            return true;
        };
        store->write = [vault, vaultMutex](const std::uint64_t offset, const ByteView in) {
            const std::lock_guard<std::mutex> lock(*vaultMutex);
            std::copy(in.begin(), in.end(), vault->begin() + static_cast<std::ptrdiff_t>(offset));
            return true;
        };
        i2p::GatewayTorrentHost vaulted(gateway.calls(), i2p::TorrentHostConfig{}, i2p::Keys::generate());
        const std::uint32_t vaultedId = vaulted.open();
        i2p::TorrentAdd stored;
        stored.torrentFile = torrent;
        stored.infoHash = hash;
        stored.store = store;
        vaulted.add(stored);
        const auto storeWrite = [&](const std::size_t at, Bytes data) {
            StorageWrite chunk;
            chunk.host = vaultedId;
            chunk.infoHash = hash;
            chunk.offset = at;
            chunk.data = std::move(data);
            writeRef += 2;
            vaulted.tookStorageWrite(decode(encodeStorageWrite(writeRef, chunk)));
            return bodyJson(gateway.answerTo(writeRef)).value("fault", std::string());
        };
        for (std::size_t at = 0; at < kTorrentBytes; at += kStorageChunkBytes) {
            const std::size_t end = std::min(at + kStorageChunkBytes, kTorrentBytes);
            Bytes chunk(sealed.begin() + static_cast<std::ptrdiff_t>(at), sealed.begin() + static_cast<std::ptrdiff_t>(end));
            if (at <= kPieceBytes && kPieceBytes < end) {
                chunk[kPieceBytes - at] ^= 0x01;
            }
            CHECK(storeWrite(at, std::move(chunk)).empty());
        }
        i2p::TorrentState claimed = state;
        claimed.phase = i2p::TorrentPhase::eDownloading;
        claimed.left = 1;
        claimed.prefix = kTorrentBytes;
        vaulted.tookStates({{"ready", true}, {"torrents", nlohmann::json::array({torrentStateJson(claimed)})}});
        CHECK(testutil::waitFor([&]() { return vaulted.states().front().prefix == kPieceBytes; }));
        CHECK(vaulted.states().front().have == Bytes{kFirstPieceBit});
        CHECK(storeWrite(0, Bytes(kStorageChunkBytes, 0)) == kStorageFaultUnwritable);
        for (std::size_t at = kPieceBytes; at < 2 * kPieceBytes; at += kStorageChunkBytes) {
            const std::size_t end = std::min(at + kStorageChunkBytes, 2 * kPieceBytes);
            CHECK(storeWrite(at, Bytes(sealed.begin() + static_cast<std::ptrdiff_t>(at),
                                     sealed.begin() + static_cast<std::ptrdiff_t>(end)))
                      .empty());
        }
        vaulted.tookStates({{"ready", true}, {"torrents", nlohmann::json::array({torrentStateJson(state)})}});
        CHECK(testutil::waitFor([&]() {
            vaulted.tookStates({{"ready", true}, {"torrents", nlohmann::json::array({torrentStateJson(state)})}});
            return vaulted.states().front().phase == i2p::TorrentPhase::eSeeding;
        }));
        CHECK(storeWrite(kTorrentBytes - kStorageChunkBytes, Bytes(kStorageChunkBytes, 0)) == kStorageFaultUnwritable);
        i2p::GatewayTorrentHost resumed(gateway.calls(), i2p::TorrentHostConfig{}, i2p::Keys::generate());
        const std::uint32_t resumedId = resumed.open();
        i2p::TorrentAdd held = stored;
        held.have = Bytes{kFirstPieceBit};
        const std::size_t adds = gateway.asked(FrameType::eTorrentAdd);
        resumed.add(held);
        CHECK(gateway.addAfter(adds).at("whole").get<bool>());
        StorageWrite over;
        over.host = resumedId;
        over.infoHash = hash;
        over.data = Bytes(kStorageChunkBytes, 0);
        writeRef += 2;
        resumed.tookStorageWrite(decode(encodeStorageWrite(writeRef, over)));
        CHECK(bodyJson(gateway.answerTo(writeRef)).value("fault", std::string()) == kStorageFaultUnwritable);
        const std::lock_guard<std::mutex> lock(*vaultMutex);
        CHECK(*vault == sealed);
    }
    std::printf("TestGatewayTorrentHost: a stored torrent is checked here and its checked bytes are not written again\n");

    std::filesystem::remove(kept / "b.bin");
    host.tookStorageRead(decode(encodeJson(FrameType::eStorageRead, writeRef + 2,
        {{"host", kHostId}, {"infohash", i2p::torrentHashText(hash)}, {"offset", kReadAt},
            {"length", kReadLength}})));
    const Frame missing = gateway.answerTo(writeRef + 2);
    CHECK(missing.type == FrameType::eStorageDone
        && bodyJson(missing).value("fault", std::string()) == kStorageFaultMissing);
    std::printf("TestGatewayTorrentHost: a read of a file that is gone says so\n");

    const Bytes pair = twoFileTorrentOf(first, second);
    const i2p::TorrentHash pairHash = i2p::readTorrentFile(pair).infoHash;
    const auto arrive = [](i2p::GatewayTorrentHost& byHash, const i2p::TorrentHash& infoHash, const Bytes& info) {
        i2p::TorrentState arriving;
        arriving.infoHash = infoHash;
        arriving.phase = i2p::TorrentPhase::eDownloading;
        nlohmann::json one = torrentStateJson(arriving);
        one["torrent"] = toBase64(info);
        byHash.tookStates({{"ready", true}, {"torrents", nlohmann::json::array({one})}});
        const std::vector<i2p::TorrentState> held = byHash.states();
        CHECK(held.size() == 1);
        return held.front();
    };
    {
        i2p::GatewayTorrentHost sealedHost(gateway.calls(), i2p::TorrentHostConfig{}, i2p::Keys::generate());
        CHECK(sealedHost.open() != 0);
        i2p::TorrentAdd laidOut = share;
        laidOut.torrentFile = pair;
        laidOut.infoHash = pairHash;
        laidOut.dataPath = root / "laid-out";
        CHECK_THROWS(sealedHost.add(laidOut));
        laidOut.torrentFile.clear();
        sealedHost.add(laidOut);
        const i2p::TorrentState refused = arrive(sealedHost, pairHash, pair);
        CHECK(refused.phase == i2p::TorrentPhase::eFailed && refused.files.empty());
        CHECK(!std::filesystem::exists(root / "laid-out"));
    }
    std::printf("TestGatewayTorrentHost: a layout takes only a torrent of one file\n");

    {
        const std::filesystem::path downloads = root / "downloads";
        const Bytes mine{'m', 'i', 'n', 'e'};
        write(downloads / "sealed", mine);
        i2p::GatewayTorrentHost byHash(gateway.calls(), i2p::TorrentHostConfig{}, i2p::Keys::generate());
        CHECK(byHash.open() != 0);
        i2p::TorrentAdd magnet;
        magnet.infoHash = hash;
        magnet.dataDir = downloads;
        byHash.add(magnet);
        const i2p::TorrentState refused = arrive(byHash, hash, torrent);
        CHECK(refused.phase == i2p::TorrentPhase::eFailed && refused.files.empty() && refused.root.empty());
        CHECK(read(downloads / "sealed") == mine && !std::filesystem::exists(downloads / "sealed.part"));

        i2p::GatewayTorrentHost freshHost(gateway.calls(), i2p::TorrentHostConfig{}, i2p::Keys::generate());
        CHECK(freshHost.open() != 0);
        magnet.dataDir = root / "fresh";
        freshHost.add(magnet);
        const i2p::TorrentState placed = arrive(freshHost, hash, torrent);
        CHECK(placed.phase == i2p::TorrentPhase::eDownloading && placed.files.size() == 1);
        CHECK(std::filesystem::file_size(root / "fresh" / "sealed.part") == kTorrentBytes);
    }
    std::printf("TestGatewayTorrentHost: a torrent added by its hash never takes files already there\n");

    {
        i2p::GatewayTorrentHost byHash(gateway.calls(), i2p::TorrentHostConfig{}, i2p::Keys::generate());
        CHECK(byHash.open() != 0);
        i2p::TorrentAdd magnet;
        magnet.infoHash = pairHash;
        magnet.dataDir = root / "elsewhere";
        byHash.add(magnet);
        const i2p::TorrentState swapped = arrive(byHash, pairHash, torrent);
        CHECK(swapped.phase == i2p::TorrentPhase::eFailed && swapped.files.empty());
        CHECK(byHash.torrentFile(pairHash).empty() && !std::filesystem::exists(root / "elsewhere"));

        i2p::TorrentAdd other;
        other.infoHash = hash;
        other.dataDir = root / "elsewhere";
        byHash.add(other);
        i2p::TorrentState garbled;
        garbled.infoHash = pairHash;
        nlohmann::json bad = torrentStateJson(garbled);
        bad["torrent"] = "not base64!";
        i2p::TorrentState plain;
        plain.infoHash = hash;
        plain.phase = i2p::TorrentPhase::eDownloading;
        byHash.tookStates({{"ready", true}, {"torrents", nlohmann::json::array({bad, torrentStateJson(plain)})}});
        CHECK(byHash.states().size() == 2);
    }
    std::printf("TestGatewayTorrentHost: info that is not the torrent asked for is refused, alone\n");

    {
        const std::filesystem::path dataDir = root / "removed";
        i2p::GatewayTorrentHost removing(gateway.calls(), i2p::TorrentHostConfig{}, i2p::Keys::generate());
        CHECK(removing.open() != 0);
        i2p::TorrentAdd pairAdd;
        pairAdd.torrentFile = pair;
        pairAdd.infoHash = pairHash;
        pairAdd.dataDir = dataDir;
        removing.add(pairAdd);
        CHECK(std::filesystem::exists(dataDir / "pair" / "a.bin.part"));
        write(dataDir / "pair" / "mine.txt", Bytes{'m'});
        removing.remove(pairHash, true);
        CHECK(testutil::waitFor([&]() { return !std::filesystem::exists(dataDir / "pair" / "b.bin.part"); }));
        CHECK(!std::filesystem::exists(dataDir / "pair" / "a.bin.part"));
        CHECK(read(dataDir / "pair" / "mine.txt") == Bytes{'m'});

        std::filesystem::remove(dataDir / "pair" / "mine.txt");
        removing.add(pairAdd);
        removing.remove(pairHash, true);
        CHECK(testutil::waitFor([&]() { return !std::filesystem::exists(dataDir / "pair"); }));
        CHECK(std::filesystem::exists(dataDir));
    }
    std::printf("TestGatewayTorrentHost: removing a torrent with its data takes only its own files\n");

    {
        const std::size_t opened = gateway.asked(FrameType::eTorrentsOpen);
        bool reopened = false;
        {
            i2p::GatewayTorrentHost stopping(gateway.calls(), i2p::TorrentHostConfig{}, i2p::Keys::generate());
            CHECK(stopping.open() != 0);
            stopping.stop();
            CHECK_THROWS(stopping.open());
            stopping.reopenLater([&reopened](std::uint32_t) { reopened = true; });
        }
        CHECK(!reopened && gateway.asked(FrameType::eTorrentsOpen) == opened + 1);
    }
    std::printf("TestGatewayTorrentHost: a stopped host is not opened again\n");

    {
        struct Reads {
            std::mutex mutex;
            std::condition_variable moved;
            bool held = true;
            std::size_t started = 0;
            std::size_t ofFirstPiece = 0;
        };
        const auto reads = std::make_shared<Reads>();
        const auto slowStore = std::make_shared<i2p::TorrentStore>();
        Bytes half = sealed;
        half[kPieceBytes] ^= 0x01;
        slowStore->read = [reads, half](const std::uint64_t offset, const ByteBuffer out) {
            std::unique_lock<std::mutex> lock(reads->mutex);
            ++reads->started;
            reads->ofFirstPiece += offset < kPieceBytes ? 1 : 0;
            reads->moved.notify_all();
            reads->moved.wait(lock, [&]() { return !reads->held; });
            std::copy_n(half.begin() + static_cast<std::ptrdiff_t>(offset), out.size(), out.begin());
            return true;
        };
        slowStore->write = [](std::uint64_t, ByteView) { return false; };
        const auto letRead = [reads](const bool held) {
            const std::lock_guard<std::mutex> lock(reads->mutex);
            reads->held = held;
            reads->moved.notify_all();
        };
        const auto readsStarted = [reads]() {
            const std::lock_guard<std::mutex> lock(reads->mutex);
            return reads->started;
        };
        i2p::TorrentAdd slow;
        slow.torrentFile = torrent;
        slow.infoHash = hash;
        slow.store = slowStore;

        const std::size_t adds = gateway.asked(FrameType::eTorrentAdd);
        {
            i2p::GatewayTorrentHost checking(gateway.calls(), i2p::TorrentHostConfig{}, i2p::Keys::generate());
            CHECK(checking.open() != 0);
            std::future<void> added = std::async(std::launch::async, [&]() { checking.add(slow); });
            const bool atOnce = added.wait_for(kAtOnce) == std::future_status::ready;
            if (!atOnce) {
                letRead(false);
            }
            CHECK(atOnce);
            CHECK(testutil::waitFor([&]() { return readsStarted() > 0; }));
            checking.stop();
            letRead(false);
        }
        CHECK(readsStarted() == 1);
        CHECK(gateway.asked(FrameType::eTorrentAdd) == adds);
        std::printf("TestGatewayTorrentHost: parts are hashed apart from the caller, and a stop ends it\n");

        i2p::GatewayTorrentHost again(gateway.calls(), i2p::TorrentHostConfig{}, i2p::Keys::generate());
        CHECK(again.open() != 0);
        again.add(slow);
        CHECK(fromBase64(gateway.addAfter(adds).at("have").get<std::string>()) == Bytes{kFirstPieceBit | kThirdPieceBit});
        const auto firstPieceReads = [reads]() {
            const std::lock_guard<std::mutex> lock(reads->mutex);
            return reads->ofFirstPiece;
        };
        const std::size_t before = firstPieceReads();
        again.reopenLater([](std::uint32_t) {});
        CHECK(fromBase64(gateway.addAfter(adds + 1).at("have").get<std::string>())
            == Bytes{kFirstPieceBit | kThirdPieceBit});
        CHECK(firstPieceReads() == before);
    }
    std::printf("TestGatewayTorrentHost: a new session of the gateway hashes only what was not yet checked\n");

    {
        const std::filesystem::path dataDir = root / "removed-last";
        {
            i2p::GatewayTorrentHost removing(gateway.calls(), i2p::TorrentHostConfig{}, i2p::Keys::generate());
            CHECK(removing.open() != 0);
            i2p::TorrentAdd single;
            single.torrentFile = torrent;
            single.infoHash = hash;
            single.dataDir = dataDir;
            removing.add(single);
            CHECK(std::filesystem::exists(dataDir / "sealed.part"));
            removing.remove(hash, true);
            removing.stop();
        }
        CHECK(!std::filesystem::exists(dataDir / "sealed.part"));
    }
    std::printf("TestGatewayTorrentHost: a stop still removes the data asked to be removed\n");

    std::printf("TestGatewayTorrentHost passed\n");
    return 0;
} catch (const std::exception& e) {
    std::fprintf(stderr, "TestGatewayTorrentHost threw: %s\n", e.what());
    return 1;
}
