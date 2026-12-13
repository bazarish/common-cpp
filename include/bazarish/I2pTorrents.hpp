// Bazarish project (c) 2026
#pragma once

#include "bazarish/I2p.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace bazarish::i2p {

inline constexpr std::size_t kInfoHashBytes = 20;
using TorrentHash = std::array<std::uint8_t, kInfoHashBytes>;

// i2pd keeps a torrent's data under this suffix until it is whole.
inline constexpr std::string_view kTorrentPartSuffix = ".part";

// The trackers i2pd-android offers, by b32: the embedded router keeps no address book.
inline constexpr std::array<std::string_view, 4> kPublicTorrentTrackers{
    "http://w7tpbzncbcocrqtwwm3nezhnnsw4ozadvi2hmvzdhrqzfxfum7wa.b32.i2p/a",  // opentracker.dg2.i2p
    "http://punzipidirfqspstvzpj6gb4tkuykqp6quurj6e23bgxcxhdoe7q.b32.i2p/a",  // opentracker.r4sas.i2p
    "http://by7luzwhx733fhc5ug2o75dcaunblq2ztlshzd7qvptaoa73nqua.b32.i2p/a",  // opentracker.skank.i2p
    "http://2rv2kch37xsn2fqdz6huyevq76njop4inumscnspklh3ufo7mkwa.b32.i2p/a",  // tracker.insulaocculta.i2p
};

// Transforms bytes at a torrent offset in place, the same call both ways.
using TorrentCipherFn = std::function<void(std::uint64_t offset, ByteBuffer data)>;

// A torrent's bytes kept away from this host, read and written at a torrent offset; false when they cannot be.
struct TorrentStore {
    std::function<bool(std::uint64_t offset, ByteBuffer data)> read;
    std::function<bool(std::uint64_t offset, ByteView data)> write;
};

struct TorrentHostConfig {
    std::string label;
    std::string accountLabel;
    // Announce URLs; a tracker is named by its b32 address.
    std::vector<std::string> trackers;
    bool dht = false;
    Bytes dhtState;
    Privacy privacy = Privacy::eMiddle;
};

struct TorrentAdd {
    // The .torrent, or empty: then the info is fetched from peers by infoHash and refused if its files are there.
    Bytes torrentFile;
    TorrentHash infoHash{};
    // Shown until the info comes, for a torrent added by its hash.
    std::string name;
    std::filesystem::path dataPath;
    // With no dataPath: the data goes into this folder under the torrent's name.
    std::filesystem::path dataDir;
    // Set for a single-file torrent kept as these files under dataPath, one after another; the rest is padding.
    std::vector<std::pair<std::filesystem::path, std::uint64_t>> layout;
    TorrentCipherFn cipher;
    // Set, the bytes are only there: no path, layout or cipher applies.
    std::shared_ptr<const TorrentStore> store;
    // With a store: it has every byte.
    bool whole = false;
    // The pieces it already holds, as a BitTorrent bitfield.
    Bytes have;
    std::vector<std::string> peers;
    bool sequential = false;
};

// A torrent DHT node: a b32 and the port its DHT answers at.
struct DhtNode {
    std::string host;
    std::uint16_t port = 0;
};

enum class TorrentPhase { eFetchingInfo, eChecking, eDownloading, eSeeding, eStopped, eFailed };

struct TorrentDataFile {
    std::filesystem::path path;
    // Kept on disk, without the padding past a laid-out torrent's last file.
    std::uint64_t length = 0;
};

struct TorrentPeer {
    std::string host;
    std::uint32_t pieces = 0;
    // 0 before its bitfield comes.
    std::uint32_t of = 0;

    bool whole() const { return of > 0 && pieces == of; }
    friend bool operator==(const TorrentPeer&, const TorrentPeer&) = default;
};

struct TorrentState {
    TorrentHash infoHash{};
    std::string name;
    std::uint64_t length = 0;
    std::uint64_t left = 0;
    std::uint64_t prefix = 0;
    std::uint64_t uploaded = 0;
    std::uint64_t downloaded = 0;
    std::uint64_t downloadRate = 0;
    std::uint64_t uploadRate = 0;
    int connections = 0;
    std::vector<TorrentPeer> peers;
    // The most any tracker counted, this host among them once it announced.
    int swarmSeeders = 0;
    int swarmLeechers = 0;
    // The data's own file, or the folder its files are in.
    std::filesystem::path root;
    bool folder = false;
    std::vector<TorrentDataFile> files;
    Bytes have;
    TorrentPhase phase = TorrentPhase::eStopped;
    std::string error;
};

class TorrentHost {
public:
    virtual ~TorrentHost() = default;

    virtual std::string host() const = 0;
    virtual bool ready() const = 0;
    virtual void add(const TorrentAdd& torrent) = 0;
    virtual void connect(const TorrentHash& infoHash, const std::vector<std::string>& peers) = 0;
    // Asks node for the torrent's peers and announces this host there.
    virtual void findPeers(const TorrentHash& infoHash, const DhtNode& node) = 0;
    // This host's own DHT node; nothing without a DHT.
    virtual std::optional<DhtNode> dhtNode() const = 0;
    virtual Bytes dhtState() const = 0;
    // This host's DHT tells anyone asking that peer holds the torrent.
    virtual void addDhtPeer(const TorrentHash& infoHash, const std::string& peer) = 0;
    virtual void pingDhtNode(const DhtNode& node) = 0;
    // found runs on a router thread, once per batch of b32 hosts.
    virtual void announceAndFind(const TorrentHash& infoHash, std::function<void(std::vector<std::string>)> found) = 0;
    virtual std::vector<TorrentState> states() const = 0;
    // Empty until the torrent's info is in.
    virtual Bytes torrentFile(const TorrentHash& infoHash) const = 0;
    // A torrent this host does not hold is already removed; deleteData takes only the torrent's own files.
    virtual void remove(const TorrentHash& infoHash, bool deleteData) = 0;
    virtual void stop() = 0;
};

struct OpenedTorrents {
    Keys keys;
    std::shared_ptr<TorrentHost> host;
};

std::string torrentHashText(const TorrentHash& infoHash);
TorrentHash torrentHashFromText(const std::string& text);

struct TorrentMagnet {
    TorrentHash infoHash{};
    std::string name;
    std::vector<std::string> trackers;
    // BEP 9 x.pe: peers that hold it, b32 here.
    std::vector<std::string> peers;
};

TorrentMagnet parseTorrentMagnet(std::string_view magnet);
std::string torrentMagnet(const TorrentMagnet& magnet);

struct TorrentMeta {
    TorrentHash infoHash{};
    std::string name;
    std::uint64_t length = 0;
};

TorrentMeta readTorrentFile(const Bytes& torrentFile);

// A torrent's pieces moved from one store to another, each checked against its hash on the way.
class TorrentPieceCopy {
public:
    TorrentPieceCopy(const Bytes& torrentFile, TorrentStore from, TorrentStore to);
    ~TorrentPieceCopy();
    TorrentPieceCopy(const TorrentPieceCopy&) = delete;
    TorrentPieceCopy& operator=(const TorrentPieceCopy&) = delete;

    TorrentMeta meta() const;
    std::size_t pieces() const;
    std::uint64_t pieceBytes(std::size_t index) const;
    // False when the piece could not be read or written, or did not match its hash.
    bool copy(std::size_t index);

private:
    struct Parsed;
    std::unique_ptr<Parsed> parsed_;
};

}  // namespace bazarish::i2p
