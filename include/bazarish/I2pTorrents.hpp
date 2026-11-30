// Bazarish project (c) 2026
#pragma once

#include "bazarish/I2p.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace bazarish::i2p {

inline constexpr std::size_t kInfoHashBytes = 20;
using TorrentHash = std::array<std::uint8_t, kInfoHashBytes>;

// Transforms bytes at a file offset in place, the same call both ways.
using TorrentCipherFn = std::function<void(std::uint64_t offset, std::uint8_t* data, std::size_t size)>;

struct TorrentHostConfig {
    std::string label;
    std::string accountLabel;
    // i2pd's own files for these torrents; nothing else lives there.
    std::filesystem::path stateDir;
    // Announce URLs; a tracker is named by its b32 address.
    std::vector<std::string> trackers;
    bool dht = false;
    Privacy privacy = Privacy::eMiddle;
};

struct TorrentAdd {
    // The .torrent, or empty: then the info is fetched from peers by infoHash.
    Bytes torrentFile;
    TorrentHash infoHash{};
    // Shown until the info comes, for a torrent added by its hash.
    std::string name;
    std::filesystem::path dataPath;
    // With no dataPath: the data goes into this folder under the torrent's name.
    std::filesystem::path dataDir;
    // Bytes kept at dataPath when the torrent is padded past them; 0 keeps the whole torrent.
    std::uint64_t dataLength = 0;
    TorrentCipherFn cipher;
    std::vector<std::string> peers;
};

enum class TorrentPhase { eFetchingInfo, eChecking, eDownloading, eSeeding, eStopped, eFailed };

struct TorrentState {
    TorrentHash infoHash{};
    std::string name;
    std::uint64_t length = 0;
    std::uint64_t left = 0;
    std::uint64_t uploaded = 0;
    std::uint64_t downloaded = 0;
    std::uint64_t downloadRate = 0;
    std::uint64_t uploadRate = 0;
    int connections = 0;
    std::vector<std::filesystem::path> files;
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
    virtual std::vector<TorrentState> states() const = 0;
    virtual void stop() = 0;
};

std::string torrentHashText(const TorrentHash& infoHash);
TorrentHash torrentHashFromText(const std::string& text);

struct TorrentMagnet {
    TorrentHash infoHash{};
    std::string name;
    std::vector<std::string> trackers;
};

TorrentMagnet parseTorrentMagnet(std::string_view magnet);

struct TorrentMeta {
    TorrentHash infoHash{};
    std::string name;
    std::uint64_t length = 0;
};

TorrentMeta readTorrentFile(const Bytes& torrentFile);

}  // namespace bazarish::i2p
