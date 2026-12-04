// Bazarish project (c) 2026
#pragma once

#include <filesystem>
#include <vector>

namespace bazarish::i2p {

struct TorrentData {
    std::vector<std::filesystem::path> files;
    std::filesystem::path root;
    // Made for the torrent, so it goes too once empty.
    bool ownRoot = false;
};

// Each file and its part go, then the folders under root that this left empty; nothing else there is touched.
void removeTorrentData(const TorrentData& data);

}  // namespace bazarish::i2p
