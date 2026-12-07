// Bazarish project (c) 2026
#pragma once

#include "bazarish/I2p.hpp"
#include "bazarish/I2pTorrents.hpp"

#include <cstddef>
#include <deque>
#include <mutex>
#include <string>

namespace bazarish::i2p {

// On the public trackers and the DHT: the host a transfer between two clients opens.
TorrentHostConfig publicTorrentShape(std::string label);

// Torrent hosts opened ahead, so the one handed out has its tunnels built or under way.
class TorrentPool {
public:
    TorrentPool(Router& router, TorrentHostConfig shape, std::size_t depth);
    ~TorrentPool();
    TorrentPool(const TorrentPool&) = delete;
    TorrentPool& operator=(const TorrentPool&) = delete;

    bool fits(const TorrentHostConfig& wanted) const;
    // The oldest host, a new one opened in its place.
    OpenedTorrents take();
    std::size_t held() const;
    // Every host is closed and opened anew, on tunnels built after a network change.
    void flush();
    void stop();

private:
    Router& router_;
    const TorrentHostConfig shape_;
    const std::size_t depth_;
    mutable std::mutex mutex_;
    std::deque<OpenedTorrents> held_;
};

}  // namespace bazarish::i2p
