// Bazarish project (c) 2026
#include "bazarish/I2pTorrentPool.hpp"

#include <utility>

namespace bazarish::i2p {

TorrentHostConfig publicTorrentShape(std::string label)
{
    TorrentHostConfig config;
    config.label = std::move(label);
    config.dht = true;
    config.trackers.assign(kPublicTorrentTrackers.begin(), kPublicTorrentTrackers.end());
    return config;
}

TorrentPool::TorrentPool(Router& router, TorrentHostConfig shape, const std::size_t depth)
    : router_(router)
    , shape_(std::move(shape))
    , depth_(depth)
{
    for (std::size_t made = 0; made < depth_; ++made) {
        held_.push_back(router_.openTorrents(shape_));
    }
}

TorrentPool::~TorrentPool()
{
    stop();
}

bool TorrentPool::fits(const TorrentHostConfig& wanted) const
{
    return depth_ > 0 && wanted.dht == shape_.dht && wanted.trackers == shape_.trackers
        && wanted.dhtState.empty() && wanted.privacy == shape_.privacy;
}

OpenedTorrents TorrentPool::take()
{
    OpenedTorrents replacement = router_.openTorrents(shape_);
    const std::lock_guard<std::mutex> lock(mutex_);
    held_.push_back(std::move(replacement));
    OpenedTorrents oldest = std::move(held_.front());
    held_.pop_front();
    return oldest;
}

std::size_t TorrentPool::held() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return held_.size();
}

void TorrentPool::flush()
{
    std::deque<OpenedTorrents> fresh;
    for (std::size_t made = 0; made < depth_; ++made) {
        fresh.push_back(router_.openTorrents(shape_));
    }
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        fresh.swap(held_);
    }
    for (const OpenedTorrents& old : fresh) {
        old.host->stop();
    }
}

void TorrentPool::stop()
{
    std::deque<OpenedTorrents> dropped;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        dropped.swap(held_);
    }
    for (const OpenedTorrents& old : dropped) {
        old.host->stop();
    }
}

}  // namespace bazarish::i2p
