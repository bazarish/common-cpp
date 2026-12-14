// Bazarish project (c) 2026
#pragma once

#include "bazarish/I2pTorrents.hpp"

#include <functional>
#include <memory>

namespace i2p::client {
class ClientDestination;
}

namespace i2p::torrents {
class TorrentsNetwork;
}

namespace bazarish::i2p {

// close runs once, after the engine has stopped, and holds engine as long as the network needs it.
std::shared_ptr<TorrentHost> makeNetworkTorrentHost(std::shared_ptr<::i2p::torrents::TorrentsNetwork> network,
    const TorrentHostConfig& config, std::function<bool()> ready,
    std::function<void(std::shared_ptr<const void> engine)> close);

// lanes runs dest and is kept alive past the router's stop; the host starts and stops dest.
std::shared_ptr<TorrentHost> makeEmbeddedTorrentHost(std::shared_ptr<::i2p::client::ClientDestination> dest,
    const TorrentHostConfig& config, std::shared_ptr<const void> lanes);

}  // namespace bazarish::i2p
