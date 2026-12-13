// Bazarish project (c) 2026
#pragma once

#include "bazarish/I2pTorrents.hpp"

#include <memory>

namespace i2p::client {
class ClientDestination;
}

namespace bazarish::i2p {

// lanes runs dest and is kept alive past the router's stop; a host that owns dest starts and stops it.
std::shared_ptr<TorrentHost> makeEmbeddedTorrentHost(std::shared_ptr<::i2p::client::ClientDestination> dest,
    const TorrentHostConfig& config, std::shared_ptr<const void> lanes, bool ownsDestination);

}  // namespace bazarish::i2p
