// Bazarish project (c) 2026
#pragma once

#include "bazarish/I2pTorrents.hpp"

#include <memory>

namespace i2p::client {
class ClientDestination;
}

namespace bazarish::i2p {

// lanes runs dest; the host starts dest and keeps lanes alive past the router's stop.
std::shared_ptr<TorrentHost> makeEmbeddedTorrentHost(std::shared_ptr<::i2p::client::ClientDestination> dest,
    const TorrentHostConfig& config, std::shared_ptr<const void> lanes);

}  // namespace bazarish::i2p
