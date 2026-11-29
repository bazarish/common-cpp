// Bazarish project (c) 2026
#pragma once

#include "bazarish/I2pTorrents.hpp"

#include <memory>

namespace i2p::client {
class ClientDestination;
}

namespace bazarish::i2p {

std::shared_ptr<TorrentHost> makeEmbeddedTorrentHost(
    std::shared_ptr<::i2p::client::ClientDestination> dest, const TorrentHostConfig& config);

}  // namespace bazarish::i2p
