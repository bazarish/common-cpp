// Bazarish project (c) 2026
#pragma once

#include "GatewayAddress.hpp"

#include <bazarish/I2p.hpp>
#include <bazarish/I2pTorrents.hpp>

#include <bazarish/Bytes.hpp>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace bazarish::client {

class ProxyUnreachable : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

inline constexpr std::chrono::seconds kProxyRecheck{30};

bazarish::i2p::Router& sharedI2pRouter(const std::filesystem::path& dataDir);
bool i2pProxyUnreachable();

inline constexpr int kOwnTunnelsSeconds = 180;
inline constexpr int kDialSeconds = 90;

std::optional<std::reference_wrapper<bazarish::i2p::Router>> sharedI2pRouterIfRunning();
// Throws while the shared router is not running or still builds its tunnels.
bazarish::i2p::Router& readySharedI2pRouter();

std::shared_ptr<bazarish::i2p::Endpoint> acquireWarmDest(bazarish::i2p::Privacy privacy);
// Published; it gets its reader key when taken.
std::shared_ptr<bazarish::i2p::Endpoint> acquireWarmWatcher(bazarish::i2p::Privacy privacy);
// Under keys never used before: a warm host when one fits the config.
bazarish::i2p::OpenedTorrents openFreshTorrents(
    bazarish::i2p::Router& router, const bazarish::i2p::TorrentHostConfig& config);

// Keyed by the account's fingerprint; the account label is only a tag its destinations carry.
std::shared_ptr<bazarish::i2p::Endpoint> facadeLinkFor(const std::string& account,
    const std::string& accountLabel, bazarish::i2p::Privacy privacy, const std::string& facadeHost);

void stopFacadeLinkFor(const std::string& account);

void setReseedUrls(std::vector<std::string> urls);
std::vector<std::string> reseedUrls();
// A local su3 archive in place of the reseed servers: i2pd tries it once and never waits.
void setReseedFile(std::filesystem::path file);

inline constexpr std::size_t kMinKnownRouters = 10;

enum class I2pBootstrap {
    eKnown,
    eReseeded,
    eBuiltIn,
    eEmpty,
};

I2pBootstrap bootstrapI2pRouter(const std::filesystem::path& dataDir);
// The built-in router is off, or on and still without a network database.
bool builtInRouterStarting();
std::size_t knownRouterCount(const std::filesystem::path& dataDir);

// In the order a first connection passes them.
enum class ConnectMilestone {
    eGatewayConnecting,
    eRouterStarting,
    eBuiltInReseeds,
    eTunnelsBuilding,
    eTunnelsStillBuilding,
    eServerLookup,
    eServerReached,
    eRegistering,
    eRegisteringDevice,
    eCheckingAddress,
    ePublishingDestination,
    eDelegating,
    ePublishingCard,
    eSyncingDevices,
};
int connectPercent(ConnectMilestone milestone);

using ConnectProgressFn = std::function<void(ConnectMilestone milestone)>;
// Keyed by the account's fingerprint.
void setConnectProgressSink(const std::string& account, ConnectProgressFn sink);
void reportConnectProgress(const std::string& account, ConnectMilestone milestone);
void reportConnectProgressToAll(ConnectMilestone milestone);

void setSamTransport(std::string host, int port);

// What the router writes into an i2pd.conf it does not find yet.
void setRouterRole(bazarish::i2p::Role role);

void setGatewayTransport(const GatewayAddress& address);
void clearGatewayTransport();
bool usingGatewayTransport();
bool usingSamTransport();
// No router starts until another choice is made.
void refuseI2pTransport(std::string reason);

// False, and nothing set, once this process's first router exists. Never waits for one being made.
bool applyI2pTransport(const std::function<void()>& set);
// For good: the process has to start again.
void retireI2pRouter();
// False when a router that does not go through a gateway already runs.
bool repointGatewayTransport(const GatewayAddress& address);

void setI2pSocksProxy(std::string host, int port);

void setTunnelPrivacy(bazarish::i2p::Privacy privacy);
bazarish::i2p::Privacy tunnelPrivacy();

void flushWarmDests();

void setWarmDestsWanted(bool wanted);
void setWarmPoolBoosted(bool boosted);

void setPresenceWanted(std::uint64_t presenceId, bool wanted);

}  // namespace bazarish::client
