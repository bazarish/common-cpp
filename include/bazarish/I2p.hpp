// Bazarish project (c) 2026
#pragma once

#include <bazarish/Bytes.hpp>
#include <bazarish/TrafficShape.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

namespace bazarish::i2p {

class GatewayRefusal : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class WrongGateway : public GatewayRefusal {
public:
    using GatewayRefusal::GatewayRefusal;
};

enum class Privacy { eMinimal, eMiddle, eMax };

std::optional<Privacy> privacyFromString(std::string_view text);

std::string_view privacyName(Privacy privacy);

struct TunnelLength {
    int hops = 0;
    int variance = 0;
};
TunnelLength tunnelLengthFor(Privacy privacy);

// Shared by every client destination so none stands out; calls excepted.
inline constexpr int kDefaultTunnelQuantity = 3;
// i2pd's DEFAULT_INBOUND_TUNNELS_QUANTITY.
inline constexpr int kServerTunnelQuantity = 5;
inline constexpr int kMaxTunnelQuantity = 16;
inline constexpr int kCallTunnelQuantity = 6;
inline constexpr std::size_t kMaxLeaseSetReaders = 100;
inline constexpr int kEciesX25519CryptoType = 4;
// I2P proposal 169: ML-KEM768 with X25519 first, plain X25519 for a router without it.
inline constexpr char kLeaseSetEncTypes[] = "6,4";

enum class Role { eClient, eServer };

class Keys {
public:
    static Keys generate();
    static Keys fromBlob(const Bytes& blob);
    static Keys fromSeeds(const Bytes& signingSeed, const Bytes& cryptoSeed);

    Keys(const Keys&);
    Keys(Keys&&) noexcept;
    Keys& operator=(const Keys&);
    Keys& operator=(Keys&&) noexcept;
    ~Keys();

    Bytes blob() const;
    std::string privateBase64() const;
    std::string publicBase64() const;
    bool isOffline() const;
    std::int64_t transientExpires() const;
    bool b33OfflineKeysCover(std::int64_t fromUnix, std::int64_t untilUnix) const;
    bool signsAsIdentity() const;

    Keys issueTransient(int days) const;

private:
    Keys();
    struct Impl;
    std::unique_ptr<Impl> impl_;
    friend class Router;
    friend class Endpoint;
};

// Down this long before the delegation expires, while its keys still sign.
inline constexpr std::int64_t kDelegationLapseLeadSeconds = 60;

bool delegationLapsed(std::int64_t expiresUnix, std::int64_t now);

void requireUsableDelegation(const Keys& keys, std::int64_t now);

void requireDelegationEnds(const Keys& keys, std::int64_t declaredExpires);

std::string routingHost(const std::string& publicBase64, bool blinded = true);

std::string routerVersion();

std::vector<Bytes> sampleRouterInfos(std::size_t count);

Bytes packReseedSu3(const std::vector<Bytes>& routers, const std::string& signerId);

class Stream {
public:
    ~Stream();
    Stream(const Stream&) = delete;
    Stream& operator=(const Stream&) = delete;

    void setReadTimeout(std::chrono::seconds timeout);
    std::size_t readSome(ByteBuffer buffer);
    void readExact(ByteBuffer buffer);
    // Returns once the stream has taken every byte into its flow control; throws if it never will.
    void writeAll(ByteView data);
    std::size_t pendingBytes() const;
    void close();
    // The far end has answered on this stream.
    bool answered() const;
    // Runs once the far end answers, at once if it has; on whichever thread learns it.
    void whenAnswered(std::function<void()> handler);

private:
    Stream();
    struct Impl;
    std::unique_ptr<Impl> impl_;
    friend class Endpoint;
};

enum class Traffic { eStream, eRaw };

struct EndpointConfig {
    std::optional<Keys> keys;
    Privacy privacy = Privacy::eMax;
    int tunnelQuantity = kDefaultTunnelQuantity;
    bool published = true;
    std::string label = {};
    std::string accountLabel = {};
    Traffic traffic = Traffic::eStream;
    bool realtime = false;
    bool bulk = false;
    // Empty when an unpublished stream destination dials several hosts.
    std::string target = {};
    // Raw X25519 public keys; empty leaves the lease set readable by anyone.
    std::vector<Bytes> leaseSetReaders = {};
    // Raw X25519 private key.
    Bytes leaseSetReaderKey = {};
    // False publishes a plain lease set, reached at the destination's own b32.
    bool blinded = true;
};

namespace backend {
class StateSignal;
}

class Endpoint {
public:
    ~Endpoint();
    Endpoint(const Endpoint&) = delete;
    Endpoint& operator=(const Endpoint&) = delete;

    bool ready() const;
    // Returns as the destination turns ready or lost, the network goes, or stop is requested.
    bool waitReady(std::chrono::seconds timeout, const std::stop_token& stop = {});
    bool lost() const;

    std::string publicBase64() const;
    std::string routingHost() const;

    void refreshOfflineSignature(const Keys& newTransient);
    void setLeaseSetReaderKey(const Bytes& rawPrivate);

    // One attempt: null when the host's lease set is not found in time.
    std::unique_ptr<Stream> connect(const std::string& host, std::chrono::seconds timeout);
    std::unique_ptr<Stream> accept(std::string& peerBase64, std::chrono::seconds timeout);

    void sendRawDatagram(const std::string& host, ByteView data);
    std::vector<std::uint8_t> receiveRawDatagram(std::chrono::milliseconds timeout);

    void stop();

private:
    Endpoint();
    struct Impl;
    std::unique_ptr<Impl> impl_;
    friend class Router;
    friend class EndpointWatch;
};

// Calls its listener, on a backend thread, whenever the endpoint's ready() or lost() may have changed.
class EndpointWatch {
public:
    EndpointWatch(const Endpoint& endpoint, std::function<void()> listener);
    ~EndpointWatch();
    EndpointWatch(const EndpointWatch&) = delete;
    EndpointWatch& operator=(const EndpointWatch&) = delete;

private:
    const std::shared_ptr<backend::StateSignal> signal_;
    const std::uint64_t id_;
};

enum class Backend { eEmbedded, eSam, eGateway };

struct ReseedState {
    std::string urls;
    std::string file;
};

inline constexpr std::string_view kReseedScheme = "https://";

inline bool isReseedUrl(const std::string_view url)
{
    return url.starts_with(kReseedScheme);
}

struct Capabilities {
    bool routerCounters = false;
    bool destinationCounters = false;
    bool netDbSample = false;
    bool proxy = false;
    bool offlineKeys = false;
    bool reseed = false;
    bool warmPool = false;
    // Endpoint::setLeaseSetReaderKey is supported.
    bool lateReaderKey = false;
    bool destinationDetail = false;
    // Router::refreshLeaseSet asks the netDb past the local cache and says what it found.
    bool leaseSetRefresh = false;
};

inline constexpr int kDefaultSamControlPort = 7656;

struct RouterConfig {
    std::filesystem::path dataDir;
    Role role = Role::eClient;
    // Outlasts the longest pause between two attempts to reach a server.
    std::chrono::seconds pauseAfter{120};
    std::vector<std::string> reseedUrls{};
    std::filesystem::path reseedFile{};
    std::string socksProxyHost{};
    int socksProxyPort = 0;
    Backend backend = Backend::eEmbedded;
    std::string samHost = "127.0.0.1";
    int samControlPort = kDefaultSamControlPort;
    std::string gatewayHost;
    int gatewayPort = 0;
    std::string gatewayPath;
    std::string gatewayFingerprint;
    std::string gatewayPin;
    bool gatewayTls = true;
    // Unset reads as browsing does (shape::readPause()).
    std::optional<shape::Pareto> gatewayReadPause;
};

struct GatewayTarget {
    std::string host;
    int port = 0;
    std::string path;
    std::string fingerprint;
    std::string pin;
    bool tls = true;
};

struct ProxyState {
    std::string ntcp2;
    std::string ssu2;
    std::string reseed;
    bool ssu2Enabled = true;
};

struct LocalDestination {
    std::string label;
    std::string accountLabel;
    std::string host;
    bool published = false;
    bool ready = false;
    bool closing = false;
    int inboundTunnels = 0;
    int outboundTunnels = 0;
    int remoteLeaseSets = 0;
    bool localRoute = false;
};

enum class TunnelState { eBuilding, eEstablished, eExpiring, eFailed };

struct TunnelDetail {
    bool inbound = false;
    // Short router hashes, in the order the traffic passes them.
    std::vector<std::string> hops;
    TunnelState state = TunnelState::eBuilding;
    std::optional<int> latencyMs;
    std::uint64_t bytes = 0;
};

struct RemoteLeaseSet {
    std::string host;
    std::chrono::seconds expiresIn{0};
    int leases = 0;
};

// UTC seconds, as the lease set states them.
struct LeaseSetSeen {
    std::int64_t publishedAt = 0;
    std::int64_t expiresAt = 0;
};

struct LeaseSetRefresh {
    // What the local destination held before it asked again.
    std::optional<LeaseSetSeen> before;
    std::optional<LeaseSetSeen> after;
};

bool publishedLater(const LeaseSetSeen& candidate, const std::optional<LeaseSetSeen>& than);

// A lookup asked for by hand; a failed one carries no lease set after it.
struct AskedLookup {
    std::string localHost;
    std::string remoteHost;
    LeaseSetRefresh refresh;
};

void lookupAsked(const AskedLookup& asked);

// Calls its listener with every lookupAsked(), on the asking thread, for as long as it lives.
class AskedLookupWatch {
public:
    explicit AskedLookupWatch(std::function<void(const AskedLookup&)> listener);
    ~AskedLookupWatch();
    AskedLookupWatch(const AskedLookupWatch&) = delete;
    AskedLookupWatch& operator=(const AskedLookupWatch&) = delete;

private:
    const std::uint64_t id_;
};

struct DestinationDetail {
    LocalDestination destination;
    std::vector<TunnelDetail> tunnels;
    std::vector<RemoteLeaseSet> leaseSets;
};

struct TransportPeer {
    std::string ident;
    std::string transport;
    std::string endpoint;
    bool outbound = false;
};

// i2pd's own words: status OK, Firewalled, Unknown, Proxy, Mesh or Stan; the error is empty when none.
struct NetworkState {
    std::string status;
    bool testing = false;
    std::string error;
};

struct RouterAddress {
    std::string transport;
    std::string host;
    int port = 0;
    bool v6 = false;
    bool published = false;
};

struct ServiceSession {
    std::string id;
    std::string host;
};

struct ClientService {
    std::string name;
    std::string address;
    int port = 0;
    std::vector<ServiceSession> sessions;
};

struct RouterStatus {
    std::string ident;
    std::string caps;
    std::string version;
    std::int64_t uptimeSeconds = 0;
    std::optional<NetworkState> v4;
    std::optional<NetworkState> v6;
    bool floodfill = false;
    bool acceptsTransit = false;
    std::vector<RouterAddress> addresses;
    std::uint64_t receivedBytes = 0;
    std::uint64_t sentBytes = 0;
    std::uint64_t transitBytes = 0;
    // Bytes per second over the last 15 seconds.
    std::uint64_t receivedRate = 0;
    std::uint64_t sentRate = 0;
    std::uint64_t transitRate = 0;
    int tunnelSuccessPercent = 0;
    int knownRouters = 0;
    int floodfills = 0;
    int leaseSets = 0;
    int inboundTunnels = 0;
    int outboundTunnels = 0;
    int transitTunnels = 0;
    int ntcp2Sessions = 0;
    int ssu2Sessions = 0;
    std::vector<ClientService> services;
};

// One top-level option of the router's i2pd.conf, which is written with the role's settings when missing.
std::optional<std::string> confOption(const std::filesystem::path& dataDir, Role role, const std::string& name);
void setConfOption(const std::filesystem::path& dataDir, Role role, const std::string& name, const std::string& value);

enum class I2pLogLevel { eNone, eError, eWarn, eInfo, eDebug };

std::optional<I2pLogLevel> i2pLogLevelFromString(std::string_view text);

std::string_view i2pLogLevelName(I2pLogLevel level);

// Applies at once: libi2pd stops producing, and lines already queued are dropped.
void setI2pLogLevel(I2pLogLevel level);
I2pLogLevel i2pLogLevel();

// Grows when the link returns or the device moves network.
std::uint64_t carryReturns();
void networkChanged();
// Grows only when the device moves network.
std::uint64_t networkChanges();
// Grows when this device's own link is lost: the network goes, or the gateway's socket drops.
std::uint64_t linkLosses();
// Until the next networkChanged(): gateway calls fail at once and no stream is dialled.
void networkLost();
bool networkDown();

enum class TransportState { eUp, eNoNetwork, eGatewayUnreachable };
TransportState transportState();

// Calls its listener, on whichever thread changes transportState(), for as long as it lives.
class TransportWatch {
public:
    explicit TransportWatch(std::function<void()> listener);
    ~TransportWatch();
    TransportWatch(const TransportWatch&) = delete;
    TransportWatch& operator=(const TransportWatch&) = delete;

private:
    const std::uint64_t id_;
};

// What the user does shapes a gateway's cover traffic; the screen counts as on until told.
void windowActive(bool active);
void screenOn(bool on);
void userActed();

// Calls its listener, on whichever thread grows carryReturns(), for as long as it lives.
class CarryWatch {
public:
    explicit CarryWatch(std::function<void()> listener);
    ~CarryWatch();
    CarryWatch(const CarryWatch&) = delete;
    CarryWatch& operator=(const CarryWatch&) = delete;

private:
    const std::uint64_t id_;
};

struct TorrentHostConfig;
class TorrentHost;
struct OpenedTorrents;

class Router {
public:
    explicit Router(RouterConfig config);
    ~Router();
    Router(const Router&) = delete;
    Router& operator=(const Router&) = delete;

    void start();
    void stop();
    bool running() const;
    // True while no address of this process needs the network.
    bool paused() const;

    bool ready() const;
    // Returns as the router turns ready or stop is requested.
    bool waitReady(std::chrono::seconds timeout, const std::stop_token& stop = {});

    int knownRouters() const;
    int floodfills() const;
    int transitTunnels() const;
    int inboundTunnels() const;
    int outboundTunnels() const;
    std::vector<TransportPeer> transportPeers() const;
    std::vector<LocalDestination> localDestinations() const;
    std::optional<DestinationDetail> destinationDetail(const std::string& host) const;
    RouterStatus status() const;
    // Asks the netDb for remoteHost's lease set past what localHost holds, which stays as it is; blocks.
    LeaseSetRefresh refreshLeaseSet(const std::string& localHost, const std::string& remoteHost);

    void setSocksProxy(const std::string& host, int port);
    void setReseedUrls(const std::vector<std::string>& urls);
    ReseedState reseedState() const;
    ProxyState proxyState() const;
    // Drops the session with the current gateway: every endpoint is lost, as when it restarts.
    void repointGateway(const GatewayTarget& target);

    Backend backend() const;
    Capabilities capabilities() const;

    std::shared_ptr<Endpoint> createEndpoint(const EndpointConfig& config);
    std::shared_ptr<TorrentHost> openTorrents(const TorrentHostConfig& config, const Keys& keys);
    // Under keys the transport picks: a gateway hands out a host it opened ahead.
    OpenedTorrents openTorrents(const TorrentHostConfig& config);
    void retagTorrents(const TorrentHost& host, std::string label, std::string accountLabel);
    void retagEndpoint(const Endpoint& endpoint, std::string label, std::string accountLabel);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace bazarish::i2p
