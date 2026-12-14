// Bazarish project (c) 2026
#pragma once

#include "bazarish/Bytes.hpp"
#include "bazarish/I2p.hpp"
#include "bazarish/I2pTorrents.hpp"

#include <nlohmann/json.hpp>

#include <chrono>
#include <cstddef>
#include <atomic>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

namespace bazarish::gateway {

inline constexpr int kProtocolVersion = 1;

inline constexpr std::chrono::seconds kSessionTtl{300};
inline constexpr std::size_t kSessionCookieBytes = 32;
inline constexpr std::size_t kMaxFrameBytes = 16384;
inline constexpr std::size_t kStreamWindowBytes = 256 * 1024;
inline constexpr std::chrono::seconds kDialRetryDelay{2};
inline constexpr std::size_t kInboundQueue = 8;
inline constexpr std::size_t kDatagramQueue = 64;
// Idle waits are drawn in here; the background ones stay under the five minutes a carrier's
// NAT keeps a silent TCP flow.
inline constexpr std::chrono::seconds kForegroundKeepaliveMin{30};
inline constexpr std::chrono::seconds kForegroundKeepaliveMax{70};
inline constexpr std::chrono::seconds kBackgroundKeepaliveMin{120};
inline constexpr std::chrono::seconds kBackgroundKeepaliveMax{240};
inline constexpr std::chrono::seconds kPongTimeout{15};
// Under the client's wait for a delivery's answer, so a lost link ends the socket first.
inline constexpr std::chrono::seconds kUnacknowledgedLimit{20};
// Room for a ping drawn at the longest to reach the gateway.
inline constexpr std::chrono::seconds kSilenceMargin{10};
inline constexpr std::chrono::seconds kSilenceLimit
    = kBackgroundKeepaliveMax + kPongTimeout + kSilenceMargin;
inline constexpr std::chrono::milliseconds kStatusPeriod{250};
inline constexpr std::size_t kMaxSocketsPerSession = 16;
inline constexpr std::chrono::seconds kMaxDialDeadline{90};
inline constexpr std::size_t kMaxDialsPerSession = 64;
inline constexpr std::size_t kMaxEndpointsPerSession = 256;
inline constexpr std::size_t kMaxStreamsPerSession = 1024;
inline constexpr std::size_t kMaxTorrentHostsPerSession = 64;
inline constexpr std::size_t kMaxTorrentsPerSession = 256;
inline constexpr std::size_t kMaxTorrentPeers = 64;
inline constexpr std::size_t kMaxTorrentTrackers = 32;

// A decoy asked with this query is answered as a resource; without it, as a page.
inline constexpr std::string_view kDecoyResourceKey = "fast";
inline constexpr std::string_view kDecoyResourceValue = "true";

enum class FrameType : std::uint8_t {
    eHello = 0x01,
    eReady = 0x02,
    eOk = 0x03,
    eError = 0x04,
    eResume = 0x05,
    eAttach = 0x06,
    eTickets = 0x07,
    ePart = 0x08,
    eEndpointCreate = 0x10,
    eEndpointStop = 0x11,
    eEndpointStatus = 0x12,
    eEndpointLost = 0x13,
    eEndpointRenew = 0x14,
    eEndpointDelegate = 0x15,
    eLeaseSetRefresh = 0x16,
    eStreamOpen = 0x20,
    eStreamOpened = 0x21,
    eStreamInbound = 0x22,
    eStreamData = 0x23,
    eStreamCredit = 0x24,
    eStreamClose = 0x25,
    eStreamReset = 0x26,
    eStreamAnswered = 0x27,
    eRawSend = 0x30,
    eRawRecv = 0x31,
    eTorrentsOpen = 0x40,
    eTorrentsStop = 0x41,
    eTorrentAdd = 0x42,
    eTorrentConnect = 0x43,
    eTorrentFindPeers = 0x44,
    eTorrentDhtPeer = 0x45,
    eTorrentRemove = 0x46,
    eTorrentStates = 0x47,
    eStorageRead = 0x48,
    eStorageData = 0x49,
    eStorageWrite = 0x4A,
    eStorageDone = 0x4B,
};

std::string_view frameTypeName(FrameType type);
std::optional<FrameType> frameTypeFromByte(std::uint8_t value);

enum class Fault {
    eVersion,
    eBadFrame,
    eUnknownId,
    eNoEndpoint,
    eUnsupported,
    eRefused,
    eUnreachable,
    eTimeout,
    eClosed,
    eWrongLane,
    eInternal,
};

std::string_view faultName(Fault fault);

class ProtocolError : public std::runtime_error {
public:
    ProtocolError(Fault fault, const std::string& message);
    Fault fault() const { return fault_; }

private:
    Fault fault_;
};

inline constexpr std::size_t kFrameHeaderBytes = 5;
inline constexpr std::size_t kMaxBodyBytes = kMaxFrameBytes - kFrameHeaderBytes;

struct Frame {
    FrameType type{};
    std::uint32_t ref = 0;
    Bytes body;
};

Bytes encode(FrameType type, std::uint32_t ref, ByteView body = {});
Bytes encodeJson(FrameType type, std::uint32_t ref, const nlohmann::json& body);
// A document over the cap goes as part frames under its ref; its own frame, last, carries the rest.
std::vector<Bytes> encodeJsonParts(FrameType type, std::uint32_t ref, const nlohmann::json& body);
Frame decode(ByteView data);
nlohmann::json bodyJson(const Frame& frame);

inline constexpr std::size_t kMaxJoinedBytes = 4 * 1024 * 1024;

class FrameJoin {
public:
    // Nothing for a part; a frame with the parts sent before it under its ref.
    std::optional<Frame> take(Frame frame);
    // Parts held from a connection that is gone never get their last frame.
    void clear();

private:
    std::mutex mutex_;
    std::map<std::uint32_t, Bytes> parts_;
    std::size_t held_ = 0;
};

// A lease-set-refresh is answered ok with what the gateway's destination held and found.
nlohmann::json leaseSetRefreshJson(const i2p::LeaseSetRefresh& refresh);
i2p::LeaseSetRefresh leaseSetRefreshFromJson(const nlohmann::json& body);

Bytes encodeCredit(std::uint32_t stream, std::uint64_t total);
std::uint64_t decodeCredit(const Frame& frame);

inline constexpr std::size_t kHostLengthBytes = 2;
Bytes encodeRawSend(std::uint32_t endpoint, const std::string& host, ByteView data);
std::size_t rawPayloadRoom(const std::string& host);
struct RawSend {
    std::string host;
    Bytes payload;
};
RawSend decodeRawSend(const Frame& frame);

inline constexpr std::chrono::seconds kTorrentStatesPeriod{2};
// A storage read or write the client has not answered by then fails the piece it was for.
inline constexpr std::chrono::seconds kStorageDeadline{30};
inline constexpr std::size_t kHostIdBytes = 4;
inline constexpr std::size_t kTorrentOffsetBytes = 8;
inline constexpr std::size_t kStorageWriteHeaderBytes = kHostIdBytes + i2p::kInfoHashBytes + kTorrentOffsetBytes;
inline constexpr char kStorageFaultMissing[] = "missing";
inline constexpr char kStorageFaultUnwritable[] = "unwritable";
// Bytes one storage read asks for, or one storage write carries.
inline constexpr std::size_t kStorageChunkBytes = kMaxBodyBytes - kStorageWriteHeaderBytes;

struct StorageWrite {
    std::uint32_t host = 0;
    i2p::TorrentHash infoHash{};
    std::uint64_t offset = 0;
    Bytes data;
};
Bytes encodeStorageWrite(std::uint32_t ref, const StorageWrite& write);
StorageWrite decodeStorageWrite(const Frame& frame);

// What the gateway tells of a torrent; its files and their paths are the client's own.
nlohmann::json torrentStateJson(const i2p::TorrentState& state);
i2p::TorrentState torrentStateFromJson(const nlohmann::json& json);

class Ids {
public:
    explicit Ids(bool odd);
    std::uint32_t next();

private:
    std::atomic<std::uint32_t> next_;
};

}  // namespace bazarish::gateway
