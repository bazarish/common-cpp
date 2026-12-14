// Bazarish project (c) 2026
#include "bazarish/GatewayProtocol.hpp"
#include "bazarish/JsonRead.hpp"
#include "bazarish/PlainText.hpp"

#include <algorithm>
#include <array>
#include <limits>

namespace bazarish::gateway {

namespace {

constexpr std::uint32_t kIdStep = 2;
constexpr std::size_t kCreditBytes = 8;

bool carriesJson(const FrameType type)
{
    switch (type) {
        case FrameType::eStreamData:
        case FrameType::eStreamCredit:
        case FrameType::eStreamClose:
        case FrameType::eRawSend:
        case FrameType::eRawRecv:
        case FrameType::eStorageData:
        case FrameType::eStorageWrite:
        case FrameType::ePart:
            return false;
        default:
            return true;
    }
}

}  // namespace

ProtocolError::ProtocolError(const Fault fault, const std::string& message)
    : std::runtime_error(message)
    , fault_(fault)
{
}

std::string_view frameTypeName(const FrameType type)
{
    switch (type) {
        case FrameType::eHello: return "hello";
        case FrameType::eReady: return "ready";
        case FrameType::eOk: return "ok";
        case FrameType::eError: return "error";
        case FrameType::eResume: return "resume";
        case FrameType::eAttach: return "attach";
        case FrameType::eTickets: return "tickets";
        case FrameType::ePart: return "part";
        case FrameType::eEndpointCreate: return "endpoint-create";
        case FrameType::eEndpointStop: return "endpoint-stop";
        case FrameType::eEndpointStatus: return "endpoint-status";
        case FrameType::eEndpointLost: return "endpoint-lost";
        case FrameType::eEndpointRenew: return "endpoint-renew";
        case FrameType::eEndpointDelegate: return "endpoint-delegate";
        case FrameType::eLeaseSetRefresh: return "lease-set-refresh";
        case FrameType::eStreamOpen: return "stream-open";
        case FrameType::eStreamOpened: return "stream-opened";
        case FrameType::eStreamInbound: return "stream-inbound";
        case FrameType::eStreamData: return "stream-data";
        case FrameType::eStreamCredit: return "stream-credit";
        case FrameType::eStreamClose: return "stream-close";
        case FrameType::eStreamReset: return "stream-reset";
        case FrameType::eStreamAnswered: return "stream-answered";
        case FrameType::eRawSend: return "raw-send";
        case FrameType::eRawRecv: return "raw-recv";
        case FrameType::eTorrentsOpen: return "torrents-open";
        case FrameType::eTorrentsStop: return "torrents-stop";
        case FrameType::eTorrentAdd: return "torrent-add";
        case FrameType::eTorrentConnect: return "torrent-connect";
        case FrameType::eTorrentFindPeers: return "torrent-find-peers";
        case FrameType::eTorrentDhtPeer: return "torrent-dht-peer";
        case FrameType::eTorrentRemove: return "torrent-remove";
        case FrameType::eTorrentStates: return "torrent-states";
        case FrameType::eStorageRead: return "storage-read";
        case FrameType::eStorageData: return "storage-data";
        case FrameType::eStorageWrite: return "storage-write";
        case FrameType::eStorageDone: return "storage-done";
    }
    return "unknown";
}

std::optional<FrameType> frameTypeFromByte(const std::uint8_t value)
{
    switch (static_cast<FrameType>(value)) {
        case FrameType::eHello:
        case FrameType::eReady:
        case FrameType::eOk:
        case FrameType::eError:
        case FrameType::eResume:
        case FrameType::eAttach:
        case FrameType::eTickets:
        case FrameType::ePart:
        case FrameType::eEndpointCreate:
        case FrameType::eEndpointStop:
        case FrameType::eEndpointStatus:
        case FrameType::eEndpointLost:
        case FrameType::eEndpointRenew:
        case FrameType::eEndpointDelegate:
        case FrameType::eLeaseSetRefresh:
        case FrameType::eStreamOpen:
        case FrameType::eStreamOpened:
        case FrameType::eStreamInbound:
        case FrameType::eStreamData:
        case FrameType::eStreamCredit:
        case FrameType::eStreamClose:
        case FrameType::eStreamReset:
        case FrameType::eStreamAnswered:
        case FrameType::eRawSend:
        case FrameType::eRawRecv:
        case FrameType::eTorrentsOpen:
        case FrameType::eTorrentsStop:
        case FrameType::eTorrentAdd:
        case FrameType::eTorrentConnect:
        case FrameType::eTorrentFindPeers:
        case FrameType::eTorrentDhtPeer:
        case FrameType::eTorrentRemove:
        case FrameType::eTorrentStates:
        case FrameType::eStorageRead:
        case FrameType::eStorageData:
        case FrameType::eStorageWrite:
        case FrameType::eStorageDone:
            return static_cast<FrameType>(value);
    }
    return std::nullopt;
}

namespace {

constexpr char kBeforeField[] = "before";
constexpr char kAfterField[] = "after";
constexpr char kPublishedField[] = "published";
constexpr char kExpiresField[] = "expires";

nlohmann::json seenJson(const std::optional<i2p::LeaseSetSeen>& seen)
{
    if (!seen.has_value()) {
        return nullptr;
    }
    return {{kPublishedField, seen->publishedAt}, {kExpiresField, seen->expiresAt}};
}

std::optional<i2p::LeaseSetSeen> seenFrom(const nlohmann::json& body, const char* field)
{
    const auto found = body.find(field);
    if (found == body.end() || found->is_null()) {
        return std::nullopt;
    }
    i2p::LeaseSetSeen seen;
    seen.publishedAt = found->at(kPublishedField).get<std::int64_t>();
    seen.expiresAt = found->at(kExpiresField).get<std::int64_t>();
    return seen;
}

}  // namespace

nlohmann::json leaseSetRefreshJson(const i2p::LeaseSetRefresh& refresh)
{
    return {{kBeforeField, seenJson(refresh.before)}, {kAfterField, seenJson(refresh.after)}};
}

i2p::LeaseSetRefresh leaseSetRefreshFromJson(const nlohmann::json& body)
{
    i2p::LeaseSetRefresh refresh;
    refresh.before = seenFrom(body, kBeforeField);
    refresh.after = seenFrom(body, kAfterField);
    return refresh;
}

std::string_view faultName(const Fault fault)
{
    switch (fault) {
        case Fault::eVersion: return "version";
        case Fault::eBadFrame: return "bad-frame";
        case Fault::eUnknownId: return "unknown-id";
        case Fault::eNoEndpoint: return "no-endpoint";
        case Fault::eUnsupported: return "unsupported";
        case Fault::eRefused: return "refused";
        case Fault::eUnreachable: return "unreachable";
        case Fault::eTimeout: return "timeout";
        case Fault::eClosed: return "closed";
        case Fault::eWrongLane: return "wrong-lane";
        case Fault::eInternal: return "internal";
    }
    return "internal";
}

Bytes encode(const FrameType type, const std::uint32_t ref, const ByteView body)
{
    if (body.size() > kMaxBodyBytes) {
        throw ProtocolError(Fault::eBadFrame, "frame body over the cap");
    }
    Bytes out;
    out.reserve(kFrameHeaderBytes + body.size());
    out.push_back(static_cast<unsigned char>(type));
    appendBigEndian(out, ref, sizeof(std::uint32_t));
    if (!body.empty()) {
        out.insert(out.end(), body.begin(), body.end());
    }
    return out;
}

Bytes encodeJson(const FrameType type, const std::uint32_t ref, const nlohmann::json& body)
{
    const std::string text = body.dump();
    return encode(type, ref, viewOf(text));
}

std::vector<Bytes> encodeJsonParts(const FrameType type, const std::uint32_t ref, const nlohmann::json& body)
{
    const std::string text = body.dump();
    const ByteView whole = viewOf(text);
    std::vector<Bytes> frames;
    std::size_t at = 0;
    for (; whole.size() - at > kMaxBodyBytes; at += kMaxBodyBytes) {
        frames.push_back(encode(FrameType::ePart, ref, whole.subspan(at, kMaxBodyBytes)));
    }
    frames.push_back(encode(type, ref, whole.subspan(at)));
    return frames;
}

std::optional<Frame> FrameJoin::take(Frame frame)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    if (frame.type == FrameType::ePart) {
        if (held_ + frame.body.size() > kMaxJoinedBytes) {
            throw ProtocolError(Fault::eBadFrame, "parts over the cap");
        }
        held_ += frame.body.size();
        Bytes& parts = parts_[frame.ref];
        parts.insert(parts.end(), frame.body.begin(), frame.body.end());
        return std::nullopt;
    }
    const auto found = parts_.find(frame.ref);
    if (found != parts_.end()) {
        if (!carriesJson(frame.type)) {
            throw ProtocolError(Fault::eBadFrame, "parts end only in a frame that carries JSON");
        }
        held_ -= found->second.size();
        found->second.insert(found->second.end(), frame.body.begin(), frame.body.end());
        frame.body = std::move(found->second);
        parts_.erase(found);
    }
    return frame;
}

void FrameJoin::clear()
{
    const std::lock_guard<std::mutex> lock(mutex_);
    parts_.clear();
    held_ = 0;
}

Frame decode(const ByteView data)
{
    if (data.size() < kFrameHeaderBytes) {
        throw ProtocolError(Fault::eBadFrame, "frame shorter than its header");
    }
    if (data.size() > kMaxFrameBytes) {
        throw ProtocolError(Fault::eBadFrame, "frame over the cap");
    }
    const std::optional<FrameType> type = frameTypeFromByte(data[0]);
    if (!type.has_value()) {
        throw ProtocolError(Fault::eBadFrame, "frame type does not exist");
    }
    Frame frame;
    frame.type = type.value();
    frame.ref = static_cast<std::uint32_t>(getBigEndian(data.subspan(1, sizeof(std::uint32_t))));
    const ByteView body = data.subspan(kFrameHeaderBytes);
    frame.body.assign(body.begin(), body.end());
    return frame;
}

nlohmann::json bodyJson(const Frame& frame)
{
    if (!carriesJson(frame.type)) {
        throw ProtocolError(Fault::eBadFrame, "this frame does not carry a document");
    }
    const nlohmann::json body
        = parseJsonOrDiscarded(frame.body);
    if (body.is_discarded() || !body.is_object()) {
        throw ProtocolError(Fault::eBadFrame, "frame body is not a document");
    }
    return body;
}

Bytes encodeCredit(const std::uint32_t stream, const std::uint64_t total)
{
    Bytes body;
    body.reserve(kCreditBytes);
    appendBigEndian(body, total, sizeof(std::uint64_t));
    return encode(FrameType::eStreamCredit, stream, body);
}

std::uint64_t decodeCredit(const Frame& frame)
{
    if (frame.type != FrameType::eStreamCredit || frame.body.size() != kCreditBytes) {
        throw ProtocolError(Fault::eBadFrame, "a credit is one count and nothing else");
    }
    return getBigEndian(frame.body);
}

Bytes encodeRawSend(const std::uint32_t endpoint, const std::string& host, const ByteView data)
{
    if (host.empty() || host.size() > std::numeric_limits<std::uint16_t>::max()) {
        throw ProtocolError(Fault::eBadFrame, "a datagram names one destination");
    }
    const std::uint16_t length = static_cast<std::uint16_t>(host.size());
    Bytes body(kHostLengthBytes + host.size() + data.size());
    putBigEndian(ByteBuffer(body).first(kHostLengthBytes), length);
    const auto hostAt = body.begin() + kHostLengthBytes;
    std::copy(data.begin(), data.end(), std::copy(host.begin(), host.end(), hostAt));
    return encode(FrameType::eRawSend, endpoint, body);
}

std::size_t rawPayloadRoom(const std::string& host)
{
    const std::size_t taken = kHostLengthBytes + host.size();
    return taken < kMaxBodyBytes ? kMaxBodyBytes - taken : 0;
}

RawSend decodeRawSend(const Frame& frame)
{
    if (frame.type != FrameType::eRawSend || frame.body.size() < kHostLengthBytes) {
        throw ProtocolError(Fault::eBadFrame, "not a datagram going out");
    }
    const std::size_t length = getBigEndian(ByteView(frame.body).first(kHostLengthBytes));
    if (length == 0 || frame.body.size() < kHostLengthBytes + length) {
        throw ProtocolError(Fault::eBadFrame, "a datagram names one destination");
    }
    RawSend out;
    out.host.assign(frame.body.begin() + kHostLengthBytes,
        frame.body.begin() + kHostLengthBytes + static_cast<std::ptrdiff_t>(length));
    out.payload.assign(
        frame.body.begin() + kHostLengthBytes + static_cast<std::ptrdiff_t>(length),
        frame.body.end());
    return out;
}

Bytes encodeStorageWrite(const std::uint32_t ref, const StorageWrite& write)
{
    if (write.data.size() > kStorageChunkBytes) {
        throw ProtocolError(Fault::eBadFrame, "a storage write carries at most one chunk");
    }
    Bytes body(kStorageWriteHeaderBytes + write.data.size());
    putBigEndian(ByteBuffer(body).first(kHostIdBytes), write.host);
    std::copy(write.infoHash.begin(), write.infoHash.end(), body.begin() + kHostIdBytes);
    putBigEndian(ByteBuffer(body).subspan(kHostIdBytes + i2p::kInfoHashBytes, kTorrentOffsetBytes), write.offset);
    std::copy(write.data.begin(), write.data.end(), body.begin() + kStorageWriteHeaderBytes);
    return encode(FrameType::eStorageWrite, ref, body);
}

StorageWrite decodeStorageWrite(const Frame& frame)
{
    if (frame.type != FrameType::eStorageWrite || frame.body.size() < kStorageWriteHeaderBytes) {
        throw ProtocolError(Fault::eBadFrame, "not a storage write");
    }
    const ByteView body(frame.body);
    StorageWrite write;
    write.host = static_cast<std::uint32_t>(getBigEndian(body.first(kHostIdBytes)));
    std::copy_n(frame.body.begin() + kHostIdBytes, i2p::kInfoHashBytes, write.infoHash.begin());
    write.offset = getBigEndian(body.subspan(kHostIdBytes + i2p::kInfoHashBytes, kTorrentOffsetBytes));
    write.data.assign(frame.body.begin() + kStorageWriteHeaderBytes, frame.body.end());
    return write;
}

namespace {

constexpr std::array<std::pair<i2p::TorrentPhase, std::string_view>, 6> kPhaseNames{{
    {i2p::TorrentPhase::eFetchingInfo, "info"},
    {i2p::TorrentPhase::eChecking, "checking"},
    {i2p::TorrentPhase::eDownloading, "downloading"},
    {i2p::TorrentPhase::eSeeding, "seeding"},
    {i2p::TorrentPhase::eStopped, "stopped"},
    {i2p::TorrentPhase::eFailed, "failed"},
}};

nlohmann::json peersJson(const std::vector<i2p::TorrentPeer>& peers)
{
    nlohmann::json list = nlohmann::json::array();
    for (const i2p::TorrentPeer& peer : peers) {
        list.push_back({{"host", peer.host}, {"pieces", peer.pieces}, {"of", peer.of}});
    }
    return list;
}

}  // namespace

nlohmann::json torrentStateJson(const i2p::TorrentState& state)
{
    const auto phase = std::find_if(kPhaseNames.begin(), kPhaseNames.end(),
        [&](const auto& named) { return named.first == state.phase; });
    return {
        {"infohash", i2p::torrentHashText(state.infoHash)},
        {"name", repairedUtf8(state.name)},
        {"length", state.length},
        {"left", state.left},
        {"prefix", state.prefix},
        {"uploaded", state.uploaded},
        {"downloaded", state.downloaded},
        {"downloadRate", state.downloadRate},
        {"uploadRate", state.uploadRate},
        {"connections", state.connections},
        {"peers", peersJson(state.peers)},
        {"swarmSeeders", state.swarmSeeders},
        {"swarmLeechers", state.swarmLeechers},
        {"phase", std::string(phase->second)},
        {"error", state.error},
    };
}

i2p::TorrentState torrentStateFromJson(const nlohmann::json& json)
{
    i2p::TorrentState state;
    state.infoHash = i2p::torrentHashFromText(json.at("infohash").get<std::string>());
    state.name = json.at("name").get<std::string>();
    state.length = json.at("length").get<std::uint64_t>();
    state.left = json.at("left").get<std::uint64_t>();
    state.prefix = json.at("prefix").get<std::uint64_t>();
    state.uploaded = json.at("uploaded").get<std::uint64_t>();
    state.downloaded = json.at("downloaded").get<std::uint64_t>();
    state.downloadRate = json.at("downloadRate").get<std::uint64_t>();
    state.uploadRate = json.at("uploadRate").get<std::uint64_t>();
    state.connections = json.at("connections").get<int>();
    for (const nlohmann::json& peer : json.at("peers")) {
        state.peers.push_back(i2p::TorrentPeer{peer.at("host").get<std::string>(),
            peer.at("pieces").get<std::uint32_t>(), peer.at("of").get<std::uint32_t>()});
    }
    state.swarmSeeders = json.at("swarmSeeders").get<int>();
    state.swarmLeechers = json.at("swarmLeechers").get<int>();
    state.error = json.at("error").get<std::string>();
    const std::string phase = json.at("phase").get<std::string>();
    const auto named = std::find_if(kPhaseNames.begin(), kPhaseNames.end(),
        [&](const auto& each) { return each.second == phase; });
    if (named == kPhaseNames.end()) {
        throw ProtocolError(Fault::eBadFrame, "a torrent phase the client does not know: " + phase);
    }
    state.phase = named->first;
    return state;
}

Ids::Ids(const bool odd)
    : next_(odd ? 1 : kIdStep)
{
}

std::uint32_t Ids::next()
{
    std::uint32_t id = next_.load();
    std::uint32_t following = 0;
    do {
        if (id == 0) {
            throw ProtocolError(Fault::eInternal, "identifier space exhausted");
        }
        following = (id > std::numeric_limits<std::uint32_t>::max() - kIdStep) ? 0 : id + kIdStep;
    } while (!next_.compare_exchange_weak(id, following));
    return id;
}

}  // namespace bazarish::gateway
