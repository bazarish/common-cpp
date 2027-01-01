// Bazarish project (c) 2026
#include "I2pBackend.hpp"
#include "GatewayTorrentHost.hpp"

#include "bazarish/DeviceSleep.hpp"
#include "bazarish/GatewayChannel.hpp"
#include "bazarish/GatewayProtocol.hpp"
#include "bazarish/GatewayStreamBook.hpp"
#include "bazarish/Log.hpp"
#include "bazarish/TrafficShape.hpp"
#include "bazarish/WebSocketClient.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <set>
#include <stop_token>
#include <string>
#include <thread>
#include <vector>

namespace bazarish::i2p::backend {

namespace {

using gateway::Frame;
using gateway::FrameType;

constexpr std::chrono::seconds kCallTimeout{60};
// A delegation runs to the end of the next day, so one made just before midnight still lives.
constexpr int kDelegationDays = 2;
constexpr std::chrono::milliseconds kCoverTick{200};
constexpr std::size_t kControlSocketsKept = 2;
constexpr std::chrono::milliseconds kQuietBeforeChurn{1000};
constexpr char kDecoyCookie[] = "sid";
constexpr std::chrono::milliseconds kFirstRetry{500};
constexpr std::chrono::milliseconds kSlowestRetry{15000};
constexpr std::chrono::milliseconds kSlowestSleepingRetry{120000};

bool answers(const FrameType type)
{
    // A dial the gateway gave up on is answered by the reset of its stream.
    return type == FrameType::eOk || type == FrameType::eError || type == FrameType::eReady
        || type == FrameType::eStreamOpened || type == FrameType::eStreamReset;
}

std::int64_t millisNow()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

std::int64_t sleepProofMillis()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        device::SleepProofClock::now().time_since_epoch())
        .count();
}

std::chrono::milliseconds slowestRetry()
{
    return device::maySleep() && !backend::appForeground() ? kSlowestSleepingRetry : kSlowestRetry;
}

std::optional<shape::Clock::time_point> steadyAt(const std::int64_t millis)
{
    if (millis == 0) {
        return std::nullopt;
    }
    return shape::Clock::time_point(std::chrono::milliseconds(millis));
}

std::string decoyFiller(const std::size_t wanted, const std::size_t taken)
{
    if (wanted <= taken) {
        return {};
    }
    return toBase64Url(randomBytes(wanted - taken)).substr(0, wanted - taken);
}

// Shared with every socket the router opens, which may outlive it.
struct CoverState {
    std::atomic<bool> exchanging{false};
    std::atomic<std::int64_t> lastSent{0};
};

std::uint8_t recordFlags(const CoverState& state)
{
    const shape::Activity activity = backend::activityNow(state.exchanging.load());
    return activity == shape::Activity::eActive ? gateway::kRecordActive : 0;
}

// A steady max() deadline overflows where libstdc++ waits on the system clock (musl).
template <class Wakes>
bool waitWithin(std::condition_variable& signal, std::unique_lock<std::mutex>& lock,
    const std::chrono::seconds timeout, Wakes wakes)
{
    if (timeout.count() <= 0) {
        signal.wait(lock, wakes);
        return true;
    }
    return signal.wait_for(lock, timeout, wakes);
}

[[noreturn]] void notWithAGateway(const char* const what)
{
    throw std::runtime_error(
        std::string("bazarish::i2p: ") + what + " is not something a gateway can answer");
}

struct Pending {
    std::mutex mutex;
    std::condition_variable answered;
    bool done = false;
    std::atomic<bool> abandoned{false};
    Frame answer;
    Bytes request;

    void abandon()
    {
        abandoned.store(true);
        {
            const std::lock_guard<std::mutex> lock(mutex);
            done = true;
        }
        answered.notify_all();
    }
};

bool askDecoy(http::KeptConnection& connection, const http::SocketDial& dial,
    const shape::DecoyRequest& request)
{
    const std::string target = request.resource
        ? dial.path + "?" + std::string(gateway::kDecoyResourceKey) + "="
            + std::string(gateway::kDecoyResourceValue)
        : dial.path;
    const http::Fetch kind = request.resource ? http::Fetch::eImage : http::Fetch::eDocument;
    const std::string cookie = std::string(kDecoyCookie) + "=";
    const std::size_t taken = http::fetchBytes(dial, target, kind, {{"Cookie", cookie}});
    const http::KeptAnswer answer = connection.get(
        target, kind, {{"Cookie", cookie + decoyFiller(request.bytes, taken)}});
    if (!answer.reached) {
        bazarish::log::debug("i2p: a decoy went unanswered: {}", answer.error);
    }
    return answer.reached;
}

using DecoyAsk = std::function<bool(http::KeptConnection&, const shape::DecoyRequest&)>;

// An idle connection takes the next resource; a new one opens only while all are busy.
class DecoyLanes {
public:
    DecoyLanes(http::SocketDial dial, std::unique_ptr<http::KeptConnection> first, DecoyAsk ask)
        : dial_(std::move(dial))
        , ask_(std::move(ask))
    {
        lanes_.emplace_back([this, held = std::move(first)]() mutable { serve(std::move(held)); });
    }

    ~DecoyLanes() { finish(); }
    DecoyLanes(const DecoyLanes&) = delete;
    DecoyLanes& operator=(const DecoyLanes&) = delete;

    void ask(const shape::DecoyRequest& request)
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        backlog_.push_back(request);
        if (backlog_.size() > idle_ + starting_ && lanes_.size() < shape::kMaxConnectionsPerHost) {
            ++starting_;
            lanes_.emplace_back([this]() {
                auto opened = std::make_unique<http::KeptConnection>(dial_);
                {
                    const std::lock_guard<std::mutex> started(mutex_);
                    --starting_;
                }
                if (!opened->connected()) {
                    bazarish::log::debug("i2p: a decoy lane found no gateway: {}", opened->error());
                    changed_.notify_all();
                    return;
                }
                serve(std::move(opened));
            });
        }
        changed_.notify_all();
    }

    void finish()
    {
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            closing_ = true;
        }
        changed_.notify_all();
        for (std::thread& lane : lanes_) {
            if (lane.joinable()) {
                lane.join();
            }
        }
    }

private:
    void serve(std::unique_ptr<http::KeptConnection> connection)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        for (;;) {
            ++idle_;
            changed_.wait(lock, [this]() { return !backlog_.empty() || closing_; });
            --idle_;
            if (backlog_.empty()) {
                return;
            }
            const shape::DecoyRequest request = backlog_.front();
            backlog_.pop_front();
            lock.unlock();
            const bool answered = ask_(*connection, request);
            lock.lock();
            if (!answered) {
                return;
            }
        }
    }

    const http::SocketDial dial_;
    const DecoyAsk ask_;
    std::mutex mutex_;
    std::condition_variable changed_;
    std::deque<shape::DecoyRequest> backlog_;
    std::size_t idle_ = 0;
    std::size_t starting_ = 0;
    bool closing_ = false;
    std::vector<std::thread> lanes_;
};

class StreamState;
class GatewayEndpoint;

class Link {
public:
    explicit Link(const bool odd) : ids_(odd) {}

    std::uint32_t nextId() { return ids_.next(); }
    void send(const Bytes& frame);
    // A call waiting for an answer goes again from the awaited ones when the socket opens.
    void send(const Bytes& frame, const Pending& call);
    http::SocketPtr socketFor(std::uint32_t flow) const;
    Frame call(const Bytes& frame, std::uint32_t ref, std::chrono::seconds timeout, const std::stop_token& stop = {});
    std::shared_ptr<Pending> expect(const Bytes& frame, std::uint32_t ref);
    std::optional<Frame> await(
        const std::shared_ptr<Pending>& pending, std::uint32_t ref, std::chrono::seconds timeout);
    void forget(std::uint32_t id);
    void remember(std::uint32_t id, const std::shared_ptr<StreamState>& stream);
    void release(std::uint32_t id);
    void endStreamsOf(std::uint32_t endpoint);
    void abandonCalls();

    mutable std::mutex mutex;
    gateway::Ids ids_;
    http::SocketPtr control;
    SecretBytes sessionKey;
    std::deque<Bytes> tickets;
    std::map<std::uint32_t, std::shared_ptr<Pending>> awaited;
    std::map<std::uint32_t, std::weak_ptr<GatewayEndpoint>> endpoints;
    std::map<std::uint32_t, std::weak_ptr<GatewayTorrentHost>> torrentHosts;
    struct Early {
        std::optional<Frame> status;
        bool renewAsked = false;
        bool lost = false;

        bool take(const Frame& frame)
        {
            switch (frame.type) {
                case FrameType::eEndpointStatus: status = frame; return true;
                case FrameType::eEndpointRenew: renewAsked = true; return true;
                case FrameType::eEndpointLost: lost = true; return true;
                default: return false;
            }
        }
    };
    std::map<std::uint32_t, Early> creating;
    std::map<std::uint32_t, std::weak_ptr<StreamState>> streams;
    // Frames reach the streams one at a time, whichever socket they came on.
    std::mutex delivering;
    std::map<std::uint32_t, http::SocketPtr> flows;
    std::set<std::uint32_t> orphaned;
    std::deque<Bytes> waiting;
    gateway::FrameJoin joined;
    bool holding = false;
    std::atomic<std::int64_t> lastUse{0};
    std::atomic<std::int64_t> lastArrival{0};
    std::atomic<std::int64_t> aloneSince{0};
    std::atomic<bool> unreachable{false};
    std::atomic<std::uint64_t> unreachableOnNetwork{0};
    // Something that can let an orphaned flow attach happened: a socket freed, tickets, a new control.
    std::atomic<bool> reattachDue{false};
    std::mutex wakeMutex;
    std::condition_variable woken;
    bool wakeDue = false;

    // Wakes the cover loop: something it acts on happened.
    void wake()
    {
        {
            const std::lock_guard<std::mutex> lock(wakeMutex);
            wakeDue = true;
        }
        woken.notify_all();
    }

    void dueToReattach()
    {
        reattachDue.store(true);
        wake();
    }

    std::string describe() const
    {
        const std::lock_guard<std::mutex> lock(mutex);
        return std::string("control ") + (control && control->open() ? "open" : "closed")
            + ", last frame " + std::to_string(millisNow() - lastArrival.load()) + " ms ago, "
            + std::to_string(streams.size()) + " stream(s), " + std::to_string(flows.size())
            + " flow socket(s), " + std::to_string(awaited.size()) + " call(s) waiting, "
            + std::to_string(waiting.size()) + " frame(s) held";
    }
};

class GatewayRouter;

class StreamState {
public:
    StreamState(std::shared_ptr<Link> link, std::uint32_t id, std::uint32_t endpoint);

    void setReadTimeout(std::chrono::seconds timeout) { readTimeout_ = timeout; }
    std::size_t readSome(ByteBuffer buffer);
    void writeAll(ByteView data);
    std::size_t pendingBytes() const;
    void close();

    std::uint32_t id() const { return id_; }
    std::uint32_t endpoint() const { return endpoint_; }
    void arrived(const Bytes& data);
    void creditedBy(std::uint64_t total);
    std::uint64_t received() const { return book_.received(); }
    std::uint64_t consumed() const { return book_.consumedTotal(); }
    void farSideAnswered() { answered_.mark(); }
    bool answered() const { return answered_.answered(); }
    void whenAnswered(std::function<void()> handler) { answered_.whenAnswered(std::move(handler)); }
    std::vector<Bytes> replayFrames(std::uint64_t peerReceived);
    void farSideFinished();
    void reset();

private:
    void drain();

    std::shared_ptr<Link> link_;
    std::uint32_t id_;
    std::uint32_t endpoint_;
    gateway::StreamBook book_;
    AnswerSignal answered_;
    std::chrono::seconds readTimeout_{0};
    std::mutex sendMutex_;
    mutable std::mutex mutex_;
    std::condition_variable arrived_;
    std::deque<unsigned char> inbox_;
    std::deque<unsigned char> outbox_;
    bool finished_ = false;
    bool closed_ = false;
    bool broken_ = false;
    bool endWhenDrained_ = false;
};

class GatewayStream final : public StreamBackend {
public:
    GatewayStream(const std::shared_ptr<Link>& link, std::uint32_t id, std::uint32_t endpoint);
    ~GatewayStream() override;

    void setReadTimeout(const std::chrono::seconds timeout) override
    {
        state_->setReadTimeout(timeout);
    }
    std::size_t readSome(const ByteBuffer buffer) override { return state_->readSome(buffer); }
    void writeAll(const ByteView data) override { state_->writeAll(data); }
    std::size_t pendingBytes() const override { return state_->pendingBytes(); }
    void close() override { state_->close(); }
    bool answered() const override { return state_->answered(); }
    void whenAnswered(std::function<void()> handler) override { state_->whenAnswered(std::move(handler)); }
    void reset() { state_->reset(); }

private:
    const std::shared_ptr<Link> link_;
    const std::shared_ptr<StreamState> state_;
};

class GatewayEndpoint : public EndpointBackend {
public:
    GatewayEndpoint(std::shared_ptr<Link> link, std::uint32_t id, std::string host, bool raw,
        bool published, bool exchange, bool media, std::string label, std::string accountLabel,
        std::string target, std::optional<Keys> master);
    ~GatewayEndpoint() override;

    bool ready() const override { return ready_.load(); }
    bool lost() const override { return stopped_.load(); }
    std::string publicBase64() const override
    {
        notWithAGateway("the base64 of a destination the gateway minted");
    }
    std::string routingHost() const override { return host_; }
    void refreshOfflineSignature(const Keys&) override
    {
        notWithAGateway("swapping an offline transient");
    }
    void setLeaseSetReaderKey(const Bytes&) override
    {
        notWithAGateway("a lease-set reader key after the destination is made");
    }

    std::unique_ptr<StreamBackend> connect(
        const std::string& host, std::chrono::seconds timeout) override;
    std::unique_ptr<StreamBackend> accept(
        std::string& peerBase64, std::chrono::seconds timeout) override;
    void mustCarryStreams() const
    {
        if (raw_) {
            notWithAGateway("a stream on a destination that carries datagrams");
        }
    }

    void sendRawDatagram(const std::string& host, ByteView data) override;
    std::vector<std::uint8_t> receiveRawDatagram(std::chrono::milliseconds timeout) override;

    void stop() override;
    void lost();
    void renewDelegation();

    std::uint32_t id() const { return id_; }
    bool raw() const { return raw_; }
    bool published() const { return published_; }
    bool media() const { return media_; }
    bool exchange() const { return exchange_ && !stopped_.load(); }
    std::string label() const { return tag_.label(); }
    std::string accountLabel() const { return tag_.accountLabel(); }
    void retag(std::string label, std::string accountLabel)
    {
        tag_.retag(std::move(label), std::move(accountLabel));
    }
    void statusChanged(bool ready, int in, int out, int leases, bool localRoute);
    // Without telling the listeners: for a caller under the link's mutex, which tells them once it lets go.
    void noteStatus(bool ready, int in, int out, int leases, bool localRoute);
    void datagramArrived(std::vector<std::uint8_t> payload);
    void callerArrived(std::unique_ptr<GatewayStream> stream, const std::string& peer);
    int inboundTunnels() const { return in_.load(); }
    int outboundTunnels() const { return out_.load(); }
    int leaseSets() const { return leases_.load(); }
    bool localRoute() const { return localRoute_.load(); }

private:
    std::shared_ptr<Link> link_;
    std::uint32_t id_;
    std::string host_;
    bool raw_;
    bool published_;
    bool exchange_;
    bool media_;
    DestTag tag_;
    std::string target_;
    const std::optional<Keys> master_;
    std::atomic<bool> ready_{false};
    std::atomic<bool> stopped_{false};
    std::atomic<int> in_{0};
    std::atomic<int> out_{0};
    std::atomic<int> leases_{0};
    std::atomic<bool> localRoute_{false};
    mutable std::mutex mutex_;
    std::condition_variable arrived_;
    std::deque<std::vector<std::uint8_t>> datagrams_;
    std::deque<std::pair<std::unique_ptr<GatewayStream>, std::string>> callers_;
};

class GatewayRouter : public RouterBackend {
public:
    explicit GatewayRouter(const RouterConfig& config)
        : config_(config)
        , link_(std::make_shared<Link>(/*odd=*/false))
        , traffic_(std::make_shared<CoverState>())
    {
    }

    ~GatewayRouter() override { stop(); }

    Capabilities capabilities() const override
    {
        Capabilities what;
        what.routerCounters = false;
        what.destinationCounters = true;
        what.netDbSample = false;
        what.proxy = false;
        what.offlineKeys = false;
        what.warmPool = true;
        what.leaseSetRefresh = true;
        return what;
    }

    void start() override;
    void stop() override;
    bool running() const override { return live_.load(); }
    bool ready() const override;

    int knownRouters() const override { return 0; }
    int floodfills() const override { return 0; }
    int transitTunnels() const override { return 0; }
    int inboundTunnels() const override { return 0; }
    int outboundTunnels() const override { return 0; }
    std::vector<TransportPeer> transportPeers() const override { return {}; }
    std::vector<LocalDestination> localDestinations() const override;
    std::optional<DestinationDetail> destinationDetail(const std::string&) const override
    {
        notWithAGateway("a destination's tunnels and lease sets");
    }
    LeaseSetRefresh refreshLeaseSet(
        const std::string& localHost, const std::string& remoteHost) override;

    void setSocksProxy(const std::string&, int) override
    {
        notWithAGateway("the clearnet proxy");
    }
    void setReseedUrls(const std::vector<std::string>&) override
    {
        notWithAGateway("a reseed");
    }

    ReseedState reseedState() const override
    {
        notWithAGateway("a reseed");
    }

    ProxyState proxyState() const override { notWithAGateway("the clearnet proxy"); }

    void repointGateway(const GatewayTarget& target) override;

    std::shared_ptr<EndpointBackend> createEndpoint(const EndpointConfig& config) override;
    std::shared_ptr<TorrentHost> openTorrents(const TorrentHostConfig& config, const Keys& keys) override;
    OpenedTorrents openPickedTorrents(const TorrentHostConfig& config) override;
    void retagEndpoint(
        const EndpointBackend& endpoint, std::string label, std::string accountLabel) override;

    enum class Attach { eAttached, eWaits, eRefused };
    Attach attach(std::uint32_t flow);
    void reattachOrphans();

private:
    void arrived(const http::SocketPtr& socket, const std::vector<unsigned char>& message);
    void dispatch(const Frame& frame);
    void deliver(const Frame& frame);
    std::shared_ptr<GatewayTorrentHost> torrentHost(std::uint32_t id) const;
    std::shared_ptr<GatewayTorrentHost> openGatewayTorrents(const TorrentHostConfig& config, std::optional<Keys> keys);
    // Torrent hosts the gateway no longer holds open again on its new session.
    void reopenTorrentHosts(const nlohmann::json& ready);
    std::vector<std::shared_ptr<GatewayEndpoint>> endpointsHeld() const;
    http::SocketDial dialFor() const;
    http::SocketDial dialLocked() const;
    enum class Channel { eControl, eFlow };
    gateway::ChannelOpened openChannelSocket(
        Channel channel, gateway::ChannelMessageFn onMessage, gateway::ChannelClosedFn onClosed);
    void openControl();
    void closeControl();
    void dropSockets();
    void networkLost();
    void coverLoop();
    void startBurst();
    void decoyBurst(const std::vector<shape::DecoyRequest>& burst);
    bool pause(std::chrono::milliseconds span);
    bool exchanging() const;
    std::optional<shape::Clock::time_point> lastReal() const;
    gateway::ChannelHooks hooks() const;
    bool quiet() const;
    bool hasControl() const;
    void foregroundMoved();
    void deviceWoke();
    std::vector<http::SocketPtr> socketsHeld() const;
    void abandon();

    RouterConfig config_;
    // Guards the gateway half of config_, the generation that counts its changes and dials_.
    mutable std::mutex targetMutex_;
    std::stop_source dials_;
    std::uint64_t targetGeneration_ = 0;
    std::shared_ptr<Link> link_;
    const std::shared_ptr<CoverState> traffic_;
    std::thread cover_;
    std::thread burst_;
    std::atomic<bool> bursting_{false};
    std::mutex pauseMutex_;
    std::condition_variable pauseWake_;
    shape::SystemRandom random_;
    std::atomic<bool> live_{false};
    std::atomic<bool> stopping_{false};
    std::atomic<bool> openFailing_{false};
    std::atomic<bool> foreground_{false};
    std::unique_ptr<LossWatch> loss_;
    std::unique_ptr<CarryWatch> carry_;
    std::unique_ptr<ActivityWatch> activity_;
    std::unique_ptr<device::WakeWatch> woke_;
    bool givenUp_ = false;
};

StreamState::StreamState(
    std::shared_ptr<Link> link, const std::uint32_t id, const std::uint32_t endpoint)
    : link_(std::move(link))
    , id_(id)
    , endpoint_(endpoint)
{
}

GatewayStream::GatewayStream(
    const std::shared_ptr<Link>& link, const std::uint32_t id, const std::uint32_t endpoint)
    : link_(link)
    , state_(std::make_shared<StreamState>(link, id, endpoint))
{
    link_->remember(id, state_);
}

GatewayStream::~GatewayStream()
{
    state_->close();
    link_->release(state_->id());
}

void StreamState::arrived(const Bytes& data)
{
    book_.tookIn(data.size());
    if (!data.empty()) {
        answered_.mark();
    }
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        inbox_.insert(inbox_.end(), data.begin(), data.end());
    }
    arrived_.notify_all();
}

void StreamState::farSideFinished()
{
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        finished_ = true;
    }
    // I2P streaming has no half-close: the far end's close ends our side as well.
    close();
}

void StreamState::reset()
{
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        finished_ = true;
        closed_ = true;
        broken_ = true;
        outbox_.clear();
    }
    arrived_.notify_all();
}

std::size_t StreamState::readSome(const ByteBuffer buffer)
{
    std::unique_lock<std::mutex> lock(mutex_);
    if (!waitWithin(arrived_, lock, readTimeout_,
            [this]() { return !inbox_.empty() || finished_ || closed_; })) {
        lock.unlock();
        bazarish::log::warn("i2p: gateway stream #{} silent; {}", id_, link_->describe());
        throw std::runtime_error("bazarish::i2p: the stream said nothing in time");
    }
    if (inbox_.empty()) {
        return 0;
    }
    const std::size_t got = std::min(buffer.size(), inbox_.size());
    std::copy(inbox_.begin(), inbox_.begin() + static_cast<std::ptrdiff_t>(got), buffer.begin());
    inbox_.erase(inbox_.begin(), inbox_.begin() + static_cast<std::ptrdiff_t>(got));
    lock.unlock();

    book_.consumed(got);
    // Under the lock that sends the close, so no credit follows it for a stream the gateway ended.
    const std::lock_guard<std::mutex> sending(sendMutex_);
    {
        const std::lock_guard<std::mutex> state(mutex_);
        if (closed_) {
            return got;
        }
    }
    const Bytes credit = gateway::encodeCredit(id_, book_.consumedTotal());
    if (const http::SocketPtr own = link_->socketFor(endpoint_)) {
        own->send(std::vector<unsigned char>(credit.begin(), credit.end()));
    } else {
        link_->send(credit);
    }
    return got;
}

void StreamState::writeAll(const ByteView data)
{
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (closed_) {
            throw std::runtime_error("bazarish::i2p: the stream is closed");
        }
        outbox_.insert(outbox_.end(), data.begin(), data.end());
    }
    drain();
    std::unique_lock<std::mutex> lock(mutex_);
    arrived_.wait(lock, [this]() { return outbox_.empty() || broken_ || finished_; });
    if (!outbox_.empty() || broken_) {
        throw std::runtime_error("bazarish::i2p: the stream ended with bytes unsent");
    }
}

std::vector<Bytes> StreamState::replayFrames(const std::uint64_t peerReceived)
{
    const Bytes again = book_.replay(peerReceived);
    std::vector<Bytes> frames;
    for (std::size_t at = 0; at < again.size(); at += gateway::kMaxBodyBytes) {
        const std::size_t piece = std::min(gateway::kMaxBodyBytes, again.size() - at);
        frames.push_back(gateway::encode(
            FrameType::eStreamData, id_, ByteView(again).subspan(at, piece)));
    }
    return frames;
}

void StreamState::drain()
{
    // The link locks its own mutex and then a stream's, so this one is never held into it.
    const std::lock_guard<std::mutex> sending(sendMutex_);
    std::vector<Bytes> frames;
    bool ending = false;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        while (!outbox_.empty()) {
            const std::size_t piece
                = std::min({book_.room(), gateway::kMaxBodyBytes, outbox_.size()});
            if (piece == 0) {
                break;
            }
            const Bytes chunk(outbox_.begin(), outbox_.begin() + static_cast<std::ptrdiff_t>(piece));
            book_.wrote(chunk);
            frames.push_back(gateway::encode(FrameType::eStreamData, id_, chunk));
            outbox_.erase(outbox_.begin(), outbox_.begin() + static_cast<std::ptrdiff_t>(piece));
        }
        if (outbox_.empty() && endWhenDrained_) {
            endWhenDrained_ = false;
            ending = true;
            book_.finishSending();
            frames.push_back(gateway::encode(FrameType::eStreamClose, id_));
        }
    }
    const http::SocketPtr own = link_->socketFor(endpoint_);
    for (const Bytes& frame : frames) {
        if (own) {
            own->send(std::vector<unsigned char>(frame.begin(), frame.end()));
        } else {
            link_->send(frame);
        }
    }
    if (ending) {
        link_->forget(id_);
    }
    arrived_.notify_all();
}

std::size_t StreamState::pendingBytes() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    if (closed_) {
        return 0;
    }
    return outbox_.size() + book_.pending();
}

void StreamState::creditedBy(const std::uint64_t total)
{
    book_.peerCredited(total);
    drain();
}

void StreamState::close()
{
    bool tell = false;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        tell = !closed_;
        closed_ = true;
        endWhenDrained_ = endWhenDrained_ || tell;
    }
    if (tell) {
        drain();
    }
    arrived_.notify_all();
}

GatewayEndpoint::GatewayEndpoint(std::shared_ptr<Link> link, const std::uint32_t id,
    std::string host, const bool raw, const bool published, const bool exchange,
    const bool media, std::string label, std::string accountLabel, std::string target,
    std::optional<Keys> master)
    : link_(std::move(link))
    , id_(id)
    , host_(std::move(host))
    , raw_(raw)
    , published_(published)
    , exchange_(exchange)
    , media_(media)
    , tag_(std::move(label), std::move(accountLabel))
    , target_(std::move(target))
    , master_(std::move(master))
{
}

void GatewayEndpoint::renewDelegation()
{
    if (!master_.has_value() || stopped_.load()) {
        return;
    }
    link_->send(gateway::encodeJson(FrameType::eEndpointDelegate, id_,
        {{"keys", master_->issueTransient(kDelegationDays).privateBase64()}}));
}

GatewayEndpoint::~GatewayEndpoint()
{
    stop();
}

void GatewayEndpoint::statusChanged(
    const bool isReady, const int in, const int out, const int leases, const bool localRoute)
{
    noteStatus(isReady, in, out, leases, localRoute);
    stateSignal->changed();
}

void GatewayEndpoint::noteStatus(
    const bool isReady, const int in, const int out, const int leases, const bool localRoute)
{
    const bool wasReady = ready_.exchange(isReady);
    in_.store(in);
    out_.store(out);
    leases_.store(leases);
    localRoute_.store(localRoute);
    if (isReady && !wasReady && !localRoute && !target_.empty()) {
        bazarish::log::info("i2p: the way to {} goes into I2P: the gateway does not route it",
            bazarish::log::redact(target_));
    }
}

void GatewayEndpoint::datagramArrived(std::vector<std::uint8_t> payload)
{
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        datagrams_.push_back(std::move(payload));
        while (datagrams_.size() > gateway::kDatagramQueue) {
            datagrams_.pop_front();
        }
    }
    arrived_.notify_all();
}

void GatewayEndpoint::callerArrived(
    std::unique_ptr<GatewayStream> stream, const std::string& peer)
{
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        callers_.emplace_back(std::move(stream), peer);
        while (callers_.size() > gateway::kInboundQueue) {
            callers_.front().first->reset();
            callers_.pop_front();
        }
    }
    arrived_.notify_all();
}

std::unique_ptr<StreamBackend> GatewayEndpoint::connect(
    const std::string& host, const std::chrono::seconds timeout)
{
    mustCarryStreams();
    const std::uint32_t id = link_->nextId();
    const Bytes ask = gateway::encodeJson(FrameType::eStreamOpen, id,
        {{"endpoint", id_}, {"host", host}, {"deadline", timeout.count()}});
    std::unique_ptr<GatewayStream> stream;
    std::shared_ptr<Pending> dial;
    {
        // Under the lock stop() takes, so a stop either comes first or finds this dial.
        const std::lock_guard<std::mutex> lock(mutex_);
        if (stopped_.load()) {
            return nullptr;
        }
        stream = std::make_unique<GatewayStream>(link_, id, id_);
        dial = link_->expect(ask, id);
    }
    link_->send(ask, *dial);
    const std::optional<Frame> answer = link_->await(dial, id, timeout + kCallTimeout);
    if (!answer) {
        return nullptr;
    }
    if (answer->type != FrameType::eStreamOpened) {
        const std::string named(gateway::frameTypeName(answer->type));
        bazarish::log::info("i2p: the gateway reached no stream to {}: {}", host,
            answer->body.empty() ? named : gateway::bodyJson(*answer).value("message", named));
        return nullptr;
    }
    return stream;
}

std::unique_ptr<StreamBackend> GatewayEndpoint::accept(
    std::string& peerBase64, const std::chrono::seconds timeout)
{
    mustCarryStreams();
    std::unique_lock<std::mutex> lock(mutex_);
    (void)waitWithin(
        arrived_, lock, timeout, [this]() { return !callers_.empty() || stopped_.load(); });
    if (callers_.empty()) {
        return nullptr;
    }
    std::unique_ptr<GatewayStream> caller = std::move(callers_.front().first);
    peerBase64 = callers_.front().second;
    callers_.pop_front();
    return caller;
}

void GatewayEndpoint::sendRawDatagram(const std::string& host, const ByteView data)
{
    if (!raw_) {
        notWithAGateway("a datagram on a destination that carries streams");
    }
    if (stopped_.load()) {
        return;
    }
    if (data.size() > gateway::rawPayloadRoom(host)) {
        return;
    }
    const Bytes frame = gateway::encodeRawSend(id_, host, data);
    const http::SocketPtr out = link_->socketFor(id_);
    if (out) {
        out->send(frame);
    }
}

std::vector<std::uint8_t> GatewayEndpoint::receiveRawDatagram(
    const std::chrono::milliseconds timeout)
{
    if (!raw_) {
        notWithAGateway("a datagram on a destination that carries streams");
    }
    std::unique_lock<std::mutex> lock(mutex_);
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (datagrams_.empty() && !stopped_.load()) {
        if (arrived_.wait_until(lock, deadline) == std::cv_status::timeout) {
            return {};
        }
    }
    if (datagrams_.empty()) {
        return {};
    }
    std::vector<std::uint8_t> payload = std::move(datagrams_.front());
    datagrams_.pop_front();
    return payload;
}

void GatewayEndpoint::stop()
{
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (stopped_.exchange(true)) {
            return;
        }
    }
    link_->send(gateway::encode(FrameType::eEndpointStop, id_));
    link_->endStreamsOf(id_);
    link_->forget(id_);
    arrived_.notify_all();
    stateSignal->changed();
}

void GatewayEndpoint::lost()
{
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (stopped_.exchange(true)) {
            return;
        }
    }
    ready_.store(false);
    link_->endStreamsOf(id_);
    link_->forget(id_);
    arrived_.notify_all();
    stateSignal->changed();
    bazarish::log::warn("i2p: the gateway has lost the destination for {}", label());
}

http::SocketDial GatewayRouter::dialFor() const
{
    const std::lock_guard<std::mutex> lock(targetMutex_);
    return dialLocked();
}

http::SocketDial GatewayRouter::dialLocked() const
{
    http::SocketDial dial;
    dial.host = config_.gatewayHost;
    dial.port = config_.gatewayPort;
    dial.path = config_.gatewayPath;
    dial.tls = config_.gatewayTls;
    dial.maxMessageBytes = gateway::kMaxRecordBytes;
    dial.pin = config_.gatewayPin;
    dial.silenceBeforeProbe = []() {
        shape::SystemRandom random;
        return gateway::drawIdleKeepalive(random, backend::appForeground());
    };
    dial.probeTimeout = gateway::kProbeTimeout;
    dial.unacknowledgedLimit = gateway::kUnacknowledgedLimit;
    dial.stop = dials_.get_token();
    return dial;
}

gateway::ChannelOpened GatewayRouter::openChannelSocket(const Channel channel,
    gateway::ChannelMessageFn onMessage, gateway::ChannelClosedFn onClosed)
{
    std::optional<gateway::ChannelJoin> join;
    {
        const std::lock_guard<std::mutex> lock(link_->mutex);
        if (!link_->sessionKey.empty() && !link_->tickets.empty()) {
            join = gateway::ChannelJoin{link_->sessionKey, link_->tickets.front()};
            link_->tickets.pop_front();
        }
    }
    if (channel == Channel::eFlow && !join.has_value()) {
        gateway::ChannelOpened none;
        none.error = "no ticket to join the session with";
        return none;
    }
    http::SocketDial dial;
    std::string fingerprint;
    std::uint64_t generation = 0;
    {
        const std::lock_guard<std::mutex> lock(targetMutex_);
        dial = dialLocked();
        fingerprint = config_.gatewayFingerprint;
        generation = targetGeneration_;
    }
    gateway::ChannelOpened opened = gateway::openChannel(
        dial, fingerprint, join, std::move(onMessage), std::move(onClosed), hooks());
    {
        const std::lock_guard<std::mutex> lock(targetMutex_);
        if (generation != targetGeneration_) {
            if (opened.socket != nullptr) {
                opened.socket->close();
            }
            gateway::ChannelOpened stale;
            stale.error = "the gateway changed while this socket opened";
            return stale;
        }
    }
    const std::lock_guard<std::mutex> lock(link_->mutex);
    if (opened.welcome.has_value() && channel == Channel::eFlow) {
        return opened;
    }
    if (opened.welcome.has_value()) {
        link_->sessionKey = opened.welcome->sessionKey;
        link_->tickets.assign(opened.welcome->tickets.begin(), opened.welcome->tickets.end());
    } else if (join.has_value() && !opened.ticketSpent && link_->sessionKey == join->sessionKey) {
        link_->tickets.push_front(join->ticket);
    }
    return opened;
}

void GatewayRouter::repointGateway(const GatewayTarget& target)
{
    {
        const std::lock_guard<std::mutex> lock(targetMutex_);
        config_.gatewayHost = target.host;
        config_.gatewayPort = target.port;
        config_.gatewayPath = target.path;
        config_.gatewayFingerprint = target.fingerprint;
        config_.gatewayPin = target.pin;
        config_.gatewayTls = target.tls;
        ++targetGeneration_;
    }
    std::vector<http::SocketPtr> flows;
    {
        const std::lock_guard<std::mutex> lock(link_->mutex);
        link_->sessionKey.clear();
        link_->tickets.clear();
        for (const auto& [flow, socket] : link_->flows) {
            (void)flow;
            flows.push_back(socket);
        }
    }
    for (const http::SocketPtr& socket : flows) {
        socket->close();
    }
    closeControl();
    bazarish::log::info("i2p: the gateway is now {}", target.host);
}

void GatewayRouter::start()
{
    if (live_.load()) {
        return;
    }
    {
        const std::lock_guard<std::mutex> lock(pauseMutex_);
        stopping_.store(false);
    }
    {
        const std::lock_guard<std::mutex> lock(targetMutex_);
        dials_ = std::stop_source();
    }
    openControl();
    live_.store(true);
    loss_ = std::make_unique<LossWatch>([this]() { networkLost(); });
    carry_ = std::make_unique<CarryWatch>([link = link_]() { link->wake(); });
    foreground_.store(backend::appForeground());
    activity_ = std::make_unique<ActivityWatch>([this]() {
        link_->wake();
        foregroundMoved();
    });
    woke_ = std::make_unique<device::WakeWatch>([this]() { deviceWoke(); });
    cover_ = std::thread([this]() { coverLoop(); });
    stateSignal->changed();
}

void GatewayRouter::stop()
{
    loss_.reset();
    carry_.reset();
    activity_.reset();
    woke_.reset();
    {
        const std::lock_guard<std::mutex> lock(pauseMutex_);
        stopping_.store(true);
    }
    pauseWake_.notify_all();
    std::stop_source dials;
    {
        const std::lock_guard<std::mutex> lock(targetMutex_);
        dials = dials_;
    }
    (void)dials.request_stop();
    if (live_.exchange(false) && cover_.joinable()) {
        link_->wake();
        link_->abandonCalls();
        cover_.join();
    }
    if (openFailing_.exchange(false)) {
        link_->unreachable.store(false);
        noteGatewayReach(true);
    }
    if (burst_.joinable()) {
        burst_.join();
    }
    std::vector<std::shared_ptr<GatewayEndpoint>> standing;
    {
        const std::lock_guard<std::mutex> lock(link_->mutex);
        for (const auto& [id, endpoint] : link_->endpoints) {
            (void)id;
            if (std::shared_ptr<GatewayEndpoint> mine = endpoint.lock()) {
                standing.push_back(std::move(mine));
            }
        }
    }
    for (const std::shared_ptr<GatewayEndpoint>& endpoint : standing) {
        endpoint->stop();
    }
    {
        http::SocketPtr saying;
        {
            const std::lock_guard<std::mutex> lock(link_->mutex);
            saying = link_->control;
        }
        if (saying) {
            saying->closeWhenSent();
        }
    }
    http::SocketPtr socket;
    std::vector<http::SocketPtr> flows;
    {
        const std::lock_guard<std::mutex> lock(link_->mutex);
        socket = link_->control;
        link_->control.reset();
        for (const auto& [flow, held] : link_->flows) {
            (void)flow;
            flows.push_back(held);
        }
        link_->flows.clear();
        link_->orphaned.clear();
        link_->waiting.clear();
        link_->sessionKey.clear();
        link_->tickets.clear();
    }
    for (const http::SocketPtr& held : flows) {
        held->close();
    }
    if (socket) {
        socket->close();
    }
    stateSignal->changed();
}

bool GatewayRouter::ready() const
{
    return live_.load() && !openFailing_.load();
}

void GatewayRouter::openControl()
{
    const std::shared_ptr<Pending> pending = std::make_shared<Pending>();
    const gateway::ChannelOpened opened = openChannelSocket(Channel::eControl,
        [this](const http::SocketPtr& socket, const std::vector<unsigned char>& message) {
            arrived(socket, message);
        },
        [link = link_, pending](const http::SocketPtr& gone) {
            {
                const std::lock_guard<std::mutex> lock(link->mutex);
                if (link->control == gone) {
                    link->control.reset();
                    link->aloneSince.store(sleepProofMillis());
                    noteLinkLost();
                }
            }
            // Taken so the hello's waiter cannot miss the close between its check and its wait.
            {
                const std::lock_guard<std::mutex> lock(pending->mutex);
            }
            pending->answered.notify_all();
            link->wake();
        });
    if (opened.socket == nullptr) {
        if (opened.wrongGateway) {
            throw WrongGateway("bazarish::i2p: " + opened.error);
        }
        throw std::runtime_error("bazarish::i2p: the gateway would not open: " + opened.error);
    }

    const std::uint32_t id = link_->nextId();
    {
        const std::lock_guard<std::mutex> lock(link_->mutex);
        link_->awaited[id] = pending;
    }
    // stop() says so before it abandons the calls: one made after that sees it here.
    if (stopping_.load()) {
        {
            const std::lock_guard<std::mutex> lock(link_->mutex);
            link_->awaited.erase(id);
        }
        opened.socket->close();
        throw std::runtime_error("bazarish::i2p: the router is stopping");
    }
    link_->joined.clear();
    const Bytes hello
        = gateway::encodeJson(FrameType::eHello, id, {{"version", gateway::kProtocolVersion}});
    opened.socket->send(std::vector<unsigned char>(hello.begin(), hello.end()));

    Frame answer;
    bool said = false;
    {
        std::unique_lock<std::mutex> lock(pending->mutex);
        const bool settled = pending->answered.wait_for(lock, kCallTimeout,
            [&]() { return pending->done || !opened.socket->open(); });
        said = settled && pending->done;
        answer = pending->answer;
    }
    {
        const std::lock_guard<std::mutex> held(link_->mutex);
        link_->awaited.erase(id);
    }
    if (!said && !opened.socket->open()) {
        throw std::runtime_error(
            "bazarish::i2p: the gateway closed the connection before it was ready");
    }
    if (!said || answer.type != FrameType::eReady) {
        opened.socket->close();
        throw std::runtime_error("bazarish::i2p: the gateway would not say hello");
    }

    const nlohmann::json body = gateway::bodyJson(answer);
    const bool resumed = body.value("resumed", false);

    nlohmann::json ours = nlohmann::json::array();
    std::vector<Bytes> replay;
    std::vector<Bytes> credits;
    std::vector<std::shared_ptr<GatewayEndpoint>> gone;
    // Released only after the link's mutex is.
    std::vector<std::shared_ptr<GatewayEndpoint>> told;
    {
        const std::lock_guard<std::mutex> lock(link_->mutex);
        link_->holding = true;
        for (auto at = link_->waiting.begin(); at != link_->waiting.end();) {
            const bool isData = !at->empty()
                && static_cast<FrameType>(at->front()) == FrameType::eStreamData;
            at = isData ? link_->waiting.erase(at) : std::next(at);
        }
        std::map<std::uint32_t, std::uint64_t> alive;
        if (const auto found = body.find("streams"); found != body.end() && found->is_array()) {
            for (const nlohmann::json& one : *found) {
                alive[one.value("id", 0U)] = one.value("received", std::uint64_t{0});
            }
        }
        for (const auto& [streamId, held] : link_->streams) {
            const std::shared_ptr<StreamState> stream = held.lock();
            if (stream == nullptr) {
                continue;
            }
            const auto found = alive.find(streamId);
            if (found == alive.end()) {
                // Still being opened: the open goes again below, so the gateway has not lost it.
                if (link_->awaited.count(streamId) == 0) {
                    stream->reset();
                }
                continue;
            }
            ours.push_back({{"id", streamId}, {"received", stream->received()}});
            credits.push_back(gateway::encodeCredit(streamId, stream->consumed()));
            for (Bytes& frame : stream->replayFrames(found->second)) {
                replay.push_back(std::move(frame));
            }
        }
        std::set<std::uint32_t> standing;
        if (const auto found = body.find("endpoints"); found != body.end() && found->is_array()) {
            for (const nlohmann::json& one : *found) {
                const std::uint32_t endpointId = one.value("id", 0U);
                standing.insert(endpointId);
                const auto at = link_->endpoints.find(endpointId);
                if (at == link_->endpoints.end()) {
                    continue;
                }
                if (std::shared_ptr<GatewayEndpoint> endpoint = at->second.lock()) {
                    endpoint->noteStatus(one.value("ready", false), one.value("tunnelsIn", 0),
                        one.value("tunnelsOut", 0), one.value("leaseSets", 0),
                        one.value("localRoute", false));
                    told.push_back(std::move(endpoint));
                }
            }
        }
        for (const auto& [endpointId, held] : link_->endpoints) {
            if (standing.count(endpointId) == 0) {
                if (std::shared_ptr<GatewayEndpoint> endpoint = held.lock()) {
                    gone.push_back(std::move(endpoint));
                }
            }
        }
    }
    for (const std::shared_ptr<GatewayEndpoint>& endpoint : told) {
        endpoint->stateSignal->changed();
    }
    for (const std::shared_ptr<GatewayEndpoint>& endpoint : gone) {
        endpoint->lost();
    }
    if (!ours.empty()) {
        const Bytes resume
            = gateway::encodeJson(FrameType::eResume, link_->nextId(), {{"streams", ours}});
        opened.socket->send(std::vector<unsigned char>(resume.begin(), resume.end()));
    }
    for (const Bytes& frame : replay) {
        opened.socket->send(std::vector<unsigned char>(frame.begin(), frame.end()));
    }
    for (const Bytes& frame : credits) {
        opened.socket->send(std::vector<unsigned char>(frame.begin(), frame.end()));
    }

    {
        const std::lock_guard<std::mutex> lock(link_->mutex);
        for (const auto& [ref, request] : link_->awaited) {
            (void)ref;
            const std::lock_guard<std::mutex> waiting(request->mutex);
            if (!request->done && !request->request.empty()) {
                opened.socket->send(std::vector<unsigned char>(
                    request->request.begin(), request->request.end()));
            }
        }
        for (const Bytes& frame : link_->waiting) {
            opened.socket->send(std::vector<unsigned char>(frame.begin(), frame.end()));
        }
        link_->waiting.clear();
        link_->control = opened.socket;
        link_->holding = false;
        link_->lastUse.store(millisNow());
    }
    link_->dueToReattach();
    reopenTorrentHosts(body);
    const std::string i2pd = body.value("i2pd", std::string("?"));
    if (resumed) {
        bazarish::log::debug("i2p: a gateway running i2pd {}, session rejoined", i2pd);
    } else {
        bazarish::log::info("i2p: a gateway running i2pd {}, new session", i2pd);
    }
}

void GatewayRouter::closeControl()
{
    http::SocketPtr socket;
    {
        const std::lock_guard<std::mutex> lock(link_->mutex);
        socket = link_->control;
        link_->control.reset();
    }
    if (socket) {
        link_->aloneSince.store(sleepProofMillis());
        socket->close();
    }
}

void GatewayRouter::abandon()
{
    if (givenUp_) {
        return;
    }
    givenUp_ = true;
    std::vector<std::shared_ptr<StreamState>> stranded;
    {
        const std::lock_guard<std::mutex> lock(link_->mutex);
        if (link_->waiting.empty() && link_->streams.empty()) {
            return;
        }
        link_->waiting.clear();
        for (const auto& [id, held] : link_->streams) {
            (void)id;
            if (std::shared_ptr<StreamState> stream = held.lock()) {
                stranded.push_back(std::move(stream));
            }
        }
        for (const std::shared_ptr<StreamState>& stream : stranded) {
            stream->reset();
        }
    }
    bazarish::log::warn(
        "i2p: the gateway has been out of reach longer than a session lasts; "
        "{} stream(s) given up",
        stranded.size());
}

// The wait before the next probe follows whether the app is in front.
void GatewayRouter::foregroundMoved()
{
    const bool now = backend::appForeground();
    if (foreground_.exchange(now) == now) {
        return;
    }
    for (const http::SocketPtr& socket : socketsHeld()) {
        socket->redrawKeepalive();
    }
}

void GatewayRouter::deviceWoke()
{
    for (const http::SocketPtr& socket : socketsHeld()) {
        socket->deviceWoke();
    }
    link_->wake();
}

std::vector<http::SocketPtr> GatewayRouter::socketsHeld() const
{
    std::vector<http::SocketPtr> sockets;
    const std::lock_guard<std::mutex> lock(link_->mutex);
    if (link_->control) {
        sockets.push_back(link_->control);
    }
    for (const auto& [flow, socket] : link_->flows) {
        (void)flow;
        sockets.push_back(socket);
    }
    return sockets;
}

bool GatewayRouter::hasControl() const
{
    const std::lock_guard<std::mutex> lock(link_->mutex);
    return link_->control != nullptr && link_->control->open();
}

bool GatewayRouter::quiet() const
{
    const std::lock_guard<std::mutex> lock(link_->mutex);
    if (!link_->awaited.empty()) {
        return false;
    }
    return millisNow() - link_->lastUse.load() >= kQuietBeforeChurn.count();
}

gateway::ChannelHooks GatewayRouter::hooks() const
{
    gateway::ChannelHooks made;
    made.flags = [traffic = traffic_]() { return recordFlags(*traffic); };
    made.sent = [traffic = traffic_]() { traffic->lastSent.store(millisNow()); };
    return made;
}

bool GatewayRouter::exchanging() const
{
    for (const std::shared_ptr<GatewayEndpoint>& endpoint : endpointsHeld()) {
        if (endpoint->exchange()) {
            return true;
        }
    }
    return false;
}

std::optional<shape::Clock::time_point> GatewayRouter::lastReal() const
{
    return steadyAt(std::max(traffic_->lastSent.load(), link_->lastArrival.load()));
}

void GatewayRouter::dropSockets()
{
    std::vector<http::SocketPtr> flows;
    {
        const std::lock_guard<std::mutex> lock(link_->mutex);
        for (const auto& [flow, socket] : link_->flows) {
            (void)flow;
            flows.push_back(socket);
        }
    }
    for (const http::SocketPtr& socket : flows) {
        socket->close();
    }
    closeControl();
}

void GatewayRouter::networkLost()
{
    link_->abandonCalls();
    std::vector<std::shared_ptr<StreamState>> cut;
    {
        const std::lock_guard<std::mutex> lock(link_->mutex);
        for (const auto& [id, held] : link_->streams) {
            (void)id;
            if (std::shared_ptr<StreamState> stream = held.lock()) {
                cut.push_back(std::move(stream));
            }
        }
    }
    for (const std::shared_ptr<StreamState>& stream : cut) {
        stream->reset();
    }
    dropSockets();
    bazarish::log::info("i2p: the network is gone: the gateway's sockets closed, {} stream(s) cut",
        cut.size());
}

bool GatewayRouter::pause(const std::chrono::milliseconds span)
{
    std::unique_lock<std::mutex> lock(pauseMutex_);
    return !pauseWake_.wait_for(lock, span, [this]() { return stopping_.load(); });
}

void GatewayRouter::decoyBurst(const std::vector<shape::DecoyRequest>& burst)
{
    const http::SocketDial dial = dialFor();
    auto first = std::make_unique<http::KeptConnection>(dial);
    if (!first->connected()) {
        bazarish::log::debug("i2p: a decoy found no gateway: {}", first->error());
        return;
    }
    if (burst.empty() || !askDecoy(*first, dial, burst.front())) {
        return;
    }
    DecoyLanes lanes(dial, std::move(first),
        [dial](http::KeptConnection& connection, const shape::DecoyRequest& request) {
            return askDecoy(connection, dial, request);
        });
    for (auto at = std::next(burst.begin()); at != burst.end(); ++at) {
        if (!pause(at->after)) {
            break;
        }
        lanes.ask(*at);
    }
    lanes.finish();
}

void GatewayRouter::startBurst()
{
    if (burst_.joinable()) {
        burst_.join();
    }
    bursting_.store(true);
    burst_ = std::thread([this, burst = shape::drawBurst(random_)]() {
        decoyBurst(burst);
        bursting_.store(false);
        link_->wake();
    });
}

void GatewayRouter::coverLoop()
{
    shape::BurstPlan plan(random_, config_.gatewayReadPause.value_or(shape::readPause()));
    using LinkClock = device::SleepProofClock;
    auto openAt = LinkClock::now();
    std::chrono::milliseconds backoff = kFirstRetry;
    bool foregroundSeen = backend::appForeground();
    std::uint64_t carrySeen = carryReturns();
    std::uint64_t networkSeen = networkChanges();
    std::uint64_t actionsSeen = backend::userActions();
    bool burstSeen = false;

    while (live_.load()) {
        std::optional<LinkClock::time_point> until;
        if (hasControl()) {
            until = LinkClock::now() + kCoverTick;
        } else if (!networkDown()) {
            until = openAt;
            device::wakeBy(openAt);
        }
        {
            std::unique_lock<std::mutex> lock(link_->wakeMutex);
            const auto due = [this]() { return link_->wakeDue; };
            if (until.has_value()) {
                (void)link_->woken.wait_until(lock, *until, due);
            } else {
                link_->woken.wait(lock, due);
            }
            link_->wakeDue = false;
        }
        if (!live_.load()) {
            break;
        }
        const auto now = std::chrono::steady_clock::now();
        if (link_->reattachDue.exchange(false)) {
            reattachOrphans();
        }
        if (const std::uint64_t moved = networkChanges(); moved != networkSeen) {
            networkSeen = moved;
            bazarish::log::info("i2p: the device moved network: the gateway's sockets open anew");
            dropSockets();
            openAt = LinkClock::now();
            backoff = kFirstRetry;
        }
        if (const std::uint64_t carry = carryReturns(); carry != carrySeen) {
            carrySeen = carry;
            openAt = LinkClock::now();
            backoff = kFirstRetry;
            link_->dueToReattach();
        }
        if (const bool foreground = backend::appForeground(); foreground != foregroundSeen) {
            foregroundSeen = foreground;
            if (foreground) {
                openAt = std::min(openAt, LinkClock::now() + kSlowestRetry);
                backoff = std::min(backoff, kSlowestRetry);
            }
        }
        const bool exchange = exchanging();
        traffic_->exchanging.store(exchange);
        const shape::Activity activity = backend::activityNow(exchange);
        if (const std::uint64_t actions = backend::userActions(); actions != actionsSeen) {
            actionsSeen = actions;
            plan.userActed(now);
        }
        const bool burstNow = bursting_.load();
        if (burstSeen && !burstNow) {
            plan.burstEnded(now);
        }
        burstSeen = burstNow;

        if (!hasControl()) {
            if (LinkClock::now() < openAt || networkDown()) {
                continue;
            }
            try {
                openControl();
                givenUp_ = false;
                if (openFailing_.exchange(false)) {
                    link_->unreachable.store(false);
                    stateSignal->changed();
                    noteGatewayReach(true);
                    noteCarryReturned();
                    carrySeen = carryReturns();
                }
                backoff = kFirstRetry;
            } catch (const std::exception& error) {
                if (!openFailing_.exchange(true)) {
                    link_->unreachableOnNetwork.store(networkSeen);
                    link_->unreachable.store(true);
                    link_->abandonCalls();
                    stateSignal->changed();
                    noteGatewayReach(false);
                }
                bazarish::log::warn(
                    "i2p: the gateway would not take a socket: {}", error.what());
                openAt = LinkClock::now() + backoff;
                backoff = std::min(backoff * 2, slowestRetry());
                if (sleepProofMillis() - link_->aloneSince.load()
                    > std::chrono::milliseconds(gateway::kSessionTtl).count()) {
                    abandon();
                }
            }
            continue;
        }

        if (plan.tick(now, activity, exchange, lastReal()) != shape::BurstStep::eDecoyBurst) {
            continue;
        }
        if (quiet()) {
            closeControl();
            openAt = LinkClock::now();
        }
        startBurst();
        burstSeen = true;
    }
}

void Link::send(const Bytes& frame, const Pending& call)
{
    http::SocketPtr socket;
    {
        const std::lock_guard<std::mutex> lock(mutex);
        if (call.abandoned.load() || control == nullptr) {
            return;
        }
        socket = control;
        lastUse.store(millisNow());
    }
    socket->send(std::vector<unsigned char>(frame.begin(), frame.end()));
}

void Link::send(const Bytes& frame)
{
    http::SocketPtr socket;
    {
        const std::lock_guard<std::mutex> lock(mutex);
        if (control == nullptr) {
            if (holding || (!frame.empty()
                && static_cast<FrameType>(frame.front()) != FrameType::eStreamData)) {
                waiting.push_back(frame);
            }
            return;
        }
        socket = control;
        lastUse.store(millisNow());
    }
    socket->send(std::vector<unsigned char>(frame.begin(), frame.end()));
}

http::SocketPtr Link::socketFor(const std::uint32_t flow) const
{
    const std::lock_guard<std::mutex> lock(mutex);
    const auto found = flows.find(flow);
    return found == flows.end() ? nullptr : found->second;
}

GatewayRouter::Attach GatewayRouter::attach(const std::uint32_t flow)
{
    bool media = false;
    {
        const std::lock_guard<std::mutex> lock(link_->mutex);
        if (link_->flows.count(flow) > 0) {
            return Attach::eAttached;
        }
        if (link_->flows.size() + kControlSocketsKept >= gateway::kMaxSocketsPerSession) {
            return Attach::eWaits;
        }
        const auto endpoint = link_->endpoints.find(flow);
        if (endpoint != link_->endpoints.end()) {
            if (const std::shared_ptr<GatewayEndpoint> held = endpoint->second.lock()) {
                media = held->media();
            }
        }
    }
    const gateway::ChannelOpened opened = openChannelSocket(Channel::eFlow,
        [this](const http::SocketPtr& socket, const std::vector<unsigned char>& message) {
            arrived(socket, message);
        },
        [link = link_, flow](const http::SocketPtr& gone) {
            {
                const std::lock_guard<std::mutex> lock(link->mutex);
                const auto held = link->flows.find(flow);
                // A socket the session refused, or one closed before it was taken, is no flow's.
                if (held == link->flows.end() || held->second != gone) {
                    return;
                }
                link->flows.erase(held);
                link->orphaned.insert(flow);
            }
            link->dueToReattach();
        });
    if (opened.socket == nullptr) {
        bazarish::log::debug("i2p: no socket of its own for flow {}: {}", flow, opened.error);
        return Attach::eWaits;
    }
    if (opened.welcome.has_value()) {
        bazarish::log::warn("i2p: the gateway's session would not take flow {}", flow);
        opened.socket->close();
        return Attach::eRefused;
    }
    if (media) {
        opened.socket->carryMedia();
    }
    {
        const std::lock_guard<std::mutex> lock(link_->mutex);
        if (opened.socket->open()) {
            link_->flows[flow] = opened.socket;
        }
    }
    if (!opened.socket->open()) {
        link_->dueToReattach();
        return Attach::eWaits;
    }
    opened.socket->send(gateway::encodeJson(FrameType::eAttach, flow, nlohmann::json::object()));
    return Attach::eAttached;
}

void GatewayRouter::reattachOrphans()
{
    std::vector<std::uint32_t> again;
    {
        const std::lock_guard<std::mutex> lock(link_->mutex);
        for (auto at = link_->orphaned.begin(); at != link_->orphaned.end();) {
            const auto endpoint = link_->endpoints.find(*at);
            if (endpoint == link_->endpoints.end() || endpoint->second.expired()) {
                at = link_->orphaned.erase(at);
                continue;
            }
            again.push_back(*at);
            ++at;
        }
    }
    for (const std::uint32_t flow : again) {
        const Attach attached = attach(flow);
        if (attached == Attach::eWaits) {
            continue;
        }
        std::shared_ptr<GatewayEndpoint> refused;
        {
            const std::lock_guard<std::mutex> lock(link_->mutex);
            link_->orphaned.erase(flow);
            const auto endpoint = link_->endpoints.find(flow);
            if (attached == Attach::eRefused && endpoint != link_->endpoints.end()) {
                refused = endpoint->second.lock();
            }
        }
        if (refused) {
            refused->lost();
        }
    }
}

Frame Link::call(const Bytes& frame, const std::uint32_t ref, const std::chrono::seconds timeout,
    const std::stop_token& stop)
{
    const std::shared_ptr<Pending> pending = expect(frame, ref);
    const std::stop_callback abandoned(stop, [&pending]() { pending->abandon(); });
    send(frame, *pending);
    std::optional<Frame> answer = await(pending, ref, timeout);
    if (answer) {
        return std::move(*answer);
    }
    if (!pending->abandoned.load()) {
        throw std::runtime_error("bazarish::i2p: the gateway did not answer in time");
    }
    if (stop.stop_requested()) {
        throw std::runtime_error("bazarish::i2p: stopped before the gateway answered");
    }
    if (networkDown()) {
        throw std::runtime_error("bazarish::i2p: the device has no network");
    }
    throw std::runtime_error("bazarish::i2p: the gateway cannot be reached");
}

std::shared_ptr<Pending> Link::expect(const Bytes& frame, const std::uint32_t ref)
{
    const std::shared_ptr<Pending> pending = std::make_shared<Pending>();
    pending->request = frame;
    const std::lock_guard<std::mutex> lock(mutex);
    if (networkDown() || (unreachable.load() && unreachableOnNetwork.load() == networkChanges())) {
        pending->abandoned.store(true);
        pending->done = true;
        return pending;
    }
    awaited[ref] = pending;
    return pending;
}

std::optional<Frame> Link::await(const std::shared_ptr<Pending>& pending,
    const std::uint32_t ref, const std::chrono::seconds timeout)
{
    bool live = false;
    {
        const std::lock_guard<std::mutex> lock(mutex);
        live = control != nullptr && control->open();
    }
    const Bytes& frame = pending->request;

    std::unique_lock<std::mutex> lock(pending->mutex);
    const bool answered = pending->answered.wait_for(lock, timeout, [&]() {
        return pending->done;
    });
    Frame answer = pending->answer;
    lock.unlock();
    {
        const std::lock_guard<std::mutex> held(mutex);
        awaited.erase(ref);
    }
    if (pending->abandoned.load()) {
        return std::nullopt;
    }
    if (!answered) {
        bazarish::log::warn("i2p: the gateway left {} #{} unanswered for {} s, sent {}",
            gateway::frameTypeName(static_cast<FrameType>(frame.front())), ref, timeout.count(),
            live ? "on a live socket" : "while no socket was open");
        return std::nullopt;
    }
    return answer;
}

void Link::remember(const std::uint32_t id, const std::shared_ptr<StreamState>& stream)
{
    const std::lock_guard<std::mutex> lock(mutex);
    streams[id] = stream;
}

void Link::release(const std::uint32_t id)
{
    const std::lock_guard<std::mutex> lock(mutex);
    streams.erase(id);
}

void Link::endStreamsOf(const std::uint32_t endpoint)
{
    std::vector<std::shared_ptr<Pending>> dials;
    {
        const std::lock_guard<std::mutex> lock(mutex);
        for (const auto& [id, held] : streams) {
            const std::shared_ptr<StreamState> stream = held.lock();
            if (stream == nullptr || stream->endpoint() != endpoint) {
                continue;
            }
            stream->reset();
            const auto dialling = awaited.find(id);
            if (dialling != awaited.end()) {
                dials.push_back(dialling->second);
            }
        }
    }
    for (const std::shared_ptr<Pending>& dial : dials) {
        {
            const std::lock_guard<std::mutex> lock(dial->mutex);
            dial->done = true;
        }
        dial->answered.notify_all();
    }
}

void Link::abandonCalls()
{
    std::vector<std::shared_ptr<Pending>> calls;
    {
        const std::lock_guard<std::mutex> lock(mutex);
        for (const auto& [ref, pending] : awaited) {
            pending->abandoned.store(true);
            calls.push_back(pending);
        }
    }
    for (const std::shared_ptr<Pending>& call : calls) {
        call->abandon();
    }
}

void Link::forget(const std::uint32_t id)
{
    http::SocketPtr flow;
    {
        const std::lock_guard<std::mutex> lock(mutex);
        streams.erase(id);
        endpoints.erase(id);
        const auto found = flows.find(id);
        if (found != flows.end()) {
            flow = found->second;
            flows.erase(found);
        }
    }
    if (flow) {
        flow->close();
    }
}

std::shared_ptr<EndpointBackend> GatewayRouter::createEndpoint(const EndpointConfig& config)
{
    if (config.keys.has_value() && config.leaseSetReaders.empty()) {
        notWithAGateway("a destination built from a key of your own");
    }
    const std::uint32_t id = link_->nextId();
    const bool raw = config.traffic == Traffic::eRaw;
    nlohmann::json ask = {{"kind", raw ? "raw" : "stream"},
        {"published", config.published}, {"realtime", config.realtime}};
    if (!config.target.empty()) {
        ask["target"] = config.target;
    }
    if (config.keys.has_value()) {
        ask["keys"] = config.keys->issueTransient(kDelegationDays).privateBase64();
        nlohmann::json readers = nlohmann::json::array();
        for (const Bytes& reader : config.leaseSetReaders) {
            readers.push_back(leaseSetKeyBase64(reader));
        }
        ask["readers"] = readers;
    }
    if (!config.leaseSetReaderKey.empty()) {
        ask["readerKey"] = leaseSetKeyBase64(config.leaseSetReaderKey);
    }
    {
        const std::lock_guard<std::mutex> lock(link_->mutex);
        link_->creating[id] = {};
    }
    const auto forgetCreating = [this, id]() {
        const std::lock_guard<std::mutex> lock(link_->mutex);
        link_->creating.erase(id);
    };
    Frame answer;
    try {
        answer = link_->call(
            gateway::encodeJson(FrameType::eEndpointCreate, id, ask), id, kCallTimeout);
    } catch (const std::exception&) {
        forgetCreating();
        throw;
    }
    const std::string host = answer.type == FrameType::eOk
        ? gateway::bodyJson(answer).value("host", std::string()) : std::string();
    if (host.empty()) {
        forgetCreating();
    }
    if (answer.type != FrameType::eOk) {
        const nlohmann::json said = answer.type == FrameType::eError
            ? gateway::bodyJson(answer) : nlohmann::json::object();
        throw GatewayRefusal("bazarish::i2p: the gateway refused a destination: "
            + said.value("code", std::string()) + ": " + said.value("message", std::string()));
    }
    if (host.empty()) {
        throw std::runtime_error("bazarish::i2p: the gateway named no address");
    }
    const auto endpoint = std::make_shared<GatewayEndpoint>(link_, id, host, raw,
        config.published, config.bulk || config.realtime, raw && config.realtime, config.label,
        config.accountLabel, config.target, config.keys);
    Link::Early told;
    {
        // Under the lock, so a status that comes after it lands on top of it.
        const std::lock_guard<std::mutex> lock(link_->mutex);
        link_->endpoints[id] = endpoint;
        const auto early = link_->creating.find(id);
        told = std::move(early->second);
        if (told.status) {
            const nlohmann::json body = gateway::bodyJson(*told.status);
            endpoint->noteStatus(body.value("ready", false), body.value("tunnelsIn", 0),
                body.value("tunnelsOut", 0), body.value("leaseSets", 0),
                body.value("localRoute", false));
        }
        link_->creating.erase(early);
    }
    if (told.status) {
        endpoint->stateSignal->changed();
    }
    if (told.renewAsked) {
        endpoint->renewDelegation();
    }
    if (told.lost) {
        endpoint->lost();
    }
    if (raw || config.bulk) {
        const Attach attached = attach(id);
        if (attached == Attach::eWaits) {
            const std::lock_guard<std::mutex> lock(link_->mutex);
            link_->orphaned.insert(id);
        } else if (attached == Attach::eRefused) {
            endpoint->lost();
        }
    }
    return endpoint;
}

// The last owner may let go meanwhile, and an endpoint's destructor takes the link's mutex.
std::vector<std::shared_ptr<GatewayEndpoint>> GatewayRouter::endpointsHeld() const
{
    std::vector<std::shared_ptr<GatewayEndpoint>> standing;
    const std::lock_guard<std::mutex> lock(link_->mutex);
    for (const auto& [id, held] : link_->endpoints) {
        (void)id;
        if (std::shared_ptr<GatewayEndpoint> endpoint = held.lock()) {
            standing.push_back(std::move(endpoint));
        }
    }
    return standing;
}

void GatewayRouter::retagEndpoint(
    const EndpointBackend& endpoint, std::string label, std::string accountLabel)
{
    for (const std::shared_ptr<GatewayEndpoint>& mine : endpointsHeld()) {
        if (mine.get() == &endpoint) {
            mine->retag(std::move(label), std::move(accountLabel));
            return;
        }
    }
}

std::vector<LocalDestination> GatewayRouter::localDestinations() const
{
    std::vector<LocalDestination> destinations;
    for (const std::shared_ptr<GatewayEndpoint>& endpoint : endpointsHeld()) {
        LocalDestination entry;
        entry.label = endpoint->label();
        entry.accountLabel = endpoint->accountLabel();
        entry.host = endpoint->routingHost();
        entry.published = endpoint->published();
        entry.ready = endpoint->ready();
        entry.inboundTunnels = endpoint->inboundTunnels();
        entry.outboundTunnels = endpoint->outboundTunnels();
        entry.remoteLeaseSets = endpoint->leaseSets();
        entry.localRoute = endpoint->localRoute();
        destinations.push_back(std::move(entry));
    }
    return destinations;
}

LeaseSetRefresh GatewayRouter::refreshLeaseSet(
    const std::string& localHost, const std::string& remoteHost)
{
    std::shared_ptr<GatewayEndpoint> from;
    for (const std::shared_ptr<GatewayEndpoint>& endpoint : endpointsHeld()) {
        if (endpoint->routingHost() == localHost) {
            from = endpoint;
        }
    }
    if (from == nullptr) {
        throw std::runtime_error("bazarish::i2p: no destination " + localHost + " to look up from");
    }
    const std::uint32_t id = link_->nextId();
    const nlohmann::json ask = {{"endpoint", from->id()}, {"host", remoteHost}};
    const Frame answer
        = link_->call(gateway::encodeJson(FrameType::eLeaseSetRefresh, id, ask), id, kCallTimeout);
    if (answer.type != FrameType::eOk) {
        const nlohmann::json said = answer.type == FrameType::eError
            ? gateway::bodyJson(answer) : nlohmann::json::object();
        throw GatewayRefusal("bazarish::i2p: the gateway refused a lease set lookup: "
            + said.value("message", std::string(gateway::frameTypeName(answer.type))));
    }
    return gateway::leaseSetRefreshFromJson(gateway::bodyJson(answer));
}

void GatewayRouter::arrived(
    const http::SocketPtr&, const std::vector<unsigned char>& message)
{
    link_->lastArrival.store(millisNow());
    try {
        if (const std::optional<Frame> frame = link_->joined.take(gateway::decode(message))) {
            dispatch(*frame);
        }
    } catch (const std::exception& error) {
        bazarish::log::warn("i2p: the gateway sent something unreadable: {}", error.what());
    }
}

std::shared_ptr<GatewayTorrentHost> GatewayRouter::openGatewayTorrents(
    const TorrentHostConfig& config, std::optional<Keys> keys)
{
    const std::shared_ptr<Link> link = link_;
    GatewayCalls calls;
    calls.nextId = [link]() { return link->nextId(); };
    calls.call = [link](const Bytes& frame, const std::uint32_t ref, const std::stop_token& stop) {
        return link->call(frame, ref, kCallTimeout, stop);
    };
    calls.send = [link](const Bytes& frame) { link->send(frame); };
    const auto host = std::make_shared<GatewayTorrentHost>(std::move(calls), config, std::move(keys));
    const std::uint32_t id = host->open();
    const std::lock_guard<std::mutex> lock(link_->mutex);
    link_->torrentHosts[id] = host;
    return host;
}

std::shared_ptr<TorrentHost> GatewayRouter::openTorrents(const TorrentHostConfig& config, const Keys& keys)
{
    return openGatewayTorrents(config, keys);
}

OpenedTorrents GatewayRouter::openPickedTorrents(const TorrentHostConfig& config)
{
    const std::shared_ptr<GatewayTorrentHost> host = openGatewayTorrents(config, std::nullopt);
    return OpenedTorrents{host->keys(), host};
}

std::shared_ptr<GatewayTorrentHost> GatewayRouter::torrentHost(const std::uint32_t id) const
{
    const std::lock_guard<std::mutex> lock(link_->mutex);
    const auto found = link_->torrentHosts.find(id);
    return found == link_->torrentHosts.end() ? nullptr : found->second.lock();
}

void GatewayRouter::reopenTorrentHosts(const nlohmann::json& ready)
{
    std::set<std::uint32_t> standing;
    if (const auto found = ready.find("torrentHosts"); found != ready.end() && found->is_array()) {
        for (const nlohmann::json& id : *found) {
            standing.insert(id.get<std::uint32_t>());
        }
    }
    std::vector<std::pair<std::uint32_t, std::shared_ptr<GatewayTorrentHost>>> gone;
    {
        const std::lock_guard<std::mutex> lock(link_->mutex);
        for (auto at = link_->torrentHosts.begin(); at != link_->torrentHosts.end();) {
            std::shared_ptr<GatewayTorrentHost> host = at->second.lock();
            if (host == nullptr) {
                at = link_->torrentHosts.erase(at);
                continue;
            }
            if (standing.count(at->first) == 0) {
                gone.emplace_back(at->first, std::move(host));
            }
            ++at;
        }
    }
    for (const auto& [oldId, host] : gone) {
        host->reopenLater([link = link_, oldId, held = std::weak_ptr<GatewayTorrentHost>(host)](const std::uint32_t id) {
            const std::lock_guard<std::mutex> lock(link->mutex);
            link->torrentHosts.erase(oldId);
            link->torrentHosts[id] = held;
        });
    }
}

void GatewayRouter::dispatch(const Frame& frame)
{
    std::shared_ptr<Pending> waiting;
    {
        const std::lock_guard<std::mutex> lock(link_->mutex);
        const auto found = link_->awaited.find(frame.ref);
        if (found != link_->awaited.end()) {
            waiting = found->second;
        }
    }
    if (waiting != nullptr && answers(frame.type)) {
        const std::lock_guard<std::mutex> lock(waiting->mutex);
        waiting->answer = frame;
        waiting->done = true;
        waiting->answered.notify_all();
        return;
    }

    std::shared_ptr<GatewayEndpoint> endpoint;
    {
        // One look at both: between two, its maker may move an endpoint from one to the other.
        const std::lock_guard<std::mutex> lock(link_->mutex);
        const auto atEndpoint = link_->endpoints.find(frame.ref);
        if (atEndpoint != link_->endpoints.end()) {
            endpoint = atEndpoint->second.lock();
        } else if (const auto early = link_->creating.find(frame.ref);
                   early != link_->creating.end() && early->second.take(frame)) {
            return;
        }
    }

    switch (frame.type) {
        case FrameType::eTickets: {
            const nlohmann::json body = gateway::bodyJson(frame);
            const std::lock_guard<std::mutex> lock(link_->mutex);
            for (const nlohmann::json& ticket : body.at("tickets")) {
                link_->tickets.push_back(fromBase64(ticket.get<std::string>()));
            }
            link_->dueToReattach();
            return;
        }
        case FrameType::eEndpointStatus: {
            if (endpoint == nullptr) {
                return;
            }
            const nlohmann::json body = gateway::bodyJson(frame);
            endpoint->statusChanged(body.value("ready", false), body.value("tunnelsIn", 0),
                body.value("tunnelsOut", 0), body.value("leaseSets", 0),
                body.value("localRoute", false));
            return;
        }
        case FrameType::eEndpointLost: {
            if (endpoint != nullptr) {
                endpoint->lost();
            }
            return;
        }
        case FrameType::eEndpointRenew: {
            if (endpoint != nullptr) {
                endpoint->renewDelegation();
            }
            return;
        }
        case FrameType::eRawRecv: {
            if (endpoint != nullptr) {
                endpoint->datagramArrived(
                    std::vector<std::uint8_t>(frame.body.begin(), frame.body.end()));
            }
            return;
        }
        case FrameType::eStreamInbound: {
            const nlohmann::json body = gateway::bodyJson(frame);
            std::shared_ptr<GatewayEndpoint> on;
            {
                const std::lock_guard<std::mutex> lock(link_->mutex);
                const auto found = link_->endpoints.find(body.value("endpoint", 0U));
                if (found != link_->endpoints.end()) {
                    on = found->second.lock();
                }
            }
            if (on == nullptr) {
                return;
            }
            on->callerArrived(
                std::make_unique<GatewayStream>(link_, frame.ref, body.value("endpoint", 0U)),
                body.value("peer", std::string()));
            return;
        }
        case FrameType::eStreamData:
        case FrameType::eStreamCredit:
        case FrameType::eStreamClose:
        case FrameType::eStreamReset:
        case FrameType::eStreamAnswered:
            deliver(frame);
            return;
        case FrameType::eTorrentStates: {
            if (const std::shared_ptr<GatewayTorrentHost> host = torrentHost(frame.ref)) {
                host->tookStates(gateway::bodyJson(frame));
            }
            return;
        }
        case FrameType::eStorageRead: {
            const std::shared_ptr<GatewayTorrentHost> host
                = torrentHost(gateway::bodyJson(frame).value("host", 0U));
            if (host != nullptr) {
                host->tookStorageRead(frame);
            } else {
                link_->send(gateway::encodeJson(FrameType::eStorageDone, frame.ref, {{"fault", gateway::kStorageFaultMissing}}));
            }
            return;
        }
        case FrameType::eStorageWrite: {
            const std::shared_ptr<GatewayTorrentHost> host = torrentHost(gateway::decodeStorageWrite(frame).host);
            if (host != nullptr) {
                host->tookStorageWrite(frame);
            } else {
                link_->send(gateway::encodeJson(FrameType::eStorageDone, frame.ref, {{"fault", gateway::kStorageFaultUnwritable}}));
            }
            return;
        }
        case FrameType::eError: {
            const nlohmann::json body = gateway::bodyJson(frame);
            bazarish::log::warn("i2p: the gateway refused {}: {}", frame.ref,
                body.value("message", std::string()));
            return;
        }
        default:
            return;
    }
}

void GatewayRouter::deliver(const Frame& frame)
{
    const std::lock_guard<std::mutex> handing(link_->delivering);
    std::shared_ptr<StreamState> stream;
    {
        const std::lock_guard<std::mutex> lock(link_->mutex);
        const auto found = link_->streams.find(frame.ref);
        if (found == link_->streams.end()) {
            return;
        }
        stream = found->second.lock();
    }
    if (stream == nullptr) {
        return;
    }
    switch (frame.type) {
        case FrameType::eStreamData:
            stream->arrived(frame.body);
            return;
        case FrameType::eStreamCredit:
            stream->creditedBy(gateway::decodeCredit(frame));
            return;
        case FrameType::eStreamClose:
            stream->farSideFinished();
            return;
        case FrameType::eStreamReset:
            stream->reset();
            return;
        case FrameType::eStreamAnswered:
            stream->farSideAnswered();
            return;
        default:
            return;
    }
}

}  // namespace

std::unique_ptr<RouterBackend> makeGatewayRouter(const RouterConfig& config)
{
    return std::make_unique<GatewayRouter>(config);
}

}  // namespace bazarish::i2p::backend
