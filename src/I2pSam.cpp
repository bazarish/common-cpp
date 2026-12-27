// Bazarish project (c) 2026
#include "I2pBackend.hpp"
#include "SamTorrents.hpp"

#include "bazarish/I2pAddress.hpp"
#include "bazarish/Log.hpp"
#include "bazarish/Sam.hpp"
#include "bazarish/StopWake.hpp"

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <stop_token>
#include <thread>
#include <vector>

namespace bazarish::i2p {

using backend::DestTag;

namespace {

constexpr auto kDestinationReadyTimeout = std::chrono::seconds(180);
constexpr auto kRouterRetry = std::chrono::seconds(5);
constexpr auto kSessionWatch = std::chrono::seconds(5);

constexpr auto kProbeInterval = std::chrono::seconds(5);
constexpr auto kAcceptPause = std::chrono::milliseconds(100);

[[noreturn]] void notWithAnExternalRouter(const std::string& what)
{
    throw std::runtime_error(
        "bazarish::i2p: " + what + " is not available with an external router");
}

sam::RouterAddress addressOf(const RouterConfig& config)
{
    sam::RouterAddress address;
    address.host = config.samHost;
    address.controlPort = static_cast<std::uint16_t>(config.samControlPort);
    return address;
}

sam::SessionConfig sessionConfigFor(const EndpointConfig& config, const sam::Style style)
{
    sam::SessionConfig session;
    session.privateKeys = config.keys.value().privateBase64();
    session.style = style;
    session.privacy = config.privacy;
    session.tunnelQuantity = config.tunnelQuantity;
    session.published = config.published;
    session.blinded = config.blinded;
    for (const Bytes& reader : config.leaseSetReaders) {
        session.leaseSetReaders.push_back(backend::leaseSetKeyBase64(reader));
    }
    if (!config.leaseSetReaderKey.empty()) {
        session.leaseSetReaderKey = backend::leaseSetKeyBase64(config.leaseSetReaderKey);
    }
    return session;
}

class SamStream final : public backend::StreamBackend {
public:
    explicit SamStream(std::shared_ptr<sam::Stream> stream) : stream_(std::move(stream)) {}

    void setReadTimeout(const std::chrono::seconds timeout) override
    {
        stream_->setReadTimeout(static_cast<int>(timeout.count()));
    }
    std::size_t readSome(const ByteBuffer buffer) override
    {
        const std::size_t got = stream_->readSome(buffer);
        if (got > 0) {
            answered_.mark();
        }
        return got;
    }
    void writeAll(const ByteView data) override { stream_->writeAll(data); }
    std::size_t pendingBytes() const override { return stream_->pendingBytes(); }
    // close() would free the descriptor under a read blocked on it without waking that read.
    void close() override { stream_->interrupt(); }
    bool answered() const override { return answered_.answered(); }
    void whenAnswered(std::function<void()> handler) override { answered_.whenAnswered(std::move(handler)); }

private:
    std::shared_ptr<sam::Stream> stream_;
    backend::AnswerSignal answered_;
};

class SamEndpoint final : public backend::EndpointBackend {
public:
    SamEndpoint(sam::RouterAddress router, const EndpointConfig& config)
        : router_(std::move(router))
        , config_(config)
        , publicDestination_(config.keys.value().publicBase64())
        , hostAddress_(i2p::routingHost(publicDestination_, config.blinded))
        , tag_(config.label, config.accountLabel)
    {
        builder_ = std::thread([this]() { serve(); });
    }

    ~SamEndpoint() override
    {
        stop();
        if (builder_.joinable()) {
            builder_.join();
        }
        bazarish::log::info("i2p: closing destination {} ({})",
            tag_.named(), hostAddress_);
    }

    bool ready() const override
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        return session_ != nullptr && session_->alive();
    }

    bool lost() const override
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        return stopped_.load() || !failure_.empty() || (session_ != nullptr && !session_->alive());
    }
    std::string publicBase64() const override { return publicDestination_; }
    std::string routingHost() const override { return hostAddress_; }

    void refreshOfflineSignature(const Keys&) override
    {
        notWithAnExternalRouter("swapping an offline transient");
    }

    void setLeaseSetReaderKey(const Bytes&) override
    {
        notWithAnExternalRouter("a lease-set reader key after the session is made");
    }

    // A stopped destination wakes its streams: a held read has no deadline of its own.
    void stop() override
    {
        std::vector<std::shared_ptr<sam::Stream>> open;
        std::shared_ptr<sam::Session> session;
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            stopped_.store(true);
            session = session_;
            for (const std::weak_ptr<sam::Stream>& held : open_) {
                if (std::shared_ptr<sam::Stream> stream = held.lock()) {
                    open.push_back(std::move(stream));
                }
            }
            open_.clear();
        }
        (void)stopping_.request_stop();
        for (const std::shared_ptr<sam::Stream>& stream : open) {
            stream->interrupt();
        }
        if (session != nullptr) {
            session->stopAccepting();
        }
        ready_.notify_all();
        stateSignal->changed();
    }

    std::unique_ptr<backend::StreamBackend> connect(
        const std::string& host, const std::chrono::seconds timeout) override
    {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        const std::shared_ptr<sam::Session> session = waitForSession(timeout);
        if (session == nullptr || stopped_) {
            return nullptr;
        }
        const auto remaining = std::chrono::duration_cast<std::chrono::seconds>(
            deadline - std::chrono::steady_clock::now());
        if (remaining.count() <= 0) {
            return nullptr;
        }
        try {
            std::shared_ptr<sam::Stream> stream = session->connect(host, remaining);
            {
                const std::lock_guard<std::mutex> lock(mutex_);
                if (stopped_) {
                    return nullptr;
                }
                std::erase_if(open_, [](const std::weak_ptr<sam::Stream>& held) { return held.expired(); });
                open_.push_back(stream);
            }
            return std::make_unique<SamStream>(std::move(stream));
        } catch (const sam::Error& error) {
            bazarish::log::warn("i2p: no stream to {}: {}", host, error.what());
            return nullptr;
        }
    }

    std::unique_ptr<backend::StreamBackend> accept(
        std::string& peerBase64, const std::chrono::seconds timeout) override
    {
        std::unique_ptr<sam::Stream> stream = acceptStream(peerBase64, timeout);
        if (stream == nullptr) {
            return nullptr;
        }
        return std::make_unique<SamStream>(std::move(stream));
    }

    // Only a destination that never came up refuses: an incoming stream that broke is that
    // stream's, and a session the router dropped is built again with the same keys.
    std::unique_ptr<sam::Stream> acceptStream(std::string& peerBase64, const std::chrono::seconds timeout)
    {
        const std::shared_ptr<sam::Session> session = waitForSession(timeout);
        if (session == nullptr) {
            const std::lock_guard<std::mutex> lock(mutex_);
            if (!failure_.empty()) {
                throw std::runtime_error("bazarish::i2p: destination " + tag_.named()
                    + " did not come up: " + failure_);
            }
            return nullptr;
        }
        std::unique_ptr<sam::Stream> stream;
        try {
            stream = session->accept(
                peerBase64, std::chrono::duration_cast<std::chrono::milliseconds>(timeout));
        } catch (const sam::Error& error) {
            std::unique_lock<std::mutex> lock(mutex_);
            if (stopped_) {
                return nullptr;
            }
            if (session->alive()) {
                bazarish::log::info("i2p: destination {} lost an incoming stream: {}",
                    tag_.named(), error.what());
                (void)ready_.wait_for(lock, kAcceptPause, [this] { return stopped_.load(); });
                return nullptr;
            }
            ready_.wait_for(lock, timeout, [this, &session] {
                return session_ != session || stopped_.load() || !failure_.empty();
            });
            return nullptr;
        }
        return stream;
    }

    std::shared_ptr<sam::Session> session() const
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        return stopped_ ? nullptr : session_;
    }

    // Before the session is up a datagram is lost, as one on the way would be.
    void sendRawDatagram(const std::string& host, const ByteView data) override
    {
        std::shared_ptr<sam::Session> session;
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            session = session_;
        }
        if (session != nullptr) {
            session->sendDatagram(host, data);
        }
    }

    std::vector<std::uint8_t> receiveRawDatagram(
        const std::chrono::milliseconds timeout) override
    {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        const std::shared_ptr<sam::Session> session = waitForSession(timeout);
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (session == nullptr || remaining.count() <= 0) {
            return {};
        }
        return session->receiveDatagram(remaining);
    }

    std::string label() const { return tag_.label(); }

    std::string accountLabel() const { return tag_.accountLabel(); }

    void retag(std::string label, std::string accountLabel)
    {
        tag_.retag(std::move(label), std::move(accountLabel));
    }

    bool published() const { return config_.published; }

private:
    void serve()
    {
        while (build() && awaitDrop()) {
            bazarish::log::info("i2p: destination {} is coming up again", tag_.named());
        }
    }

    bool build()
    {
        const sam::Style style
            = config_.traffic == Traffic::eRaw ? sam::Style::eRaw : sam::Style::eStream;
        try {
            for (bool toldHeld = false, toldSilent = false;;) {
                try {
                    auto session = std::make_shared<sam::Session>(router_,
                        sessionConfigFor(config_, style), kDestinationReadyTimeout,
                        [signal = stateSignal]() { signal->changed(); }, stopping_.get_token());
                    const std::lock_guard<std::mutex> lock(mutex_);
                    session_ = std::move(session);
                    break;
                } catch (const sam::Error& error) {
                    if (stopped_) {
                        return false;
                    }
                    if (error.result() == sam::Result::eDuplicatedDest) {
                        if (!toldHeld) {
                            bazarish::log::info("i2p: destination {} is still held by the router; "
                                                "waiting for it to let go",
                                tag_.named());
                            toldHeld = true;
                        }
                    } else if (error.result() == sam::Result::eNoRouter
                        || error.result() == sam::Result::eConnectionLost) {
                        if (!toldSilent) {
                            bazarish::log::info("i2p: the router is not answering; "
                                                "destination {} waits for it",
                                tag_.named());
                            toldSilent = true;
                        }
                    } else {
                        throw;
                    }
                }
                std::unique_lock<std::mutex> lock(mutex_);
                if (ready_.wait_for(lock, kRouterRetry, [this] { return stopped_.load(); })) {
                    return false;
                }
            }
        } catch (const std::exception& error) {
            const std::lock_guard<std::mutex> lock(mutex_);
            failure_ = error.what();
            bazarish::log::warn("i2p: destination {} did not come up: {}",
                tag_.named(), failure_);
        }
        ready_.notify_all();
        stateSignal->changed();
        const std::lock_guard<std::mutex> lock(mutex_);
        return session_ != nullptr;
    }

    bool awaitDrop()
    {
        std::shared_ptr<sam::Session> session;
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            session = session_;
        }
        if (session == nullptr) {
            return false;
        }
        const auto gone = [this, &session]() { return stopped_.load() || !session->alive(); };
        while (!stateSignal->waitUntil(
            std::chrono::steady_clock::now() + kSessionWatch, std::stop_token(), gone)) {
        }
        if (stopped_) {
            return false;
        }
        const std::lock_guard<std::mutex> lock(mutex_);
        session_.reset();
        return true;
    }

    std::shared_ptr<sam::Session> waitForSession(const std::chrono::milliseconds timeout)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        const auto arrived = [this] {
            return session_ != nullptr || !failure_.empty() || stopped_;
        };
        if (!ready_.wait_for(lock, timeout, arrived)) {
            return nullptr;
        }
        return stopped_ ? nullptr : session_;
    }

    const sam::RouterAddress router_;
    const EndpointConfig config_;
    const std::string publicDestination_;
    const std::string hostAddress_;

    std::atomic<bool> stopped_{false};
    std::stop_source stopping_;

    mutable std::mutex mutex_;
    std::condition_variable ready_;
    std::shared_ptr<sam::Session> session_;
    std::vector<std::weak_ptr<sam::Stream>> open_;
    std::string failure_;
    DestTag tag_;
    std::thread builder_;
};

class SamEndpointTorrents final : public SamTorrentSource {
public:
    explicit SamEndpointTorrents(std::shared_ptr<SamEndpoint> endpoint) : endpoint_(std::move(endpoint)) {}

    bool ready() const override { return endpoint_->ready(); }
    std::shared_ptr<sam::Session> session() const override { return endpoint_->session(); }
    std::unique_ptr<sam::Stream> accept(std::string& peerBase64, const std::chrono::seconds timeout) override
    {
        return endpoint_->acceptStream(peerBase64, timeout);
    }
    void stop() override { endpoint_->stop(); }

private:
    const std::shared_ptr<SamEndpoint> endpoint_;
};

class SamRouter final : public backend::RouterBackend {
public:
    explicit SamRouter(const RouterConfig& config) : address_(addressOf(config))
    {
        start();
        prober_ = std::jthread([this](const std::stop_token& stop) { probeLoop(stop); });
    }

    Capabilities capabilities() const override
    {
        return Capabilities{};
    }

    void start() override
    {
        (void)sam::probe(address_);
        {
            const std::lock_guard<std::mutex> lock(probeMutex_);
            probedAt_ = std::chrono::steady_clock::now();
        }
        running_ = true;
        reachable_ = true;
        bazarish::log::info("i2p: using the router at {}:{} over SAM", address_.host,
            address_.controlPort);
    }

    void stop() override
    {
        running_ = false;
        reachable_ = false;
    }

    bool running() const override { return running_; }

    // Nothing tells when a SAM bridge starts answering: a probe answers now or the wait fails.
    bool waitReady(
        const std::chrono::steady_clock::time_point deadline, const std::stop_token& stop) override
    {
        if (!running_) {
            return false;
        }
        const StopWake wake(stop, probeMutex_, probeMoved_);
        std::unique_lock<std::mutex> lock(probeMutex_);
        askProbeLocked();
        return probeMoved_.wait_until(lock, stop, deadline, [this]() { return !probeAsked_; }) && reachable_;
    }

    bool ready() const override
    {
        if (!running_) {
            return false;
        }
        const std::lock_guard<std::mutex> lock(probeMutex_);
        askProbeLocked();
        return reachable_;
    }

    int knownRouters() const override { notWithAnExternalRouter("the netDb count"); }
    int floodfills() const override { notWithAnExternalRouter("the floodfill count"); }
    int transitTunnels() const override { notWithAnExternalRouter("transit tunnels"); }
    int inboundTunnels() const override { notWithAnExternalRouter("tunnel counts"); }
    int outboundTunnels() const override { notWithAnExternalRouter("tunnel counts"); }

    std::vector<TransportPeer> transportPeers() const override
    {
        notWithAnExternalRouter("the transport peer list");
    }

    std::vector<LocalDestination> localDestinations() const override
    {
        std::vector<LocalDestination> destinations;
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const std::weak_ptr<SamEndpoint>& held : endpoints_) {
            const std::shared_ptr<SamEndpoint> endpoint = held.lock();
            if (endpoint == nullptr) {
                continue;
            }
            LocalDestination entry;
            entry.label = endpoint->label();
            entry.accountLabel = endpoint->accountLabel();
            entry.host = endpoint->routingHost();
            entry.published = endpoint->published();
            entry.ready = endpoint->ready();
            destinations.push_back(std::move(entry));
        }
        return destinations;
    }

    std::optional<DestinationDetail> destinationDetail(const std::string&) const override
    {
        notWithAnExternalRouter("a destination's tunnels and lease sets");
    }

    LeaseSetRefresh refreshLeaseSet(const std::string&, const std::string&) override
    {
        notWithAnExternalRouter("refreshing a lease set");
    }

    void setSocksProxy(const std::string&, int) override
    {
        notWithAnExternalRouter("the clearnet proxy");
    }

    void setReseedUrls(const std::vector<std::string>&) override
    {
        notWithAnExternalRouter("a reseed");
    }

    ReseedState reseedState() const override
    {
        notWithAnExternalRouter("a reseed");
    }

    ProxyState proxyState() const override { notWithAnExternalRouter("the clearnet proxy"); }

    std::shared_ptr<backend::EndpointBackend> createEndpoint(
        const EndpointConfig& config) override
    {
        EndpointConfig filled = config;
        if (!filled.keys.has_value()) {
            filled.keys = Keys::generate();
        }
        auto endpoint = std::make_shared<SamEndpoint>(address_, filled);
        const std::lock_guard<std::mutex> lock(mutex_);
        std::erase_if(endpoints_,
            [](const std::weak_ptr<SamEndpoint>& held) { return held.expired(); });
        endpoints_.push_back(endpoint);
        return endpoint;
    }

    std::shared_ptr<TorrentHost> openTorrents(const TorrentHostConfig& config, const Keys& keys) override
    {
        EndpointConfig endpoint;
        endpoint.keys = keys;
        endpoint.privacy = config.privacy;
        endpoint.label = config.label;
        endpoint.accountLabel = config.accountLabel;
        // Peers and trackers find a torrent's destination by its own b32.
        endpoint.blinded = false;
        const auto opened = std::static_pointer_cast<SamEndpoint>(createEndpoint(endpoint));
        std::shared_ptr<SamTorrentLane> lane;
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            if (torrentLane_ == nullptr) {
                torrentLane_ = std::make_shared<SamTorrentLane>();
            }
            lane = torrentLane_;
        }
        return makeSamTorrentHost(std::make_shared<SamEndpointTorrents>(opened), address_, keys.publicBase64(),
            config, std::move(lane));
    }

    void retagTorrents(const TorrentHost& host, std::string label, std::string accountLabel) override
    {
        const std::string address = host.host();
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const std::weak_ptr<SamEndpoint>& held : endpoints_) {
            const std::shared_ptr<SamEndpoint> mine = held.lock();
            if (mine != nullptr && mine->routingHost() == address) {
                mine->retag(std::move(label), std::move(accountLabel));
                return;
            }
        }
        throw std::logic_error("bazarish::i2p: the router holds no such torrent host");
    }

    void retagEndpoint(const backend::EndpointBackend& endpoint, std::string label,
        std::string accountLabel) override
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const std::weak_ptr<SamEndpoint>& held : endpoints_) {
            const std::shared_ptr<SamEndpoint> mine = held.lock();
            if (mine != nullptr && mine.get() == &endpoint) {
                mine->retag(std::move(label), std::move(accountLabel));
                return;
            }
        }
    }

private:
    void askProbeLocked() const
    {
        if (!probeAsked_ && std::chrono::steady_clock::now() - probedAt_ >= kProbeInterval) {
            probeAsked_ = true;
            probeMoved_.notify_all();
        }
    }

    void probeLoop(const std::stop_token& stop)
    {
        const StopWake wake(stop, probeMutex_, probeMoved_);
        std::unique_lock<std::mutex> lock(probeMutex_);
        while (probeMoved_.wait(lock, stop, [this]() { return probeAsked_; })) {
            lock.unlock();
            bool answered = true;
            try {
                (void)sam::probe(address_, stop);
            } catch (const std::exception& error) {
                if (stop.stop_requested()) {
                    return;
                }
                bazarish::log::warn("i2p: the router at {}:{} did not answer: {}", address_.host,
                    address_.controlPort, error.what());
                answered = false;
            }
            lock.lock();
            const bool moved = reachable_.exchange(answered) != answered;
            probedAt_ = std::chrono::steady_clock::now();
            probeAsked_ = false;
            probeMoved_.notify_all();
            if (moved) {
                lock.unlock();
                stateSignal->changed();
                lock.lock();
            }
        }
    }

    const sam::RouterAddress address_;
    std::atomic<bool> running_{false};
    mutable std::mutex probeMutex_;
    mutable std::condition_variable_any probeMoved_;
    mutable std::atomic<bool> reachable_{false};
    mutable std::chrono::steady_clock::time_point probedAt_{};
    mutable bool probeAsked_ = false;

    mutable std::mutex mutex_;
    std::vector<std::weak_ptr<SamEndpoint>> endpoints_;
    std::shared_ptr<SamTorrentLane> torrentLane_;
    std::jthread prober_;
};

}  // namespace

namespace backend {

std::unique_ptr<RouterBackend> makeSamRouter(const RouterConfig& config)
{
    return std::make_unique<SamRouter>(config);
}

}  // namespace backend

}  // namespace bazarish::i2p
