// Bazarish project (c) 2026
#include "SamTorrents.hpp"
#include "I2pTorrentsEmbedded.hpp"

#include "bazarish/Log.hpp"

#include <algorithm>
#include <atomic>
#include <deque>
#include <functional>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <utility>

#include <boost/asio.hpp>

#include "Identity.h"
#include "Streaming.h"
#include "TorrentsNetwork.h"

namespace i2pd = ::i2p;

namespace bazarish::i2p {

namespace {

constexpr auto kAcceptWait = std::chrono::seconds(30);
constexpr char kLineEnd = '\n';
constexpr char kCarriageReturn = '\r';
constexpr std::size_t kMaxReplyBytes = 8192;
constexpr std::string_view kB32Suffix = ".b32.i2p";
constexpr std::string_view kHelloReply = "HELLO REPLY";
constexpr std::string_view kStreamStatus = "STREAM STATUS";

using Tcp = boost::asio::ip::tcp;
using StreamHandler = i2pd::torrents::TorrentsNetwork::StreamHandler;

i2pd::data::IdentHash identHashOf(const std::string& base64)
{
    i2pd::data::IdentityEx identity;
    if (identity.FromBase64(base64) == 0) {
        throw std::invalid_argument("not an I2P destination: " + base64);
    }
    return identity.GetIdentHash();
}

class SamTorrentsStream final : public i2pd::torrents::TorrentsStream,
                                public std::enable_shared_from_this<SamTorrentsStream> {
public:
    SamTorrentsStream(Tcp::socket socket, boost::asio::io_context& service,
        const std::optional<i2pd::data::IdentHash> remote, const bool incoming, std::string early)
        : service_(service)
        , socket_(std::move(socket))
        , receiveTimer_(service)
        , remote_(remote)
        , incoming_(incoming)
        , early_(std::move(early))
    {
    }

    boost::asio::io_context& GetService() override { return service_; }
    std::optional<i2pd::data::IdentHash> GetRemoteIdentHash() const override { return remote_; }
    i2pd::stream::StreamStatus GetStatus() const override { return status_; }
    bool IsIncoming() const override { return incoming_; }

    void AsyncReceive(boost::asio::mutable_buffer buffer, Handler handler, const int timeout,
        const std::size_t minSize) override
    {
        boost::asio::post(service_, [self = shared_from_this(), buffer, handler = std::move(handler), timeout,
                                        minSize]() mutable { self->receive(buffer, std::move(handler), timeout, minSize); });
    }

    std::size_t ReadSome(std::uint8_t* const buf, const std::size_t len) override
    {
        return takeEarly(buf, len);
    }

    void AsyncSend(const std::uint8_t* const buf, const std::size_t len, Handler handler) override
    {
        if (len == 0) {
            boost::asio::post(service_, [handler = std::move(handler)]() { handler(boost::system::error_code(), 0); });
            return;
        }
        Send(std::make_shared<i2pd::stream::SendBuffer>(buf, len, i2pd::stream::SendHandler(std::move(handler))));
    }

    void Send(std::shared_ptr<i2pd::stream::SendBuffer> buffer) override
    {
        boost::asio::post(service_, [self = shared_from_this(), buffer = std::move(buffer)]() mutable {
            if (buffer == nullptr) {
                return;
            }
            if (self->status_ != i2pd::stream::eStreamStatusOpen) {
                buffer->Cancel();
                return;
            }
            self->sending_.push_back(std::move(buffer));
            if (self->sending_.size() == 1) {
                self->sendFront();
            }
        });
    }

    void Close() override
    {
        boost::asio::post(service_, [self = shared_from_this()]() {
            if (self->status_ != i2pd::stream::eStreamStatusOpen) {
                return;
            }
            if (self->sending_.empty()) {
                self->closeNow();
            } else {
                self->status_ = i2pd::stream::eStreamStatusClosing;
            }
        });
    }

    void AsyncClose() override { Close(); }

private:
    std::size_t takeEarly(std::uint8_t* const buf, const std::size_t len)
    {
        const std::size_t taken = std::min(len, early_.size());
        std::copy_n(early_.begin(), taken, buf);
        early_.erase(0, taken);
        return taken;
    }

    void receive(const boost::asio::mutable_buffer buffer, Handler handler, const int timeout, const std::size_t minSize)
    {
        if (buffer.size() == 0) {
            handler(boost::system::error_code(), 0);
            return;
        }
        if (!early_.empty()) {
            handler(boost::system::error_code(), takeEarly(static_cast<std::uint8_t*>(buffer.data()), buffer.size()));
            return;
        }
        if (status_ != i2pd::stream::eStreamStatusOpen) {
            handler(boost::asio::error::eof, 0);
            return;
        }
        const std::uint64_t round = ++receiveRound_;
        timedOut_ = false;
        armReceiveTimer(round, timeout);
        boost::asio::async_read(socket_, buffer, boost::asio::transfer_at_least(std::min(std::max<std::size_t>(minSize, 1), buffer.size())),
            [self = shared_from_this(), handler = std::move(handler)](
                const boost::system::error_code& ec, const std::size_t received) mutable {
                ++self->receiveRound_;
                self->receiveTimer_.cancel();
                const bool timedOut = self->timedOut_ && ec == boost::asio::error::operation_aborted;
                if (ec && !timedOut) {
                    self->status_ = i2pd::stream::eStreamStatusClosed;
                }
                if (received > 0) {
                    handler(boost::system::error_code(), received);
                } else if (timedOut) {
                    handler(boost::asio::error::timed_out, 0);
                } else {
                    handler(ec, 0);
                }
            });
    }

    // A cancel aborts a write too, so the receive waits on while a write is under way.
    void armReceiveTimer(const std::uint64_t round, const int timeout)
    {
        receiveTimer_.expires_after(std::chrono::seconds(std::max(timeout, 0)));
        receiveTimer_.async_wait([self = shared_from_this(), round, timeout](const boost::system::error_code& ec) {
            if (ec || round != self->receiveRound_) {
                return;
            }
            if (!self->sending_.empty()) {
                self->armReceiveTimer(round, timeout);
                return;
            }
            self->timedOut_ = true;
            boost::system::error_code ignored;
            (void)self->socket_.cancel(ignored);
        });
    }

    void sendFront()
    {
        const std::shared_ptr<i2pd::stream::SendBuffer>& front = sending_.front();
        boost::asio::async_write(socket_, boost::asio::buffer(front->GetRemaningBuffer(), front->GetRemainingSize()),
            [self = shared_from_this()](const boost::system::error_code& ec, std::size_t) {
                if (ec) {
                    self->closeNow();
                    return;
                }
                // The buffer's own handler runs as the buffer goes.
                self->sending_.pop_front();
                if (!self->sending_.empty()) {
                    self->sendFront();
                } else if (self->status_ == i2pd::stream::eStreamStatusClosing) {
                    self->closeNow();
                }
            });
    }

    void closeNow()
    {
        status_ = i2pd::stream::eStreamStatusClosed;
        boost::system::error_code ignored;
        (void)socket_.shutdown(Tcp::socket::shutdown_both, ignored);
        (void)socket_.close(ignored);
        receiveTimer_.cancel();
        std::deque<std::shared_ptr<i2pd::stream::SendBuffer>> unsent;
        unsent.swap(sending_);
        for (const std::shared_ptr<i2pd::stream::SendBuffer>& buffer : unsent) {
            buffer->Cancel();
        }
    }

    boost::asio::io_context& service_;
    Tcp::socket socket_;
    boost::asio::steady_timer receiveTimer_;
    const std::optional<i2pd::data::IdentHash> remote_;
    const bool incoming_;
    std::string early_;
    std::atomic<i2pd::stream::StreamStatus> status_{i2pd::stream::eStreamStatusOpen};
    std::uint64_t receiveRound_ = 0;
    bool timedOut_ = false;
    std::deque<std::shared_ptr<i2pd::stream::SendBuffer>> sending_;
};

// STREAM CONNECT on a socket of its own: the bridge answers, then the socket carries the stream.
class SamDial final : public std::enable_shared_from_this<SamDial> {
public:
    SamDial(boost::asio::io_context& service, const sam::RouterAddress& router, std::string sessionId,
        std::string destination, const std::optional<i2pd::data::IdentHash> remote, StreamHandler complete)
        : service_(service)
        , socket_(service)
        , bridge_(boost::asio::ip::make_address(router.host), router.controlPort)
        , sessionId_(std::move(sessionId))
        , destination_(std::move(destination))
        , remote_(remote)
        , replies_(kMaxReplyBytes)
        , complete_(std::move(complete))
    {
    }

    void start()
    {
        socket_.async_connect(bridge_, [self = shared_from_this()](const boost::system::error_code& ec) {
            if (ec) {
                self->fail("no router: " + ec.message());
                return;
            }
            self->say(sam::helloLine(), kHelloReply, [self]() {
                self->say(sam::streamConnectLine(self->sessionId_, self->destination_), kStreamStatus,
                    [self]() { self->succeed(); });
            });
        });
    }

private:
    void say(std::string line, const std::string_view expected, std::function<void()> next)
    {
        said_ = std::move(line);
        boost::asio::async_write(socket_, boost::asio::buffer(said_),
            [self = shared_from_this(), expected, next = std::move(next)](
                const boost::system::error_code& ec, std::size_t) mutable {
                if (ec) {
                    self->fail(ec.message());
                    return;
                }
                boost::asio::async_read_until(self->socket_, self->replies_, kLineEnd,
                    [self, expected, next = std::move(next)](const boost::system::error_code& ec, const std::size_t length) {
                        if (ec) {
                            self->fail(ec.message());
                            return;
                        }
                        const auto begin = boost::asio::buffers_begin(self->replies_.data());
                        std::string reply(begin, begin + static_cast<std::ptrdiff_t>(length));
                        self->replies_.consume(length);
                        while (!reply.empty() && (reply.back() == kLineEnd || reply.back() == kCarriageReturn)) {
                            reply.pop_back();
                        }
                        try {
                            sam::checkReply(reply, std::string(expected));
                        } catch (const sam::Error& error) {
                            self->fail(error.what());
                            return;
                        }
                        next();
                    });
            });
    }

    void succeed()
    {
        const auto begin = boost::asio::buffers_begin(replies_.data());
        std::string early(begin, begin + static_cast<std::ptrdiff_t>(replies_.size()));
        complete_(std::make_shared<SamTorrentsStream>(std::move(socket_), service_, remote_, false, std::move(early)));
    }

    void fail(const std::string& why)
    {
        bazarish::log::info("torrents: no stream to {}: {}", destination_, why);
        complete_(nullptr);
    }

    boost::asio::io_context& service_;
    Tcp::socket socket_;
    const Tcp::endpoint bridge_;
    const std::string sessionId_;
    const std::string destination_;
    const std::optional<i2pd::data::IdentHash> remote_;
    boost::asio::streambuf replies_;
    std::string said_;
    const StreamHandler complete_;
};

class SamTorrentsNetwork final : public i2pd::torrents::TorrentsNetwork {
public:
    SamTorrentsNetwork(std::shared_ptr<SamTorrentSource> source, sam::RouterAddress router,
        const std::string& publicBase64, std::shared_ptr<SamTorrentLane> lane)
        : source_(std::move(source))
        , router_(std::move(router))
        , identity_(std::make_shared<i2pd::data::IdentityEx>())
        , lane_(std::move(lane))
    {
        if (identity_->FromBase64(publicBase64) == 0) {
            throw std::invalid_argument("not an I2P destination: " + publicBase64);
        }
    }

    ~SamTorrentsNetwork() override { join(); }

    boost::asio::io_context& GetService() override { return lane_->service(); }
    std::shared_ptr<const i2pd::data::IdentityEx> GetIdentity() const override { return identity_; }

    void CreateStream(StreamHandler complete, std::shared_ptr<const i2pd::client::Address> address, uint16_t) override
    {
        const std::shared_ptr<sam::Session> session = source_->session();
        if (session == nullptr || address == nullptr) {
            boost::asio::post(lane_->service(), [complete = std::move(complete)]() { complete(nullptr); });
            return;
        }
        std::optional<i2pd::data::IdentHash> remote;
        std::string destination;
        if (address->IsIdentHash()) {
            remote = address->identHash;
            destination = address->identHash.ToBase32() + std::string(kB32Suffix);
        } else {
            destination = address->blindedPublicKey->ToB33() + std::string(kB32Suffix);
        }
        std::make_shared<SamDial>(lane_->service(), router_, session->id(), std::move(destination), remote,
            std::move(complete))
            ->start();
    }

    void AcceptStreams(StreamHandler acceptor) override
    {
        {
            const std::lock_guard<std::mutex> lock(acceptorMutex_);
            if (accepting_.joinable()) {
                return;
            }
            acceptor_ = std::move(acceptor);
        }
        accepting_ = std::thread([this]() { acceptLoop(); });
    }

    void StopAcceptingStreams() override
    {
        const std::lock_guard<std::mutex> lock(acceptorMutex_);
        acceptor_ = nullptr;
    }

    // The source stops first: a waiting accept returns once it has.
    void join()
    {
        StopAcceptingStreams();
        if (accepting_.joinable()) {
            accepting_.join();
        }
    }

private:
    bool accepting() const
    {
        const std::lock_guard<std::mutex> lock(acceptorMutex_);
        return acceptor_ != nullptr;
    }

    void acceptLoop()
    {
        while (accepting()) {
            std::string peer;
            std::unique_ptr<sam::Stream> stream;
            try {
                stream = source_->accept(peer, kAcceptWait);
            } catch (const std::exception& error) {
                bazarish::log::warn("torrents: {} takes no peers: {}", identity_->GetIdentHash().ToBase32(), error.what());
                return;
            }
            if (stream == nullptr) {
                continue;
            }
            std::optional<i2pd::data::IdentHash> remote;
            try {
                remote = identHashOf(peer);
            } catch (const std::invalid_argument& error) {
                bazarish::log::warn("torrents: an incoming stream dropped: {}", error.what());
                continue;
            }
            auto socket = std::make_shared<Tcp::socket>(lane_->service());
            socket->assign(Tcp::v4(), static_cast<Tcp::socket::native_handle_type>(stream->release()));
            boost::asio::post(lane_->service(), [this, socket, remote]() {
                StreamHandler acceptor;
                {
                    const std::lock_guard<std::mutex> lock(acceptorMutex_);
                    acceptor = acceptor_;
                }
                if (acceptor == nullptr) {
                    return;
                }
                acceptor(
                    std::make_shared<SamTorrentsStream>(std::move(*socket), lane_->service(), remote, true, std::string()));
            });
        }
    }

    const std::shared_ptr<SamTorrentSource> source_;
    const sam::RouterAddress router_;
    const std::shared_ptr<i2pd::data::IdentityEx> identity_;
    const std::shared_ptr<SamTorrentLane> lane_;
    mutable std::mutex acceptorMutex_;
    StreamHandler acceptor_;
    std::thread accepting_;
};

}  // namespace

SamTorrentLane::SamTorrentLane()
    : service_(std::make_shared<boost::asio::io_context>())
    , work_(boost::asio::make_work_guard(*service_))
    , thread_([service = service_]() { service->run(); })
{
}

SamTorrentLane::~SamTorrentLane()
{
    work_.reset();
    service_->stop();
    if (thread_.get_id() == std::this_thread::get_id()) {
        // ownership: allowed - the thread holds its io_context, so a lane released by its own handler ends safely
        thread_.detach();
    } else {
        thread_.join();
    }
}

std::shared_ptr<TorrentHost> makeSamTorrentHost(std::shared_ptr<SamTorrentSource> source,
    sam::RouterAddress router, const std::string& publicBase64, const TorrentHostConfig& config,
    std::shared_ptr<SamTorrentLane> lane)
{
    const auto network = std::make_shared<SamTorrentsNetwork>(source, std::move(router), publicBase64, lane);
    // The last post runs after every accepted stream already posted, so the engine outlives them.
    auto close = [source, network, lane](std::shared_ptr<const void> engine) {
        source->stop();
        network->join();
        boost::asio::post(lane->service(), [engine, lane]() {});
    };
    return makeNetworkTorrentHost(network, config, [source]() { return source->ready(); }, std::move(close));
}

}  // namespace bazarish::i2p
