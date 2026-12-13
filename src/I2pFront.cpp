// Bazarish project (c) 2026
#include "bazarish/I2pFront.hpp"

#include "bazarish/Bytes.hpp"
#include "bazarish/Log.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <exception>

namespace bazarish {

namespace {

constexpr std::size_t kPumpBufferBytes = 32 * 1024;
constexpr std::chrono::seconds kDrainFor{60};

// The fd stays the caller's to close, so a stop from outside can shut it while this runs.
template <typename Stream>
void relay(Stream& stream, const int fd)
{
    std::size_t fromClient = 0;
    std::size_t toClient = 0;
    std::mutex closing;
    std::condition_variable closed;
    bool clientClosed = false;
    std::thread inbound([&stream, fd, &fromClient, &closing, &closed, &clientClosed]() {
        std::array<unsigned char, kPumpBufferBytes> buffer{};
        bool open = true;
        while (open) {
            const std::size_t read = stream.readSome(buffer);
            if (read == 0) {
                break;
            }
            fromClient += read;
            std::size_t written = 0;
            while (written < read) {
                const ssize_t n
                    = ::send(fd, &buffer[written], read - written, MSG_NOSIGNAL);
                if (n <= 0) {
                    open = false;
                    break;
                }
                written += static_cast<std::size_t>(n);
            }
        }
        ::shutdown(fd, SHUT_WR);
        {
            const std::lock_guard<std::mutex> lock(closing);
            clientClosed = true;
        }
        closed.notify_one();
    });

    std::array<unsigned char, kPumpBufferBytes> buffer{};
    while (true) {
        const ssize_t n = ::read(fd, buffer.data(), buffer.size());
        if (n <= 0) {
            break;
        }
        try {
            stream.writeAll(ByteView(buffer).first(static_cast<std::size_t>(n)));
            toClient += static_cast<std::size_t>(n);
        } catch (const std::exception& error) {
            bazarish::log::debug("i2p relay: write to client failed: {}", error.what());
            break;
        }
    }
    {
        std::unique_lock<std::mutex> lock(closing);
        closed.wait_for(lock, kDrainFor, [&clientClosed]() { return clientClosed; });
    }
    stream.close();
    ::shutdown(fd, SHUT_RD);
    inbound.join();
    bazarish::log::debug("i2p relay done: {} bytes in, {} bytes out", fromClient, toClient);
}

constexpr std::chrono::seconds kAcceptSlice{30};
constexpr std::size_t kMaxPumpsInFlight = 256;

int connectLocal(const std::string& host, const int port)
{
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<std::uint16_t>(port));
    if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1
        || ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

i2p::EndpointConfig endpointConfig(const i2p::Keys& keys, const bool blinded)
{
    i2p::EndpointConfig config;
    config.keys = keys;
    config.privacy = i2p::Privacy::eMax;
    config.tunnelQuantity = i2p::kServerTunnelQuantity;
    config.published = true;
    config.blinded = blinded;
    return config;
}

}  // namespace

I2pFront::I2pFront(
    i2p::Router& router, const i2p::Keys& keys, std::string localHost, const int localPort, const bool blinded)
    : localHost_(std::move(localHost))
    , localPort_(localPort)
    , endpoint_(router.createEndpoint(endpointConfig(keys, blinded)))
{
    acceptThread_ = std::thread([this] { acceptLoop(); });
}

I2pFront::I2pFront(std::shared_ptr<i2p::Endpoint> endpoint, std::string localHost, const int localPort)
    : localHost_(std::move(localHost)), localPort_(localPort), endpoint_(std::move(endpoint))
{
    acceptThread_ = std::thread([this] { acceptLoop(); });
}

I2pFront::~I2pFront()
{
    stop();
}

std::string I2pFront::host() const
{
    return endpoint_->routingHost();
}

bool I2pFront::ready() const
{
    return endpoint_->ready();
}

bool I2pFront::lost() const
{
    return endpoint_->lost();
}

void I2pFront::stop()
{
    running_ = false;
    endpoint_->stop();
    if (acceptThread_.joinable()) {
        acceptThread_.join();
    }
    (void)reapPumps(true);
}

std::size_t I2pFront::reapPumps(const bool all)
{
    std::list<Pump> done;
    std::size_t left = 0;
    {
        const std::lock_guard lock(pumpsMutex_);
        for (auto it = pumps_.begin(); it != pumps_.end();) {
            if (all || it->finished->load()) {
                done.splice(done.end(), pumps_, it++);
            } else {
                ++it;
            }
        }
        left = pumps_.size();
    }
    for (Pump& gone : done) {
        if (!gone.finished->load()) {
            gone.stream->close();
            (void)::shutdown(gone.fd, SHUT_RDWR);
        }
        gone.thread.join();
        if (::close(gone.fd) != 0) {
            log::warn("i2p front: closing a pump's socket failed");
        }
    }
    return left;
}

void I2pFront::acceptLoop()
{
    while (running_) {
        std::string peer;
        std::unique_ptr<i2p::Stream> stream;
        try {
            stream = endpoint_->accept(peer, kAcceptSlice);
        } catch (const std::exception& error) {
            log::error("i2p front {}: takes no more streams: {}", endpoint_->routingHost(), error.what());
            return;
        }
        if (!stream) {
            continue;
        }
        if (reapPumps(false) >= kMaxPumpsInFlight) {
            log::warn("i2p front: {} streams in flight already; one refused", kMaxPumpsInFlight);
            stream->close();
            continue;
        }
        const int fd = connectLocal(localHost_, localPort_);
        if (fd < 0) {
            log::warn("i2p front: {}:{} refused a stream", localHost_, localPort_);
            stream->close();
            continue;
        }
        const std::shared_ptr<i2p::Stream> held = std::move(stream);
        const std::shared_ptr<std::atomic<bool>> finished = std::make_shared<std::atomic<bool>>(false);
        const std::lock_guard lock(pumpsMutex_);
        pumps_.push_back(Pump{std::thread([held, fd, finished] {
                                  relay(*held, fd);
                                  finished->store(true);
                              }),
            held, fd, finished});
    }
}

}  // namespace bazarish
