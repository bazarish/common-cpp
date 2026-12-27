// Bazarish project (c) 2026
#pragma once

#include "TestUtil.hpp"

#include <bazarish/Sam.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace bazarish::samtest {

inline const std::string kDestination
    = "GmVBArK-6asEg1BTOKbZ9O7c9VFbbm6g4TVPBrmuNyIcD0t-2kEJy39~dawKvPQsNJyTLK5eJi1S8jadM~z"
      "TNEpb5KHKLw6dXxgnWHw2rOVl5MXT7a96ovHhfkiaiSQQc4HIwQJhOg6hwbbhwNNs-QBLA47l5g9008tq1m"
      "Q8mhew8oiNH1ssI6vHdYkE2KdMwk1ppZ15Cyy4qe~sxAhpdvdcrJg~4VGd~flv2Zb3xQRjpcXkIWtSk0b7G"
      "6NOJm0EHXjxMFjA4LaktYebwpl1uOX-s4Qs6NMJOHUZ0JMfNUn8TYgzd70hHjXwyhnPh7Hk~cshRcI5Veh8"
      "tGU7xiEPdYezb6BSV1JalzJ7BHRqVjE6nAnlWDXZnjt1Av9USy1Kh7NvoFJXUlqXMnsEdGpWMTqcCeVYNdm"
      "eO3UC~1RLLUqHs2-gUldSWpcyewR0alYxOpwJ5Vg12Z47dQL~VEstSkf0nWn19OasjC6~ojqwvCfoe9asYV"
      "cikv94jT~PdFrxBQAEAAcAAA==";
inline const std::string kPrivateKeys = kDestination + "cHJpdmF0ZQ==";

inline constexpr int kPollSliceMs = 50;
inline constexpr int kWaitSeconds = 20;

inline std::string readLine(const int fd)
{
    std::string line;
    while (true) {
        char c = 0;
        const ssize_t got = ::read(fd, &c, 1);
        if (got <= 0) {
            return line;
        }
        if (c == '\n') {
            return line;
        }
        line.push_back(c);
    }
}

inline void writeAll(const int fd, const std::string& text)
{
    std::size_t sent = 0;
    while (sent < text.size()) {
        const ssize_t written = ::write(fd, text.data() + sent, text.size() - sent);
        if (written <= 0) {
            return;
        }
        sent += static_cast<std::size_t>(written);
    }
}

inline bool contains(const std::string& text, const std::string& part)
{
    return text.find(part) != std::string::npos;
}

inline std::string valueOf(const std::string& line, const std::string& key)
{
    const std::size_t at = line.find(key + "=");
    if (at == std::string::npos) {
        return {};
    }
    const std::size_t from = at + key.size() + 1;
    const std::size_t to = line.find(' ', from);
    return line.substr(from, to == std::string::npos ? std::string::npos : to - from);
}

class FakeRouter {
public:
    FakeRouter() : FakeRouter(0, 0) {}

    FakeRouter(const std::uint16_t controlPort, const std::uint16_t datagramPort)
        : controlPort_(controlPort)
        , udpPort_(datagramPort)
    {
        listener_ = openLoopbackListener(controlPort_);
        udp_ = openLoopbackDatagramSocket(udpPort_);
        acceptor_ = std::thread([this]() { acceptLoop(); });
    }

    ~FakeRouter()
    {
        stopping_ = true;
        ::shutdown(listener_, SHUT_RDWR);
        ::close(listener_);
        if (acceptor_.joinable()) {
            acceptor_.join();
        }
        dropConnections();
        for (std::thread& worker : workers_) {
            if (worker.joinable()) {
                worker.join();
            }
        }
        ::close(udp_);
    }

    FakeRouter(const FakeRouter&) = delete;
    FakeRouter& operator=(const FakeRouter&) = delete;

    sam::RouterAddress address() const
    {
        return sam::RouterAddress{"127.0.0.1", controlPort_, udpPort_};
    }

    // The next sessions are refused the way a router refuses a destination it still holds.
    void holdDestination(const int times) { held_ = times; }

    // Every next session is refused for a cause that waiting does not cure.
    void refuseSessions() { refusing_ = true; }

    // The next sessions get no answer: the connection closes, as when the router goes down.
    void dropCreates(const int times) { dropped_ = times; }

    void muteOn(const std::string& prefix)
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        muted_ = prefix;
    }

    void refuseAccepts() { refusingAccepts_ = true; }

    void sayToSession(const std::string& text)
    {
        writeAll(control_, text);
    }

    void setStreamStatus(const std::string& line)
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        streamStatus_ = line;
    }

    std::vector<std::string> commands() const
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        return commands_;
    }

    std::string waitForCommand(const std::string& prefix, const int nth = 1)
    {
        for (int waited = 0; waited < kWaitSeconds * 1000 / kPollSliceMs; ++waited) {
            int seen = 0;
            for (const std::string& line : commands()) {
                if (line.starts_with(prefix) && ++seen == nth) {
                    return line;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(kPollSliceMs));
        }
        return {};
    }

    void dropConnections()
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const int fd : live_) {
            ::shutdown(fd, SHUT_RDWR);
        }
        live_.clear();
        for (const int fd : acceptors_) {
            ::close(fd);
        }
        acceptors_.clear();
    }

    // An incoming stream that closes before it names its peer.
    void deliverBroken()
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        pending_.emplace_back(std::nullopt);
        handOverLocked();
    }

    void keepIncomingOpen() { keeping_ = true; }

    // As when i2pd closes a stream with bytes still unread.
    void resetIncoming()
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const int fd : kept_) {
            const linger abortive{1, 0};
            CHECK(::setsockopt(fd, SOL_SOCKET, SO_LINGER, &abortive, sizeof(abortive)) == 0);
            ::close(fd);
        }
        kept_.clear();
    }

    // Held back, as i2pd holds it, until an acceptor takes it.
    void deliverIncoming(const std::string& peer, const std::string& payload)
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        pending_.emplace_back(peer + "\n" + payload);
        handOverLocked();
    }

    std::string takeDatagram()
    {
        pollfd watched{};
        watched.fd = udp_;
        watched.events = POLLIN;
        if (::poll(&watched, 1, kWaitSeconds * 1000) <= 0) {
            return {};
        }
        std::string packet(kDatagramBufferBytes, '\0');
        const ssize_t got = ::recv(udp_, packet.data(), packet.size(), 0);
        if (got <= 0) {
            return {};
        }
        packet.resize(static_cast<std::size_t>(got));
        return packet;
    }

    // Forwarded exactly as i2pd forwards it.
    void forwardDatagram(const std::string& payload)
    {
        const std::uint16_t port = clientUdpPort_;
        CHECK(port != 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        const ssize_t sent = ::sendto(udp_, payload.data(), payload.size(), 0,
            reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
        CHECK(sent == static_cast<ssize_t>(payload.size()));
    }

    // The same bytes from another local socket, the way a stranger on the host would send them.
    void forwardDatagramFromElsewhere(const std::string& payload)
    {
        std::uint16_t unused = 0;
        const int stranger = openLoopbackDatagramSocket(unused);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(clientUdpPort_);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        const ssize_t sent = ::sendto(stranger, payload.data(), payload.size(), 0,
            reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
        CHECK(sent == static_cast<ssize_t>(payload.size()));
        ::close(stranger);
    }

private:
    static constexpr std::size_t kDatagramBufferBytes = 65536;

    static int openLoopbackListener(std::uint16_t& port)
    {
        const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        CHECK(fd >= 0);
        const int on = 1;
        CHECK(::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) == 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(::bind(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0);
        CHECK(::listen(fd, 16) == 0);
        port = boundPort(fd);
        return fd;
    }

    static int openLoopbackDatagramSocket(std::uint16_t& port)
    {
        const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        CHECK(fd >= 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(::bind(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0);
        port = boundPort(fd);
        return fd;
    }

    static std::uint16_t boundPort(const int fd)
    {
        sockaddr_in bound{};
        socklen_t length = sizeof(bound);
        CHECK(::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &length) == 0);
        return ntohs(bound.sin_port);
    }

    void acceptLoop()
    {
        while (!stopping_) {
            pollfd watched{};
            watched.fd = listener_;
            watched.events = POLLIN;
            if (::poll(&watched, 1, kPollSliceMs) <= 0) {
                continue;
            }
            const int fd = ::accept(listener_, nullptr, nullptr);
            if (fd < 0) {
                continue;
            }
            {
                const std::lock_guard<std::mutex> lock(mutex_);
                live_.push_back(fd);
                workers_.emplace_back([this, fd]() { serve(fd); });
            }
        }
    }

    void serve(const int fd)
    {
        while (!stopping_) {
            const std::string line = readLine(fd);
            if (line.empty()) {
                break;
            }
            {
                const std::lock_guard<std::mutex> lock(mutex_);
                commands_.push_back(line);
                if (!muted_.empty() && line.starts_with(muted_)) {
                    continue;
                }
            }
            if (line.starts_with("HELLO VERSION")) {
                writeAll(fd, "HELLO REPLY RESULT=OK VERSION=3.3\n");
            } else if (line.starts_with("SESSION CREATE")) {
                const std::string port = valueOf(line, "PORT");
                if (!port.empty()) {
                    clientUdpPort_ = static_cast<std::uint16_t>(std::stoi(port));
                }
                if (dropped_.load() > 0) {
                    --dropped_;
                    break;
                }
                if (held_.load() > 0) {
                    --held_;
                    writeAll(fd, "SESSION STATUS RESULT=DUPLICATED_DEST\n");
                    break;
                }
                if (refusing_.load()) {
                    writeAll(fd, "SESSION STATUS RESULT=I2P_ERROR MESSAGE=\"refused\"\n");
                    break;
                }
                writeAll(fd, "SESSION STATUS RESULT=OK DESTINATION=" + kPrivateKeys + "\n");
            } else if (line.starts_with("PONG")) {
                continue;
            } else if (line.starts_with("NAMING LOOKUP")) {
                control_ = fd;
                writeAll(fd, "NAMING REPLY RESULT=OK NAME=ME VALUE=" + kDestination + "\n");
            } else if (line.starts_with("STREAM ACCEPT") && refusingAccepts_.load()) {
                writeAll(fd, "STREAM STATUS RESULT=I2P_ERROR\n");
                break;
            } else if (line.starts_with("STREAM ACCEPT")) {
                writeAll(fd, "STREAM STATUS RESULT=OK\n");
                const std::lock_guard<std::mutex> lock(mutex_);
                acceptors_.push_back(fd);
                handOverLocked();
                return;
            } else if (line.starts_with("STREAM CONNECT")) {
                std::string status;
                {
                    const std::lock_guard<std::mutex> lock(mutex_);
                    status = streamStatus_;
                }
                writeAll(fd, status);
                if (status.find("RESULT=OK") == std::string::npos) {
                    break;
                }
                echo(fd);
                break;
            } else {
                writeAll(fd, "SESSION STATUS RESULT=I2P_ERROR MESSAGE=\"unknown command\"\n");
                break;
            }
        }
        ::close(fd);
    }

    void handOverLocked()
    {
        while (!acceptors_.empty() && !pending_.empty()) {
            const int fd = acceptors_.front();
            acceptors_.pop_front();
            const std::optional<std::string> incoming = pending_.front();
            pending_.pop_front();
            if (incoming.has_value()) {
                writeAll(fd, *incoming);
            }
            if (keeping_.load()) {
                kept_.push_back(fd);
                continue;
            }
            ::close(fd);
        }
    }

    void echo(const int fd)
    {
        std::string buffer(1024, '\0');
        while (!stopping_) {
            const ssize_t got = ::read(fd, buffer.data(), buffer.size());
            if (got <= 0) {
                return;
            }
            writeAll(fd, buffer.substr(0, static_cast<std::size_t>(got)));
        }
    }

    int listener_ = -1;
    int udp_ = -1;
    std::uint16_t controlPort_ = 0;
    std::uint16_t udpPort_ = 0;
    std::atomic<std::uint16_t> clientUdpPort_{0};
    std::atomic<bool> stopping_{false};
    std::atomic<int> held_{0};
    std::atomic<int> dropped_{0};
    std::atomic<bool> refusing_{false};
    std::atomic<bool> keeping_{false};
    std::atomic<bool> refusingAccepts_{false};
    std::atomic<int> control_{-1};
    std::thread acceptor_;
    mutable std::mutex mutex_;
    std::vector<std::thread> workers_;
    std::vector<int> live_;
    std::deque<int> acceptors_;
    std::vector<int> kept_;
    std::deque<std::optional<std::string>> pending_;
    std::vector<std::string> commands_;
    std::string muted_;
    std::string streamStatus_ = "STREAM STATUS RESULT=OK\n";
};

}  // namespace bazarish::samtest
