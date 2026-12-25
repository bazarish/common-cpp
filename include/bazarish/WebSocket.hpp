// Bazarish project (c) 2026
#pragma once

#include "bazarish/HttpServer.hpp"

#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace bazarish::http {

class Socket {
public:
    virtual ~Socket() = default;

    virtual void send(std::vector<unsigned char> message) = 0;
    virtual std::size_t pending() const = 0;
    virtual void close() = 0;
    // Closes once every message sent before it is written.
    virtual void closeWhenSent() = 0;
    virtual bool open() const = 0;
    // Called once the link has been silent for a drawn wait; whatever is heard next answers it.
    virtual void setProbe(std::function<void()>) {}
    // A socket that probes draws the silence before its next probe afresh.
    virtual void redrawKeepalive() {}
    virtual void deviceWoke() {}
    // Told after each message leaves the queue, on the socket's own thread.
    virtual void setWritten(std::function<void()> written) = 0;
};

using SocketPtr = std::shared_ptr<Socket>;

struct SocketRoutes {
    std::function<std::optional<Response>(const Request&)> admit;
    std::function<void(const SocketPtr&, const Request&)> opened;
    std::function<void(const SocketPtr&, const std::vector<unsigned char>&)> message;
    std::function<void(const SocketPtr&)> closed;
    std::string subprotocol;
    std::chrono::seconds idleTimeout{45};
    // Nonzero: this side never pings, answers pings, and drops a socket silent this long.
    std::chrono::seconds silenceLimit{0};
    std::size_t maxMessageBytes = 64 * 1024;
};

}  // namespace bazarish::http
