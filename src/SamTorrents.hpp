// Bazarish project (c) 2026
#pragma once

#include "bazarish/I2pTorrents.hpp"
#include "bazarish/Sam.hpp"

#include <chrono>
#include <memory>
#include <string>
#include <thread>

#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>

namespace bazarish::i2p {

// What a SAM destination lends the torrents that run on it.
class SamTorrentSource {
public:
    virtual ~SamTorrentSource() = default;

    virtual bool ready() const = 0;
    // Null while the router holds no session for it.
    virtual std::shared_ptr<sam::Session> session() const = 0;
    // Null when nothing came within timeout or the destination stopped.
    virtual std::unique_ptr<sam::Stream> accept(std::string& peerBase64, std::chrono::seconds timeout) = 0;
    // Wakes a waiting accept for good.
    virtual void stop() = 0;
};

// The thread the torrents of one SAM router run on.
class SamTorrentLane {
public:
    SamTorrentLane();
    ~SamTorrentLane();

    SamTorrentLane(const SamTorrentLane&) = delete;
    SamTorrentLane& operator=(const SamTorrentLane&) = delete;

    boost::asio::io_context& service() { return *service_; }

private:
    const std::shared_ptr<boost::asio::io_context> service_;
    boost::asio::executor_work_guard<boost::asio::io_context::executor_type> work_;
    std::thread thread_;
};

std::shared_ptr<TorrentHost> makeSamTorrentHost(std::shared_ptr<SamTorrentSource> source,
    sam::RouterAddress router, const std::string& publicBase64, const TorrentHostConfig& config,
    std::shared_ptr<SamTorrentLane> lane);

}  // namespace bazarish::i2p
