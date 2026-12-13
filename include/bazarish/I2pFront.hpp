// Bazarish project (c) 2026
#pragma once

#include "bazarish/I2p.hpp"

#include <atomic>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

namespace bazarish {

class I2pFront {
public:
    I2pFront(i2p::Router& router, const i2p::Keys& keys, std::string localHost, int localPort, bool blinded);
    I2pFront(std::shared_ptr<i2p::Endpoint> endpoint, std::string localHost, int localPort);
    ~I2pFront();
    I2pFront(const I2pFront&) = delete;
    I2pFront& operator=(const I2pFront&) = delete;

    std::string host() const;
    bool ready() const;
    bool lost() const;
    void stop();

private:
    struct Pump {
        std::thread thread;
        std::shared_ptr<i2p::Stream> stream;
        int fd = -1;
        std::shared_ptr<std::atomic<bool>> finished;
    };

    void acceptLoop();
    std::size_t reapPumps(bool all);

    const std::string localHost_;
    const int localPort_;
    std::shared_ptr<i2p::Endpoint> endpoint_;
    std::atomic<bool> running_{true};
    std::thread acceptThread_;
    std::mutex pumpsMutex_;
    std::list<Pump> pumps_;
};

}  // namespace bazarish
