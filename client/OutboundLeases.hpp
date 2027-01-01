// Bazarish project (c) 2026
#pragma once

#include "OutboundCourier.hpp"

#include <bazarish/I2p.hpp>

#include <chrono>
#include <functional>
#include <condition_variable>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stop_token>
#include <string>
#include <thread>
#include <vector>

namespace bazarish::client {

inline constexpr std::chrono::seconds kLeaseMaxLife{3600};
inline constexpr std::chrono::seconds kLeaseIdleLife{600};
inline constexpr int kOutboundDestReadySeconds = 180;

// A swept shared address fails the next post to every group member.
bool leaseSpent(const std::string& key, std::chrono::steady_clock::time_point created,
    std::chrono::steady_clock::time_point lastUsed, std::chrono::steady_clock::time_point now);

enum class OutboundAddressing { eOnePerCorrespondent, eOneForAll };

std::string leaseKeyFor(OutboundAddressing addressing, bool ownAddress, const std::string& toDest);

class OutboundLeases {
public:
    OutboundLeases(bazarish::i2p::Router& router, std::string accountLabel);

    // Stops every leased address, so a send waiting on one gives up; nothing is leased after.
    void stop();
    bool prepare(const std::string& toDest, const std::string& peerName);
    std::shared_ptr<DeliveryStream> openStream(
        const std::string& toDest, std::chrono::seconds timeout);
    void release(const std::string& toDest);
    // Closes the correspondent's own address; none when the router cannot look past what an address holds.
    std::optional<bazarish::i2p::LeaseSetRefresh> lookup(const std::string& toDest);

    void setAddressing(OutboundAddressing addressing);
    void keepOwn(const std::string& toDest);

private:
    static std::string labelFor(const std::string& peerName);

    bool prepareLease(const std::string& key, const std::string& label, const std::string& target);

    void sweeperLoop(const std::stop_token& stop);
    void dropExpired(std::chrono::steady_clock::time_point now);
    std::shared_ptr<bazarish::i2p::Endpoint> held(const std::string& toDest);
    std::shared_ptr<bazarish::i2p::Endpoint> heldLocked(const std::string& key);
    std::string keyForLocked(const std::string& toDest) const;

    struct Lease {
        std::shared_ptr<bazarish::i2p::Endpoint> endpoint;
        std::chrono::steady_clock::time_point created;
        std::chrono::steady_clock::time_point lastUsed;
        bazarish::i2p::Privacy privacy = bazarish::i2p::Privacy::eMax;
    };

    bazarish::i2p::Router& router_;
    const std::string accountLabel_;
    std::mutex mutex_;
    std::condition_variable_any sweep_;
    std::map<std::string, Lease> leases_;
    std::set<std::string> preparing_;
    OutboundAddressing addressing_ = OutboundAddressing::eOnePerCorrespondent;
    std::set<std::string> own_;
    std::condition_variable prepared_;
    bool stopped_ = false;
    std::jthread sweeper_;
};

}  // namespace bazarish::client
