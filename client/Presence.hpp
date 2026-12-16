// Bazarish project (c) 2026
#pragma once

#include "Authorship.hpp"
#include "EpochRing.hpp"
#include "PresenceSeed.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/Epochs.hpp>
#include <bazarish/I2p.hpp>
#include <bazarish/SecretBytes.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace bazarish::client {

inline constexpr std::size_t kMaxPresenceReaders = i2p::kMaxLeaseSetReaders;
inline constexpr std::size_t kPresenceSubscriptionIdBytes = 8;

struct PresenceLinkConfig {
    std::optional<i2p::Keys> keys;
    std::vector<Bytes> readers;
    Bytes readerKey;
};

class PresenceLink {
public:
    virtual ~PresenceLink() = default;
    virtual std::string host() const = 0;
    virtual void send(const std::string& host, const Bytes& datagram) = 0;
    // Looks host's lease set up past what this address holds, then sends; returns at once.
    virtual void sendAfterLookup(const std::string& host, const Bytes& datagram) = 0;
    virtual std::optional<Bytes> receive(std::chrono::milliseconds wait) = 0;
    // The transport took the address down (a gateway's lapsed delegation); it is raised again.
    virtual bool lost() const = 0;
};

using PresenceNet = std::function<std::unique_ptr<PresenceLink>(const PresenceLinkConfig&)>;

struct PresenceWatch {
    Bytes id;
    SecretBytes key;
    std::string from;
    std::string device;
    std::string reply;
    std::int64_t sentAt = 0;
};

// Sealed to the watched account's current epoch; signed by the Ed25519 half of the device key alone.
Bytes presenceWatchFrame(const PresenceWatch& watch, const Identity& signer, const EpochPublic& recipient);

bazarish::i2p::EndpointConfig presenceEndpointShape();
PresenceNet i2pPresenceNet(std::filesystem::path routerDir, std::string accountLabel);

struct PresenceDeviceKeys {
    Bytes classicalDer;
    Bytes pqDer;
};

struct PresenceContact {
    std::string fingerprint;
    std::vector<EpochPublic> epochs;
    // The signing keys of each active device, by device id.
    std::map<std::string, PresenceDeviceKeys> devices;
    PresenceSchedule schedule;
};

struct PresenceAccount {
    std::string fingerprint;
    std::string device;
    std::string deviceSigningPem;
    std::shared_ptr<const EpochRing> ring;
    Bytes seed;
    bool shown = true;
};

struct PresenceState {
    bool online = false;
    bool typing = false;

    bool operator==(const PresenceState&) const = default;
};

using PresenceSink = std::function<void(const std::string& peer, const PresenceState& state)>;

struct PresenceTimings {
    std::chrono::milliseconds watchRetry{5000};
    std::chrono::milliseconds slowestWatchRetry{120000};
    std::chrono::milliseconds renewEvery{15000};
    std::chrono::milliseconds subscriptionLife{30000};
    std::chrono::milliseconds onlineTail{60000};
    std::chrono::milliseconds typingPulse{5000};
    std::chrono::milliseconds readersSettle{10000};
    UtcClock utcNow = systemUtcSeconds;
};

class Presence {
public:
    Presence(PresenceAccount account, PresenceNet net, PresenceSink sink,
        PresenceTimings timings = {});
    ~Presence();
    Presence(const Presence&) = delete;
    Presence& operator=(const Presence&) = delete;

    void setFocused(bool focused);
    // Unlike losing focus, ends online at once, with no tail.
    void setAway(bool away);
    // Away at once; returns after every holder has told its subscribers.
    void leave();
    void setShown(bool shown);
    // In chat-list order: of those with a day in their schedule, the first kMaxPresenceReaders read it.
    void setContacts(std::vector<PresenceContact> ordered);
    // The open conversation and the visible chat-list rows.
    void watch(std::vector<std::string> peers);
    void typed(const std::string& peer);
    void stoppedTyping(const std::string& peer);
    // The contact just wrote to us: a watch of it that goes unanswered is sent again at once.
    void contactActive(const std::string& peer);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace bazarish::client
