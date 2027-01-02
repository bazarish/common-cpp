// Bazarish project (c) 2026
#pragma once

#include "PresenceSeed.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/DeviceSleep.hpp>
#include <bazarish/Epochs.hpp>
#include <bazarish/I2p.hpp>
#include <bazarish/Clock.hpp>
#include <bazarish/Limits.hpp>

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stop_token>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace bazarish::client {

class DeliveryStream {
public:
    virtual ~DeliveryStream() = default;
    virtual std::size_t readSome(ByteBuffer buffer) = 0;
    virtual void writeAll(ByteView data) = 0;
    virtual void close() = 0;
    // The far side has answered on this stream: its lease set is live.
    virtual bool answered() const = 0;
};

inline constexpr int kDeliveryDialSeconds = 15;
inline constexpr int kReplyGraceSeconds = 30;
inline constexpr std::chrono::seconds kClosedRouteRecheck{30};
inline constexpr std::chrono::seconds kSlowestRouteRecheck{3600};
inline constexpr int kSilencePerRecheck = 10;
inline constexpr std::chrono::hours kSilenceBeforeGivingUp{48};

inline constexpr char kPhasePreparing[] = "preparing";
inline constexpr char kPhaseDialing[] = "dialing";
inline constexpr char kPhaseSending[] = "sending";
inline constexpr char kPhaseWaiting[] = "waiting";
// Waits for this device's own link, not for the recipient.
inline constexpr char kPhaseOffline[] = "offline";

inline constexpr char kWithdrawnMessage[] = "its recipient was removed before it was delivered";

// No destination is an empty host, so the account's own mailbox cannot collide with one.
inline constexpr char kOwnMailboxRoute[] = "";

inline constexpr std::size_t kDeliveryWorkers = 4;

inline constexpr std::int64_t kExchangeGapSeconds = kMailRetentionDays * kSecondsPerDay;

struct CourierTimings {
    std::chrono::seconds dial{kDeliveryDialSeconds};
    std::chrono::seconds reply{kReplyGraceSeconds};
    std::chrono::seconds recheck{kClosedRouteRecheck};
    std::chrono::seconds slowestRecheck{kSlowestRouteRecheck};
    std::chrono::seconds giveUp{kSilenceBeforeGivingUp};
    // The epoch a letter is sealed to is the one current by this clock at each attempt.
    UtcClock utcNow = systemUtcSeconds;
};

std::chrono::seconds recheckAfter(std::chrono::seconds silent, const CourierTimings& timings);

enum class Withdrawal { eUnsent, eMayHaveArrived, eInFlight };

enum class NotStored { eRefused, eWithdrawn, eExpired, eNotSealed, eUnreachable };

struct DeliveryOutcome {
    bool stored = false;
    std::string errorCode;
    std::string errorMessage;
    bool carriedRouting = false;
    NotStored reason = NotStored::eRefused;
};

struct DeliveryWatch {
    std::function<void(const std::string& phase)> onPhase;
    std::function<void(const DeliveryOutcome& outcome)> onOutcome;
};

struct Letter {
    std::uint64_t seq = 0;
    // The recipient's serving destination, or kOwnMailboxRoute.
    std::string route;
    // The recipient's fingerprint; empty for the account's own mailbox.
    std::string peer;
    std::string peerName;
    std::string mailbox;
    std::string deliveryClass;
    std::string deliveryId;
    Bytes pass;
    std::string givesPass;
    Bytes servingSealingDer;
    Bytes plain;
    Bytes plainWithRouting;
    // UTC seconds of the last exchange with the recipient.
    std::int64_t exchangedAt = 0;
    std::vector<EpochPublic> sealTo;
    // Set on a letter to one of the account's own devices: sealed to that device's key instead.
    std::string toDevice;
    Bytes deviceSealingDer;
    Bytes payload;
    std::string kind;
    // UTC milliseconds; zero for a letter that stays current.
    std::int64_t notAfterMs = 0;
    // UTC milliseconds since the recipient first failed to take it; zero while it has not.
    std::int64_t silentSinceMs = 0;
    bool mayHaveLeft = false;
};

class OutboundCourier {
public:
    using Outcome = DeliveryOutcome;
    using PhaseFn = std::function<void(const std::string& phase)>;
    using OutcomeFn = std::function<void(const Outcome& outcome)>;
    using SettledFn = std::function<void(std::uint64_t seq, const Outcome& outcome)>;

    struct Links {
        std::function<bool(const std::string& toDest, const std::string& peerName)> prepare;
        std::function<std::shared_ptr<DeliveryStream>(
            const std::string& toDest, std::chrono::seconds timeout)>
            openStream;
        // None when the router cannot look past what it holds.
        std::function<std::optional<i2p::LeaseSetRefresh>(const std::string& toDest)> lookup;
        std::function<void(const std::string& toDest)> keepOwn;
        std::function<void(const std::string& toDest)> release;
        // None when the server did not answer.
        std::function<std::optional<Outcome>(const Letter& letter)> ownMailbox;
        std::function<bool(const std::string& handle)> admits;
        // Told on the courier's threads when a closed gate's lookup finds a newer lease set.
        std::function<void(const std::string& toDest)> newerLeaseSet;
        std::function<void(std::uint64_t seq, std::int64_t sinceMs)> silentSince;
    };

    explicit OutboundCourier(Links links, SettledFn settled = {}, CourierTimings timings = {},
        std::size_t workers = kDeliveryWorkers);
    ~OutboundCourier();
    OutboundCourier(const OutboundCourier&) = delete;
    OutboundCourier& operator=(const OutboundCourier&) = delete;

    void submit(Letter letter, DeliveryWatch watch = {});
    // Watches run on the courier's threads; a settled letter not yet forgotten tells its outcome.
    bool attach(std::uint64_t seq, DeliveryWatch watch);
    void forget(std::uint64_t seq);
    // Something came from the route: a closed gate looks the lease set up; our server opens all.
    void heard(const std::string& route);
    // The route did not answer outside the courier: its gate closes as after a failed attempt.
    void unreachable(const std::string& route);
    void readdress(
        const std::string& mailbox, const std::string& toDest, const Bytes& servingSealingDer);
    // A letter that found no current epoch of its recipient waits for this.
    void rekey(const std::string& mailbox, const std::vector<EpochPublic>& epochs);
    void exchanged(const std::string& mailbox, std::int64_t utcSeconds);
    void passesChanged();
    void withdraw(const std::string& mailbox);
    Withdrawal withdrawLetter(std::uint64_t seq);
    bool rewriteUnsent(Letter letter, DeliveryWatch watch);
    bool mayHaveLeft(std::uint64_t seq) const;
    // What is still on its way is not reported: the outbox keeps it.
    void stop();

private:
    struct Held {
        Letter letter;
        std::vector<DeliveryWatch> watches;
        std::string phase;
        bool started = false;
        bool inFlight = false;
        bool withdrawn = false;
        bool keyless = false;
        int broken = 0;
    };

    struct Gate {
        bool busy = false;
        bool closed = false;
        bool lookupDue = false;
        bool lookupBlind = false;
        // Opens once our server has answered: our own link failed, or it came back.
        bool awaitsServer = false;
        bool linkDoubted = false;
        bool linkProven = false;
        bool failedSeenKnown = false;
        std::optional<i2p::LeaseSetSeen> failedSeen;
        std::optional<device::SleepProofClock::time_point> silentSince;
        device::SleepProofClock::time_point lookedAt;
        device::SleepProofClock::time_point recheckAt;
    };

    enum class JobKind { eAttempt, eLookup };

    struct Job {
        JobKind kind = JobKind::eAttempt;
        std::string route;
        Letter letter;
        bool keepOwn = false;
        bool linkProven = false;
        std::uint64_t serverAnswersBefore = 0;
    };

    struct Notice {
        DeliveryWatch watch;
        std::string phase;
        std::optional<Outcome> outcome;
    };

    struct Settled {
        std::uint64_t seq = 0;
        Outcome outcome;
        std::vector<DeliveryWatch> watches;
        std::string route;
        bool releaseOwn = false;
    };

    enum class Answer { eAnswered, eUnanswered, eUnprepared, eBroken, eKeyless };

    void workerLoop();
    std::optional<Job> pickLocked();
    void recheckDueLocked(device::SleepProofClock::time_point now);
    void spaceRecheckLocked(Gate& gate, device::SleepProofClock::time_point now) const;
    void expireLocked(std::int64_t nowMs, std::vector<Settled>& out);
    using Stamps = std::vector<std::pair<std::uint64_t, std::int64_t>>;
    Stamps noteSilenceLocked(const std::string& route, std::vector<Settled>& out);
    void tellSilence(const Stamps& stamps) const;
    std::int64_t patienceMs() const;
    std::optional<device::SleepProofClock::time_point> nextDueLocked() const;
    Settled settleLocked(std::map<std::uint64_t, Held>::iterator held, const Outcome& outcome);
    void finish(std::vector<Settled> settled);
    static void tell(const std::vector<Notice>& notices);
    void runAttempt(const Job& job);
    void runLookup(const Job& job);
    Answer attempt(const Letter& letter, Outcome& outcome);
    Answer attemptFederation(const Letter& letter, Outcome& outcome);
    std::vector<std::pair<DeliveryWatch, std::string>> closeGateLocked(
        const std::string& route, bool ownLink, bool linkDoubted);
    void phase(std::uint64_t seq, const std::string& phase);
    void carryReturned();
    void watch(const std::shared_ptr<DeliveryStream>& stream,
        device::SleepProofClock::time_point deadline);
    void unwatch(const std::shared_ptr<DeliveryStream>& stream);
    void watchdogLoop(const std::stop_token& stop);

    const Links links_;
    const SettledFn settled_;
    const CourierTimings timings_;
    mutable std::mutex mutex_;
    std::condition_variable cv_;
    std::map<std::uint64_t, Held> letters_;
    std::map<std::uint64_t, Outcome> settledOutcomes_;
    std::vector<Notice> notices_;
    std::vector<Settled> withdrawn_;
    std::map<std::string, Gate> gates_;
    std::uint64_t serverAnswers_ = 0;
    bool running_ = true;
    std::vector<std::thread> workers_;

    std::mutex watchMutex_;
    std::condition_variable_any watchCv_;
    std::vector<std::pair<std::weak_ptr<DeliveryStream>, device::SleepProofClock::time_point>>
        watched_;
    std::jthread watchdog_;
    std::unique_ptr<i2p::CarryWatch> carry_;
    std::unique_ptr<device::WakeWatch> woke_;
};

}  // namespace bazarish::client
