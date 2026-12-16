// Bazarish project (c) 2026
#include "EpochTestRing.hpp"
#include "Presence.hpp"
#include "PresenceSeed.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/Clock.hpp>
#include <bazarish/Crypto.hpp>
#include <bazarish/Devices.hpp>
#include <bazarish/Hybrid.hpp>
#include <nlohmann/json.hpp>

#include "TestUtil.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <deque>
#include <functional>
#include <map>
#include <set>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace bazarish;
using namespace bazarish::client;
using std::chrono::milliseconds;

namespace {

constexpr unsigned char kRenewFrameType = 2;
constexpr unsigned char kStateFrameType = 3;
// On the wire: type, subscription id, nonce, the CBOR {} and the GCM tag.
constexpr std::size_t kRenewFrameBytes = 38;
// As a renew, with the 16-byte salt and {online, typing} in place of {}.
constexpr std::size_t kStateFrameBytes = 70;

constexpr milliseconds kSettle{6000};
constexpr milliseconds kPoll{20};
constexpr std::size_t kCrowdBeyondCap = 50;
constexpr milliseconds kKnockWait{1500};
constexpr milliseconds kTypeEvery{100};
constexpr int kTypingRounds = 10;
constexpr milliseconds kSlowRetry{5000};
constexpr milliseconds kWakeWithin{1500};
constexpr milliseconds kUnanswered{300};
constexpr milliseconds kPublishDelay{300};
constexpr milliseconds kQuietWatch{4000};
constexpr milliseconds kLongSilence{20000};
// Presence.md: the type byte that opens a watch frame.
constexpr std::uint8_t kWatchFrameType = 1;
constexpr milliseconds kStaleRetry{600};
constexpr milliseconds kShortTail{300};
constexpr milliseconds kAwayBeforeReturn{1000};
constexpr std::size_t kWatchersPerFocus = 1;
constexpr milliseconds kSlowPublish{3000};
constexpr milliseconds kCachedLeaseSetLife{60000};
constexpr milliseconds kSamLeaseSetLife{3000};
constexpr milliseconds kSamMargin{500};
constexpr milliseconds kAtOnce{300};
constexpr milliseconds kReturnWithin{2000};
constexpr milliseconds kBeforeOwnAddress{1500};
constexpr milliseconds kSlowestRetry{400};
constexpr milliseconds kBackoffWindow{3000};
constexpr std::uint64_t kFewestBackedOff = 8;
constexpr std::uint64_t kMostBackedOff = 12;
constexpr milliseconds kFastRound{350};
constexpr std::uint64_t kFastWatchesAgain = 3;
// 2026-11-11, noon UTC.
constexpr PresenceDay kDay = 20768;
constexpr std::int64_t kNoon = kDay * kSecondsPerDay + kSecondsPerDay / 2;
constexpr std::int64_t kScheduledDays = 2;
constexpr std::int64_t kBeforeOverlap = kPresenceHalfOverlapSeconds + kSecondsPerMinute;
constexpr std::int64_t kInOverlap = kPresenceHalfOverlapSeconds - kSecondsPerMinute;
constexpr std::size_t kFrameHeaderBytes = 1 + kPresenceSubscriptionIdBytes;
// Presence.md: a state frame carries the holder's salt, and its key is HKDF of the subscription key.
constexpr std::size_t kStateSaltBytes = 16;
constexpr char kStateKeyInfo[] = "bazarish presence state v1";

std::atomic<std::int64_t> g_utc{kNoon};

std::int64_t fakeUtc()
{
    return g_utc.load();
}

PresenceTimings fastTimings()
{
    PresenceTimings timings;
    timings.watchRetry = milliseconds(100);
    timings.renewEvery = milliseconds(300);
    timings.subscriptionLife = milliseconds(900);
    timings.onlineTail = milliseconds(800);
    timings.typingPulse = milliseconds(500);
    timings.readersSettle = milliseconds(200);
    timings.utcNow = fakeUtc;
    return timings;
}

class FakeNet {
public:
    explicit FakeNet(const milliseconds holderPublishDelay = kPublishDelay,
        const milliseconds leaseSetLife = kCachedLeaseSetLife, const bool looksUp = true)
        : holderPublishDelay_(holderPublishDelay)
        , leaseSetLife_(leaseSetLife)
        , looksUp_(looksUp)
    {
    }

    struct Box {
        std::string host;
        std::vector<Bytes> readers;
        Bytes readerPublic;
        std::uint64_t generation = 0;
        std::chrono::steady_clock::time_point publishedAt{};
        std::atomic<bool> lost{false};
        std::mutex mutex;
        std::condition_variable arrived;
        std::deque<Bytes> queue;
        std::uint64_t received = 0;
    };

    std::shared_ptr<Box> open(const PresenceLinkConfig& config)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto box = std::make_shared<Box>();
        box->host = config.keys.has_value() ? i2p::routingHost(config.keys->publicBase64())
                                            : "watcher" + std::to_string(++opened_) + ".b32.i2p";
        box->readers = config.readers;
        if (!config.readerKey.empty()) {
            box->readerPublic = Key::fromRawX25519Private(config.readerKey).rawPublic();
        }
        box->generation = ++opened_;
        box->publishedAt = std::chrono::steady_clock::now()
            + (config.keys.has_value() ? holderPublishDelay_ : milliseconds::zero());
        live_.push_back(box);
        published_.push_back(box);
        return box;
    }

    void close(const std::shared_ptr<Box>& box)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        std::erase(live_, box);
    }

    // As libi2pd: a sender keeps the lease set it found until it expires or is looked up again.
    void send(const Box& from, const std::string& host, const Bytes& datagram)
    {
        std::shared_ptr<Box> target;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            ++sentTo_[host];
            if (!datagram.empty()) {
                sizesByType_[datagram.front()].insert(datagram.size());
            }
            const std::pair<std::uint64_t, std::string> route{from.generation, host};
            const auto now = std::chrono::steady_clock::now();
            const auto known = resolved_.find(route);
            if (known != resolved_.end() && known->second.until > now) {
                target = known->second.box;
            } else {
                for (const std::shared_ptr<Box>& box : published_) {
                    if (box->host == host && box->publishedAt <= now && readable(*box, from)
                        && (!target || box->generation > target->generation)) {
                        target = box;
                    }
                }
                if (!target) {
                    return;
                }
                resolved_[route] = Resolved{target, now + leaseSetLife_};
            }
            const bool gone = std::find(live_.begin(), live_.end(), target) == live_.end();
            if (gone || target->lost.load()) {
                return;
            }
        }
        {
            std::lock_guard<std::mutex> lock(target->mutex);
            target->queue.push_back(datagram);
            ++target->received;
        }
        target->arrived.notify_all();
    }

    void lookUp(const Box& from, const std::string& host)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        ++lookups_[host];
        if (looksUp_) {
            resolved_.erase({from.generation, host});
        }
    }

    std::uint64_t lookupsOf(const std::string& host)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return lookups_[host];
    }

    static bool readable(const Box& leaseSet, const Box& reader)
    {
        return leaseSet.readers.empty()
            || std::find(leaseSet.readers.begin(), leaseSet.readers.end(), reader.readerPublic)
            != leaseSet.readers.end();
    }

    void lose(const std::string& host)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const std::shared_ptr<Box>& box : live_) {
            if (box->host == host) {
                box->lost.store(true);
            }
        }
    }

    std::uint64_t newestGeneration(const std::string& host)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        std::uint64_t newest = 0;
        for (const std::shared_ptr<Box>& box : live_) {
            if (box->host == host && !box->lost.load()) {
                newest = std::max(newest, box->generation);
            }
        }
        return newest;
    }

    std::size_t readersOf(const std::string& host)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        std::shared_ptr<Box> newest;
        for (const std::shared_ptr<Box>& box : live_) {
            if (box->host == host && (!newest || box->generation > newest->generation)) {
                newest = box;
            }
        }
        return newest ? newest->readers.size() : 0;
    }

    bool published(const std::string& host)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto now = std::chrono::steady_clock::now();
        return std::any_of(live_.begin(), live_.end(),
            [&](const std::shared_ptr<Box>& box) { return box->host == host && box->publishedAt <= now; });
    }

    std::size_t watchersOf(const Key& presence)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return static_cast<std::size_t>(std::count_if(published_.begin(), published_.end(),
            [&presence](const std::shared_ptr<Box>& box) {
                return box->readerPublic == presence.rawPublic();
            }));
    }

    std::uint64_t sentTo(const std::string& host)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return sentTo_[host];
    }

    std::uint64_t receivedBy(const Key& reader)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        std::uint64_t received = 0;
        for (const std::shared_ptr<Box>& box : live_) {
            if (box->readerPublic == reader.rawPublic()) {
                std::lock_guard<std::mutex> boxLock(box->mutex);
                received += box->received;
            }
        }
        return received;
    }

    std::set<std::size_t> sizesOf(const unsigned char type)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return sizesByType_[type];
    }

    int holdersOf(const std::string& host)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return static_cast<int>(std::count_if(live_.begin(), live_.end(),
            [&host](const std::shared_ptr<Box>& box) { return box->host == host; }));
    }

private:
    struct Resolved {
        std::shared_ptr<Box> box;
        std::chrono::steady_clock::time_point until{};
    };

    const milliseconds holderPublishDelay_;
    const milliseconds leaseSetLife_;
    const bool looksUp_;
    std::mutex mutex_;
    std::map<std::string, std::uint64_t> sentTo_;
    std::map<unsigned char, std::set<std::size_t>> sizesByType_;
    std::map<std::string, std::uint64_t> lookups_;
    std::vector<std::shared_ptr<Box>> live_;
    std::vector<std::shared_ptr<Box>> published_;
    std::map<std::pair<std::uint64_t, std::string>, Resolved> resolved_;
    std::uint64_t opened_ = 0;
};

class FakeLink final : public PresenceLink {
public:
    FakeLink(FakeNet& net, std::shared_ptr<FakeNet::Box> box)
        : net_(net)
        , box_(std::move(box))
    {
    }

    ~FakeLink() override
    {
        net_.close(box_);
    }

    std::string host() const override
    {
        return box_->host;
    }

    bool lost() const override
    {
        return box_->lost.load();
    }

    void send(const std::string& host, const Bytes& datagram) override
    {
        net_.send(*box_, host, datagram);
    }

    void sendAfterLookup(const std::string& host, const Bytes& datagram) override
    {
        net_.lookUp(*box_, host);
        net_.send(*box_, host, datagram);
    }

    std::optional<Bytes> receive(const milliseconds wait) override
    {
        std::unique_lock<std::mutex> lock(box_->mutex);
        if (!box_->arrived.wait_for(lock, wait, [this]() { return !box_->queue.empty(); })) {
            return std::nullopt;
        }
        Bytes got = std::move(box_->queue.front());
        box_->queue.pop_front();
        return got;
    }

private:
    FakeNet& net_;
    std::shared_ptr<FakeNet::Box> box_;
};

struct Person {
    Identity identity = Identity::generate();
    std::shared_ptr<EpochRing> ring = epochtest::ringAround(kNoon, "pppppppppp");
    PresenceSeed seed = PresenceSeed::generate();
    Key presence = seed.readerFor(kDay);
    std::string dest = seed.hostFor(kDay);

    PresenceAccount account() const
    {
        PresenceAccount account;
        account.fingerprint = identity.fingerprint();
        account.device = deviceIdOf(identity.classical().publicDer(), identity.pq().publicDer());
        account.deviceSigningPem = identity.privatePem();
        account.ring = ring;
        account.seed = seed.bytes();
        return account;
    }

    std::string fp() const
    {
        return identity.fingerprint();
    }

    PresenceContact contact() const
    {
        PresenceContact contact;
        contact.fingerprint = identity.fingerprint();
        contact.epochs = ring->inUse(0);
        contact.devices = {{deviceIdOf(identity.classical().publicDer(), identity.pq().publicDer()), PresenceDeviceKeys{identity.classical().publicDer(), identity.pq().publicDer()}}};
        contact.schedule = presenceScheduleFrom(seed, kDay, kScheduledDays);
        return contact;
    }
};

// A watching address of the test's own: it knocks as a contact and reads what comes back.
class Door {
public:
    Door(FakeNet& net, const Key& reader)
        : link_(net, net.open(configFor(reader)))
    {
    }

    bool knock(const Person& from, const Person& to, const std::string& toHost)
    {
        PresenceWatch watch;
        watch.id = randomBytes(kPresenceSubscriptionIdBytes);
        watch.key = SecretBytes(randomBytes(kAeadKeyBytes));
        watch.from = from.fp();
        watch.device = deviceIdOf(from.identity.classical().publicDer(), from.identity.pq().publicDer());
        watch.reply = link_.host();
        watch.sentAt = g_utc.load();
        key_ = watch.key.bytes();
        lastWatch_ = presenceWatchFrame(watch, from.identity, *epochFor(to.ring->inUse(0), watch.sentAt));
        link_.send(toHost, lastWatch_);
        return next(kKnockWait).has_value();
    }

    bool knockAgain(const std::string& toHost)
    {
        link_.send(toHost, lastWatch_);
        return next(kKnockWait).has_value();
    }

    bool sealedEachUnderItsOwnNonce() const
    {
        for (std::size_t first = 0; first < sealings_.size(); ++first) {
            for (std::size_t second = first + 1; second < sealings_.size(); ++second) {
                if (sealings_[first] == sealings_[second]) {
                    return false;
                }
            }
        }
        return true;
    }

    std::optional<nlohmann::json> next(const milliseconds within)
    {
        const std::optional<Bytes> frame = link_.receive(within);
        if (!frame || frame->size() < kFrameHeaderBytes + kStateSaltBytes + kAeadNonceBytes) {
            return std::nullopt;
        }
        const auto saltAt = frame->begin() + static_cast<std::ptrdiff_t>(kFrameHeaderBytes);
        const auto nonceAt = saltAt + static_cast<std::ptrdiff_t>(kStateSaltBytes);
        const auto sealedAt = nonceAt + static_cast<std::ptrdiff_t>(kAeadNonceBytes);
        const Bytes stateKey = hkdfSha256(key_, Bytes(saltAt, nonceAt), kStateKeyInfo, kAeadKeyBytes);
        const Bytes nonce(nonceAt, sealedAt);
        const std::optional<SecretBytes> plain = aeadOpen(stateKey, nonce, Bytes(sealedAt, frame->end()));
        if (!plain) {
            return std::nullopt;
        }
        sealings_.emplace_back(stateKey, nonce);
        return nlohmann::json::from_cbor(plain->bytes());
    }

    bool hearsOffline(const milliseconds within)
    {
        const nlohmann::json offline = {{"online", false}, {"typing", false}};
        const auto deadline = std::chrono::steady_clock::now() + within;
        while (std::chrono::steady_clock::now() < deadline) {
            const std::optional<nlohmann::json> said = next(kPoll);
            if (said && *said == offline) {
                return true;
            }
        }
        return false;
    }

private:
    static PresenceLinkConfig configFor(const Key& reader)
    {
        PresenceLinkConfig config;
        config.readerKey = reader.rawPrivate();
        return config;
    }

    FakeLink link_;
    Bytes key_;
    Bytes lastWatch_;
    std::vector<std::pair<Bytes, Bytes>> sealings_;
};

class Observer {
public:
    PresenceSink sink()
    {
        return [this](const std::string& peer, const PresenceState& state) {
            std::lock_guard<std::mutex> lock(mutex_);
            states_[peer] = state;
            history_[peer].push_back(state);
        };
    }

    std::vector<PresenceState> history(const std::string& peer)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return history_[peer];
    }

    bool sawSince(const std::string& peer, const std::size_t mark, const PresenceState& state)
    {
        const std::vector<PresenceState> told = history(peer);
        return std::find(told.begin() + static_cast<std::ptrdiff_t>(std::min(mark, told.size())),
                   told.end(), state)
            != told.end();
    }

    PresenceState of(const std::string& peer)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto found = states_.find(peer);
        return found == states_.end() ? PresenceState{} : found->second;
    }

    bool waitFor(const std::string& peer, const PresenceState& wanted, const milliseconds within = kSettle)
    {
        const auto deadline = std::chrono::steady_clock::now() + within;
        while (std::chrono::steady_clock::now() < deadline) {
            if (of(peer) == wanted) {
                return true;
            }
            std::this_thread::sleep_for(kPoll);
        }
        return of(peer) == wanted;
    }

private:
    std::mutex mutex_;
    std::map<std::string, PresenceState> states_;
    std::map<std::string, std::vector<PresenceState>> history_;
};

bool typeUntilSeen(Presence& typist, const std::string& peer, Observer& watcher,
    const std::string& typistFp)
{
    const auto deadline = std::chrono::steady_clock::now() + kSettle;
    while (std::chrono::steady_clock::now() < deadline) {
        typist.typed(peer);
        if (watcher.of(typistFp) == PresenceState{true, true}) {
            return true;
        }
        std::this_thread::sleep_for(kTypeEvery);
    }
    return false;
}

PresenceNet netFor(FakeNet& net)
{
    return [&net](const PresenceLinkConfig& config) -> std::unique_ptr<PresenceLink> {
        return std::make_unique<FakeLink>(net, net.open(config));
    };
}

constexpr PresenceState kOffline{false, false};
constexpr PresenceState kOnline{true, false};
constexpr PresenceState kTyping{true, true};

}  // namespace

int main()
try {
    FakeNet net;
    const Person alice;
    const Person bob;
    const Person carol;
    const Person dave;
    const Person erin;
    const Person frank;
    const Person gwen;
    const Person hal;

    Observer bobSees;
    Presence bob1(bob.account(), netFor(net), bobSees.sink(), fastTimings());
    bob1.setContacts({alice.contact()});

    Observer aliceSees;
    Presence alice1(alice.account(), netFor(net), aliceSees.sink(), fastTimings());
    alice1.setContacts({bob.contact()});
    Presence alice2(alice.account(), netFor(net), aliceSees.sink(), fastTimings());
    alice2.setContacts({bob.contact()});

    bob1.setFocused(true);
    bob1.watch({alice.fp()});
    std::this_thread::sleep_for(kUnanswered);
    CHECK(bobSees.of(alice.fp()) == kOffline);

    alice1.setFocused(true);
    CHECK(bobSees.waitFor(alice.fp(), kOnline));
    CHECK(net.holdersOf(alice.dest) == 1);

    const std::uint64_t beforeLoss = net.newestGeneration(alice.dest);
    const std::size_t lossMark = bobSees.history(alice.fp()).size();
    net.lose(alice.dest);
    CHECK(testutil::waitFor([&]() { return net.newestGeneration(alice.dest) > beforeLoss; }));
    alice1.watch({bob.fp()});
    CHECK(typeUntilSeen(alice1, bob.fp(), bobSees, alice.fp()));
    CHECK(!bobSees.sawSince(alice.fp(), lossMark, kOffline));
    CHECK(net.holdersOf(alice.dest) == 1);
    CHECK(bobSees.waitFor(alice.fp(), kOnline));
    CHECK(aliceSees.waitFor(bob.fp(), kOnline));

    alice2.setFocused(true);
    CHECK(testutil::waitFor([&]() { return net.holdersOf(alice.dest) == 2; }));
    const std::size_t secondMark = bobSees.history(alice.fp()).size();
    for (int round = 0; round < kTypingRounds; ++round) {
        alice2.typed(bob.fp());
        std::this_thread::sleep_for(kTypeEvery);
    }
    CHECK(!bobSees.sawSince(alice.fp(), secondMark, kTyping));

    const std::size_t leaveMark = bobSees.history(alice.fp()).size();
    const std::size_t bobWatchers = net.watchersOf(bob.presence);
    alice1.setFocused(false);
    CHECK(testutil::waitFor([&]() { return net.holdersOf(alice.dest) == 1; }));
    CHECK(typeUntilSeen(alice2, bob.fp(), bobSees, alice.fp()));
    CHECK(bobSees.sawSince(alice.fp(), leaveMark, kOffline));
    CHECK(net.watchersOf(bob.presence) == bobWatchers);

    alice2.setFocused(false);
    CHECK(bobSees.waitFor(alice.fp(), kOffline));
    CHECK(testutil::waitFor([&]() { return net.holdersOf(alice.dest) == 0; }));

    {
        Observer carolSees;
        Presence carol1(carol.account(), netFor(net), carolSees.sink(), fastTimings());
        carol1.setContacts({alice.contact()});
        carol1.setFocused(true);
        carol1.watch({alice.fp()});
        alice1.setFocused(true);
        CHECK(bobSees.waitFor(alice.fp(), kOnline));
        std::this_thread::sleep_for(kKnockWait);
        CHECK(carolSees.of(alice.fp()) == kOffline);
        alice1.setFocused(false);
        CHECK(bobSees.waitFor(alice.fp(), kOffline));
    }

    alice1.setFocused(true);
    CHECK(aliceSees.waitFor(bob.fp(), kOnline));
    alice1.setShown(false);
    CHECK(aliceSees.waitFor(bob.fp(), kOffline));
    CHECK(bobSees.waitFor(alice.fp(), kOffline));
    CHECK(testutil::waitFor([&]() { return net.holdersOf(alice.dest) == 0; }));
    const std::size_t watchersHidden = net.watchersOf(alice.presence);
    std::this_thread::sleep_for(kKnockWait);
    CHECK(net.watchersOf(alice.presence) == watchersHidden);
    CHECK(aliceSees.of(bob.fp()) == kOffline);
    CHECK(bobSees.of(alice.fp()) == kOffline);
    alice1.setFocused(false);
    alice1.setShown(true);

    alice1.setFocused(true);
    alice2.setFocused(true);
    CHECK(bobSees.waitFor(alice.fp(), kOnline));
    CHECK(testutil::waitFor([&]() { return net.holdersOf(alice.dest) == 2; }));
    alice1.setFocused(false);
    alice2.setFocused(false);
    CHECK(bobSees.waitFor(alice.fp(), kOffline));

    {
        PresenceTimings slow = fastTimings();
        slow.watchRetry = kSlowRetry;
        slow.subscriptionLife = kLongSilence;
        Observer erinSees;
        Presence erin1(erin.account(), netFor(net), erinSees.sink(), slow);
        erin1.setContacts({frank.contact()});
        erin1.setFocused(true);
        erin1.watch({frank.fp()});
        std::this_thread::sleep_for(kUnanswered);
        Observer frankSees;
        Presence frank1(frank.account(), netFor(net), frankSees.sink(), slow);
        frank1.setContacts({erin.contact()});
        frank1.setFocused(true);
        CHECK(testutil::waitFor([&]() { return net.published(frank.dest); }));
        frank1.watch({erin.fp()});
        CHECK(frankSees.waitFor(erin.fp(), kOnline, kWakeWithin));
        CHECK(erinSees.waitFor(frank.fp(), kOnline, kWakeWithin));
    }

    {
        PresenceTimings slow = fastTimings();
        slow.watchRetry = kSlowRetry;
        slow.subscriptionLife = kLongSilence;
        Observer erinSees;
        Presence erin1(erin.account(), netFor(net), erinSees.sink(), slow);
        erin1.setContacts({frank.contact()});
        erin1.setFocused(true);
        erin1.watch({frank.fp()});
        std::this_thread::sleep_for(kUnanswered);
        Observer frankSees;
        Presence frank1(frank.account(), netFor(net), frankSees.sink(), slow);
        frank1.setContacts({erin.contact()});
        frank1.setFocused(true);
        CHECK(testutil::waitFor([&]() { return net.published(frank.dest); }));
        CHECK(!erinSees.waitFor(frank.fp(), kOnline, kUnanswered));
        erin1.contactActive(frank.fp());
        CHECK(erinSees.waitFor(frank.fp(), kOnline, kWakeWithin));
    }

    {
        const Person absent;
        PresenceTimings backing = fastTimings();
        backing.slowestWatchRetry = kSlowestRetry;
        Observer gwenSees;
        Presence gwen1(gwen.account(), netFor(net), gwenSees.sink(), backing);
        gwen1.setContacts({absent.contact()});
        gwen1.setFocused(true);
        gwen1.watch({absent.fp()});
        std::this_thread::sleep_for(kBackoffWindow);
        const std::uint64_t backedOff = net.sentTo(absent.dest);
        std::printf("TestPresence: %llu watches to an absent contact in %lld ms\n",
            static_cast<unsigned long long>(backedOff), static_cast<long long>(kBackoffWindow.count()));
        CHECK(backedOff >= kFewestBackedOff && backedOff <= kMostBackedOff);
        gwen1.contactActive(absent.fp());
        std::this_thread::sleep_for(kFastRound);
        CHECK(net.sentTo(absent.dest) - backedOff >= kFastWatchesAgain);
    }

    {
        PresenceTimings stale = fastTimings();
        stale.watchRetry = kStaleRetry;
        stale.subscriptionLife = kLongSilence;
        stale.onlineTail = kShortTail;
        Observer erinSees;
        Presence erin2(erin.account(), netFor(net), erinSees.sink(), stale);
        erin2.setContacts({frank.contact()});
        erin2.setFocused(true);
        erin2.watch({frank.fp()});
        Observer frankSees;
        Presence frank2(frank.account(), netFor(net), frankSees.sink(), stale);
        frank2.setContacts({erin.contact()});
        frank2.setFocused(true);
        frank2.watch({erin.fp()});
        CHECK(erinSees.waitFor(frank.fp(), kOnline));
        CHECK(frankSees.waitFor(erin.fp(), kOnline));
        frank2.setFocused(false);
        CHECK(testutil::waitFor([&]() { return net.holdersOf(frank.dest) == 0; }));
        std::this_thread::sleep_for(kAwayBeforeReturn);
        frank2.setFocused(true);
        CHECK(typeUntilSeen(frank2, erin.fp(), erinSees, frank.fp()));
    }

    {
        alice1.setContacts({bob.contact(), dave.contact()});
        bob1.setContacts({alice.contact(), dave.contact()});
        Observer daveSees;
        Presence dave1(dave.account(), netFor(net), daveSees.sink(), fastTimings());
        dave1.setContacts({alice.contact(), bob.contact()});
        dave1.setFocused(true);
        alice1.setFocused(true);
        dave1.watch({alice.fp(), bob.fp()});
        CHECK(daveSees.waitFor(alice.fp(), kOnline));
        CHECK(daveSees.waitFor(bob.fp(), kOnline));
        {
            PresenceLinkConfig door;
            door.readerKey = dave.presence.rawPrivate();
            FakeLink inbox(net, net.open(door));
            const EpochPublic aliceSealing = *epochFor(alice.ring->inUse(0), g_utc.load());
            const auto knock = [&](const Identity& signer) {
                PresenceWatch watch;
                watch.id = randomBytes(kPresenceSubscriptionIdBytes);
                watch.key = SecretBytes(randomBytes(kAeadKeyBytes));
                watch.from = dave.fp();
                watch.device
                    = deviceIdOf(dave.identity.classical().publicDer(), dave.identity.pq().publicDer());
                watch.reply = inbox.host();
                watch.sentAt = g_utc.load();
                inbox.send(alice.dest, presenceWatchFrame(watch, signer, aliceSealing));
                return inbox.receive(kKnockWait).has_value();
            };
            const auto wronglyTyped = [&]() {
                Bytes frame{kWatchFrameType};
                const Bytes id = randomBytes(kPresenceSubscriptionIdBytes);
                frame.insert(frame.end(), id.begin(), id.end());
                const Bytes sealed
                    = sealToEpoch(nlohmann::json::to_cbor(nlohmann::json{{"t", 1}}), aliceSealing);
                frame.insert(frame.end(), sealed.begin(), sealed.end());
                inbox.send(alice.dest, frame);
            };
            wronglyTyped();
            CHECK(knock(dave.identity));
            CHECK(!knock(bob.identity));
            CHECK(!knock(Identity::fromPrivatePem(dave.identity.classical().privatePem() + Identity::generate().pq().privatePem())));
            Door tomorrows(net, dave.seed.readerFor(kDay + 1));
            CHECK(!tomorrows.knock(dave, alice, alice.dest));
            Door todays(net, dave.seed.readerFor(kDay));
            CHECK(todays.knock(dave, alice, alice.dest));
        }
        const std::uint64_t beforeReorder = net.newestGeneration(alice.dest);
        alice1.setContacts({dave.contact(), bob.contact()});
        std::this_thread::sleep_for(kKnockWait);
        CHECK(net.newestGeneration(alice.dest) == beforeReorder);
        dave1.watch({bob.fp()});
        CHECK(daveSees.waitFor(alice.fp(), kOffline));
        std::this_thread::sleep_for(kKnockWait);
        CHECK(daveSees.of(bob.fp()) == kOnline);
        bob1.setContacts({alice.contact()});
    }

    CHECK(bobSees.waitFor(alice.fp(), kOnline));
    alice1.setContacts({});
    CHECK(testutil::waitFor([&]() { return net.holdersOf(alice.dest) == 0; }));
    CHECK(bobSees.waitFor(alice.fp(), kOffline));
    alice1.setFocused(false);

    std::vector<PresenceContact> crowd;
    for (std::size_t index = 0; index < kMaxPresenceReaders + kCrowdBeyondCap; ++index) {
        PresenceContact contact = bob.contact();
        contact.fingerprint = "crowd" + std::to_string(index);
        contact.schedule = presenceScheduleFrom(PresenceSeed::generate(), kDay, 1);
        crowd.push_back(std::move(contact));
    }
    alice1.setContacts(crowd);
    alice1.setFocused(true);
    CHECK(testutil::waitFor([&]() { return net.readersOf(alice.dest) == i2p::kMaxLeaseSetReaders; }));
    alice1.setFocused(false);

    {
        Observer halSees;
        Presence hal1(hal.account(), netFor(net), halSees.sink(), fastTimings());
        hal1.setContacts({gwen.contact()});
        hal1.setFocused(true);
        hal1.watch({gwen.fp()});
        CHECK(testutil::waitFor([&]() { return net.watchersOf(hal.presence) == kWatchersPerFocus; }));
        std::this_thread::sleep_for(kQuietWatch);
        CHECK(halSees.of(gwen.fp()) == kOffline);
        CHECK(net.watchersOf(hal.presence) == kWatchersPerFocus);
    }

    {
        FakeNet slowNet(kSlowPublish);
        const Person liz;
        const Person mia;
        Observer miaSees;
        Presence mia1(mia.account(), netFor(slowNet), miaSees.sink(), fastTimings());
        mia1.setContacts({liz.contact()});
        mia1.setFocused(true);
        const auto miaUpBy = std::chrono::steady_clock::now() + kSlowPublish + kSettle;
        while (!slowNet.published(mia.dest) && std::chrono::steady_clock::now() < miaUpBy) {
            std::this_thread::sleep_for(kPoll);
        }
        CHECK(slowNet.published(mia.dest));
        Observer lizSees;
        Presence liz1(liz.account(), netFor(slowNet), lizSees.sink(), fastTimings());
        liz1.setContacts({mia.contact()});
        liz1.setFocused(true);
        liz1.watch({mia.fp()});
        CHECK(lizSees.waitFor(mia.fp(), kOnline, kBeforeOwnAddress));
        CHECK(!slowNet.published(liz.dest));
    }

    {
        const Person ivy;
        const Person jon;
        PresenceTimings longPulse = fastTimings();
        longPulse.typingPulse = kLongSilence;
        Observer jonSees;
        Presence jon1(jon.account(), netFor(net), jonSees.sink(), fastTimings());
        jon1.setContacts({ivy.contact()});
        Observer ivySees;
        Presence ivy1(ivy.account(), netFor(net), ivySees.sink(), longPulse);
        ivy1.setContacts({jon.contact()});
        jon1.setFocused(true);
        jon1.watch({ivy.fp()});
        ivy1.setFocused(true);
        CHECK(jonSees.waitFor(ivy.fp(), kOnline));
        CHECK(typeUntilSeen(ivy1, jon.fp(), jonSees, ivy.fp()));
        ivy1.stoppedTyping(jon.fp());
        CHECK(jonSees.waitFor(ivy.fp(), kOnline, kSettle));
    }

    {
        const Person rita;
        const Person sam;
        PresenceContact samUnscheduled = sam.contact();
        samUnscheduled.schedule.clear();
        PresenceContact ritaUnscheduled = rita.contact();
        ritaUnscheduled.schedule.clear();
        Observer ritaSees;
        Presence rita1(rita.account(), netFor(net), ritaSees.sink(), fastTimings());
        rita1.setContacts({samUnscheduled});
        Observer samSees;
        Presence sam1(sam.account(), netFor(net), samSees.sink(), fastTimings());
        sam1.setContacts({ritaUnscheduled});
        rita1.setFocused(true);
        sam1.setFocused(true);
        rita1.watch({sam.fp()});
        sam1.watch({rita.fp()});
        std::this_thread::sleep_for(kQuietWatch);
        CHECK(ritaSees.history(sam.fp()).empty());
        CHECK(samSees.history(rita.fp()).empty());
        CHECK(net.sentTo(sam.dest) == 0);
        CHECK(net.sentTo(rita.dest) == 0);
        CHECK(net.holdersOf(sam.dest) == 0);
        CHECK(net.holdersOf(rita.dest) == 0);
    }

    {
        const Person tom;
        const Person uma;
        const Person vic;
        PresenceTimings settled = fastTimings();
        settled.readersSettle = kLongSilence;
        Observer tomSees;
        Presence tom1(tom.account(), netFor(net), tomSees.sink(), settled);
        tom1.setContacts({uma.contact(), vic.contact()});
        tom1.setFocused(true);
        Observer umaSees;
        Presence uma1(uma.account(), netFor(net), umaSees.sink(), fastTimings());
        uma1.setContacts({tom.contact()});
        uma1.setFocused(true);
        uma1.watch({tom.fp()});
        Observer vicSees;
        Presence vic1(vic.account(), netFor(net), vicSees.sink(), fastTimings());
        vic1.setContacts({tom.contact()});
        vic1.setFocused(true);
        vic1.watch({tom.fp()});
        CHECK(umaSees.waitFor(tom.fp(), kOnline));
        CHECK(vicSees.waitFor(tom.fp(), kOnline));
        const std::uint64_t leaseSet = net.newestGeneration(tom.dest);
        tom1.setContacts({vic.contact()});
        Door umaDoor(net, uma.presence);
        CHECK(!umaDoor.knock(uma, tom, tom.dest));
        Door vicDoor(net, vic.presence);
        CHECK(vicDoor.knock(vic, tom, tom.dest));
        CHECK(net.newestGeneration(tom.dest) == leaseSet);
        CHECK(umaSees.waitFor(tom.fp(), kOffline));
        CHECK(vicSees.of(tom.fp()) == kOnline);
    }

    {
        const Person pia;
        const Person quin;
        PresenceTimings lasting = fastTimings();
        lasting.subscriptionLife = kLongSilence;
        const std::int64_t midnight = presenceDayStart(kDay + 1);
        g_utc.store(midnight - kBeforeOverlap);
        Observer piaSees;
        Presence pia1(pia.account(), netFor(net), piaSees.sink(), lasting);
        pia1.setContacts({quin.contact()});
        Observer quinSees;
        Presence quin1(quin.account(), netFor(net), quinSees.sink(), lasting);
        quin1.setContacts({pia.contact()});
        pia1.setFocused(true);
        quin1.setFocused(true);
        pia1.watch({quin.fp()});
        quin1.watch({pia.fp()});
        CHECK(piaSees.waitFor(quin.fp(), kOnline));
        CHECK(quinSees.waitFor(pia.fp(), kOnline));
        CHECK(net.holdersOf(pia.seed.hostFor(kDay + 1)) == 0);
        Door before(net, quin.presence);
        CHECK(before.knock(quin, pia, pia.dest));
        const std::size_t piaMark = quinSees.history(pia.fp()).size();
        const std::size_t quinMark = piaSees.history(quin.fp()).size();

        g_utc.store(midnight - kInOverlap);
        const Key piaTomorrow = pia.seed.readerFor(kDay + 1);
        const Key quinTomorrow = quin.seed.readerFor(kDay + 1);
        CHECK(testutil::waitFor([&]() {
            return net.holdersOf(pia.seed.hostFor(kDay + 1)) == 1
                && net.holdersOf(quin.seed.hostFor(kDay + 1)) == 1
                && net.receivedBy(piaTomorrow) > 0 && net.receivedBy(quinTomorrow) > 0;
        }));
        CHECK(net.holdersOf(pia.dest) == 1);
        CHECK(net.holdersOf(quin.dest) == 1);
        CHECK(net.watchersOf(pia.presence) > 0);
        {
            Door wrongDay(net, quin.presence);
            CHECK(!wrongDay.knock(quin, pia, pia.seed.hostFor(kDay + 1)));
            Door rightDay(net, quinTomorrow);
            CHECK(rightDay.knock(quin, pia, pia.seed.hostFor(kDay + 1)));
        }

        g_utc.store(midnight + kBeforeOverlap);
        CHECK(testutil::waitFor([&]() {
            return net.holdersOf(pia.dest) == 0 && net.holdersOf(quin.dest) == 0;
        }));
        CHECK(before.hearsOffline(kSettle));
        CHECK(net.holdersOf(pia.seed.hostFor(kDay + 1)) == 1);
        CHECK(typeUntilSeen(pia1, quin.fp(), quinSees, pia.fp()));
        CHECK(quinSees.waitFor(pia.fp(), kOnline));
        CHECK(!quinSees.sawSince(pia.fp(), piaMark, kOffline));
        CHECK(!piaSees.sawSince(quin.fp(), quinMark, kOffline));
        CHECK(piaSees.of(quin.fp()) == kOnline);
        g_utc.store(kNoon);
    }

    {
        const Person kim;
        const Person leo;
        PresenceTimings longTail = fastTimings();
        longTail.onlineTail = kLongSilence;
        Observer kimSees;
        Presence kim1(kim.account(), netFor(net), kimSees.sink(), longTail);
        kim1.setContacts({leo.contact()});
        Observer leoSees;
        Presence leo1(leo.account(), netFor(net), leoSees.sink(), fastTimings());
        leo1.setContacts({kim.contact()});
        leo1.setFocused(true);
        leo1.watch({kim.fp()});
        kim1.setFocused(true);
        CHECK(leoSees.waitFor(kim.fp(), kOnline));

        kim1.setFocused(false);
        std::this_thread::sleep_for(kKnockWait);
        CHECK(net.holdersOf(kim.dest) == 1);
        CHECK(leoSees.of(kim.fp()) == kOnline);

        Door locked(net, leo.presence);
        CHECK(locked.knock(leo, kim, kim.dest));
        const std::size_t leoWatchers = net.watchersOf(leo.presence);
        kim1.setAway(true);
        CHECK(leoSees.waitFor(kim.fp(), kOffline, kAtOnce));
        CHECK(locked.hearsOffline(kKnockWait));
        CHECK(testutil::waitFor([&]() { return net.holdersOf(kim.dest) == 0; }));

        const std::uint64_t lookupsBefore = net.lookupsOf(kim.dest);
        kim1.setAway(false);
        kim1.setFocused(true);
        CHECK(leoSees.waitFor(kim.fp(), kOnline, kReturnWithin));
        CHECK(net.lookupsOf(kim.dest) > lookupsBefore);
        CHECK(net.watchersOf(leo.presence) == leoWatchers);
        CHECK(testutil::waitFor([&]() { return net.holdersOf(kim.dest) == 1; }));

        kim1.setAway(true);
        CHECK(testutil::waitFor([&]() { return net.holdersOf(kim.dest) == 0; }));
        CHECK(leoSees.waitFor(kim.fp(), kOffline));
        const std::uint64_t awayGeneration = net.newestGeneration(kim.dest);
        std::this_thread::sleep_for(kKnockWait);
        CHECK(net.newestGeneration(kim.dest) == awayGeneration);
        kim1.setAway(false);
        CHECK(leoSees.waitFor(kim.fp(), kOnline));
        CHECK(testutil::waitFor([&]() { return net.holdersOf(kim.dest) == 1; }));

        Door quitting(net, leo.presence);
        CHECK(quitting.knock(leo, kim, kim.dest));
        kim1.leave();
        CHECK(net.holdersOf(kim.dest) == 0);
        CHECK(quitting.hearsOffline(kPoll));
        CHECK(leoSees.waitFor(kim.fp(), kOffline));
    }

    {
        FakeNet samNet(kPublishDelay, kSamLeaseSetLife, false);
        const Person nia;
        const Person oto;
        Observer otoSees;
        Presence oto1(oto.account(), netFor(samNet), otoSees.sink(), fastTimings());
        oto1.setContacts({nia.contact()});
        Observer niaSees;
        Presence nia1(nia.account(), netFor(samNet), niaSees.sink(), fastTimings());
        nia1.setContacts({oto.contact()});
        oto1.setFocused(true);
        oto1.watch({nia.fp()});
        nia1.setFocused(true);
        CHECK(otoSees.waitFor(nia.fp(), kOnline));
        const auto found = std::chrono::steady_clock::now();
        nia1.setAway(true);
        CHECK(otoSees.waitFor(nia.fp(), kOffline, kAtOnce));
        nia1.setAway(false);
        CHECK(!otoSees.waitFor(nia.fp(), kOnline,
            std::chrono::duration_cast<milliseconds>(
                found + kSamLeaseSetLife - kSamMargin - std::chrono::steady_clock::now())));
        CHECK(otoSees.waitFor(nia.fp(), kOnline, kSettle));
    }

    {
        const Person ria;
        const Person sol;
        Observer solSees;
        Presence sol1(sol.account(), netFor(net), solSees.sink(), fastTimings());
        sol1.setContacts({ria.contact()});
        sol1.setFocused(true);
        CHECK(testutil::waitFor([&]() { return net.published(sol.dest); }));
        Door replaying(net, ria.presence);
        CHECK(replaying.knock(ria, sol, sol.dest));
        CHECK(replaying.knockAgain(sol.dest));
        CHECK(replaying.sealedEachUnderItsOwnNonce());
    }

    CHECK(net.sizesOf(kRenewFrameType) == std::set<std::size_t>{kRenewFrameBytes});
    CHECK(net.sizesOf(kStateFrameType) == std::set<std::size_t>{kStateFrameBytes});

    std::fprintf(stderr, "TestPresence passed\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
