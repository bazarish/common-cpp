// Bazarish project (c) 2027
#include "SessionErrands.hpp"

#include "AccountDb.hpp"
#include "FederationFetch.hpp"
#include "I2pKeys.hpp"
#include "I2pRouter.hpp"

#include <bazarish/JsonRead.hpp>
#include <bazarish/Limits.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/Pass.hpp>

#include <algorithm>
#include <chrono>
#include <exception>
#include <stdexcept>
#include <utility>

namespace bazarish::client {

namespace {

constexpr char kPassRegistersRow[] = "pass-registers";
constexpr char kPassRevokesRow[] = "pass-revokes";
constexpr int kCardBrokenRetries = 2;
constexpr std::int64_t kCardRepublishRetrySeconds = kSecondsPerMinute;

std::set<std::string> handlesIn(const AccountDb& db, const char* const row)
{
    return db.has(row) ? parseJson(db.text(row)).get<std::set<std::string>>() : std::set<std::string>();
}

class Stepping {
public:
    explicit Stepping(int& depth)
        : depth_(depth)
    {
        ++depth_;
    }
    ~Stepping() { --depth_; }
    Stepping(const Stepping&) = delete;
    Stepping& operator=(const Stepping&) = delete;

private:
    int& depth_;
};

template <class Send>
void inParts(const std::set<std::string>& handles, Send send)
{
    std::vector<Bytes> part;
    for (const std::string& handle : handles) {
        part.push_back(fromBase64(handle));
        if (part.size() == kMaxPassesPerRequest) {
            send(part);
            part.clear();
        }
    }
    if (!part.empty()) {
        send(part);
    }
}

}  // namespace

bool Session::serverMayBeAsked() const
{
    return !switchedOff_ && isConnected() && serverPause_->untilMs.load() <= utcMillisNow();
}

void Session::dropErrands(const Dropped told)
{
    if (stepping_ > 0) {
        throw std::logic_error("a task of the session dropped the errands it waits for");
    }
    for (const auto& [line, own] : serverErrands_) {
        own->errands.stop([client = own->client]() { client->close(); });
    }
    serverErrands_.clear();
    contactErrands_.reset();
    onWay_ = OnWay();
    std::list<Begun> cut = std::exchange(tasks_, {});
    for (Begun& begun : cut) {
        const std::function<void(const std::exception_ptr&)> ended = std::move(begun.ended);
        { const Task<> gone = std::move(begun.task); }
        if (told == Dropped::eTold) {
            ended(std::make_exception_ptr(TaskDropped()));
        }
    }
}

void Session::settleErrands()
{
    {
        const Stepping step(stepping_);
        for (const auto& [line, own] : serverErrands_) {
            own->errands.settle();
        }
        if (contactErrands_) {
            contactErrands_->settle();
        }
    }
    endTasks();
}

void Session::startAwaited(const std::function<void()>& start)
{
    if (neverBlocks_) {
        throw std::logic_error("this session's owner never waits for the network");
    }
    const Stepping step(stepping_);
    start();
}

void Session::waitForErrand()
{
    if (!errandsUnderWay()) {
        throw TaskDropped();
    }
    {
        std::unique_lock<std::mutex> lock(bell_->mutex);
        bell_->changed.wait(lock, [this]() { return bell_->rung; });
        bell_->rung = false;
    }
    settleErrands();
}

std::function<void()> Session::errandNews() const
{
    return [bell = bell_, news = courierNews_]() {
        {
            const std::lock_guard<std::mutex> lock(bell->mutex);
            bell->rung = true;
        }
        bell->changed.notify_all();
        (*news)();
    };
}

Session::ServerErrands& Session::errandsOn(const Line line)
{
    std::unique_ptr<ServerErrands>& own = serverErrands_[line];
    if (!own) {
        own = std::make_unique<ServerErrands>(makeEventClient(contactFetchContext()), errandNews());
        own->client->shareWireLog(client_->wireLogHandle());
    }
    return *own;
}

bool Session::errandsUnderWay() const
{
    return std::any_of(serverErrands_.begin(), serverErrands_.end(),
               [](const auto& own) { return own.second->errands.underWay(); })
        || (contactErrands_ && contactErrands_->underWay());
}

bool Session::errandsToSettle() const
{
    return std::any_of(serverErrands_.begin(), serverErrands_.end(),
               [](const auto& own) { return own.second->errands.settleDue(); })
        || (contactErrands_ && contactErrands_->settleDue());
}

std::optional<std::int64_t> Session::serverDutyAtMs() const
{
    if (switchedOff_ || !isConnected()) {
        return std::nullopt;
    }
    const bool passes = passesOwed();
    const bool devices = !onWay_.deviceList && (deviceListWanted_ || devicesWatch_->moved());
    const bool address = !onWay_.address && offeredMaster_.has_value();
    return passes || devices || address ? std::optional<std::int64_t>(serverPause_->untilMs.load())
                                        : std::nullopt;
}

bool Session::passesOwed() const
{
    const PassBook::Owed owed = passBook_->owed();
    return onWay_.passes == 0 && !(owed.registers.empty() && owed.revokes.empty());
}

void Session::runServerDuties()
{
    if (!serverMayBeAsked()) {
        return;
    }
    if (passesOwed()) {
        pushPasses();
    }
    if (deviceListWanted_ || devicesWatch_->moved()) {
        askDeviceList();
    }
    confirmOfferedMaster();
}

void Session::ServerPause::serverSpoke()
{
    untilMs.store(0);
}

Session::PassBook::Owed Session::PassBook::owed() const
{
    const std::lock_guard<std::mutex> lock(mutex);
    return waiting;
}

bool Session::PassBook::admits(const std::string& handle) const
{
    const std::lock_guard<std::mutex> lock(mutex);
    return !waiting.registers.contains(handle);
}

void Session::PassBook::give(const std::string& handle)
{
    const std::lock_guard<std::mutex> lock(mutex);
    waiting.revokes.erase(handle);
    waiting.registers.insert(handle);
}

void Session::PassBook::revoke(const std::string& handle)
{
    const std::lock_guard<std::mutex> lock(mutex);
    waiting.registers.erase(handle);
    waiting.revokes.insert(handle);
}

void Session::PassBook::admitted(const std::set<std::string>& handles)
{
    const std::lock_guard<std::mutex> lock(mutex);
    for (const std::string& handle : handles) {
        waiting.registers.erase(handle);
    }
}

void Session::PassBook::dropped(const std::set<std::string>& handles)
{
    const std::lock_guard<std::mutex> lock(mutex);
    for (const std::string& handle : handles) {
        waiting.revokes.erase(handle);
    }
}

void Session::loadPasses()
{
    for (const std::string& handle : handlesIn(*db_, kPassRevokesRow)) {
        passBook_->revoke(handle);
    }
    for (const std::string& handle : handlesIn(*db_, kPassRegistersRow)) {
        passBook_->give(handle);
    }
}

void Session::persistPasses()
{
    const PassBook::Owed owed = passBook_->owed();
    db_->putText(kPassRevokesRow, nlohmann::json(owed.revokes).dump());
    db_->putText(kPassRegistersRow, nlohmann::json(owed.registers).dump());
}

std::string Session::passHandleFor(const std::string& peerFingerprint) const
{
    return toBase64(deliveryPassHandle(passIdFor(peerFingerprint)));
}

std::string Session::givePassTo(const std::string& peerFingerprint)
{
    passBook_->give(passHandleFor(peerFingerprint));
    persistPasses();
    pushPasses();
    return toBase64(passIdFor(peerFingerprint));
}

void Session::revokePassFor(const std::string& peerFingerprint)
{
    passBook_->revoke(passHandleFor(peerFingerprint));
    persistPasses();
    pushPasses();
}

void Session::notePassesAdmitted(const std::set<std::string>& handles)
{
    passBook_->admitted(handles);
    persistPasses();
    tellCourier([](OutboundCourier& courier) { courier.passesChanged(); });
}

void Session::pushPasses()
{
    if (!serverMayBeAsked()) {
        return;
    }
    ++onWay_.passes;
    askServer(
        [book = passBook_, outbound = std::weak_ptr<Outbound>(outbound_)](Client& client) {
            const PassBook::Owed owed = book->owed();
            inParts(owed.registers, [&client](const std::vector<Bytes>& part) { client.registerPasses(part); });
            book->admitted(owed.registers);
            if (const std::shared_ptr<Outbound> held = outbound.lock()) {
                const std::lock_guard<std::mutex> lock(held->mutex);
                if (held->courier) {
                    held->courier->passesChanged();
                }
            }
            inParts(owed.revokes, [&client](const std::vector<Bytes>& part) { client.revokePasses(part); });
            book->dropped(owed.revokes);
            return true;
        },
        [this](bool) {
            --onWay_.passes;
            persistPasses();
        },
        [this](const std::exception& error) {
            --onWay_.passes;
            persistPasses();
            bazarish::log::warn("delivery passes still owed to our server: {}", error.what());
        });
}

void Session::askDeviceList()
{
    if (onWay_.deviceList) {
        return;
    }
    onWay_.deviceList = true;
    deviceListWanted_ = false;
    askServer([](Client& client) { return client.deviceList(); },
        [this](const ServerDeviceList& list) {
            onWay_.deviceList = false;
            try {
                takeDeviceList(list);
            } catch (const StorageError&) {
                throw;
            } catch (const std::exception& error) {
                bazarish::log::warn(
                    "this account's device list was not accepted, the one held stands: {}", error.what());
                devicesWatch_->refuse(list.version);
            }
        },
        [this](const std::exception& error) {
            onWay_.deviceList = false;
            deviceListWanted_ = true;
            bazarish::log::warn(
                "this account's device list did not come, the one held stands: {}", error.what());
        });
}

void Session::wantDeviceList()
{
    deviceListWanted_ = true;
    runServerDuties();
}

void Session::confirmOfferedMaster()
{
    if (onWay_.address || !offeredMaster_.has_value()) {
        return;
    }
    onWay_.address = true;
    askServer([](Client& client) { return client.myDestination().dest; },
        [this](const std::string& served) {
            onWay_.address = false;
            const OfferedMaster offered = std::move(*std::exchange(offeredMaster_, std::nullopt));
            if (offered.sentAt <= i2pMasterAt()) {
                return;
            }
            if (i2pRoutingHost(offered.master) != served) {
                bazarish::log::info(
                    "ignoring an address another device sent: the server does not serve it");
                return;
            }
            replaceI2pMaster(offered.master, offered.sealingPem);
            noteI2pMasterAt(offered.sentAt);
            bazarish::log::info("this account's address is now {}", bazarish::log::redact(served));
            wantDeviceList();
        },
        [this](const std::exception& error) {
            onWay_.address = false;
            bazarish::log::warn(
                "an address another device sent waits: the server did not say which it serves: {}",
                error.what());
        });
}

void Session::refreshContactEpochs(const std::string& peerFingerprint, const CardAsk ask)
{
    const auto found = contacts_.find(peerFingerprint);
    if (found == contacts_.end()) {
        return;
    }
    if (onWay_.cards.contains(peerFingerprint)) {
        onWay_.cards[peerFingerprint] = ask != CardAsk::eMaintenance;
        return;
    }
    const PresenceDay today = presenceDayOf(epochClock_());
    CardTries& tries = cardTries_[peerFingerprint];
    if (tries.came == today || (ask == CardAsk::eMaintenance && tries.tried == today)) {
        return;
    }
    tries.tried = today;
    if (found->second.dest.empty() || found->second.cardKey.empty()) {
        return;
    }
    Descriptor descriptor;
    descriptor.fingerprint = peerFingerprint;
    descriptor.dest = found->second.dest;
    descriptor.cardKey = found->second.cardKey;
    onWay_.cards[peerFingerprint] = false;
    if (!contactErrands_) {
        contactErrands_ = std::make_unique<Errands>(errandNews());
    }
    contactErrands_->run(
        [descriptor, transport = fetchTransportOverride_, privacy = tunnelPrivacy(), label = accountLabel()](
            const std::stop_token& stop) {
            return Client::fetchCard(descriptor,
                transport ? transport
                          : FetchTransport([&](const std::string& toDest, const std::string& op,
                                               const Bytes& sealed) {
                                return federationFetchOverI2p(
                                    readySharedI2pRouter(), toDest, op, sealed, privacy, label, stop);
                            }));
        },
        [this, peerFingerprint, today](const ContactInfo& info) {
            onWay_.cards.erase(peerFingerprint);
            bazarish::log::info("fetched the card of {}", bazarish::log::redact(peerFingerprint));
            CardTries& tried = cardTries_[peerFingerprint];
            tried.came = today;
            tried.brokenRetries = 0;
            if (const auto contact = contacts_.find(peerFingerprint); contact != contacts_.end()) {
                takeContactCard(peerFingerprint, contact->second, info.card, info.cardDer);
            }
        },
        [this, peerFingerprint, dest = descriptor.dest](const std::exception& error) {
            cardDidNotCome(peerFingerprint, dest, error);
        });
}

void Session::cardDidNotCome(
    const std::string& peerFingerprint, const std::string& dest, const std::exception& error)
{
    const bool askedAgain = onWay_.cards[peerFingerprint];
    onWay_.cards.erase(peerFingerprint);
    bazarish::log::warn(
        "the card of {} did not come: {}", bazarish::log::redact(peerFingerprint), error.what());
    const auto* const fetch = dynamic_cast<const FetchFailed*>(&error);
    CardTries& tries = cardTries_[peerFingerprint];
    const bool broke = fetch != nullptr && fetch->failure() == FetchFailure::eBrokeAfterOpen;
    if (askedAgain || (broke && tries.brokenRetries < kCardBrokenRetries)) {
        tries.brokenRetries = askedAgain ? 0 : tries.brokenRetries + 1;
        refreshContactEpochs(peerFingerprint, CardAsk::eEvent);
        return;
    }
    if (fetch != nullptr && fetch->failure() != FetchFailure::eProtocol) {
        tellCourier([&dest](OutboundCourier& courier) { courier.unreachable(dest); });
    }
}

Task<PublishResult> Session::publishCard(const DestinationInfo serving, const UnknownAccount unknown)
{
    const auto request = [content = cardToPublish(), rootPem = root_->privatePemSecret(), cardKey = cardKey_, serving,
        heldAt = currentCardIssuedAt(), unknown, account = fingerprint()](Client& client) {
        const Identity root = Identity::fromPrivatePem(rootPem);
        try {
            return client.publishCard(content, root, cardKey, serving, heldAt);
        } catch (const ApiError& error) {
            if (error.code != ErrorCode::eAccountUnknown || unknown == UnknownAccount::eRefuse) {
                throw;
            }
        }
        reportConnectProgress(account, ConnectMilestone::eRegistering);
        client.registerHere();
        return client.publishCard(content, root, cardKey, serving, heldAt);
    };
    co_return co_await onServer(request);
}

bool Session::republishCardIfStale()
{
    cardRetryAt_.reset();
    if (!isPrimary()) {
        return true;
    }
    if (cardB64_.empty() || !hasOwnRouting() || approval_.pending || onWay_.card) {
        return false;
    }
    const std::vector<EpochPublic> epochs = cardEpochs();
    if (epochs.size() != kCardEpochs) {
        return false;
    }
    const ContactCard held = ContactCard::verify(fromBase64(cardB64_));
    if (held.epochs == epochs && held.revocation == ownBook_.revocation()) {
        return true;
    }
    onWay_.card = true;
    begin(republishCard(held.revocation), [this](const std::exception_ptr& failure) {
        onWay_.card = false;
        if (failure) {
            logFailure("the card was not republished", failure);
            cardRetryAt_ = epochClock_() + kCardRepublishRetrySeconds;
            return;
        }
        cardMayBeStale_ = !republishCardIfStale();
    });
    return false;
}

Task<> Session::republishCard(const Revocation before)
{
    (void)co_await refreshOwnCard();
    bazarish::log::info("the card names this account's current keys and revocation now");
    if (publishedCard().value().revocation != before) {
        announceNewRouting();
    }
}

Task<bool> Session::renewDelegationIfDue(const std::int64_t now, const std::int64_t leadSeconds)
{
    if (!isPrimary() || !hasI2pDestination()) {
        co_return false;
    }
    const I2pDestStatus status = co_await i2pDestStatus();
    const bool due = status.transientExpires == 0 || status.transientExpires - now <= leadSeconds;
    if (!status.approved() || !due || !isPrimary() || !hasI2pDestination()) {
        co_return false;
    }
    co_await redelegate();
    co_return true;
}

void Session::begin(Task<> task, std::function<void(const std::exception_ptr& failure)> ended)
{
    tasks_.push_back(Begun{std::move(task), std::move(ended)});
    Begun& begun = tasks_.back();
    {
        const Stepping step(stepping_);
        begun.task.start();
    }
    endTasks();
}

void Session::endTasks()
{
    if (stepping_ > 0) {
        return;
    }
    while (true) {
        const auto ended = std::find_if(
            tasks_.begin(), tasks_.end(), [](const Begun& begun) { return begun.task.done(); });
        if (ended == tasks_.end()) {
            return;
        }
        Begun done = std::move(*ended);
        tasks_.erase(ended);
        std::exception_ptr failure;
        try {
            done.task.take();
        } catch (const std::exception&) {
            // error-hiding: allowed - handed to the one who began it
            failure = std::current_exception();
        }
        { const Task<> gone = std::move(done.task); }
        done.ended(failure);
    }
}

void Session::logFailure(const char* const what, const std::exception_ptr& failure)
{
    if (!failure) {
        return;
    }
    try {
        std::rethrow_exception(failure);
    } catch (const std::exception& error) {
        bazarish::log::warn("{}: {}", what, error.what());
    }
}

}  // namespace bazarish::client
