// Bazarish project (c) 2026
#include "AccountDb.hpp"
#include "FederationFetch.hpp"
#include "I2pRouter.hpp"
#include "Session.hpp"

#include <bazarish/Address.hpp>
#include <bazarish/Bytes.hpp>
#include <bazarish/Clock.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/RegistryCbor.hpp>
#include <bazarish/RegistryRules.hpp>
#include <bazarish/RegistryTypes.hpp>

#include <algorithm>
#include <functional>
#include <map>
#include <optional>
#include <tuple>
#include <type_traits>
#include <utility>

namespace bazarish::client {

namespace {

constexpr char kWalletRow[] = "registry-wallet";
constexpr char kWalletCarriedRow[] = "registry-wallet-carried";
constexpr char kBundleWalletField[] = "wallet";
constexpr std::int64_t kAliasCheckIntervalSeconds = 24 * 3600;
constexpr std::int64_t kAliasCheckJitterSeconds = 6 * 3600;
constexpr std::int64_t kRenewAheadSeconds = 30 * 24 * 3600;
constexpr std::int64_t kRenewJitterSeconds = 24 * 3600;
constexpr std::uint64_t kRenewYears = 1;
constexpr std::int64_t kOfferClockMarginSeconds = 3600;
constexpr std::size_t kAliasesMessageIdBytes = 8;
constexpr std::int64_t kCellRereadMinSeconds = 2 * 60;
constexpr std::int64_t kCellRereadMaxSeconds = 5 * 60;

Session::AliasDeposit depositOf(const registry::DepositView& view, const registry::RegistryWallet& wallet)
{
    return Session::AliasDeposit{toHex(view.depositId), view.address, view.creditedMicroUsd, view.redeemedMicroUsd,
        view.cellMade, wallet.takeableUsd(view), wallet.cellFeeDueUsd()};
}

std::int64_t renewMomentFor(const std::int64_t notAfter)
{
    return notAfter - kRenewAheadSeconds + static_cast<std::int64_t>(randomBelow(kRenewJitterSeconds));
}

std::uint32_t ownerIndexOf(const std::optional<Bytes>& wallet, const std::string& alias)
{
    if (!wallet.has_value()) {
        return 0;
    }
    const std::map<std::string, std::uint32_t> indexes = registry::RegistryWallet::ownerIndexes(*wallet);
    const auto kept = indexes.find(alias);
    return kept == indexes.end() ? 0 : kept->second;
}

Session::AliasSeen seenOnRegistry(const registry::RegistryLink& link, const SecretBytes& nameSeed, const AliasQuery& query,
    const std::uint32_t firstIndex, const std::string& descriptor)
{
    const registry::NameSlot slot = registry::deriveSlot(query);
    const registry::NameAnswer answer = registry::resolveSlot(slot, link.readHosts, link.get, link.root, link.clock(), *link.floor);
    Session::AliasSeen seen;
    seen.alias = query.name;
    if (answer.state != registry::NameState::eFree && answer.leaf->term.has_value()) {
        for (std::uint32_t n = firstIndex; n < firstIndex + registry::kOwnerScanGap && !seen.ours; ++n) {
            seen.ours = answer.leaf->term->owner == registry::publicKeyOf(registry::ownerIdentity(nameSeed, slot.slot, n));
        }
        seen.notAfter = static_cast<std::int64_t>(answer.leaf->term->expiresAt);
    }
    seen.live = answer.state == registry::NameState::eDescriptor && answer.descriptor == descriptor;
    return seen;
}

template <class Step>
auto held(const Session::AliasHold& hold, Step step)
{
    using Result = std::invoke_result_t<Step&, Session&>;
    if constexpr (std::is_void_v<Result>) {
        hold([&step](Session& session) { step(session); });
    } else {
        std::optional<Result> result;
        hold([&step, &result](Session& session) { result.emplace(step(session)); });
        return std::move(result).value();
    }
}

template <class Change>
void changeHolding(std::vector<Session::AliasHolding>& names, const std::string& alias, const Change& change)
{
    const auto holding = std::find_if(
        names.begin(), names.end(), [&alias](const Session::AliasHolding& name) { return name.alias == alias; });
    if (holding != names.end()) {
        change(*holding);
    }
}

}  // namespace

void Session::carryWallet(nlohmann::json& bundle) const
{
    if (const std::optional<Bytes> saved = db_->get(kWalletRow); saved.has_value()) {
        bundle[kBundleWalletField] = toBase64(*saved);
    }
}

void Session::importCarriedWallet(AccountDb& db, const nlohmann::json& bundle, const bool primary)
{
    if (!bundle.contains(kBundleWalletField)) {
        return;
    }
    if (!primary) {
        throw std::runtime_error("only a primary device's bundle carries the alias wallet");
    }
    db.put(kWalletRow, fromBase64(bundle.at(kBundleWalletField).get<std::string>()));
    db.put(kWalletCarriedRow, Bytes{});
}

void Session::takeWalletNames(const registry::RegistryWallet& wallet)
{
    for (const registry::HeldName& held : wallet.names()) {
        const auto kept = std::find_if(aliasNames_.begin(), aliasNames_.end(),
            [&held](const AliasHolding& holding) { return holding.alias == held.name; });
        const std::int64_t notAfter = static_cast<std::int64_t>(held.expiresAt);
        if (kept == aliasNames_.end()) {
            aliasNames_.push_back(AliasHolding{held.name, held.word, notAfter, held.bound, held.bound,
                renewMomentFor(notAfter)});
            continue;
        }
        if (kept->notAfter != notAfter) {
            kept->renewAfter = renewMomentFor(notAfter);
        }
        kept->word = held.word;
        kept->notAfter = notAfter;
        kept->live = kept->live && kept->bound == held.bound;
        kept->bound = held.bound;
    }
    persistMeta();
}

AliasQuery Session::heldQuery(const std::string& alias) const
{
    const auto held = std::find_if(aliasNames_.begin(), aliasNames_.end(),
        [&alias](const AliasHolding& holding) { return holding.alias == alias; });
    if (held == aliasNames_.end()) {
        throw std::runtime_error("this account does not hold that name");
    }
    return AliasQuery{held->alias, held->word};
}

std::string Session::aliasDescriptorText() const
{
    return inviteUri();
}

void Session::tellDevicesOurAliases()
{
    try {
        submitSignedToSelf(envelope("device.aliases", toHex(randomBytes(kAliasesMessageIdBytes)),
                               {{"aliases", aliasNamesToJson()}}),
            "device.aliases");
    } catch (const std::exception& error) {
        log::info("could not tell this account's other devices about its names: {}", error.what());
    }
}

void Session::takeDevicesAliases(const nlohmann::json& body)
{
    std::vector<AliasHolding> names;
    for (const nlohmann::json& held : body.at("aliases")) {
        const std::int64_t notAfter = held.at("notAfter").get<std::int64_t>();
        names.push_back(AliasHolding{held.at("alias").get<std::string>(), held.value("word", std::string()),
            notAfter, held.at("bound").get<bool>(), held.value("live", false), renewMomentFor(notAfter)});
    }
    aliasNames_ = std::move(names);
    persistMeta();
}

void Session::tellDevicesRereadCell(const std::uint64_t writtenAt)
{
    try {
        submitSignedToSelf(envelope("device.cell", toHex(randomBytes(kAliasesMessageIdBytes)),
                               {{"writtenAt", writtenAt}}),
            "device.cell");
    } catch (const std::exception& error) {
        log::info("could not ask this account's other devices to reread its cell: {}", error.what());
    }
}

void Session::takeCellRereadNote(const nlohmann::json& body)
{
    const std::uint64_t writtenAt = body.at("writtenAt").get<std::uint64_t>();
    if (cellReread_.has_value()) {
        cellReread_->notBefore = std::max(cellReread_->notBefore, writtenAt);
    } else {
        cellReread_ = CellReread{writtenAt,
            nowSeconds() + kCellRereadMinSeconds
                + static_cast<std::int64_t>(randomBelow(kCellRereadMaxSeconds - kCellRereadMinSeconds + 1))};
    }
    persistMeta();
}

std::uint64_t Session::aliasPriceUsd(const std::string& nameWithWord)
{
    const AliasQuery query = parseAliasQuery(nameWithWord);
    return registry::priceOf(registry::kFirstPrices, static_cast<std::uint8_t>(normalizeAlias(query.name).size()));
}

void Session::scheduleNextAliasCheck(const std::int64_t from)
{
    aliasCheckAfter_
        = from + kAliasCheckIntervalSeconds + static_cast<std::int64_t>(randomBelow(kAliasCheckJitterSeconds));
}

bool Session::aliasUpdatePending() const
{
    const std::int64_t now = nowSeconds();
    return std::any_of(aliasNames_.begin(), aliasNames_.end(), [this, now](const AliasHolding& holding) {
        return (holding.bound && !holding.live && !myDest_.empty()) || holding.renewAfter <= now;
    });
}

bool Session::aliasServicingDue() const
{
    const std::optional<std::int64_t> dueAt = aliasServiceDueAt();
    return dueAt.has_value() && nowSeconds() >= *dueAt;
}

std::optional<std::int64_t> Session::aliasServiceDueAt() const
{
    const std::optional<Bytes> wallet = isPrimary() ? db_->get(kWalletRow) : std::nullopt;
    if (!isPrimary() || (aliasNames_.empty() && !wallet.has_value() && !cellReread_.has_value())) {
        return std::nullopt;
    }
    std::int64_t dueAt = aliasUpdatePending() ? nowSeconds() : aliasCheckAfter_;
    if (cellReread_.has_value()) {
        dueAt = std::min(dueAt, cellReread_->dueAt);
    }
    if (wallet.has_value()) {
        if (const std::optional<std::uint64_t> cellDue = registry::RegistryWallet::cellDueAt(*wallet)) {
            dueAt = std::min(dueAt, static_cast<std::int64_t>(*cellDue));
        }
    }
    return dueAt;
}

Session::AliasWork Session::aliasWork()
{
    return AliasWork([this](const std::function<void(Session&)>& step) { step(*this); });
}

Session::AliasWork::AliasWork(AliasHold hold)
    : hold_(std::move(hold))
{
    held(hold_, [this](Session& session) {
        primary_ = session.isPrimary();
        if (primary_) {
            nameSeed_.emplace(registry::nameSeedOf(*session.root_));
        }
        registry_ = session.registryLinkMaker_;
        floor_ = session.registryFloor();
        privacy_ = tunnelPrivacy();
        accountLabel_ = session.accountLabel();
        stop_ = session.registryStop_.get_token();
    });
}

const SecretBytes& Session::AliasWork::nameSeed() const
{
    if (!nameSeed_.has_value()) {
        throw DeviceRoleRefusal("only a primary device can hold aliases");
    }
    return *nameSeed_;
}

registry::RegistryLink Session::AliasWork::link() const
{
    if (registry_) {
        return registry_();
    }
    return registryLinkOverI2p(readySharedI2pRouter(), privacy_, accountLabel_, floor_, stop_);
}

registry::RegistryWallet& Session::AliasWork::wallet()
{
    if (wallet_ != nullptr) {
        return *wallet_;
    }
    const SecretBytes& seed = nameSeed();
    const auto [carried, known, restoredBefore] = held(hold_, [](Session& session) {
        const bool carriedRow = session.db_->has(kWalletCarriedRow);
        return std::tuple{carriedRow, session.db_->has(kWalletRow) && !carriedRow, session.walletRestored_};
    });
    const AliasHold hold = hold_;
    auto opened = std::make_unique<registry::RegistryWallet>(seed, link(),
        registry::WalletStore{[hold] { return held(hold, [](Session& session) { return session.db_->get(kWalletRow); }); },
            [hold](const Bytes& saved) {
                held(hold, [&saved](Session& session) { session.db_->put(kWalletRow, saved); });
            }});
    bool restored = false;
    if (carried || (!known && !restoredBefore)) {
        restored = opened->restoreFromCell() || carried;
    }
    const std::vector<std::string> gone = held(hold_, [carried, known](Session& session) {
        session.walletRestored_ = session.walletRestored_ || !known;
        if (carried) {
            session.db_->erase(kWalletCarriedRow);
        }
        return std::exchange(session.aliasGone_, {});
    });
    for (const std::string& name : gone) {
        opened->forgetName(name);
    }
    wallet_ = std::move(opened);
    if (restored) {
        takeNames();
    } else if (!gone.empty()) {
        held(hold_, [](Session& session) { session.persistMeta(); });
    }
    return *wallet_;
}

bool Session::AliasWork::hasWallet() const
{
    return held(hold_, [](Session& session) { return session.isPrimary() && session.db_->has(kWalletRow); });
}

AliasQuery Session::AliasWork::heldQuery(const std::string& alias) const
{
    return held(hold_, [&alias](Session& session) { return session.heldQuery(alias); });
}

void Session::AliasWork::takeNames()
{
    held(hold_, [this](Session& session) { session.takeWalletNames(*wallet_); });
}

void Session::AliasWork::tellAliases()
{
    held(hold_, [](Session& session) { session.tellDevicesOurAliases(); });
}

void Session::AliasWork::cellWrittenByHand()
{
    if (!wallet().hasCell()) {
        return;
    }
    std::uint64_t writtenAt = 0;
    try {
        writtenAt = wallet().writeCellNow();
    } catch (const std::exception& error) {
        log::info("the cell waits for its next write: {}", error.what());
        return;
    }
    held(hold_, [writtenAt](Session& session) { session.tellDevicesRereadCell(writtenAt); });
}

bool Session::AliasWork::resumeOpenOps()
{
    if (wallet().resumeOpen() == 0) {
        return false;
    }
    takeNames();
    cellWrittenByHand();
    return true;
}

bool Session::AliasWork::rereadCell(const std::uint64_t notBefore)
{
    if (!wallet().rereadCell(notBefore)) {
        return false;
    }
    takeNames();
    return true;
}

void Session::AliasWork::dropCellReread(const std::uint64_t notBefore)
{
    held(hold_, [notBefore](Session& session) {
        if (session.cellReread_.has_value() && session.cellReread_->notBefore <= notBefore) {
            session.cellReread_.reset();
            session.persistMeta();
        }
    });
}

bool Session::AliasWork::rereadAliasCellIfDue()
{
    const std::optional<std::uint64_t> notBefore
        = held(hold_, [](Session& session) -> std::optional<std::uint64_t> {
              if (!session.isPrimary() || !session.cellReread_.has_value()
                  || nowSeconds() < session.cellReread_->dueAt) {
                  return std::nullopt;
              }
              return session.cellReread_->notBefore;
          });
    if (!notBefore.has_value()) {
        return false;
    }
    const bool fresh = rereadCell(*notBefore);
    dropCellReread(*notBefore);
    return fresh;
}

bool Session::AliasWork::aliasRereadNow()
{
    const std::uint64_t notBefore = held(hold_, [](Session& session) {
        return session.cellReread_.has_value() ? session.cellReread_->notBefore : std::uint64_t{0};
    });
    (void)resumeOpenOps();
    dropCellReread(notBefore);
    return rereadCell(notBefore);
}

Session::AliasDeposit Session::AliasWork::aliasOpenDeposit()
{
    (void)resumeOpenOps();
    const AliasDeposit opened = depositOf(wallet().openDeposit(), wallet());
    cellWrittenByHand();
    return opened;
}

Session::AliasQuote Session::AliasWork::aliasDepositQuote(const std::string& id)
{
    const registry::DepositQuote quoted = wallet().quote(fromHex(id));
    return AliasQuote{
        quoted.microUsdPerXmr, registry::secondsLeft(quoted, static_cast<std::uint64_t>(nowSeconds()))};
}

Session::AliasDeposit Session::AliasWork::aliasDepositState(const std::string& id)
{
    registry::RegistryWallet& opened = wallet();
    return depositOf(opened.depositState(fromHex(id)), opened);
}

std::vector<Session::AliasDeposit> Session::AliasWork::aliasDeposits()
{
    std::vector<AliasDeposit> out;
    registry::RegistryWallet& opened = wallet();
    for (const registry::DepositView& view : opened.deposits()) {
        out.push_back(depositOf(view, opened));
    }
    return out;
}

void Session::AliasWork::aliasRemoveDeposit(const std::string& id)
{
    wallet().removeDeposit(fromHex(id));
    cellWrittenByHand();
}

std::uint64_t Session::AliasWork::aliasRedeem(const std::string& id)
{
    const bool finished = resumeOpenOps();
    std::uint64_t taken = 0;
    try {
        taken = wallet().redeem(fromHex(id));
    } catch (const registry::RegistryRefused& refused) {
        if (!finished || refused.code() != "FUNDS") {
            throw;
        }
        return 0;
    }
    cellWrittenByHand();
    return taken;
}

std::uint64_t Session::AliasWork::aliasBalanceUsd()
{
    return wallet().balanceUsd();
}

std::uint64_t Session::AliasWork::aliasExpiredUsd()
{
    return wallet().expiredUsd();
}

bool Session::AliasWork::aliasHasExpired()
{
    return hasWallet() && wallet().expiredUsd() != 0;
}

void Session::AliasWork::aliasForgetExpired()
{
    wallet().forgetExpired();
}

bool Session::AliasWork::aliasWalletReady()
{
    return wallet().hasCell();
}

void Session::AliasWork::aliasBuy(const std::string& nameWithWord, const std::uint64_t years)
{
    const AliasQuery query = parseAliasQuery(nameWithWord);
    (void)resumeOpenOps();
    wallet().buy(query, years);
    held(hold_, [this, &query](Session& session) {
        std::erase(session.aliasGone_, query.name);
        session.takeWalletNames(*wallet_);
    });
    cellWrittenByHand();
    tellAliases();
}

void Session::AliasWork::aliasRenew(const std::string& alias, const std::uint64_t years)
{
    (void)resumeOpenOps();
    wallet().renew(heldQuery(alias), years);
    takeNames();
    cellWrittenByHand();
    tellAliases();
}

void Session::AliasWork::setAliasBinding(const std::string& alias, const bool on)
{
    const AliasQuery query = heldQuery(alias);
    (void)resumeOpenOps();
    const std::optional<std::string> descriptor = on
        ? std::optional<std::string>(held(hold_, [](Session& session) { return session.aliasDescriptorText(); }))
        : std::nullopt;
    wallet().bind(query, descriptor);
    held(hold_, [this, &alias, on](Session& session) {
        session.takeWalletNames(*wallet_);
        changeHolding(session.aliasNames_, alias, [on](AliasHolding& holding) { holding.live = on; });
        session.persistMeta();
        session.queueRoutingFanout();
    });
    cellWrittenByHand();
    tellAliases();
}

std::string Session::AliasWork::aliasReceivingCode(const std::string& alias)
{
    const registry::OwnerKey key = wallet().receivingKey(AliasQuery{parseAliasQuery(alias).name});
    return toBase64Url(registry::canonicalCbor(registry::ownerKeyJson(key)));
}

std::string Session::AliasWork::aliasOffer(const std::string& alias, const std::string& receivingCode)
{
    const registry::OwnerKey to = registry::ownerKeyFromJson(registry::parseCanonicalCbor(fromBase64Url(receivingCode)));
    const std::uint64_t expiresAt = static_cast<std::uint64_t>(
        nowSeconds() + static_cast<std::int64_t>(registry::kOfferMaxSeconds) - kOfferClockMarginSeconds);
    const AliasQuery query = heldQuery(alias);
    const std::string code = toBase64Url(wallet().offer(query, to, expiresAt));
    held(hold_, [&alias, expiresAt](Session& session) {
        session.aliasOffered_[alias] = static_cast<std::int64_t>(expiresAt);
        session.persistMeta();
    });
    return code;
}

bool Session::AliasWork::settleOfferedAliases()
{
    struct Offered {
        AliasQuery query;
        std::uint32_t index = 0;
        std::int64_t until = 0;
    };
    std::string descriptor;
    const std::optional<std::vector<Offered>> offered
        = held(hold_, [&descriptor](Session& session) -> std::optional<std::vector<Offered>> {
              if (session.aliasOffered_.empty()) {
                  return std::nullopt;
              }
              std::vector<Offered> out;
              const std::optional<Bytes> wallet = session.db_->get(kWalletRow);
              for (auto offer = session.aliasOffered_.begin(); offer != session.aliasOffered_.end();) {
                  const auto holding = std::find_if(session.aliasNames_.begin(), session.aliasNames_.end(),
                      [&offer](const AliasHolding& name) { return name.alias == offer->first; });
                  if (holding == session.aliasNames_.end()) {
                      offer = session.aliasOffered_.erase(offer);
                      continue;
                  }
                  out.push_back(Offered{AliasQuery{holding->alias, holding->word},
                      ownerIndexOf(wallet, holding->alias), offer->second});
                  ++offer;
              }
              descriptor = session.myDest_.empty() ? std::string() : session.aliasDescriptorText();
              return out;
          });
    if (!offered.has_value()) {
        return false;
    }
    std::vector<std::string> given;
    if (!offered->empty()) {
        const registry::RegistryLink registry = link();
        for (const Offered& offer : *offered) {
            if (!seenOnRegistry(registry, nameSeed(), offer.query, offer.index, descriptor).ours) {
                given.push_back(offer.query.name);
            }
        }
    }
    held(hold_, [&offered, &given](Session& session) {
        const std::int64_t now = nowSeconds();
        for (const Offered& offer : *offered) {
            const bool gone = std::find(given.begin(), given.end(), offer.query.name) != given.end();
            if (gone) {
                session.aliasGone_.push_back(offer.query.name);
                std::erase_if(session.aliasNames_,
                    [&offer](const AliasHolding& holding) { return holding.alias == offer.query.name; });
            }
            if (gone || offer.until < now) {
                session.aliasOffered_.erase(offer.query.name);
            }
        }
        session.persistMeta();
    });
    if (given.empty()) {
        return false;
    }
    tellAliases();
    return true;
}

void Session::AliasWork::aliasAccept(const std::string& alias, const std::string& offerCode)
{
    const AliasQuery query{parseAliasQuery(alias).name};
    (void)resumeOpenOps();
    wallet().accept(query, fromBase64Url(offerCode));
    held(hold_, [this, &query](Session& session) {
        std::erase(session.aliasGone_, query.name);
        session.takeWalletNames(*wallet_);
    });
    cellWrittenByHand();
    tellAliases();
}

std::string Session::AliasWork::aliasGiveTokens(const std::uint64_t usd)
{
    (void)resumeOpenOps();
    const std::string code = toBase64Url(wallet().give(usd));
    cellWrittenByHand();
    return code;
}

Session::AliasTaken Session::AliasWork::aliasTakeTokens(const std::string& code)
{
    (void)resumeOpenOps();
    AliasTaken taken;
    taken.usd = wallet().take(fromBase64Url(code));
    if (taken.usd > registry::kCellFeeUsd) {
        try {
            taken.cellFeeUsd = wallet().makeCell();
        } catch (const std::exception& error) {
            log::warn("the transfer was received, the account's cell was not made: {}", error.what());
        }
    }
    cellWrittenByHand();
    return taken;
}

std::uint64_t Session::AliasWork::aliasMakeCell()
{
    (void)resumeOpenOps();
    const std::uint64_t paid = wallet().makeCell();
    takeNames();
    cellWrittenByHand();
    return paid;
}

std::vector<Session::AliasGift> Session::AliasWork::aliasGifts()
{
    std::vector<AliasGift> out;
    for (const registry::GiftView& gift : wallet().gifts()) {
        out.push_back(AliasGift{toHex(gift.giftId), gift.valueUsd, static_cast<std::int64_t>(gift.at),
            static_cast<std::int64_t>(gift.until)});
    }
    return out;
}

std::string Session::AliasWork::aliasGiftCode(const std::string& id)
{
    return toBase64Url(wallet().giftCode(fromHex(id)));
}

std::uint64_t Session::AliasWork::aliasTakeBack(const std::string& id)
{
    (void)resumeOpenOps();
    const std::uint64_t returned = wallet().takeBack(fromHex(id));
    cellWrittenByHand();
    return returned;
}

bool Session::AliasWork::pushAliasDescriptor()
{
    struct Due {
        AliasQuery query;
        bool renew = false;
        bool bind = false;
    };
    std::string descriptor;
    const std::vector<Due> due = held(hold_, [&descriptor](Session& session) {
        std::vector<Due> out;
        if (!session.aliasUpdatePending()) {
            return out;
        }
        const std::int64_t now = nowSeconds();
        for (const AliasHolding& holding : session.aliasNames_) {
            out.push_back(Due{AliasQuery{holding.alias, holding.word}, holding.renewAfter <= now,
                holding.bound && !holding.live && !session.myDest_.empty()});
        }
        if (!session.myDest_.empty()) {
            descriptor = session.aliasDescriptorText();
        }
        return out;
    });
    if (due.empty()) {
        return false;
    }
    (void)wallet();
    bool changed = false;
    for (const Due& name : due) {
        if (name.renew) {
            try {
                changed = wallet().renewEnding(name.query, kRenewYears, static_cast<std::uint64_t>(kRenewAheadSeconds))
                    || changed;
            } catch (const registry::RegistryRefused& refused) {
                log::info("name {} not renewed: {}", name.query.name, refused.what());
                held(hold_, [&name](Session& session) {
                    changeHolding(session.aliasNames_, name.query.name, [](AliasHolding& holding) {
                        holding.renewAfter = nowSeconds() + kAliasCheckIntervalSeconds;
                    });
                });
            }
        }
        if (name.bind) {
            wallet().bind(name.query, descriptor);
            changed = true;
            held(hold_, [&name](Session& session) {
                changeHolding(session.aliasNames_, name.query.name, [](AliasHolding& holding) { holding.live = true; });
            });
        }
    }
    takeNames();
    if (changed) {
        tellAliases();
    }
    held(hold_, [](Session& session) {
        if (!session.aliasUpdatePending()) {
            session.noteRegistryTold();
        }
    });
    return changed;
}

std::size_t Session::AliasWork::refreshAliasTokens()
{
    if (!hasWallet()) {
        return 0;
    }
    return wallet().refreshAgingTokens();
}

bool Session::AliasWork::aliasFinishOpen()
{
    if (!hasWallet()) {
        return false;
    }
    return resumeOpenOps();
}

bool Session::AliasWork::writeAliasCellIfDue()
{
    if (!hasWallet()) {
        return false;
    }
    if (!wallet().writeCellIfDue()) {
        return false;
    }
    const std::uint64_t writtenAt = wallet().cellWrittenAt();
    held(hold_, [writtenAt](Session& session) { session.tellDevicesRereadCell(writtenAt); });
    return true;
}

Session::AliasErrandContext Session::aliasErrandContext() const
{
    requirePrimary("look after an alias");
    AliasErrandContext context;
    context.rootPem = root_->privatePem();
    context.registry = registryLinkMaker_;
    context.registryFloor = registryFloor();
    context.privacy = tunnelPrivacy();
    context.accountLabel = accountLabel();
    context.stop = registryStop_.get_token();
    const std::optional<Bytes> wallet = db_->get(kWalletRow);
    for (const AliasHolding& holding : aliasNames_) {
        context.names.push_back(
            AliasErrandName{AliasQuery{holding.alias, holding.word}, ownerIndexOf(wallet, holding.alias)});
    }
    if (!myDest_.empty()) {
        context.descriptor = aliasDescriptorText();
    }
    return context;
}

Session::AliasErrandResult Session::runAliasErrand(const AliasErrandContext& context)
{
    AliasErrandResult out;
    try {
        const SecretBytes nameSeed = registry::nameSeedOf(Identity::fromPrivatePem(context.rootPem));
        for (const AliasErrandName& name : context.names) {
            const registry::RegistryLink link = context.registry
                ? context.registry()
                : registryLinkOverI2p(
                    readySharedI2pRouter(), context.privacy, context.accountLabel, context.registryFloor, context.stop);
            out.seen.push_back(seenOnRegistry(link, nameSeed, name.query, name.ownerIndex, context.descriptor));
        }
        out.ok = true;
    } catch (const std::exception& error) {
        out.error = error.what();
        out.cause = causeOf(error);
    }
    return out;
}

void Session::applyAliasErrand(const AliasErrandResult& result)
{
    if (!result.ok) {
        return;
    }
    for (const AliasSeen& seen : result.seen) {
        const auto held = std::find_if(aliasNames_.begin(), aliasNames_.end(),
            [&seen](const AliasHolding& holding) { return holding.alias == seen.alias; });
        if (held == aliasNames_.end()) {
            continue;
        }
        if (!seen.ours) {
            aliasGone_.push_back(seen.alias);
            aliasNames_.erase(held);
            continue;
        }
        if (held->notAfter != seen.notAfter) {
            held->renewAfter = renewMomentFor(seen.notAfter);
        }
        held->notAfter = seen.notAfter;
        held->live = seen.live;
    }
    scheduleNextAliasCheck(nowSeconds());
    persistMeta();
    if (!aliasUpdatePending()) {
        noteRegistryTold();
    }
}

}  // namespace bazarish::client
