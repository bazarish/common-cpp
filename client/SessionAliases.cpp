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

Session::AliasSeen seenOnRegistry(const registry::RegistryLink& link, const SecretBytes& nameSeed, const AliasQuery& query,
    const std::string& descriptor)
{
    const registry::NameSlot slot = registry::deriveSlot(query);
    const registry::NameAnswer answer = registry::resolveSlot(slot, link.readHosts, link.get, link.root, link.clock(), *link.floor);
    Session::AliasSeen seen;
    seen.alias = query.name;
    if (answer.leaf.has_value() && answer.leaf->term.has_value()) {
        seen.ours = answer.leaf->term->owner == registry::publicKeyOf(registry::ownerIdentity(nameSeed, slot.slot, 0));
        seen.notAfter = static_cast<std::int64_t>(answer.leaf->term->expiresAt);
    }
    seen.live = answer.state == registry::NameState::eDescriptor && answer.descriptor == descriptor;
    return seen;
}

}  // namespace

registry::RegistryLink Session::registryLink() const
{
    if (registryLinkMaker_) {
        return registryLinkMaker_();
    }
    return registryLinkOverI2p(
        readySharedI2pRouter(), tunnelPrivacy(), accountLabel(), registryFloor());
}

std::unique_ptr<registry::RegistryWallet> Session::openWallet()
{
    requirePrimary("hold aliases");
    const bool carried = db_->has(kWalletCarriedRow);
    const bool known = db_->has(kWalletRow) && !carried;
    auto wallet = std::make_unique<registry::RegistryWallet>(registry::nameSeedOf(*root_), registryLink(),
        registry::WalletStore{
            [this] { return db_->get(kWalletRow); }, [this](const Bytes& saved) { db_->put(kWalletRow, saved); }});
    bool restored = false;
    if (carried || (!known && !walletRestored_)) {
        restored = wallet->restoreFromCell() || carried;
    }
    walletRestored_ = walletRestored_ || !known;
    if (carried) {
        db_->erase(kWalletCarriedRow);
    }
    const bool forgot = !aliasGone_.empty();
    for (const std::string& name : aliasGone_) {
        wallet->forgetName(name);
    }
    aliasGone_.clear();
    if (restored) {
        takeWalletNames(*wallet);
    } else if (forgot) {
        persistMeta();
    }
    return wallet;
}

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

void Session::cellWrittenByHand(registry::RegistryWallet& wallet)
{
    if (!wallet.hasCell()) {
        return;
    }
    try {
        tellDevicesRereadCell(wallet.writeCellNow());
    } catch (const std::exception& error) {
        log::info("the cell waits for its next write: {}", error.what());
    }
}

bool Session::finishOpenAliasOps(registry::RegistryWallet& wallet)
{
    if (wallet.resumeOpen() == 0) {
        return false;
    }
    takeWalletNames(wallet);
    cellWrittenByHand(wallet);
    return true;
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

bool Session::rereadCellRoundRobin(registry::RegistryWallet& wallet, const std::uint64_t notBefore)
{
    if (!wallet.rereadCell(notBefore)) {
        return false;
    }
    takeWalletNames(wallet);
    return true;
}

bool Session::rereadAliasCellIfDue()
{
    if (!isPrimary() || !cellReread_.has_value() || nowSeconds() < cellReread_->dueAt) {
        return false;
    }
    const std::uint64_t notBefore = cellReread_->notBefore;
    const std::unique_ptr<registry::RegistryWallet> wallet = openWallet();
    const bool fresh = rereadCellRoundRobin(*wallet, notBefore);
    cellReread_.reset();
    persistMeta();
    return fresh;
}

bool Session::aliasRereadNow()
{
    const std::uint64_t notBefore = cellReread_.has_value() ? cellReread_->notBefore : 0;
    const std::unique_ptr<registry::RegistryWallet> wallet = openWallet();
    (void)finishOpenAliasOps(*wallet);
    if (cellReread_.has_value()) {
        cellReread_.reset();
        persistMeta();
    }
    return rereadCellRoundRobin(*wallet, notBefore);
}

Session::AliasDeposit Session::aliasOpenDeposit()
{
    const auto wallet = openWallet();
    (void)finishOpenAliasOps(*wallet);
    const AliasDeposit opened = depositOf(wallet->openDeposit(), *wallet);
    cellWrittenByHand(*wallet);
    return opened;
}

Session::AliasQuote Session::aliasDepositQuote(const std::string& id)
{
    const registry::DepositQuote quoted = openWallet()->quote(fromHex(id));
    return AliasQuote{quoted.microUsdPerXmr, quoted.until - quoted.from};
}

Session::AliasDeposit Session::aliasDepositState(const std::string& id)
{
    const auto wallet = openWallet();
    return depositOf(wallet->depositState(fromHex(id)), *wallet);
}

std::vector<Session::AliasDeposit> Session::aliasDeposits()
{
    std::vector<AliasDeposit> out;
    const auto wallet = openWallet();
    for (const registry::DepositView& view : wallet->deposits()) {
        out.push_back(depositOf(view, *wallet));
    }
    return out;
}

void Session::aliasRemoveDeposit(const std::string& id)
{
    const std::unique_ptr<registry::RegistryWallet> wallet = openWallet();
    wallet->removeDeposit(fromHex(id));
    cellWrittenByHand(*wallet);
}

std::uint64_t Session::aliasRedeem(const std::string& id)
{
    const auto wallet = openWallet();
    const bool finished = finishOpenAliasOps(*wallet);
    std::uint64_t taken = 0;
    try {
        taken = wallet->redeem(fromHex(id));
    } catch (const registry::RegistryRefused& refused) {
        if (!finished || refused.code() != "FUNDS") {
            throw;
        }
        return 0;
    }
    cellWrittenByHand(*wallet);
    return taken;
}

std::uint64_t Session::aliasBalanceUsd()
{
    return openWallet()->balanceUsd();
}

bool Session::aliasWalletReady()
{
    return openWallet()->hasCell();
}

std::uint64_t Session::aliasPriceUsd(const std::string& nameWithWord)
{
    const AliasQuery query = parseAliasQuery(nameWithWord);
    return registry::priceOf(registry::kFirstPrices, static_cast<std::uint8_t>(normalizeAlias(query.name).size()));
}

void Session::aliasBuy(const std::string& nameWithWord, const std::uint64_t years)
{
    const AliasQuery query = parseAliasQuery(nameWithWord);
    const std::unique_ptr<registry::RegistryWallet> wallet = openWallet();
    (void)finishOpenAliasOps(*wallet);
    wallet->buy(query, years);
    std::erase(aliasGone_, query.name);
    takeWalletNames(*wallet);
    cellWrittenByHand(*wallet);
    tellDevicesOurAliases();
}

void Session::aliasRenew(const std::string& alias, const std::uint64_t years)
{
    const std::unique_ptr<registry::RegistryWallet> wallet = openWallet();
    (void)finishOpenAliasOps(*wallet);
    wallet->renew(heldQuery(alias), years);
    takeWalletNames(*wallet);
    cellWrittenByHand(*wallet);
    tellDevicesOurAliases();
}

void Session::setAliasBinding(const std::string& alias, const bool on)
{
    const AliasQuery query = heldQuery(alias);
    const std::unique_ptr<registry::RegistryWallet> wallet = openWallet();
    (void)finishOpenAliasOps(*wallet);
    wallet->bind(query, on ? std::optional<std::string>(aliasDescriptorText()) : std::nullopt);
    takeWalletNames(*wallet);
    for (AliasHolding& holding : aliasNames_) {
        if (holding.alias == alias) {
            holding.live = on;
        }
    }
    persistMeta();
    queueRoutingFanout();
    cellWrittenByHand(*wallet);
    tellDevicesOurAliases();
}

std::string Session::aliasReceivingCode(const std::string& alias)
{
    const registry::OwnerKey key = openWallet()->receivingKey(AliasQuery{parseAliasQuery(alias).name});
    return toBase64Url(registry::canonicalCbor(registry::ownerKeyJson(key)));
}

std::string Session::aliasOffer(const std::string& alias, const std::string& receivingCode)
{
    const registry::OwnerKey to = registry::ownerKeyFromJson(registry::parseCanonicalCbor(fromBase64Url(receivingCode)));
    const std::uint64_t expiresAt = static_cast<std::uint64_t>(
        nowSeconds() + static_cast<std::int64_t>(registry::kOfferMaxSeconds) - kOfferClockMarginSeconds);
    const std::string code = toBase64Url(openWallet()->offer(heldQuery(alias), to, expiresAt));
    aliasOffered_[alias] = static_cast<std::int64_t>(expiresAt);
    persistMeta();
    return code;
}

bool Session::settleOfferedAliases()
{
    if (aliasOffered_.empty()) {
        return false;
    }
    const registry::RegistryLink link = registryLink();
    const SecretBytes nameSeed = registry::nameSeedOf(*root_);
    const std::string descriptor = myDest_.empty() ? std::string() : aliasDescriptorText();
    bool gone = false;
    for (auto offered = aliasOffered_.begin(); offered != aliasOffered_.end();) {
        const auto held = std::find_if(aliasNames_.begin(), aliasNames_.end(),
            [&offered](const AliasHolding& holding) { return holding.alias == offered->first; });
        if (held == aliasNames_.end()) {
            offered = aliasOffered_.erase(offered);
            continue;
        }
        const AliasSeen seen = seenOnRegistry(link, nameSeed, AliasQuery{held->alias, held->word}, descriptor);
        if (!seen.ours) {
            aliasGone_.push_back(held->alias);
            aliasNames_.erase(held);
            offered = aliasOffered_.erase(offered);
            gone = true;
            continue;
        }
        if (offered->second < nowSeconds()) {
            offered = aliasOffered_.erase(offered);
            continue;
        }
        ++offered;
    }
    persistMeta();
    if (gone) {
        tellDevicesOurAliases();
    }
    return gone;
}

void Session::aliasAccept(const std::string& alias, const std::string& offerCode)
{
    const AliasQuery query{parseAliasQuery(alias).name};
    const std::unique_ptr<registry::RegistryWallet> wallet = openWallet();
    (void)finishOpenAliasOps(*wallet);
    wallet->accept(query, fromBase64Url(offerCode));
    std::erase(aliasGone_, query.name);
    takeWalletNames(*wallet);
    cellWrittenByHand(*wallet);
    tellDevicesOurAliases();
}

std::string Session::aliasGiveTokens(const std::uint64_t usd)
{
    const std::unique_ptr<registry::RegistryWallet> wallet = openWallet();
    (void)finishOpenAliasOps(*wallet);
    const std::string code = toBase64Url(wallet->give(usd));
    cellWrittenByHand(*wallet);
    return code;
}

std::uint64_t Session::aliasTakeTokens(const std::string& code)
{
    const std::unique_ptr<registry::RegistryWallet> wallet = openWallet();
    (void)finishOpenAliasOps(*wallet);
    const std::uint64_t taken = wallet->take(fromBase64Url(code));
    cellWrittenByHand(*wallet);
    return taken;
}

std::vector<Session::AliasGift> Session::aliasGifts()
{
    std::vector<AliasGift> out;
    for (const registry::GiftView& gift : openWallet()->gifts()) {
        out.push_back(AliasGift{toHex(gift.giftId), gift.valueUsd, static_cast<std::int64_t>(gift.at),
            static_cast<std::int64_t>(gift.until)});
    }
    return out;
}

std::string Session::aliasGiftCode(const std::string& id)
{
    return toBase64Url(openWallet()->giftCode(fromHex(id)));
}

std::uint64_t Session::aliasTakeBack(const std::string& id)
{
    const std::unique_ptr<registry::RegistryWallet> wallet = openWallet();
    (void)finishOpenAliasOps(*wallet);
    const std::uint64_t returned = wallet->takeBack(fromHex(id));
    cellWrittenByHand(*wallet);
    return returned;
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

bool Session::pushAliasDescriptor()
{
    if (!aliasUpdatePending()) {
        return false;
    }
    const std::unique_ptr<registry::RegistryWallet> wallet = openWallet();
    const std::int64_t now = nowSeconds();
    bool changed = false;
    for (AliasHolding& holding : aliasNames_) {
        const AliasQuery query{holding.alias, holding.word};
        if (holding.renewAfter <= now) {
            try {
                wallet->renew(query, kRenewYears);
                changed = true;
            } catch (const registry::RegistryRefused& refused) {
                log::info("name {} not renewed: {}", holding.alias, refused.what());
                holding.renewAfter = now + kAliasCheckIntervalSeconds;
            }
        }
        if (holding.bound && !holding.live && !myDest_.empty()) {
            wallet->bind(query, aliasDescriptorText());
            holding.live = true;
            changed = true;
        }
    }
    takeWalletNames(*wallet);
    if (changed) {
        tellDevicesOurAliases();
    }
    if (!aliasUpdatePending()) {
        noteRegistryTold();
    }
    return changed;
}

std::size_t Session::refreshAliasTokens()
{
    if (!isPrimary() || !db_->has(kWalletRow)) {
        return 0;
    }
    return openWallet()->refreshAgingTokens();
}

bool Session::aliasFinishOpen()
{
    if (!isPrimary() || !db_->has(kWalletRow)) {
        return false;
    }
    const std::unique_ptr<registry::RegistryWallet> wallet = openWallet();
    return finishOpenAliasOps(*wallet);
}

bool Session::writeAliasCellIfDue()
{
    if (!isPrimary() || !db_->has(kWalletRow)) {
        return false;
    }
    const std::unique_ptr<registry::RegistryWallet> wallet = openWallet();
    if (!wallet->writeCellIfDue()) {
        return false;
    }
    tellDevicesRereadCell(wallet->cellWrittenAt());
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
    for (const AliasHolding& holding : aliasNames_) {
        context.names.push_back(AliasQuery{holding.alias, holding.word});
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
        for (const AliasQuery& query : context.names) {
            const registry::RegistryLink link = context.registry
                ? context.registry()
                : registryLinkOverI2p(
                    readySharedI2pRouter(), context.privacy, context.accountLabel, context.registryFloor);
            out.seen.push_back(seenOnRegistry(link, nameSeed, query, context.descriptor));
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
