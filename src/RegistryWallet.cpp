// Bazarish project (c) 2026
#include "bazarish/RegistryWallet.hpp"
#include "bazarish/BlindRsa.hpp"
#include "bazarish/Hybrid.hpp"
#include "bazarish/Log.hpp"
#include "bazarish/RegistryBox.hpp"
#include "bazarish/RegistryCbor.hpp"
#include "bazarish/RegistryCodec.hpp"
#include "bazarish/ResolvePuzzle.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <string_view>

namespace bazarish::registry {

namespace {

constexpr std::uint64_t kCellWriteDelayMaxSeconds = 6 * 60 * 60;
constexpr std::size_t kCellRereadCycles = 2;
constexpr std::uint64_t kCellKeepaliveSeconds = 90 * kDaySeconds;

using nlohmann::json;

constexpr char kHeld[] = "held";
constexpr char kPending[] = "pending";
constexpr char kSpent[] = "spent";
constexpr char kGiven[] = "given";
constexpr char kShared[] = "shared";
constexpr char kStopped[] = "stopped";
constexpr char kExpiredUsd[] = "expiredUsd";
constexpr char kRulesCode[] = "RULES";
constexpr std::uint64_t kGiftReturnLeadSeconds = 7 * kDaySeconds;
constexpr std::size_t kGiftIdBytes = 16;
constexpr std::uint64_t kRemovalNoticeSeconds = 7 * kDaySeconds;

struct Removable {
    const char* list;
    const char* key;
};

constexpr std::array<Removable, 5> kRemovable{{{"tokens", "prepared"}, {"journal", "opId"}, {"deposits", "depositId"},
    {"gifts", "giftId"}, {"names", "name"}}};

Bytes bytesOf(const json& value)
{
    return Bytes(value.get_binary().begin(), value.get_binary().end());
}

int rankOf(const std::string& state)
{
    if (state == kSpent || state == kGiven) {
        return 2;
    }
    return state == kPending ? 1 : 0;
}

json emptyState()
{
    return {{"tokens", json::array()}, {"journal", json::array()}, {"deposits", json::array()},
        {"names", json::array()}, {"gifts", json::array()}, {"removed", json::array()}, {"cellSeq", 0}};
}

void mergeBy(json& mine, const json& theirs, const char* const key, const std::function<void(json&, const json&)>& both)
{
    for (const json& one : theirs) {
        const auto found = std::find_if(mine.begin(), mine.end(), [&](const json& kept) { return kept.at(key) == one.at(key); });
        if (found == mine.end()) {
            mine.push_back(one);
        } else {
            both(*found, one);
        }
    }
}

bool spendable(const json& token)
{
    return token.at("state") == kHeld && !token.value(kStopped, false);
}

json nameNote(const AliasQuery& name, const std::uint32_t n, const std::uint64_t expiresAt, const std::optional<bool> bound)
{
    json note = {{"name", name.name}, {"word", name.word}, {"n", n}, {"expiresAt", expiresAt}};
    if (bound.has_value()) {
        note["bound"] = *bound;
    }
    return note;
}

std::vector<DenomKeyBody> issuingAmong(std::vector<DenomKeyBody> keys, const std::uint64_t now)
{
    std::erase_if(keys, [now](const DenomKeyBody& key) { return now < key.issueFrom || key.issueUntil <= now; });
    return keys;
}

std::vector<std::uint64_t> valuesOf(const std::vector<DenomKeyBody>& keys)
{
    std::vector<std::uint64_t> values;
    for (const DenomKeyBody& key : keys) {
        values.push_back(key.valueUsd);
    }
    return values;
}

json sealedState(const json& state, const std::uint64_t writtenAt)
{
    json sealed = state;
    sealed["cellWrittenAt"] = writtenAt;
    sealed.erase(kExpiredUsd);
    return sealed;
}

void mergeState(json& mine, const json& theirs, const bool theirsNewer = false)
{
    mergeBy(mine["tokens"], theirs.at("tokens"), "prepared", [](json& kept, const json& other) {
        if (rankOf(other.at("state")) > rankOf(kept.at("state"))) {
            kept = other;
        }
    });
    mergeBy(mine["journal"], theirs.at("journal"), "opId", [](json& kept, const json& other) {
        if (!other.at("open").get<bool>()) {
            kept["open"] = false;
        }
    });
    mergeBy(mine["deposits"], theirs.at("deposits"), "claimSecret", [](json& kept, const json& other) {
        if (!kept.contains("depositId") && other.contains("depositId")) {
            kept = other;
        }
    });
    for (const json& gone : theirs.value("removed", json::array())) {
        const auto known = std::find_if(mine["removed"].begin(), mine["removed"].end(), [&gone](const json& kept) {
            return kept.at("list") == gone.at("list") && kept.at("key") == gone.at("key");
        });
        if (known == mine["removed"].end()) {
            mine["removed"].push_back(gone);
        } else if (gone.at("at").get<std::uint64_t>() > known->at("at").get<std::uint64_t>()) {
            (*known)["at"] = gone.at("at");
        }
    }
    if (theirs.contains("gifts")) {
        mergeBy(mine["gifts"], theirs.at("gifts"), "giftId", [](json&, const json&) {});
    }
    mergeBy(mine["names"], theirs.at("names"), "name", [theirsNewer](json& kept, const json& other) {
        const std::uint64_t otherExpires = other.at("expiresAt").get<std::uint64_t>();
        const std::uint64_t keptExpires = kept.at("expiresAt").get<std::uint64_t>();
        if (otherExpires > keptExpires || (theirsNewer && otherExpires == keptExpires)) {
            kept = other;
        }
    });
}

}  // namespace

RegistryRefused::RegistryRefused(std::string code, const std::string& message, json detail)
    : std::runtime_error(message), code_(std::move(code)), detail_(std::move(detail))
{
}

const std::string& RegistryRefused::code() const
{
    return code_;
}

const json& RegistryRefused::detail() const
{
    return detail_;
}

std::vector<std::uint64_t> splitIntoDenominations(std::uint64_t valueUsd, std::vector<std::uint64_t> available)
{
    std::sort(available.rbegin(), available.rend());
    std::vector<std::uint64_t> parts;
    for (const std::uint64_t value : available) {
        while (valueUsd >= value) {
            parts.push_back(value);
            valueUsd -= value;
        }
    }
    if (valueUsd != 0) {
        throw RegistryRefused("KEY", "the token keys issuing now cannot make this sum", nullptr);
    }
    return parts;
}

RegistryWallet::RegistryWallet(SecretBytes nameSeed, RegistryLink link, WalletStore store)
    : nameSeed_(std::move(nameSeed)), link_(std::move(link)), store_(std::move(store))
{
    if (!link_.floor) {
        throw std::invalid_argument("a registry link names the floor of the heads it takes");
    }
    if (!link_.freshPath) {
        throw std::invalid_argument("a registry link says how it starts an operation on a fresh path");
    }
    const std::optional<Bytes> saved = store_.load();
    state_ = saved.has_value() ? parseCanonicalCbor(*saved) : emptyState();
    for (const char* const list : {"gifts", "removed"}) {
        if (!state_.contains(list)) {
            state_[list] = json::array();
        }
    }
}

RegistryWallet::Operation::Operation(RegistryWallet& wallet) : wallet_(wallet), lock_(wallet.mutex_)
{
    if (wallet_.operationDepth_++ == 0) {
        wallet_.link_.freshPath();
    }
}

RegistryWallet::Operation::~Operation()
{
    --wallet_.operationDepth_;
}

void RegistryWallet::save()
{
    store_.save(canonicalCbor(state_));
}

const CheckedHead& RegistryWallet::masterHead()
{
    const std::optional<Bytes> body = link_.get(link_.readHosts.front(), "/api/head");
    if (!body.has_value()) {
        throw RegistryUnavailable("the registry's master does not answer");
    }
    head_ = checkSignedHead(*body, link_.root, link_.clock());
    link_.floor->admit(head_->head);
    if (head_->head.rules != kKnownRulesVersion) {
        throw RegistryRefused(kRulesCode, "the registry runs rules this app does not know", nullptr);
    }
    return *head_;
}

json RegistryWallet::ask(const std::string& op, const json& body)
{
    const CheckedHead& head = masterHead();
    const Key reply = Key::generateSealing();
    const Bytes request = encodeChannelRequest(ChannelRequest{op, body, reply.publicDer()});
    const Bytes sealed
        = hybrid::seal(padMessage(request), Key::fromPublicDer(head.cert.channel), channelKid(head.cert.channel));
    const std::optional<Bytes> answer = link_.postSealed(sealed);
    if (!answer.has_value()) {
        throw RegistryUnavailable("the registry's master gave no answer");
    }
    const SecretBytes opened = hybrid::unseal(*answer, reply);
    const ChannelAnswer decoded = decodeChannelAnswer(unpadMessage(opened.bytes()));
    if (!decoded.ok.has_value()) {
        throw RegistryRefused(decoded.error, decoded.message, decoded.detail);
    }
    return *decoded.ok;
}

std::vector<DenomKeyBody> RegistryWallet::trustedKeys()
{
    const std::optional<Bytes> keysBody = link_.get(link_.readHosts.front(), kTokenKeysTarget);
    if (!keysBody.has_value()) {
        throw RegistryUnavailable("the registry's master does not name its token keys");
    }
    return tokenKeysFrom(*keysBody, link_.root);
}

std::vector<DenomKeyBody> RegistryWallet::issuingKeys()
{
    return issuingFrom(trustedKeys());
}

std::vector<DenomKeyBody> RegistryWallet::issuingFrom(const std::vector<DenomKeyBody>& keys)
{
    const std::vector<DenomKeyBody> issuing = issuingAmong(keys, link_.clock());
    requireKeysInLog(issuing, link_.relayHosts, link_.get, link_.root);
    return issuing;
}

json RegistryWallet::tokenJsonOf(const Bytes& prepared) const
{
    for (const json& token : state_.at("tokens")) {
        if (bytesOf(token.at("prepared")) == prepared) {
            return {{"keyId", token.at("keyId")}, {"prepared", token.at("prepared")}, {"sig", token.at("sig")}};
        }
    }
    throw std::logic_error("registry wallet: no such token");
}

json RegistryWallet::runJournaled(
    const std::string& op, json body, const std::vector<Bytes>& inputs, const Minting& minting, const json& name)
{
    const Bytes opId = randomBytes(kOpIdBytes);
    body["opId"] = binary(opId);
    json journalOutputs = json::array();
    if (op == "deposit.redeem" || op == "token.exchange") {
        json blinded = json::array();
        for (const std::uint64_t value : minting.values) {
            const auto issuing = std::find_if(minting.keys.begin(), minting.keys.end(),
                [value](const DenomKeyBody& key) { return key.valueUsd == value; });
            if (issuing == minting.keys.end()) {
                throw RegistryRefused("KEY", "no token key issues " + std::to_string(value) + " USD now", nullptr);
            }
            const blindrsa::PublicKey pub = blindrsa::PublicKey::fromDer(issuing->spki);
            const blindrsa::Blinded made = blindrsa::blind(pub, randomBytes(kSerialBytes));
            blinded.push_back({{"keyId", binary(issuing->keyId)}, {"msg", binary(made.message)}});
            journalOutputs.push_back({{"keyId", binary(issuing->keyId)}, {"spki", binary(issuing->spki)},
                {"value", value}, {"prepared", binary(made.prepared)}, {"inverse", binary(made.inverse.bytes())}});
        }
        body["blinded"] = blinded;
    }
    json inputList = json::array();
    if (op == "token.exchange" || op == "slot.buy" || op == "slot.renew" || op == "cell.make") {
        json tokens = json::array();
        for (const Bytes& prepared : inputs) {
            tokens.push_back(tokenJsonOf(prepared));
            inputList.push_back(binary(prepared));
            for (json& token : state_["tokens"]) {
                if (bytesOf(token.at("prepared")) == prepared) {
                    token["state"] = kPending;
                    token["opId"] = binary(opId);
                }
            }
        }
        body["tokens"] = tokens;
    }
    json entry = {{"opId", binary(opId)}, {"op", op}, {"body", body}, {"inputs", inputList},
        {"outputs", journalOutputs}, {"open", true}};
    if (!name.is_null()) {
        entry["name"] = name;
    }
    state_["journal"].push_back(std::move(entry));
    save();
    return sendEntry(state_["journal"].back());
}

json RegistryWallet::sendEntry(json& entry)
{
    const auto settleInputs = [&](const std::optional<std::size_t> spentIndex, const bool done) {
        const json& inputs = entry.at("inputs");
        for (std::size_t i = 0; i < inputs.size(); ++i) {
            const Bytes prepared = bytesOf(inputs[i]);
            for (json& token : state_["tokens"]) {
                if (bytesOf(token.at("prepared")) == prepared) {
                    token["state"] = done || spentIndex == i ? kSpent : kHeld;
                    token.erase("opId");
                }
            }
        }
    };
    json answer;
    try {
        answer = ask(entry.at("op").get<std::string>(), entry.at("body"));
    } catch (const RegistryRefused& refused) {
        if (refused.code() == kRulesCode) {
            throw;
        }
        std::optional<std::size_t> spentIndex;
        if (refused.code() == "SPENT" && refused.detail().is_object() && refused.detail().contains("index")) {
            spentIndex = refused.detail().at("index").get<std::size_t>();
        }
        settleInputs(spentIndex, false);
        entry["open"] = false;
        entry.erase("body");
        entry["inputs"] = json::array();
        entry["outputs"] = json::array();
        save();
        throw;
    }
    const json& outputs = entry.at("outputs");
    for (std::size_t i = 0; i < outputs.size(); ++i) {
        const json& output = outputs[i];
        const blindrsa::PublicKey pub = blindrsa::PublicKey::fromDer(bytesOf(output.at("spki")));
        const blindrsa::Blinded blinded{bytesOf(output.at("prepared")), {}, SecretBytes(bytesOf(output.at("inverse")))};
        const Bytes sig = blindrsa::finalize(pub, blinded, bytesOf(answer.at("sigs").at(i)));
        const bool known = std::any_of(state_["tokens"].begin(), state_["tokens"].end(),
            [&output](const json& token) { return token.at("prepared") == output.at("prepared"); });
        if (known) {
            continue;
        }
        state_["tokens"].push_back({{"keyId", output.at("keyId")}, {"prepared", output.at("prepared")},
            {"sig", binary(sig)}, {"value", output.at("value")}, {"state", kHeld}});
    }
    settleInputs(std::nullopt, true);
    entry["open"] = false;
    entry["outputs"] = json::array();
    const bool madeCell = entry.at("body").contains("cell");
    if (entry.at("op") == "deposit.open") {
        const Bytes signedBody = bytesOf(answer.at("body"));
        const json opened = parseCanonicalCbor(signedBody);
        for (json& deposit : state_["deposits"]) {
            if (deposit.contains("opId") && deposit.at("opId") == entry.at("opId")) {
                deposit["depositId"] = opened.at("depositId");
                deposit["address"] = opened.at("address");
            }
        }
    }
    if (madeCell) {
        state_["cellSeq"] = 1;
    }
    if (entry.contains("name")) {
        noteName(entry.at("name"));
    }
    if (answer.contains("receipt")) {
        const json receipt = parseCanonicalCbor(bytesOf(answer.at("receipt").at("body")));
        link_.floor->raise(head_->head.epoch, receipt.at("includeBeforeSeq").get<std::uint64_t>());
    }
    entry.erase("body");
    entry["inputs"] = json::array();
    save();
    return answer;
}

DepositView RegistryWallet::openDeposit()
{
    const Operation operation(*this);
    settle();
    if (state_.at("deposits").size() >= kMaxDeposits) {
        throw RegistryRefused("LIMIT", "a wallet holds at most " + std::to_string(kMaxDeposits) + " deposits", nullptr);
    }
    const Bytes claimSecret = randomBytes(kClaimSecretBytes);
    const Bytes claim = keyDigest(claimSecret);
    const std::uint64_t nonce = solvePuzzle(claim, kDepositPuzzleBits, link_.puzzleThreads);
    const Bytes opId = randomBytes(kOpIdBytes);
    state_["deposits"].push_back({{"claimSecret", binary(claimSecret)}, {"opId", binary(opId)}});
    const json body = {{"opId", binary(opId)}, {"claim", binary(claim)}, {"nonce", nonce}};
    state_["journal"].push_back({{"opId", binary(opId)}, {"op", "deposit.open"}, {"body", body},
        {"inputs", json::array()}, {"outputs", json::array()}, {"open", true}});
    save();
    (void)sendEntry(state_["journal"].back());
    cellChanged();
    for (const json& deposit : state_.at("deposits")) {
        if (deposit.contains("opId") && bytesOf(deposit.at("opId")) == opId) {
            return depositState(bytesOf(deposit.at("depositId")));
        }
    }
    throw std::logic_error("registry wallet: the opened deposit is gone");
}

DepositView RegistryWallet::depositState(const Bytes& depositId)
{
    const Operation operation(*this);
    for (const json& deposit : state_.at("deposits")) {
        if (!deposit.contains("depositId") || bytesOf(deposit.at("depositId")) != depositId) {
            continue;
        }
        const json answer = ask("deposit.state",
            {{"depositId", deposit.at("depositId")}, {"claimSecret", deposit.at("claimSecret")}});
        return DepositView{depositId, answer.at("address").get<std::string>(),
            answer.at("creditedMicroUsd").get<std::uint64_t>(), answer.at("redeemedMicroUsd").get<std::uint64_t>(),
            answer.at("cellMade").get<bool>()};
    }
    throw RegistryRefused("REFUSED", "no such deposit in this wallet", nullptr);
}

std::vector<DepositView> RegistryWallet::deposits()
{
    const Operation operation(*this);
    std::vector<DepositView> views;
    for (const json& deposit : state_.at("deposits")) {
        if (deposit.contains("depositId")) {
            views.push_back(DepositView{bytesOf(deposit.at("depositId")), deposit.at("address").get<std::string>()});
        }
    }
    return views;
}

void RegistryWallet::removeDeposit(const Bytes& depositId)
{
    const Operation operation(*this);
    const DepositView view = depositState(depositId);
    if (view.creditedMicroUsd != view.redeemedMicroUsd) {
        throw RegistryRefused("REFUSED", "the deposit still holds money", nullptr);
    }
    removeWhere("deposits", [&depositId](const json& deposit) {
        return deposit.contains("depositId") && bytesOf(deposit.at("depositId")) == depositId;
    });
    cellChanged();
}

void RegistryWallet::forgetName(const std::string& name)
{
    const std::lock_guard lock(mutex_);
    removeWhere("names", [&name](const json& held) { return held.at("name") == name; });
    cellChanged();
}

void RegistryWallet::removeWhere(const char* const list, const std::function<bool(const json&)>& gone)
{
    const auto removable = std::find_if(
        kRemovable.begin(), kRemovable.end(), [list](const Removable& one) { return std::string_view(one.list) == list; });
    json kept = json::array();
    for (const json& item : state_.at(list)) {
        if (!gone(item)) {
            kept.push_back(item);
            continue;
        }
        json& notices = state_["removed"];
        const auto known = std::find_if(notices.begin(), notices.end(), [&](const json& notice) {
            return notice.at("list") == list && notice.at("key") == item.at(removable->key);
        });
        if (known == notices.end()) {
            notices.push_back({{"list", list}, {"key", item.at(removable->key)}, {"at", link_.clock()}});
        } else {
            (*known)["at"] = link_.clock();
        }
    }
    state_[list] = kept;
}

void RegistryWallet::settle()
{
    removeWhere("journal", [](const json& entry) { return !entry.at("open").get<bool>(); });
    removeWhere("gifts", [this](const json& gift) {
        return std::none_of(gift.at("tokens").begin(), gift.at("tokens").end(), [this](const json& prepared) {
            return std::any_of(state_.at("tokens").begin(), state_.at("tokens").end(), [&prepared](const json& token) {
                return token.at("prepared") == prepared && token.at("state") == kGiven;
            });
        });
    });
    removeWhere("tokens", [](const json& token) { return token.at("state") == kSpent; });
    const std::uint64_t now = link_.clock();
    json notices = json::array();
    for (const json& gone : state_.at("removed")) {
        const std::uint64_t at = gone.at("at").get<std::uint64_t>();
        const Removable& removable = *std::find_if(kRemovable.begin(), kRemovable.end(),
            [&gone](const Removable& one) { return gone.at("list") == one.list; });
        json kept = json::array();
        for (const json& item : state_.at(removable.list)) {
            const bool named = item.contains(removable.key) && item.at(removable.key) == gone.at("key")
                && item.value("at", std::uint64_t{0}) <= at;
            if (!named) {
                kept.push_back(item);
            }
        }
        state_[removable.list] = kept;
        if (at + kRemovalNoticeSeconds > now) {
            notices.push_back(gone);
        }
    }
    state_["removed"] = notices;
    const auto unanswered = [this](const json& item) {
        return std::any_of(state_.at("journal").begin(), state_.at("journal").end(),
            [&item](const json& entry) { return entry.at("opId") == item.at("opId"); });
    };
    for (json& token : state_["tokens"]) {
        if (token.at("state") == kPending && !unanswered(token)) {
            token["state"] = kHeld;
            token.erase("opId");
        }
    }
    std::erase_if(state_["deposits"].get_ref<json::array_t&>(),
        [&unanswered](const json& deposit) { return !deposit.contains("depositId") && !unanswered(deposit); });
    save();
}

bool RegistryWallet::hasCell() const
{
    const std::lock_guard lock(mutex_);
    return state_.at("cellSeq").get<std::uint64_t>() > 0;
}

std::uint64_t piconeroToPay(const std::uint64_t wantedUsd, const std::uint64_t feeUsd,
    const std::uint64_t leftoverMicroUsd, const std::uint64_t microUsdPerXmr)
{
    if (microUsdPerXmr == 0) {
        throw std::invalid_argument("no rate to pay at");
    }
    const std::uint64_t neededMicroUsd = (wantedUsd + feeUsd) * kMicroUsdPerUsd;
    if (neededMicroUsd <= leftoverMicroUsd) {
        return 0;
    }
    const unsigned __int128 scaled
        = static_cast<unsigned __int128>(neededMicroUsd - leftoverMicroUsd) * kPiconeroPerXmr;
    return static_cast<std::uint64_t>((scaled + microUsdPerXmr - 1) / microUsdPerXmr);
}

std::uint64_t secondsLeft(const DepositQuote& quote, const std::uint64_t now)
{
    return quote.until > now ? quote.until - std::max(quote.from, now) : 0;
}

std::string xmrText(const std::uint64_t piconero)
{
    constexpr int kPiconeroDigits = 12;
    std::string fraction = std::to_string(piconero % kPiconeroPerXmr);
    fraction.insert(0, static_cast<std::size_t>(kPiconeroDigits) - fraction.size(), '0');
    while (!fraction.empty() && fraction.back() == '0') {
        fraction.pop_back();
    }
    const std::string whole = std::to_string(piconero / kPiconeroPerXmr);
    return fraction.empty() ? whole : whole + "." + fraction;
}

std::uint64_t RegistryWallet::redeem(const Bytes& depositId)
{
    const Operation operation(*this);
    const DepositView view = depositState(depositId);
    const std::uint64_t fee = cellFeeDueUsd();
    const std::uint64_t taken = takeableUsd(view);
    if (taken == 0) {
        throw RegistryRefused("FUNDS", "the deposit holds no whole dollar to take", nullptr);
    }
    json body;
    for (const json& deposit : state_.at("deposits")) {
        if (deposit.contains("depositId") && bytesOf(deposit.at("depositId")) == depositId) {
            body = {{"depositId", deposit.at("depositId")}, {"claimSecret", deposit.at("claimSecret")}};
        }
    }
    if (fee != 0) {
        settle();
        body["cell"] = firstCell(state_);
    }
    const std::vector<DenomKeyBody> keys = issuingKeys();
    (void)runJournaled("deposit.redeem", body, {}, {splitIntoDenominations(taken, valuesOf(keys)), keys});
    cellChanged();
    return taken;
}

json RegistryWallet::firstCell(const json& state) const
{
    const CellKeys keys = cellKeys(nameSeed_);
    const SealedBox box = sealCell(keys.sealSeed, keys.cellId, 1, canonicalCbor(sealedState(state, link_.clock())));
    return {{"cellKey", ownerKeyJson(publicKeyOf(keys.signer))}, {"salt", binary(box.salt)}, {"ct", binary(box.ct)},
        {"sig", signatureJson(signBody(keys.signer, kCellDomain, cellSigned(keys.cellId, 1, box)))}};
}

std::uint64_t RegistryWallet::makeCell()
{
    const Operation operation(*this);
    if (hasCell() || restoreFromCell()) {
        return 0;
    }
    const std::vector<Bytes> tokens = pay(kCellFeeUsd);
    settle();
    json paid = state_;
    json left = json::array();
    for (const json& token : paid.at("tokens")) {
        if (std::find(tokens.begin(), tokens.end(), bytesOf(token.at("prepared"))) == tokens.end()) {
            left.push_back(token);
        }
    }
    paid["tokens"] = left;
    (void)runJournaled("cell.make", {{"cell", firstCell(paid)}}, tokens);
    cellChanged();
    return kCellFeeUsd;
}

std::uint64_t RegistryWallet::cellFeeDueUsd() const
{
    return hasCell() ? 0 : kCellFeeUsd;
}

DepositQuote RegistryWallet::quote(const Bytes& depositId)
{
    const Operation operation(*this);
    for (const json& deposit : state_.at("deposits")) {
        if (!deposit.contains("depositId") || bytesOf(deposit.at("depositId")) != depositId) {
            continue;
        }
        const json answer = ask("deposit.quote",
            {{"depositId", deposit.at("depositId")}, {"claimSecret", deposit.at("claimSecret")}});
        const DepositQuote quoted{answer.at("rate").get<std::uint64_t>(), answer.at("from").get<std::uint64_t>(),
            answer.at("until").get<std::uint64_t>()};
        if (quoted.microUsdPerXmr == 0 || quoted.until <= quoted.from) {
            throw RegistryRefused("REFUSED", "the master quoted no usable rate", nullptr);
        }
        return quoted;
    }
    throw RegistryRefused("REFUSED", "no such deposit in this wallet", nullptr);
}

std::uint64_t RegistryWallet::takeableUsd(const DepositView& view) const
{
    const std::uint64_t fee = cellFeeDueUsd();
    const std::uint64_t wholeUsd = (view.creditedMicroUsd - view.redeemedMicroUsd) / kMicroUsdPerUsd;
    return wholeUsd > fee ? wholeUsd - fee : 0;
}

std::uint64_t RegistryWallet::balanceUsd() const
{
    const std::lock_guard lock(mutex_);
    std::uint64_t total = 0;
    for (const json& token : state_.at("tokens")) {
        if (spendable(token)) {
            total += token.at("value").get<std::uint64_t>();
        }
    }
    return total;
}

std::uint64_t RegistryWallet::expiredUsd() const
{
    const std::lock_guard lock(mutex_);
    return state_.value(kExpiredUsd, std::uint64_t{0});
}

void RegistryWallet::forgetExpired()
{
    const std::lock_guard lock(mutex_);
    state_.erase(kExpiredUsd);
    save();
}

std::vector<std::pair<std::uint64_t, Bytes>> RegistryWallet::largestFirst() const
{
    std::vector<std::pair<std::uint64_t, Bytes>> held;
    for (const json& token : state_.at("tokens")) {
        if (spendable(token)) {
            held.emplace_back(token.at("value").get<std::uint64_t>(), bytesOf(token.at("prepared")));
        }
    }
    std::stable_sort(held.begin(), held.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
    return held;
}

std::vector<Bytes> RegistryWallet::pickExact(const std::uint64_t valueUsd) const
{
    const std::vector<std::pair<std::uint64_t, Bytes>> held = largestFirst();
    std::vector<std::optional<std::pair<std::size_t, std::uint64_t>>> reach(valueUsd + 1);
    std::vector<bool> reached(valueUsd + 1, false);
    reached[0] = true;
    for (std::size_t i = 0; i < held.size(); ++i) {
        for (std::uint64_t sum = valueUsd; sum + 1 > held[i].first; --sum) {
            if (!reached[sum] && reached[sum - held[i].first]) {
                reached[sum] = true;
                reach[sum] = std::make_pair(i, sum - held[i].first);
            }
            if (sum == held[i].first) {
                break;
            }
        }
    }
    if (!reached[valueUsd]) {
        return {};
    }
    std::vector<Bytes> picked;
    for (std::uint64_t sum = valueUsd; sum != 0; sum = reach[sum]->second) {
        picked.push_back(held[reach[sum]->first].second);
    }
    return picked;
}

std::size_t RegistryWallet::mergeSmallTokens()
{
    std::size_t merged = 0;
    for (;;) {
        const std::vector<std::pair<std::uint64_t, Bytes>> held = largestFirst();
        if (held.size() <= kMaxTokensPerOp) {
            return merged;
        }
        std::vector<Bytes> inputs;
        std::uint64_t sum = 0;
        for (auto token = held.end() - static_cast<std::ptrdiff_t>(kMaxTokensPerOp); token != held.end(); ++token) {
            inputs.push_back(token->second);
            sum += token->first;
        }
        const std::vector<DenomKeyBody> keys = issuingKeys();
        const std::vector<std::uint64_t> outputs = splitIntoDenominations(sum, valuesOf(keys));
        if (outputs.size() >= inputs.size()) {
            return merged;
        }
        (void)runJournaled("token.exchange", json::object(), inputs, {outputs, keys});
        merged += inputs.size();
    }
}

std::vector<Bytes> RegistryWallet::pay(const std::uint64_t valueUsd)
{
    checkTokenKeys(trustedKeys(), link_.clock());
    if (balanceUsd() < valueUsd) {
        throw RegistryRefused("FUNDS", "the wallet holds less than the price", {{"priceUsd", valueUsd}});
    }
    (void)mergeSmallTokens();
    std::vector<Bytes> exact = pickExact(valueUsd);
    if (!exact.empty()) {
        return exact;
    }
    std::vector<Bytes> inputs;
    std::uint64_t sum = 0;
    for (const auto& [value, prepared] : largestFirst()) {
        if (sum >= valueUsd) {
            break;
        }
        inputs.push_back(prepared);
        sum += value;
    }
    const std::vector<DenomKeyBody> keys = issuingKeys();
    const std::vector<std::uint64_t> available = valuesOf(keys);
    std::vector<std::uint64_t> outputs = splitIntoDenominations(valueUsd, available);
    for (const std::uint64_t change : splitIntoDenominations(sum - valueUsd, available)) {
        outputs.push_back(change);
    }
    (void)runJournaled("token.exchange", json::object(), inputs, {outputs, keys});
    exact = pickExact(valueUsd);
    if (exact.empty()) {
        throw std::logic_error("registry wallet: change did not make the price");
    }
    return exact;
}

Leaf RegistryWallet::currentLeaf(const NameSlot& slot)
{
    const NameAnswer answer = resolveSlot(slot, link_.readHosts, link_.get, link_.root, link_.clock(), *link_.floor);
    if (!answer.leaf.has_value() || !answer.leaf->term.has_value()) {
        throw RegistryRefused("REFUSED", "no one holds this name", nullptr);
    }
    return *answer.leaf;
}

std::optional<std::uint32_t> RegistryWallet::knownIndex(const AliasQuery& name) const
{
    for (const json& held : state_.at("names")) {
        if (held.at("name") == name.name) {
            return held.at("n").get<std::uint32_t>();
        }
    }
    return std::nullopt;
}

std::optional<std::uint32_t> RegistryWallet::indexOf(
    const AliasQuery& name, const SlotRef& slot, const OwnerKey& key) const
{
    std::uint32_t n = knownIndex(name).value_or(0);
    for (std::uint32_t misses = 0; misses < kOwnerScanGap; ++misses, ++n) {
        if (publicKeyOf(ownerIdentity(nameSeed_, slot, n)) == key) {
            return n;
        }
    }
    return std::nullopt;
}

std::uint32_t RegistryWallet::holderIndex(const AliasQuery& name, const NameSlot& slot, const Leaf& leaf) const
{
    const std::optional<std::uint32_t> n = indexOf(name, slot.slot, leaf.term->owner);
    if (!n.has_value()) {
        throw RegistryRefused("REFUSED", "this account does not hold the name", nullptr);
    }
    return *n;
}

std::uint32_t RegistryWallet::nextIndex(const AliasQuery& name, const NameSlot& slot, const NameAnswer& answer) const
{
    const std::optional<std::uint32_t> known = knownIndex(name);
    std::uint32_t next = known.has_value() ? *known + 1 : 0;
    if (answer.leaf.has_value() && answer.leaf->term.has_value()) {
        if (const std::optional<std::uint32_t> held = indexOf(name, slot.slot, answer.leaf->term->owner)) {
            next = std::max(next, *held + 1);
        }
    }
    return next;
}

void RegistryWallet::noteName(json note)
{
    note["at"] = link_.clock();
    json& names = state_["names"];
    const auto held = std::find_if(
        names.begin(), names.end(), [&note](const json& one) { return one.at("name") == note.at("name"); });
    if (held != names.end()) {
        held->update(note);
        return;
    }
    if (!note.contains("bound")) {
        note["bound"] = false;
    }
    names.push_back(std::move(note));
}

void RegistryWallet::buy(const AliasQuery& name, const std::uint64_t years)
{
    const Operation operation(*this);
    const NameSlot slot = deriveSlot(name);
    const NameAnswer answer = resolveSlot(slot, link_.readHosts, link_.get, link_.root, link_.clock(), *link_.floor);
    if (answer.state != NameState::eFree) {
        throw RegistryRefused("TAKEN", "this name is taken", nullptr);
    }
    const std::uint32_t n = nextIndex(name, slot, answer);
    const Identity owner = ownerIdentity(nameSeed_, slot.slot, n);
    const std::vector<Bytes> tokens = pay(priceOf(kFirstPrices, slot.slot.length) * years);
    (void)runJournaled("slot.buy", withSlot({{"ownerKey", ownerKeyJson(publicKeyOf(owner))}, {"years", years}}, slot.slot),
        tokens, {}, nameNote(name, n, link_.clock() + years * kYearSeconds, false));
    cellChanged();
}

void RegistryWallet::renew(const AliasQuery& name, const std::uint64_t years)
{
    const Operation operation(*this);
    const NameSlot slot = deriveSlot(name);
    renewTerm(name, slot, currentLeaf(slot), years);
}

bool RegistryWallet::renewEnding(const AliasQuery& name, const std::uint64_t years, const std::uint64_t leadSeconds)
{
    const Operation operation(*this);
    const NameSlot slot = deriveSlot(name);
    const Leaf leaf = currentLeaf(slot);
    if (leaf.term->expiresAt > link_.clock() + leadSeconds) {
        noteName(nameNote(name, holderIndex(name, slot, leaf), leaf.term->expiresAt, std::nullopt));
        cellChanged();
        return false;
    }
    renewTerm(name, slot, leaf, years);
    return true;
}

void RegistryWallet::renewTerm(const AliasQuery& name, const NameSlot& slot, const Leaf& leaf, const std::uint64_t years)
{
    const std::uint32_t n = holderIndex(name, slot, leaf);
    const std::uint64_t expiresAt = leaf.term->expiresAt + years * kYearSeconds;
    if (!prepaidWithin(expiresAt, link_.clock())) {
        throw RegistryRefused("REFUSED", "paid too far ahead", nullptr);
    }
    const std::vector<Bytes> tokens = pay(leaf.term->priceUsd * years);
    (void)runJournaled("slot.renew", withSlot({{"years", years}}, slot.slot), tokens, {},
        nameNote(name, n, expiresAt, std::nullopt));
    cellChanged();
}

void RegistryWallet::bind(const AliasQuery& name, const std::optional<std::string>& descriptor)
{
    const Operation operation(*this);
    const NameSlot slot = deriveSlot(name);
    const Leaf leaf = currentLeaf(slot);
    const std::uint32_t n = holderIndex(name, slot, leaf);
    const Identity owner = ownerIdentity(nameSeed_, slot.slot, n);
    const std::uint64_t seq = leaf.lastSeq + 1;
    const SealedBox box = sealRecord(slot.bindingKey, slot.slot, seq, keyIdOf(publicKeyOf(owner)), descriptor);
    const Record record{seq, box, signBody(owner, kRecordDomain, recordSigned(slot.slot, seq, box))};
    (void)runJournaled("slot.record", withSlot({{"record", recordToJson(record)}}, slot.slot), {}, {},
        nameNote(name, n, leaf.term->expiresAt, descriptor.has_value()));
    cellChanged();
}

OwnerKey RegistryWallet::receivingKey(const AliasQuery& name)
{
    const Operation operation(*this);
    const NameSlot slot = deriveSlot(name);
    const NameAnswer answer = resolveSlot(slot, link_.readHosts, link_.get, link_.root, link_.clock(), *link_.floor);
    return publicKeyOf(ownerIdentity(nameSeed_, slot.slot, nextIndex(name, slot, answer)));
}

Bytes RegistryWallet::offer(const AliasQuery& name, const OwnerKey& to, const std::uint64_t expiresAt)
{
    const Operation operation(*this);
    const NameSlot slot = deriveSlot(name);
    const Leaf leaf = currentLeaf(slot);
    const Identity owner = ownerIdentity(nameSeed_, slot.slot, holderIndex(name, slot, leaf));
    const Bytes body = encodeOfferBody(
        OfferBody{slot.slot, leaf.term->logIndex, keyIdOf(publicKeyOf(owner)), to, expiresAt, leaf.offerSeq + 1});
    const Offer made{body, signBody(owner, kOfferDomain, body)};
    (void)runJournaled("slot.offer", withSlot({{"offer", offerToJson(made)}}, slot.slot));
    cellChanged();
    return canonicalCbor(offerToJson(made));
}

void RegistryWallet::revokeOffer(const AliasQuery& name)
{
    const Operation operation(*this);
    const NameSlot slot = deriveSlot(name);
    const Leaf leaf = currentLeaf(slot);
    if (!leaf.offer.has_value()) {
        throw RegistryRefused("REFUSED", "the name holds no offer", nullptr);
    }
    const Identity owner = ownerIdentity(nameSeed_, slot.slot, holderIndex(name, slot, leaf));
    const Bytes revoke = revokeSigned(slot.slot, leaf.term->logIndex, decodeOfferBody(leaf.offer->body).seq);
    (void)runJournaled("slot.offer", withSlot({{"revoke", signatureJson(signBody(owner, kRevokeDomain, revoke))}}, slot.slot));
    cellChanged();
}

void RegistryWallet::accept(const AliasQuery& name, const Bytes& offerBytes)
{
    const Operation operation(*this);
    const NameSlot slot = deriveSlot(name);
    const Offer offer = offerFromJson(parseCanonicalCbor(offerBytes));
    const OfferBody body = decodeOfferBody(offer.body);
    const std::optional<std::uint32_t> n = indexOf(name, slot.slot, body.to);
    if (!n.has_value() || body.slot != slot.slot) {
        throw RegistryRefused("FOREIGN_OFFER", "the offer is not for this account and name", nullptr);
    }
    const Identity next = ownerIdentity(nameSeed_, slot.slot, *n);
    const std::uint64_t expiresAt = currentLeaf(slot).term->expiresAt;
    (void)runJournaled("slot.accept",
        withSlot({{"offer", offerToJson(offer)}, {"accept", signatureJson(signBody(next, kAcceptDomain, offer.body))}},
            slot.slot),
        {}, {}, nameNote(name, *n, expiresAt, false));
    cellChanged();
}

std::vector<HeldName> RegistryWallet::names() const
{
    const std::lock_guard lock(mutex_);
    std::vector<HeldName> out;
    for (const json& held : state_.at("names")) {
        out.push_back(HeldName{held.at("name").get<std::string>(), held.at("word").get<std::string>(),
            held.at("n").get<std::uint32_t>(), held.at("expiresAt").get<std::uint64_t>(), held.at("bound").get<bool>()});
    }
    return out;
}

std::size_t RegistryWallet::resumeOpen()
{
    const Operation operation(*this);
    std::size_t settled = 0;
    for (json& entry : state_["journal"]) {
        if (!entry.at("open").get<bool>()) {
            continue;
        }
        try {
            (void)sendEntry(entry);
        } catch (const RegistryRefused& refused) {
            if (entry.at("open").get<bool>()) {
                throw;
            }
            log::info("registry: an unfinished {} was refused: {}", entry.at("op").get<std::string>(), refused.what());
        }
        ++settled;
    }
    std::vector<std::pair<Bytes, std::uint64_t>> shared;
    for (const json& token : state_.at("tokens")) {
        if (spendable(token) && token.value(kShared, false)) {
            shared.emplace_back(bytesOf(token.at("prepared")), token.at("value").get<std::uint64_t>());
        }
    }
    if (!shared.empty()) {
        try {
            (void)exchangeIn(shared, issuingKeys());
        } catch (const RegistryRefused& refused) {
            log::info("registry: received tokens wait for their exchange: {}", refused.what());
        }
        ++settled;
    }
    if (settled != 0) {
        cellChanged();
    }
    return settled;
}

std::size_t RegistryWallet::refreshAgingTokens()
{
    const Operation operation(*this);
    const std::uint64_t now = link_.clock();
    const std::vector<DenomKeyBody> keys = trustedKeys();
    checkTokenKeys(keys, now);
    const std::size_t returned = returnExpiringGifts();
    const std::size_t merged = mergeSmallTokens();
    std::vector<std::pair<Bytes, std::uint64_t>> aging;
    for (const DenomKeyBody& key : keys) {
        if (key.acceptUntil > now + kTokenRefreshLeadSeconds || now < key.issueUntil) {
            continue;
        }
        for (const json& token : state_.at("tokens")) {
            if (spendable(token) && bytesOf(token.at("keyId")) == key.keyId) {
                aging.emplace_back(bytesOf(token.at("prepared")), key.valueUsd);
            }
        }
    }
    const std::vector<DenomKeyBody> issuing = aging.empty() ? std::vector<DenomKeyBody>{} : issuingFrom(keys);
    for (std::size_t from = 0; from < aging.size(); from += kMaxTokensPerOp) {
        std::vector<Bytes> inputs;
        std::uint64_t sum = 0;
        for (std::size_t i = from; i < std::min(aging.size(), from + kMaxTokensPerOp); ++i) {
            inputs.push_back(aging[i].first);
            sum += aging[i].second;
        }
        (void)runJournaled("token.exchange", json::object(), inputs, {splitIntoDenominations(sum, valuesOf(issuing)), issuing});
    }
    if (merged + aging.size() != 0) {
        cellChanged();
    }
    return returned + merged + aging.size();
}

void RegistryWallet::checkTokenKeys(const std::vector<DenomKeyBody>& keys, const std::uint64_t now)
{
    const auto keyOf = [&keys](const json& token) {
        const Bytes keyId = bytesOf(token.at("keyId"));
        return std::find_if(keys.begin(), keys.end(), [&keyId](const DenomKeyBody& known) { return known.keyId == keyId; });
    };
    const auto expired = [&](const json& token) {
        const auto key = keyOf(token);
        return (token.at("state") == kHeld || token.at("state") == kGiven) && key != keys.end() && key->acceptUntil < now;
    };
    bool changed = false;
    std::optional<json> cell;
    if (hasCell() && std::any_of(state_.at("tokens").begin(), state_.at("tokens").end(), expired)) {
        cell = mergeCell();
    }
    const auto movedElsewhere = [&cell](const json& token) {
        return cell.has_value() && std::none_of(cell->at("tokens").begin(), cell->at("tokens").end(),
            [&token](const json& kept) { return kept.at("prepared") == token.at("prepared"); });
    };
    std::uint64_t lostUsd = 0;
    for (json& token : state_["tokens"]) {
        if (expired(token)) {
            if (token.at("state") == kHeld && !movedElsewhere(token)) {
                lostUsd += token.at("value").get<std::uint64_t>();
            }
            token["state"] = kSpent;
            changed = true;
            continue;
        }
        const bool stopped = keyOf(token) == keys.end();
        if (token.at("state") == kHeld && stopped != token.value(kStopped, false)) {
            token[kStopped] = stopped;
            changed = true;
        }
    }
    if (lostUsd != 0) {
        state_[kExpiredUsd] = expiredUsd() + lostUsd;
        log::warn("registry: tokens of {} USD ran out with their keys", lostUsd);
    }
    if (changed) {
        cellChanged();
    }
}

Bytes RegistryWallet::give(const std::uint64_t valueUsd)
{
    const Operation operation(*this);
    if (valueUsd == 0) {
        throw RegistryRefused("REFUSED", "nothing to give", nullptr);
    }
    const std::vector<Bytes> picked = pay(valueUsd);
    const std::vector<DenomKeyBody> keys = trustedKeys();
    std::uint64_t until = std::numeric_limits<std::uint64_t>::max();
    json handed = json::array();
    json giftTokens = json::array();
    for (const Bytes& prepared : picked) {
        handed.push_back(tokenJsonOf(prepared));
        giftTokens.push_back(binary(prepared));
        for (json& token : state_["tokens"]) {
            if (bytesOf(token.at("prepared")) != prepared) {
                continue;
            }
            token["state"] = kGiven;
            const Bytes keyId = bytesOf(token.at("keyId"));
            for (const DenomKeyBody& key : keys) {
                if (key.keyId == keyId) {
                    until = std::min(until, key.acceptUntil);
                }
            }
        }
    }
    state_["gifts"].push_back({{"giftId", binary(randomBytes(kGiftIdBytes))}, {"at", link_.clock()},
        {"until", until}, {"tokens", giftTokens}});
    save();
    cellChanged();
    return canonicalCbor({{"tokens", handed}});
}

std::uint64_t RegistryWallet::exchangeIn(
    const std::vector<std::pair<Bytes, std::uint64_t>>& incoming, const std::vector<DenomKeyBody>& issuing)
{
    std::uint64_t exchanged = 0;
    for (;;) {
        std::vector<Bytes> inputs;
        std::vector<std::uint64_t> outputs;
        std::uint64_t sum = 0;
        for (const auto& [prepared, value] : incoming) {
            const bool held = std::any_of(state_["tokens"].begin(), state_["tokens"].end(), [&](const json& token) {
                return bytesOf(token.at("prepared")) == prepared && token.at("state") == kHeld;
            });
            if (!held) {
                continue;
            }
            const std::vector<std::uint64_t> parts = splitIntoDenominations(value, valuesOf(issuing));
            if (!inputs.empty() && outputs.size() + parts.size() > kMaxTokensPerOp) {
                break;
            }
            inputs.push_back(prepared);
            outputs.insert(outputs.end(), parts.begin(), parts.end());
            sum += value;
        }
        if (inputs.empty()) {
            return exchanged;
        }
        try {
            (void)runJournaled("token.exchange", json::object(), inputs, {outputs, issuing});
            exchanged += sum;
        } catch (const RegistryRefused& refused) {
            if (refused.code() != "SPENT" || !refused.detail().is_object() || !refused.detail().contains("index")) {
                throw;
            }
            const json& index = refused.detail().at("index");
            if (!index.is_number_unsigned() || index.get<std::uint64_t>() >= inputs.size()) {
                throw RegistryRefused("REFUSED", "the registry named a spent token outside the exchange", nullptr);
            }
        }
    }
}

std::uint64_t RegistryWallet::take(const Bytes& handed)
{
    const Operation operation(*this);
    const json parsed = parseCanonicalCbor(handed);
    if (!parsed.is_object() || !parsed.contains("tokens") || !parsed.at("tokens").is_array()
        || parsed.at("tokens").empty()) {
        throw RegistryRefused("REFUSED", "this is not a token code", nullptr);
    }
    const std::uint64_t now = link_.clock();
    const std::vector<DenomKeyBody> keys = trustedKeys();
    std::vector<std::pair<Bytes, std::uint64_t>> incoming;
    for (const json& one : parsed.at("tokens")) {
        const Bytes keyId = bytesOf(one.at("keyId"));
        const Bytes prepared = bytesOf(one.at("prepared"));
        const auto key = std::find_if(
            keys.begin(), keys.end(), [&keyId](const DenomKeyBody& known) { return known.keyId == keyId; });
        if (key == keys.end() || now < key->issueFrom || key->acceptUntil < now) {
            throw RegistryRefused("KEY", "a token's key does not accept now", nullptr);
        }
        if (!blindrsa::verify(blindrsa::PublicKey::fromDer(key->spki), prepared, bytesOf(one.at("sig")))) {
            throw RegistryRefused("REFUSED", "a token's signature does not hold", nullptr);
        }
        const bool repeated = std::any_of(incoming.begin(), incoming.end(),
            [&prepared](const std::pair<Bytes, std::uint64_t>& seen) { return seen.first == prepared; });
        const auto kept = std::find_if(state_.at("tokens").begin(), state_.at("tokens").end(),
            [&prepared](const json& token) { return bytesOf(token.at("prepared")) == prepared; });
        if (repeated || (kept != state_.at("tokens").end() && kept->at("state") != kGiven)) {
            throw RegistryRefused("REFUSED", "these tokens are already in this wallet", nullptr);
        }
        incoming.emplace_back(prepared, key->valueUsd);
    }
    const std::vector<DenomKeyBody> issuing = issuingFrom(keys);
    const json& handedTokens = parsed.at("tokens");
    for (std::size_t i = 0; i < incoming.size(); ++i) {
        const Bytes& prepared = incoming[i].first;
        const auto kept = std::find_if(state_["tokens"].begin(), state_["tokens"].end(),
            [&prepared](const json& token) { return bytesOf(token.at("prepared")) == prepared; });
        if (kept == state_["tokens"].end()) {
            const json& one = handedTokens[i];
            state_["tokens"].push_back({{"keyId", one.at("keyId")}, {"prepared", one.at("prepared")},
                {"sig", one.at("sig")}, {"value", incoming[i].second}, {"state", kHeld}, {kShared, true}});
        } else {
            (*kept)["state"] = kHeld;
            (*kept)[kShared] = true;
        }
    }
    const std::uint64_t taken = exchangeIn(incoming, issuing);
    settle();
    if (taken == 0) {
        throw RegistryRefused("SPENT", "these tokens were already taken", nullptr);
    }
    cellChanged();
    return taken;
}

std::vector<GiftView> RegistryWallet::gifts() const
{
    const std::lock_guard lock(mutex_);
    std::vector<GiftView> views;
    for (const json& gift : state_.at("gifts")) {
        GiftView view{bytesOf(gift.at("giftId")), 0, gift.at("at").get<std::uint64_t>(),
            gift.at("until").get<std::uint64_t>()};
        for (const json& prepared : gift.at("tokens")) {
            for (const json& token : state_.at("tokens")) {
                if (token.at("prepared") == prepared && token.at("state") == kGiven) {
                    view.valueUsd += token.at("value").get<std::uint64_t>();
                }
            }
        }
        if (view.valueUsd != 0) {
            views.push_back(view);
        }
    }
    return views;
}

Bytes RegistryWallet::giftCode(const Bytes& giftId) const
{
    const std::lock_guard lock(mutex_);
    json handed = json::array();
    for (const json& gift : state_.at("gifts")) {
        if (bytesOf(gift.at("giftId")) != giftId) {
            continue;
        }
        for (const json& prepared : gift.at("tokens")) {
            for (const json& token : state_.at("tokens")) {
                if (token.at("prepared") == prepared && token.at("state") == kGiven) {
                    handed.push_back(tokenJsonOf(bytesOf(prepared)));
                }
            }
        }
    }
    if (handed.empty()) {
        throw RegistryRefused("REFUSED", "no such code in this wallet", nullptr);
    }
    return canonicalCbor({{"tokens", handed}});
}

std::uint64_t RegistryWallet::takeBack(const Bytes& giftId)
{
    const Operation operation(*this);
    const std::vector<DenomKeyBody> issuing = issuingKeys();
    std::vector<std::pair<Bytes, std::uint64_t>> outgoing;
    for (const json& gift : state_.at("gifts")) {
        if (bytesOf(gift.at("giftId")) != giftId) {
            continue;
        }
        for (const json& prepared : gift.at("tokens")) {
            for (json& token : state_["tokens"]) {
                if (token.at("prepared") == prepared && token.at("state") == kGiven) {
                    token["state"] = kHeld;
                    token[kShared] = true;
                    outgoing.emplace_back(bytesOf(prepared), token.at("value").get<std::uint64_t>());
                }
            }
        }
    }
    if (outgoing.empty()) {
        throw RegistryRefused("REFUSED", "no such code in this wallet", nullptr);
    }
    const std::uint64_t returned = exchangeIn(outgoing, issuing);
    settle();
    cellChanged();
    return returned;
}

std::size_t RegistryWallet::returnExpiringGifts()
{
    const std::uint64_t now = link_.clock();
    std::vector<Bytes> due;
    for (const GiftView& gift : gifts()) {
        if (gift.until <= now + kGiftReturnLeadSeconds) {
            due.push_back(gift.giftId);
        }
    }
    for (const Bytes& giftId : due) {
        (void)takeBack(giftId);
    }
    return due.size();
}

void RegistryWallet::cellChanged()
{
    settle();
    if (state_.value("cellDueAt", std::uint64_t{0}) == 0) {
        state_["cellDueAt"] = link_.clock() + randomBelow(kCellWriteDelayMaxSeconds + 1);
        save();
    }
}

std::optional<std::uint64_t> RegistryWallet::cellDueAt(const Bytes& saved)
{
    const json state = parseCanonicalCbor(saved);
    if (state.at("cellSeq").get<std::uint64_t>() == 0) {
        return std::nullopt;
    }
    const std::uint64_t keepalive = state.value("cellWrittenAt", std::uint64_t{0}) + kCellKeepaliveSeconds;
    const std::uint64_t changed = state.value("cellDueAt", std::uint64_t{0});
    return changed == 0 ? keepalive : std::min(changed, keepalive);
}

std::map<std::string, std::uint32_t> RegistryWallet::ownerIndexes(const Bytes& saved)
{
    const json state = parseCanonicalCbor(saved);
    std::map<std::string, std::uint32_t> indexes;
    for (const json& held : state.at("names")) {
        indexes[held.at("name").get<std::string>()] = held.at("n").get<std::uint32_t>();
    }
    return indexes;
}

bool RegistryWallet::writeCellIfDue()
{
    const Operation operation(*this);
    const std::optional<std::uint64_t> due = cellDueAt(canonicalCbor(state_));
    if (!due.has_value() || link_.clock() < *due) {
        return false;
    }
    writeCell();
    return true;
}

void RegistryWallet::writeCell()
{
    const std::lock_guard lock(mutex_);
    const CellKeys keys = cellKeys(nameSeed_);
    while (true) {
        settle();
        const std::uint64_t seq = state_.at("cellSeq").get<std::uint64_t>() + 1;
        const std::uint64_t writtenAt = link_.clock();
        const SealedBox box = sealCell(keys.sealSeed, keys.cellId, seq, canonicalCbor(sealedState(state_, writtenAt)));
        const json body = {{"opId", binary(randomBytes(kOpIdBytes))}, {"cellId", binary(keys.cellId)}, {"seq", seq},
            {"salt", binary(box.salt)}, {"ct", binary(box.ct)},
            {"sig", signatureJson(signBody(keys.signer, kCellDomain, cellSigned(keys.cellId, seq, box)))}};
        try {
            (void)ask("cell.put", body);
            state_["cellSeq"] = seq;
            state_["cellDueAt"] = 0;
            state_["cellWrittenAt"] = writtenAt;
            save();
            return;
        } catch (const RegistryRefused& refused) {
            if (refused.code() != "CELL_SEQ") {
                throw;
            }
            const Cell current = decodeCell(bytesOf(refused.detail().at("cell")));
            const std::optional<SecretBytes> opened = openCell(keys.sealSeed, keys.cellId, current.seq, current.box);
            if (!opened.has_value()) {
                throw RegistryConflict("the account's cell does not open");
            }
            mergeState(state_, parseCanonicalCbor(opened->bytes()));
            state_["cellSeq"] = current.seq;
            save();
        }
    }
}

std::uint64_t RegistryWallet::writeCellNow()
{
    const Operation operation(*this);
    writeCell();
    return state_.at("cellWrittenAt").get<std::uint64_t>();
}

std::uint64_t RegistryWallet::cellWrittenAt() const
{
    const std::lock_guard lock(mutex_);
    return state_.value("cellWrittenAt", std::uint64_t{0});
}

bool RegistryWallet::rereadCellFrom(const std::string& host, const std::uint64_t notBefore)
{
    const Operation operation(*this);
    const CellKeys keys = cellKeys(nameSeed_);
    const CellAnswer answer = readCell(keys.cellId, {host}, link_.get, link_.root, link_.clock(), *link_.floor);
    if (!answer.cell.has_value()) {
        return notBefore == 0;
    }
    const std::optional<SecretBytes> opened = openCell(keys.sealSeed, keys.cellId, answer.cell->seq, answer.cell->box);
    if (!opened.has_value()) {
        throw RegistryConflict("the account's cell does not open");
    }
    const json theirs = parseCanonicalCbor(opened->bytes());
    const std::uint64_t writtenAt = theirs.value("cellWrittenAt", std::uint64_t{0});
    if (writtenAt < notBefore) {
        return false;
    }
    mergeState(state_, theirs, true);
    state_["cellSeq"] = std::max(state_.at("cellSeq").get<std::uint64_t>(), answer.cell->seq);
    state_["cellWrittenAt"] = std::max(state_.value("cellWrittenAt", std::uint64_t{0}), writtenAt);
    settle();
    return true;
}

bool RegistryWallet::rereadCell(const std::uint64_t notBefore)
{
    const std::vector<std::string>& hosts = link_.relayHosts;
    if (hosts.empty()) {
        throw std::logic_error("the registry link names no relay");
    }
    const std::size_t start = randomBelow(hosts.size());
    for (std::size_t attempt = 0; attempt < kCellRereadCycles * hosts.size(); ++attempt) {
        const std::string& host = hosts[(start + attempt) % hosts.size()];
        try {
            if (rereadCellFrom(host, notBefore)) {
                return true;
            }
            log::info("registry: the cell at {} predates the last write", host);
        } catch (const std::exception& error) {
            log::info("registry: the cell was not read from {}: {}", host, error.what());
        }
    }
    return false;
}

std::optional<json> RegistryWallet::mergeCell()
{
    const CellKeys keys = cellKeys(nameSeed_);
    const CellAnswer answer = readCell(keys.cellId, link_.readHosts, link_.get, link_.root, link_.clock(), *link_.floor);
    if (!answer.cell.has_value()) {
        return std::nullopt;
    }
    const std::optional<SecretBytes> opened = openCell(keys.sealSeed, keys.cellId, answer.cell->seq, answer.cell->box);
    if (!opened.has_value()) {
        throw RegistryConflict("the account's cell does not open");
    }
    json theirs = parseCanonicalCbor(opened->bytes());
    mergeState(state_, theirs);
    state_["cellSeq"] = std::max(state_.at("cellSeq").get<std::uint64_t>(), answer.cell->seq);
    return theirs;
}

bool RegistryWallet::restoreFromCell()
{
    const Operation operation(*this);
    if (!mergeCell().has_value()) {
        return false;
    }
    settle();
    return true;
}

}  // namespace bazarish::registry
