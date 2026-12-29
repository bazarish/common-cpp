// Bazarish project (c) 2026
#pragma once

#include "bazarish/Address.hpp"
#include "bazarish/RegistryChannel.hpp"
#include "bazarish/RegistryReader.hpp"
#include "bazarish/SecretBytes.hpp"

#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>

namespace bazarish::registry {

inline constexpr std::uint32_t kOwnerScanGap = 8;

inline constexpr std::size_t kMaxDeposits = 10;

struct RegistryLink {
    RegistryGet get;
    std::vector<std::string> readHosts;
    std::vector<std::string> relayHosts;
    std::function<std::optional<Bytes>(const Bytes& sealed)> postSealed;
    std::function<void()> freshPath;
    OwnerKey root;
    std::shared_ptr<HeadFloor> floor;
    std::function<std::uint64_t()> clock;
    unsigned puzzleThreads = 1;
};

struct WalletStore {
    std::function<std::optional<Bytes>()> load;
    std::function<void(const Bytes&)> save;
};

class RegistryRefused : public std::runtime_error {
public:
    RegistryRefused(std::string code, const std::string& message, nlohmann::json detail);
    const std::string& code() const;
    const nlohmann::json& detail() const;

private:
    std::string code_;
    nlohmann::json detail_;
};

struct DepositView {
    Bytes depositId;
    std::string address;
    std::uint64_t creditedMicroUsd = 0;
    std::uint64_t redeemedMicroUsd = 0;
    bool cellMade = false;
};

struct DepositQuote {
    std::uint64_t microUsdPerXmr = 0;
    std::uint64_t from = 0;
    std::uint64_t until = 0;
};

std::uint64_t piconeroToPay(std::uint64_t wantedUsd, std::uint64_t feeUsd, std::uint64_t leftoverMicroUsd,
    std::uint64_t microUsdPerXmr);
std::uint64_t secondsLeft(const DepositQuote& quote, std::uint64_t now);
std::string xmrText(std::uint64_t piconero);

struct HeldName {
    std::string name;
    std::string word;
    std::uint32_t n = 0;
    std::uint64_t expiresAt = 0;
    bool bound = false;
};

struct GiftView {
    Bytes giftId;
    std::uint64_t valueUsd = 0;
    std::uint64_t at = 0;
    std::uint64_t until = 0;
};

class RegistryWallet {
public:
    RegistryWallet(SecretBytes nameSeed, RegistryLink link, WalletStore store);

    DepositView openDeposit();
    DepositView depositState(const Bytes& depositId);
    std::vector<DepositView> deposits();
    void removeDeposit(const Bytes& depositId);
    void forgetName(const std::string& name);
    std::uint64_t redeem(const Bytes& depositId);
    std::uint64_t takeableUsd(const DepositView& view) const;
    std::uint64_t cellFeeDueUsd() const;
    DepositQuote quote(const Bytes& depositId);
    std::uint64_t balanceUsd() const;
    std::uint64_t expiredUsd() const;
    void forgetExpired();
    bool hasCell() const;
    std::uint64_t makeCell();

    void buy(const AliasQuery& name, std::uint64_t years);
    void renew(const AliasQuery& name, std::uint64_t years);
    bool renewEnding(const AliasQuery& name, std::uint64_t years, std::uint64_t leadSeconds);
    void bind(const AliasQuery& name, const std::optional<std::string>& descriptor);
    OwnerKey receivingKey(const AliasQuery& name);
    Bytes offer(const AliasQuery& name, const OwnerKey& to, std::uint64_t expiresAt);
    void revokeOffer(const AliasQuery& name);
    void accept(const AliasQuery& name, const Bytes& offer);
    std::vector<HeldName> names() const;

    Bytes give(std::uint64_t valueUsd);
    std::uint64_t take(const Bytes& handed);
    std::vector<GiftView> gifts() const;
    Bytes giftCode(const Bytes& giftId) const;
    std::uint64_t takeBack(const Bytes& giftId);

    std::size_t resumeOpen();
    std::size_t refreshAgingTokens();
    bool writeCellIfDue();
    bool restoreFromCell();
    std::uint64_t writeCellNow();
    std::uint64_t cellWrittenAt() const;
    bool rereadCellFrom(const std::string& host, std::uint64_t notBefore);
    bool rereadCell(std::uint64_t notBefore);

    static std::optional<std::uint64_t> cellDueAt(const Bytes& saved);
    static std::map<std::string, std::uint32_t> ownerIndexes(const Bytes& saved);

private:
    class Operation {
    public:
        explicit Operation(RegistryWallet& wallet);
        ~Operation();
        Operation(const Operation&) = delete;
        Operation& operator=(const Operation&) = delete;

    private:
        RegistryWallet& wallet_;
        const std::lock_guard<std::recursive_mutex> lock_;
    };

    struct Minting {
        std::vector<std::uint64_t> values;
        std::vector<DenomKeyBody> keys;
    };

    nlohmann::json ask(const std::string& op, const nlohmann::json& body);
    nlohmann::json runJournaled(const std::string& op, nlohmann::json body, const std::vector<Bytes>& inputs = {},
        const Minting& minting = {}, const nlohmann::json& name = nullptr);
    nlohmann::json sendEntry(nlohmann::json& entry);
    std::vector<std::pair<std::uint64_t, Bytes>> largestFirst() const;
    std::vector<Bytes> pickExact(std::uint64_t valueUsd) const;
    std::vector<DenomKeyBody> trustedKeys();
    std::vector<DenomKeyBody> issuingKeys();
    std::vector<DenomKeyBody> issuingFrom(const std::vector<DenomKeyBody>& keys);
    std::size_t mergeSmallTokens();
    void checkTokenKeys(const std::vector<DenomKeyBody>& keys, std::uint64_t now);
    std::vector<Bytes> pay(std::uint64_t valueUsd);
    std::uint64_t exchangeIn(const std::vector<std::pair<Bytes, std::uint64_t>>& incoming,
        const std::vector<DenomKeyBody>& issuing);
    std::size_t returnExpiringGifts();
    std::optional<nlohmann::json> mergeCell();
    void removeWhere(const char* list, const std::function<bool(const nlohmann::json&)>& gone);
    void settle();
    const CheckedHead& masterHead();
    nlohmann::json tokenJsonOf(const Bytes& prepared) const;
    void noteName(nlohmann::json note);
    void renewTerm(const AliasQuery& name, const NameSlot& slot, const Leaf& leaf, std::uint64_t years);
    Leaf currentLeaf(const NameSlot& slot);
    std::optional<std::uint32_t> knownIndex(const AliasQuery& name) const;
    std::optional<std::uint32_t> indexOf(const AliasQuery& name, const SlotRef& slot, const OwnerKey& key) const;
    std::uint32_t holderIndex(const AliasQuery& name, const NameSlot& slot, const Leaf& leaf) const;
    std::uint32_t nextIndex(const AliasQuery& name, const NameSlot& slot, const NameAnswer& answer) const;
    void save();
    void cellChanged();
    void writeCell();
    nlohmann::json firstCell(const nlohmann::json& state) const;

    SecretBytes nameSeed_;
    RegistryLink link_;
    WalletStore store_;
    nlohmann::json state_;
    std::optional<CheckedHead> head_;
    mutable std::recursive_mutex mutex_;
    std::size_t operationDepth_ = 0;
};

std::vector<std::uint64_t> splitIntoDenominations(std::uint64_t valueUsd, std::vector<std::uint64_t> available);

}  // namespace bazarish::registry
