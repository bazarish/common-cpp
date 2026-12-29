// Bazarish project (c) 2026
#pragma once

#include "bazarish/Address.hpp"
#include "bazarish/RegistryTypes.hpp"

#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace bazarish::registry {

// How many nodes, picked at random, a lookup of a name compares.
inline constexpr std::size_t kLookupAnswers = 3;

inline constexpr char kTokenKeysTarget[] = "/api/keys";

using RegistryGet = std::function<std::optional<Bytes>(const std::string& host, const std::string& target)>;

class RegistryUnavailable : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class RegistryConflict : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class RegistryStale : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// The newest head this reader has taken; an older one is refused, so a node in the middle cannot roll it back.
class HeadFloor {
public:
    using Save = std::function<void(std::uint64_t epoch, std::uint64_t seq)>;

    HeadFloor(std::uint64_t epoch, std::uint64_t seq, Save save);

    bool admits(const Head& head) const;
    void admit(const Head& head);
    void raise(std::uint64_t epoch, std::uint64_t seq);

private:
    bool below(std::uint64_t epoch, std::uint64_t seq) const;

    mutable std::mutex mutex_;
    std::uint64_t epoch_ = 0;
    std::uint64_t seq_ = 0;
    const Save save_;
};

struct CheckedHead {
    SignedHead signedHead;
    Head head;
    HeadCert cert;
};

std::string slotTarget(const SlotRef& slot);

CheckedHead checkSignedHead(const Bytes& bytes, const OwnerKey& root, std::uint64_t now);

struct ProvenEntry {
    std::string host;
    CheckedHead head;
    std::optional<Bytes> item;
};

ProvenEntry checkProvenAnswer(const std::string& host, const Bytes& body, const char* itemKey, const Bytes& key,
    bool slotTree, const OwnerKey& root, std::uint64_t now);

const ProvenEntry& chooseNewest(const std::vector<ProvenEntry>& answers, const RegistryGet& get);

enum class NameState { eFree, eNowhere, eDescriptor };

struct NameAnswer {
    NameState state = NameState::eFree;
    std::string descriptor;
    std::optional<Leaf> leaf;
    CheckedHead head;
};

NameAnswer nameFrom(const NameSlot& slot, const ProvenEntry& proven);

// Every node is asked: the owner of a slot acts on its newest state.
NameAnswer resolveSlot(const NameSlot& slot, const std::vector<std::string>& hosts, const RegistryGet& get,
    const OwnerKey& root, std::uint64_t now, HeadFloor& floor);

NameAnswer resolveName(const AliasQuery& query, const std::vector<std::string>& hosts, const RegistryGet& get,
    const OwnerKey& root, std::uint64_t now, HeadFloor& floor);

struct CellAnswer {
    std::optional<Cell> cell;
    CheckedHead head;
};

// The token keys the root signed and has not stopped, as a node lists them.
std::vector<DenomKeyBody> tokenKeysFrom(const Bytes& body, const OwnerKey& root);

// A key the relays do not hold in their logs would mark the one user it was shown to.
void requireKeysInLog(const std::vector<DenomKeyBody>& issuing, const std::vector<std::string>& relays,
    const RegistryGet& get, const OwnerKey& root);

CellAnswer readCell(const Bytes& cellId, const std::vector<std::string>& hosts, const RegistryGet& get,
    const OwnerKey& root, std::uint64_t now, HeadFloor& floor);

}  // namespace bazarish::registry
