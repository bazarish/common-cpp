// Bazarish project (c) 2026
#pragma once

#include "bazarish/Address.hpp"
#include "bazarish/RegistryTypes.hpp"

#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace bazarish::registry {

using RegistryGet = std::function<std::optional<Bytes>(const std::string& host, const std::string& target)>;

class RegistryUnavailable : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class RegistryConflict : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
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

NameAnswer resolveSlot(const NameSlot& slot, const std::vector<std::string>& hosts, const RegistryGet& get,
    const OwnerKey& root, std::uint64_t now);

NameAnswer resolveName(const AliasQuery& query, const std::vector<std::string>& hosts, const RegistryGet& get,
    const OwnerKey& root, std::uint64_t now);

struct CellAnswer {
    std::optional<Cell> cell;
    CheckedHead head;
};

CellAnswer readCell(const Bytes& cellId, const std::vector<std::string>& hosts, const RegistryGet& get,
    const OwnerKey& root, std::uint64_t now);

}  // namespace bazarish::registry
