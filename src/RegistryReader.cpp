// Bazarish project (c) 2026
#include "bazarish/RegistryReader.hpp"
#include "bazarish/Log.hpp"
#include "bazarish/MerkleLog.hpp"
#include "bazarish/RegistryCbor.hpp"
#include "bazarish/RegistryCodec.hpp"
#include "bazarish/SparseMerkle.hpp"

#include <algorithm>
#include <future>
#include <utility>

namespace bazarish::registry {

namespace {

bool newer(const Head& a, const Head& b)
{
    return a.epoch != b.epoch ? a.epoch > b.epoch : a.seq > b.seq;
}

template <typename Answer>
using Check = std::function<Answer(const std::string&, const Bytes&)>;

template <typename Answer>
std::vector<Answer> askAll(const std::vector<std::string>& hosts, const std::string& target, const RegistryGet& get,
    const Check<Answer>& check)
{
    std::vector<std::future<std::optional<Bytes>>> asked;
    for (const std::string& host : hosts) {
        asked.push_back(std::async(std::launch::async, [&get, host, &target]() -> std::optional<Bytes> {
            try {
                return get(host, target);
            } catch (const std::exception& error) {
                log::info("registry: {} did not answer: {}", host, error.what());
                return std::nullopt;
            }
        }));
    }
    std::vector<Answer> checked;
    for (std::size_t i = 0; i < hosts.size(); ++i) {
        const std::optional<Bytes> body = asked[i].get();
        if (!body.has_value()) {
            continue;
        }
        try {
            checked.push_back(check(hosts[i], *body));
        } catch (const std::exception& error) {
            log::warn("registry: the answer of {} does not check out: {}", hosts[i], error.what());
        }
    }
    return checked;
}

const std::vector<ProvenEntry>& requireAnswer(const std::vector<ProvenEntry>& answers)
{
    if (answers.empty()) {
        throw RegistryUnavailable("no registry node gave an answer that checks out");
    }
    return answers;
}

// A node that stays silent, or whose answer does not check out or is behind the floor, gives its turn to the next.
std::vector<ProvenEntry> askSome(std::vector<std::string> hosts, const std::string& target, const RegistryGet& get,
    const Check<ProvenEntry>& check, const HeadFloor& floor)
{
    shuffleSecurely(hosts);
    std::vector<ProvenEntry> current;
    bool behind = false;
    for (std::size_t asked = 0; asked < hosts.size() && current.size() < kLookupAnswers;) {
        const std::size_t count = std::min(kLookupAnswers - current.size(), hosts.size() - asked);
        const auto from = hosts.begin() + static_cast<std::ptrdiff_t>(asked);
        for (ProvenEntry& entry : askAll({from, from + static_cast<std::ptrdiff_t>(count)}, target, get, check)) {
            if (floor.admits(entry.head.head)) {
                current.push_back(std::move(entry));
            } else {
                behind = true;
            }
        }
        asked += count;
    }
    if (current.empty() && behind) {
        throw RegistryStale("the registry answered with a head older than one already seen");
    }
    return current;
}

Check<ProvenEntry> slotCheck(const NameSlot& slot, const OwnerKey& root, const std::uint64_t now)
{
    return [&slot, &root, now](const std::string& host, const Bytes& body) {
        return checkProvenAnswer(host, body, "leaf", slotKey(slot.slot), true, root, now);
    };
}

NameAnswer judge(const NameSlot& slot, const std::vector<ProvenEntry>& answers, const RegistryGet& get, HeadFloor& floor)
{
    requireAnswer(answers);
    for (const ProvenEntry& a : answers) {
        for (const ProvenEntry& b : answers) {
            if (!a.item.has_value() || !b.item.has_value() || a.item == b.item) {
                continue;
            }
            const Leaf left = decodeLeaf(*a.item);
            const Leaf right = decodeLeaf(*b.item);
            if (left.record.has_value() && right.record.has_value() && left.record->seq == right.record->seq
                && !(left.record == right.record)) {
                throw RegistryConflict("two records of one seq differ");
            }
        }
    }
    const ProvenEntry& newest = chooseNewest(answers, get);
    floor.admit(newest.head.head);
    return nameFrom(slot, newest);
}

}  // namespace

std::string slotTarget(const SlotRef& slot)
{
    return "/api/slot/" + std::to_string(slot.length) + "/" + toHex(slot.id);
}

CheckedHead checkSignedHead(const Bytes& bytes, const OwnerKey& root, const std::uint64_t now)
{
    const SignedHead signedHead = decodeSignedHead(bytes);
    const Head head = decodeHead(signedHead.head);
    if (!verifyBody(root, kHeadKeyDomain, signedHead.cert.body, signedHead.cert.sig)) {
        throw std::runtime_error("registry: the head key is not the root's");
    }
    const HeadCert cert = decodeHeadCert(signedHead.cert.body);
    if (head.time < cert.notBefore || head.time > cert.notAfter) {
        throw std::runtime_error("registry: the head key was not certified at the head's time");
    }
    if (!verifyBody(cert.key, kHeadDomain, signedHead.head, signedHead.sig)) {
        throw std::runtime_error("registry: the head's signature does not hold");
    }
    if (head.time > now + kClockSkewSeconds) {
        throw std::runtime_error("registry: the head is from the future");
    }
    return CheckedHead{signedHead, head, cert};
}

ProvenEntry checkProvenAnswer(const std::string& host, const Bytes& body, const char* const itemKey, const Bytes& key,
    const bool slotTree, const OwnerKey& root, const std::uint64_t now)
{
    const nlohmann::json value = parseCanonicalCbor(body);
    const nlohmann::json& map = requireMap(value, {"head", "proof"}, {itemKey});
    ProvenEntry entry{host, checkSignedHead(binaryOf(map, "head"), root, now), std::nullopt};
    if (map.contains(itemKey)) {
        entry.item = binaryOf(map, itemKey);
    }
    const std::optional<Bytes> leafHash
        = entry.item.has_value() ? std::optional<Bytes>(sparseLeafHash(key, *entry.item)) : std::nullopt;
    const Bytes expected = slotTree ? entry.head.head.stateRoot : entry.head.head.cellRoot;
    if (sparseRootOf(key, leafHash, proofFromJson(map.at("proof"))) != expected) {
        throw std::runtime_error("registry: the proof does not lead to the head's root");
    }
    return entry;
}

const ProvenEntry& chooseNewest(const std::vector<ProvenEntry>& answers, const RegistryGet& get)
{
    const auto newest = std::max_element(answers.begin(), answers.end(),
        [](const ProvenEntry& a, const ProvenEntry& b) { return newer(b.head.head, a.head.head); });
    for (const ProvenEntry& other : answers) {
        const Head& older = other.head.head;
        const Head& latest = newest->head.head;
        if (older == latest) {
            continue;
        }
        if (older.epoch == latest.epoch && older.seq == latest.seq) {
            throw RegistryConflict("two heads of one seq differ");
        }
        if (older.logSize > latest.logSize) {
            throw RegistryConflict("a newer head holds a shorter log");
        }
        if (older.logSize == latest.logSize) {
            if (older.logRoot != latest.logRoot) {
                throw RegistryConflict("two heads of one log size differ in the log");
            }
            continue;
        }
        if (older.logSize == 0) {
            continue;
        }
        const std::optional<Bytes> body = get(newest->host,
            "/api/consistency?from=" + std::to_string(older.logSize) + "&to=" + std::to_string(latest.logSize));
        if (!body.has_value()) {
            throw RegistryUnavailable("the newest node did not prove its log extends the others");
        }
        std::vector<Bytes> proof;
        for (const nlohmann::json& hash : parseCanonicalCbor(*body)) {
            proof.emplace_back(hash.get_binary().begin(), hash.get_binary().end());
        }
        if (!verifyConsistency(older.logSize, latest.logSize, older.logRoot, latest.logRoot, proof)) {
            throw RegistryConflict("the newest head does not extend another node's");
        }
    }
    return *newest;
}

NameAnswer nameFrom(const NameSlot& slot, const ProvenEntry& proven)
{
    NameAnswer answer;
    answer.head = proven.head;
    if (!proven.item.has_value()) {
        return answer;
    }
    const Leaf leaf = decodeLeaf(*proven.item);
    if (leaf.slot != slot.slot) {
        throw RegistryConflict("the leaf names another slot");
    }
    answer.leaf = leaf;
    const SlotState state = slotState(leaf, proven.head.head.time);
    if (state == SlotState::eNever || state == SlotState::eFree) {
        return answer;
    }
    answer.state = NameState::eNowhere;
    if (state != SlotState::eActive || !leaf.record.has_value()) {
        return answer;
    }
    const Record& record = *leaf.record;
    if (!verifyBody(leaf.term->owner, kRecordDomain, recordSigned(leaf.slot, record.seq, record.box), record.sig)) {
        throw RegistryConflict("a record not signed by the slot's owner");
    }
    const std::optional<RecordContent> content
        = openRecord(slot.bindingKey, slot.slot, record.seq, keyIdOf(leaf.term->owner), record.box);
    if (content.has_value() && content->descriptor.has_value()) {
        answer.state = NameState::eDescriptor;
        answer.descriptor = *content->descriptor;
    }
    return answer;
}

HeadFloor::HeadFloor(const std::uint64_t epoch, const std::uint64_t seq, Save save)
    : epoch_(epoch)
    , seq_(seq)
    , save_(std::move(save))
{
}

bool HeadFloor::admits(const Head& head) const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return !below(head.epoch, head.seq);
}

bool HeadFloor::below(const std::uint64_t epoch, const std::uint64_t seq) const
{
    return epoch < epoch_ || (epoch == epoch_ && seq < seq_);
}

void HeadFloor::admit(const Head& head)
{
    if (!admits(head)) {
        throw RegistryStale("the registry answered with a head older than one already seen");
    }
    raise(head.epoch, head.seq);
}

void HeadFloor::raise(const std::uint64_t epoch, const std::uint64_t seq)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    if (below(epoch, seq) || (epoch == epoch_ && seq == seq_)) {
        return;
    }
    epoch_ = epoch;
    seq_ = seq;
    save_(epoch_, seq_);
}

NameAnswer resolveName(const AliasQuery& query, const std::vector<std::string>& hosts, const RegistryGet& get,
    const OwnerKey& root, const std::uint64_t now, HeadFloor& floor)
{
    const NameSlot slot = deriveSlot(query);
    return judge(slot, askSome(hosts, slotTarget(slot.slot), get, slotCheck(slot, root, now), floor), get, floor);
}

NameAnswer resolveSlot(const NameSlot& slot, const std::vector<std::string>& hosts, const RegistryGet& get,
    const OwnerKey& root, const std::uint64_t now, HeadFloor& floor)
{
    return judge(slot, askAll(hosts, slotTarget(slot.slot), get, slotCheck(slot, root, now)), get, floor);
}

CellAnswer readCell(const Bytes& cellId, const std::vector<std::string>& hosts, const RegistryGet& get,
    const OwnerKey& root, const std::uint64_t now, HeadFloor& floor)
{
    const std::vector<ProvenEntry> answers
        = askAll<ProvenEntry>(hosts, "/api/cell/" + toHex(cellId), get, [&](const std::string& host, const Bytes& body) {
              return checkProvenAnswer(host, body, "cell", cellId, false, root, now);
          });
    const ProvenEntry& newest = chooseNewest(requireAnswer(answers), get);
    floor.admit(newest.head.head);
    CellAnswer answer{std::nullopt, newest.head};
    if (newest.item.has_value()) {
        Cell cell = decodeCell(*newest.item);
        if (cellIdOf(cell) != cellId) {
            throw RegistryConflict("a cell under another id");
        }
        answer.cell = std::move(cell);
    }
    return answer;
}

std::vector<DenomKeyBody> tokenKeysFrom(const Bytes& body, const OwnerKey& root)
{
    std::vector<DenomKeyBody> keys;
    for (const nlohmann::json& one : parseCanonicalCbor(body)) {
        const RootSigned doc = rootDocFromJson(one.at("doc"));
        if (one.at("stopped").get<bool>() || !verifyBody(root, kDenomKeyDomain, doc.body, doc.sig)) {
            continue;
        }
        keys.push_back(decodeDenomKeyBody(doc.body));
    }
    return keys;
}

void requireKeysInLog(const std::vector<DenomKeyBody>& issuing, const std::vector<std::string>& relays,
    const RegistryGet& get, const OwnerKey& root)
{
    const std::vector<std::vector<DenomKeyBody>> logged = askAll<std::vector<DenomKeyBody>>(relays, kTokenKeysTarget, get,
        [&root](const std::string&, const Bytes& body) { return tokenKeysFrom(body, root); });
    for (const DenomKeyBody& key : issuing) {
        const Bytes wanted = encodeDenomKeyBody(key);
        bool held = false;
        for (const std::vector<DenomKeyBody>& keys : logged) {
            for (const DenomKeyBody& other : keys) {
                if (encodeDenomKeyBody(other) == wanted) {
                    held = true;
                } else if (other.valueUsd == key.valueUsd && other.issueFrom < key.issueUntil
                    && key.issueFrom < other.issueUntil) {
                    throw RegistryConflict("a relay holds another token key of " + std::to_string(key.valueUsd) + " USD");
                }
            }
        }
        if (!held) {
            throw RegistryUnavailable("no relay confirms the token key of " + std::to_string(key.valueUsd) + " USD");
        }
    }
}

}  // namespace bazarish::registry
