// Bazarish project (c) 2026
#pragma once

#include "Session.hpp"
#include "TranscriptDb.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace bazarish::client {

class IngestNotes {
public:
    virtual ~IngestNotes() = default;
    virtual std::string chatCleared(bool ours, const std::string& peer) const = 0;
    virtual std::string chatTimer(std::int64_t seconds, bool ours, const std::string& peer) const = 0;
    virtual std::string contactAccepted(const std::string& peer) const = 0;
    virtual std::string unsupported(const std::string& rawType, const Bytes& rawBody) const = 0;
    virtual std::string unreadable() const = 0;
    virtual std::string callRecord(bool incoming, const std::string& outcome) const = 0;
    virtual std::string seederService(bool accepting) const = 0;
};

inline constexpr char kSeedEncryptedField[] = "encrypted";
inline constexpr std::int64_t kMaxGroupMembers = 100000;
inline constexpr std::int64_t kMaxMemberListParts
    = (kMaxGroupMembers + static_cast<std::int64_t>(kMaxMemberNamesPerLetter) - 1)
    / static_cast<std::int64_t>(kMaxMemberNamesPerLetter);
inline constexpr std::size_t kMaxReactionEmojiPerPost = 64;

class IngestListener {
public:
    virtual ~IngestListener() = default;
    virtual void rowAdded(const std::string&, std::int64_t, bool) {}
    virtual void rowChanged(const std::string&, std::int64_t) {}
    virtual void rowRemoved(const std::string&, std::int64_t, const std::string&) {}
    virtual void peerReset(const std::string&) {}
    virtual void peerForgotten(const std::string&) {}
    virtual void chatTimerChanged(const std::string&, std::int64_t) {}
    virtual void botMenuChanged(const std::string&) {}
    virtual void chatsChanged() {}
    virtual void deliveredThrough(const std::string&, std::int64_t) {}
    virtual void reactionSet(
        const std::string&, const std::string&, const std::string&, const std::string&) {}
    virtual void groupReactionsChanged(const std::string&) {}
    virtual void pinsChanged(const std::string&) {}
    virtual void groupReactionAdded(const std::string&, const std::string&, const std::string&) {}
    virtual void groupChanged(const std::string&) {}
    // The app answers with Session::askGroupMembers.
    virtual void memberListWanted(const std::string&) {}
    virtual void memberListChanged(const std::string&) {}
    virtual void accountRenamed(const std::string&) {}
    virtual void contactsRevised() {}
    virtual void settingsAsked() {}
    virtual void readElsewhere(const std::string&, [[maybe_unused]] std::int64_t throughMs) {}
    virtual void editArrived(const std::string&, std::int64_t, const std::string&) {}
    virtual void messageArrived(const std::string&) {}
};

class TranscriptIngest {
public:
    using OwnFingerprintFn = std::function<std::string()>;

    TranscriptIngest(TranscriptStore& store, OwnFingerprintFn ownFingerprint,
        const IngestNotes& notes, IngestListener& listener);

    // False when the store refused a write; the message is then not to be acknowledged.
    [[nodiscard]] bool takeIn(const IncomingMessage& message);

private:
    bool noteGroupBlock(const IncomingMessage& message);
    bool applyPin(const IncomingMessage& message);
    bool applyGroupReactions(const std::string& peer, const std::string& json);
    bool applyMemberList(const std::string& peer, const MemberListLetter& letter);
    bool applyMemberChange(const std::string& peer, const MemberListLetter& letter);
    void askMemberList(const std::string& peer);
    bool mentionsMe(const std::string& peer, const std::string& text, const std::string& replyTo) const;
    // The host's own words to this member alone that pass on someone's descriptor: a request.
    static bool asksMe(const IncomingMessage& message);
    bool markOutgoingRead(const std::string& peer, std::int64_t uptoId);
    void noteReceiptAhead(const std::string& peer, const std::string& refId);
    bool appendCallRecord(const IncomingMessage& message);
    bool applySeederState(const IncomingMessage& message);
    std::int64_t appendNote(const IncomingMessage& message, const std::string& text, bool placed);
    std::int64_t orderFloor(const IncomingMessage& message) const;
    std::int64_t localIdOf(const IncomingMessage& message) const;
    bool knowsMessage(const std::string& peer, const std::string& ref) const;

    TranscriptStore& store_;
    const OwnFingerprintFn own_;
    const IngestNotes& notes_;
    IngestListener& listener_;
    std::map<std::string, std::set<std::string>> receiptsAhead_;

    struct ListParts {
        std::int64_t parts = 0;
        std::int64_t total = 0;
        std::int64_t next = 1;
        std::vector<std::string> names;
        std::vector<std::string> contactable;
        std::string you;
    };
    std::map<std::string, ListParts> listParts_;
    std::set<std::string> listAsked_;
};

}  // namespace bazarish::client
