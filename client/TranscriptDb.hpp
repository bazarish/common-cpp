// Bazarish project (c) 2026
#pragma once

#include "FileVault.hpp"
#include "KeyedDatabase.hpp"

#include <bazarish/Bytes.hpp>

#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <mutex>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace bazarish::client {

// Both front-ends read these numbers from the file.
enum class DeliveryState : int {
    eQueued = 0,
    eDelivering = 1,
    eAtRecipientServer = 2,
    eDelivered = 3,
    eFailed = 4,
    eReceived = 5,
};

struct StoredMessage {
    std::int64_t id = 0;
    std::string peer;
    bool outgoing = false;
    std::string type;
    std::string e2eId;
    std::string text;
    std::string attName;
    std::string attMime;
    std::int64_t attSize = 0;
    std::int64_t attDurationMs = 0;
    std::string attWave;
    std::string voiceText;
    std::string attRef;
    std::string attSrcPath;
    std::string savedPath;
    bool hasPicture = false;
    std::string keyboard;
    std::string replyTo;
    bool edited = false;
    bool forwarded = false;
    std::int64_t ts = 0;
    std::int64_t orderKey = 0;
    int status = 0;
    std::string device;
    std::string author;
    bool contactable = false;
    bool fromHost = false;
    bool mentionsMe = false;
    bool pinnedMessage = false;
    std::string partOf;
};

struct SearchableRow {
    std::int64_t id = 0;
    std::int64_t ts = 0;
    std::string text;
    std::string attName;
    std::string type;
    std::string e2eId;
    std::string partOf;
    bool outgoing = false;
    bool albumHead = false;
    bool mentionsMe = false;
};

// An outgoing row a delivery was under way for when the profile last closed.
struct UnsentRow {
    std::int64_t id = 0;
    std::string peer;
    std::string e2eId;
};

struct Reaction {
    std::string reactor;
    std::string emoji;
};

struct GroupState {
    std::string kind;
    std::int64_t members = 0;
    bool write = false;
    bool admin = false;
    std::int64_t at = 0;
    std::int64_t historyTotal = 0;
    std::int64_t historyDone = 0;

    bool loading() const { return historyDone < historyTotal; }
};

enum class MemberListState {
    eUnknown,
    eHeld,
    eNone,
};

struct ChatWeight {
    std::string peer;
    std::int64_t messages = 0;
    std::int64_t rowBytes = 0;
    std::int64_t mediaBytes = 0;
    std::int64_t mediaCount = 0;
};

struct DatabaseFootprint {
    std::int64_t fileBytes = 0;
    std::int64_t freeBytes = 0;
};

struct LastMessage {
    std::string text;
    std::string type;
    std::string attachment;
    std::string author;
    std::string mime;
    bool sendFailed = false;
};

class TranscriptReader {
public:
    TranscriptReader();
    virtual ~TranscriptReader();

    TranscriptReader(const TranscriptReader&) = delete;
    TranscriptReader& operator=(const TranscriptReader&) = delete;

    void close();
    bool isOpen() const { return db_ != nullptr; }
    bool open(const std::filesystem::path& file, const SecretBytes& key);

    Bytes media(const std::string& key) const;
    std::int64_t idForKey(const std::string& peer, const std::string& e2eId, bool outgoing) const;
    std::int64_t oldestOfType(const std::string& peer, const std::string& type, bool outgoing) const;
    StoredMessage messageByE2e(const std::string& e2eId, const std::string& peer) const;
    StoredMessage messageById(std::int64_t id) const;
    std::vector<StoredMessage> latestMessages(const std::string& peer, int limit) const;
    // Messages.md, Albums: the message `album` and every message part of it.
    std::vector<StoredMessage> albumMessages(const std::string& peer, const std::string& album) const;
    std::vector<StoredMessage> olderMessages(
        const std::string& peer, std::int64_t beforeId, int limit) const;
    std::vector<StoredMessage> newerMessages(
        const std::string& peer, std::int64_t afterId, int limit) const;
    std::vector<StoredMessage> messagesAround(
        const std::string& peer, std::int64_t id, int perSide) const;
    StoredMessage nextOfTypeAfter(const std::string& peer, std::int64_t afterId, const std::string& type) const;
    StoredMessage pictureBeside(const std::string& peer, std::int64_t id, bool later) const;
    bool hasMessagesBefore(const std::string& peer, std::int64_t id) const;
    bool hasMessagesAfter(const std::string& peer, std::int64_t id) const;
    // Newest first, below beforeId; 0 starts at the newest.
    std::vector<SearchableRow> searchableRows(const std::string& peer, std::int64_t beforeId, int limit) const;
    // The album's head and members, newest first.
    std::vector<SearchableRow> albumRows(const std::string& peer, const std::string& head) const;
    // Seconds, 0 when the chat has none.
    std::int64_t chatTimer(const std::string& peer) const;
    // Empty when the bot shows no menu.
    std::string botMenu(const std::string& peer) const;
    std::string draft(const std::string& peer) const;
    std::vector<std::pair<std::string, std::int64_t>> expiredBy(std::int64_t nowMs) const;
    // Milliseconds; none while no message waits to expire.
    std::optional<std::int64_t> nextExpiryAt() const;
    LastMessage lastMessage(const std::string& peer) const;
    std::int64_t lastTime(const std::string& peer) const;
    std::int64_t newestOrderKey(const std::string& peer) const;
    std::int64_t newestOrderKey(const std::string& peer, bool outgoing) const;
    std::int64_t orderKeyOf(const std::string& peer, const std::string& e2eId) const;
    std::string idPlacedBefore(const std::string& peer, std::int64_t orderKey, std::int64_t id) const;
    std::vector<std::string> conversationPeers() const;
    std::int64_t lastReadId(const std::string& peer) const;
    bool isPinned(const std::string& peer) const;
    int unreadCount(const std::string& peer) const;
    int unreadTotal() const;
    std::int64_t firstUnreadId(const std::string& peer) const;
    std::vector<Reaction> reactionsFor(const std::string& peer, const std::string& target) const;
    std::optional<GroupState> groupState(const std::string& peer) const;
    std::string mediaKey(const std::string& e2eId) const;
    std::filesystem::path mediaPath(const std::string& e2eId) const;
    std::shared_ptr<const FileVault> fileVault() const;
    std::map<std::string, std::int64_t> groupReactionCounts(
        const std::string& peer, const std::string& target) const;
    // In the byte order of the names; the window sorts them for its language.
    std::vector<std::string> groupMembers(const std::string& peer) const;
    std::vector<std::string> groupContactable(const std::string& peer) const;
    MemberListState memberListState(const std::string& peer) const;
    // Empty until the host names this account in the chat.
    std::string ownGroupName(const std::string& peer) const;
    int unreadMentionCount(const std::string& peer) const;
    // 0 when no unread message mentions this account.
    std::int64_t firstUnreadMentionId(const std::string& peer) const;
    std::vector<std::int64_t> pinnedMessageIds(const std::string& peer) const;
    std::vector<ChatWeight> chatWeights() const;
    DatabaseFootprint footprint() const;

protected:
    bool hasMediaTable() const;

    SqliteHandle db_;
    std::filesystem::path path_;

private:
    struct Place {
        std::int64_t orderKey = 0;
        std::int64_t id = 0;
    };
    // Where a row stands in its chat; none when the chat holds nothing that old.
    std::optional<Place> placeOf(const std::string& peer, std::int64_t id) const;

    mutable std::mutex vaultMutex_;
    mutable std::shared_ptr<const FileVault> vault_;
};

struct RemovedRow {
    std::string peer;
    std::int64_t id = 0;
    std::string e2eId;
};

class TranscriptStore : public TranscriptReader {
public:
    bool open(const std::filesystem::path& file, const std::string& passphrase = {});
    const std::string& lastError() const { return lastError_; }
    // Told the UTC millisecond of each expiry a change stamps, before that change commits.
    void onExpiryStamped(std::function<void(std::int64_t atMs)> tell);

    [[nodiscard]] std::int64_t append(const StoredMessage& message);
    [[nodiscard]] bool updateStatus(std::int64_t id, int status);
    // Forward only, except to failure; nothing when the store failed, false when unchanged.
    [[nodiscard]] std::optional<bool> advanceStatus(std::int64_t id, int status);
    [[nodiscard]] std::optional<std::vector<UnsentRow>> unsentOutgoing(
        int preparingStatus, int deliveringStatus);
    [[nodiscard]] std::optional<int> settleUnfinishedNotes(const std::string& type,
        int preparingStatus, int settledStatus, const std::string& text);
    [[nodiscard]] bool markOutgoingReadUpTo(const std::string& peer, std::int64_t uptoId,
        int readStatus, int minStatus, int maxStatus);
    [[nodiscard]] bool setSavedPath(std::int64_t id, const std::string& path);
    std::int64_t seedRowId(const std::string& peer, const std::string& infoHash) const;
    [[nodiscard]] bool setText(std::int64_t id, const std::string& text);
    [[nodiscard]] bool setMediaKey(const std::string& e2eId, const std::string& key);
    [[nodiscard]] bool setHasPicture(std::int64_t id, bool has);
    // Kept with the message it belongs to, so a retry finds it however the first try ended.
    [[nodiscard]] bool keepMedia(const std::string& key, const Bytes& bytes);
    // The text it replaces goes as a deleted row does.
    [[nodiscard]] bool editContent(
        std::int64_t id, const std::string& text, const std::string& keyboard);
    [[nodiscard]] bool setType(std::int64_t id, const std::string& type);
    [[nodiscard]] bool setAttachmentSource(std::int64_t id, const std::string& path, const std::string& name,
        const std::string& mime, std::int64_t size);
    // Takes the row's picture, voice note and reactions with it.
    [[nodiscard]] bool removeById(std::int64_t id);
    // Every row whose timer ran out, in one change; nothing when the store failed.
    [[nodiscard]] std::optional<std::vector<RemovedRow>> removeExpired(std::int64_t nowMs);
    // Takes every row of the chat and what hangs on them; the chat's settings stay.
    [[nodiscard]] bool clearPeer(const std::string& peer);
    [[nodiscard]] bool forgetPeer(const std::string& peer);
    [[nodiscard]] bool setLastReadId(const std::string& peer, std::int64_t id);
    [[nodiscard]] bool applyReadThrough(const std::string& peer, std::int64_t sentAtMs);
    [[nodiscard]] bool setPinned(const std::string& peer, bool pinned);
    [[nodiscard]] bool setMessagePinned(const std::string& peer, std::int64_t id, bool pinned);
    [[nodiscard]] bool setChatTimer(const std::string& peer, std::int64_t seconds);
    [[nodiscard]] bool setDraft(const std::string& peer, const std::string& text);
    // What is said in a voice note, kept on this device alone.
    [[nodiscard]] bool setVoiceText(const std::string& peer, const std::string& e2eId, const std::string& text);
    [[nodiscard]] bool setBotMenu(const std::string& peer, const std::string& itemsJson);
    [[nodiscard]] bool trimReactionsAhead(const std::string& peer, std::int64_t keep);
    [[nodiscard]] bool setReaction(const std::string& peer, const std::string& target,
        const std::string& reactor, const std::string& emoji);
    [[nodiscard]] bool setGroupState(const std::string& peer, const GroupState& state);
    [[nodiscard]] bool dropGroupState(const std::string& peer);
    // The list becomes held.
    [[nodiscard]] bool replaceGroupMembers(const std::string& peer,
        const std::vector<std::string>& names, const std::vector<std::string>& contactable);
    [[nodiscard]] bool markContactable(const std::string& peer, const std::vector<std::string>& names,
        const std::vector<std::string>& contactable);
    [[nodiscard]] bool addGroupMembers(const std::string& peer, const std::vector<std::string>& names);
    [[nodiscard]] bool removeGroupMembers(
        const std::string& peer, const std::vector<std::string>& names);
    // eNone drops the names.
    [[nodiscard]] bool setMemberListState(const std::string& peer, MemberListState state);
    [[nodiscard]] bool setOwnGroupName(const std::string& peer, const std::string& name);
    [[nodiscard]] bool setMentionsMe(std::int64_t id, const std::string& peer, bool mentions);
    [[nodiscard]] bool setGroupReactionCounts(const std::string& peer, const std::string& target,
        const std::map<std::string, std::int64_t>& counts);
    std::int64_t pruneToLatest(const std::string& peer, int keep);
    std::int64_t pruneEveryChatToLatest(int keep);
    // Hands the free pages deleted rows left behind back to the disk a step at a time.
    bool compact(std::string& reason);

private:
    bool failed();
    std::int64_t freePages() const;
    bool stampExpiry(std::int64_t id, const std::string& peer, std::int64_t atMs);
    bool stampNewlyRead(const std::string& peer, std::int64_t afterId, std::int64_t uptoId);
    bool clearPeerRows(const std::string& peer);
    // The e2eId whose media went with the row, empty when none did; nothing when the store failed.
    std::optional<std::string> removeRow(std::int64_t id);
    std::nullopt_t failedRow();
    // Old versions of deleted rows stay in the write-ahead log until it is emptied.
    bool dropDeletedFromLog();
    bool sweepMedia();
    bool removeMediaOfMessage(const std::string& e2eId);
    bool removeMediaOfPeer(const std::string& peer);
    bool removeMediaOfTrimmed(const std::string& peer, int keep);
    std::int64_t pruneRowsOf(const std::string& peer, int keep);

    std::string lastError_;
    std::function<void(std::int64_t)> expiryStamped_;
};

}  // namespace bazarish::client
