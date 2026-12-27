// Bazarish project (c) 2026
#include "TranscriptIngest.hpp"

#include "AudioCodec.hpp"
#include "MediaKeys.hpp"
#include "Mentions.hpp"
#include "MessageTypes.hpp"

#include <bazarish/Clock.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/JsonRead.hpp>
#include <bazarish/Links.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <map>
#include <utility>

namespace bazarish::client {

namespace {

constexpr char kGroupTimerNotePrefix[] = "group-timer-";

constexpr int kReceived = static_cast<int>(DeliveryState::eReceived);
constexpr int kAtRecipientServer = static_cast<int>(DeliveryState::eAtRecipientServer);
constexpr int kDelivered = static_cast<int>(DeliveryState::eDelivered);
constexpr std::size_t kMaxReceiptsAheadPerPeer = 1024;
constexpr std::size_t kMaxPeersWithReceiptsAhead = 4096;
constexpr std::int64_t kMaxReactionsAheadPerPeer = 64;

void putSeedState(nlohmann::json& text, const SeedFileState& file)
{
    text["state"] = seedPhaseName(file.phase);
    text["percent"] = file.percent;
    text["peers"] = file.peers;
}

struct Placement {
    std::int64_t displayTs = 0;
    std::int64_t orderKey = 0;
};

// A row from the other side never goes above what this side had written before it came.
Placement placeReceived(const std::int64_t sentAtMs, const std::int64_t arrivalMs,
    const std::int64_t floor)
{
    const std::int64_t written = sentAtMs > 0 ? sentAtMs : arrivalMs;
    return {written, std::max(written, floor)};
}

std::string emojiAddedMost(const std::map<std::string, std::int64_t>& before,
    const std::map<std::string, std::int64_t>& after)
{
    std::string added;
    std::int64_t most = 0;
    for (const auto& [emoji, count] : after) {
        const auto was = before.find(emoji);
        const std::int64_t grew = count - (was == before.cend() ? 0 : was->second);
        if (grew > most) {
            most = grew;
            added = emoji;
        }
    }
    return added;
}

}  // namespace

TranscriptIngest::TranscriptIngest(TranscriptStore& store, OwnFingerprintFn ownFingerprint,
    const IngestNotes& notes, IngestListener& listener)
    : store_(store)
    , own_(std::move(ownFingerprint))
    , notes_(notes)
    , listener_(listener)
{
}

std::int64_t TranscriptIngest::orderFloor(const IncomingMessage& message) const
{
    const std::string& peer = message.fromFingerprint;
    const std::int64_t anchor = store_.orderKeyOf(peer, message.after);
    if (anchor > 0) {
        return anchor + 1;
    }
    // The host stamps every post, so a group's own clock orders them.
    if (message.group && (message.fromHost || !message.author.empty())) {
        return 0;
    }
    const std::int64_t otherSide = store_.newestOrderKey(peer, !message.sentByUs);
    return otherSide > 0 ? otherSide + 1 : 0;
}

std::int64_t TranscriptIngest::localIdOf(const IncomingMessage& message) const
{
    return store_.idForKey(message.fromFingerprint, message.refId, message.sentByUs);
}

std::int64_t TranscriptIngest::appendNote(
    const IncomingMessage& message, const std::string& text, const bool placed)
{
    StoredMessage note;
    note.peer = message.fromFingerprint;
    note.e2eId = message.e2eId;
    note.type = kTypeSystem;
    note.text = text;
    if (placed) {
        const Placement placement = placeReceived(message.sentAt, nowMillis(), orderFloor(message));
        note.ts = placement.displayTs;
        note.orderKey = placement.orderKey;
    } else {
        note.ts = nowMillis();
        note.orderKey = note.ts;
    }
    note.status = kReceived;
    return store_.append(note);
}

bool TranscriptIngest::appendCallRecord(const IncomingMessage& message)
{
    if (!message.sentByUs) {
        return true;
    }
    StoredMessage note;
    note.peer = message.fromFingerprint;
    note.outgoing = true;
    note.e2eId = message.e2eId;
    note.type = kTypeSystem;
    note.text = notes_.callRecord(message.callIncoming, message.text);
    note.ts = message.sentAt > 0 ? message.sentAt : nowMillis();
    note.orderKey = note.ts;
    note.status = kReceived;
    const std::int64_t id = store_.append(note);
    if (id == 0) {
        return false;
    }
    listener_.rowAdded(note.peer, id, true);
    return true;
}

bool TranscriptIngest::takeIn(const IncomingMessage& message)
{
    const std::string& peer = message.fromFingerprint;
    const std::string& type = message.contentType;
    const std::string& incomingId = message.e2eId;

    if (!incomingId.empty() && store_.idForKey(peer, incomingId, message.sentByUs) != 0) {
        return message.sentByUs || !message.group || noteGroupBlock(message);
    }
    if (type == kTypeCallRecord) {
        return appendCallRecord(message);
    }
    if (type.starts_with(kTypeCallPrefix)) {
        return true;
    }
    if (!message.sentByUs && !noteGroupBlock(message)) {
        return false;
    }
    if (message.group && type != kTypeGroupMembers
        && store_.memberListState(peer) == MemberListState::eUnknown
        && listAsked_.count(peer) == 0) {
        askMemberList(peer);
    }
    if (type == kTypeGroupState || type == kTypePresenceSchedule || type == kTypeGroupMembersAsk
        || type == kTypeFileSeed) {
        return true;
    }
    if (type == kTypeGroupMembers) {
        return applyMemberList(peer, message.memberList.value());
    }
    if (type == kTypeGroupReactions) {
        return applyGroupReactions(peer, message.groupReactionsJson);
    }
    if (type == kTypeContactRequest && !message.sentByUs
        && store_.oldestOfType(peer, type, false) != 0) {
        log::info("a second contact request from {} keeps the plate it already has",
            log::redact(peer));
        return true;
    }

    if (type == kTypeDeviceChatClear) {
        if (!message.refId.empty()) {
            if (!store_.clearPeer(message.refId)) {
                return false;
            }
            receiptsAhead_.erase(message.refId);
            listener_.peerReset(message.refId);
        }
        return true;
    }
    if (type == kTypeDeviceAccountName) {
        if (!message.text.empty()) {
            listener_.accountRenamed(message.text);
        }
        return true;
    }
    if (type == kTypeDeviceAccountPrefs) {
        listener_.settingsAsked();
        return true;
    }
    if (type == kTypeDeviceSavedClear) {
        const std::string own = own_();
        if (!store_.clearPeer(own)) {
            return false;
        }
        receiptsAhead_.erase(own);
        listener_.peerReset(own);
        return true;
    }
    if (type == kTypeDeviceContactRemove) {
        if (!message.refId.empty()) {
            if (!store_.forgetPeer(message.refId)) {
                return false;
            }
            receiptsAhead_.erase(message.refId);
            listener_.peerForgotten(message.refId);
        }
        return true;
    }
    if (type == kTypeDeviceContactBlock || type == kTypeDeviceContactPrefs
        || type == kTypeDeviceContactAccepted || type == kTypeDeviceContact) {
        listener_.contactsRevised();
        return true;
    }
    if (type == kTypeDeviceRead) {
        std::int64_t through = 0;
        if (std::from_chars(message.text.data(), message.text.data() + message.text.size(), through)
                .ec
            != std::errc()) {
            through = 0;
        }
        if (!message.refId.empty() && through > 0) {
            if (!store_.applyReadThrough(message.refId, through)) {
                return false;
            }
            listener_.readElsewhere(message.refId, through);
        }
        return true;
    }
    if (type == kTypeDeviceChatPin) {
        if (!message.refId.empty()) {
            if (!store_.setPinned(message.refId, message.text == "1")) {
                return false;
            }
            listener_.chatsChanged();
        }
        return true;
    }

    if (type == kTypeSeedStop || type == kTypeSeederAck || (type == kTypeSeed && !message.sentByUs)) {
        return true;
    }
    if (type == kTypeSeederState) {
        return applySeederState(message);
    }
    if (type == kTypeReceipt) {
        const std::int64_t localId = store_.idForKey(peer, message.refId, true);
        if (localId == 0) {
            log::info("receipt for {} arrived before the message it is about", message.refId);
            noteReceiptAhead(peer, message.refId);
            return true;
        }
        log::info("receipt for {} applied to row {}", message.refId, localId);
        return markOutgoingRead(peer, localId);
    }
    if (type == kTypeReaction) {
        if (message.refId.empty() || message.refId.size() > kMaxMessageIdBytes) {
            log::info("a reaction from {} that names no message is dropped", log::redact(peer));
            return true;
        }
        const std::string reactor = message.sentByUs ? own_() : peer;
        if (!store_.setReaction(peer, message.refId, reactor, message.text)) {
            return false;
        }
        if (!knowsMessage(peer, message.refId)) {
            log::info("a reaction from {} waits for its message", log::redact(peer));
            return store_.trimReactionsAhead(peer, kMaxReactionsAheadPerPeer);
        }
        listener_.reactionSet(peer, message.refId, reactor, message.text);
        return true;
    }
    if (type == kTypeEdit) {
        const std::int64_t localId = localIdOf(message);
        const std::string edited = localId == 0 ? std::string() : store_.messageById(localId).type;
        if (edited == kTypeText || edited == kTypeImage || edited == kTypeFile) {
            if (!store_.editContent(localId, message.text, message.keyboardJson)) {
                return false;
            }
            if (!message.sentByUs && message.group
                && !store_.setMentionsMe(localId, peer,
                    mentionsMe(peer, message.text, store_.messageById(localId).replyTo))) {
                return false;
            }
            listener_.rowChanged(peer, localId);
            listener_.editArrived(peer, localId, message.refId);
        }
        return true;
    }
    if (type == kTypePin) {
        return applyPin(message);
    }
    if (type == kTypeDelete) {
        const std::int64_t localId
            = store_.idForKey(peer, message.refId, message.sentByUs && !message.refIncoming);
        if (localId != 0) {
            if (!store_.removeById(localId)) {
                return false;
            }
            listener_.rowRemoved(peer, localId, message.refId);
        }
        return true;
    }
    if (type == kTypeChatClear) {
        if (!store_.clearPeer(peer)
            || appendNote(message, notes_.chatCleared(message.sentByUs, peer), false) == 0) {
            return false;
        }
        receiptsAhead_.erase(peer);
        listener_.peerReset(peer);
        return true;
    }
    if (type == kTypeBotMenu) {
        if (!store_.setBotMenu(peer, message.menuItemsJson)) {
            return false;
        }
        listener_.botMenuChanged(peer);
        return true;
    }
    if (type == kTypeChatTimer) {
        if (store_.groupState(peer).has_value()) {
            log::info("an auto-delete timer from a group host ignored");
            return true;
        }
        if (!store_.setChatTimer(peer, message.timerSeconds)) {
            return false;
        }
        const std::int64_t id = appendNote(
            message, notes_.chatTimer(message.timerSeconds, message.sentByUs, peer), true);
        if (id == 0) {
            return false;
        }
        listener_.chatTimerChanged(peer, message.timerSeconds);
        listener_.rowAdded(peer, id, message.sentByUs);
        return true;
    }
    if (type == kTypeContactAccept) {
        const std::int64_t id = appendNote(message, notes_.contactAccepted(peer), true);
        if (id == 0) {
            return false;
        }
        listener_.rowAdded(peer, id, false);
        const std::int64_t request = store_.oldestOfType(peer, kTypeContactRequest, true);
        return request == 0 || markOutgoingRead(peer, request);
    }
    if (type == kTypeUnreadable) {
        const std::int64_t id = appendNote(message, notes_.unreadable(), false);
        if (id == 0) {
            return false;
        }
        listener_.rowAdded(peer, id, false);
        return true;
    }
    if (type == kTypeUnsupported) {
        StoredMessage kept;
        kept.peer = peer;
        kept.outgoing = message.sentByUs;
        kept.e2eId = incomingId;
        kept.type = type;
        kept.device = message.fromDevice;
        kept.text = notes_.unsupported(message.rawType, message.rawBody);
        const Placement placement = placeReceived(message.sentAt, nowMillis(), orderFloor(message));
        kept.ts = placement.displayTs;
        kept.orderKey = placement.orderKey;
        kept.status = kept.outgoing ? kAtRecipientServer : kReceived;
        kept.id = store_.append(kept);
        if (kept.id == 0) {
            return false;
        }
        listener_.rowAdded(peer, kept.id, kept.outgoing);
        return true;
    }

    if (type != kTypeContactRequest && message.text.empty() && message.callbackData.empty()
        && message.attachmentName.empty() && message.attachmentRef.empty()
        && message.attachmentSize == 0 && message.keyboardJson.empty()) {
        log::info("silent control message ({}) not shown", type);
        return true;
    }

    StoredMessage m;
    m.peer = peer;
    m.outgoing = message.sentByUs;
    m.type = type;
    m.e2eId = incomingId;
    m.text = type == kTypeBotCallback ? message.callbackData : message.text;
    m.replyTo = type == kTypeBotCallback ? message.refId : message.replyTo;
    m.forwarded = message.forwarded;
    m.device = message.fromDevice;
    m.attName = message.attachmentName;
    m.attMime = message.attachmentMime;
    m.attSize = static_cast<std::int64_t>(message.attachmentSize);
    m.attDurationMs = message.attachmentDurationMs;
    m.attRef = message.storyRef.empty() ? message.attachmentRef : message.storyRef;
    m.keyboard = message.keyboardJson;
    m.partOf = message.partOf;
    if (type == kTypeSeed) {
        nlohmann::json text{{kSeedEncryptedField, message.seedEncrypted}};
        if (message.seedState.has_value()) {
            putSeedState(text, *message.seedState);
        }
        m.text = text.dump();
        m.attRef = message.refId;
    }
    if (!m.partOf.empty()) {
        const std::int64_t head = store_.idForKey(peer, m.partOf, message.sentByUs);
        if (head != 0 && store_.messageById(head).type == kTypeAudio) {
            log::error("{} is part of voice message {}: a voice message heads no album",
                incomingId, m.partOf);
            m.partOf.clear();
        }
    }
    if (type == kTypeAudio && !incomingId.empty()) {
        const Bytes voice = store_.media(kVoiceKeyPrefix + incomingId);
        if (!voice.empty()) {
            try {
                m.attWave = voiceWaveformHex(voice);
            } catch (const std::exception& error) {
                log::warn("voice waveform: {}", error.what());
            }
        }
    }
    if (message.group) {
        m.author = message.author;
        m.contactable = message.contactable;
        m.fromHost = message.fromHost;
        m.mentionsMe = !m.outgoing && (mentionsMe(peer, m.text, m.replyTo) || asksMe(message));
    }
    const Placement placement = placeReceived(message.sentAt, nowMillis(), orderFloor(message));
    m.ts = placement.displayTs;
    m.orderKey = placement.orderKey;
    m.status = m.outgoing ? (peer == own_() ? kDelivered : kAtRecipientServer) : kReceived;
    m.id = store_.append(m);
    if (m.id == 0) {
        return false;
    }
    if (m.outgoing && !m.e2eId.empty()) {
        const auto waiting = receiptsAhead_.find(peer);
        if (waiting != receiptsAhead_.end() && waiting->second.erase(m.e2eId) > 0
            && !markOutgoingRead(peer, m.id)) {
            return false;
        }
    }
    if ((m.type == kTypeVideo || m.type == kTypeFile) && !message.fileOfferJson.empty()) {
        const nlohmann::json offer = nlohmann::json::parse(message.fileOfferJson);
        const std::string key = offer.at("torrent").value("key", std::string());
        if (!key.empty() && !store_.setMediaKey(m.e2eId, key)) {
            return false;
        }
    }
    if ((m.type == kTypeImage || m.type == kTypeFile || m.type == kTypeVideo)
        && !m.e2eId.empty()) {
        const std::string key = (m.type == kTypeImage ? kPictureKeyPrefix : kFileKeyPrefix) + m.e2eId;
        if (!store_.setHasPicture(m.id, !store_.media(key).empty())) {
            return false;
        }
    }
    const bool history = message.group && message.group->history;
    if (history && !store_.setLastReadId(peer, m.id)) {
        return false;
    }
    listener_.rowAdded(peer, m.id, false);
    if (!m.outgoing && !history) {
        listener_.messageArrived(peer);
    }
    return true;
}

bool TranscriptIngest::applySeederState(const IncomingMessage& message)
{
    const std::string& peer = message.fromFingerprint;
    if (message.seedJson.empty()) {
        return true;
    }
    const SeederState state = seederStateFromJson(nlohmann::json::parse(message.seedJson));
    for (const SeedFileState& file : state.files) {
        const std::int64_t id = store_.seedRowId(peer, file.infoHash);
        if (id == 0) {
            continue;
        }
        nlohmann::json text = nlohmann::json::parse(store_.messageById(id).text, nullptr, false);
        if (!text.is_object()) {
            text = nlohmann::json::object();
        }
        putSeedState(text, file);
        if (!store_.setText(id, text.dump())) {
            return false;
        }
        listener_.rowChanged(peer, id);
    }
    if (message.seederServiceChanged) {
        const std::int64_t id
            = appendNote(message, notes_.seederService(state.service == SeederService::eActive), true);
        if (id == 0) {
            return false;
        }
        listener_.rowAdded(peer, id, false);
    }
    listener_.contactsRevised();
    return true;
}

bool TranscriptIngest::noteGroupBlock(const IncomingMessage& message)
{
    const std::string& peer = message.fromFingerprint;
    const std::optional<GroupState> held = store_.groupState(peer);
    if (!message.group) {
        if (held && message.sentAt > held->at) {
            if (!store_.dropGroupState(peer)) {
                return false;
            }
            listener_.groupChanged(peer);
        }
        return true;
    }
    GroupState state;
    state.kind = message.group->kind == GroupKind::eChannel ? kGroupKindChannel : kGroupKindGroup;
    state.members = message.group->members;
    state.write = message.group->write;
    state.admin = message.group->admin;
    state.at = message.group->at;
    if (message.group->history) {
        state.historyTotal = message.group->history->total;
        state.historyDone = message.group->history->done;
    }
    if (held && held->at > state.at) {
        return true;
    }
    if (!store_.setGroupState(peer, state)) {
        return false;
    }
    listener_.groupChanged(peer);
    const std::int64_t timer = message.group->timer;
    if (timer == store_.chatTimer(peer)) {
        return true;
    }
    if (!store_.setChatTimer(peer, timer)) {
        return false;
    }
    IncomingMessage marked = message;
    marked.e2eId = kGroupTimerNotePrefix + std::to_string(state.at);
    const std::int64_t id = appendNote(marked, notes_.chatTimer(timer, false, peer), true);
    if (id == 0) {
        return false;
    }
    listener_.chatTimerChanged(peer, timer);
    listener_.rowAdded(peer, id, false);
    return true;
}

bool TranscriptIngest::applyGroupReactions(const std::string& peer, const std::string& json)
{
    const nlohmann::json entries = parseJsonOrDiscarded(json);
    const std::optional<GroupState> group = store_.groupState(peer);
    if (entries.is_array()) {
        for (const nlohmann::json& entry : entries) {
            if (!entry.is_object()) {
                continue;
            }
            const std::string ref = entry.value("ref", std::string());
            if (!knowsMessage(peer, ref)) {
                log::info("reaction counts from {} for a post not held are dropped", log::redact(peer));
                continue;
            }
            const nlohmann::json given = entry.value("counts", nlohmann::json::object());
            if (given.is_object() && given.size() > kMaxReactionEmojiPerPost) {
                log::warn("reaction counts from {} name too many emoji; dropped", log::redact(peer));
                continue;
            }
            std::map<std::string, std::int64_t> counts;
            bool inBounds = true;
            for (auto it = given.begin(); given.is_object() && it != given.end(); ++it) {
                if (!it.value().is_number_integer()) {
                    continue;
                }
                const std::int64_t count = it.value().get<std::int64_t>();
                inBounds = inBounds && count >= 0 && count <= kMaxGroupMembers;
                counts[it.key()] = count;
            }
            if (!inBounds) {
                log::warn("reaction counts from {} are out of bounds; dropped", log::redact(peer));
                continue;
            }
            const std::map<std::string, std::int64_t> before
                = store_.groupReactionCounts(peer, ref);
            if (!store_.setGroupReactionCounts(peer, ref, counts)) {
                return false;
            }
            const std::string added = emojiAddedMost(before, counts);
            if (!added.empty() && !(group && group->loading())) {
                listener_.groupReactionAdded(peer, ref, added);
            }
        }
    }
    listener_.groupReactionsChanged(peer);
    return true;
}

bool TranscriptIngest::knowsMessage(const std::string& peer, const std::string& ref) const
{
    return !ref.empty() && (store_.idForKey(peer, ref, false) != 0 || store_.idForKey(peer, ref, true) != 0);
}

bool TranscriptIngest::mentionsMe(
    const std::string& peer, const std::string& text, const std::string& replyTo) const
{
    if (!replyTo.empty() && store_.idForKey(peer, replyTo, true) != 0) {
        return true;
    }
    return mentionsName(text, store_.groupMembers(peer), store_.ownGroupName(peer));
}

bool TranscriptIngest::applyPin(const IncomingMessage& message)
{
    const std::string& peer = message.fromFingerprint;
    std::int64_t localId = 0;
    if (message.sentByUs) {
        localId = store_.idForKey(peer, message.refId, !message.refIncoming);
    } else if (message.group) {
        // A post's id is unique in the group: the host's pin names it with no direction.
        localId = store_.idForKey(peer, message.refId, false);
        if (localId == 0) {
            localId = store_.idForKey(peer, message.refId, true);
        }
    } else if (!store_.groupState(peer).has_value()) {
        localId = store_.idForKey(peer, message.refId, message.refIncoming);
    }
    if (localId == 0) {
        return true;
    }
    if (!store_.setMessagePinned(peer, localId, message.pinned)) {
        return false;
    }
    listener_.rowChanged(peer, localId);
    listener_.pinsChanged(peer);
    return true;
}

bool TranscriptIngest::asksMe(const IncomingMessage& message)
{
    return message.group && message.author.empty() && !message.fromHost
        && message.contentType == kTypeText
        && message.text.find(webLink(kInviteKind)) != std::string::npos;
}

void TranscriptIngest::askMemberList(const std::string& peer)
{
    listAsked_.insert(peer);
    listener_.memberListWanted(peer);
}

bool TranscriptIngest::applyMemberList(const std::string& peer, const MemberListLetter& letter)
{
    if (letter.op == MemberListOp::eAdded || letter.op == MemberListOp::eRemoved
        || letter.op == MemberListOp::eChanged) {
        return applyMemberChange(peer, letter);
    }
    if (letter.op == MemberListOp::eNone) {
        listParts_.erase(peer);
        if (!store_.setMemberListState(peer, MemberListState::eNone)) {
            return false;
        }
        listener_.memberListChanged(peer);
        return true;
    }
    if (letter.parts > kMaxMemberListParts || letter.total > kMaxGroupMembers) {
        log::warn("a member list from {} is larger than a group can be; dropped", log::redact(peer));
        listParts_.erase(peer);
        return true;
    }
    if (letter.part == 1) {
        ListParts fresh;
        fresh.parts = letter.parts;
        fresh.total = letter.total;
        listParts_[peer] = std::move(fresh);
    }
    const auto held = listParts_.find(peer);
    if (held == listParts_.end() || held->second.next != letter.part
        || held->second.parts != letter.parts || held->second.total != letter.total) {
        log::info("a member list from {} arrived out of order; asked again", log::redact(peer));
        listParts_.erase(peer);
        askMemberList(peer);
        return true;
    }
    ListParts& parts = held->second;
    parts.names.insert(parts.names.end(), letter.names.begin(), letter.names.end());
    parts.contactable.insert(
        parts.contactable.end(), letter.contactable.begin(), letter.contactable.end());
    if (static_cast<std::int64_t>(parts.names.size()) > parts.total) {
        log::info("a member list from {} carries more names than its total; asked again", log::redact(peer));
        listParts_.erase(held);
        askMemberList(peer);
        return true;
    }
    if (!letter.you.empty()) {
        parts.you = letter.you;
    }
    ++parts.next;
    if (letter.part < letter.parts) {
        return true;
    }
    const ListParts whole = std::move(parts);
    listParts_.erase(held);
    const std::set<std::string> distinct(whole.names.begin(), whole.names.end());
    if (static_cast<std::int64_t>(distinct.size()) != whole.total) {
        log::info("a member list from {} does not add up to its total; asked again",
            log::redact(peer));
        askMemberList(peer);
        return true;
    }
    if (!store_.replaceGroupMembers(peer, whole.names, whole.contactable)
        || !store_.setOwnGroupName(peer, whole.you)) {
        return false;
    }
    listener_.memberListChanged(peer);
    return true;
}

bool TranscriptIngest::applyMemberChange(const std::string& peer, const MemberListLetter& letter)
{
    if (store_.memberListState(peer) != MemberListState::eHeld) {
        return true;
    }
    const bool added = letter.op == MemberListOp::eAdded;
    const bool removed = letter.op == MemberListOp::eRemoved;
    if (added && !store_.addGroupMembers(peer, letter.names)) {
        return false;
    }
    if (removed ? !store_.removeGroupMembers(peer, letter.names)
                : !store_.markContactable(peer, letter.names, letter.contactable)) {
        return false;
    }
    const std::string own = store_.ownGroupName(peer);
    const bool ownLeft = removed
        && std::find(letter.names.begin(), letter.names.end(), own) != letter.names.end();
    if (added && !letter.you.empty() && !store_.setOwnGroupName(peer, letter.you)) {
        return false;
    }
    if (ownLeft && !store_.setOwnGroupName(peer, {})) {
        return false;
    }
    if (static_cast<std::int64_t>(store_.groupMembers(peer).size()) != letter.total) {
        log::info("the member list of {} no longer adds up; asked again", log::redact(peer));
        if (!store_.setMemberListState(peer, MemberListState::eUnknown)) {
            return false;
        }
        askMemberList(peer);
    }
    listener_.memberListChanged(peer);
    return true;
}

void TranscriptIngest::noteReceiptAhead(const std::string& peer, const std::string& refId)
{
    const auto held = receiptsAhead_.find(peer);
    const bool room = held == receiptsAhead_.end()
        ? receiptsAhead_.size() < kMaxPeersWithReceiptsAhead
        : held->second.size() < kMaxReceiptsAheadPerPeer;
    if (!room) {
        log::info(
            "a receipt ahead of its message from {} is dropped: too many wait", log::redact(peer));
        return;
    }
    receiptsAhead_[peer].insert(refId);
}

bool TranscriptIngest::markOutgoingRead(const std::string& peer, const std::int64_t uptoId)
{
    if (!store_.markOutgoingReadUpTo(peer, uptoId, kDelivered, kAtRecipientServer, kAtRecipientServer)) {
        return false;
    }
    listener_.deliveredThrough(peer, uptoId);
    return true;
}

}  // namespace bazarish::client
