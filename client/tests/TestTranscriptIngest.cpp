// Bazarish project (c) 2026
#include "AccountDb.hpp"
#include "Mentions.hpp"
#include "MediaStore.hpp"
#include "MessageTypes.hpp"
#include "TranscriptIngest.hpp"

#include "TestUtil.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/Limits.hpp>
#include <bazarish/Links.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <vector>

using namespace bazarish;
using namespace bazarish::client;

namespace fs = std::filesystem;

namespace {

constexpr const char* kOwn = "own";
constexpr const char* kPeer = "peer";
constexpr const char* kPeerDevice = "peerdev234";
constexpr const char* kOtherOwnDevice = "tabdev2345";
constexpr std::int64_t kDeliveryLagMs = 3000;
// Far above a linear pass over a message, far below a quadratic one.
constexpr std::chrono::seconds kMentionFloodLimit{5};

class Notes final : public IngestNotes {
public:
    std::string chatCleared(bool, const std::string&) const override { return "cleared"; }
    std::string chatTimer(std::int64_t, bool, const std::string&) const override { return "timer"; }
    std::string contactAccepted(const std::string&) const override { return "accepted"; }
    std::string unsupported(const std::string&, const Bytes&) const override { return "unsupported"; }
    std::string unreadable() const override { return "unreadable"; }
    std::string callRecord(const bool incoming, const std::string& outcome) const override
    {
        return std::string(incoming ? "incoming call " : "outgoing call ") + outcome;
    }
    std::string seederService(const bool accepting) const override
    {
        return accepting ? "accepting" : "not accepting";
    }
};

std::int64_t millisNow()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

IncomingMessage incoming(const std::string& type, const std::string& e2eId, const std::int64_t sentAt)
{
    IncomingMessage message;
    message.contentType = type;
    message.fromFingerprint = kPeer;
    message.e2eId = e2eId;
    message.sentAt = sentAt;
    message.text = type == kTypeText ? "Choose a language" : "";
    return message;
}

constexpr const char* kHost = "host";
constexpr std::int64_t kBlockAt = 1000;
constexpr std::size_t kTwoCandidates = 2;
constexpr std::size_t kInfoHashHexChars = 40;
constexpr std::uint64_t kSeedBytes = 4096;
constexpr int kSeedRowsRead = 10;
constexpr int kManyReactionsAhead = 70;
constexpr std::size_t kKeyHexChars = 64;
constexpr std::size_t kDeliverySecretBytes = 32;

class GroupHeard final : public IngestListener {
public:
    void memberListWanted(const std::string& peer) override { asked.push_back(peer); }
    void groupReactionAdded(const std::string&, const std::string& target,
        const std::string& emoji) override
    {
        counted.push_back(target + " " + emoji);
    }
    std::vector<std::string> asked;
    std::vector<std::string> counted;
};

IncomingMessage fromHost(const std::string& type, const std::string& e2eId)
{
    IncomingMessage message;
    message.contentType = type;
    message.fromFingerprint = kHost;
    message.e2eId = e2eId;
    message.sentAt = millisNow();
    message.group = GroupBlock{GroupKind::eGroup, 0, true, false, kBlockAt};
    return message;
}

IncomingMessage listLetter(const std::string& e2eId, const MemberListLetter& letter)
{
    IncomingMessage message = fromHost(kTypeGroupMembers, e2eId);
    message.memberList = letter;
    return message;
}

MemberListLetter fullPart(std::int64_t part, std::int64_t parts, std::int64_t total,
    std::vector<std::string> names, std::string you = {})
{
    MemberListLetter letter;
    letter.op = MemberListOp::eFull;
    letter.part = part;
    letter.parts = parts;
    letter.total = total;
    letter.names = std::move(names);
    letter.you = std::move(you);
    return letter;
}

MemberListLetter change(MemberListOp op, std::vector<std::string> names, std::int64_t total,
    std::string you = {})
{
    MemberListLetter letter;
    letter.op = op;
    letter.names = std::move(names);
    letter.total = total;
    letter.you = std::move(you);
    return letter;
}

std::string asciiLower(const std::string& text)
{
    std::string lower = text;
    for (char& c : lower) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return lower;
}

std::vector<std::string> mentioned(const std::string& text, const std::vector<std::string>& names)
{
    std::vector<std::string> found;
    for (const MentionSpan& span : findMentions(text, names)) {
        found.push_back(span.name);
    }
    return found;
}

void checkMentionRules()
{
    const std::vector<std::string> names{"Anna", "Anna Maria", "Bob.", "Иван"};
    using Names = std::vector<std::string>;
    CHECK(mentionForm("Anna Maria") == "Anna_Maria");
    CHECK(mentioned("@Anna hi", names) == Names{"Anna"});
    CHECK(mentioned("hi @Anna_Maria, and @Anna!", names) == (Names{"Anna Maria", "Anna"}));
    CHECK(mentioned("@Anna Maria", names) == Names{"Anna"});
    CHECK(mentioned("mail anna@Anna", names).empty());
    CHECK(mentioned("@Annabelle", names).empty());
    CHECK(mentioned("@Anna_", names).empty());
    CHECK(mentioned("(@Anna)", names) == Names{"Anna"});
    CHECK(mentioned("\xC2\xAB@\xD0\x98\xD0\xB2\xD0\xB0\xD0\xBD\xC2\xBB", names) == Names{"Иван"});
    CHECK(mentioned("@Иван\xE2\x80\xA6", names) == Names{"Иван"});
    CHECK(mentioned("@Иванович", names).empty());
    CHECK(mentioned("@Bob.", names) == Names{"Bob."});
    CHECK(mentioned("@Bob.?!", names) == Names{"Bob."});
    CHECK(mentioned("@Bob", names).empty());
    CHECK(mentioned("@@Anna", names).empty());
    CHECK(mentioned("x\xC2\xA0@Anna", names) == Names{"Anna"});
    const std::vector<MentionSpan> spans = findMentions("hey @Anna_Maria.", names);
    CHECK(spans.size() == 1 && spans[0].offset == 4 && spans[0].length == 11);
    std::string opened;
    while (opened.size() < kMaxMessagePayloadBytes) {
        opened += "(@";
    }
    const auto floodStarted = std::chrono::steady_clock::now();
    CHECK(mentioned("@" + std::string(kMaxMessagePayloadBytes, '.'), names).empty());
    CHECK(mentioned(opened, names).empty());
    CHECK(mentioned("@Anna" + std::string(kMaxMessagePayloadBytes, '.'), names) == Names{"Anna"});
    CHECK(std::chrono::steady_clock::now() - floodStarted < kMentionFloodLimit);
    CHECK(mentionsName("ping @Me", {}, "Me"));
    CHECK(!mentionsName("ping @Me", {"Me"}, ""));

    const std::vector<std::string> members{"anna", "Anna Maria", "Annet", "Bob", "Me", "Anya",
        "Ann", "Annie"};
    const std::vector<std::string> picked = mentionCandidates(members, "Me", "an", asciiLower);
    CHECK(picked.size() == kMaxMentionCandidates);
    CHECK(picked.front() == "Ann");
    CHECK(mentionCandidates(members, "Me", "Anna M", asciiLower) == Names{"Anna Maria"});
    CHECK(mentionCandidates(members, "Me", "anna", asciiLower).size() == kTwoCandidates);
    CHECK(mentionCandidates(members, "Me", "m", asciiLower).empty());
}

bool refused(const nlohmann::json& body)
{
    try {
        (void)memberListFromJson(body);
    } catch (const std::exception&) {
        return true;
    }
    return false;
}

void checkLetterBounds()
{
    MemberListLetter full = fullPart(1, 1, 1, {"Ann"}, "Ann");
    const MemberListLetter back = memberListFromJson(memberListToJson(full));
    CHECK(back.op == MemberListOp::eFull && back.names == full.names && back.you == "Ann");
    nlohmann::json body = memberListToJson(full);
    body["you"] = "Bob";
    CHECK(refused(body));
    body = memberListToJson(full);
    body["part"] = 2;
    CHECK(refused(body));
    body = memberListToJson(full);
    body["names"] = nlohmann::json::array({std::string(kMaxGroupNameBytes + 1, 'n')});
    body.erase("you");
    CHECK(refused(body));
    body["names"] = std::vector<std::string>(kMaxMemberNamesPerLetter + 1, "n");
    CHECK(refused(body));
    body = memberListToJson(full);
    body["contactableNames"] = nlohmann::json::array({"Bob"});
    CHECK(refused(body));
    body.erase("contactableNames");
    CHECK(refused(body));
    CHECK(refused({{"op", "renamed"}}));
    CHECK(memberListFromJson({{"op", "none"}}).op == MemberListOp::eNone);
}

void checkGroupIngest(const fs::path& file)
{
    TranscriptStore store;
    CHECK(store.open(file, "secret"));
    const Notes notes;
    GroupHeard listener;
    TranscriptIngest ingest(store, []() { return std::string(kOwn); }, notes, listener);

    CHECK(store.memberListState(kHost) == MemberListState::eUnknown);
    CHECK(ingest.takeIn(fromHost(kTypeGroupState, "state-1")));
    CHECK(ingest.takeIn(fromHost(kTypeGroupState, "state-2")));
    CHECK(listener.asked.size() == 1);

    const auto timerNotes = [&store]() {
        const std::vector<StoredMessage> rows = store.latestMessages(kHost, kSeedRowsRead);
        return std::count_if(rows.begin(), rows.end(),
            [](const StoredMessage& row) { return row.type == kTypeSystem && row.text == "timer"; });
    };
    CHECK(store.chatTimer(kHost) == kChatTimerOff && timerNotes() == 0);
    for (const char* const id : {"timed-1", "timed-2"}) {
        IncomingMessage timed = fromHost(kTypeGroupState, id);
        timed.group->at = kBlockAt + 1;
        timed.group->timer = kSecondsPerDay;
        CHECK(ingest.takeIn(timed));
    }
    CHECK(store.chatTimer(kHost) == kSecondsPerDay && timerNotes() == 1);
    nlohmann::json block = groupBlockToJson(GroupBlock{GroupKind::eGroup, 1, true, false, kBlockAt, kSecondsPerDay});
    CHECK(groupBlockFromJson(block).timer == kSecondsPerDay);
    block["timer"] = kSecondsPerDay + 1;
    bool refusedTimer = false;
    try {
        (void)groupBlockFromJson(block);
    } catch (const std::exception&) {
        refusedTimer = true;
    }
    CHECK(refusedTimer);

    CHECK(ingest.takeIn(listLetter("full-1", fullPart(1, 2, 3, {"Anna", "Me Self"}, "Me Self"))));
    CHECK(store.memberListState(kHost) == MemberListState::eUnknown);
    MemberListLetter lastPart = fullPart(2, 2, 3, {"Bob"});
    lastPart.contactable = {"Bob"};
    CHECK(ingest.takeIn(listLetter("full-2", lastPart)));
    CHECK(store.memberListState(kHost) == MemberListState::eHeld);
    CHECK(store.groupMembers(kHost) == (std::vector<std::string>{"Anna", "Bob", "Me Self"}));
    CHECK(store.ownGroupName(kHost) == "Me Self");
    CHECK(listener.asked.size() == 1);

    CHECK(store.groupContactable(kHost) == (std::vector<std::string>{"Bob"}));

    MemberListLetter cleo = change(MemberListOp::eAdded, {"Cleo"}, 4);
    cleo.contactable = {"Cleo"};
    CHECK(ingest.takeIn(listLetter("add-1", cleo)));
    CHECK(store.groupMembers(kHost).size() == 4);
    CHECK(ingest.takeIn(listLetter("closed-1", change(MemberListOp::eChanged, {"Bob"}, 4))));
    CHECK(store.groupContactable(kHost) == (std::vector<std::string>{"Cleo"}));
    CHECK(ingest.takeIn(listLetter("left-1", change(MemberListOp::eRemoved, {"Cleo"}, 3))));
    CHECK(store.groupContactable(kHost).empty());
    CHECK(ingest.takeIn(listLetter("back-1", change(MemberListOp::eAdded, {"Cleo"}, 4))));
    CHECK(ingest.takeIn(listLetter("ren-1", change(MemberListOp::eRemoved, {"Me Self"}, 3))));
    CHECK(store.ownGroupName(kHost).empty());
    CHECK(ingest.takeIn(listLetter("ren-2", change(MemberListOp::eAdded, {"Me"}, 4, "Me"))));
    CHECK(store.ownGroupName(kHost) == "Me");
    CHECK(store.memberListState(kHost) == MemberListState::eHeld);
    CHECK(listener.asked.size() == 1);

    IncomingMessage outgoing = fromHost(kTypeText, "mine");
    outgoing.group.reset();
    outgoing.sentByUs = true;
    outgoing.text = "my post";
    CHECK(ingest.takeIn(outgoing));

    IncomingMessage plain = fromHost(kTypeText, "plain");
    plain.text = "hello @Anna";
    plain.author = "Bob";
    CHECK(ingest.takeIn(plain));
    IncomingMessage named = fromHost(kTypeText, "named");
    named.text = "@Me, look";
    named.author = "Anna";
    CHECK(ingest.takeIn(named));
    IncomingMessage reply = fromHost(kTypeText, "reply");
    reply.text = "agreed";
    reply.replyTo = "mine";
    reply.author = "Cleo";
    CHECK(ingest.takeIn(reply));
    const std::int64_t plainId = store.idForKey(kHost, "plain", false);
    const std::int64_t namedId = store.idForKey(kHost, "named", false);
    const std::int64_t replyId = store.idForKey(kHost, "reply", false);
    CHECK(!store.messageById(plainId).mentionsMe);
    CHECK(store.messageById(namedId).mentionsMe);
    CHECK(store.messageById(replyId).mentionsMe);
    CHECK(store.unreadMentionCount(kHost) == 2);
    CHECK(store.firstUnreadMentionId(kHost) == namedId);

    IncomingMessage edit = fromHost(kTypeEdit, "edit-1");
    edit.refId = "plain";
    edit.text = "hello @Me";
    CHECK(ingest.takeIn(edit));
    CHECK(store.messageById(plainId).mentionsMe);
    CHECK(store.unreadMentionCount(kHost) == 3);
    CHECK(store.firstUnreadMentionId(kHost) == plainId);
    CHECK(store.setLastReadId(kHost, namedId));
    CHECK(store.unreadMentionCount(kHost) == 1);
    CHECK(store.firstUnreadMentionId(kHost) == replyId);

    const std::string invite = webLink(std::string(kInviteKind) + "v=1&fp=ab&dest=cd&key=ef");
    IncomingMessage ask = fromHost(kTypeText, "ask-1");
    ask.text = "Anna asks you to write.\n" + invite;
    IncomingMessage prompt = fromHost(kTypeText, "prompt-1");
    prompt.text = "Your contact request was sent to Anna.";
    IncomingMessage hostPost = fromHost(kTypeText, "host-post-1");
    hostPost.text = "Join the walk: " + invite;
    hostPost.fromHost = true;
    for (const IncomingMessage& message : {ask, prompt, hostPost}) {
        CHECK(ingest.takeIn(message));
    }
    CHECK(store.messageById(store.idForKey(kHost, "ask-1", false)).mentionsMe);
    CHECK(!store.messageById(store.idForKey(kHost, "prompt-1", false)).mentionsMe);
    CHECK(!store.messageById(store.idForKey(kHost, "host-post-1", false)).mentionsMe);

    IncomingMessage hostPin = fromHost(kTypePin, "group-pin-1");
    hostPin.refId = "mine";
    hostPin.pinned = true;
    CHECK(ingest.takeIn(hostPin));
    hostPin.e2eId = "group-pin-2";
    hostPin.refId = "named";
    CHECK(ingest.takeIn(hostPin));
    CHECK(store.pinnedMessageIds(kHost)
        == (std::vector<std::int64_t>{store.idForKey(kHost, "mine", true), namedId}));

    IncomingMessage counting = fromHost(kTypeGroupReactions, "counts-1");
    counting.groupReactionsJson = R"([{"ref":"mine","counts":{"👍":1}}])";
    CHECK(ingest.takeIn(counting));
    CHECK(listener.counted == (std::vector<std::string>{"mine 👍"}));
    counting.e2eId = "counts-2";
    CHECK(ingest.takeIn(counting));
    CHECK(listener.counted.size() == 1);
    counting.e2eId = "counts-3";
    counting.groupReactionsJson = R"([{"ref":"mine","counts":{"👍":1,"😀":2}}])";
    CHECK(ingest.takeIn(counting));
    CHECK(listener.counted == (std::vector<std::string>{"mine 👍", "mine 😀"}));
    counting.e2eId = "counts-4";
    counting.groupReactionsJson = R"([{"ref":"mine","counts":{"😀":1}}])";
    CHECK(ingest.takeIn(counting));
    CHECK(listener.counted.size() == 2);
    const std::map<std::string, std::int64_t> heldCounts = store.groupReactionCounts(kHost, "mine");
    counting.e2eId = "counts-5";
    counting.groupReactionsJson = R"([{"ref":"never-posted","counts":{"😀":1}}])";
    CHECK(ingest.takeIn(counting));
    CHECK(store.groupReactionCounts(kHost, "never-posted").empty());
    counting.e2eId = "counts-6";
    counting.groupReactionsJson = R"([{"ref":"mine","counts":{"😀":-1}}])";
    CHECK(ingest.takeIn(counting));
    counting.e2eId = "counts-7";
    counting.groupReactionsJson
        = nlohmann::json::array({{{"ref", "mine"}, {"counts", {{"😀", kMaxGroupMembers + 1}}}}}).dump();
    CHECK(ingest.takeIn(counting));
    CHECK(store.groupReactionCounts(kHost, "mine") == heldCounts);
    CHECK(listener.counted.size() == 2);

    CHECK(ingest.takeIn(listLetter("drop-1", change(MemberListOp::eRemoved, {"Bob"}, 2))));
    CHECK(store.memberListState(kHost) == MemberListState::eUnknown);
    CHECK(listener.asked.size() == 2);
    CHECK(ingest.takeIn(listLetter("full-3", fullPart(2, 2, 3, {"Bob"}))));
    CHECK(listener.asked.size() == 3);
    CHECK(ingest.takeIn(listLetter("full-4", fullPart(1, 1, 2, {"Anna", "Me"}, "Me"))));
    CHECK(store.memberListState(kHost) == MemberListState::eHeld);
    CHECK(ingest.takeIn(listLetter("full-5", fullPart(1, 1, 3, {"Anna", "Me"}, "Me"))));
    CHECK(listener.asked.size() == 4);
    CHECK(ingest.takeIn(listLetter("full-6", fullPart(1, kMaxMemberListParts + 1, 2, {"Anna", "Me"}, "Me"))));
    CHECK(ingest.takeIn(listLetter("full-7", fullPart(1, 1, kMaxGroupMembers + 1, {"Anna", "Me"}, "Me"))));
    CHECK(listener.asked.size() == 4);
    CHECK(ingest.takeIn(listLetter("full-8", fullPart(1, 2, 1, {"Anna", "Me"}, "Me"))));
    CHECK(listener.asked.size() == 5);
    CHECK(store.groupMembers(kHost) == (std::vector<std::string>{"Anna", "Me"}));

    MemberListLetter none;
    none.op = MemberListOp::eNone;
    CHECK(ingest.takeIn(listLetter("none-1", none)));
    CHECK(store.memberListState(kHost) == MemberListState::eNone);
    CHECK(store.groupMembers(kHost).empty());
    CHECK(ingest.takeIn(fromHost(kTypeGroupState, "state-3")));
    CHECK(listener.asked.size() == 5);
    store.close();
}

}  // namespace

void checkReactionAhead(const fs::path& file)
{
    const AccountDb account(file, "secret");
    TranscriptStore store;
    CHECK(store.open(file, "secret"));
    const Notes notes;
    IngestListener listener;
    TranscriptIngest ingest(store, []() { return std::string(kOwn); }, notes, listener);

    const auto react = [&](const std::string& target) {
        IncomingMessage reaction = incoming(kTypeReaction, "about-" + target, millisNow());
        reaction.refId = target;
        reaction.text = "+";
        CHECK(ingest.takeIn(reaction));
    };
    react("sent-elsewhere");
    IncomingMessage echo = incoming(kTypeText, "sent-elsewhere", millisNow());
    echo.sentByUs = true;
    echo.text = "from the phone";
    CHECK(ingest.takeIn(echo));
    CHECK(store.reactionsFor(kPeer, "sent-elsewhere").size() == 1);

    for (int i = 0; i < kManyReactionsAhead; ++i) {
        react("never-" + std::to_string(i));
    }
    CHECK(store.reactionsFor(kPeer, "never-0").empty());
    CHECK(store.reactionsFor(kPeer, "never-" + std::to_string(kManyReactionsAhead - 1)).size() == 1);
    CHECK(store.reactionsFor(kPeer, "sent-elsewhere").size() == 1);
}

void checkSeedRows(const fs::path& file)
{
    const AccountDb account(file, "secret");
    TranscriptStore store;
    CHECK(store.open(file, "secret"));
    const Notes notes;
    IngestListener listener;
    TranscriptIngest ingest(store, []() { return std::string(kOwn); }, notes, listener);
    const std::string infoHash(kInfoHashHexChars, 'a');

    IncomingMessage handed = incoming(kTypeSeed, "seed-1", millisNow());
    handed.sentByUs = true;
    handed.refId = infoHash;
    handed.attachmentName = "report.pdf";
    handed.attachmentSize = kSeedBytes;
    handed.seedEncrypted = true;
    CHECK(ingest.takeIn(handed));
    const std::int64_t row = store.seedRowId(kPeer, infoHash);
    CHECK(row != 0);
    CHECK(store.messageById(row).attName == "report.pdf");
    CHECK(nlohmann::json::parse(store.messageById(row).text).at(kSeedEncryptedField) == true);

    SeederState told;
    told.service = SeederService::eActive;
    told.files.push_back({infoHash, SeedPhase::eSeeding, kFullPercent, kTwoCandidates});
    IncomingMessage state = incoming(kTypeSeederState, "state-1", millisNow());
    state.seedJson = seederStateToJson(told).dump();
    state.seederServiceChanged = true;
    CHECK(ingest.takeIn(state));
    const nlohmann::json text = nlohmann::json::parse(store.messageById(row).text);
    CHECK(text.at("state") == "seeding");
    CHECK(text.at("peers") == kTwoCandidates);
    CHECK(text.at(kSeedEncryptedField) == true);
    const std::vector<StoredMessage> rows = store.latestMessages(kPeer, kSeedRowsRead);
    CHECK(std::count_if(rows.begin(), rows.end(), [](const StoredMessage& m) { return m.text == "accepting"; }) == 1);

    IncomingMessage again = incoming(kTypeSeederState, "state-2", millisNow());
    again.seedJson = seederStateToJson(told).dump();
    CHECK(ingest.takeIn(again));
    CHECK(store.latestMessages(kPeer, kSeedRowsRead).size() == 2);

    const std::string otherHash(kInfoHashHexChars, 'c');
    const SeedCopy copy
        = seedCopyFromJson(seedCopyToJson(SeedCopy{otherHash, "other.pdf", "application/pdf", kSeedBytes, true, "a.b32.i2p"}));
    CHECK(copy.infoHash == otherHash && copy.name == "other.pdf" && copy.mime == "application/pdf");
    CHECK(copy.size == kSeedBytes && copy.encrypted && copy.host == "a.b32.i2p");
    IncomingMessage elsewhere = incoming(kTypeSeed, "seed-2", millisNow());
    elsewhere.sentByUs = true;
    elsewhere.refId = copy.infoHash;
    elsewhere.attachmentName = copy.name;
    elsewhere.attachmentSize = copy.size;
    elsewhere.seedState = SeedFileState{otherHash, SeedPhase::eSeeding, kFullPercent, kTwoCandidates};
    CHECK(ingest.takeIn(elsewhere));
    const std::int64_t otherRow = store.seedRowId(kPeer, otherHash);
    CHECK(nlohmann::json::parse(store.messageById(otherRow).text).at("state") == "seeding");

    IncomingMessage removed = incoming(kTypeDelete, "delete-1", millisNow());
    removed.sentByUs = true;
    removed.refId = "seed-2";
    CHECK(ingest.takeIn(removed));
    CHECK(store.seedRowId(kPeer, otherHash) == 0);
    CHECK(store.seedRowId(kPeer, infoHash) == row);
}

void checkMediaRows(const fs::path& file)
{
    AccountDb account(file, "secret");
    account.putText("meta", nlohmann::json{{"deliverySecret", toHex(randomBytes(kDeliverySecretBytes))}}.dump());
    TranscriptStore store;
    CHECK(store.open(file, "secret"));
    const Notes notes;
    IngestListener listener;
    TranscriptIngest ingest(store, []() { return std::string(kOwn); }, notes, listener);
    const std::string key(kKeyHexChars, 'b');

    IncomingMessage video = incoming(kTypeVideo, "video-1", millisNow());
    video.attachmentName = "clip.mp4";
    video.attachmentSize = kSeedBytes;
    video.fileOfferJson = nlohmann::json{{"torrent", {{"infohash", std::string(kInfoHashHexChars, 'c')},
        {"key", key}, {"peers", nlohmann::json::array()}}}}.dump();
    CHECK(ingest.takeIn(video));
    CHECK(store.mediaKey("video-1") == key);
    const fs::path stored = store.mediaPath("video-1");
    fs::create_directories(stored.parent_path());
    std::ofstream(stored) << "ciphertext";
    std::ofstream(fs::path(stored).concat(kHaveSuffix)) << kSeedBytes;
    CHECK(store.footprint().fileBytes > 0);

    CHECK(store.removeById(store.idForKey(kPeer, "video-1", false)));
    CHECK(!fs::exists(stored));
    CHECK(!fs::exists(fs::path(stored).concat(kHaveSuffix)));
    CHECK(store.mediaKey("video-1").empty());
}

void checkGroupHistory(const fs::path& root)
{
    class Heard final : public IngestListener {
    public:
        void messageArrived(const std::string&) override { ++told; }
        int told = 0;
    };
    constexpr std::int64_t kDayMs = kSecondsPerDay * 1000;
    constexpr int kPosts = 6;
    constexpr int kPage = 3;
    const fs::path file = root / "history.db";
    AccountDb account(file, "secret");
    TranscriptStore store;
    CHECK(store.open(file, "secret"));
    const Notes notes;
    Heard heard;
    TranscriptIngest ingest(store, []() { return std::string(kOwn); }, notes, heard);
    const std::int64_t now = millisNow();

    StoredMessage request;
    request.peer = kHost;
    request.outgoing = true;
    request.type = kTypeContactRequest;
    request.e2eId = "asked";
    request.ts = now;
    request.orderKey = now;
    CHECK(store.append(request) != 0);

    const auto post = [&](const int number, const std::string& after) {
        IncomingMessage message = fromHost(kTypeText, "past-" + std::to_string(number));
        message.sentAt = now - (kPosts + 1 - number) * kDayMs;
        message.text = "post";
        message.author = "Anna";
        message.after = after;
        message.group->history = GroupHistory{kPosts, number};
        return message;
    };
    for (int number = 1; number <= kPosts; ++number) {
        // The post before the third is not held: its author is this account, or it was deleted.
        const std::string before = number == 3 ? "gone" : "past-" + std::to_string(number - 1);
        CHECK(ingest.takeIn(post(number, before)));
        const GroupState state = store.groupState(kHost).value();
        CHECK(state.loading() == (number < kPosts));
        CHECK(number == kPosts || (state.historyTotal == kPosts && state.historyDone == number));
    }
    CHECK(heard.told == 0);
    CHECK(store.unreadCount(kHost) == 0);

    std::vector<std::string> shown;
    std::vector<StoredMessage> page = store.latestMessages(kHost, kPage);
    while (!page.empty()) {
        for (auto row = page.rbegin(); row != page.rend(); ++row) {
            shown.insert(shown.begin(), row->e2eId);
        }
        page = store.olderMessages(kHost, page.front().id, kPage);
    }
    CHECK(shown == (std::vector<std::string>{"past-1", "past-2", "past-3", "past-4", "past-5", "past-6", "asked"}));
    CHECK(store.newerMessages(kHost, store.idForKey(kHost, "past-6", false), kPage).size() == 1);

    // The last post is held already, and still ends the history given again.
    CHECK(ingest.takeIn(post(1, "")));
    CHECK(store.groupState(kHost)->loading());
    CHECK(ingest.takeIn(post(kPosts, "past-5")));
    CHECK(!store.groupState(kHost)->loading());

    IncomingMessage live = fromHost(kTypeText, "live");
    live.author = "Anna";
    live.text = "now";
    CHECK(ingest.takeIn(live));
    CHECK(heard.told == 1 && store.unreadCount(kHost) == 1);

    GroupBlock block{GroupKind::eGroup, 1, true, false, kBlockAt, 0, GroupHistory{5, 2}};
    CHECK(groupBlockFromJson(groupBlockToJson(block)).history->done == 2);
    block.history = GroupHistory{5, 6};
    CHECK_THROWS(groupBlockFromJson(groupBlockToJson(block)));
}

int main()
try {
    const testutil::ScratchDir scratch("ingest");
    const fs::path& root = scratch.path();
    const fs::path file = root / "account.db";
    checkGroupHistory(root);
    {
        AccountDb account(file, "secret");
        TranscriptStore store;
        CHECK(store.open(file, "secret"));
        const Notes notes;
        IngestListener listener;
        TranscriptIngest ingest(store, []() { return std::string(kOwn); }, notes, listener);

        const std::int64_t composedAt = millisNow() - kDeliveryLagMs;
        CHECK(ingest.takeIn(incoming(kTypeContactAccept, "accept", composedAt)));
        CHECK(ingest.takeIn(incoming(kTypeText, "menu", composedAt + 1)));

        std::int64_t acceptKey = 0;
        std::int64_t menuKey = 0;
        for (const StoredMessage& row : store.latestMessages(kPeer, 10)) {
            if (row.e2eId == "accept") {
                acceptKey = row.orderKey;
            } else if (row.e2eId == "menu") {
                menuKey = row.orderKey;
            }
        }
        CHECK(acceptKey != 0 && menuKey != 0);
        CHECK(acceptKey < menuKey);

        CHECK(ingest.takeIn(incoming(kTypeUnreadable, "sealed-elsewhere", 0)));
        bool noted = false;
        for (const StoredMessage& row : store.latestMessages(kPeer, 10)) {
            if (row.e2eId == "sealed-elsewhere") {
                noted = row.type == kTypeSystem && row.text == "unreadable" && !row.outgoing;
            }
        }
        CHECK(noted);
        IncomingMessage overNote = incoming(kTypeEdit, "over-note", composedAt + 1);
        overNote.refId = "sealed-elsewhere";
        overNote.text = "forged";
        CHECK(ingest.takeIn(overNote));
        CHECK(store.messageById(store.idForKey(kPeer, "sealed-elsewhere", false)).text == "unreadable");

        IncomingMessage theirs = incoming(kTypeText, "theirs", composedAt + 2);
        theirs.fromDevice = kPeerDevice;
        CHECK(ingest.takeIn(theirs));
        IncomingMessage echo = incoming(kTypeText, "echo", composedAt + 3);
        echo.sentByUs = true;
        echo.fromDevice = kOtherOwnDevice;
        CHECK(ingest.takeIn(echo));
        CHECK(store.messageById(store.idForKey(kPeer, "theirs", false)).device == kPeerDevice);
        const StoredMessage echoed = store.messageById(store.idForKey(kPeer, "echo", true));
        CHECK(echoed.outgoing);
        CHECK(echoed.device == kOtherOwnDevice);

        CHECK(ingest.takeIn(incoming(kTypeText, "dropped-here", composedAt + 3)));
        IncomingMessage dropOwn = incoming(kTypeDelete, "drop-own", composedAt + 3);
        dropOwn.sentByUs = true;
        dropOwn.refId = "echo";
        IncomingMessage dropTheirs = incoming(kTypeDelete, "drop-theirs", composedAt + 3);
        dropTheirs.sentByUs = true;
        dropTheirs.refId = "dropped-here";
        dropTheirs.refIncoming = true;
        CHECK(ingest.takeIn(dropTheirs));
        CHECK(store.idForKey(kPeer, "dropped-here", false) == 0);
        CHECK(store.idForKey(kPeer, "echo", true) != 0);
        CHECK(ingest.takeIn(dropOwn));
        CHECK(store.idForKey(kPeer, "echo", true) == 0);
        CHECK(store.idForKey(kPeer, "theirs", false) != 0);

        IncomingMessage ours = incoming(kTypeText, "ours", composedAt + 3);
        ours.sentByUs = true;
        CHECK(ingest.takeIn(ours));
        const std::int64_t theirsId = store.idForKey(kPeer, "theirs", false);
        const std::int64_t oursId = store.idForKey(kPeer, "ours", true);
        const auto pin = [&](const std::string& id, const std::string& ref, const bool refIncoming,
                             const bool pinned, const bool byUs) {
            IncomingMessage message = incoming(kTypePin, id, composedAt + 4);
            message.refId = ref;
            message.refIncoming = refIncoming;
            message.pinned = pinned;
            message.sentByUs = byUs;
            CHECK(ingest.takeIn(message));
        };
        pin("pin-1", "theirs", false, true, false);
        pin("pin-2", "ours", true, true, false);
        CHECK(store.pinnedMessageIds(kPeer) == (std::vector<std::int64_t>{theirsId, oursId}));
        CHECK(store.messageById(theirsId).pinnedMessage && store.messageById(oursId).pinnedMessage);
        pin("pin-3", "theirs", true, false, true);
        pin("pin-4", "ours", false, true, false);
        pin("pin-5", "nowhere", false, true, false);
        CHECK(store.pinnedMessageIds(kPeer) == (std::vector<std::int64_t>{oursId}));
        IncomingMessage dropOurs = incoming(kTypeDelete, "drop-ours", composedAt + 4);
        dropOurs.sentByUs = true;
        dropOurs.refId = "ours";
        CHECK(ingest.takeIn(dropOurs));
        CHECK(store.pinnedMessageIds(kPeer).empty());

        IncomingMessage record = incoming(kTypeCallRecord, "call-record", composedAt + 4);
        record.sentByUs = true;
        record.callIncoming = true;
        record.text = kCallMarkMissed;
        CHECK(ingest.takeIn(record));
        IncomingMessage otherDevicesRecord = record;
        otherDevicesRecord.text = kCallMarkAnswered;
        CHECK(ingest.takeIn(otherDevicesRecord));
        const StoredMessage recorded
            = store.messageById(store.idForKey(kPeer, "call-record", true));
        CHECK(recorded.type == kTypeSystem);
        CHECK(recorded.text == std::string("incoming call ") + kCallMarkMissed);
        CHECK(recorded.ts == composedAt + 4);
        int recordRows = 0;
        for (const StoredMessage& row : store.latestMessages(kPeer, 20)) {
            recordRows += row.e2eId == "call-record" ? 1 : 0;
        }
        CHECK(recordRows == 1);
        IncomingMessage forged = incoming(kTypeCallRecord, "forged-record", composedAt + 5);
        forged.text = kCallMarkAnswered;
        CHECK(ingest.takeIn(forged));
        CHECK(store.idForKey(kPeer, "forged-record", false) == 0);
        store.close();
    }
    checkMentionRules();
    checkLetterBounds();
    checkGroupIngest(file);
    checkReactionAhead(root / "ahead.db");
    checkSeedRows(root / "seed.db");
    checkMediaRows(root / "media.db");
    std::fprintf(stderr, "TestTranscriptIngest passed\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
