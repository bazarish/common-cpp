// Bazarish project (c) 2026
#pragma once

#include "LoginSigner.hpp"

#include "AudioIo.hpp"
#include "CallMedia.hpp"
#include "DevicePairing.hpp"
#include "Authorship.hpp"
#include "BotMenu.hpp"
#include "Client.hpp"
#include "FailureCause.hpp"
#include "EpochRing.hpp"
#include "FileTransfer.hpp"
#include "Seeder.hpp"
#include "Stories.hpp"
#include "TorrentShelf.hpp"
#include "TransferEvents.hpp"
#include "KeptMail.hpp"
#include "TakenMail.hpp"
#include "Task.hpp"
#include "Errands.hpp"
#include "LetterKey.hpp"
#include "OutboundLeases.hpp"
#include "Presence.hpp"
#include "PresenceSeed.hpp"

#include <bazarish/AccountKind.hpp>
#include <bazarish/RegistryWallet.hpp>
#include <bazarish/Bytes.hpp>
#include <bazarish/Catalog.hpp>
#include <bazarish/Clock.hpp>
#include <bazarish/Crypto.hpp>
#include <bazarish/Devices.hpp>
#include <bazarish/Epochs.hpp>
#include <bazarish/I2p.hpp>
#include <bazarish/Limits.hpp>
#include <bazarish/SecretBytes.hpp>

#include <atomic>
#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <deque>
#include <list>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace bazarish::client {

class AccountDb;
class MailWaitGate;

struct InlineButton {
    std::string text;
    std::string data;
    std::string command;
};

using InlineKeyboard = std::vector<std::vector<InlineButton>>;

std::string inlineKeyboardJson(const InlineKeyboard& keyboard);

// A primary that left a server tells it this long; past it the other devices are moved by hand.
inline constexpr std::chrono::days kFormerServerSpan{7};
inline constexpr std::chrono::minutes kFormerServerEagerSpan{10};
inline constexpr std::chrono::minutes kFormerServerPause{30};
inline constexpr std::chrono::days kFormerServerLastDays{2};
inline constexpr std::chrono::hours kFormerServerLastDaysPause{1};

enum class FormerServerPace { eEager, eSpaced, eLapsed };

struct FormerServerRetry {
    FormerServerPace pace = FormerServerPace::eEager;
    std::chrono::milliseconds pause{0};
};

FormerServerRetry formerServerRetry(std::chrono::milliseconds sinceLeft);

inline constexpr char kSavedChatName[] = "Saved messages";
inline constexpr char kContactNamePrefix[] = "(Contact) ";

std::string safeContactName(const std::string& proposed);

bool acceptableStatus(std::string_view text);

struct Contact {
    AccountKind kind = AccountKind::eUser;
    PresenceSchedule presence;
    // The last day of the newest schedule of ours their server confirmed storing.
    PresenceDay presenceSentThrough = 0;
    std::vector<EpochPublic> epochs;
    // The last epoch of ours their server confirmed storing.
    EpochNumber epochsSentThrough = 0;
    std::string dest;
    std::string servingSealingB64;
    Bytes cardKey;
    std::string sendPass;
    bool issuedToThem = false;
    // UTC seconds of the last letter from them or of our routing reaching them.
    std::int64_t exchangedAt = 0;
    std::string displayName;
    DeviceBook devices;
    Bytes card;
    // This device's alone: it never travels in the address book.
    bool knowsMe = false;
    Bytes avatar;
    std::string avatarMime;
    bool avatarSentToPeer = false;
    std::string status;
    bool statusSentToPeer = false;
    bool notifications = true;
    bool allowCalls = true;
    bool stories = true;
};

enum class GroupKind {
    eGroup,
    eChannel,
};

// History on its way to a newcomer: done of total posts, the last one with done == total.
struct GroupHistory {
    std::int64_t total = 0;
    std::int64_t done = 0;
};

struct GroupBlock {
    GroupKind kind = GroupKind::eGroup;
    std::int64_t members = 0;
    bool write = false;
    bool admin = false;
    std::int64_t at = 0;
    // Seconds, one of kChatTimerChoices.
    std::int64_t timer = 0;
    std::optional<GroupHistory> history{};
};

nlohmann::json groupBlockToJson(const GroupBlock& block);
GroupBlock groupBlockFromJson(const nlohmann::json& body);

// docs-main Groups.md, Member list: 32 code points of at most 4 UTF-8 bytes each.
inline constexpr std::size_t kMaxGroupNameBytes = 128;
inline constexpr std::size_t kMaxMemberNamesPerLetter = 1000;

enum class MemberListOp {
    eFull,
    eAdded,
    eRemoved,
    eChanged,
    eNone,
};

struct MemberListLetter {
    MemberListOp op = MemberListOp::eNone;
    std::vector<std::string> names;
    std::vector<std::string> contactable;
    std::int64_t total = 0;
    std::int64_t part = 0;
    std::int64_t parts = 0;
    std::string you;
};

nlohmann::json memberListToJson(const MemberListLetter& letter);
MemberListLetter memberListFromJson(const nlohmann::json& body);

enum class RelayKind {
    ePost,
    eEdit,
    eDelete,
    eReactions,
    eMembers,
    ePin,
};

// Messages.md, Albums: the text a picture or a file carries and the message it is part of.
struct MediaExtras {
    std::string text;
    std::string partOf;
    // A frame of a video shared as a torrent; a file carried inside its message has none.
    Bytes poster;
};

struct RelayedPost {
    RelayKind kind = RelayKind::ePost;
    std::string ref;
    nlohmann::json reactions;
    std::string type;
    std::string id;
    std::int64_t sentAt = 0;
    std::string text;
    std::string replyTo;
    std::string after;
    std::string partOf;
    Bytes media;
    std::string mediaName;
    std::string mime;
    std::int64_t durationMs = 0;
    std::string author;
    bool contactable = false;
    bool fromHost = false;
    // A file announced as a torrent: the `file` body to relay in place of one carrying media.
    nlohmann::json fileOffer;
    MemberListLetter members;
    bool pinned = false;
    std::optional<GroupHistory> history{};
};

inline constexpr std::int64_t kLowEpochReserveDays = 14;

inline constexpr std::int64_t kDaysPerWeek = 7;
inline constexpr std::int64_t kDaysPerMonth = 30;
inline constexpr std::int64_t kChatTimerOff = 0;
// Seconds.
inline constexpr std::array<std::int64_t, 5> kChatTimerChoices{kChatTimerOff, kSecondsPerHour,
    kSecondsPerDay, kDaysPerWeek * kSecondsPerDay, kDaysPerMonth * kSecondsPerDay};

bool isChatTimerChoice(std::int64_t seconds);

// docs-main api/Calls.md: answered within this of its sentAt, or not at all.
inline constexpr std::int64_t kCallAnswerWindowMs = 60000;
// None for an invitation that came too late to ring at all.
std::optional<std::int64_t> callAnswerDeadline(std::int64_t sentAtMs, std::int64_t arrivedAtMs);

inline constexpr std::size_t kMessageIdBytes = 8;
std::string newMessageId();

std::optional<std::string> storedDeviceId(const AccountDb& db);

struct IncomingMessage {
    std::string contentType;
    std::string fromFingerprint;
    // The device that signed it: of the contact, or of this account for an echo of its own.
    std::string fromDevice;
    std::string text;
    bool sentByUs = false;
    bool establishedContact = false;
    std::string rawType;
    Bytes rawBody;
    std::string e2eId;
    bool forwarded = false;
    std::string pendingId;
    std::int64_t sentAt = 0;
    std::string refId;
    bool refIncoming = false;
    bool pinned = false;

    std::string replyTo;
    // Stories.md: a text that answers a story names it here.
    std::string storyRef;
    // Messages.md: the message the sender's chat held last when this one was written.
    std::string after;
    std::string partOf;

    std::string callId;
    bool callIncoming = false;

    std::string keyboardJson;
    std::optional<std::int64_t> menuId;
    std::string menuItemsJson;
    std::string commandName;
    std::string commandArgs;
    std::string callbackData;

    std::string attachmentRef;
    std::string attachmentName;
    std::string attachmentMime;
    std::uint64_t attachmentSize = 0;
    std::int64_t attachmentDurationMs = 0;

    std::string avatarData;

    std::optional<GroupBlock> group;
    std::string author;
    bool contactable = false;
    bool fromHost = false;
    std::string groupReactionsJson;
    // A file announced as a torrent: its `file` body as it came.
    std::string fileOfferJson;
    std::optional<MemberListLetter> memberList;
    std::int64_t timerSeconds = kChatTimerOff;
    std::string seedJson;
    bool seedStopAll = false;
    bool seedEncrypted = false;
    std::optional<SeedFileState> seedState;
    bool seederServiceChanged = false;
};

using RelayFitter = std::function<std::size_t(const std::vector<RelayedPost>&)>;

// What a letter changes once it is stored, and how long it stays worth sending.
struct LetterTerms {
    std::int64_t notAfterMs = 0;
    bool tellsRouting = false;
    PresenceDay scheduleThrough = 0;
    EpochNumber epochsThrough = 0;
    std::string avatarDigest;
    std::string statusDigest;
    bool byUser = false;
};

// What a secondary device may not do: the work of the account's root.
class DeviceRoleRefusal : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

struct OwnDevice {
    std::string id;
    DeviceRole role = DeviceRole::eSecondary;
    std::int64_t issuedAt = 0;
    bool revoked = false;
    bool current = false;
    // The server holds no mail for it: it left, or asked for none for 30 days.
    bool registered = true;
    bool departed = false;
};

struct OwnListing {
    bool registered = true;
    Bytes departure;
};

class DevicesWatch {
public:
    std::optional<std::uint64_t> held() const;
    std::optional<std::uint64_t> told() const;
    void hold(std::uint64_t version);
    // A list this device cannot accept is not asked for again until the server names another.
    void refuse(std::uint64_t version);
    // Tells the owner when `version` is not the one held.
    void saw(std::uint64_t version);
    bool moved() const;
    void onMoved(std::function<void()> tell);

private:
    mutable std::mutex mutex_;
    std::optional<std::uint64_t> held_;
    std::optional<std::uint64_t> seen_;
    std::optional<std::uint64_t> refused_;
    std::function<void()> tell_;
};

class RevokedWatch {
public:
    void onRevoked(std::function<void()> tell);
    void revoked() const;

private:
    mutable std::mutex mutex_;
    std::function<void()> tell_;
};

struct ContactDevice {
    std::string id;
    bool revoked = false;
};

using RegistryLinkMaker = std::function<registry::RegistryLink()>;

// One thread, its owner, calls a Session; only the static functions may run on any thread.
class Session {
    // Only the factories make a Session: its threads and callbacks hold its address.
    class Made {
        explicit Made() = default;
        friend class Session;
    };

public:
    static std::unique_ptr<Session> create(const std::filesystem::path& accountFile,
        AccountKind kind, const std::string& passphrase = {}, const std::string& name = {});
    static std::unique_ptr<Session> create(const std::filesystem::path& accountFile,
        AccountKind kind, const ServerEndpoint& endpoint, const std::string& passphrase);
    static std::unique_ptr<Session> open(const std::filesystem::path& accountFile, const std::string& passphrase = {},
        std::shared_ptr<const FileSource> files = localFiles());
    static AccountKind storedKind(
        const std::filesystem::path& accountFile, const std::string& passphrase);

    void connectServer(const ServerEndpoint& endpoint);
    bool isConnected() const;
    const ServerEndpoint& endpoint() const;
    std::string activeFacadeAddress() const;
    std::string gatewayRefusal() const;
    std::vector<std::string> facadeAddresses() const;

    void servedBy(const std::string& serverFingerprint);
    void leaveServer();
    void announceServer();
    struct FormerServer {
        ServerEndpoint endpoint;
        bool armed = false;
        std::int64_t leftAt = 0;
    };
    std::vector<FormerServer> formerServersToRetire() const;
    struct ServerNotice {
        std::string deliveryId;
        Bytes payload;
        std::string kind;
    };
    ServerNotice serverNotice() const;
    static void retireFormerServer(Client& former, const ServerNotice& notice);
    void formerServerSettled(const ServerEndpoint& former);
    std::optional<ServerEndpoint> serverToFollow() const;
    bool followServer();

    // The account must be closed everywhere while its database is re-encrypted.
    static void changePassphrase(const std::filesystem::path& accountFile,
        const std::string& oldPassphrase, const std::string& newPassphrase);

    // The keys of epochs no longer served leave the database, its log and the outbox.
    void eraseEndedEpochKeys();

    struct PairingOffer {
        std::string uri;
        std::string code;
    };

    enum class PairingStage {
        ePublishing,
        eWaiting,
        eWrongCode,
        eSending,
        eDone,
        eRefused,
        eFailed,
    };

    struct PairingEvent {
        PairingStage stage = PairingStage::ePublishing;
        std::uint64_t done = 0;
        std::uint64_t total = 0;
        int wrongCodes = 0;
        std::string error;
        FailureCause cause = {};
    };

    using PairingEventFn = std::function<void(const PairingEvent&)>;

    // The new device becomes `role`; only a primary pairs, and only a primary device gets the root.
    PairingOffer startPairing(PairingEventFn onEvent, DeviceRole role = DeviceRole::ePrimary);
    void stopPairing();
    // What a pairing hands the device that gave the right code: its certificate as `role`.
    PairBundleFn pairingBundle(DeviceRole role, const SecretBytes& linkKey);

    // A primary bundle carries the root; a secondary one, a device made for it, good for one import.
    Bytes exportAccountBytes(const std::string& password, DeviceRole role = DeviceRole::ePrimary);
    // The account as it travels, unsealed: kept in memory only, sealed before it leaves.
    Bytes accountBundle(DeviceRole role);
    void exportAccount(const std::filesystem::path& outFile, const std::string& password,
        DeviceRole role = DeviceRole::ePrimary);
    static AccountKind bundleKind(const Bytes& bundle, const std::string& password);
    static AccountKind bundleKindOf(const Bytes& plain);
    static void importAccountBundle(const Bytes& plain, const std::filesystem::path& accountFile,
        const std::string& atRestPassphrase = {});
    static void importAccountBytes(const Bytes& bundle,
        const std::filesystem::path& accountFile, const std::string& password,
        const std::string& atRestPassphrase = {});
    static void importAccount(const std::filesystem::path& bundleFile,
        const std::filesystem::path& accountFile, const std::string& password,
        const std::string& atRestPassphrase = {});

    std::string fingerprint() const;
    const std::string& deviceId() const;
    DeviceRole role() const;
    bool isPrimary() const;
    // Active devices oldest first, then the revoked ones.
    std::vector<OwnDevice> ownDevices() const;
    // A card that revokes the device and new epoch keys; only the devices left get the keys.
    Task<> revokeDevice(std::string device);
    // Before the profile is removed: the server unregisters this device.
    Task<> leaveAccount();
    // The server unregisters another device and drops what it held for it; the device stays listed.
    Task<> clearDeviceQueue(std::string device);
    // After a restore from a backup: the account's other active devices, until the user answers.
    std::vector<OwnDevice> devicesToReview() const;
    // Revokes the chosen ones, none for keeping them all, and the question is settled.
    Task<> reviewDevices(std::vector<std::string> revoke);
    // Active devices oldest first, then the revoked ones; empty for an account not in the book.
    std::vector<ContactDevice> contactDevices(const std::string& peerFingerprint) const;
    AccountKind kind() const { return kind_; }
    const PresenceSeed& presenceSeed() const;
    // The epochs contacts seal to, from the current one on.
    std::vector<EpochPublic> ownEpochs() const;
    // UTC seconds; epochs are counted on it.
    void setEpochClock(UtcClock clock);
    // Seconds from now to the end of the last epoch this account holds a key for.
    std::int64_t ownEpochReserveSeconds() const;
    std::optional<ContactCard> publishedCard() const;
    bool ownEpochReserveLow() const;
    const std::string& displayName() const;
    void setDisplayName(const std::string& name);

    const Bytes& avatar() const;
    const std::string& avatarMime() const;
    void setAvatar(const Bytes& data, const std::string& mime);
    const std::string& status() const;
    void setStatus(const std::string& text);

    enum class StoryPhase { eReady, eNotFetched, eFetching, ePublishing, eFailed };
    enum class StoryRefusal { eNone, eNotBuilt, eTooLarge, eNoSeeder, eNoRoom, eRefused, eEvicted, eInterrupted };
    struct StoryItem {
        Story story;
        StoryPhase phase = StoryPhase::eReady;
        int percent = 0;
        StoryRefusal refusal = StoryRefusal::eNone;
    };
    std::string publishPhotoStory(const Bytes& picture, const std::string& name, const std::string& mime,
        const std::string& text, int lifeDays, const StoryAudience& audience);
    // A converted copy sits alone in a directory of its own; both go once the copy is read.
    enum class SourceCopy { eOriginal, eConverted };
    std::string publishVideoStory(const std::string& location, SourceCopy copy, const Bytes& poster,
        const std::string& text, int lifeDays, const StoryAudience& audience);
    void deleteStory(const std::string& id);
    void openStory(const std::string& author, const std::string& id);
    void reactToStory(const std::string& author, const std::string& id, const std::string& emoji);
    void fetchStory(const std::string& author, const std::string& id);
    // Whether a video story is fetched as it comes; otherwise only when asked.
    void setStoryFetching(bool asItComes);
    std::vector<StoryItem> stories() const;
    std::optional<StoryAudience> lastStoryAudience() const;
    bool canPublishStory() const;
    bool storySeederReady() const;
    void sweepStories();

    std::string contactDisplayName(const std::string& peerFingerprint) const;
    Bytes contactAvatar(const std::string& peerFingerprint) const;
    std::string contactStatus(const std::string& peerFingerprint) const;
    bool contactIsPending(const std::string& peerFingerprint) const;
    bool contactAcceptInFlight(const std::string& peerFingerprint) const;
    void renameContact(const std::string& peerFingerprint, const std::string& name);

    void syncChatPinToSelf(const std::string& peerFingerprint, bool pinned);
    void syncReadToSelf(const std::string& peerFingerprint, std::int64_t sentAtMs);
    void syncChatClearToSelf(const std::string& peerFingerprint);
    void syncAccountPrefsToSelf();

    void removeContact(const std::string& peerFingerprint);
    void removeContactEverywhere(const std::string& peerFingerprint);

    bool isSavedChat(const std::string& peerFingerprint) const;
    bool isGroupHost(const std::string& peerFingerprint) const;
    void clearSaved();

    bool isBlocked(const std::string& peerFingerprint) const;
    std::vector<std::string> blockedPeers() const;
    void setBlocked(const std::string& peerFingerprint, bool blocked);

    bool contactNotifications(const std::string& peerFingerprint) const;
    bool contactCalls(const std::string& peerFingerprint) const;
    bool contactStories(const std::string& peerFingerprint) const;
    AccountKind contactKind(const std::string& peerFingerprint) const;
    PresenceSchedule contactPresence(const std::string& peerFingerprint) const;
    void setContactNotifications(const std::string& peerFingerprint, bool on);
    void setContactCalls(const std::string& peerFingerprint, bool allowed);
    void setContactStories(const std::string& peerFingerprint, bool taken);

    bool acceptCalls() const { return acceptCalls_; }
    void setAcceptCalls(bool accept);

    bool sendReceipts() const { return sendReceipts_; }
    void setSendReceipts(bool on);

    bool showPresence() const { return showPresence_; }
    void setShowPresence(bool on);
    void startPresence(PresenceSink sink);
    void setPresenceFocused(bool focused);
    void setPresenceAway(bool away);
    void leavePresence();
    void setPresenceOrder(const std::vector<std::string>& chatOrder);
    void presenceWatch(std::vector<std::string> peerFingerprints);
    void presenceTyped(const std::string& peerFingerprint);
    void presenceStoppedTyping(const std::string& peerFingerprint);
    // UTC seconds; the days of presence schedules are counted on it.
    void setPresenceClock(UtcClock clock);

    Task<> registerAccount();

    Task<> registerSelfHosted(std::string servedDest);

    Task<> publishRouting();

    void sendVoice(const std::string& peerFingerprint, const Bytes& opus, std::int64_t durationMs,
        const std::string& e2eId = {},
        const DeliveryWatch& watch = {},
        const std::string& replyTo = {}, bool forwarded = false, const std::string& after = {});

    void putPicture(const std::string& e2eId, const Bytes& bytes);
    std::optional<Bytes> picture(const std::string& e2eId) const;
    void putVoice(const std::string& e2eId, const Bytes& bytes);
    std::optional<Bytes> voice(const std::string& e2eId) const;
    // A file small enough to have travelled inside its message; none for a transferred one.
    std::optional<Bytes> fileBytes(const std::string& e2eId) const;
    // For a host that keeps no transcript row of the message: nothing else takes its bytes away.
    void dropMedia(const std::string& e2eId);

    // A file of at most kMaxMediaBytes carried inside its message, with no transfer.
    void sendFileBytes(const std::string& peerFingerprint, const std::string& name,
        const Bytes& bytes, const std::string& e2eId = {}, const DeliveryWatch& watch = {},
        const std::string& replyTo = {}, bool forwarded = false, const std::string& after = {},
        const MediaExtras& extras = {});

    Task<> closeAccountOnServer();

    std::string ensureI2pDestination();
    // A master from outside the account gets address keys of its own.
    std::string loadI2pDestination(const Bytes& privateKeysDat);
    AddressKeys addressKeys();
    void issueAddressKeys();
    bool hasI2pDestination() const;
    std::string i2pAddress() const;
    std::string servedDestination() const;

    Task<> disableI2pDest();
    Task<I2pDestStatus> i2pDestStatus();

    struct ApprovalState {
        bool pending = false;
        bool held = false;
        bool refused = false;
        std::string message;
    };
    ApprovalState approvalState() const { return approval_; }
    void takeApproval(const I2pDestStatus& status);
    void refuseApproval(const std::string& reason);

    // The last overview the server gave, kept across runs; its usage follows every mail wait.
    void keepOverview(const AccountOverview& overview);
    void keepMailboxUsage(const MailboxUsage& usage);
    std::optional<AccountOverview> keptOverview() const;
    std::int64_t delegationDays() const;
    Task<> setDelegationDays(std::int64_t days);

    Task<bool> renewDelegationIfDue(std::int64_t now, std::int64_t leadSeconds);
    std::int64_t renewI2pTransient(int days);
    std::string i2pTransientBase64() const;

    using AddressDecisionFn
        = std::function<void(const std::string& servedHost, const std::string& ourHost)>;
    void onAddressDecision(AddressDecisionFn handler) { addressDecision_ = std::move(handler); }

    Task<> publishThisDeviceAddress();
    Task<> publishFreshAddress();

    std::string signLogin(const std::string& challenge) const;

    std::shared_ptr<LoginSigner> loginSigner() const;
    // Hands the bot hosts this device manages, [{host, name}], to the account's other primary devices.
    void syncServers(const nlohmann::json& servers);
    Bytes issueCatalogListing(const catalog::ListingParts& parts) const;
    Bytes catalogKeyId() const;

    void askDevicesForContacts();

    std::vector<WireEvent> connectionLog() const;
    std::vector<WireEvent> watchConnectionLog(WireLog::Listener listener);
    void unwatchConnectionLog();
    void clearConnectionLog();

    std::string inviteUri() const;
    std::string contactInviteUri(const std::string& peerFingerprint) const;
    bool hasOwnRouting() const;
    // True when contacts hold another routing than the one just published.
    Task<bool> refreshOwnCard();
    std::string accountLabel() const;

    void acceptContactRequest(const std::string& peerFingerprint);

    struct ContactFetchContext {
        std::string deviceSigningPem;
        Bytes deviceCert;
        ServerEndpoint endpoint;
        std::filesystem::path i2pDataDir;
        RegistryLinkMaker registry;
        std::shared_ptr<registry::HeadFloor> registryFloor;
        bazarish::i2p::Privacy privacy = bazarish::i2p::Privacy::eMax;
        std::string accountLabel;
        FetchTransport transport;
        std::shared_ptr<const KeptMail> keptMail;
        std::shared_ptr<DevicesWatch> devices;
        std::shared_ptr<RevokedWatch> revoked;
    };

    struct AliasErrandName {
        AliasQuery query;
        std::uint32_t ownerIndex = 0;
    };

    struct AliasErrandContext {
        std::string rootPem;
        RegistryLinkMaker registry;
        std::shared_ptr<registry::HeadFloor> registryFloor;
        bazarish::i2p::Privacy privacy = bazarish::i2p::Privacy::eMax;
        std::string accountLabel;
        std::vector<AliasErrandName> names;
        std::string descriptor;
        std::stop_token stop;
    };

    struct AliasSeen {
        std::string alias;
        bool ours = false;
        std::int64_t notAfter = 0;
        bool live = false;
    };

    struct AliasErrandResult {
        bool ok = false;
        std::string error;
        FailureCause cause = {};
        std::vector<AliasSeen> seen;
    };

    struct ContactCardRequest {
        bool byAlias = false;
        std::string uriOrAlias;
        std::string introText;
        std::string requestId;
    };

    struct PendingContactAdd {
        std::string opId;
        ContactCardRequest request;
    };
    std::vector<PendingContactAdd> pendingContactAdds() const;
    void notePendingContactAdd(const PendingContactAdd& pending);
    void forgetPendingContactAdd(const std::string& opId);
    enum class CardStep { eLookingUpAlias, eFetchingCard };
    struct ContactCardResolved {
        bool ok = false;
        bool aliasUnknown = false;
        std::string error;
        FailureCause cause = {};
        CardStep failedAt = CardStep::eFetchingCard;
        std::string fingerprint;
        ContactInfo info;
        std::string displayName;
        std::string introText;
        std::string requestId;
    };

    ContactFetchContext contactFetchContext() const;
    ContactFetchContext formerServerContext(const ServerEndpoint& former) const;
    static std::unique_ptr<Client> makeEventClient(const ContactFetchContext& context);
    // The items this device keeps or has taken are left out of the answer and do not end a held wait.
    static std::vector<PendingEntry> waitForMail(Client& waiter, Client::MailWait wait,
        const KeptMail& kept, DevicesWatch& devices, const TakenMail& taken = {});
    static std::vector<std::string> heldBack(const KeptMail& kept, const TakenMail& taken);

    static ContactCardResolved resolveContactCard(const ContactFetchContext& context,
        const ContactCardRequest& request, const std::function<void(CardStep)>& onStep);
    std::string commitContactAdd(const ContactCardResolved& resolved, const DeliveryWatch& watch);
    void sendContactRequest(const std::string& peerFingerprint, const std::string& requestId,
        const std::string& text, const DeliveryWatch& watch);
    bool contactAwaitsAnswer(const std::string& peerFingerprint) const;
    // A definite refusal takes back the recorded contact; an unreachable server leaves it.
    void settleContactRequest(
        const std::string& peerFingerprint, const DeliveryOutcome& outcome);
    void forgetUnansweredContact(const std::string& peerFingerprint);

    void setRegistryLinkMaker(RegistryLinkMaker maker);

    void sendMessage(const std::string& peerFingerprint, const std::string& text,
        const std::string& e2eId = {},
        const DeliveryWatch& watch = {}, const std::string& replyTo = {},
        bool forwarded = false, const std::string& after = {}, const std::string& story = {});

    // key, hex, encrypts the torrent of a file over the message limit; a smaller one goes inside its message.
    void sendFile(const std::string& peerFingerprint, const std::string& location,
        const std::string& e2eId = {},
        const DeliveryWatch& watch = {}, const std::string& replyTo = {},
        bool forwarded = false, const std::string& after = {}, const MediaExtras& extras = {},
        const std::string& key = {});

    void sendPicture(const std::string& peerFingerprint, const Bytes& bytes,
        const std::string& name, const std::string& mime, const std::string& e2eId = {},
        const DeliveryWatch& watch = {},
        const std::string& replyTo = {}, bool forwarded = false, const std::string& after = {},
        const MediaExtras& extras = {});

    void sendInteractive(const std::string& peerFingerprint, const std::string& text,
        const InlineKeyboard& keyboard, const std::string& e2eId = {},
        const DeliveryWatch& watch = {}, const std::string& after = {});

    void sendCommand(const std::string& peerFingerprint, const std::string& command,
        const std::string& args = {}, const std::string& e2eId = {},
        const DeliveryWatch& watch = {});

    void sendCallback(const std::string& peerFingerprint, const std::string& data,
        const std::string& refMessageId, const DeliveryWatch& watch);

    void sendMenu(
        const std::string& peerFingerprint, const BotMenu& menu, const DeliveryWatch& watch = {});

    void sendEdit(const std::string& peerFingerprint, const std::string& refMessageId,
        const std::string& text, const InlineKeyboard& keyboard = {},
        const DeliveryWatch& watch = {});

    void sendDelete(const std::string& peerFingerprint, const std::string& refMessageId,
        const DeliveryWatch& watch = {});

    void deleteOnOwnDevices(

        const std::string& peerFingerprint, const std::string& refMessageId, bool incoming);

    using GroupBlockSource = std::function<GroupBlock(const std::string& peerFingerprint)>;
    void setGroupBlockSource(GroupBlockSource source);

    void relayPosts(const std::string& peerFingerprint, const std::vector<RelayedPost>& posts,
        const DeliveryWatch& watch = {});
    RelayFitter relayFitter() const;
    void sendGroupState(const std::string& peerFingerprint, const DeliveryWatch& watch = {});
    void askGroupMembers(const std::string& hostFingerprint);

    struct AliasHolding {
        std::string alias;
        std::string word;
        std::int64_t notAfter = 0;
        bool bound = false;
        bool live = false;
        std::int64_t renewAfter = 0;
    };

    std::vector<AliasHolding> aliasNames() const { return aliasNames_; }

    struct AliasDeposit {
        std::string id;
        std::string address;
        std::uint64_t creditedMicroUsd = 0;
        std::uint64_t redeemedMicroUsd = 0;
        bool cellMade = false;
        std::uint64_t takeableUsd = 0;
        std::uint64_t cellFeeDueUsd = 0;
    };

    struct AliasGift {
        std::string id;
        std::uint64_t usd = 0;
        std::int64_t at = 0;
        std::int64_t until = 0;
    };

    struct AliasTaken {
        std::uint64_t usd = 0;
        std::uint64_t cellFeeUsd = 0;
    };

    struct AliasQuote {
        std::uint64_t microUsdPerXmr = 0;
        std::uint64_t seconds = 0;
    };

    using AliasHold = std::function<void(const std::function<void(Session&)>&)>;
    class AliasWork;
    AliasWork aliasWork();

    static std::uint64_t aliasPriceUsd(const std::string& nameWithWord);

    AliasErrandContext aliasErrandContext() const;
    static AliasErrandResult runAliasErrand(const AliasErrandContext& context);
    void applyAliasErrand(const AliasErrandResult& result);

    bool aliasUpdatePending() const;

    bool aliasServicingDue() const;
    // UTC second the aliases are next due for servicing; none while there is nothing to service.
    std::optional<std::int64_t> aliasServiceDueAt() const;


    struct RoutingFanout {
        std::vector<std::string> contacts;
        bool registry = false;

        bool empty() const { return contacts.empty() && !registry; }
    };

    using RoutingFanoutFn
        = std::function<void(const std::string& peerFingerprint, bool delivered)>;

    void setRoutingFanoutSink(RoutingFanoutFn sink) { routingFanoutSink_ = std::move(sink); }

    RoutingFanout routingFanout() const { return fanout_; }

    Task<> replaceOwnAddress();

    void announceNewRouting();

    void retryRoutingTo(const std::string& peerFingerprint);

    using UnsentFn = std::function<void(const std::string& peerFingerprint, const std::vector<std::string>& types)>;
    void setUnsentSink(UnsentFn sink) { unsentSink_ = std::move(sink); }
    void retryUnsent(const std::string& peerFingerprint);

    // What waits for the peer is reported withdrawn and is not delivered.
    void withdrawDeliveries(const std::string& peerFingerprint);

    // False when the outbox holds nothing to that peer carrying the message.
    bool watchDelivery(const std::string& peerFingerprint, const std::string& messageId,
        const DeliveryWatch& watch);

    void sendReceipt(const std::string& peerFingerprint, const std::string& refMessageId);

    void sendReaction(const std::string& peerFingerprint, const std::string& refMessageId,
        const std::string& emoji);
    void sendPin(const std::string& peerFingerprint, const std::string& refMessageId, bool incoming,
        bool pinned);

    void sendChatClear(const std::string& peerFingerprint);
    void sendChatTimer(const std::string& peerFingerprint, std::int64_t seconds);

    bool canWriteTo(const std::string& peerFingerprint) const;

    std::string deliveryIdFor(const std::string& e2eId, const std::string& mailbox) const;

    std::optional<SeederState> seederState(const std::string& peerFingerprint) const;
    void stopSeeding(const std::string& seederFingerprint, const std::string& infoHash);
    void deleteSeed(const std::string& seederFingerprint, const std::string& infoHash, const std::string& messageId);
    void sendSeederState(const std::string& peerFingerprint, const SeederState& state, const std::string& e2eId,
        const DeliveryWatch& watch);
    void onLocalEcho(std::function<void(const IncomingMessage&)> echo);

    // Asks peer to seed the torrent of infoHash; a group host passes it to the author.
    void askToSeed(const std::string& peerFingerprint, const std::string& infoHash);
    std::shared_ptr<bazarish::i2p::TorrentHost> openSeedHost(const Bytes& keys);

    void sendMedia(const std::string& peerFingerprint, const std::string& location, SourceCopy copy, const std::string& type,
        const SecretBytes& key, const std::string& e2eId, const DeliveryWatch& watch, const std::string& replyTo = {},
        bool forwarded = false, const std::string& after = {}, const Bytes& poster = {});
    void requestMedia(const std::string& peerFingerprint, const std::string& e2eId);

    // Fetches a file or folder announced as a torrent into dest, a path on this device.
    void requestFile(const std::string& peerFingerprint, const std::string& e2eId,
        const std::string& announcedSha256, const std::filesystem::path& dest);

    void cancelTransfer(const std::string& e2eId);
    // A file this account shared in a chat, seeded again for a while when it is still there.
    void seedAgain(const std::string& e2eId);
    void pauseDownload(const std::string& id);
    void resumeDownload(const std::string& id);
    void seedForever(const std::string& id, bool on);
    void verifyDownload(const std::string& id);
    std::vector<FolderFile> downloadFiles(const std::string& id);
    void removeDownload(const std::string& id, bool withData);
    void relocateDownload(const std::string& id, const std::filesystem::path& path);

    std::vector<TorrentItem> downloads();
    void addDownloadMagnet(const std::string& magnet, const std::filesystem::path& folder);
    void addDownloadTorrent(const Bytes& torrentFile, const std::filesystem::path& folder);
    // A plain torrent any client takes, or an encrypted one fetched only through Bazarish.
    void seedDownload(const std::string& location, bool encrypted);
    Bytes torrentFileOf(const std::string& id);
    void shareDownload(const std::string& peerFingerprint, const std::string& id,
        const std::string& e2eId, const DeliveryWatch& watch, bool forwarded = false);

    void setTransferHandler(TransferEventFn handler);

    // Set before the first file is sent.
    void setFileSource(std::shared_ptr<const FileSource> files);

    void forgetSentFilesFor(const std::string& peerFingerprint);
    // True when no copy of the message can reach the peer any more.
    bool withdrawUndelivered(const std::string& peerFingerprint, const std::string& messageId);
    // A text not yet on its way goes anew with the edited words, under the same id.
    bool rewriteUndelivered(const std::string& peerFingerprint, const std::string& messageId,
        const std::string& text, const InlineKeyboard& keyboard, const DeliveryWatch& watch);
    void unsend(const std::string& e2eId);

    void releaseI2pLinks();
    void stopRegistryWork();

    enum class CallState {
        eIdle,
        eOutgoing,
        eIncoming,
        eActive,
    };

    enum class CallStage {
        eNone,
        ePreparing,
        eDelivering,
        eDelivered,
        eRinging,
        eOpening,
    };

    enum class CallOutcome {
        eAnswered,
        eNoAnswer,
        eDeclined,
        eMissed,
        eCancelled,
        eBusy,
        eRefused,
    eRefusedHere,
    };

    struct CompletedCall {
        std::string peer;
        bool incoming = false;
        CallOutcome outcome = CallOutcome::eMissed;
        std::int64_t durationSec = 0;
        std::optional<IncomingMessage> record;
    };

    struct CallInfo {
        CallState state = CallState::eIdle;
        std::string callId;
        std::string peerFingerprint;
        bool muted = false;
        CallStage stage = CallStage::eNone;
        bool peerRinging = false;
        std::int64_t connectedAtMs = 0;
        float inputLevel = 0.0F;
        float outputLevel = 0.0F;
    };

    using AudioSourceFactory = std::function<std::unique_ptr<AudioSource>()>;
    using AudioSinkFactory = std::function<std::unique_ptr<AudioSink>()>;
    void setFetchTransport(FetchTransport transport);
    // The session's own mailbox link is always its own; the next send builds the courier.
    void setOutboundLinks(OutboundCourier::Links links, CourierTimings timings = {});
    // Destinations this same process serves: their delivery never leaves the host.
    struct LocalRoutes {
        std::function<bool(const std::string& toDest)> serves;
        std::function<std::shared_ptr<DeliveryStream>(const std::string& toDest)> open;
    };
    void setLocalRoutes(LocalRoutes routes);
    void setOutboundAddressing(OutboundAddressing addressing);
    void setDeliveryWorkers(std::size_t workers);
    void setDeviceSync(bool enabled);

    void setAudioBackend(AudioSourceFactory sourceFactory, AudioSinkFactory sinkFactory);

    void startAudioCall(const std::string& peerFingerprint);

    void acceptCall(const std::string& callId);

    // The watch hears whether the caller's server took the decline.
    void declineCall(const std::string& callId, const DeliveryWatch& watch);

    void endCall();

    void setCallMuted(bool muted);

    CallInfo currentCall() const;

    std::vector<CompletedCall> takeCallLog();
    void tickCalls();

    Task<std::vector<IncomingMessage>> readMailbox(bool autoAckSurfaced, std::size_t maxItems);
    std::vector<IncomingMessage> sync(bool autoAckSurfaced = true, std::size_t maxItems = 0);
    void begin(Task<> task, std::function<void(const std::exception_ptr& failure)> ended);
    template <class T>
    T await(Task<T> task)
    {
        startAwaited([&task]() { task.start(); });
        while (!task.done()) {
            waitForErrand();
        }
        return task.take();
    }
    void neverBlock() { neverBlocks_ = true; }
    static constexpr std::size_t kPendingItemsPerPass = 5;
    void setSwitchedOff(bool off);
    bool switchedOff() const { return switchedOff_; }
    bool registrationUnfinished() const { return isPrimary() && cardB64_.empty(); }
    bool listedByServer() const { return ownListing_.contains(deviceId()); }
    bool deviceRevoked() const { return deviceRevoked_; }
    void noteDeviceRevoked();
    void onDeviceRevoked(std::function<void()> tell);
    void requireSwitchedOn() const;
    void flushPendingEchoes();
    // How long until flushPendingEchoes has work; none while nothing waits.
    std::optional<std::chrono::milliseconds> untilNextDue() const;
    // Runs on a courier or transfer thread each time one leaves something for flushPendingEchoes.
    void onCourierNews(std::function<void()> tell);
    // Runs on the owner's thread each time this account's devices or epoch keys change.
    void onOwnDevicesChanged(std::function<void()> tell);
    std::size_t awaitingAcks() const { return awaitingAck_.size(); }
    bool keptMailReady() const;
    bool errandsUnderWay() const;

    Task<> ackPending(std::string pendingId);
    void releaseItem(const std::string& pendingId);
    void forgetPending(const std::string& pendingId);

    void onServerAnswered(std::function<void()> tell);
    // What waits since the link came back goes once this mail wait is answered.
    void openOutboxWhenAnswered(MailWaitGate& gate);

    using AckSink = std::function<void(const std::string& pendingId)>;
    void setAckSink(AckSink sink);
    // Told of each mailbox item released unread with no contact to note it for.
    void onUnreadableMail(std::function<void()> tell);

    struct MailboxItem {
        PendingEntry entry;
        Bytes blob;
    };
    // An item the server no longer holds is left out.
    static std::vector<MailboxItem> fetchMailbox(
        Client& client, const std::vector<PendingEntry>& batch);
    // Items in mailbox order; with none it still does the end-of-pass work.
    std::vector<IncomingMessage> takeIn(std::vector<MailboxItem> items, bool autoAckSurfaced);
    void noteMailboxRead(std::uint64_t network);

    bool hasContact(const std::string& peerFingerprint) const;
    std::vector<std::string> contactFingerprints() const;

    Session(Made, std::filesystem::path accountFile, std::unique_ptr<Client> client, Key deviceSealing,
        std::shared_ptr<EpochRing> ring, std::map<std::string, Contact> contacts);
    ~Session();
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;

private:

    bool adoptOwnCard(const Bytes& cardDer);
    void readOwnCard(const Bytes& cardDer);
    // True when contacts must be told.
    Task<bool> delegateRouting();
    Task<> redelegate();
    void ensureAddressKeys();
    void adoptAddressKeys(const SecretBytes& sealingPem);
    Bytes servingSealingDer() const;
    Task<> registerEveryPass();
    nlohmann::json cardLetter() const;
    void buildRoutingCarrier();
    void noteExchange(const std::string& peerFingerprint);
    void makeCardEpochs();
    ContactCard cardToPublish();
    nlohmann::json bootstrapBlock(const std::string& pass) const;
    std::int64_t currentCardIssuedAt() const;
    Task<DestinationInfo> servedOrOwnDestination();

    void sendSelf(nlohmann::json inner, std::vector<std::string> ids = {},
        const DeliveryWatch& watch = {});
    void saveToSelf(nlohmann::json message, const DeliveryWatch& watch = {});
    bool newerState(const std::string& slot, std::int64_t sentAt);
    void noteState(const std::string& slot, std::int64_t sentAt);
    void persistBlocked();
    void loadPasses();
    void persistPasses();
    std::string passHandleFor(const std::string& peerFingerprint) const;
    Bytes passIdFor(const std::string& peerFingerprint) const;
    std::string givePassTo(const std::string& peerFingerprint);
    void notePassesAdmitted(const std::set<std::string>& handles);
    void pushPasses();
    bool passesOwed() const;
    void revokePassFor(const std::string& peerFingerprint);

    void noteChosenName(const std::string& peerFingerprint, const std::string& name);
    std::string chosenName(const std::string& peerFingerprint) const;
    void forgetChosenName(const std::string& peerFingerprint);

    void recordRequestedContact(const std::string& peerFingerprint, const ContactInfo& info,
        const std::string& text, const std::string& displayName);


    nlohmann::json contactBookEntry(
        const std::string& peerFingerprint, const Contact& contact) const;
    void sendContactBookTo(const std::string& toDevice);
    void shareContactWithDevices(const std::string& peerFingerprint);
    void applyContactBook(const nlohmann::json& entries);

    const DeviceBook& bookFor(const std::string& peerFingerprint) const;
    void requirePrimary(const std::string& what) const;
    Task<> joinAsSecondary();
    void takeServerNotice(const nlohmann::json& body);
    void persistServerMoves() const;
    SecretBytes openItem(const Bytes& sealed) const;
    std::vector<std::string> siblingDevices() const;
    void persistOwnDevices() const;
    void noteRevokedSeen();
    void revokeDevices(const std::vector<std::string>& devices);
    void takeContactCert(const std::string& peerFingerprint, const Bytes& certDer);
    // Reads the `knows` of a letter the contact signed; answers a `contact.knows` that misses us.
    void noteKnows(const std::string& peerFingerprint, const nlohmann::json& body);
    void askToKnow(const std::string& peerFingerprint);
    void signForContact(nlohmann::json& inner, const std::string& peerFingerprint) const;
    // True when the card moved the contact to another destination.
    bool takeCardLetter(const std::string& peerFingerprint, const nlohmann::json& body);
    bool takeContactCard(const std::string& peerFingerprint, Contact& contact, const ContactCard& card,
        const Bytes& der);
    static std::optional<std::int64_t> revocationNumberOf(const Contact& contact);
    void withdrawSelfDeliveriesTo(const std::string& device);
    nlohmann::json bundleBase();
    void carryWallet(nlohmann::json& bundle) const;
    static void importCarriedWallet(AccountDb& db, const nlohmann::json& bundle, bool primary);

    void submitSignedToSelf(nlohmann::json inner, const std::string& kind,
        std::vector<std::string> ids = {}, const DeliveryWatch& watch = {},
        std::int64_t notAfterMs = 0);
    void submitSignedToDevices(const std::vector<std::string>& devices, nlohmann::json inner,
        const std::string& kind, std::vector<std::string> ids = {},
        const DeliveryWatch& watch = {}, std::int64_t notAfterMs = 0, bool withCert = false);

    void noteWire(bool outgoing, std::string what, std::string status, std::string detail) const;
    std::string wireName(const std::string& peerFingerprint) const;

    nlohmann::json relayedEnvelope(const RelayedPost& post) const;
    nlohmann::json envelope(const std::string& type, const std::string& id,
        nlohmann::json payload = nlohmann::json::object()) const;

    void sendContent(const std::string& peerFingerprint, nlohmann::json inner,
        const DeliveryWatch& watch = {}, bool establishOnFirstReply = false,
        const LetterTerms& terms = {}, std::vector<nlohmann::json> ownCopies = {});
    void sendContents(const std::string& peerFingerprint, std::vector<nlohmann::json> items,
        const DeliveryWatch& watch = {}, bool establishOnFirstReply = false,
        const LetterTerms& terms = {}, std::vector<nlohmann::json> ownCopies = {});

    void syncI2pMasterToSelf();
    Task<bool> adoptI2pMasterFromOwnMailbox(std::string wantedHost);
    bool adoptI2pMasterFrom(const MailboxItem& item, const std::string& wantedHost);
    Task<bool> reconcileI2pAddress();
    void askDevicesForI2pMaster(const std::string& servedHost);
    void replaceI2pMaster(
        const Bytes& privateKeysDat, const SecretBytes& sealingPem);

    void syncDelegationTermToSelf();

    void echoSentToSelf(const std::string& peerFingerprint, const nlohmann::json& inner);

    void maybeSendAvatarToContact(const std::string& peerFingerprint, bool removal = false);
    void maybeSendStatusToContact(const std::string& peerFingerprint, bool removal = false);
    bool sendsPresenceTo(const std::string& peerFingerprint) const;
    void sendPresenceSchedule(const std::string& peerFingerprint);
    bool scheduleQueued(const std::string& peerFingerprint) const;
    void offerPresenceSchedule(const std::string& peerFingerprint);
    void keepPresenceSchedules();
    void takePresenceSchedule(const std::string& peerFingerprint, const nlohmann::json& body);
    EpochNumber currentEpoch() const;
    std::vector<EpochPublic> cardEpochs() const;
    void persistRing();
    void forgetEndedKeys();
    bool createsEpochs() const;
    // A device the server unregistered after its silence is still listed, but nothing reaches it.
    std::vector<std::string> registeredSiblings() const;
    void ensureOwnEpochs();
    bool republishCardIfStale();
    EpochNumber publishedEpochsThrough() const;
    bool epochsWaitForCard(const std::string& peerFingerprint, EpochNumber publishedThrough) const;
    Task<> enrollHere();
    // False when the server serves no such account yet.
    Task<bool> joinServer();
    Task<> takeDeviceList();
    void takeDeviceList(const ServerDeviceList& list);
    void askDeviceList();
    void wantDeviceList();
    void keepEpochs();
    bool sendsEpochsTo(const std::string& peerFingerprint) const;
    bool epochsQueued(const std::string& peerFingerprint) const;
    void sendEpochsTo(const std::string& peerFingerprint);
    void takeOwnEpochs(const std::string& fromDevice, const nlohmann::json& body);
    void sendRingToDevices(const std::set<EpochNumber>& numbers, std::vector<std::string> devices);
    void dropUnmadeEpochs(Contact& contact) const;
    // What asks for a contact's card: maintenance waits a day after any try, the others only after one that came.
    enum class CardAsk { eMaintenance, eUser, eEvent };
    void refreshContactEpochs(const std::string& peerFingerprint, CardAsk ask);
    void cardDidNotCome(
        const std::string& peerFingerprint, const std::string& dest, const std::exception& error);
    void takeNewerLeaseSets();
    bool unknownDeviceOf(const std::string& peerFingerprint, const nlohmann::json& body) const;
    bool unknownOwnDevice(const nlohmann::json& body) const;
    void syncAvatarToSelf();
    void syncStatusToSelf();
    void syncContactNameToSelf(const std::string& peerFingerprint, const std::string& name);
    void storeOwnAvatar(const Bytes& data, const std::string& mime);
    void storeOwnStatus(const std::string& text);
    void storeContactStatus(const std::string& peerFingerprint, const std::string& text);
    void storeContactAvatar(
        const std::string& peerFingerprint, const Bytes& data, const std::string& mime);
    void persistSealedBlob(const std::string& filename, const Bytes& blob) const;

    std::shared_ptr<bazarish::i2p::Endpoint> openCallMediaSession();
    void startCall(const std::string& peerFingerprint);
    void requireAudioBackend() const;
    void startCallMedia();
    void clearCall();
    void announceCallTaken(const std::string& callId);
    void sendCallSignal(const std::string& peerFingerprint, const std::string& type,
        nlohmann::json extra, const DeliveryWatch& watch = {});
    void handleCallSignal(const std::string& type, const std::string& from,
        const nlohmann::json& body, IncomingMessage& message);
    void logCompletedCall(CallOutcome outcome);
    void recordCall(const std::string& peer, const std::string& callId, bool incoming,
        std::int64_t invitedAtMs, CallOutcome outcome, std::int64_t durationSec);

    struct LetterAddress {
        std::vector<EpochPublic> epochs;
        std::string dest;
        std::string servingSealingB64;
        std::string displayName;
        std::int64_t exchangedAt = 0;
    };
    struct OutboxEntry {
        std::string peer;
        bool own = false;
        std::string toDevice;
        std::string deliveryClass;
        std::string deliveryId;
        Bytes pass;
        Bytes plain;
        std::string kind;
        std::vector<std::string> ids;
        bool establishes = false;
        LetterTerms terms;
        std::int64_t silentSinceMs = 0;
        bool givenUp = false;
        std::vector<nlohmann::json> echoes;
        // A removed seeder's address, kept until what was sent to it is out.
        std::optional<LetterAddress> departed;
        // Not stored: a letter read back from the database may have left before the program ended.
        bool mayHaveLeft = false;
    };
    static LetterAddress letterAddressOf(const Contact& contact);
    void keepAddressOfDeparted(const std::string& peerFingerprint, const LetterAddress& address);
    static Bytes outboxEntryBytes(const OutboxEntry& entry);
    static OutboxEntry outboxEntryFrom(const Bytes& stored);
    std::uint64_t deliver(OutboxEntry entry, const DeliveryWatch& watch);
    Letter letterFor(std::uint64_t seq, const OutboxEntry& entry) const;
    DeliveryWatch loggedWatch(const OutboxEntry& entry, const DeliveryWatch& watch) const;
    void resumeDeliveries();
    void buildCourierLocked();
    void stopCourier();
    bool letterWaits() const;
    void loadOutbox();
    void eraseOutboxEntry(std::uint64_t seq);
    void applySettled(std::uint64_t seq, const DeliveryOutcome& outcome);
    void applyOutcome(const OutboxEntry& entry, const DeliveryOutcome& outcome);
    void settleDeliveries();
    std::optional<std::uint64_t> queuedLetter(const std::string& peerFingerprint,
        const std::function<bool(const OutboxEntry&)>& matches) const;
    bool bootstrapQueued(const std::string& peerFingerprint) const;
    void attachWatch(std::uint64_t seq, const DeliveryWatch& watch);
    void attachLocked(std::uint64_t seq, const DeliveryWatch& watch);
    std::string avatarDigest() const;
    std::string statusDigest() const;
    void tellCourier(const std::function<void(OutboundCourier&)>& tell);
    void persistContacts() const;
    void persistMeta() const;
    nlohmann::json contactsToJson() const;

    std::filesystem::path accountPath_;
    std::unique_ptr<AccountDb> db_;
    struct Outbound {
        // The courier's workers may wait on a leased address: stop those before joining them.
        ~Outbound()
        {
            if (leases) {
                leases->stop();
            }
            courier.reset();
        }

        std::mutex mutex;
        std::unique_ptr<OutboundLeases> leases;
        std::unique_ptr<OutboundCourier> courier;
        std::optional<OutboundCourier::Links> links;
        LocalRoutes local;
        CourierTimings timings;
        OutboundAddressing addressing = OutboundAddressing::eOnePerCorrespondent;
        std::size_t workers = kDeliveryWorkers;
    };
    std::shared_ptr<Outbound> outbound_ = std::make_shared<Outbound>();
    std::map<std::uint64_t, OutboxEntry> outbox_;
    std::uint64_t outboxNext_ = 0;
    // Attached when the courier is built: an account opens before it sends.
    std::map<std::uint64_t, std::vector<DeliveryWatch>> heldWatches_;
    bool deviceSync_ = true;
    GroupBlockSource groupBlockSource_;
    void putFile(const std::string& e2eId, const Bytes& bytes);
    void putPoster(const std::string& e2eId, const Bytes& bytes);
    void announceTransfer(const std::string& type, const std::string& peerFingerprint,
        const std::string& location, const std::string& e2eId, const DeliveryWatch& watch,
        const std::string& replyTo, bool forwarded, const std::string& after,
        const MediaExtras& extras, const SecretBytes& key);
    TorrentShelf::SourceFn sourceAt(const std::string& location) const;
    std::shared_ptr<std::istream> openSource(const std::string& location, SourceCopy copy) const;

    TorrentShelf& torrentShelf();
    void restoreTorrents();
    void loadOfferedFiles();
    void persistOfferedFiles() const;
    void loadSeeders();
    void persistSeeders() const;
    bool isActiveSeeder(const std::string& peerFingerprint) const;
    struct SeedHandOff {
        std::string seeder;
        std::string host;
        // None for a file the seeder holds already.
        std::optional<bazarish::i2p::Keys> keys;
    };
    struct SeedPlace {
        std::string host;
        std::string messageId;
    };
    // By seeder and infohash: a file goes to a seeder once, and every chat it is sent to names one address.
    std::map<std::string, std::map<std::string, SeedPlace>> seedPlaces_;
    void persistSeedPlaces() const;
    void forgetSeedPlaces(const std::string& seeder,
        const std::function<bool(const std::string& infoHash, const SeedPlace& place)>& matches);
    std::vector<SeedHandOff> seedHandOffs(const SharedFile& file, const std::string& chat) const;
    static TorrentTicket withSeeders(TorrentTicket ticket, const std::vector<SeedHandOff>& handOffs);
    void takeSeedCopy(IncomingMessage& message, const nlohmann::json& body);
    void handToSeeders(const SharedFile& file, const std::vector<SeedHandOff>& handOffs, const std::string& name,
        const std::string& mime);
    void takeSeederState(IncomingMessage& message, const nlohmann::json& body);

    std::unique_ptr<Client> client_;
    RegistryLinkMaker registryLinkMaker_;
    std::stop_source registryStop_;
    bool walletRestored_ = false;
    std::vector<std::string> aliasGone_;
    std::map<std::string, std::int64_t> aliasOffered_;

    std::vector<AliasHolding> aliasNames_;
    std::int64_t aliasCheckAfter_ = 0;
    struct CellReread {
        std::uint64_t notBefore = 0;
        std::int64_t dueAt = 0;
    };
    std::optional<CellReread> cellReread_;
    RoutingFanout fanout_;
    RoutingFanoutFn routingFanoutSink_;
    UnsentFn unsentSink_;
    void tellUnsent(const std::string& peerFingerprint) const;
    void submitAgain(std::uint64_t seq);

    nlohmann::json aliasNamesToJson() const;
    std::shared_ptr<registry::HeadFloor> registryFloor() const;
    void takeWalletNames(const registry::RegistryWallet& wallet);
    AliasQuery heldQuery(const std::string& alias) const;
    void tellDevicesOurAliases();
    void tellDevicesRereadCell(std::uint64_t writtenAt);
    void takeCellRereadNote(const nlohmann::json& body);
    void takeDevicesAliases(const nlohmann::json& body);
    std::string aliasDescriptorText() const;
    void scheduleNextAliasCheck(std::int64_t from);
    void queueRoutingFanout();
    void runRoutingFanout();
    void persistRoutingFanout() const;
    void dropFromRoutingFanout(const std::string& peerFingerprint);
    void tellRoutingTo(const std::string& peerFingerprint);
    void noteRegistryTold();
    bool switchedOff_ = false;
    bool deviceRevoked_ = false;
    bazarish::i2p::Router& i2pRouter() const;

    AudioSourceFactory audioSourceFactory_;
    AudioSinkFactory audioSinkFactory_;

    struct ActiveCall {
        CallState state = CallState::eIdle;
        std::string callId;
        std::string peerFingerprint;
        std::string peerMediaDest;
        SecretBytes mediaKey;
        bool initiator = false;
        bool muted = false;
        std::int64_t startedAtMs = 0;
        std::int64_t invitedAtMs = 0;
        std::int64_t answerByMs = 0;
        CallStage stage = CallStage::eNone;
        std::int64_t peerRingingAtMs = 0;
        std::uint64_t lastPacketsReceived = 0;
        std::int64_t lastPacketAtMs = 0;
        std::shared_ptr<bazarish::i2p::Endpoint> dgram;
        std::unique_ptr<I2pCallTransport> transport;
        std::unique_ptr<CallMedia> media;
    };
    ActiveCall call_;
    std::vector<CompletedCall> pendingCallLog_;
    std::shared_ptr<const FileSource> files_ = localFiles();
    // A file announced to this account as a torrent, kept until its sender takes it back or the contact goes.
    struct OfferedFile {
        std::string peer;
        TorrentTicket ticket;
        std::string name;
        std::string sha256;
        std::uint64_t size = 0;
        std::vector<FolderFile> files;
        // Sent by another device of this account: the account's own devices are asked to seed it.
        bool own = false;
    };
    std::map<std::string, OfferedFile> offeredFiles_;
    // A file offered here and never fetched passes on as the ticket it came with.
    std::optional<SharedFile> offeredShare(const std::string& e2eId) const;
    void forgetOffered(const std::string& e2eId, const std::string& peerFingerprint);
    std::map<std::string, SeederState> seeders_;
    std::function<void(const IncomingMessage&)> localEcho_;
    std::optional<StoryBook> storyBook_;
    struct PendingStory {
        Story story;
        std::string name;
        std::string mime;
        std::string infoHash;
        nlohmann::json body;
        // Each seeder asked, with the b32 it seeds the story from.
        std::map<std::string, std::string> askedSeeders;
        std::set<std::string> refusedBy;
        StoryRefusal refusal = StoryRefusal::eNone;
        int percent = 0;
    };
    std::map<std::string, PendingStory> pendingStories_;
    bool storyFetching_ = false;
    StoryBook& storyBook();
    void loadStories();
    void persistStories() const;
    std::vector<std::string> storyAudienceNow(const StoryAudience& audience) const;
    nlohmann::json storyEnvelope(const Story& story) const;
    nlohmann::json storyPayload(const Story& story) const;
    void sendStoryTo(const std::string& peerFingerprint, const Story& story);
    void sendActiveStoriesTo(const std::string& peerFingerprint);
    void syncStoryToSelf(const Story& story);
    void storyBuilt(const std::string& id, const SharedFile& file);
    void storySeeded(const std::string& id, const std::vector<std::string>& hosts);
    void takeStorySeederState(const std::string& seeder, const SeederState& state);
    void takeStory(IncomingMessage& message, const nlohmann::json& body);
    void takeOwnStory(const nlohmann::json& body);
    bool takeStoryReaction(const IncomingMessage& message);
    void keepStoryPoster(Story& story);
    void dropStoryMedia(const std::string& id);
    void dropStoriesOf(const std::string& author);
    void sendContactPrefs(const std::string& peerFingerprint, const Contact& contact);
    bool mediaIdTaken(const std::string& id);
    bool storyHeld(const std::string& id);
    void fetchStoryVideo(const Story& story);
    // Shared with the torrents' thread, which besides this only saves the torrents row and wakes the courier.
    struct TransferRegistry {
        std::mutex mutex;
        // Held while the handler runs, so replacing it waits out a call already under way.
        std::mutex calling;
        TransferEventFn onEvent;
        // Files read and seeded, their messages not yet sent.
        std::vector<std::pair<std::string, std::optional<SharedFile>>> shared;
        // Chats and the info hashes they are asked to seed, the asks not yet sent.
        std::vector<std::pair<std::string, std::string>> seedAsks;
    };
    // A file message waiting for its torrent to be made.
    struct PendingShare {
        std::string peer;
        std::string type;
        std::string name;
        std::string mime;
        DeliveryWatch watch;
        std::string replyTo;
        bool forwarded = false;
        std::string after;
        MediaExtras extras;
    };
    std::map<std::string, PendingShare> pendingShares_;
    void sendSharedFiles();
    void sendSeedAsks();
    static void emitTransferTo(TransferRegistry& registry, const TransferEvent& event);
    std::shared_ptr<TransferRegistry> transfers_ = std::make_shared<TransferRegistry>();
    // After transfers_: its thread reports there until it stops.
    std::unique_ptr<TorrentShelf> torrents_;
    struct PairingRegistry {
        std::mutex mutex;
        std::shared_ptr<std::atomic<bool>> cancel;
        std::weak_ptr<bazarish::i2p::Endpoint> endpoint;
        PairingEventFn onEvent;
        std::thread worker;
    };
    std::shared_ptr<PairingRegistry> pairing_ = std::make_shared<PairingRegistry>();
    std::shared_ptr<EpochRing> ring_;
    Key deviceSealing_;
    std::optional<Identity> root_;
    std::string install_;
    DeviceBook ownBook_;
    // When this device learned of each revocation in the account's list; display only.
    std::map<std::string, std::int64_t> revokedSeen_;
    // The sealing key of each of the account's devices, this one too.
    std::map<std::string, Bytes> ownSealing_;
    std::map<std::string, OwnListing> ownListing_;
    // The devices a restored backup named, offered for revocation until the user answers.
    DeviceBook reviewBook_;
    std::uint64_t devicesVersion_ = 0;
    std::shared_ptr<DevicesWatch> devicesWatch_ = std::make_shared<DevicesWatch>();
    std::shared_ptr<RevokedWatch> revokedWatch_ = std::make_shared<RevokedWatch>();
    UtcClock epochClock_ = systemUtcSeconds;
    std::map<std::string, std::int64_t> epochsDue_;
    // UTC second each missing epoch of ours is made at, unless another device's key comes first.
    std::map<EpochNumber, std::int64_t> epochsMakeAt_;
    std::optional<PresenceDay> epochsCheckedDay_;
    bool cardMayBeStale_ = false;
    std::optional<std::int64_t> cardRetryAt_;
    std::optional<std::uint64_t> mailboxReadOnNetwork_;
    bool cardMayGoOut() const;
    struct CardTries {
        std::optional<PresenceDay> came;
        std::optional<PresenceDay> tried;
        // Immediate re-asks after a download that broke off, since the last lease set seen.
        int brokenRetries = 0;
    };
    std::map<std::string, CardTries> cardTries_;
    std::string deliveryIdSeed_;
    std::deque<std::pair<std::string, std::string>> endedCalls_;
    std::set<std::string> awaitingAck_;
    struct ServerAnswered {
        std::mutex mutex;
        std::function<void()> tell;
    };
    // Shared: the courier's threads tell it when our server takes a letter.
    const std::shared_ptr<ServerAnswered> serverAnswered_ = std::make_shared<ServerAnswered>();
    AckSink ackSink_;
    // Taken in without an ack sink; acked together at the end of the pass.
    std::vector<std::string> owedAcks_;
    Task<> flushOwedAcks();
    std::map<std::string, std::set<LetterKey>> unrecordedLetters_;
    bool letterTaken(const LetterKey& letter) const;
    void recordLetters(const std::string& pendingId);

    enum class KeptCause { eEpochKey, eContactDevice, eAgreement };
    static std::string keptUntil(KeptCause cause);
    struct KeptItem {
        MailboxItem item;
        KeptCause cause = KeptCause::eEpochKey;
        // The epoch key id in hex, or the contact's fingerprint.
        std::string waitsOn;
    };
    std::map<std::string, KeptItem> kept_;
    const std::shared_ptr<KeptMail> keptMail_ = std::make_shared<KeptMail>();
    // An epoch key or the own device list arrived since kept items were last tried.
    bool ownKeysArrived_ = false;
    std::set<std::string> devicesArrivedFor_;
    std::function<void()> unreadableMail_;
    bool awaitsOwnEpochKey(const Bytes& kid) const;
    // False when the bound on kept items is reached.
    bool keepItem(const MailboxItem& item, KeptCause cause, const std::string& waitsOn);
    static constexpr std::ptrdiff_t kMaxKeptForAgreement = 8;
    bool mayKeepForAgreement() const;
    bool keptIsReady(const KeptItem& kept, bool ownKeys, const std::set<std::string>& devicesFor) const;
    bool appendReadyKept(std::vector<MailboxItem>& items);
    std::optional<PresenceDay> epochKeysAskedDay_;
    void askForMissingEpochKeys();
    void dropUnreadable(const std::string& pendingId, const std::string& why);
    Bytes deliverySecret_;
    std::shared_ptr<const FileVault> fileVault_;
    Bytes cardKey_;
    std::map<std::string, Contact> contacts_;
    std::set<std::string> blocked_;
    // The sentAt of the last applied state message per slot: an older one replayed is ignored.
    std::map<std::string, std::int64_t> stateClock_;
    std::vector<FormerServer> formerServers_;
    std::string servedServer_;
    std::optional<ServerEndpoint> serverToFollow_;
    BotMenuMarks botMenus_;
    struct PassBook {
        struct Owed {
            std::set<std::string> registers;
            std::set<std::string> revokes;
        };

        Owed owed() const;
        bool admits(const std::string& handle) const;
        void give(const std::string& handle);
        void revoke(const std::string& handle);
        void admitted(const std::set<std::string>& handles);
        void dropped(const std::set<std::string>& handles);

        mutable std::mutex mutex;
        Owed waiting;
    };
    const std::shared_ptr<PassBook> passBook_ = std::make_shared<PassBook>();
    struct ServerPause {
        std::atomic<std::int64_t> untilMs{0};
        void serverSpoke();
    };
    const std::shared_ptr<ServerPause> serverPause_ = std::make_shared<ServerPause>();
    struct ServerErrands {
        ServerErrands(std::shared_ptr<Client> own, std::function<void()> news)
            : client(std::move(own))
            , errands(std::move(news))
        {
        }
        const std::shared_ptr<Client> client;
        Errands errands;
    };
    enum class Line { eDuties, eMail };
    std::map<Line, std::unique_ptr<ServerErrands>> serverErrands_;
    ServerErrands& errandsOn(Line line);
    std::unique_ptr<Errands> contactErrands_;
    struct OnWay {
        int passes = 0;
        bool deviceList = false;
        bool address = false;
        bool card = false;
        std::map<std::string, bool> cards;
    };
    OnWay onWay_;
    bool deviceListWanted_ = false;
    std::set<std::string> listAskedFor_;
    struct OfferedMaster {
        Bytes master;
        SecretBytes sealingPem;
        std::int64_t sentAt = 0;
    };
    std::optional<OfferedMaster> offeredMaster_;
    template <class Work, class Done, class Failed>
    void askServer(Work work, Done done, Failed failed, Line line = Line::eDuties);
    bool serverMayBeAsked() const;
    std::optional<std::int64_t> serverDutyAtMs() const;
    void runServerDuties();
    void settleErrands();
    bool errandsToSettle() const;
    enum class Dropped { eTold, eSilently };
    void dropErrands(Dropped told);
    void confirmOfferedMaster();
    template <class Work>
    auto onServer(const Work& work, Line line = Line::eDuties);
    template <class Work>
    auto onServer(const Work&& work, Line line = Line::eDuties) = delete;
    enum class UnknownAccount { eRegister, eRefuse };
    Task<PublishResult> publishCard(DestinationInfo serving, UnknownAccount unknown);
    Task<> republishCard(Revocation before);
    Task<bool> sendDelegationAndCard();
    bool takeDelegationDays(std::int64_t days);
    Task<std::vector<MailboxItem>> readWholeMailbox();
    Task<> settleOwedAcks();
    struct Begun {
        Task<> task;
        std::function<void(const std::exception_ptr& failure)> ended;
    };
    std::list<Begun> tasks_;
    int stepping_ = 0;
    bool neverBlocks_ = false;
    struct Bell {
        std::mutex mutex;
        std::condition_variable changed;
        bool rung = false;
    };
    const std::shared_ptr<Bell> bell_ = std::make_shared<Bell>();
    std::function<void()> errandNews() const;
    void endTasks();
    void startAwaited(const std::function<void()>& start);
    void waitForErrand();
    static void logFailure(const char* what, const std::exception_ptr& failure);
    std::vector<std::string> contactsAskedBy_;
    std::string myDest_;
    std::string myServingKeyB64_;
    nlohmann::json routingCarrier_;
    std::int64_t delegationDays_ = kDefaultDelegationDays;
    FetchTransport fetchTransportOverride_;
    std::string name_;
    Bytes avatar_;
    std::string avatarMime_;
    std::string status_;
    std::string cardB64_;
    AccountKind kind_ = AccountKind::eUser;
    std::optional<PresenceSeed> presenceSeed_;
    std::optional<Key> addressSealing_;
    ApprovalState approval_;
    bool encrypted_ = false;
    bool acceptCalls_ = true;
    bool sendReceipts_ = true;
    bool showPresence_ = true;
    bool reviewDevices_ = false;
    std::unique_ptr<Presence> presence_;
    std::vector<std::string> presenceOrder_;
    UtcClock presenceClock_ = systemUtcSeconds;
    PresenceDay presenceToday() const;
    std::optional<PresenceDay> presenceCheckedDay_;
    // UTC second each one is due at, spread so a day's checks are not one burst.
    std::map<std::string, std::int64_t> presenceDue_;
    std::string passphrase_;
    struct CourierNews {
        std::mutex mutex;
        std::function<void()> tell;

        void operator()()
        {
            std::function<void()> told;
            {
                const std::lock_guard<std::mutex> lock(mutex);
                told = tell;
            }
            if (told) {
                told();
            }
        }
    };
    std::shared_ptr<CourierNews> courierNews_ = std::make_shared<CourierNews>();
    std::function<void()> ownDevicesChanged_;
    // Filled on the courier's threads, emptied on the owner's.
    struct SettledQueue {
        std::mutex mutex;
        std::vector<std::pair<std::uint64_t, DeliveryOutcome>> settled;
        std::vector<std::pair<std::uint64_t, std::int64_t>> silent;
    };
    std::shared_ptr<SettledQueue> settledQueue_ = std::make_shared<SettledQueue>();
    // Filled on the courier's threads, emptied on the owner's.
    struct NewerLeaseSets {
        std::mutex mutex;
        std::set<std::string> dests;
    };
    std::shared_ptr<NewerLeaseSets> newerLeaseSets_ = std::make_shared<NewerLeaseSets>();
    AddressDecisionFn addressDecision_;
    Bytes i2pMaster_;
    std::string i2pAddress_;
    Bytes i2pTransient_;

    void persistI2pBlob(const std::string& filename, const Bytes& blob) const;
    bool newerI2pMaster(const nlohmann::json& letter) const;
    std::int64_t i2pMasterAt() const;
    void noteI2pMasterAt(std::int64_t atMs);
};

// One work at a time per account: two wallets over one stored row lose each other's saves.
class Session::AliasWork {
public:
    explicit AliasWork(AliasHold hold);

    bool primary() const { return primary_; }

    bool aliasFinishOpen();
    bool rereadAliasCellIfDue();
    bool aliasRereadNow();
    bool settleOfferedAliases();
    bool pushAliasDescriptor();
    std::size_t refreshAliasTokens();
    bool writeAliasCellIfDue();

    AliasDeposit aliasOpenDeposit();
    AliasQuote aliasDepositQuote(const std::string& id);
    AliasDeposit aliasDepositState(const std::string& id);
    std::vector<AliasDeposit> aliasDeposits();
    void aliasRemoveDeposit(const std::string& id);
    std::uint64_t aliasRedeem(const std::string& id);
    std::uint64_t aliasBalanceUsd();
    std::uint64_t aliasExpiredUsd();
    bool aliasHasExpired();
    void aliasForgetExpired();
    bool aliasWalletReady();
    void aliasBuy(const std::string& nameWithWord, std::uint64_t years);
    void aliasRenew(const std::string& alias, std::uint64_t years);
    void setAliasBinding(const std::string& alias, bool on);
    std::string aliasReceivingCode(const std::string& alias);
    std::string aliasOffer(const std::string& alias, const std::string& receivingCode);
    void aliasAccept(const std::string& alias, const std::string& offerCode);
    std::string aliasGiveTokens(std::uint64_t usd);
    AliasTaken aliasTakeTokens(const std::string& code);
    std::uint64_t aliasMakeCell();
    std::vector<AliasGift> aliasGifts();
    std::string aliasGiftCode(const std::string& id);
    std::uint64_t aliasTakeBack(const std::string& id);

private:
    const SecretBytes& nameSeed() const;
    registry::RegistryLink link() const;
    registry::RegistryWallet& wallet();
    bool hasWallet() const;
    AliasQuery heldQuery(const std::string& alias) const;
    bool resumeOpenOps();
    bool rereadCell(std::uint64_t notBefore);
    void dropCellReread(std::uint64_t notBefore);
    void takeNames();
    void cellWrittenByHand();
    void tellAliases();

    AliasHold hold_;
    bool primary_ = false;
    std::optional<SecretBytes> nameSeed_;
    RegistryLinkMaker registry_;
    std::shared_ptr<registry::HeadFloor> floor_;
    bazarish::i2p::Privacy privacy_ = bazarish::i2p::Privacy::eMax;
    std::string accountLabel_;
    std::stop_token stop_;
    std::unique_ptr<registry::RegistryWallet> wallet_;
};

}  // namespace bazarish::client
