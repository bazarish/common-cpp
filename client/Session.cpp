// Bazarish project (c) 2026
#include "Session.hpp"
#include "SessionErrands.hpp"

#include "MediaKeys.hpp"
#include "MediaStore.hpp"
#include "MessageTypes.hpp"

#include "LoginSigner.hpp"

#include "AccountDb.hpp"
#include "AccountKey.hpp"
#include "KeyedDatabase.hpp"

#include "Authorship.hpp"
#include "DevicePairing.hpp"
#include "FederationFetch.hpp"
#include "I2pKeys.hpp"
#include "I2pRouter.hpp"
#include "MailWaitGate.hpp"

#include <bazarish/RegistryKeys.hpp>
#include <bazarish/Address.hpp>
#include <bazarish/Certificates.hpp>
#include <bazarish/Clock.hpp>
#include <bazarish/DeliveryEnvelope.hpp>
#include <bazarish/Descriptor.hpp>
#include <bazarish/Epochs.hpp>
#include <bazarish/Errors.hpp>
#include <bazarish/Hybrid.hpp>
#include <bazarish/I2pAddress.hpp>
#include <bazarish/I2pTorrentPool.hpp>
#include <bazarish/JsonRead.hpp>
#include <bazarish/KeyedSeal.hpp>
#include <bazarish/Limits.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/Padding.hpp>
#include <bazarish/Pass.hpp>
#include <bazarish/PathText.hpp>
#include <bazarish/PlainText.hpp>
#include <bazarish/PrivateFile.hpp>
#include <bazarish/Reactions.hpp>
#include <bazarish/Resolve.hpp>

#include <nlohmann/json.hpp>

#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <chrono>
#include <ctime>
#include <exception>
#include <iterator>
#include <limits>
#include <map>
#include <set>
#include <stdexcept>
#include <thread>
#include <utility>

namespace bazarish::client {

constexpr std::chrono::milliseconds kSlowStretch{200};

namespace {

constexpr std::string_view kServerKinds[] = {"bot", "gateway", "server"};

void checkServers(const nlohmann::json& servers)
{
    if (!servers.is_array()) {
        throw std::invalid_argument("own servers are a list");
    }
    for (const nlohmann::json& entry : servers) {
        validateB33I2pHost(entry.at("host").get<std::string>());
        static_cast<void>(entry.at("name").get<std::string>());
        const std::string kind = entry.at("kind").get<std::string>();
        if (std::find(std::begin(kServerKinds), std::end(kServerKinds), kind) == std::end(kServerKinds)) {
            throw std::invalid_argument("an own server of an unknown kind: " + kind);
        }
    }
}

constexpr std::string_view kHttpsPrefix = "https://";

nlohmann::json endpointJson(const ServerEndpoint& endpoint)
{
    nlohmann::json facades = nlohmann::json::array();
    for (const Facade& facade : endpoint.facades) {
        facades.push_back(facadeAddress(facade));
    }
    return {
        {"serverFingerprint", endpoint.serverFingerprint},
        {"facades", facades},
        {"reseeds", endpoint.reseeds},
    };
}

ServerEndpoint endpointOf(const nlohmann::json& json)
{
    ServerEndpoint endpoint;
    endpoint.serverFingerprint = json.at("serverFingerprint").get<std::string>();
    requireFingerprint(endpoint.serverFingerprint);
    for (const nlohmann::json& address : json.at("facades")) {
        endpoint.facades.push_back(parseFacadeAddress(address.get<std::string>()));
    }
    if (endpoint.facades.empty()) {
        throw std::invalid_argument("a server named without a facade");
    }
    endpoint.reseeds = json.at("reseeds").get<std::vector<std::string>>();
    for (const std::string& reseed : endpoint.reseeds) {
        if (!reseed.starts_with(kHttpsPrefix)) {
            throw std::invalid_argument("a reseed address that is not https");
        }
    }
    return endpoint;
}

constexpr std::size_t kPassPrefixChars = 12;

constexpr char kStateClockKey[] = "state-clock";
// A letter opens while its epoch key is kept; past that a replay cannot be read.
constexpr const char* kI2pMasterAtKey = "i2p-master-at";
const std::string kRoutingSlotPrefix = "routing:";
constexpr unsigned char kFirstPrintableByte = 0x20;
constexpr unsigned char kDeleteByte = 0x7f;
constexpr std::int64_t kLetterMemoryMs = (kEpochSeconds + kEpochKeptAfterEndSeconds) * kMillisPerSecond;
constexpr char kFormerServersRow[] = "former-servers";
constexpr char kServerToFollowRow[] = "server-to-follow";
constexpr char kServedServerRow[] = "served-server";
constexpr char kDeviceRevokedRow[] = "device-revoked";
constexpr char kRevokedSeenRow[] = "revoked-seen";
constexpr std::int64_t kRevokedShownDays = 30;

std::string offeredName(const std::string& offered)
{
    return offered.empty() ? offered : safeFileName(offered);
}

// ISO/IEC 15948 file signature; a JPEG opens with its start-of-image marker.
constexpr std::array<std::uint8_t, 8> kPngSignature{0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'};
constexpr std::array<std::uint8_t, 3> kJpegSignature{0xFF, 0xD8, 0xFF};

template <std::size_t N>
bool opensWith(const Bytes& data, const std::array<std::uint8_t, N>& signature)
{
    return data.size() >= N && std::equal(signature.begin(), signature.end(), data.begin());
}

bool isAvatarPicture(const Bytes& data, const std::string& mime)
{
    return (mime == "image/png" && opensWith(data, kPngSignature))
        || (mime == "image/jpeg" && opensWith(data, kJpegSignature));
}

bool isControlByte(const char c)
{
    const auto byte = static_cast<unsigned char>(c);
    return byte < kFirstPrintableByte || byte == kDeleteByte;
}

}  // namespace

namespace {

std::optional<Session::StoryRefusal> storyRefusalOf(const SeedPhase phase)
{
    switch (phase) {
    case SeedPhase::eTooLarge:
        return Session::StoryRefusal::eTooLarge;
    case SeedPhase::eNoRoom:
        return Session::StoryRefusal::eNoRoom;
    case SeedPhase::eRefused:
        return Session::StoryRefusal::eRefused;
    case SeedPhase::eEvicted:
        return Session::StoryRefusal::eEvicted;
    case SeedPhase::eConnecting:
    case SeedPhase::eFetching:
    case SeedPhase::eSeeding:
    case SeedPhase::ePaused:
        return std::nullopt;
    }
    throw std::logic_error("an unknown seed phase");
}

SecretBytes secretText(const nlohmann::json& value)
{
    const std::string& text = value.get_ref<const std::string&>();
    return SecretBytes(Bytes(text.begin(), text.end()));
}

SecretBytes wipedText(const nlohmann::json& document)
{
    std::string text = document.dump();
    SecretBytes out(Bytes(text.begin(), text.end()));
    OPENSSL_cleanse(text.data(), text.size());
    return out;
}

bool sharePresence(const AccountKind own, const AccountKind peer)
{
    return own == AccountKind::eUser && peer == AccountKind::eUser;
}

bool isBlank(const std::string& text)
{
    return text.find_first_not_of(" \t\r\n") == std::string::npos;
}

constexpr std::size_t kDeliveryIdBytes = 16;
constexpr std::size_t kContactBookChunkBytes = 128 * 1024;
constexpr std::size_t kRequestIdBytes = 8;



constexpr std::size_t kShortFingerprintChars = 8;
constexpr const char* kPendingAddsKey = "pending-contact-adds";
constexpr const char* kChosenNamesKey = "chosen-contact-names";

constexpr std::size_t kDeliveryIdSeedBytes = 32;

const std::string kOutboxEntryPrefix = "outbox:";
constexpr int kFirstServerErrorStatus = 500;

namespace fs = std::filesystem;

fs::path i2pDirFor(const fs::path& accountFile)
{
    return accountFile.parent_path().parent_path() / "i2p";
}

struct OwnMailboxClient {
    std::mutex mutex;
    std::unique_ptr<Client> client;
};

template <class Told>
void tellServerAnswered(Told& told)
{
    std::function<void()> tell;
    {
        const std::lock_guard<std::mutex> lock(told.mutex);
        tell = told.tell;
    }
    if (tell) {
        tell();
    }
}

// Errors.md: no answer or a 5xx is a server failing for now; a device it has dropped registers again.
bool ownServerMayTakeLater(const ApiError& error, const Letter& letter)
{
    return error.httpStatus == 0 || error.httpStatus >= kFirstServerErrorStatus
        || (error.code == ErrorCode::eClientUnregistered && letter.toDevice.empty());
}

// A client of its own: the courier's threads never touch the session's.
std::function<std::optional<DeliveryOutcome>(const Letter&)> ownMailboxLink(
    Session::ContactFetchContext context, std::shared_ptr<WireLog> log)
{
    const std::shared_ptr<OwnMailboxClient> held = std::make_shared<OwnMailboxClient>();
    return [context = std::move(context), log = std::move(log), held](
               const Letter& letter) -> std::optional<DeliveryOutcome> {
        const std::lock_guard<std::mutex> lock(held->mutex);
        if (!held->client) {
            held->client = Session::makeEventClient(context);
            held->client->shareWireLog(log);
        }
        DeliveryOutcome outcome;
        try {
            held->client->submitSelf(letter.deliveryId, letter.payload, letter.kind, letter.toDevice);
            outcome.stored = true;
        } catch (const ApiError& error) {
            if (ownServerMayTakeLater(error, letter)) {
                bazarish::log::warn("our server did not take a {}: {}", letter.kind, error.what());
                return std::nullopt;
            }
            outcome.errorCode
                = error.code.has_value() ? std::string(toString(*error.code)) : std::string();
            outcome.errorMessage = error.what();
        }
        return outcome;
    };
}

constexpr std::int64_t kMediaSilenceTimeoutMs = 20000;
constexpr std::size_t kEndedCallsRemembered = 32;

constexpr int kMessageFormatVersion = 1;
constexpr int kBundleFormatVersion = 2;

constexpr char kPresenceSeedRow[] = "presence-seed";
constexpr std::int64_t kPresenceScheduleSpreadSeconds = kSecondsPerHour;
constexpr char kAddressSealingRow[] = "address-sealing.pem";
constexpr char kEpochRingRow[] = "epochs";
constexpr std::int64_t kEpochsScheduleSpreadSeconds = kSecondsPerHour;
constexpr std::int64_t kEpochCreationSpreadSeconds = kSecondsPerHour;
constexpr char kRootRow[] = "root.pem";
constexpr char kDeviceSigningRow[] = "device-signing.pem";
constexpr char kDeviceSealingRow[] = "device-sealing.pem";
constexpr char kDeviceCertRow[] = "device-cert";
constexpr char kOwnDevicesRow[] = "own-devices";
constexpr char kOverviewRow[] = "overview";
constexpr std::size_t kInstallTokenBytes = 16;
constexpr char kBundleRootField[] = "root";
constexpr char kBundleDevicesField[] = "devices";
constexpr char kReviewDevicesRow[] = "review-devices";
constexpr char kOwnBookField[] = "book";
constexpr char kOwnSealingField[] = "sealing";
constexpr char kOwnVersionField[] = "version";
constexpr char kOwnListedField[] = "listed";
constexpr char kListedRegisteredField[] = "registered";
constexpr char kListedDepartureField[] = "departure";

nlohmann::json ownDevicesJson(const DeviceBook& book, const std::map<std::string, Bytes>& sealing,
    const std::uint64_t version, const std::map<std::string, OwnListing>& listing)
{
    nlohmann::json keys = nlohmann::json::object();
    for (const auto& [device, der] : sealing) {
        keys[device] = toBase64(der);
    }
    nlohmann::json listed = nlohmann::json::object();
    for (const auto& [device, entry] : listing) {
        listed[device] = {{kListedRegisteredField, entry.registered},
            {kListedDepartureField, toBase64(entry.departure)}};
    }
    return {{kOwnBookField, book.toJson()}, {kOwnSealingField, keys}, {kOwnVersionField, version},
        {kOwnListedField, listed}};
}

std::map<std::string, OwnListing> ownListingFromJson(const nlohmann::json& stored)
{
    std::map<std::string, OwnListing> listing;
    for (const auto& [device, entry] : stored.at(kOwnListedField).items()) {
        listing.emplace(device,
            OwnListing{entry.at(kListedRegisteredField).get<bool>(),
                fromBase64(entry.at(kListedDepartureField).get<std::string>())});
    }
    return listing;
}

std::map<std::string, Bytes> ownSealingFromJson(const nlohmann::json& stored, const DeviceBook& book)
{
    std::map<std::string, Bytes> sealing;
    for (const auto& [device, der] : stored.at(kOwnSealingField).items()) {
        const std::optional<DeviceCertificate> cert = book.active(device);
        Bytes key = fromBase64(der.get<std::string>());
        if (cert.has_value() && cert->sealsWith(key)) {
            sealing.emplace(device, std::move(key));
        }
    }
    return sealing;
}

void storeDevice(AccountDb& db, const DeviceKeys& keys, const Bytes& certDer)
{
    db.putText(kDeviceSigningRow, keys.signingPem());
    db.putText(kDeviceSealingRow, keys.sealingPem());
    db.put(kDeviceCertRow, certDer);
}

std::map<std::string, PresenceDeviceKeys> presenceDevices(const DeviceBook& book)
{
    std::map<std::string, PresenceDeviceKeys> devices;
    for (const DeviceCertificate& cert : book.activeDevices()) {
        devices.emplace(cert.device, PresenceDeviceKeys{cert.signingClassicalDer, cert.signingPqDer});
    }
    return devices;
}

std::vector<DeliveryWatch> splitWatch(const DeliveryWatch& watch, const std::size_t parts)
{
    if (parts == 0) {
        if (watch.onOutcome) {
            DeliveryOutcome nothingToDeliver;
            nothingToDeliver.stored = true;
            watch.onOutcome(nothingToDeliver);
        }
        return {};
    }
    struct Shared {
        std::mutex mutex;
        std::size_t left = 0;
        DeliveryOutcome outcome;
    };
    const std::shared_ptr<Shared> shared = std::make_shared<Shared>();
    shared->left = parts;
    shared->outcome.stored = true;
    std::vector<DeliveryWatch> watches;
    for (std::size_t i = 0; i < parts; ++i) {
        DeliveryWatch part;
        if (i == 0) {
            part.onPhase = watch.onPhase;
        }
        if (watch.onOutcome) {
            part.onOutcome = [shared, onOutcome = watch.onOutcome](const DeliveryOutcome& outcome) {
                DeliveryOutcome settled;
                {
                    const std::lock_guard<std::mutex> lock(shared->mutex);
                    if (!outcome.stored && shared->outcome.stored) {
                        shared->outcome = outcome;
                    }
                    if (--shared->left > 0) {
                        return;
                    }
                    settled = shared->outcome;
                }
                onOutcome(settled);
            };
        }
        watches.push_back(std::move(part));
    }
    return watches;
}

nlohmann::json readBundle(const Bytes& plain)
{
    const nlohmann::json bundle = parseJson(plain);
    const int version = bundle.at("v").get<int>();
    if (version > kBundleFormatVersion) {
        throw std::runtime_error("this backup was written by a newer version of Bazarish");
    }
    if (version < kBundleFormatVersion) {
        throw std::runtime_error("this backup was written by an older version of Bazarish");
    }
    return bundle;
}

struct Bootstrap {
    AccountKind kind = AccountKind::eUser;
    std::vector<EpochPublic> epochs;
    std::string dest;
    std::string servingSealingB64;
    Bytes cardKey;
    std::string pass;
};

Bootstrap bootstrapFrom(const nlohmann::json& stated)
{
    Bootstrap bootstrap{accountKindFromName(stated.at("kind").get<std::string>()), epochsFromJson(stated.at("epochs")),
        stated.at("dest").get<std::string>(), stated.at("servingKey").get<std::string>(),
        linkKeyFromText(stated.at("cardKey").get<std::string>()), stated.at("pass").get<std::string>()};
    validateB33I2pHost(bootstrap.dest);
    if (!hybrid::isSealingKey(Key::fromPublicDer(fromBase64(bootstrap.servingSealingB64)))) {
        throw std::runtime_error("a bootstrap names a serving key that does not seal");
    }
    if (fromBase64(bootstrap.pass).size() != kDeliveryPassSize) {
        throw std::runtime_error("a bootstrap carries something other than a delivery pass");
    }
    return bootstrap;
}

void applyBootstrap(Contact& contact, Bootstrap offered, const bool byPrimary, const std::int64_t utc)
{
    contact.kind = offered.kind;
    if (byPrimary) {
        contact.epochs
            = mergedEpochs(contact.epochs, admittedEpochs(offered.epochs, std::nullopt, utc), utc);
    }
    contact.dest = std::move(offered.dest);
    contact.servingSealingB64 = std::move(offered.servingSealingB64);
    contact.cardKey = std::move(offered.cardKey);
    if (offered.pass == contact.sendPass) {
        return;
    }
    contact.sendPass = std::move(offered.pass);
    bazarish::log::info(
        "delivery pass for {} accepted", bazarish::log::redact(contact.dest));
}

nlohmann::json keyboardToJson(const InlineKeyboard& keyboard)
{
    nlohmann::json rows = nlohmann::json::array();
    for (const std::vector<InlineButton>& row : keyboard) {
        nlohmann::json jsonRow = nlohmann::json::array();
        for (const InlineButton& button : row) {
            nlohmann::json jsonButton = {{"text", button.text}};
            if (!button.data.empty()) {
                jsonButton["data"] = button.data;
            } else if (!button.command.empty()) {
                jsonButton["command"] = button.command;
            }
            jsonRow.push_back(std::move(jsonButton));
        }
        rows.push_back(std::move(jsonRow));
    }
    return rows;
}

constexpr std::size_t kMaxKeyboardRows = 16;
constexpr std::size_t kMaxKeyboardRowButtons = 8;
constexpr std::size_t kMaxKeyboardTextBytes = 256;
constexpr std::size_t kMaxKeyboardActionBytes = 256;

bool keyboardWithinLimits(const nlohmann::json& rows)
{
    if (!rows.is_array() || rows.size() > kMaxKeyboardRows) {
        return false;
    }
    const auto shortString = [](const nlohmann::json& button, const char* field, const std::size_t limit) {
        const auto found = button.find(field);
        return found != button.end() && found->is_string()
            && found->get_ref<const std::string&>().size() <= limit;
    };
    const auto validButton = [&](const nlohmann::json& button) {
        if (!button.is_object() || !shortString(button, "text", kMaxKeyboardTextBytes)) {
            return false;
        }
        return button.contains("data") ? shortString(button, "data", kMaxKeyboardActionBytes)
                                       : shortString(button, "command", kMaxKeyboardActionBytes);
    };
    return std::all_of(rows.begin(), rows.end(), [&](const nlohmann::json& row) {
        return row.is_array() && row.size() <= kMaxKeyboardRowButtons
            && std::all_of(row.begin(), row.end(), validButton);
    });
}

bool speaksAsBot(const AccountKind kind)
{
    return kind == AccountKind::eBot || kind == AccountKind::eChat;
}

constexpr std::size_t kHashChunkBytes = 64 * 1024;
constexpr int kPublishWaitSeconds = 180;
constexpr char kTorrentsRow[] = "torrents";
constexpr char kOfferedFilesRow[] = "offered-files";
constexpr char kSeedersRow[] = "seeders";
constexpr char kSeedPlacesRow[] = "seed-places";
constexpr char kStoriesRow[] = "stories";

std::string guessMime(const fs::path& path)
{
    const std::string ext = utf8OfPath(path.extension());
    if (ext == ".jpg" || ext == ".jpeg") {
        return "image/jpeg";
    }
    if (ext == ".png") {
        return "image/png";
    }
    if (ext == ".gif") {
        return "image/gif";
    }
    if (ext == ".pdf") {
        return "application/pdf";
    }
    if (ext == ".txt") {
        return "text/plain";
    }
    if (ext == ".ogg" || ext == ".opus") {
        return "audio/ogg";
    }
    if (ext == ".mp3") {
        return "audio/mpeg";
    }
    return "application/octet-stream";
}


nlohmann::json imageBody(const std::string& name, const std::string& mime, const Bytes& bytes)
{
    return {
        {"name", name},
        {"mime", mime},
        {"size", bytes.size()},
        {"data", nlohmann::json::binary(bytes)},
    };
}

nlohmann::json fileBody(const std::string& name, const std::string& mime, const Bytes& bytes)
{
    return {
        {"name", name},
        {"size", bytes.size()},
        {"sha256", toHex(sha256(bytes))},
        {"mime", mime},
        {"data", nlohmann::json::binary(bytes)},
    };
}

nlohmann::json audioBody(const std::int64_t durationMs, const Bytes& opus)
{
    return {
        {"durationMs", durationMs},
        {"size", opus.size()},
        {"data", nlohmann::json::binary(opus)},
    };
}

const char* callMark(const Session::CallOutcome outcome)
{
    switch (outcome) {
    case Session::CallOutcome::eAnswered:
        return kCallMarkAnswered;
    case Session::CallOutcome::eDeclined:
    case Session::CallOutcome::eBusy:
    case Session::CallOutcome::eRefused:
    case Session::CallOutcome::eRefusedHere:
        return kCallMarkDeclined;
    case Session::CallOutcome::eNoAnswer:
    case Session::CallOutcome::eMissed:
    case Session::CallOutcome::eCancelled:
        return kCallMarkMissed;
    }
    throw std::logic_error("a call outcome without a mark");
}

bool isCallMark(const std::string& mark)
{
    return mark == kCallMarkAnswered || mark == kCallMarkDeclined || mark == kCallMarkMissed;
}

// Every device of an account names one call's record alike, so the copies of it collapse into one row.
std::string callRecordId(const std::string& callId)
{
    const std::string seed = std::string(kTypeCallRecord) + ":" + callId;
    return toHex(keyDigest(Bytes(seed.begin(), seed.end()))).substr(0, 2 * kMessageIdBytes);
}

// DeviceSync.md: a file goes with its bytes or its torrent; a video torrent stays on this device.
bool echoesToOwnDevices(const nlohmann::json& inner)
{
    static const std::set<std::string> kEchoed{
        "text", "image", "audio", "edit", "delete", "reaction", "pin", "chat.clear", "chat.timer"};
    const std::string type = inner.value("type", std::string());
    if (type == kTypeFile) {
        return true;
    }
    if (type == kTypeVideo) {
        return inner.at("file").contains("data");
    }
    return kEchoed.find(type) != kEchoed.end();
}

constexpr std::size_t kMessageCeiling = kMaxSealedBodyBytes;
// Immediate re-asks of a card whose download broke off; the next lease set seen allows as many again.
// Messages.md: an envelope's delivery id is derived from the ids of all its messages.
constexpr const char* kEnvelopeIdSeparator = ",";

// Messages.md: a sealed body is always a CBOR array of messages, oldest first.
LetterTerms userAct(LetterTerms terms = {})
{
    terms.byUser = true;
    return terms;
}

Bytes encodedBatch(const std::vector<nlohmann::json>& items)
{
    return padToLadder(nlohmann::json::to_cbor(nlohmann::json(items)), kMessageCeiling);
}

Bytes encodedBody(const nlohmann::json& inner)
{
    return encodedBatch({inner});
}

// DeviceSync.md: of two changes to one thing made on two devices the later stands on both.
std::optional<std::string> stateSlotOf(const nlohmann::json& body)
{
    static const std::set<std::string> kOfAccount{"device.delegation-term", "device.status", "device.avatar",
        "device.account-name", "device.account-prefs", kTypeDeviceAccountServer, kTypeDeviceServers};
    static const std::set<std::string> kOfPeer{
        "device.contact-name", "device.chat-pin", "device.contact-block", "device.contact-prefs"};
    const std::string type = body.value("type", std::string());
    if (kOfAccount.contains(type)) {
        return type;
    }
    if (kOfPeer.contains(type)) {
        return type + ":" + body.value("peer", std::string());
    }
    if (type == "device.contact-remove") {
        return "contact:" + body.value("peer", std::string());
    }
    if (type == "device.contact" && body.contains("contact")) {
        return "contact:" + body.at("contact").value("peer", std::string());
    }
    return std::nullopt;
}

nlohmann::json envelopeFrom(const std::string& from, const std::string& type,
    const std::string& id, nlohmann::json payload)
{
    nlohmann::json inner = {
        {"v", kMessageFormatVersion},
        {"type", type},
        {"id", id},
        {"from", from},
        {"sentAt", nowMillis()},
    };
    inner.update(std::move(payload));
    return inner;
}

std::vector<nlohmann::json> decodedBody(const Bytes& bytes)
{
    nlohmann::json items = parseCbor(unpadFromLadder(bytes));
    if (!items.is_array() || items.empty()) {
        throw std::runtime_error("a sealed body is not a list of messages");
    }
    std::vector<nlohmann::json> messages;
    for (nlohmann::json& item : items) {
        if (!item.is_object()) {
            throw std::runtime_error("a sealed body holds something other than a message");
        }
        messages.push_back(std::move(item));
    }
    return messages;
}

void putMediaExtras(nlohmann::json& inner, const MediaExtras& extras)
{
    if (!extras.text.empty()) {
        inner["text"] = extras.text;
    }
    if (!extras.partOf.empty()) {
        inner["partOf"] = extras.partOf;
    }
}

void addMediaExtras(nlohmann::json& inner, const std::size_t carriedBytes, const MediaExtras& extras)
{
    if (extras.poster.size() > kMaxPosterBytes) {
        throw std::invalid_argument("a poster is at most " + std::to_string(kMaxPosterBytes) + " bytes");
    }
    const std::size_t taken = carriedBytes + extras.poster.size();
    if (extras.text.size() > textRoomBeside(taken)) {
        throw std::invalid_argument("the text beside this attachment is at most "
            + std::to_string(textRoomBeside(taken)) + " bytes");
    }
    if (extras.partOf.size() > kMaxMessageIdBytes || extras.partOf == inner.value("id", std::string())) {
        throw std::invalid_argument("partOf names another message by its id, at most "
            + std::to_string(kMaxMessageIdBytes) + " bytes");
    }
    putMediaExtras(inner, extras);
}

void addReferences(nlohmann::json& inner, const std::string& replyTo, const bool forwarded,
    const std::string& after)
{
    if (replyTo.size() > kMaxMessageIdBytes || after.size() > kMaxMessageIdBytes) {
        throw std::invalid_argument(
            "a message names other messages by ids of at most " + std::to_string(kMaxMessageIdBytes)
            + " bytes");
    }
    if (!replyTo.empty()) {
        inner["replyTo"] = replyTo;
    }
    if (!after.empty()) {
        inner["after"] = after;
    }
    if (forwarded) {
        inner["forwarded"] = true;
    }
}

}  // namespace

std::optional<std::int64_t> callAnswerDeadline(
    const std::int64_t sentAtMs, const std::int64_t arrivedAtMs)
{
    if (arrivedAtMs - sentAtMs >= kCallAnswerWindowMs) {
        return std::nullopt;
    }
    // A callee's clock behind the caller's does not lengthen the ring.
    return std::min(sentAtMs, arrivedAtMs) + kCallAnswerWindowMs;
}

std::optional<std::string> storedDeviceId(const AccountDb& db)
{
    const std::optional<Bytes> certDer = db.get(kDeviceCertRow);
    if (!certDer.has_value()) {
        return std::nullopt;
    }
    return DeviceCertificate::verify(*certDer).device;
}

bool isChatTimerChoice(const std::int64_t seconds)
{
    return std::find(kChatTimerChoices.begin(), kChatTimerChoices.end(), seconds)
        != kChatTimerChoices.end();
}

nlohmann::json groupHistoryToJson(const GroupHistory& history)
{
    return {{"total", history.total}, {"done", history.done}};
}

nlohmann::json groupBlockToJson(const GroupBlock& block)
{
    nlohmann::json body{
        {"kind", block.kind == GroupKind::eChannel ? kGroupKindChannel : kGroupKindGroup},
        {"members", block.members},
        {"write", block.write},
        {"admin", block.admin},
        {"at", block.at},
        {"timer", block.timer},
    };
    if (block.history) {
        body["history"] = groupHistoryToJson(*block.history);
    }
    return body;
}

namespace {

constexpr const char* kMemberListOpNames[] = {"full", "added", "removed", "changed", "none"};

std::string checkedGroupName(const nlohmann::json& value)
{
    std::string name = value.get<std::string>();
    if (name.empty() || name.size() > kMaxGroupNameBytes) {
        throw std::runtime_error("a member list names a member by an empty or overlong name");
    }
    return name;
}

}  // namespace

nlohmann::json memberListToJson(const MemberListLetter& letter)
{
    nlohmann::json body{{"op", kMemberListOpNames[static_cast<std::size_t>(letter.op)]}};
    if (letter.op == MemberListOp::eNone) {
        return body;
    }
    body["names"] = letter.names;
    if (letter.op != MemberListOp::eRemoved) {
        body["contactableNames"] = letter.contactable;
    }
    body["total"] = letter.total;
    if (letter.op == MemberListOp::eFull) {
        body["part"] = letter.part;
        body["parts"] = letter.parts;
    }
    if (!letter.you.empty()) {
        body["you"] = letter.you;
    }
    return body;
}

MemberListLetter memberListFromJson(const nlohmann::json& body)
{
    MemberListLetter letter;
    const std::string op = body.at("op").get<std::string>();
    const auto named = std::find(std::begin(kMemberListOpNames), std::end(kMemberListOpNames), op);
    if (named == std::end(kMemberListOpNames)) {
        throw std::runtime_error("a member list letter names an unknown op");
    }
    letter.op = static_cast<MemberListOp>(named - std::begin(kMemberListOpNames));
    if (letter.op == MemberListOp::eNone) {
        return letter;
    }
    const nlohmann::json& names = body.at("names");
    if (!names.is_array() || names.size() > kMaxMemberNamesPerLetter) {
        throw std::runtime_error("a member list letter carries too many names");
    }
    for (const nlohmann::json& name : names) {
        letter.names.push_back(checkedGroupName(name));
    }
    if (letter.op != MemberListOp::eRemoved) {
        const nlohmann::json& open = body.at("contactableNames");
        if (!open.is_array()) {
            throw std::runtime_error("a member list letter names who is contactable in no list");
        }
        for (const nlohmann::json& name : open) {
            letter.contactable.push_back(checkedGroupName(name));
            if (std::find(letter.names.begin(), letter.names.end(), letter.contactable.back())
                == letter.names.end()) {
                throw std::runtime_error("a member list letter calls contactable a name it does not carry");
            }
        }
    }
    letter.total = body.at("total").get<std::int64_t>();
    if (letter.total < 0) {
        throw std::runtime_error("a member list letter counts fewer than no members");
    }
    if (letter.op == MemberListOp::eFull) {
        letter.part = body.at("part").get<std::int64_t>();
        letter.parts = body.at("parts").get<std::int64_t>();
        if (letter.part < 1 || letter.part > letter.parts) {
            throw std::runtime_error("a member list part is out of its range");
        }
    }
    if (body.contains("you")) {
        letter.you = checkedGroupName(body.at("you"));
        if (std::find(letter.names.begin(), letter.names.end(), letter.you) == letter.names.end()) {
            throw std::runtime_error("a member list letter marks a name it does not carry");
        }
    }
    return letter;
}

namespace {

nlohmann::json relayedEnvelopeFrom(const std::string& from, const RelayedPost& post)
{
    switch (post.kind) {
    case RelayKind::eMembers:
        return envelopeFrom(from, kTypeGroupMembers, post.id, memberListToJson(post.members));
    case RelayKind::eEdit:
        return envelopeFrom(from, "edit", post.id,
            {{"ref", post.ref}, {"text", post.text}, {"keyboard", keyboardToJson({})}});
    case RelayKind::eDelete:
        return envelopeFrom(from, "delete", post.id, {{"ref", post.ref}});
    case RelayKind::eReactions:
        return envelopeFrom(from, kTypeGroupReactions, post.id, {{"reactions", post.reactions}});
    case RelayKind::ePin:
        return envelopeFrom(from, kTypePin, post.id, {{"ref", post.ref}, {"pinned", post.pinned}});
    case RelayKind::ePost:
        break;
    }
    nlohmann::json inner;
    if (post.type == kTypeImage) {
        inner = envelopeFrom(from, kTypeImage, post.id,
            {{"image", imageBody(post.mediaName, post.mime, post.media)}});
        putMediaExtras(inner, MediaExtras{post.text, post.partOf, {}});
    } else if (post.type == kTypeAudio) {
        inner = envelopeFrom(
            from, kTypeAudio, post.id, {{"audio", audioBody(post.durationMs, post.media)}});
    } else if (post.type == kTypeFile || post.type == kTypeVideo) {
        inner = envelopeFrom(from, post.type, post.id,
            {{"file", post.fileOffer.is_null() ? fileBody(post.mediaName, post.mime, post.media) : post.fileOffer}});
        putMediaExtras(inner, MediaExtras{post.text, post.partOf, {}});
    } else if (post.type == "text") {
        inner = envelopeFrom(from, "text", post.id, {{"text", post.text}});
    } else {
        throw std::runtime_error("a group relays text, pictures, voice and files, not " + post.type);
    }
    inner["sentAt"] = post.sentAt;
    if (post.fromHost) {
        inner["fromHost"] = true;
    } else {
        inner["author"] = post.author;
        inner["contactable"] = post.contactable;
    }
    addReferences(inner, post.replyTo, false, post.after);
    return inner;
}

std::size_t relayFittingFor(const DeviceCredential& device, const std::vector<RelayedPost>& posts)
{
    const nlohmann::json widestBlock = groupBlockToJson(GroupBlock{GroupKind::eChannel,
        std::numeric_limits<std::int64_t>::max(), true, true,
        std::numeric_limits<std::int64_t>::max(), kChatTimerChoices.back(),
        GroupHistory{std::numeric_limits<std::int64_t>::max(), std::numeric_limits<std::int64_t>::max()}});
    std::vector<nlohmann::json> items;
    for (const RelayedPost& post : posts) {
        nlohmann::json inner = relayedEnvelopeFrom(device.account(), post);
        inner["group"] = widestBlock;
        signAuthorship(inner, device, /*withCert=*/true, device.account());
        items.push_back(std::move(inner));
        if (encodedBatch(items).size() > kMessageCeiling) {
            return items.size() - 1;
        }
    }
    return items.size();
}

}  // namespace

GroupBlock groupBlockFromJson(const nlohmann::json& body)
{
    GroupBlock block;
    const std::string kind = body.at("kind").get<std::string>();
    if (kind == kGroupKindChannel) {
        block.kind = GroupKind::eChannel;
    } else if (kind == kGroupKindGroup) {
        block.kind = GroupKind::eGroup;
    } else {
        throw std::runtime_error("a group block names an unknown kind: " + kind);
    }
    block.members = body.at("members").get<std::int64_t>();
    block.write = body.at("write").get<bool>();
    block.admin = body.at("admin").get<bool>();
    block.at = body.at("at").get<std::int64_t>();
    block.timer = body.at("timer").get<std::int64_t>();
    if (!isChatTimerChoice(block.timer)) {
        throw std::runtime_error("a group block names an auto-delete timer that is not a choice");
    }
    if (body.contains("history")) {
        const nlohmann::json& history = body.at("history");
        block.history = GroupHistory{
            history.at("total").get<std::int64_t>(), history.at("done").get<std::int64_t>()};
        if (block.history->done < 0 || block.history->total < 1 || block.history->done > block.history->total) {
            throw std::runtime_error("a group block counts its history out of bounds");
        }
    }
    return block;
}

std::string inlineKeyboardJson(const InlineKeyboard& keyboard)
{
    return keyboardToJson(keyboard).dump();
}

Session::Session(Made, fs::path accountFile, std::unique_ptr<Client> client, Key deviceSealing,
    std::shared_ptr<EpochRing> ring, std::map<std::string, Contact> contacts)
    : accountPath_(std::move(accountFile))
    , client_(std::move(client))
    , ring_(std::move(ring))
    , deviceSealing_(std::move(deviceSealing))
    , contacts_(std::move(contacts))
{
    client_->neverAsk();
    devicesWatch_->onMoved([news = courierNews_]() { (*news)(); });
}

bazarish::i2p::Router& Session::i2pRouter() const
{
    const fs::path dataDir = i2pDirFor(accountPath_);
    setReseedUrls(client_->endpoint().reseeds);
    return sharedI2pRouter(dataDir);
}

Session::~Session()
{
    if (pairing_) {
        stopPairing();
    }
    dropErrands(Dropped::eSilently);
}

std::unique_ptr<Session> Session::create(const fs::path& accountFile, const AccountKind kind,
    const std::string& passphrase, const std::string& name)
{
    auto db = std::make_unique<AccountDb>(accountFile, passphrase);

    Identity root = Identity::generate();
    db->putText(kRootRow, root.privatePem());
    const std::int64_t now = systemUtcSeconds();
    const DeviceKeys device = DeviceKeys::generate();
    const Bytes certDer
        = DeviceCertificate::issue(root, DevicePublic::of(device), DeviceRole::ePrimary, now);
    storeDevice(*db, device, certDer);
    DeviceBook book;
    book.take({certDer}, Revocation::of(kFirstRevocationNumber, {}));
    std::map<std::string, Bytes> sealing{{device.id(), device.sealing().publicDer()}};
    db->putText(kOwnDevicesRow, ownDevicesJson(book, sealing, 0, {}).dump());
    db->putText(kReviewDevicesRow, nlohmann::json::array().dump());

    const std::shared_ptr<EpochRing> ring = std::make_shared<EpochRing>();
    const EpochNumber current = epochAt(now);
    for (EpochNumber n = current; n < current + static_cast<EpochNumber>(kCardEpochs); ++n) {
        ring->add(n, kFirstRevocationNumber, device.id(), Key::generateSealing());
    }
    db->put(kEpochRingRow, ring->toText().bytes());

    std::optional<PresenceSeed> presenceSeed;
    if (kind == AccountKind::eUser) {
        presenceSeed = PresenceSeed::generate();
        db->put(kPresenceSeedRow, presenceSeed->bytes());
    }

    const bool encrypted = !passphrase.empty();
    const std::string fingerprint = root.fingerprint();
    const std::string install = toHex(randomBytes(kInstallTokenBytes));

    const ServerEndpoint endpoint;

    const std::string deliveryIdSeed = toHex(randomBytes(kDeliveryIdSeedBytes));
    const std::string deliverySecret = toHex(randomBytes(kDeliverySecretSize));
    const Bytes cardKey = newLinkKey();
    const nlohmann::json meta = {
        {"install", install},
        {"deliveryIdSeed", deliveryIdSeed},
        {"deliverySecret", deliverySecret},
        {"cardKey", linkKeyText(cardKey)},
        {"name", name},
        {"fingerprint", fingerprint},
        {"endpoint",
            {
                {"serverFingerprint", endpoint.serverFingerprint},
                {"facades", nlohmann::json::array()},
            }},
        {"encrypted", encrypted},
        {"kind", std::string(accountKindName(kind))},
    };
    db->putText("meta", meta.dump(2));

    auto client = std::make_unique<Client>(
        DeviceCredential(Identity::fromPrivatePem(device.signingPem()), certDer), endpoint,
        i2pDirFor(accountFile));
    std::unique_ptr<Session> session = std::make_unique<Session>(Made{}, accountFile,
        std::move(client), Key::fromPrivatePem(device.sealingPem()), ring,
        std::map<std::string, Contact>{});
    session->db_ = std::move(db);
    session->root_ = std::move(root);
    session->install_ = install;
    session->ownBook_ = std::move(book);
    session->ownSealing_ = std::move(sealing);
    session->encrypted_ = encrypted;
    session->passphrase_ = passphrase;
    session->name_ = name;
    session->deliveryIdSeed_ = deliveryIdSeed;
    session->deliverySecret_ = fromHex(deliverySecret);
    session->fileVault_
        = std::make_shared<const FileVault>(fileVaultDirOf(accountFile), SecretBytes(session->deliverySecret_));
    session->cardKey_ = cardKey;
    session->kind_ = kind;
    session->presenceSeed_ = std::move(presenceSeed);
    session->client_->setAccountLabel(session->accountLabel());
    return session;
}

std::unique_ptr<Session> Session::create(const fs::path& accountFile, const AccountKind kind,
    const ServerEndpoint& endpoint, const std::string& passphrase)
{
    std::unique_ptr<Session> session = create(accountFile, kind, passphrase);
    session->connectServer(endpoint);
    return session;
}

void Session::connectServer(const ServerEndpoint& endpoint)
{
    if (!endpoint.facades.empty()) {
        requireFingerprint(endpoint.serverFingerprint);
    }
    const std::size_t formers = formerServers_.size();
    std::erase_if(formerServers_, [&endpoint](const FormerServer& former) {
        return former.endpoint.serverFingerprint == endpoint.serverFingerprint;
    });
    if (formerServers_.size() != formers) {
        persistServerMoves();
    }
    if (endpoint != client_->endpoint()) {
        std::shared_ptr<WireLog> log = client_->wireLogHandle();
        client_ = std::make_unique<Client>(
            client_->credential().copy(), endpoint, i2pDirFor(accountPath_));
        client_->neverAsk();
        client_->shareWireLog(std::move(log));
        client_->setAccountLabel(accountLabel());
        client_->onDeviceRevoked([revoked = revokedWatch_]() { revoked->revoked(); });
        stopCourier();
        dropErrands(Dropped::eTold);
        serverPause_->serverSpoke();
    }
    client_->liftStandOff();
    persistMeta();
}

bool Session::isConnected() const
{
    return !client_->endpoint().facades.empty();
}

const ServerEndpoint& Session::endpoint() const
{
    return client_->endpoint();
}

std::string Session::activeFacadeAddress() const
{
    return client_->activeFacadeAddress();
}

std::string Session::gatewayRefusal() const
{
    return client_->gatewayRefusal();
}

std::vector<std::string> Session::facadeAddresses() const
{
    std::vector<std::string> addresses;
    for (const Facade& facade : client_->endpoint().facades) {
        addresses.push_back(facadeAddress(facade));
    }
    return addresses;
}

FormerServerRetry formerServerRetry(const std::chrono::milliseconds sinceLeft)
{
    if (sinceLeft >= kFormerServerSpan) {
        return {FormerServerPace::eLapsed, std::chrono::milliseconds(0)};
    }
    if (sinceLeft < kFormerServerEagerSpan) {
        return {FormerServerPace::eEager, std::chrono::milliseconds(0)};
    }
    if (sinceLeft >= kFormerServerSpan - kFormerServerLastDays) {
        return {FormerServerPace::eSpaced, kFormerServerLastDaysPause};
    }
    return {FormerServerPace::eSpaced, kFormerServerPause};
}

void Session::servedBy(const std::string& serverFingerprint)
{
    if (serverFingerprint != client_->endpoint().serverFingerprint || serverFingerprint == servedServer_) {
        return;
    }
    servedServer_ = serverFingerprint;
    db_->putDocument(kServedServerRow, {{"serverFingerprint", servedServer_}});
}

void Session::leaveServer()
{
    requirePrimary("move the account to another server");
    const ServerEndpoint& current = client_->endpoint();
    if (current.facades.empty()) {
        return;
    }
    if (current.serverFingerprint != servedServer_) {
        bazarish::log::info("the server being left never served this account: nothing to withdraw there");
        return;
    }
    std::erase_if(formerServers_, [&current](const FormerServer& former) {
        return former.endpoint.serverFingerprint == current.serverFingerprint;
    });
    formerServers_.push_back({current, false, nowMillis()});
    persistServerMoves();
}

void Session::announceServer()
{
    requirePrimary("tell the account's devices its server");
    sendSelf({
        {"type", kTypeDeviceAccountServer},
        {"server", endpointJson(client_->endpoint())},
    });
}

std::vector<Session::FormerServer> Session::formerServersToRetire() const
{
    std::vector<FormerServer> armed;
    for (const FormerServer& former : formerServers_) {
        if (former.armed) {
            armed.push_back(former);
        }
    }
    return armed;
}

Session::ServerNotice Session::serverNotice() const
{
    SecretJson wiped(envelope(kTypeDeviceAccountServer, newMessageId(),
        {
            {"type", kTypeDeviceAccountServer},
            {"server", endpointJson(client_->endpoint())},
        }));
    signAuthorship(wiped.value, client_->credential(), false, fingerprint());
    const SecretBytes plain(encodedBody(wiped.value));
    const std::optional<EpochPublic> epoch = epochFor(ownEpochs(), epochClock_());
    if (!epoch.has_value()) {
        throw std::runtime_error("no epoch key of this account to seal the server notice to");
    }
    ServerNotice notice;
    notice.deliveryId = toHex(randomBytes(kDeliveryIdBytes));
    notice.payload = sealToEpoch(plain.bytes(), *epoch);
    notice.kind = kTypeDeviceAccountServer;
    return notice;
}

Session::ContactFetchContext Session::formerServerContext(const ServerEndpoint& former) const
{
    ContactFetchContext context = contactFetchContext();
    context.endpoint = former;
    context.revoked.reset();
    return context;
}

void Session::retireFormerServer(Client& former, const ServerNotice& notice)
{
    former.sendI2pTransient(Bytes{}, 0, {});
    former.submitSelf(notice.deliveryId, notice.payload, notice.kind, std::string());
}

void Session::formerServerSettled(const ServerEndpoint& former)
{
    std::erase_if(formerServers_, [&former](const FormerServer& held) {
        return held.endpoint.serverFingerprint == former.serverFingerprint;
    });
    persistServerMoves();
}

std::optional<ServerEndpoint> Session::serverToFollow() const
{
    return serverToFollow_;
}

bool Session::followServer()
{
    if (!serverToFollow_.has_value()) {
        return false;
    }
    const ServerEndpoint next = *serverToFollow_;
    const bool moved = next.serverFingerprint != client_->endpoint().serverFingerprint;
    serverToFollow_.reset();
    connectServer(next);
    persistServerMoves();
    return moved;
}

void Session::takeServerNotice(const nlohmann::json& body)
{
    const ServerEndpoint next = endpointOf(body.at("server"));
    if (next == client_->endpoint()) {
        serverToFollow_.reset();
    } else {
        serverToFollow_ = next;
    }
    persistServerMoves();
}

void Session::persistServerMoves() const
{
    nlohmann::json formers = nlohmann::json::array();
    for (const FormerServer& former : formerServers_) {
        formers.push_back({{"server", endpointJson(former.endpoint)}, {"armed", former.armed},
            {"leftAt", former.leftAt}});
    }
    db_->putDocument(kFormerServersRow, formers);
    if (serverToFollow_.has_value()) {
        db_->putDocument(kServerToFollowRow, endpointJson(*serverToFollow_));
    } else {
        db_->erase(kServerToFollowRow);
    }
}

std::unique_ptr<Session> Session::open(
    const fs::path& accountFile, const std::string& passphrase, std::shared_ptr<const FileSource> files)
{
    auto db = std::make_unique<AccountDb>(accountFile, passphrase);
    const nlohmann::json meta = parseJson(db->text("meta"));
    ServerEndpoint endpoint;
    const nlohmann::json& endpointJson = meta.at("endpoint");
    endpoint.serverFingerprint = endpointJson.at("serverFingerprint").get<std::string>();
    try {
        for (const nlohmann::json& address : endpointJson.at("facades")) {
            endpoint.facades.push_back(parseFacadeAddress(address.get<std::string>()));
        }
    } catch (const std::exception& error) {
        endpoint.facades.clear();
        bazarish::log::warn(
            "the saved server address is not usable, the account opens without it: {}",
            error.what());
    }
    if (endpointJson.contains("reseeds")) {
        for (const nlohmann::json& url : endpointJson.at("reseeds")) {
            endpoint.reseeds.push_back(url.get<std::string>());
        }
    }

    const bool encrypted = !passphrase.empty();

    const std::optional<Bytes> certDer = db->get(kDeviceCertRow);
    if (!certDer.has_value()) {
        throw std::runtime_error("this account holds no key of this device and cannot be opened");
    }
    DeviceCredential credential(Identity::fromPrivatePem(db->text(kDeviceSigningRow)), *certDer);
    Key deviceSealing = Key::fromPrivatePem(db->text(kDeviceSealingRow));
    if (!credential.cert().sealsWith(deviceSealing.publicDer())) {
        throw std::runtime_error("this device's sealing key is not the one its certificate names");
    }
    std::optional<Identity> root;
    if (const std::string rootPem = db->text(kRootRow); !rootPem.empty()) {
        root.emplace(Identity::fromPrivatePem(rootPem));
        if (root->fingerprint() != credential.account()) {
            throw std::runtime_error("this account's root is not the one its devices name");
        }
    }
    if (root.has_value() != (credential.cert().role == DeviceRole::ePrimary)) {
        throw std::runtime_error("a primary device holds the account's root, a secondary does not");
    }
    const nlohmann::json ownDevices = parseJson(db->text(kOwnDevicesRow));
    DeviceBook ownBook = DeviceBook::fromJson(ownDevices.at(kOwnBookField));
    if (ownBook.root() != credential.account()) {
        throw std::runtime_error("this account's device list is not its own");
    }
    std::map<std::string, Bytes> ownSealing = ownSealingFromJson(ownDevices, ownBook);
    std::map<std::string, OwnListing> ownListing = ownListingFromJson(ownDevices);
    const std::uint64_t devicesVersion = ownDevices.at(kOwnVersionField).get<std::uint64_t>();
    const std::shared_ptr<EpochRing> ring = std::make_shared<EpochRing>();
    ring->addAll(SecretBytes(db->get(kEpochRingRow).value()));

    const AccountKind ownKind = accountKindFromName(meta.at("kind").get<std::string>());
    std::map<std::string, Contact> contacts;
    if (db->has("contacts")) {
        const nlohmann::json stored = parseJson(db->text("contacts"));
        for (const auto& [fingerprint, entry] : stored.items()) {
            Contact contact;
            contact.kind = accountKindFromName(entry.at("kind").get<std::string>());
            if (sharePresence(ownKind, contact.kind)) {
                contact.presence = presenceScheduleFromJson(entry.at("presence"));
                contact.presenceSentThrough = entry.at("presenceSentThrough").get<PresenceDay>();
            }
            contact.epochs = epochsFromJson(entry.at("epochs"));
            contact.epochsSentThrough = entry.at("epochsSentThrough").get<EpochNumber>();
            contact.dest = entry.at("dest").get<std::string>();
            contact.servingSealingB64 = entry.at("servingSealingB64").get<std::string>();
            if (const std::string cardKey = entry.at("cardKey").get<std::string>();
                !cardKey.empty()) {
                contact.cardKey = linkKeyFromText(cardKey);
            }
            contact.devices = DeviceBook::fromJson(entry.at("devices"));
            contact.card = fromBase64(entry.at("card").get<std::string>());
            contact.knowsMe = entry.at("knowsMe").get<bool>();
            contact.sendPass = entry.at("sendPass").get<std::string>();
            contact.issuedToThem = entry.at("issuedToThem").get<bool>();
            contact.exchangedAt = entry.at("exchangedAt").get<std::int64_t>();
            contact.displayName = entry.at("displayName").get<std::string>();
            contact.avatarMime = entry.at("avatarMime").get<std::string>();
            contact.avatarSentToPeer = entry.at("avatarSentToPeer").get<bool>();
            contact.status = entry.at("status").get<std::string>();
            contact.statusSentToPeer = entry.at("statusSentToPeer").get<bool>();
            contact.notifications = entry.at("notifications").get<bool>();
            contact.allowCalls = entry.at("allowCalls").get<bool>();
            contact.stories = entry.value("stories", true);
            contacts.emplace(fingerprint, std::move(contact));
        }
    }

    std::set<std::string> blocked;
    if (db->has("blocked")) {
        for (const nlohmann::json& entry : parseJson(db->text("blocked"))) {
            blocked.insert(entry.get<std::string>());
        }
    }

    std::map<std::string, std::int64_t> stateClock;
    if (db->has(kStateClockKey)) {
        stateClock = parseJson(db->text(kStateClockKey)).get<std::map<std::string, std::int64_t>>();
    }

    BotMenuMarks botMenus;
    if (db->has("bot-menus")) {
        botMenus = BotMenuMarks::fromJson(parseJson(db->text("bot-menus")));
    }

    Session::RoutingFanout fanout;
    if (db->has("routing-fanout")) {
        const nlohmann::json queued = parseJson(db->text("routing-fanout"));
        fanout.contacts = queued.value("contacts", std::vector<std::string>());
        fanout.registry = queued.value("registry", false);
    }

    auto client
        = std::make_unique<Client>(std::move(credential), endpoint, i2pDirFor(accountFile));
    std::unique_ptr<Session> session = std::make_unique<Session>(Made{}, accountFile,
        std::move(client), std::move(deviceSealing), ring, std::move(contacts));
    session->db_ = std::move(db);
    session->root_ = std::move(root);
    session->install_ = meta.at("install").get<std::string>();
    session->ownBook_ = std::move(ownBook);
    session->ownSealing_ = std::move(ownSealing);
    session->ownListing_ = std::move(ownListing);
    session->devicesVersion_ = devicesVersion;
    session->devicesWatch_->hold(devicesVersion);
    session->blocked_ = std::move(blocked);
    session->botMenus_ = std::move(botMenus);
    session->stateClock_ = std::move(stateClock);
    session->fanout_ = std::move(fanout);
    session->loadPasses();
    session->acceptCalls_ = meta.value("acceptCalls", true);
    session->sendReceipts_ = meta.value("sendReceipts", true);
    session->showPresence_ = meta.value("showPresence", true);
    session->reviewDevices_ = meta.value("reviewDevices", false);
    for (const nlohmann::json& cert : parseJson(session->db_->text(kReviewDevicesRow))) {
        session->reviewBook_.take({fromBase64(cert.get<std::string>())});
    }
    session->contactsAskedBy_
        = meta.value("contactsAskedBy", std::vector<std::string>());
    session->cardB64_ = meta.value("card", std::string{});
    for (const nlohmann::json& held : meta.value("aliasNames", nlohmann::json::array())) {
        session->aliasNames_.push_back(Session::AliasHolding{held.at("alias").get<std::string>(),
            held.value("word", std::string()), held.at("notAfter").get<std::int64_t>(), held.at("bound").get<bool>(),
            held.value("live", false), held.value("renewAfter", std::int64_t{0})});
    }
    session->aliasGone_ = meta.value("aliasGone", std::vector<std::string>());
    session->aliasOffered_ = meta.value("aliasOffered", std::map<std::string, std::int64_t>());
    session->aliasCheckAfter_ = meta.value("aliasCheckAfter", std::int64_t{0});
    if (meta.contains("cellReread")) {
        const nlohmann::json& reread = meta.at("cellReread");
        session->cellReread_ = Session::CellReread{
            reread.at("notBefore").get<std::uint64_t>(), reread.at("dueAt").get<std::int64_t>()};
    }
    session->delegationDays_ = meta.value("delegationDays", kDefaultDelegationDays);
    session->deliveryIdSeed_ = meta.at("deliveryIdSeed").get<std::string>();
    session->deliverySecret_ = fromHex(meta.at("deliverySecret").get<std::string>());
    session->fileVault_
        = std::make_shared<const FileVault>(fileVaultDirOf(accountFile), SecretBytes(session->deliverySecret_));
    session->cardKey_ = linkKeyFromText(meta.at("cardKey").get<std::string>());
    session->kind_ = ownKind;
    if (session->kind_ == AccountKind::eUser) {
        std::optional<Bytes> seed = session->db_->get(kPresenceSeedRow);
        if (!seed.has_value()) {
            throw std::runtime_error("this account has no presence seed and cannot be opened");
        }
        session->presenceSeed_.emplace(std::move(*seed));
    }
    if (!session->cardB64_.empty()) {
        session->readOwnCard(fromBase64(session->cardB64_));
    }
    session->encrypted_ = encrypted;
    session->passphrase_ = passphrase;
    session->name_ = meta.value("name", std::string{});
    if (isBlank(session->name_)) {
        session->name_ = utf8OfPath(accountFile.stem());
        session->persistMeta();
    }
    session->client_->setAccountLabel(session->accountLabel());
    session->loadOfferedFiles();
    session->loadSeeders();
    session->loadStories();
    session->files_ = std::move(files);
    session->restoreTorrents();
    session->loadOutbox();
    session->deviceRevoked_ = session->db_->has(kDeviceRevokedRow);
    session->switchedOff_ = session->deviceRevoked_;
    session->revokedSeen_ = session->db_->document(kRevokedSeenRow)
                                .get<std::map<std::string, std::int64_t>>();
    session->noteRevokedSeen();

    const auto loadBlob = [&session](const std::string& name) -> Bytes {
        return session->db_->get(name).value_or(Bytes{});
    };
    session->i2pMaster_ = loadBlob("i2p-master");
    if (!session->i2pMaster_.empty()) {
        session->i2pAddress_ = i2pRoutingHost(session->i2pMaster_);
    }
    if (const std::string sealingPem = session->db_->text(kAddressSealingRow);
        !sealingPem.empty()) {
        session->addressSealing_ = Key::fromPrivatePem(sealingPem);
    }
    session->i2pTransient_ = loadBlob("i2p-transient");

    session->avatarMime_ = meta.value("avatarMime", std::string{});
    session->status_ = meta.value("status", std::string{});
    if (!session->avatarMime_.empty()) {
        session->avatar_ = loadBlob("avatar.self");
        if (session->avatar_.empty()) {
            session->avatarMime_.clear();
        }
    }
    for (auto& [contactFp, contact] : session->contacts_) {
        if (!contact.avatarMime.empty()) {
            contact.avatar = loadBlob("avatar-" + contactFp);
            if (contact.avatar.empty()) {
                contact.avatarMime.clear();
            }
        }
    }

    const nlohmann::json formers = session->db_->document(kFormerServersRow);
    if (formers.is_array()) {
        for (const nlohmann::json& former : formers) {
            session->formerServers_.push_back({endpointOf(former.at("server")),
                former.at("armed").get<bool>(), former.at("leftAt").get<std::int64_t>()});
        }
    }
    if (session->db_->has(kServedServerRow)) {
        session->servedServer_
            = session->db_->document(kServedServerRow).at("serverFingerprint").get<std::string>();
    }
    if (session->db_->has(kServerToFollowRow)) {
        session->serverToFollow_ = endpointOf(session->db_->document(kServerToFollowRow));
    }
    session->buildRoutingCarrier();
    session->eraseEndedEpochKeys();
    return session;
}

std::string Session::fingerprint() const
{
    return client_->credential().account();
}

const std::string& Session::deviceId() const
{
    return client_->deviceId();
}

DeviceRole Session::role() const
{
    return client_->credential().cert().role;
}

bool Session::isPrimary() const
{
    return role() == DeviceRole::ePrimary;
}

void Session::requirePrimary(const std::string& what) const
{
    if (!isPrimary()) {
        throw DeviceRoleRefusal("only a primary device can " + what);
    }
}

std::vector<OwnDevice> Session::ownDevices() const
{
    std::vector<OwnDevice> devices;
    for (const DeviceCertificate& cert : ownBook_.activeDevices()) {
        OwnDevice device{cert.device, cert.role, cert.issuedAt, false, cert.device == deviceId()};
        if (const auto listed = ownListing_.find(cert.device); listed != ownListing_.end()) {
            device.registered = listed->second.registered;
            device.departed = !listed->second.departure.empty();
        }
        devices.push_back(device);
    }
    const std::int64_t hiddenBefore = epochClock_() - kRevokedShownDays * kSecondsPerDay;
    for (const std::string& revoked : ownBook_.revocation().revoked) {
        const auto seen = revokedSeen_.find(revoked);
        if (seen != revokedSeen_.end() && seen->second <= hiddenBefore) {
            continue;
        }
        devices.push_back(
            OwnDevice{revoked, DeviceRole::eSecondary, 0, true, revoked == deviceId(), false, false});
    }
    return devices;
}

std::vector<ContactDevice> Session::contactDevices(const std::string& peerFingerprint) const
{
    std::vector<ContactDevice> devices;
    const DeviceBook& book = bookFor(peerFingerprint);
    for (const DeviceCertificate& cert : book.activeDevices()) {
        devices.push_back(ContactDevice{cert.device, false});
    }
    for (const std::string& revoked : book.revocation().revoked) {
        devices.push_back(ContactDevice{revoked, true});
    }
    return devices;
}

const DeviceBook& Session::bookFor(const std::string& peerFingerprint) const
{
    static const DeviceBook kUnknown;
    if (peerFingerprint == fingerprint()) {
        return ownBook_;
    }
    const auto found = contacts_.find(peerFingerprint);
    return found == contacts_.end() ? kUnknown : found->second.devices;
}

SecretBytes Session::openItem(const Bytes& sealed) const
{
    const Bytes kid = hybrid::sealedKid(sealed);
    if (!namesDevice(kid)) {
        return ring_->open(sealed);
    }
    if (kid != deviceKid(deviceId())) {
        throw std::runtime_error("an item sealed to another device of this account");
    }
    return hybrid::unseal(sealed, deviceSealing_);
}

std::vector<std::string> Session::siblingDevices() const
{
    std::vector<std::string> siblings;
    for (const DeviceCertificate& cert : ownBook_.activeDevices()) {
        if (cert.device != deviceId() && ownSealing_.contains(cert.device)) {
            siblings.push_back(cert.device);
        }
    }
    return siblings;
}

void Session::persistOwnDevices() const
{
    db_->putText(
        kOwnDevicesRow, ownDevicesJson(ownBook_, ownSealing_, devicesVersion_, ownListing_).dump());
    if (ownDevicesChanged_) {
        ownDevicesChanged_();
    }
}

void Session::noteRevokedSeen()
{
    const std::int64_t now = epochClock_();
    bool learned = false;
    for (const std::string& device : ownBook_.revocation().revoked) {
        learned = revokedSeen_.try_emplace(device, now).second || learned;
    }
    if (learned) {
        db_->putDocument(kRevokedSeenRow, nlohmann::json(revokedSeen_));
    }
}

const std::string& Session::displayName() const
{
    return name_;
}

void Session::setDisplayName(const std::string& name)
{
    if (isBlank(name)) {
        throw std::invalid_argument("an account needs a name");
    }
    if (std::any_of(name.begin(), name.end(), isControlByte)) {
        throw std::invalid_argument("an account name holds no control characters");
    }
    if (name.size() > kMaxAccountNameBytes) {
        throw std::invalid_argument("an account name may be at most "
            + std::to_string(kMaxAccountNameBytes) + " bytes");
    }
    if (name == name_) {
        return;
    }
    name_ = name;
    client_->setAccountLabel(accountLabel());
    persistMeta();
    try {
        sendSelf({
            {"type", "device.account-name"},
            {"name", name},
        });
    } catch (const std::exception& error) {
        bazarish::log::warn("account-name self-sync failed: {}", error.what());
    }
}

const Bytes& Session::avatar() const
{
    return avatar_;
}

const std::string& Session::avatarMime() const
{
    return avatarMime_;
}

const std::string& Session::status() const
{
    return status_;
}

std::string Session::contactStatus(const std::string& peerFingerprint) const
{
    const auto found = contacts_.find(peerFingerprint);
    return found == contacts_.end() ? std::string() : found->second.status;
}

std::string Session::contactDisplayName(const std::string& peerFingerprint) const
{
    const auto found = contacts_.find(peerFingerprint);
    return found == contacts_.end() ? std::string() : found->second.displayName;
}

Bytes Session::contactAvatar(const std::string& peerFingerprint) const
{
    const auto found = contacts_.find(peerFingerprint);
    return found == contacts_.end() ? Bytes() : found->second.avatar;
}

bool Session::contactIsPending(const std::string& peerFingerprint) const
{
    const auto found = contacts_.find(peerFingerprint);
    return found != contacts_.end() && !found->second.issuedToThem;
}

bool Session::contactAcceptInFlight(const std::string& peerFingerprint) const
{
    return bootstrapQueued(peerFingerprint);
}

AccountKind Session::contactKind(const std::string& peerFingerprint) const
{
    const auto found = contacts_.find(peerFingerprint);
    if (found == contacts_.end()) {
        throw std::runtime_error("no such contact: " + peerFingerprint);
    }
    return found->second.kind;
}

PresenceSchedule Session::contactPresence(const std::string& peerFingerprint) const
{
    const auto found = contacts_.find(peerFingerprint);
    return found == contacts_.end() ? PresenceSchedule{} : found->second.presence;
}

std::vector<EpochPublic> Session::ownEpochs() const
{
    return ring_->inUse(currentEpoch());
}

void Session::setEpochClock(UtcClock clock)
{
    epochClock_ = std::move(clock);
    stopCourier();
}

std::int64_t Session::ownEpochReserveSeconds() const
{
    const std::optional<EpochNumber> last = ring_->last();
    return last.has_value() ? std::max<std::int64_t>(0, epochEnd(*last) - epochClock_()) : 0;
}

bool Session::ownEpochReserveLow() const
{
    return ownEpochReserveSeconds() < kLowEpochReserveDays * kSecondsPerDay;
}

bool Session::createsEpochs() const
{
    return isPrimary();
}

std::vector<std::string> Session::registeredSiblings() const
{
    std::vector<std::string> siblings = siblingDevices();
    std::erase_if(siblings, [this](const std::string& device) {
        const auto listed = ownListing_.find(device);
        return listed != ownListing_.end() && !listed->second.registered;
    });
    return siblings;
}

EpochNumber Session::currentEpoch() const
{
    return epochAt(epochClock_());
}

std::vector<EpochPublic> Session::cardEpochs() const
{
    const EpochNumber current = currentEpoch();
    std::vector<EpochPublic> epochs;
    for (const EpochPublic& epoch : ring_->inUse(current)) {
        if (epoch.n < current + static_cast<EpochNumber>(kCardEpochs)) {
            epochs.push_back(epoch);
        }
    }
    return epochs;
}

void Session::persistRing()
{
    const bool erased = ring_->eraseEnded(epochClock_());
    db_->put(kEpochRingRow, ring_->toText().bytes());
    if (erased) {
        forgetEndedKeys();
    }
    if (ownDevicesChanged_) {
        ownDevicesChanged_();
    }
}

void Session::eraseEndedEpochKeys()
{
    if (ring_->eraseEnded(epochClock_())) {
        db_->put(kEpochRingRow, ring_->toText().bytes());
        forgetEndedKeys();
    }
}

void Session::forgetEndedKeys()
{
    settleDeliveries();
    std::vector<std::uint64_t> withdrawn;
    std::vector<std::string> devices;
    for (const auto& [seq, entry] : outbox_) {
        if (entry.own && entry.kind == kTypeDeviceEpochs) {
            withdrawn.push_back(seq);
            devices.push_back(entry.toDevice);
        }
    }
    for (const std::uint64_t seq : withdrawn) {
        tellCourier([seq](OutboundCourier& courier) { courier.forget(seq); });
        heldWatches_.erase(seq);
        eraseOutboxEntry(seq);
    }
    db_->dropOverwritten();
    if (!devices.empty()) {
        sendRingToDevices({}, devices);
    }
}

const PresenceSeed& Session::presenceSeed() const
{
    if (!presenceSeed_.has_value()) {
        throw std::logic_error("only a user account has a presence seed");
    }
    return *presenceSeed_;
}

void Session::makeCardEpochs()
{
    if (!createsEpochs() || cardEpochs().size() == kCardEpochs) {
        return;
    }
    const EpochNumber current = currentEpoch();
    std::set<EpochNumber> made;
    for (EpochNumber n = current; n < current + static_cast<EpochNumber>(kCardEpochs); ++n) {
        if (!ring_->holds(n)) {
            ring_->add(n, ownBook_.revocation().number, deviceId(), Key::generateSealing());
            epochsMakeAt_.erase(n);
            made.insert(n);
        }
    }
    persistRing();
    bazarish::log::info("made the keys of epochs {} to {} at once: no card is published without them",
        *made.begin(), *made.rbegin());
    epochsCheckedDay_.reset();
    sendRingToDevices(made, registeredSiblings());
}

ContactCard Session::cardToPublish()
{
    makeCardEpochs();
    ContactCard card;
    card.kind = kind_;
    card.epochs = cardEpochs();
    card.revocation = ownBook_.revocation();
    return card;
}

nlohmann::json Session::bootstrapBlock(const std::string& pass) const
{
    const std::vector<EpochPublic> epochs = cardEpochs();
    if (epochs.empty()) {
        throw std::runtime_error("this device holds no current epoch key to give a contact");
    }
    return {
        {"kind", std::string(accountKindName(kind_))},
        {"epochs", epochsJson(epochs)},
        {"dest", myDest_},
        {"servingKey", myServingKeyB64_},
        {"cardKey", linkKeyText(cardKey_)},
        {"pass", pass},
    };
}

AccountKind Session::storedKind(const fs::path& accountFile, const std::string& passphrase)
{
    const AccountDb db(accountFile, passphrase);
    return accountKindFromName(parseJson(db.text("meta")).at("kind").get<std::string>());
}

bool Session::hasContact(const std::string& peerFingerprint) const
{
    return contacts_.find(peerFingerprint) != contacts_.end();
}

std::vector<std::string> Session::contactFingerprints() const
{
    std::vector<std::string> fingerprints;
    fingerprints.reserve(contacts_.size());
    for (const auto& [fingerprint, contact] : contacts_) {
        (void)contact;
        fingerprints.push_back(fingerprint);
    }
    return fingerprints;
}

void Session::persistMeta() const
{
    const ServerEndpoint& endpoint = client_->endpoint();
    nlohmann::json facades = nlohmann::json::array();
    for (const Facade& facade : endpoint.facades) {
        facades.push_back(facadeAddress(facade));
    }
    nlohmann::json reseeds = nlohmann::json::array();
    for (const std::string& reseed : endpoint.reseeds) {
        reseeds.push_back(reseed);
    }
    nlohmann::json meta = {
        {"install", install_},
        {"name", name_},
        {"fingerprint", fingerprint()},
        {"endpoint",
            {
                {"serverFingerprint", endpoint.serverFingerprint},
                {"facades", facades},
                {"reseeds", reseeds},
            }},
        {"card", cardB64_},
        {"deliveryIdSeed", deliveryIdSeed_},
        {"deliverySecret", toHex(deliverySecret_)},
        {"cardKey", linkKeyText(cardKey_)},
        {"delegationDays", delegationDays_},
        {"encrypted", encrypted_},
        {"avatarMime", avatarMime_},
        {"status", status_},
        {"acceptCalls", acceptCalls_},
        {"sendReceipts", sendReceipts_},
        {"showPresence", showPresence_},
        {"contactsAskedBy", contactsAskedBy_},
        {"reviewDevices", reviewDevices_},
        {"aliasNames", aliasNamesToJson()},
        {"aliasCheckAfter", aliasCheckAfter_},
        {"aliasGone", aliasGone_},
        {"aliasOffered", aliasOffered_},
        {"kind", std::string(accountKindName(kind_))},
    };
    if (cellReread_.has_value()) {
        meta["cellReread"] = {{"notBefore", cellReread_->notBefore}, {"dueAt", cellReread_->dueAt}};
    }
    db_->putText("meta", meta.dump(2));
}

nlohmann::json Session::aliasNamesToJson() const
{
    nlohmann::json held = nlohmann::json::array();
    for (const AliasHolding& holding : aliasNames_) {
        nlohmann::json name = {{"alias", holding.alias}, {"notAfter", holding.notAfter},
            {"bound", holding.bound}, {"live", holding.live}, {"renewAfter", holding.renewAfter}};
        if (!holding.word.empty()) {
            name["word"] = holding.word;
        }
        held.push_back(std::move(name));
    }
    return held;
}

nlohmann::json Session::contactsToJson() const
{
    nlohmann::json stored = nlohmann::json::object();
    for (const auto& [fingerprint, contact] : contacts_) {
        stored[fingerprint] = {
            {"kind", std::string(accountKindName(contact.kind))},
            {"epochs", epochsJson(contact.epochs)},
            {"epochsSentThrough", contact.epochsSentThrough},
            {"dest", contact.dest},
            {"servingSealingB64", contact.servingSealingB64},
            {"cardKey", contact.cardKey.empty() ? std::string() : linkKeyText(contact.cardKey)},
            {"devices", contact.devices.toJson()},
            {"card", toBase64(contact.card)},
            {"knowsMe", contact.knowsMe},
            {"sendPass", contact.sendPass},
            {"issuedToThem", contact.issuedToThem},
            {"exchangedAt", contact.exchangedAt},
            {"displayName", contact.displayName},
            {"avatarMime", contact.avatarMime},
            {"avatarSentToPeer", contact.avatarSentToPeer},
            {"status", contact.status},
            {"statusSentToPeer", contact.statusSentToPeer},
            {"notifications", contact.notifications},
            {"allowCalls", contact.allowCalls},
            {"stories", contact.stories},
        };
        if (sharePresence(kind_, contact.kind)) {
            stored[fingerprint]["presence"] = presenceScheduleJson(contact.presence);
            stored[fingerprint]["presenceSentThrough"] = contact.presenceSentThrough;
        }
    }
    return stored;
}

void Session::persistContacts() const
{
    db_->putText("contacts", contactsToJson().dump());
}

Task<> Session::registerAccount()
{
    requireSwitchedOn();
    if (!isPrimary()) {
        co_await joinAsSecondary();
        co_return;
    }
    const bool joined = co_await joinServer();
    const DestinationInfo serving = co_await servedOrOwnDestination();
    const PublishResult result = co_await publishCard(serving, UnknownAccount::eRegister);
    const bool movedOnCard = adoptOwnCard(result.cardDer);
    approval_ = {result.approvalPending, result.approvalPending && result.held, false,
        result.registrationMessage};
    if (approval_.pending) {
        bazarish::log::info("account awaiting operator approval: no mailbox until then");
        co_return;
    }
    if (!joined) {
        reportConnectProgress(fingerprint(), ConnectMilestone::eRegisteringDevice);
        const bool joinedNow = co_await joinServer();
        if (!joinedNow) {
            throw std::runtime_error("the server does not serve the account it took the card of");
        }
    }
    co_await registerEveryPass();

    reportConnectProgress(fingerprint(), ConnectMilestone::eCheckingAddress);
    const bool addressIsOurs = co_await reconcileI2pAddress();
    if (!addressIsOurs) {
        bazarish::log::warn("this server serves an address this device has no keys for");
        co_return;
    }
    reportConnectProgress(fingerprint(), ConnectMilestone::ePublishingDestination);
    const bool movedOnRouting = co_await delegateRouting();
    if (movedOnCard || movedOnRouting) {
        announceNewRouting();
    }
    if (std::any_of(formerServers_.begin(), formerServers_.end(),
            [](const FormerServer& former) { return !former.armed; })) {
        for (FormerServer& former : formerServers_) {
            former.armed = true;
        }
        persistServerMoves();
    }
}

Task<> Session::joinAsSecondary()
{
    if (cardB64_.empty()) {
        throw DeviceRoleRefusal("only a primary device can register the account");
    }
    (void)co_await i2pDestStatus();
    if (approval_.pending) {
        bazarish::log::info("account awaiting operator approval: no mailbox until then");
        co_return;
    }
    reportConnectProgress(fingerprint(), ConnectMilestone::eRegisteringDevice);
    co_await enrollHere();
    co_await registerEveryPass();
    reportConnectProgress(fingerprint(), ConnectMilestone::eCheckingAddress);
    const bool addressIsOurs = co_await reconcileI2pAddress();
    if (!addressIsOurs) {
        bazarish::log::warn("this server serves an address this device has no keys for");
    }
}

Task<> Session::registerSelfHosted(const std::string servedDest)
{
    DestinationInfo serving;
    serving.dest = servedDest;
    ensureAddressKeys();
    serving.servingSealingKeyDer = servingSealingDer();
    const PublishResult result = co_await publishCard(serving, UnknownAccount::eRegister);
    adoptOwnCard(result.cardDer);
    co_await enrollHere();
}

Task<> Session::enrollHere()
{
    const auto request = [install = install_, sealing = deviceSealing_.publicDer()](Client& client) {
        client.registerThisDevice(install, sealing);
        return client.deviceList();
    };
    const ServerDeviceList list = co_await onServer(request);
    takeDeviceList(list);
}

Task<bool> Session::joinServer()
{
    const auto request = [install = install_, sealing = deviceSealing_.publicDer()](
        Client& client) -> std::optional<ServerDeviceList> {
        try {
            client.registerThisDevice(install, sealing);
            return client.deviceList();
        } catch (const ApiError& error) {
            if (error.code != ErrorCode::eAccountUnknown) {
                throw;
            }
            return std::nullopt;
        }
    };
    const std::optional<ServerDeviceList> list = co_await onServer(request);
    if (list.has_value()) {
        takeDeviceList(*list);
    }
    co_return list.has_value();
}

Task<> Session::takeDeviceList()
{
    const auto request = [](Client& client) { return client.deviceList(); };
    const ServerDeviceList list = co_await onServer(request);
    takeDeviceList(list);
}

void Session::takeDeviceList(const ServerDeviceList& list)
{
    std::optional<Revocation> revocation;
    if (!list.card.empty()) {
        const ContactCard card = ContactCard::verify(list.card);
        if (card.fingerprint() != fingerprint()) {
            throw std::runtime_error("the server lists the devices of this account with another account's card");
        }
        revocation = card.revocation;
        if (card.issuedAt > currentCardIssuedAt()) {
            adoptOwnCard(list.card);
        }
    }
    DeviceBook book;
    std::vector<Bytes> certs{client_->credential().certDer()};
    std::map<std::string, Bytes> sealing{{deviceId(), deviceSealing_.publicDer()}};
    std::map<std::string, OwnListing> listing;
    std::vector<std::string> departed;
    for (const ServerDevice& listed : list.devices) {
        const DeviceCertificate cert = DeviceCertificate::verify(listed.certDer);
        if (cert.root != fingerprint() || !cert.sealsWith(listed.sealingDer)) {
            throw std::runtime_error("the server lists a device that is not this account's");
        }
        certs.push_back(listed.certDer);
        sealing.insert_or_assign(cert.device, listed.sealingDer);
        listing.insert_or_assign(cert.device, OwnListing{listed.registered, listed.departure});
        if (!listed.departure.empty()) {
            DeviceDeparture::verify(listed.departure, cert);
            departed.push_back(cert.device);
        }
    }
    const Revocation held = ownBook_.revocation();
    book.take(certs,
        revocation.has_value() && revocation->number > held.number ? *revocation : held);
    std::erase_if(sealing, [&book](const auto& entry) { return !book.active(entry.first).has_value(); });
    ownBook_ = std::move(book);
    const std::map<std::string, Bytes> sealedBefore = std::exchange(ownSealing_, std::move(sealing));
    for (const auto& [device, der] : sealedBefore) {
        if (!ownSealing_.contains(device)) {
            withdrawSelfDeliveriesTo(device);
        }
    }
    ownListing_ = std::move(listing);
    devicesVersion_ = list.version;
    devicesWatch_->hold(list.version);
    persistOwnDevices();
    noteRevokedSeen();
    bazarish::log::info("this account has {} device(s) on its server", ownBook_.activeDevices().size());
    std::erase_if(departed, [this](const std::string& device) {
        return device == deviceId() || !ownBook_.active(device).has_value();
    });
    if (isPrimary() && !departed.empty()) {
        bazarish::log::info("{} device(s) left this account: revoking them", departed.size());
        revokeDevices(departed);
    }
    devicesArrivedFor_.insert(fingerprint());
}

Task<> Session::publishRouting()
{
    const bool moved = co_await delegateRouting();
    if (moved) {
        announceNewRouting();
    }
}

Task<bool> Session::delegateRouting()
{
    requirePrimary("delegate the address");
    if (!hasI2pDestination()) {
        throw std::runtime_error("no user-owned I2P destination to publish");
    }
    if (cardB64_.empty()) {
        throw std::runtime_error("not registered: nothing to publish routing into");
    }
    const bool moved = co_await sendDelegationAndCard();
    reportConnectProgress(fingerprint(), ConnectMilestone::eSyncingDevices);
    try {
        syncI2pMasterToSelf();
    } catch (const std::exception& error) {
        bazarish::log::info("master not synced to this account's other devices: {}", error.what());
    }
    approval_ = {};
    co_return moved;
}

Task<bool> Session::sendDelegationAndCard()
{
    const std::int64_t expires = renewI2pTransient(static_cast<int>(delegationDays_));
    reportConnectProgress(fingerprint(), ConnectMilestone::eDelegating);
    const auto request = [transient = i2pTransient_, expires, keys = addressKeys()](Client& client) {
        return client.sendI2pTransient(transient, expires, keys);
    };
    DestinationInfo serving = co_await onServer(request);
    serving.servingSealingKeyDer = servingSealingDer();
    reportConnectProgress(fingerprint(), ConnectMilestone::ePublishingCard);
    const PublishResult result = co_await publishCard(serving, UnknownAccount::eRefuse);
    co_return adoptOwnCard(result.cardDer);
}

bool Session::adoptOwnCard(const Bytes& cardDer)
{
    const std::string heldDest = myDest_;
    const std::string heldServingKey = myServingKeyB64_;
    readOwnCard(cardDer);
    persistMeta();
    buildRoutingCarrier();
    return !heldDest.empty() && !heldServingKey.empty()
        && (heldDest != myDest_ || heldServingKey != myServingKeyB64_);
}

void Session::readOwnCard(const Bytes& cardDer)
{
    const ContactCard card = ContactCard::verify(cardDer);
    cardB64_ = toBase64(cardDer);
    myDest_ = card.dest;
    myServingKeyB64_ = card.servingSealingKeyDer.empty() ? std::string() : toBase64(card.servingSealingKeyDer);
}

AddressKeys Session::addressKeys()
{
    ensureAddressKeys();
    return {addressSealing_->privatePemSecret()};
}

void Session::issueAddressKeys()
{
    addressSealing_ = Key::generateSealing();
    db_->putText(kAddressSealingRow, addressSealing_->privatePem());
}

void Session::ensureAddressKeys()
{
    if (!addressSealing_.has_value()) {
        issueAddressKeys();
    }
}

void Session::adoptAddressKeys(const SecretBytes& sealingPem)
{
    Key sealing = Key::fromPrivatePem(sealingPem);
    if (!hybrid::isSealingKey(sealing)) {
        throw std::runtime_error("another device sent an address key of the wrong kind");
    }
    addressSealing_ = std::move(sealing);
    db_->put(kAddressSealingRow, addressSealing_->privatePemSecret().bytes());
}

Bytes Session::servingSealingDer() const
{
    return addressSealing_->publicDer();
}

Task<> Session::registerEveryPass()
{
    std::vector<Bytes> handles;
    for (const auto& [peerFingerprint, contact] : contacts_) {
        if (!isBlocked(peerFingerprint) && !isSavedChat(peerFingerprint)) {
            const Bytes pass = passIdFor(peerFingerprint);
            handles.push_back(deliveryPassHandle(pass));
        }
    }
    const auto request = [handles](Client& client) {
        for (std::size_t from = 0; from < handles.size(); from += kMaxPassesPerRequest) {
            const std::size_t to = std::min(handles.size(), from + kMaxPassesPerRequest);
            client.registerPasses(std::vector<Bytes>(
                handles.begin() + static_cast<std::ptrdiff_t>(from),
                handles.begin() + static_cast<std::ptrdiff_t>(to)));
        }
        return true;
    };
    (void)co_await onServer(request);
    std::set<std::string> admitted;
    for (const Bytes& handle : handles) {
        admitted.insert(toBase64(handle));
    }
    notePassesAdmitted(admitted);
}

std::int64_t Session::currentCardIssuedAt() const
{
    if (cardB64_.empty()) {
        return 0;
    }
    try {
        return ContactCard::verify(fromBase64(cardB64_)).issuedAt;
    } catch (const std::exception& error) {
        log::warn("this account's own card will not read back: {}", error.what());
        return 0;
    }
}

void Session::persistSealedBlob(const std::string& name, const Bytes& blob) const
{
    db_->put(name, blob);
}

void Session::persistI2pBlob(const std::string& name, const Bytes& blob) const
{
    persistSealedBlob(name, blob);
}

bool Session::newerI2pMaster(const nlohmann::json& letter) const
{
    return letter.at("sentAt").get<std::int64_t>() > i2pMasterAt();
}

std::int64_t Session::i2pMasterAt() const
{
    const std::string kept = db_->text(kI2pMasterAtKey);
    return kept.empty() ? 0 : std::stoll(kept);
}

void Session::noteI2pMasterAt(const std::int64_t atMs)
{
    db_->putText(kI2pMasterAtKey, std::to_string(atMs));
}

std::string Session::ensureI2pDestination()
{
    if (i2pMaster_.empty()) {
        const I2pMasterKey master = generateI2pMaster();
        i2pMaster_ = master.privateKeys;
        i2pAddress_ = master.host;
        persistI2pBlob("i2p-master", i2pMaster_);
        noteI2pMasterAt(nowMillis());
        issueAddressKeys();
    }
    return i2pAddress_;
}

bool Session::hasI2pDestination() const
{
    return !i2pMaster_.empty();
}

std::string Session::i2pAddress() const
{
    return i2pAddress_;
}

std::string Session::servedDestination() const
{
    return myDest_;
}

std::int64_t Session::renewI2pTransient(const int days)
{
    if (i2pMaster_.empty()) {
        throw std::runtime_error("no user-owned I2P destination to delegate");
    }
    i2pTransient_ = issueI2pOfflineKeys(i2pMaster_, days);
    persistI2pBlob("i2p-transient", i2pTransient_);
    return i2pDelegationExpires(i2pTransient_);
}

std::string Session::i2pTransientBase64() const
{
    return i2pPrivateKeysBase64(i2pTransient_);
}

std::string Session::loadI2pDestination(const Bytes& privateKeysDat)
{
    if (!i2pMaster_.empty()) {
        throw std::runtime_error("a user-owned I2P destination is already configured");
    }
    const I2pMasterKey master = loadI2pMaster(privateKeysDat);
    i2pMaster_ = master.privateKeys;
    i2pAddress_ = master.host;
    persistI2pBlob("i2p-master", i2pMaster_);
    noteI2pMasterAt(nowMillis());
    issueAddressKeys();
    return i2pAddress_;
}

void Session::replaceI2pMaster(
    const Bytes& privateKeysDat, const SecretBytes& sealingPem)
{
    const I2pMasterKey master = loadI2pMaster(privateKeysDat);
    adoptAddressKeys(sealingPem);
    i2pMaster_ = master.privateKeys;
    i2pAddress_ = master.host;
    persistI2pBlob("i2p-master", i2pMaster_);
    i2pTransient_.clear();
    db_->erase("i2p-transient");
}

Task<> Session::disableI2pDest()
{
    requirePrimary("take the address offline");
    const auto request = [](Client& client) { return client.sendI2pTransient(Bytes{}, 0, {}); };
    (void)co_await onServer(request);
    i2pTransient_.clear();
    db_->erase("i2p-transient");
}

Task<bool> Session::adoptI2pMasterFromOwnMailbox(const std::string wantedHost)
{
    try {
        const std::vector<MailboxItem> held = co_await readWholeMailbox();
        for (const MailboxItem& item : held) {
            if (adoptI2pMasterFrom(item, wantedHost)) {
                co_return true;
            }
        }
    } catch (const std::exception& error) {
        log::warn("could not read this account's own mailbox for its address: {}",
            error.what());
    }
    co_return false;
}

Task<std::vector<Session::MailboxItem>> Session::readWholeMailbox()
{
    const auto request = [](Client& client) {
        const std::vector<PendingEntry> waiting = client.listPending();
        std::vector<MailboxItem> held;
        for (std::size_t begin = 0; begin < waiting.size();) {
            const std::size_t end = fetchBatchEnd(waiting, begin);
            std::vector<MailboxItem> batch = fetchMailbox(client,
                std::vector<PendingEntry>(waiting.begin() + static_cast<std::ptrdiff_t>(begin),
                    waiting.begin() + static_cast<std::ptrdiff_t>(end)));
            std::move(batch.begin(), batch.end(), std::back_inserter(held));
            begin = end;
        }
        return held;
    };
    co_return co_await onServer(request);
}

bool Session::adoptI2pMasterFrom(const MailboxItem& item, const std::string& wantedHost)
{
    std::vector<nlohmann::json> bodies;
    const JsonWipe wipedBodies(bodies);
    try {
        bodies = decodedBody(openItem(item.blob).bytes());
    } catch (const std::exception& error) {
        log::info("item {} says nothing of this account's address: {}", item.entry.id, error.what());
        return false;
    }
    for (const nlohmann::json& body : bodies) {
        if (body.value("type", std::string()) != "device.i2p-master"
            || body.value("from", std::string()) != fingerprint()) {
            continue;
        }
        if (authorOf(body, ownBook_, fingerprint()).account != fingerprint() || !newerI2pMaster(body)) {
            continue;
        }
        const Bytes master = fromBase64(body.at("i2pMaster").get<std::string>());
        if (!wantedHost.empty() && i2pRoutingHost(master) != wantedHost) {
            continue;
        }
        replaceI2pMaster(master, secretText(body.at("addressSealing")));
        noteI2pMasterAt(body.at("sentAt").get<std::int64_t>());
        log::info("adopted this account's address from another of its devices");
        return true;
    }
    return false;
}

void Session::askDevicesForI2pMaster(const std::string& servedHost)
{
    const nlohmann::json inner = envelope("device.i2p-master-request", toHex(randomBytes(16)), {
        {"host", servedHost},
    });
    submitSignedToSelf(inner, "device.i2p-master-request");
}

Task<bool> Session::reconcileI2pAddress()
{
    std::string servedHost;
    try {
        const auto request = [](Client& client) { return client.myDestination(); };
        const DestinationInfo served = co_await onServer(request);
        servedHost = served.dest;
    } catch (const std::exception& error) {
        log::info("server did not say which address it serves: {}", error.what());
    }
    const std::string ourHost = i2pMaster_.empty() ? std::string() : i2pAddress_;

    if (servedHost.empty()) {
        ensureI2pDestination();
        co_return true;
    }
    if (!ourHost.empty() && servedHost == ourHost) {
        co_return true;
    }

    log::info("this server serves {}, this device holds {}", log::redact(servedHost),
        ourHost.empty() ? std::string("no address") : log::redact(ourHost));
    try {
        askDevicesForI2pMaster(servedHost);
    } catch (const std::exception& error) {
        log::info("could not ask this account's other devices for its address: {}", error.what());
    }
    const bool adopted = co_await adoptI2pMasterFromOwnMailbox(servedHost);
    if (adopted) {
        co_return true;
    }
    if (addressDecision_) {
        addressDecision_(servedHost, ourHost);
    }
    co_return false;
}

Task<> Session::publishThisDeviceAddress()
{
    ensureI2pDestination();
    co_await publishRouting();
}

Task<> Session::publishFreshAddress()
{
    requirePrimary("make a new address");
    i2pMaster_.clear();
    i2pAddress_.clear();
    i2pTransient_.clear();
    db_->erase("i2p-transient");
    ensureI2pDestination();
    co_await publishRouting();
}

void Session::syncI2pMasterToSelf()
{
    if (i2pMaster_.empty() || myDest_.empty() || myServingKeyB64_.empty()) {
        return;
    }
    const AddressKeys keys = addressKeys();
    SecretJson inner(envelope("device.i2p-master", toHex(randomBytes(16)), {
        {"i2pMaster", toBase64(i2pMaster_)},
        {"addressSealing", std::string(keys.sealingPem.bytes().begin(), keys.sealingPem.bytes().end())},
    }));
    submitSignedToSelf(std::move(inner.value), "device.i2p-master");
}

void Session::storeOwnAvatar(const Bytes& data, const std::string& mime)
{
    avatar_ = data;
    avatarMime_ = mime;
    if (avatar_.empty()) {
        db_->erase("avatar.self");
    } else {
        persistSealedBlob("avatar.self", avatar_);
    }
    persistMeta();
}

void Session::storeContactAvatar(
    const std::string& peerFingerprint, const Bytes& data, const std::string& mime)
{
    if (data.size() > kAvatarMaxBytes || (!data.empty() && !isAvatarPicture(data, mime))) {
        return;
    }
    const auto found = contacts_.find(peerFingerprint);
    if (found == contacts_.end()) {
        return;
    }
    found->second.avatar = data;
    found->second.avatarMime = mime;
    if (data.empty()) {
        db_->erase("avatar-" + peerFingerprint);
    } else {
        persistSealedBlob("avatar-" + peerFingerprint, data);
    }
    persistContacts();
}

void Session::syncAvatarToSelf()
{
    if (myDest_.empty() || myServingKeyB64_.empty()) {
        return;
    }
    const nlohmann::json inner = envelope("device.avatar", toHex(randomBytes(16)), {
        {"avatar", {{"mime", avatarMime_}, {"data", nlohmann::json::binary(avatar_)}}},
    });
    submitSignedToSelf(inner, "device.avatar");
}

void Session::storeOwnStatus(const std::string& text)
{
    status_ = text;
    persistMeta();
}

void Session::storeContactStatus(const std::string& peerFingerprint, const std::string& text)
{
    if (!acceptableStatus(text)) {
        bazarish::log::warn("a status from {} that is not plain text within the limits, ignored",
            bazarish::log::redact(peerFingerprint));
        return;
    }
    const auto found = contacts_.find(peerFingerprint);
    if (found == contacts_.end()) {
        return;
    }
    found->second.status = text;
    persistContacts();
}

void Session::syncStatusToSelf()
{
    if (myDest_.empty() || myServingKeyB64_.empty()) {
        return;
    }
    const nlohmann::json inner = envelope("device.status", toHex(randomBytes(16)), {
        {"status", status_},
    });
    submitSignedToSelf(inner, "device.status");
}

void Session::syncContactNameToSelf(const std::string& peerFingerprint, const std::string& name)
{
    if (myDest_.empty() || myServingKeyB64_.empty()) {
        return;
    }
    const nlohmann::json inner = envelope("device.contact-name", toHex(randomBytes(16)), {
        {"peer", peerFingerprint},
        {"name", name},
    });
    submitSignedToSelf(inner, "device.contact-name");
}

bool acceptableStatus(const std::string_view text)
{
    if (text.size() > kStatusMaxBytes) {
        return false;
    }
    std::size_t codePoints = 0;
    std::size_t from = 0;
    while (true) {
        const std::size_t lineEnd = text.find('\n', from);
        const std::optional<std::size_t> counted = plainCodePoints(text.substr(from,
            lineEnd == std::string_view::npos ? std::string_view::npos : lineEnd - from));
        if (!counted.has_value()) {
            return false;
        }
        codePoints += *counted;
        if (lineEnd == std::string_view::npos) {
            break;
        }
        ++codePoints;
        from = lineEnd + 1;
    }
    return codePoints <= kStatusMaxChars;
}


std::string safeContactName(const std::string& proposed)
{
    std::string folded;
    folded.reserve(proposed.size());
    for (const char c : proposed) {
        folded.push_back(static_cast<char>(
            std::tolower(static_cast<unsigned char>(c))));
    }
    const std::size_t first = folded.find_first_not_of(" \t\r\n");
    const std::size_t last = folded.find_last_not_of(" \t\r\n");
    const std::string trimmed
        = first == std::string::npos ? std::string() : folded.substr(first, last - first + 1);
    std::string reserved = kSavedChatName;
    for (char& c : reserved) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    std::string shown;
    std::copy_if(proposed.begin(), proposed.end(), std::back_inserter(shown),
        [](const char c) { return !isControlByte(c); });
    return trimmed == reserved ? kContactNamePrefix + shown : shown;
}

void Session::requireSwitchedOn() const
{
    if (switchedOff_) {
        throw std::runtime_error("this account is switched off; switch it on to write");
    }
}

void Session::sendSelf(
    nlohmann::json inner, std::vector<std::string> ids, const DeliveryWatch& watch)
{
    requireSwitchedOn();
    const std::string kind = inner.value("type", std::string());
    submitSignedToSelf(envelope(kind, newMessageId(), std::move(inner)), kind, std::move(ids), watch);
}

void Session::syncChatPinToSelf(const std::string& peerFingerprint, bool pinned)
{
    if (myDest_.empty() || myServingKeyB64_.empty()) {
        return;
    }
    sendSelf({
        {"type", "device.chat-pin"},
        {"peer", peerFingerprint},
        {"pinned", pinned},
    });
}

void Session::syncReadToSelf(const std::string& peerFingerprint, const std::int64_t sentAtMs)
{
    if (peerFingerprint.empty() || sentAtMs <= 0) {
        return;
    }
    sendSelf({
        {"type", "device.read"},
        {"peer", peerFingerprint},
        {"ts", sentAtMs},
    });
}

void Session::syncChatClearToSelf(const std::string& peerFingerprint)
{
    sendSelf({
        {"type", "device.chat-clear"},
        {"peer", peerFingerprint},
    });
}

bool Session::isSavedChat(const std::string& peerFingerprint) const
{
    return !peerFingerprint.empty() && peerFingerprint == fingerprint();
}

bool Session::isGroupHost(const std::string& peerFingerprint) const
{
    const auto found = contacts_.find(peerFingerprint);
    return found != contacts_.end() && found->second.kind == AccountKind::eChat;
}

void Session::saveToSelf(nlohmann::json message, const DeliveryWatch& watch)
{
    std::vector<std::string> ids{message.value("id", std::string())};
    sendSelf(
        {
            {"type", "device.saved"},
            {"message", std::move(message)},
        },
        std::move(ids), watch);
}

void Session::clearSaved()
{
    sendSelf({{"type", "device.saved-clear"}});
}

bool Session::isBlocked(const std::string& peerFingerprint) const
{
    return blocked_.find(peerFingerprint) != blocked_.end();
}

std::vector<std::string> Session::blockedPeers() const
{
    return {blocked_.begin(), blocked_.end()};
}

bool Session::newerState(const std::string& slot, const std::int64_t sentAt)
{
    const auto held = stateClock_.find(slot);
    if (held != stateClock_.end() && sentAt < held->second) {
        bazarish::log::info("sync: an older state message than the one applied, ignored");
        return false;
    }
    // A device whose clock runs ahead does not close the slot to the others until that time comes.
    noteState(slot, std::min(sentAt, nowMillis()));
    return true;
}

void Session::noteState(const std::string& slot, const std::int64_t sentAt)
{
    stateClock_[slot] = sentAt;
    db_->putText(kStateClockKey, nlohmann::json(stateClock_).dump());
}

void Session::persistBlocked()
{
    db_->putText("blocked", nlohmann::json(blocked_).dump());
}

void Session::setBlocked(const std::string& peerFingerprint, const bool blocked)
{
    if (peerFingerprint.empty() || isSavedChat(peerFingerprint)) {
        return;
    }
    if (blocked == isBlocked(peerFingerprint)) {
        return;
    }
    requireSwitchedOn();
    if (blocked) {
        blocked_.insert(peerFingerprint);
        revokePassFor(peerFingerprint);
    } else {
        if (contacts_.count(peerFingerprint) > 0) {
            givePassTo(peerFingerprint);
        }
        blocked_.erase(peerFingerprint);
    }
    persistBlocked();
    sendSelf({
        {"type", "device.contact-block"},
        {"peer", peerFingerprint},
        {"blocked", blocked},
    });
}

bool Session::contactNotifications(const std::string& peerFingerprint) const
{
    const auto found = contacts_.find(peerFingerprint);
    return found == contacts_.end() || found->second.notifications;
}

bool Session::contactCalls(const std::string& peerFingerprint) const
{
    const auto found = contacts_.find(peerFingerprint);
    return found == contacts_.end() || found->second.allowCalls;
}

bool Session::contactStories(const std::string& peerFingerprint) const
{
    const auto found = contacts_.find(peerFingerprint);
    return found == contacts_.end() || found->second.stories;
}

void Session::sendContactPrefs(const std::string& peerFingerprint, const Contact& contact)
{
    try {
        sendSelf({
            {"type", "device.contact-prefs"},
            {"peer", peerFingerprint},
            {"notifications", contact.notifications},
            {"allowCalls", contact.allowCalls},
            {"stories", contact.stories},
        });
    } catch (const std::exception& error) {
        bazarish::log::warn("contact-prefs self-sync failed: {}", error.what());
    }
}

void Session::setContactNotifications(const std::string& peerFingerprint, const bool on)
{
    const auto found = contacts_.find(peerFingerprint);
    if (found == contacts_.end() || found->second.notifications == on) {
        return;
    }
    found->second.notifications = on;
    persistContacts();
    sendContactPrefs(peerFingerprint, found->second);
}

void Session::setContactCalls(const std::string& peerFingerprint, const bool allowed)
{
    const auto found = contacts_.find(peerFingerprint);
    if (found == contacts_.end() || found->second.allowCalls == allowed) {
        return;
    }
    found->second.allowCalls = allowed;
    persistContacts();
    sendContactPrefs(peerFingerprint, found->second);
}

void Session::setContactStories(const std::string& peerFingerprint, const bool taken)
{
    const auto found = contacts_.find(peerFingerprint);
    if (found == contacts_.end() || found->second.stories == taken) {
        return;
    }
    found->second.stories = taken;
    persistContacts();
    if (!taken) {
        dropStoriesOf(peerFingerprint);
    }
    sendContactPrefs(peerFingerprint, found->second);
}

void Session::maybeSendAvatarToContact(const std::string& peerFingerprint, const bool removal)
{
    if (avatar_.empty() && !removal) {
        return;
    }
    const auto found = contacts_.find(peerFingerprint);
    if (found == contacts_.end()) {
        return;
    }
    const Contact& contact = found->second;
    if (!contact.issuedToThem || contact.avatarSentToPeer || contact.sendPass.empty()
        || contact.servingSealingB64.empty()) {
        return;
    }
    LetterTerms terms;
    terms.avatarDigest = avatarDigest();
    if (queuedLetter(peerFingerprint, [&terms](const OutboxEntry& entry) {
            return entry.terms.avatarDigest == terms.avatarDigest;
        })) {
        return;
    }
    nlohmann::json inner = envelope("avatar", newMessageId(), {
        {"avatar", {{"mime", avatarMime_}, {"data", nlohmann::json::binary(avatar_)}}},
    });
    try {
        sendContent(peerFingerprint, std::move(inner), {}, false, terms);
    } catch (const std::exception& error) {
        bazarish::log::warn(
            "avatar push to {} failed: {}", bazarish::log::redact(peerFingerprint), error.what());
    }
}

void Session::maybeSendStatusToContact(const std::string& peerFingerprint, const bool removal)
{
    if (status_.empty() && !removal) {
        return;
    }
    const auto found = contacts_.find(peerFingerprint);
    if (found == contacts_.end()) {
        return;
    }
    const Contact& contact = found->second;
    if (!contact.issuedToThem || contact.statusSentToPeer || contact.sendPass.empty()
        || contact.servingSealingB64.empty()) {
        return;
    }
    LetterTerms terms;
    terms.statusDigest = statusDigest();
    if (queuedLetter(peerFingerprint, [&terms](const OutboxEntry& entry) {
            return entry.terms.statusDigest == terms.statusDigest;
        })) {
        return;
    }
    nlohmann::json inner = envelope("status", newMessageId(), {
        {"status", status_},
    });
    try {
        sendContent(peerFingerprint, std::move(inner), {}, false, terms);
    } catch (const std::exception& error) {
        bazarish::log::warn(
            "status push to {} failed: {}", bazarish::log::redact(peerFingerprint), error.what());
    }
}

void Session::setStatus(const std::string& text)
{
    if (!acceptableStatus(text)) {
        throw std::runtime_error("a status is plain text of at most "
            + std::to_string(kStatusMaxChars) + " characters and " + std::to_string(kStatusMaxBytes)
            + " bytes");
    }
    if (text == status_) {
        return;
    }
    settleDeliveries();
    const bool removal = text.empty();
    std::vector<std::string> tell;
    for (const auto& [contactFp, contact] : contacts_) {
        const bool carried = contact.statusSentToPeer
            || queuedLetter(contactFp, [](const OutboxEntry& entry) {
                   return !entry.terms.statusDigest.empty();
               });
        if (!removal || carried) {
            tell.push_back(contactFp);
        }
    }
    storeOwnStatus(text);
    for (auto& [contactFp, contact] : contacts_) {
        (void)contactFp;
        contact.statusSentToPeer = false;
    }
    persistContacts();
    for (const std::string& contactFp : tell) {
        maybeSendStatusToContact(contactFp, removal);
    }
    try {
        syncStatusToSelf();
    } catch (const std::exception& error) {
        bazarish::log::warn("status self-sync failed: {}", error.what());
    }
}

void Session::setAvatar(const Bytes& data, const std::string& mime)
{
    if (data.size() > kAvatarMaxBytes) {
        throw std::runtime_error("avatar exceeds the 500 KB protocol limit");
    }
    settleDeliveries();
    const bool removal = data.empty();
    std::vector<std::string> tell;
    for (const auto& [contactFp, contact] : contacts_) {
        const bool carried = contact.avatarSentToPeer
            || queuedLetter(contactFp, [](const OutboxEntry& entry) {
                   return !entry.terms.avatarDigest.empty();
               });
        if (!removal || carried) {
            tell.push_back(contactFp);
        }
    }
    storeOwnAvatar(data, mime);
    for (auto& [contactFp, contact] : contacts_) {
        (void)contactFp;
        contact.avatarSentToPeer = false;
    }
    persistContacts();
    for (const std::string& contactFp : tell) {
        maybeSendAvatarToContact(contactFp, removal);
    }
    try {
        syncAvatarToSelf();
    } catch (const std::exception& error) {
        bazarish::log::warn("avatar self-sync failed: {}", error.what());
    }
}

void Session::renameContact(const std::string& peerFingerprint, const std::string& name)
{
    const auto found = contacts_.find(peerFingerprint);
    if (found == contacts_.end()) {
        return;
    }
    found->second.displayName = safeContactName(name);
    persistContacts();
    try {
        syncContactNameToSelf(peerFingerprint, name);
    } catch (const std::exception& error) {
        bazarish::log::warn("contact-name self-sync failed: {}", error.what());
    }
}

void Session::removeContactEverywhere(const std::string& peerFingerprint)
{
    if (contacts_.find(peerFingerprint) == contacts_.end()) {
        return;
    }
    requireSwitchedOn();
    if (contacts_.at(peerFingerprint).kind == AccountKind::eSeeder) {
        stopSeeding(peerFingerprint, {});
    }
    revokePassFor(peerFingerprint);
    sendSelf({
        {"type", "device.contact-remove"},
        {"peer", peerFingerprint},
    });
    removeContact(peerFingerprint);
}

void Session::removeContact(const std::string& peerFingerprint)
{
    const auto found = contacts_.find(peerFingerprint);
    if (found == contacts_.end()) {
        return;
    }
    // A seeder still gets what was sent to it: the last of it tells it to drop this account's files.
    if (found->second.kind == AccountKind::eSeeder) {
        keepAddressOfDeparted(peerFingerprint, letterAddressOf(found->second));
        contacts_.erase(found);
    } else {
        contacts_.erase(found);
        withdrawDeliveries(peerFingerprint);
    }
    if (seeders_.erase(peerFingerprint) > 0) {
        persistSeeders();
    }
    if (seedPlaces_.erase(peerFingerprint) > 0) {
        persistSeedPlaces();
    }
    db_->erase("avatar-" + peerFingerprint);
    forgetSentFilesFor(peerFingerprint);
    persistContacts();
    if (stateClock_.erase(kRoutingSlotPrefix + peerFingerprint) > 0) {
        db_->putText(kStateClockKey, nlohmann::json(stateClock_).dump());
    }
    if (botMenus_.forget(peerFingerprint)) {
        db_->putText("bot-menus", botMenus_.toJson().dump());
    }
    db_->dropOverwritten();
}

Task<I2pDestStatus> Session::i2pDestStatus()
{
    const auto request = [](Client& client) { return client.i2pStatus(); };
    const I2pDestStatus status = co_await onServer(request);
    takeApproval(status);
    co_return status;
}

void Session::takeApproval(const I2pDestStatus& status)
{
    const bool pending = status.approval == kApprovalPending;
    approval_ = {pending, pending && status.held, false, status.registrationMessage};
}

void Session::refuseApproval(const std::string& reason)
{
    approval_ = {false, false, true, reason};
}

void Session::keepOverview(const AccountOverview& overview)
{
    db_->putText(kOverviewRow, overviewToJson(overview).dump());
}

void Session::keepMailboxUsage(const MailboxUsage& usage)
{
    AccountOverview kept = keptOverview().value_or(AccountOverview{});
    kept.usage = usage;
    keepOverview(kept);
}

std::optional<AccountOverview> Session::keptOverview() const
{
    if (!db_->has(kOverviewRow)) {
        return std::nullopt;
    }
    return overviewFromJson(parseJson(db_->text(kOverviewRow)));
}

std::int64_t Session::delegationDays() const
{
    return delegationDays_;
}

Task<> Session::setDelegationDays(const std::int64_t days)
{
    if (days < kMinDelegationDays || days > kMaxDelegationDays) {
        throw std::invalid_argument("a delegation runs between "
            + std::to_string(kMinDelegationDays) + " and " + std::to_string(kMaxDelegationDays)
            + " days");
    }
    requirePrimary("renew the delegation of the address");
    if (!takeDelegationDays(days)) {
        co_return;
    }
    syncDelegationTermToSelf();
    if (hasI2pDestination() && !myDest_.empty()) {
        co_await redelegate();
    }
}

bool Session::takeDelegationDays(const std::int64_t days)
{
    if (days == delegationDays_) {
        return false;
    }
    delegationDays_ = days;
    persistMeta();
    return true;
}

void Session::syncDelegationTermToSelf()
{
    const nlohmann::json inner = envelope("device.delegation-term", toHex(randomBytes(16)), {
        {"days", delegationDays_},
    });
    submitSignedToSelf(inner, "device.delegation-term");
}

Task<> Session::redelegate()
{
    requirePrimary("renew the delegation of the address");
    // The card names the key a delegation carries: without one yet, it is published anew.
    if (!addressSealing_.has_value()) {
        co_await publishRouting();
        co_return;
    }
    const std::int64_t expiresUnix = renewI2pTransient(static_cast<int>(delegationDays_));
    const auto request = [transient = i2pTransient_, expiresUnix, keys = addressKeys()](Client& client) {
        return client.sendI2pTransient(transient, expiresUnix, keys);
    };
    (void)co_await onServer(request);
}

void Session::noteWire(
    const bool outgoing, std::string what, std::string status, std::string detail) const
{
    client_->wireLog().record(
        {0, outgoing, std::move(what), std::move(status), std::move(detail)});
}

std::string Session::wireName(const std::string& peerFingerprint) const
{
    const std::string head
        = peerFingerprint.substr(0, std::min(peerFingerprint.size(), kShortFingerprintChars));
    const auto known = contacts_.find(peerFingerprint);
    if (known == contacts_.end() || known->second.displayName.empty()) {
        return head;
    }
    return known->second.displayName + " (" + head + ")";
}

std::string Session::signLogin(const std::string& challenge) const
{
    requirePrimary("sign in to a site");
    return signLoginChallenge(*root_, challenge);
}

std::shared_ptr<LoginSigner> Session::loginSigner() const
{
    requirePrimary("sign in to a site");
    return std::make_shared<LoginSigner>(
        Identity::fromPrivatePem(root_->privatePem()), accountLabel(), i2pDirFor(accountPath_));
}

Bytes Session::issueCatalogListing(const catalog::ListingParts& parts) const
{
    requirePrimary("publish to the catalog");
    return catalog::issueListing(*root_, parts);
}

Bytes Session::catalogKeyId() const
{
    requirePrimary("publish to the catalog");
    return registry::keyIdOf(registry::publicKeyOf(*root_));
}

Bytes Session::passIdFor(const std::string& peerFingerprint) const
{
    return deliveryPass(deliverySecret_, peerFingerprint);
}

void Session::submitSignedToSelf(nlohmann::json inner, const std::string& kind,
    std::vector<std::string> ids, const DeliveryWatch& watch, const std::int64_t notAfterMs)
{
    submitSignedToDevices({std::string()}, std::move(inner), kind, std::move(ids), watch, notAfterMs);
}

void Session::submitSignedToDevices(const std::vector<std::string>& devices, nlohmann::json inner,
    const std::string& kind, std::vector<std::string> ids, const DeliveryWatch& watch,
    const std::int64_t notAfterMs, const bool withCert)
{
    SecretJson wiped(std::move(inner));
    if (!deviceSync_) {
        return;
    }
    if (const std::optional<std::string> slot = stateSlotOf(wiped.value)) {
        noteState(*slot, wiped.value.at("sentAt").get<std::int64_t>());
    }
    signAuthorship(wiped.value, client_->credential(), withCert, fingerprint());
    const SecretBytes plain(encodedBody(wiped.value));
    const std::vector<DeliveryWatch> watches = splitWatch(watch, devices.size());
    for (std::size_t i = 0; i < devices.size(); ++i) {
        OutboxEntry entry;
        entry.peer = fingerprint();
        entry.own = true;
        entry.toDevice = devices[i];
        entry.deliveryClass = kDeviceDeliveryClass;
        entry.deliveryId = toHex(randomBytes(kDeliveryIdBytes));
        entry.plain = plain.bytes();
        entry.kind = kind;
        entry.ids = ids;
        entry.terms.notAfterMs = notAfterMs;
        deliver(std::move(entry), watches[i]);
    }
}

void Session::setDeviceSync(const bool enabled)
{
    deviceSync_ = enabled;
}


std::vector<WireEvent> Session::connectionLog() const
{
    return client_->wireLog().snapshot();
}

std::vector<WireEvent> Session::watchConnectionLog(WireLog::Listener listener)
{
    return client_->wireLog().watch(std::move(listener));
}

void Session::unwatchConnectionLog()
{
    client_->wireLog().unwatch();
}

void Session::clearConnectionLog()
{
    client_->wireLog().clear();
}

std::string Session::deliveryIdFor(
    const std::string& e2eId, const std::string& mailbox) const
{
    if (e2eId.empty()) {
        return toHex(randomBytes(kDeliveryIdBytes));
    }
    return bazarish::client::deliveryIdFor(deliveryIdSeed_, e2eId, mailbox);
}

Session::LetterAddress Session::letterAddressOf(const Contact& contact)
{
    return LetterAddress{
        contact.epochs, contact.dest, contact.servingSealingB64, contact.displayName, contact.exchangedAt};
}

void Session::keepAddressOfDeparted(const std::string& peerFingerprint, const LetterAddress& address)
{
    for (auto& [seq, entry] : outbox_) {
        if (entry.peer == peerFingerprint && !entry.own) {
            entry.departed = address;
            db_->put(kOutboxEntryPrefix + std::to_string(seq), outboxEntryBytes(entry));
        }
    }
}

Bytes Session::outboxEntryBytes(const OutboxEntry& entry)
{
    nlohmann::json stored = {
        {"peer", entry.peer},
        {"own", entry.own},
        {"toDevice", entry.toDevice},
        {"class", entry.deliveryClass},
        {"deliveryId", entry.deliveryId},
        {"pass", nlohmann::json::binary(entry.pass)},
        {"plain", nlohmann::json::binary(entry.plain)},
        {"kind", entry.kind},
        {"ids", entry.ids},
        {"establishes", entry.establishes},
        {"notAfter", entry.terms.notAfterMs},
        {"routing", entry.terms.tellsRouting},
        {"schedule", entry.terms.scheduleThrough},
        {"epochs", entry.terms.epochsThrough},
        {"avatar", entry.terms.avatarDigest},
        {"status", entry.terms.statusDigest},
        {"echoes", entry.echoes},
        {"silentSince", entry.silentSinceMs},
        {"givenUp", entry.givenUp},
    };
    if (entry.departed.has_value()) {
        stored["departed"] = {
            {"epochs", epochsJson(entry.departed->epochs)},
            {"dest", entry.departed->dest},
            {"servingSealingB64", entry.departed->servingSealingB64},
            {"displayName", entry.departed->displayName},
            {"exchangedAt", entry.departed->exchangedAt},
        };
    }
    return nlohmann::json::to_cbor(stored);
}

Session::OutboxEntry Session::outboxEntryFrom(const Bytes& stored)
{
    const nlohmann::json held = parseCbor(stored);
    OutboxEntry entry;
    entry.peer = held.at("peer").get<std::string>();
    entry.own = held.at("own").get<bool>();
    entry.toDevice = held.at("toDevice").get<std::string>();
    entry.deliveryClass = held.at("class").get<std::string>();
    entry.deliveryId = held.at("deliveryId").get<std::string>();
    entry.pass = held.at("pass").get_binary();
    entry.plain = held.at("plain").get_binary();
    entry.kind = held.at("kind").get<std::string>();
    entry.ids = held.at("ids").get<std::vector<std::string>>();
    entry.establishes = held.at("establishes").get<bool>();
    entry.terms.notAfterMs = held.at("notAfter").get<std::int64_t>();
    entry.terms.tellsRouting = held.at("routing").get<bool>();
    entry.terms.scheduleThrough = held.at("schedule").get<PresenceDay>();
    entry.terms.epochsThrough = held.at("epochs").get<EpochNumber>();
    entry.terms.avatarDigest = held.at("avatar").get<std::string>();
    entry.terms.statusDigest = held.at("status").get<std::string>();
    entry.echoes = held.at("echoes").get<std::vector<nlohmann::json>>();
    entry.silentSinceMs = held.value("silentSince", std::int64_t{0});
    entry.givenUp = held.value("givenUp", false);
    if (held.contains("departed")) {
        const nlohmann::json& departed = held.at("departed");
        entry.departed = LetterAddress{epochsFromJson(departed.at("epochs")), departed.at("dest").get<std::string>(),
            departed.at("servingSealingB64").get<std::string>(), departed.at("displayName").get<std::string>(),
            departed.at("exchangedAt").get<std::int64_t>()};
    }
    return entry;
}

std::uint64_t Session::deliver(OutboxEntry entry, const DeliveryWatch& watch)
{
    const std::uint64_t seq = ++outboxNext_;
    db_->put(kOutboxEntryPrefix + std::to_string(seq), outboxEntryBytes(entry));
    const auto [held, added] = outbox_.emplace(seq, std::move(entry));
    {
        const std::lock_guard<std::mutex> lock(outbound_->mutex);
        if (outbound_->courier) {
            outbound_->courier->submit(
                letterFor(seq, held->second), loggedWatch(held->second, watch));
            return seq;
        }
        if (watch.onPhase || watch.onOutcome) {
            heldWatches_[seq].push_back(watch);
        }
    }
    if (!switchedOff_) {
        resumeDeliveries();
    }
    return seq;
}

namespace {

constexpr std::array<const char*, 15> kServiceTypes{"avatar", "status", kTypePresenceSchedule, kTypeAccountCard,
    kTypeContactAccept, kTypeContactKnows, kTypeReceipt, kTypeReaction, kTypePin, kTypeEdit, kTypeDelete, kTypeChatClear,
    kTypeChatTimer, kTypeStorySeen, kTypeSeederAck};

bool serviceLetter(const std::string& kind)
{
    return std::find(kServiceTypes.begin(), kServiceTypes.end(), kind) != kServiceTypes.end();
}

}  // namespace

DeliveryWatch Session::loggedWatch(const OutboxEntry& entry, const DeliveryWatch& watch) const
{
    if (entry.own) {
        return watch;
    }
    DeliveryWatch logged = watch;
    logged.onOutcome = [log = client_->wireLogHandle(),
                           what = entry.kind + " to " + wireName(entry.peer),
                           detail = "id " + entry.deliveryId.substr(0, kShortFingerprintChars),
                           onOutcome = watch.onOutcome](const DeliveryOutcome& outcome) {
        const std::string status = outcome.stored
            ? std::string("stored")
            : "failed: " + (outcome.errorCode.empty() ? outcome.errorMessage : outcome.errorCode);
        log->record({0, true, what, status, detail});
        if (onOutcome) {
            onOutcome(outcome);
        }
    };
    return logged;
}

Letter Session::letterFor(const std::uint64_t seq, const OutboxEntry& entry) const
{
    Letter letter;
    letter.seq = seq;
    letter.mailbox = entry.peer;
    letter.deliveryClass = entry.deliveryClass;
    letter.deliveryId = entry.deliveryId;
    letter.pass = entry.pass;
    letter.plain = entry.plain;
    letter.kind = entry.kind;
    letter.notAfterMs = entry.terms.notAfterMs;
    letter.silentSinceMs = entry.silentSinceMs;
    letter.mayHaveLeft = entry.mayHaveLeft;
    if (entry.own) {
        letter.route = kOwnMailboxRoute;
        letter.toDevice = entry.toDevice;
        if (entry.toDevice.empty()) {
            letter.sealTo = ownEpochs();
        } else {
            letter.deviceSealingDer = ownSealing_.at(entry.toDevice);
        }
        return letter;
    }
    const auto contact = contacts_.find(entry.peer);
    const LetterAddress address = contact != contacts_.end() ? letterAddressOf(contact->second) : entry.departed.value();
    letter.sealTo = address.epochs;
    letter.route = address.dest;
    letter.peer = entry.peer;
    if (entry.deliveryClass == kContactDeliveryClass || entry.establishes) {
        letter.givesPass = passHandleFor(entry.peer);
    }
    letter.servingSealingDer = fromBase64(address.servingSealingB64);
    letter.peerName = address.displayName.empty()
        ? entry.peer.substr(0, std::min(entry.peer.size(), kShortFingerprintChars))
        : address.displayName;
    letter.exchangedAt = address.exchangedAt;
    if (!routingCarrier_.is_null() && entry.deliveryClass == kContentDeliveryClass) {
        std::vector<nlohmann::json> items = decodedBody(entry.plain);
        const JsonWipe itemsWiped(items);
        nlohmann::json carrier = routingCarrier_;
        signAuthorship(carrier, client_->credential(), false, entry.peer);
        items.push_back(std::move(carrier));
        Bytes carrying = encodedBatch(items);
        if (carrying.size() + kHybridSealOverheadBytes <= kMaxMessagePayloadBytes) {
            letter.plainWithRouting = std::move(carrying);
        }
    }
    return letter;
}

void Session::resumeDeliveries()
{
    const std::lock_guard<std::mutex> lock(outbound_->mutex);
    if (!outbound_->courier) {
        buildCourierLocked();
    }
}

void Session::buildCourierLocked()
{
    OutboundCourier::Links links;
    if (outbound_->links.has_value()) {
        links = *outbound_->links;
    } else {
        outbound_->leases = std::make_unique<OutboundLeases>(i2pRouter(), accountLabel());
        OutboundLeases& leases = *outbound_->leases;
        leases.setAddressing(outbound_->addressing);
        links.prepare = [&leases](const std::string& toDest, const std::string& peerName) {
            return leases.prepare(toDest, peerName);
        };
        links.openStream
            = [&leases](const std::string& toDest, const std::chrono::seconds timeout) {
                  return leases.openStream(toDest, timeout);
              };
        links.lookup = [&leases](const std::string& toDest) { return leases.lookup(toDest); };
        links.keepOwn = [&leases](const std::string& toDest) { leases.keepOwn(toDest); };
        links.release = [&leases](const std::string& toDest) { leases.release(toDest); };
    }
    if (outbound_->local.serves && outbound_->local.open) {
        links.prepare = [local = outbound_->local, overI2p = std::move(links.prepare)](
                            const std::string& toDest, const std::string& peerName) {
            return local.serves(toDest) || (overI2p && overI2p(toDest, peerName));
        };
        links.openStream = [local = outbound_->local, overI2p = std::move(links.openStream)](
                               const std::string& toDest, const std::chrono::seconds timeout) {
            return local.serves(toDest) ? local.open(toDest) : overI2p(toDest, timeout);
        };
    }
    links.newerLeaseSet = [found = newerLeaseSets_, news = courierNews_](
                              const std::string& toDest) {
        {
            const std::lock_guard<std::mutex> lock(found->mutex);
            found->dests.insert(toDest);
        }
        (*news)();
    };
    links.ownMailbox = [mailbox = ownMailboxLink(contactFetchContext(), client_->wireLogHandle()),
                           told = serverAnswered_](const Letter& letter) {
        std::optional<DeliveryOutcome> outcome = mailbox(letter);
        if (outcome.has_value()) {
            tellServerAnswered(*told);
        }
        return outcome;
    };
    links.admits = [book = passBook_](const std::string& handle) { return book->admits(handle); };
    links.silentSince = [queue = settledQueue_, news = courierNews_](const std::uint64_t seq, const std::int64_t sinceMs) {
        {
            const std::lock_guard<std::mutex> held(queue->mutex);
            queue->silent.emplace_back(seq, sinceMs);
        }
        (*news)();
    };
    CourierTimings timings = outbound_->timings;
    timings.utcNow = epochClock_;
    outbound_->courier = std::make_unique<OutboundCourier>(std::move(links),
        [queue = settledQueue_, news = courierNews_](
            const std::uint64_t seq, const DeliveryOutcome& outcome) {
            {
                const std::lock_guard<std::mutex> held(queue->mutex);
                queue->settled.emplace_back(seq, outcome);
            }
            (*news)();
        },
        timings, outbound_->workers);
    for (const auto& [seq, entry] : outbox_) {
        if (!entry.givenUp) {
            outbound_->courier->submit(letterFor(seq, entry), loggedWatch(entry, {}));
        }
    }
    for (const auto& [seq, watches] : heldWatches_) {
        for (const DeliveryWatch& watch : watches) {
            attachLocked(seq, watch);
        }
    }
    heldWatches_.clear();
}

void Session::stopCourier()
{
    const std::lock_guard<std::mutex> lock(outbound_->mutex);
    if (outbound_->leases) {
        outbound_->leases->stop();
    }
    if (outbound_->courier) {
        outbound_->courier->stop();
        for (auto& [seq, entry] : outbox_) {
            entry.mayHaveLeft = outbound_->courier->mayHaveLeft(seq);
        }
    }
    outbound_->courier.reset();
    outbound_->leases.reset();
}

void Session::tellCourier(const std::function<void(OutboundCourier&)>& tell)
{
    const std::lock_guard<std::mutex> lock(outbound_->mutex);
    if (outbound_->courier) {
        tell(*outbound_->courier);
    }
}

void Session::loadOutbox()
{
    for (const std::string& row : db_->namesFrom(kOutboxEntryPrefix)) {
        const std::uint64_t seq = std::stoull(row.substr(kOutboxEntryPrefix.size()));
        outboxNext_ = std::max(outboxNext_, seq);
        OutboxEntry entry = outboxEntryFrom(db_->get(row).value());
        entry.mayHaveLeft = true;
        if (!entry.own && contacts_.count(entry.peer) == 0 && !entry.departed.has_value()) {
            bazarish::log::warn("a {} to a removed contact was withdrawn", entry.kind);
            db_->erase(row);
            continue;
        }
        if (entry.own && !entry.toDevice.empty() && !ownSealing_.contains(entry.toDevice)) {
            bazarish::log::warn("a {} to a revoked device was withdrawn", entry.kind);
            db_->erase(row);
            continue;
        }
        outbox_.emplace(seq, std::move(entry));
    }
}

void Session::eraseOutboxEntry(const std::uint64_t seq)
{
    outbox_.erase(seq);
    db_->erase(kOutboxEntryPrefix + std::to_string(seq));
}

std::optional<std::uint64_t> Session::queuedLetter(const std::string& peerFingerprint,
    const std::function<bool(const OutboxEntry&)>& matches) const
{
    for (const auto& [seq, entry] : outbox_) {
        if (entry.peer == peerFingerprint && matches(entry)) {
            return seq;
        }
    }
    return std::nullopt;
}

bool Session::letterWaits() const
{
    return std::any_of(outbox_.begin(), outbox_.end(), [](const auto& held) { return !held.second.givenUp; });
}

bool Session::bootstrapQueued(const std::string& peerFingerprint) const
{
    return queuedLetter(peerFingerprint, [](const OutboxEntry& entry) { return entry.establishes && !entry.givenUp; })
        .has_value();
}

std::string Session::avatarDigest() const
{
    Bytes described(avatarMime_.begin(), avatarMime_.end());
    described.insert(described.end(), avatar_.begin(), avatar_.end());
    return toHex(sha256(described));
}

std::string Session::statusDigest() const
{
    return toHex(sha256(Bytes(status_.begin(), status_.end())));
}

void Session::withdrawDeliveries(const std::string& peerFingerprint)
{
    settleDeliveries();
    tellCourier(
        [&peerFingerprint](OutboundCourier& courier) { courier.withdraw(peerFingerprint); });
    std::vector<std::uint64_t> withdrawn;
    for (const auto& [seq, entry] : outbox_) {
        if (entry.peer == peerFingerprint && !entry.own) {
            withdrawn.push_back(seq);
        }
    }
    DeliveryOutcome outcome;
    outcome.reason = NotStored::eWithdrawn;
    outcome.errorMessage = kWithdrawnMessage;
    for (const std::uint64_t seq : withdrawn) {
        for (const DeliveryWatch& watch : heldWatches_[seq]) {
            if (watch.onOutcome) {
                watch.onOutcome(outcome);
            }
        }
        heldWatches_.erase(seq);
        eraseOutboxEntry(seq);
    }
}

bool Session::watchDelivery(
    const std::string& peerFingerprint, const std::string& messageId, const DeliveryWatch& watch)
{
    std::vector<std::uint64_t> carrying;
    for (const auto& [seq, entry] : outbox_) {
        if (entry.peer == peerFingerprint && !entry.givenUp
            && std::find(entry.ids.begin(), entry.ids.end(), messageId) != entry.ids.end()) {
            carrying.push_back(seq);
        }
    }
    if (carrying.empty()) {
        return false;
    }
    const std::vector<DeliveryWatch> watches = splitWatch(watch, carrying.size());
    for (std::size_t i = 0; i < carrying.size(); ++i) {
        attachWatch(carrying[i], watches[i]);
    }
    return true;
}

bool Session::withdrawUndelivered(const std::string& peerFingerprint, const std::string& messageId)
{
    settleDeliveries();
    std::vector<std::uint64_t> carrying;
    for (const auto& [seq, entry] : outbox_) {
        if (!entry.own && entry.peer == peerFingerprint && !entry.givenUp
            && std::find(entry.ids.begin(), entry.ids.end(), messageId) != entry.ids.end()) {
            carrying.push_back(seq);
        }
    }
    if (carrying.empty()) {
        return false;
    }
    bool unreachable = true;
    for (const std::uint64_t seq : carrying) {
        // A letter packed with other messages, or with our agreement to the contact, still has to go.
        if (outbox_.at(seq).ids.size() != 1 || outbox_.at(seq).establishes) {
            unreachable = false;
            continue;
        }
        Withdrawal withdrawn = outbox_.at(seq).mayHaveLeft ? Withdrawal::eMayHaveArrived : Withdrawal::eUnsent;
        tellCourier([seq, &withdrawn](OutboundCourier& courier) { withdrawn = courier.withdrawLetter(seq); });
        unreachable = unreachable && withdrawn == Withdrawal::eUnsent;
        if (withdrawn == Withdrawal::eInFlight) {
            continue;
        }
        heldWatches_.erase(seq);
        eraseOutboxEntry(seq);
    }
    db_->dropOverwritten();
    return unreachable;
}

bool Session::rewriteUndelivered(const std::string& peerFingerprint, const std::string& messageId,
    const std::string& text, const InlineKeyboard& keyboard, const DeliveryWatch& watch)
{
    settleDeliveries();
    std::optional<std::uint64_t> carrying;
    for (const auto& [seq, entry] : outbox_) {
        if (!entry.own && entry.peer == peerFingerprint && !entry.givenUp
            && std::find(entry.ids.begin(), entry.ids.end(), messageId) != entry.ids.end()) {
            if (carrying.has_value()) {
                return false;
            }
            carrying = seq;
        }
    }
    if (!carrying.has_value() || outbox_.at(*carrying).ids.size() != 1) {
        return false;
    }
    std::vector<nlohmann::json> items = decodedBody(outbox_.at(*carrying).plain);
    const JsonWipe itemsWiped(items);
    nlohmann::json& inner = items.front();
    const std::string rewrittenType = inner.value("type", std::string());
    if ((rewrittenType != kTypeText && rewrittenType != kTypeImage && rewrittenType != kTypeFile)
        || inner.value("id", std::string()) != messageId) {
        return false;
    }
    const auto rewrite = [&text, &keyboard](nlohmann::json& message) {
        if (message.value("type", std::string()) != kTypeText) {
            if (text.empty()) {
                message.erase("text");
            } else {
                message["text"] = text;
            }
            return;
        }
        message["text"] = text;
        if (!keyboard.empty() || message.contains("keyboard")) {
            message["keyboard"] = keyboardToJson(keyboard);
        }
    };
    const std::uint64_t seq = *carrying;
    OutboxEntry& held = outbox_.at(seq);
    OutboxEntry entry = held;
    rewrite(inner);
    inner.erase(kAuthorshipField);
    signForContact(inner, entry.peer);
    for (nlohmann::json& echoed : entry.echoes) {
        if (echoed.value("id", std::string()) == messageId) {
            rewrite(echoed);
        }
    }
    OPENSSL_cleanse(entry.plain.data(), entry.plain.size());
    entry.plain = encodedBatch(items);
    if (entry.plain.size() + kHybridSealOverheadBytes > kMaxMessagePayloadBytes) {
        throw std::runtime_error("the edited message is too large to send - send it as a file");
    }
    bool unsent = !held.mayHaveLeft;
    bool carried = false;
    tellCourier([&](OutboundCourier& courier) {
        carried = true;
        unsent = courier.rewriteUnsent(letterFor(seq, entry), loggedWatch(entry, watch));
    });
    if (!unsent) {
        return false;
    }
    if (!carried) {
        heldWatches_[seq] = {watch};
    }
    db_->put(kOutboxEntryPrefix + std::to_string(seq), outboxEntryBytes(entry));
    OPENSSL_cleanse(held.plain.data(), held.plain.size());
    held = std::move(entry);
    db_->dropOverwritten();
    return true;
}

void Session::withdrawSelfDeliveriesTo(const std::string& device)
{
    settleDeliveries();
    std::vector<std::uint64_t> withdrawn;
    for (const auto& [seq, entry] : outbox_) {
        if (entry.own && entry.toDevice == device) {
            withdrawn.push_back(seq);
        }
    }
    DeliveryOutcome outcome;
    outcome.reason = NotStored::eWithdrawn;
    outcome.errorMessage = kWithdrawnMessage;
    for (const std::uint64_t seq : withdrawn) {
        tellCourier([seq](OutboundCourier& courier) { courier.forget(seq); });
        for (const DeliveryWatch& watch : heldWatches_[seq]) {
            if (watch.onOutcome) {
                watch.onOutcome(outcome);
            }
        }
        heldWatches_.erase(seq);
        eraseOutboxEntry(seq);
    }
}

void Session::attachWatch(const std::uint64_t seq, const DeliveryWatch& watch)
{
    const std::lock_guard<std::mutex> lock(outbound_->mutex);
    if (!outbound_->courier) {
        heldWatches_[seq].push_back(watch);
        return;
    }
    attachLocked(seq, watch);
}

void Session::attachLocked(const std::uint64_t seq, const DeliveryWatch& watch)
{
    // Every letter of the outbox is handed to the courier it builds, so it knows them all.
    if (!outbound_->courier->attach(seq, watch)) {
        throw std::logic_error("the courier does not hold a letter the outbox holds");
    }
}

void Session::applySettled(const std::uint64_t seq, const DeliveryOutcome& outcome)
{
    tellCourier([seq](OutboundCourier& courier) { courier.forget(seq); });
    const auto found = outbox_.find(seq);
    if (found == outbox_.end()) {
        return;
    }
    if (outcome.reason == NotStored::eUnreachable && !outcome.stored && !found->second.own
        && serviceLetter(found->second.kind) && contacts_.contains(found->second.peer)) {
        found->second.givenUp = true;
        heldWatches_.erase(seq);
        db_->put(kOutboxEntryPrefix + std::to_string(seq), outboxEntryBytes(found->second));
        tellUnsent(found->second.peer);
        return;
    }
    const OutboxEntry entry = std::move(found->second);
    outbox_.erase(found);
    heldWatches_.erase(seq);
    applyOutcome(entry, outcome);
    // Last: a letter whose consequences were cut short is delivered again, and its recipient's server knows it.
    db_->erase(kOutboxEntryPrefix + std::to_string(seq));
}

void Session::applyOutcome(const OutboxEntry& entry, const DeliveryOutcome& outcome)
{
    if (!outcome.stored) {
        const std::string reason
            = outcome.errorCode.empty() ? outcome.errorMessage : outcome.errorCode;
        if (entry.establishes) {
            bazarish::log::warn("the acceptance for {} was refused ({}): the request stands",
                bazarish::log::redact(entry.peer), reason);
        }
        if (entry.terms.tellsRouting && routingFanoutSink_) {
            routingFanoutSink_(entry.peer, false);
        }
        return;
    }
    const auto contact = contacts_.find(entry.peer);
    if (entry.establishes && contact != contacts_.end() && !contact->second.issuedToThem) {
        contact->second.issuedToThem = true;
        persistContacts();
        try {
            sendSelf({
                {"type", "device.contact-accepted"},
                {"peer", entry.peer},
            });
        } catch (const std::exception& error) {
            bazarish::log::warn("contact-accept self-sync failed: {}", error.what());
        }
        maybeSendAvatarToContact(entry.peer);
        maybeSendStatusToContact(entry.peer);
        offerPresenceSchedule(entry.peer);
        sendActiveStoriesTo(entry.peer);
    }
    if (outcome.carriedRouting || entry.terms.tellsRouting || entry.establishes) {
        noteExchange(entry.peer);
    }
    if (entry.terms.tellsRouting) {
        dropFromRoutingFanout(entry.peer);
        if (routingFanoutSink_) {
            routingFanoutSink_(entry.peer, true);
        }
    }
    if (entry.terms.epochsThrough != 0 && contact != contacts_.end()) {
        contact->second.epochsSentThrough
            = std::max(contact->second.epochsSentThrough, entry.terms.epochsThrough);
        persistContacts();
    }
    if (entry.terms.scheduleThrough != 0 && contact != contacts_.end()) {
        contact->second.presenceSentThrough
            = std::max(contact->second.presenceSentThrough, entry.terms.scheduleThrough);
        persistContacts();
        bazarish::log::info("presence: our schedule through {} reached {}",
            presenceDayText(entry.terms.scheduleThrough), bazarish::log::redact(entry.peer));
    }
    if (!entry.terms.avatarDigest.empty() && contact != contacts_.end()
        && entry.terms.avatarDigest == avatarDigest()) {
        contact->second.avatarSentToPeer = true;
        persistContacts();
    }
    if (!entry.terms.statusDigest.empty() && contact != contacts_.end()
        && entry.terms.statusDigest == statusDigest()) {
        contact->second.statusSentToPeer = true;
        persistContacts();
    }
    for (const nlohmann::json& echoed : entry.echoes) {
        try {
            echoSentToSelf(entry.peer, echoed);
        } catch (const std::exception& error) {
            bazarish::log::warn(
                "could not echo what was sent to our own devices: {}", error.what());
        }
    }
}

void Session::setOutboundAddressing(const OutboundAddressing addressing)
{
    const std::lock_guard<std::mutex> lock(outbound_->mutex);
    outbound_->addressing = addressing;
    if (outbound_->leases) {
        outbound_->leases->setAddressing(addressing);
    }
}

void Session::setDeliveryWorkers(const std::size_t workers)
{
    const std::lock_guard<std::mutex> lock(outbound_->mutex);
    outbound_->workers = workers;
}

void Session::setOutboundLinks(OutboundCourier::Links links, const CourierTimings timings)
{
    stopCourier();
    const std::lock_guard<std::mutex> lock(outbound_->mutex);
    outbound_->links = std::move(links);
    outbound_->timings = timings;
}

void Session::setLocalRoutes(LocalRoutes routes)
{
    stopCourier();
    const std::lock_guard<std::mutex> lock(outbound_->mutex);
    outbound_->local = std::move(routes);
}

void Session::setSwitchedOff(const bool off)
{
    switchedOff_ = off || deviceRevoked_;
    if (switchedOff_) {
        stopCourier();
        dropErrands(Dropped::eTold);
    }
    if (torrents_ != nullptr) {
        torrents_->setSwitchedOff(switchedOff_);
    }
}

void Session::noteDeviceRevoked()
{
    if (deviceRevoked_) {
        return;
    }
    deviceRevoked_ = true;
    db_->putText(kDeviceRevokedRow, "revoked");
    bazarish::log::warn("the server refused this device as revoked: the account stays off here");
    setSwitchedOff(true);
}

void Session::onDeviceRevoked(std::function<void()> tell)
{
    revokedWatch_->onRevoked(std::move(tell));
    client_->onDeviceRevoked([revoked = revokedWatch_]() { revoked->revoked(); });
}

void Session::setFetchTransport(FetchTransport transport)
{
    fetchTransportOverride_ = std::move(transport);
}

std::shared_ptr<registry::HeadFloor> Session::registryFloor() const
{
    return registryFloorIn(i2pDirFor(accountPath_));
}

Session::ContactFetchContext Session::contactFetchContext() const
{
    ContactFetchContext ctx;
    ctx.deviceSigningPem = client_->credential().signing().privatePem();
    ctx.deviceCert = client_->credential().certDer();
    ctx.endpoint = endpoint();
    ctx.i2pDataDir = i2pDirFor(accountPath_);
    ctx.registry = registryLinkMaker_;
    ctx.registryFloor = registryFloor();
    ctx.privacy = tunnelPrivacy();
    ctx.accountLabel = accountLabel();
    ctx.transport = fetchTransportOverride_;
    ctx.keptMail = keptMail_;
    ctx.devices = devicesWatch_;
    ctx.revoked = revokedWatch_;
    return ctx;
}

std::unique_ptr<Client> Session::makeEventClient(const ContactFetchContext& context)
{
    std::unique_ptr<Client> waiter = std::make_unique<Client>(
        DeviceCredential(Identity::fromPrivatePem(context.deviceSigningPem), context.deviceCert),
        context.endpoint, context.i2pDataDir);
    waiter->setAccountLabel(context.accountLabel);
    if (context.revoked) {
        waiter->onDeviceRevoked([revoked = context.revoked]() { revoked->revoked(); });
    }
    return waiter;
}

std::vector<std::string> Session::heldBack(const KeptMail& kept, const TakenMail& taken)
{
    std::set<std::string> ids = taken.ids();
    for (const std::string& id : kept.ids()) {
        ids.insert(id);
    }
    return {ids.begin(), ids.end()};
}

std::vector<PendingEntry> Session::waitForMail(Client& waiter, const Client::MailWait wait,
    const KeptMail& kept, DevicesWatch& devices, const TakenMail& taken)
{
    std::vector<PendingEntry> waiting = waiter.waitForPending(wait, heldBack(kept, taken), devices.told());
    if (const std::optional<std::uint64_t> version = waiter.lastDevicesVersion(); version.has_value()) {
        devices.saw(*version);
    }
    const std::set<std::string> unacknowledged = taken.ids();
    std::erase_if(waiting, [&kept, &unacknowledged](const PendingEntry& entry) {
        return kept.holds(entry.id) || unacknowledged.contains(entry.id);
    });
    return waiting;
}

std::optional<std::uint64_t> DevicesWatch::held() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return held_;
}

std::optional<std::uint64_t> DevicesWatch::told() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return seen_;
}

void DevicesWatch::refuse(const std::uint64_t version)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    seen_ = version;
    refused_ = version;
}

void DevicesWatch::hold(const std::uint64_t version)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    held_ = version;
    seen_ = version;
}

void DevicesWatch::saw(const std::uint64_t version)
{
    std::function<void()> tell;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (seen_ == version) {
            return;
        }
        seen_ = version;
        if (held_ == seen_) {
            return;
        }
        tell = tell_;
    }
    if (tell) {
        tell();
    }
}

bool DevicesWatch::moved() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return seen_ != held_ && seen_ != refused_;
}

void DevicesWatch::onMoved(std::function<void()> tell)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    tell_ = std::move(tell);
}

void RevokedWatch::onRevoked(std::function<void()> tell)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    tell_ = std::move(tell);
}

void RevokedWatch::revoked() const
{
    std::function<void()> tell;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        tell = tell_;
    }
    if (tell) {
        tell();
    }
}

Session::ContactCardResolved Session::resolveContactCard(const ContactFetchContext& context,
    const ContactCardRequest& request, const std::function<void(CardStep)>& onStep)
{
    ContactCardResolved out;
    out.introText = request.introText;
    out.requestId = request.requestId;
    const auto started = std::chrono::steady_clock::now();
    const auto elapsedMs = [started]() -> long long {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - started)
            .count();
    };
    bazarish::log::info(
        "contact-add: resolving card off-thread (byAlias={})...", request.byAlias);
    std::optional<AliasQuery> alias;
    std::optional<Descriptor> invite;
    try {
        if (request.byAlias) {
            alias = parseAliasQuery(request.uriOrAlias);
        } else {
            invite = parseDescriptor(request.uriOrAlias);
        }
    } catch (const std::exception& error) {
        out.error = error.what();
        out.cause = localCause(
            request.byAlias ? LocalFailure::eInvalidAlias : LocalFailure::eInvalidInvite);
        bazarish::log::info("contact-add: the request does not read: {}", error.what());
        return out;
    }
    out.failedAt = request.byAlias ? CardStep::eLookingUpAlias : CardStep::eFetchingCard;
    const auto step = [&onStep, &out](const CardStep reached) {
        out.failedAt = reached;
        onStep(reached);
    };
    try {
        Client fetchClient(
            DeviceCredential(Identity::fromPrivatePem(context.deviceSigningPem), context.deviceCert),
            context.endpoint, context.i2pDataDir);
        const FetchTransport transport = context.transport
            ? context.transport
            : FetchTransport([&context](const std::string& toDest, const std::string& op,
                                 const Bytes& sealed) -> FetchOutcome {
                  return federationFetchOverI2p(readySharedI2pRouter(), toDest, op, sealed,
                      context.privacy, context.accountLabel);
              });

        if (alias.has_value()) {
            step(CardStep::eLookingUpAlias);
            const registry::RegistryLink link = context.registry
                ? context.registry()
                : registryLinkOverI2p(readySharedI2pRouter(), context.privacy, context.accountLabel,
                    context.registryFloor);
            const registry::NameAnswer found
                = registry::resolveName(*alias, link.readHosts, link.get, link.root, link.clock(), *link.floor);
            if (found.state != registry::NameState::eDescriptor) {
                throw AliasUnknown(found.state == registry::NameState::eFree ? "no one holds this alias"
                                                                             : "this alias points nowhere");
            }
            const Descriptor descriptor = parseDescriptor(found.descriptor);
            step(CardStep::eFetchingCard);
            out.info = fetchClient.fetchCard(descriptor, transport);
            out.fingerprint = descriptor.fingerprint;
            out.displayName = safeContactName(alias->name);
        } else {
            step(CardStep::eFetchingCard);
            out.info = fetchClient.fetchCard(*invite, transport);
            out.fingerprint = invite->fingerprint;
            out.displayName = safeContactName(invite->name);
        }
        out.ok = true;
        bazarish::log::info("contact-add: card resolved off-thread in {} ms", elapsedMs());
    } catch (const AliasUnknown& error) {
        out.error = error.what();
        out.aliasUnknown = true;
        bazarish::log::info("contact-add: no such alias after {} ms", elapsedMs());
    } catch (const std::exception& error) {
        out.error = error.what();
        out.cause = causeOf(error);
        out.ok = false;
        bazarish::log::warn(
            "contact-add: resolve failed off-thread after {} ms: {}", elapsedMs(), error.what());
    }
    return out;
}

std::string Session::commitContactAdd(
    const ContactCardResolved& resolved, const DeliveryWatch& watch)
{
    noteChosenName(resolved.fingerprint, resolved.displayName);
    recordRequestedContact(
        resolved.fingerprint, resolved.info, resolved.introText, resolved.displayName);
    sendContactRequest(resolved.fingerprint,
        resolved.requestId.empty() ? toHex(randomBytes(kRequestIdBytes)) : resolved.requestId,
        resolved.introText, watch);
    return resolved.fingerprint;
}

bool Session::contactAwaitsAnswer(const std::string& peerFingerprint) const
{
    const auto found = contacts_.find(peerFingerprint);
    return found != contacts_.end() && found->second.issuedToThem
        && found->second.sendPass.empty();
}

void Session::settleContactRequest(
    const std::string& peerFingerprint, const DeliveryOutcome& outcome)
{
    if (outcome.stored) {
        return;
    }
    forgetUnansweredContact(peerFingerprint);
}

void Session::forgetUnansweredContact(const std::string& peerFingerprint)
{
    if (contactAwaitsAnswer(peerFingerprint)) {
        removeContact(peerFingerprint);
    }
}

std::vector<Session::PendingContactAdd> Session::pendingContactAdds() const
{
    std::vector<PendingContactAdd> pending;
    const nlohmann::json stored = db_->document(kPendingAddsKey);
    for (const auto& [opId, entry] : stored.items()) {
        PendingContactAdd add;
        add.opId = opId;
        add.request.byAlias = entry.at("byAlias").get<bool>();
        add.request.uriOrAlias = entry.at("uriOrAlias").get<std::string>();
        add.request.introText = entry.at("intro").get<std::string>();
        add.request.requestId = entry.at("requestId").get<std::string>();
        pending.push_back(std::move(add));
    }
    return pending;
}

void Session::noteChosenName(const std::string& peerFingerprint, const std::string& name)
{
    if (peerFingerprint.empty() || name.empty()) {
        return;
    }
    nlohmann::json stored = db_->document(kChosenNamesKey);
    stored[peerFingerprint] = name;
    db_->putDocument(kChosenNamesKey, stored);
}

std::string Session::chosenName(const std::string& peerFingerprint) const
{
    return db_->document(kChosenNamesKey).value(peerFingerprint, std::string());
}

void Session::forgetChosenName(const std::string& peerFingerprint)
{
    nlohmann::json stored = db_->document(kChosenNamesKey);
    if (stored.erase(peerFingerprint) > 0) {
        db_->putDocument(kChosenNamesKey, stored);
    }
}

void Session::notePendingContactAdd(const PendingContactAdd& pending)
{
    nlohmann::json stored = db_->document(kPendingAddsKey);
    stored[pending.opId] = {{"byAlias", pending.request.byAlias},
        {"uriOrAlias", pending.request.uriOrAlias}, {"intro", pending.request.introText},
        {"requestId", pending.request.requestId}};
    db_->putDocument(kPendingAddsKey, stored);
}

void Session::forgetPendingContactAdd(const std::string& opId)
{
    nlohmann::json stored = db_->document(kPendingAddsKey);
    if (stored.erase(opId) > 0) {
        db_->putDocument(kPendingAddsKey, stored);
    }
}

void Session::setRegistryLinkMaker(RegistryLinkMaker maker)
{
    registryLinkMaker_ = std::move(maker);
}

// Recorded before the request leaves: an unconfirmed request may still be answered.
void Session::recordRequestedContact(const std::string& peerFingerprint,
    const ContactInfo& info, const std::string& text, const std::string& displayName)
{
    if (info.card.fingerprint() != peerFingerprint) {
        throw std::runtime_error("contact lookup returned a different user");
    }
    if (contacts_.find(peerFingerprint) != contacts_.end()) {
        throw std::runtime_error("they are already in your contacts");
    }
    if (text.size() > kMaxContactGreetingBytes) {
        throw std::runtime_error("the introduction may be at most "
            + std::to_string(kMaxContactGreetingBytes) + " bytes");
    }
    const Key peerServingKey = info.card.servingSealingKey();
    validateB33I2pHost(info.card.dest);
    const std::vector<EpochPublic> epochs = mergedEpochs({}, info.card.epochs, epochClock_());
    if (!epochFor(epochs, epochClock_()).has_value()) {
        throw std::runtime_error("their card names no key for this month: ask them to open Bazarish");
    }

    Contact& contact = contacts_[peerFingerprint];
    contact.kind = info.card.kind;
    contact.dest = info.card.dest;
    contact.cardKey = info.cardKey;
    contact.epochs = epochs;
    contact.servingSealingB64 = toBase64(peerServingKey.publicDer());
    contact.devices = DeviceBook();
    contact.devices.take({}, info.card.revocation);
    contact.card = info.cardDer;
    contact.issuedToThem = true;
    if (!displayName.empty()) {
        contact.displayName = safeContactName(displayName);
        forgetChosenName(peerFingerprint);
    }
    persistContacts();
    shareContactWithDevices(peerFingerprint);
}

void Session::shareContactWithDevices(const std::string& peerFingerprint)
{
    nlohmann::json entry = contactBookEntry(peerFingerprint, contacts_.at(peerFingerprint));
    if (encodedBody(entry).size() > kContactBookChunkBytes) {
        entry.erase("avatar");
    }
    try {
        submitSignedToSelf(envelope("device.contact", toHex(randomBytes(16)), {
            {"contact", entry},
        }), "device.contact");
    } catch (const std::exception& error) {
        bazarish::log::warn("a new contact did not reach this account's other devices: {}",
            error.what());
    }
}

void Session::sendContactRequest(const std::string& peerFingerprint,
    const std::string& requestId, const std::string& text, const DeliveryWatch& watch)
{
    const auto found = contacts_.find(peerFingerprint);
    if (found == contacts_.end()) {
        throw std::runtime_error("no contact to send a request to: " + peerFingerprint);
    }
    const std::optional<std::uint64_t> queued
        = queuedLetter(peerFingerprint, [](const OutboxEntry& entry) {
              return entry.deliveryClass == kContactDeliveryClass;
          });
    if (queued.has_value()) {
        bazarish::log::info("a contact request to {} already waits to be delivered",
            bazarish::log::redact(peerFingerprint));
        attachWatch(*queued, watch);
        return;
    }
    const std::string replyPass = givePassTo(peerFingerprint);

    const nlohmann::json payload = envelope("contact.request", requestId, {
        {"text", text},
        {"dn", name_},
        {"bootstrap", bootstrapBlock(replyPass)},
    });
    nlohmann::json request = payload;
    request[kKnowsField] = nlohmann::json::array();
    signAuthorship(request, client_->credential(), /*withCert=*/true, peerFingerprint);
    OutboxEntry entry;
    entry.peer = peerFingerprint;
    entry.deliveryClass = kContactDeliveryClass;
    entry.deliveryId = deliveryIdFor(requestId, peerFingerprint);
    entry.plain = encodedBody(request);
    entry.kind = "contact.request";
    entry.ids = {requestId};
    entry.terms.epochsThrough = cardEpochs().back().n;
    deliver(std::move(entry), watch);
}

void Session::acceptContactRequest(const std::string& peerFingerprint)
{
    if (queuedLetter(peerFingerprint, [](const OutboxEntry& entry) { return entry.establishes && entry.givenUp; })) {
        retryUnsent(peerFingerprint);
        return;
    }
    const auto existing = contacts_.find(peerFingerprint);
    if (existing != contacts_.end()
        && (existing->second.issuedToThem || bootstrapQueued(peerFingerprint))) {
        bazarish::log::info("contact request from {} was already agreed to",
            bazarish::log::redact(peerFingerprint));
        return;
    }
    nlohmann::json inner = envelope("contact.accept", newMessageId(), {
        {"dn", name_},
    });
    sendContent(peerFingerprint, std::move(inner), {}, /*establishOnFirstReply=*/true);
}

void Session::sendMessage(const std::string& peerFingerprint, const std::string& text,
    const std::string& e2eId, const DeliveryWatch& watch, const std::string& replyTo,
    const bool forwarded, const std::string& after, const std::string& story)
{
    if (story.size() > kMaxMessageIdBytes) {
        throw std::invalid_argument("a story is named by its id, at most "
            + std::to_string(kMaxMessageIdBytes) + " bytes");
    }
    nlohmann::json inner = envelope("text", e2eId.empty() ? newMessageId() : e2eId, {
        {"text", text},
    });
    if (!story.empty()) {
        inner["story"] = story;
    }
    addReferences(inner, replyTo, forwarded, after);
    sendContent(peerFingerprint, std::move(inner), watch, /*establishOnFirstReply=*/true, userAct());
}

void Session::sendFile(const std::string& peerFingerprint, const std::string& location,
    const std::string& e2eId, const DeliveryWatch& watch, const std::string& replyTo,
    const bool forwarded, const std::string& after, const MediaExtras& extras, const std::string& key)
{
    const std::string name = files_->name(location);
    if (key.empty() && name.size() <= kMaxMediaNameBytes && !fs::is_directory(pathFromUtf8(location))
        && !files_->isTree(location)) {
        const std::unique_ptr<FileInput> input = files_->open(location);
        Bytes whole;
        std::array<unsigned char, kHashChunkBytes> buffer{};
        for (std::size_t got = input->read(buffer); got > 0 && whole.size() <= kMaxMediaBytes;
             got = input->read(buffer)) {
            whole.insert(whole.end(), buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(got));
        }
        if (whole.size() <= kMaxMediaBytes) {
            sendFileBytes(peerFingerprint, name, whole, e2eId, watch, replyTo, forwarded, after,
                MediaExtras{extras.text, extras.partOf, {}});
            return;
        }
    }
    if (key.empty()) {
        throw std::invalid_argument("a file shared as a torrent comes with its key");
    }
    announceTransfer(kTypeFile, peerFingerprint, location, e2eId, watch, replyTo, forwarded, after, extras,
        SecretBytes(fromHex(key)));
}

void Session::sendPicture(const std::string& peerFingerprint, const Bytes& bytes,
    const std::string& name, const std::string& mime, const std::string& e2eId,
    const DeliveryWatch& watch, const std::string& replyTo, const bool forwarded, const std::string& after,
    const MediaExtras& extras)
{
    if (bytes.empty()) {
        throw std::runtime_error("the picture is empty");
    }
    if (bytes.size() > kMaxPictureBytes) {
        throw std::invalid_argument(
            "a picture is at most " + std::to_string(kMaxPictureBytes) + " bytes");
    }
    if (name.size() > kMaxMediaNameBytes || mime.size() > kMaxMediaMimeBytes) {
        throw std::invalid_argument("a picture's name and type are at most "
            + std::to_string(kMaxMediaNameBytes) + " bytes each");
    }

    const std::string id = e2eId.empty() ? newMessageId() : e2eId;
    nlohmann::json inner = envelope(kTypeImage, id, {{"image", imageBody(name, mime, bytes)}});
    addMediaExtras(inner, bytes.size(), extras);
    addReferences(inner, replyTo, forwarded, after);
    putPicture(id, bytes);
    sendContent(peerFingerprint, std::move(inner), watch, /*establishOnFirstReply=*/true, userAct());
}

void Session::sendVoice(const std::string& peerFingerprint, const Bytes& opus,
    const std::int64_t durationMs, const std::string& e2eId,
    const DeliveryWatch& watch, const std::string& replyTo, const bool forwarded, const std::string& after)
{
    if (opus.empty()) {
        throw std::runtime_error("there is nothing recorded to send");
    }
    if (opus.size() > kMaxVoiceBytes) {
        throw std::invalid_argument(
            "a voice message is at most " + std::to_string(kMaxVoiceBytes) + " bytes");
    }
    const std::string id = e2eId.empty() ? newMessageId() : e2eId;
    putVoice(id, opus);

    nlohmann::json inner = envelope(kTypeAudio, id, {{"audio", audioBody(durationMs, opus)}});
    addReferences(inner, replyTo, forwarded, after);
    sendContent(peerFingerprint, std::move(inner), watch, /*establishOnFirstReply=*/true, userAct());
}

void Session::setGroupBlockSource(GroupBlockSource source)
{
    groupBlockSource_ = std::move(source);
}

nlohmann::json Session::relayedEnvelope(const RelayedPost& post) const
{
    nlohmann::json inner = relayedEnvelopeFrom(fingerprint(), post);
    inner["group"] = nlohmann::json::object();
    if (post.history) {
        inner["group"]["history"] = groupHistoryToJson(*post.history);
    }
    return inner;
}

void Session::relayPosts(const std::string& peerFingerprint,
    const std::vector<RelayedPost>& posts, const DeliveryWatch& watch)
{
    std::vector<nlohmann::json> items;
    for (const RelayedPost& post : posts) {
        if (post.kind == RelayKind::eDelete) {
            unsend(post.ref);
        }
        items.push_back(relayedEnvelope(post));
    }
    sendContents(peerFingerprint, std::move(items), watch);
}

RelayFitter Session::relayFitter() const
{
    const std::shared_ptr<const DeviceCredential> device
        = std::make_shared<const DeviceCredential>(client_->credential().copy());
    return [device](const std::vector<RelayedPost>& posts) {
        return relayFittingFor(*device, posts);
    };
}

void Session::sendGroupState(const std::string& peerFingerprint, const DeliveryWatch& watch)
{
    sendContent(peerFingerprint, envelope(kTypeGroupState, newMessageId(), nlohmann::json::object()), watch);
}

void Session::askGroupMembers(const std::string& hostFingerprint)
{
    sendContent(hostFingerprint,
        envelope(kTypeGroupMembersAsk, newMessageId(), nlohmann::json::object()), {});
}

void Session::sendFileBytes(const std::string& peerFingerprint, const std::string& name,
    const Bytes& bytes, const std::string& e2eId, const DeliveryWatch& watch,
    const std::string& replyTo, const bool forwarded, const std::string& after,
    const MediaExtras& extras)
{
    if (bytes.size() > kMaxMediaBytes || name.size() > kMaxMediaNameBytes) {
        throw std::invalid_argument("a file inside a message is at most "
            + std::to_string(kMaxMediaBytes) + " bytes, its name at most "
            + std::to_string(kMaxMediaNameBytes));
    }
    const std::string id = e2eId.empty() ? newMessageId() : e2eId;
    nlohmann::json inner
        = envelope(kTypeFile, id, {{"file", fileBody(name, guessMime(pathFromUtf8(name)), bytes)}});
    addMediaExtras(inner, bytes.size(), extras);
    addReferences(inner, replyTo, forwarded, after);
    putFile(id, bytes);
    sendContent(peerFingerprint, std::move(inner), watch, /*establishOnFirstReply=*/true, userAct());
}

void Session::announceTransfer(const std::string& type, const std::string& peerFingerprint,
    const std::string& location, const std::string& e2eId,
    const DeliveryWatch& watch, const std::string& replyTo, const bool forwarded, const std::string& after,
    const MediaExtras& extras, const SecretBytes& key)
{
    const fs::path file = pathFromUtf8(location);
    const bool folder = fs::is_directory(file) || files_->isTree(location);
    const bool inPlace = fs::is_regular_file(file) || folder;
    if (!inPlace && !files_->exists(location)) {
        throw LocalError(LocalFailure::eFileUnreadable, "a file over the message limit is shared from this device");
    }
    const std::string id = e2eId.empty() ? newMessageId() : e2eId;
    const std::string name = files_->name(location);
    TorrentShelf& shelf = torrentShelf();
    PendingShare pending{peerFingerprint, type, name,
        folder ? std::string(kFolderMime) : guessMime(pathFromUtf8(name)), watch, replyTo, forwarded,
        after, extras};
    if (inPlace) {
        shelf.share(id, peerFingerprint, file, name, key);
    } else {
        shelf.shareStored(
            id, peerFingerprint, sourceAt(location), name, key, fileVault_->fileFor(id), false, TorrentReach::ePublic);
    }
    pendingShares_[id] = std::move(pending);
}

TorrentShelf::SourceFn Session::sourceAt(const std::string& location) const
{
    return [files = files_, location] { return files->stream(location); };
}

std::shared_ptr<std::istream> Session::openSource(const std::string& location, const SourceCopy copy) const
{
    if (copy == SourceCopy::eOriginal) {
        return files_->stream(location);
    }
    return readThenRemove(files_->stream(location), pathFromUtf8(location));
}

void Session::sendSharedFiles()
{
    std::vector<std::pair<std::string, std::optional<SharedFile>>> shared;
    {
        const std::lock_guard<std::mutex> lock(transfers_->mutex);
        shared.swap(transfers_->shared);
    }
    for (const auto& [id, file] : shared) {
        if (pendingStories_.contains(id)) {
            if (file.has_value()) {
                storyBuilt(id, *file);
            } else {
                pendingStories_.at(id).refusal = StoryRefusal::eNotBuilt;
                persistStories();
            }
            continue;
        }
        const auto found = pendingShares_.find(id);
        if (found == pendingShares_.end()) {
            continue;
        }
        const PendingShare pending = std::move(found->second);
        pendingShares_.erase(found);
        if (!file.has_value()) {
            continue;
        }
        const std::vector<SeedHandOff> handOffs = seedHandOffs(*file, pending.peer);
        try {
            nlohmann::json body{
                {"name", pending.name},
                {"size", file->size},
                {"sha256", file->sha256},
                {"mime", pending.mime},
                {"torrent", torrentTicketToJson(withSeeders(file->ticket, handOffs))},
            };
            if (!file->files.empty()) {
                body["files"] = folderFilesToJson(file->files);
            }
            if (!pending.extras.poster.empty()) {
                body["poster"] = nlohmann::json::binary(pending.extras.poster);
            }
            nlohmann::json inner = envelope(pending.type, id, {{"file", std::move(body)}});
            addMediaExtras(inner, 0, pending.extras);
            addReferences(inner, pending.replyTo, pending.forwarded, pending.after);
            sendContent(pending.peer, std::move(inner), pending.watch, /*establishOnFirstReply=*/true, userAct());
        } catch (const std::exception& error) {
            bazarish::log::warn("a shared file's message was not sent: {}", error.what());
            torrents_->drop(id);
            emitTransferTo(*transfers_, TransferEvent{id, pending.peer, TransferState::eFailed, 0, file->size,
                                            error.what(), TransferStage::eNone, causeOf(error)});
            continue;
        }
        handToSeeders(*file, handOffs, pending.name, pending.mime);
    }
}

void Session::askToSeed(const std::string& peerFingerprint, const std::string& infoHash)
{
    const nlohmann::json ask = envelope(kTypeFileSeed, newMessageId(), {{"infohash", infoHash}});
    const bool own = std::any_of(offeredFiles_.begin(), offeredFiles_.end(), [&](const auto& offered) {
        return offered.second.own && offered.second.ticket.infoHash == infoHash;
    });
    if (own) {
        echoSentToSelf(peerFingerprint, ask);
        return;
    }
    sendContent(peerFingerprint, ask);
}

std::optional<SeederState> Session::seederState(const std::string& peerFingerprint) const
{
    const auto found = seeders_.find(peerFingerprint);
    if (found == seeders_.end()) {
        return std::nullopt;
    }
    return found->second;
}

void Session::stopSeeding(const std::string& seederFingerprint, const std::string& infoHash)
{
    forgetSeedPlaces(seederFingerprint, [&infoHash](const std::string& held, const SeedPlace&) {
        return infoHash.empty() || held == infoHash;
    });
    sendContent(seederFingerprint, envelope(kTypeSeedStop, newMessageId(),
        infoHash.empty() ? nlohmann::json{{"all", true}} : nlohmann::json{{"infohash", infoHash}}));
}

void Session::deleteSeed(
    const std::string& seederFingerprint, const std::string& infoHash, const std::string& messageId)
{
    forgetSeedPlaces(
        seederFingerprint, [&infoHash](const std::string& held, const SeedPlace&) { return held == infoHash; });
    if (withdrawUndelivered(seederFingerprint, messageId)) {
        return;
    }
    sendContent(seederFingerprint, envelope(kTypeSeedStop, newMessageId(), {{"infohash", infoHash}}), {},
        /*establishOnFirstReply=*/false, {}, {envelope(kTypeDelete, newMessageId(), {{"ref", messageId}})});
}

void Session::sendSeederState(const std::string& peerFingerprint, const SeederState& state,
    const std::string& e2eId, const DeliveryWatch& watch)
{
    sendContent(peerFingerprint, envelope(kTypeSeederState, e2eId, seederStateToJson(state)), watch);
}

void Session::onLocalEcho(std::function<void(const IncomingMessage&)> echo)
{
    localEcho_ = std::move(echo);
}

void Session::persistSeedPlaces() const
{
    nlohmann::json stored = nlohmann::json::object();
    for (const auto& [seeder, places] : seedPlaces_) {
        for (const auto& [infoHash, place] : places) {
            stored[seeder][infoHash] = {{"host", place.host}, {"message", place.messageId}};
        }
    }
    db_->putDocument(kSeedPlacesRow, stored);
}

void Session::forgetSeedPlaces(const std::string& seeder,
    const std::function<bool(const std::string& infoHash, const SeedPlace& place)>& matches)
{
    const auto places = seedPlaces_.find(seeder);
    if (places != seedPlaces_.end()
        && std::erase_if(places->second, [&](const auto& entry) { return matches(entry.first, entry.second); }) > 0) {
        persistSeedPlaces();
    }
}

void Session::loadSeeders()
{
    const nlohmann::json heldPlaces = db_->document(kSeedPlacesRow);
    for (const auto& [seeder, places] : heldPlaces.items()) {
        for (const auto& [infoHash, place] : places.items()) {
            seedPlaces_[seeder][infoHash]
                = SeedPlace{place.at("host").get<std::string>(), place.at("message").get<std::string>()};
        }
    }
    if (!db_->has(kSeedersRow)) {
        return;
    }
    const nlohmann::json stored = parseJson(db_->text(kSeedersRow));
    for (const auto& [peer, state] : stored.items()) {
        seeders_[peer] = seederStateFromJson(state);
    }
}

void Session::persistSeeders() const
{
    nlohmann::json stored = nlohmann::json::object();
    for (const auto& [peer, state] : seeders_) {
        stored[peer] = seederStateToJson(state);
    }
    db_->putText(kSeedersRow, stored.dump());
}

bool Session::isActiveSeeder(const std::string& peerFingerprint) const
{
    const auto contact = contacts_.find(peerFingerprint);
    const auto seeder = seeders_.find(peerFingerprint);
    return contact != contacts_.end() && contact->second.kind == AccountKind::eSeeder && seeder != seeders_.end()
        && seeder->second.service == SeederService::eActive;
}

std::vector<Session::SeedHandOff> Session::seedHandOffs(const SharedFile& file, const std::string& chat) const
{
    std::vector<SeedHandOff> handOffs;
    if (file.torrentFile.empty() || file.torrentFile.size() > kMaxMediaBytes || seeders_.contains(chat)) {
        return handOffs;
    }
    for (const auto& [peer, state] : seeders_) {
        if (isActiveSeeder(peer) && file.ticket.peers.size() + handOffs.size() < kMaxSeedPeers) {
            const auto places = seedPlaces_.find(peer);
            if (places != seedPlaces_.end() && places->second.contains(file.ticket.infoHash)) {
                handOffs.push_back(SeedHandOff{peer, places->second.at(file.ticket.infoHash).host, std::nullopt});
                continue;
            }
            bazarish::i2p::Keys keys = bazarish::i2p::Keys::generate();
            const std::string host = plainLeaseSetHost(keys.publicBase64());
            handOffs.push_back(SeedHandOff{peer, host, std::move(keys)});
        }
    }
    return handOffs;
}

TorrentTicket Session::withSeeders(TorrentTicket ticket, const std::vector<SeedHandOff>& handOffs)
{
    for (const SeedHandOff& handOff : handOffs) {
        ticket.peers.push_back(handOff.host);
    }
    return ticket;
}

void Session::handToSeeders(const SharedFile& file, const std::vector<SeedHandOff>& handOffs,
    const std::string& name, const std::string& mime)
{
    for (const SeedHandOff& handOff : handOffs) {
        if (!handOff.keys.has_value()) {
            continue;
        }
        const std::string& peer = handOff.seeder;
        const std::string id = newMessageId();
        const nlohmann::json copy = envelope(kTypeSeed, id,
            {{"file", seedCopyToJson(SeedCopy{
                          file.ticket.infoHash, name, mime, file.size, !file.ticket.key.empty(), handOff.host})}});
        try {
            sendContent(peer, envelope(kTypeSeed, id,
                {{"seed", seedRequestToJson(SeedRequest{file.torrentFile, file.ticket.peers, handOff.keys->blob()})}}),
                {}, /*establishOnFirstReply=*/false, {}, {copy});
        } catch (const StorageError&) {
            throw;
        } catch (const std::exception& error) {
            bazarish::log::warn("a file was not handed to the seeder {}: {}", bazarish::log::redact(peer),
                error.what());
            continue;
        }
        seedPlaces_[peer][file.ticket.infoHash] = SeedPlace{handOff.host, id};
        persistSeedPlaces();
        if (localEcho_) {
            IncomingMessage echo;
            echo.contentType = kTypeSeed;
            echo.fromFingerprint = peer;
            echo.sentByUs = true;
            echo.e2eId = id;
            echo.sentAt = copy.at("sentAt").get<std::int64_t>();
            takeSeedCopy(echo, copy.at("file"));
            localEcho_(echo);
        }
    }
}

void Session::takeSeedCopy(IncomingMessage& message, const nlohmann::json& body)
{
    const SeedCopy copy = seedCopyFromJson(body);
    if (seedPlaces_[message.fromFingerprint].emplace(copy.infoHash, SeedPlace{copy.host, message.e2eId}).second) {
        persistSeedPlaces();
    }
    message.refId = copy.infoHash;
    message.attachmentName = copy.name;
    message.attachmentMime = copy.mime;
    message.attachmentSize = copy.size;
    message.seedEncrypted = copy.encrypted;
    const auto seeder = seeders_.find(message.fromFingerprint);
    if (seeder == seeders_.end()) {
        return;
    }
    const std::vector<SeedFileState>& files = seeder->second.files;
    const auto held = std::find_if(
        files.begin(), files.end(), [&](const SeedFileState& file) { return file.infoHash == copy.infoHash; });
    if (held != files.end()) {
        message.seedState = *held;
    }
}

void Session::takeSeederState(IncomingMessage& message, const nlohmann::json& body)
{
    const SeederState state = seederStateFromJson(body);
    const auto known = seeders_.find(message.fromFingerprint);
    message.seederServiceChanged = known == seeders_.end() || known->second.service != state.service;
    message.seedJson = body.dump();
    // A state tells only the files that changed; the ones kept are those it has said its last word on.
    SeederState kept = state;
    kept.files = known == seeders_.end() ? std::vector<SeedFileState>() : known->second.files;
    for (const SeedFileState& file : state.files) {
        std::erase_if(kept.files, [&](const SeedFileState& held) { return held.infoHash == file.infoHash; });
        if (isSettled(file.phase)) {
            kept.files.push_back(file);
        }
        if (isSettled(file.phase) && file.phase != SeedPhase::eSeeding && file.phase != SeedPhase::ePaused) {
            forgetSeedPlaces(message.fromFingerprint,
                [&file](const std::string& held, const SeedPlace&) { return held == file.infoHash; });
        }
    }
    if (kept.files.size() > kMaxSeederFiles) {
        kept.files.erase(kept.files.begin(),
            kept.files.end() - static_cast<std::vector<SeedFileState>::difference_type>(kMaxSeederFiles));
    }
    seeders_[message.fromFingerprint] = std::move(kept);
    persistSeeders();
    sendContent(message.fromFingerprint, envelope(kTypeSeederAck, newMessageId(), {{"ref", message.e2eId}}));
}

std::shared_ptr<bazarish::i2p::TorrentHost> Session::openSeedHost(const Bytes& keys)
{
    bazarish::i2p::Router& router = i2pRouter();
    bazarish::i2p::TorrentHostConfig config = bazarish::i2p::publicTorrentShape("Seeded file");
    config.accountLabel = accountLabel();
    return router.openTorrents(config, bazarish::i2p::Keys::fromBlob(keys));
}

void Session::sendSeedAsks()
{
    std::vector<std::pair<std::string, std::string>> asks;
    {
        const std::lock_guard<std::mutex> lock(transfers_->mutex);
        asks.swap(transfers_->seedAsks);
    }
    for (const auto& [peer, infoHash] : asks) {
        try {
            askToSeed(peer, infoHash);
        } catch (const std::exception& error) {
            bazarish::log::warn("the ask to seed a file was not sent to {}: {}", bazarish::log::redact(peer),
                error.what());
        }
    }
}

TorrentShelf& Session::torrentShelf()
{
    if (torrents_ == nullptr) {
        bazarish::i2p::Router& router = i2pRouter();
        auto shelf = std::make_unique<TorrentShelf>(router, fileVault_, files_, accountLabel(),
            [registry = std::weak_ptr<TransferRegistry>(transfers_)](const TransferEvent& event) {
                if (const std::shared_ptr<TransferRegistry> held = registry.lock()) {
                    emitTransferTo(*held, event);
                }
            },
            [&db = *db_](const std::string& text) { db.putText(kTorrentsRow, text); },
            [registry = std::weak_ptr<TransferRegistry>(transfers_), news = courierNews_](
                const std::string& fileId, const std::optional<SharedFile>& shared) {
                if (const std::shared_ptr<TransferRegistry> held = registry.lock()) {
                    {
                        const std::lock_guard<std::mutex> lock(held->mutex);
                        held->shared.emplace_back(fileId, shared);
                    }
                    (*news)();
                }
            },
            [registry = std::weak_ptr<TransferRegistry>(transfers_), news = courierNews_](
                const std::string& peer, const std::string& infoHash) {
                if (const std::shared_ptr<TransferRegistry> held = registry.lock()) {
                    {
                        const std::lock_guard<std::mutex> lock(held->mutex);
                        held->seedAsks.emplace_back(peer, infoHash);
                    }
                    (*news)();
                }
            });
        if (db_->has(kTorrentsRow)) {
            shelf->restore(db_->text(kTorrentsRow));
        }
        if (switchedOff_) {
            shelf->setSwitchedOff(true);
        }
        torrents_ = std::move(shelf);
    }
    return *torrents_;
}

void Session::restoreTorrents()
{
    if (!db_->has(kTorrentsRow) || db_->text(kTorrentsRow) == "[]") {
        return;
    }
    try {
        (void)torrentShelf();
    } catch (const std::exception& error) {
        bazarish::log::warn("torrents: the account's torrents wait for a router that runs them: {}", error.what());
    }
}

void Session::loadOfferedFiles()
{
    if (!db_->has(kOfferedFilesRow)) {
        return;
    }
    const nlohmann::json stored = parseJson(db_->text(kOfferedFilesRow));
    for (const auto& [id, entry] : stored.items()) {
        offeredFiles_[id] = OfferedFile{entry.at("peer").get<std::string>(), torrentTicketFromJson(entry.at("ticket")),
            entry.at("name").get<std::string>(), entry.at("sha256").get<std::string>(),
            entry.at("size").get<std::uint64_t>(),
            entry.at("files").empty() ? std::vector<FolderFile>() : folderFilesFromJson(entry.at("files")),
            entry.value("own", false)};
    }
}

void Session::persistOfferedFiles() const
{
    nlohmann::json stored = nlohmann::json::object();
    for (const auto& [id, offered] : offeredFiles_) {
        stored[id] = {
            {"peer", offered.peer},
            {"ticket", torrentTicketToJson(offered.ticket)},
            {"name", offered.name},
            {"sha256", offered.sha256},
            {"size", offered.size},
            {"files", folderFilesToJson(offered.files)},
            {"own", offered.own},
        };
    }
    db_->putText(kOfferedFilesRow, stored.dump());
}

void Session::sendInteractive(const std::string& peerFingerprint, const std::string& text,
    const InlineKeyboard& keyboard, const std::string& e2eId,
    const DeliveryWatch& watch, const std::string& after)
{
    nlohmann::json inner = envelope("text", e2eId.empty() ? newMessageId() : e2eId, {
        {"text", text},
        {"keyboard", keyboardToJson(keyboard)},
    });
    addReferences(inner, {}, false, after);
    sendContent(peerFingerprint, std::move(inner), watch, false, userAct());
}

void Session::sendCommand(const std::string& peerFingerprint, const std::string& command,
    const std::string& args, const std::string& e2eId,
    const DeliveryWatch& watch)
{
    nlohmann::json inner = envelope("bot.command", e2eId.empty() ? newMessageId() : e2eId, {
        {"command", command},
        {"args", args},
    });
    sendContent(peerFingerprint, std::move(inner), watch, /*establishOnFirstReply=*/true, userAct());
}

void Session::sendCallback(const std::string& peerFingerprint, const std::string& data,
    const std::string& refMessageId, const DeliveryWatch& watch)
{
    nlohmann::json inner = envelope("bot.callback", newMessageId(), {
        {"data", data},
        {"ref", refMessageId},
    });
    sendContent(peerFingerprint, std::move(inner), watch, /*establishOnFirstReply=*/true, userAct());
}

void Session::sendMenu(
    const std::string& peerFingerprint, const BotMenu& menu, const DeliveryWatch& watch)
{
    requireBotMenu(menu);
    nlohmann::json inner = envelope(kTypeBotMenu, newMessageId(), {
        {"menuId", menu.id},
        {"items", botMenuItemsJson(menu.items)},
    });
    sendContent(peerFingerprint, std::move(inner), watch);
}

void Session::sendEdit(const std::string& peerFingerprint, const std::string& refMessageId,
    const std::string& text, const InlineKeyboard& keyboard,
    const DeliveryWatch& watch)
{
    if (rewriteUndelivered(peerFingerprint, refMessageId, text, keyboard, watch)) {
        return;
    }
    nlohmann::json inner = envelope("edit", newMessageId(), {
        {"ref", refMessageId},
        {"text", text},
        {"keyboard", keyboardToJson(keyboard)},
    });
    sendContent(peerFingerprint, std::move(inner), watch, false, userAct());
}

void Session::sendDelete(const std::string& peerFingerprint, const std::string& refMessageId,
    const DeliveryWatch& watch)
{
    unsend(refMessageId);
    if (withdrawUndelivered(peerFingerprint, refMessageId)) {
        return;
    }
    nlohmann::json inner = envelope("delete", newMessageId(), {
        {"ref", refMessageId},
    });
    sendContent(peerFingerprint, std::move(inner), watch, false, userAct());
}

void Session::deleteOnOwnDevices(
    const std::string& peerFingerprint, const std::string& refMessageId, const bool incoming)
{
    nlohmann::json inner = envelope("delete", newMessageId(), {
        {"ref", refMessageId},
    });
    if (incoming) {
        inner["incoming"] = true;
    }
    echoSentToSelf(peerFingerprint, inner);
}

nlohmann::json Session::cardLetter() const
{
    return envelope(kTypeAccountCard, newMessageId(),
        {{kCardField, nlohmann::json::binary(fromBase64(cardB64_))}});
}

void Session::buildRoutingCarrier()
{
    routingCarrier_ = nullptr;
    if (!hasOwnRouting() || cardB64_.empty()) {
        return;
    }
    routingCarrier_ = cardLetter();
}

void Session::noteExchange(const std::string& peerFingerprint)
{
    const auto contact = contacts_.find(peerFingerprint);
    if (contact == contacts_.end()) {
        return;
    }
    const std::int64_t now = epochClock_();
    contact->second.exchangedAt = now;
    persistContacts();
    tellCourier([&peerFingerprint, now](OutboundCourier& courier) { courier.exchanged(peerFingerprint, now); });
}

void Session::tellRoutingTo(const std::string& peerFingerprint)
{
    if (cardB64_.empty()) {
        return;
    }
    nlohmann::json inner = cardLetter();
    LetterTerms terms;
    terms.tellsRouting = true;
    try {
        sendContent(peerFingerprint, std::move(inner), {}, /*establishOnFirstReply=*/false, terms);
    } catch (const std::exception& error) {
        bazarish::log::warn("routing update not sent to {}: {}",
            bazarish::log::redact(peerFingerprint), error.what());
        if (routingFanoutSink_) {
            routingFanoutSink_(peerFingerprint, false);
        }
    }
}

void Session::persistRoutingFanout() const
{
    if (fanout_.empty()) {
        db_->erase("routing-fanout");
        return;
    }
    db_->putText("routing-fanout",
        nlohmann::json{{"contacts", fanout_.contacts}, {"registry", fanout_.registry}}.dump());
}

void Session::queueRoutingFanout()
{
    fanout_.contacts.clear();
    for (const auto& [fingerprint, contact] : contacts_) {
        if (contact.issuedToThem && !contact.sendPass.empty()
            && !contact.servingSealingB64.empty()) {
            fanout_.contacts.push_back(fingerprint);
        }
    }
    fanout_.registry = std::any_of(
        aliasNames_.begin(), aliasNames_.end(), [](const AliasHolding& holding) { return holding.bound; });
    persistRoutingFanout();
}

void Session::dropFromRoutingFanout(const std::string& peerFingerprint)
{
    const auto queued
        = std::find(fanout_.contacts.begin(), fanout_.contacts.end(), peerFingerprint);
    if (queued == fanout_.contacts.end()) {
        return;
    }
    fanout_.contacts.erase(queued);
    persistRoutingFanout();
}

void Session::retryRoutingTo(const std::string& peerFingerprint)
{
    tellRoutingTo(peerFingerprint);
}

void Session::tellUnsent(const std::string& peerFingerprint) const
{
    std::vector<std::string> types;
    for (const auto& [seq, entry] : outbox_) {
        if (entry.givenUp && entry.peer == peerFingerprint) {
            types.push_back(entry.kind);
        }
    }
    if (unsentSink_) {
        unsentSink_(peerFingerprint, types);
    }
}

void Session::submitAgain(const std::uint64_t seq)
{
    OutboxEntry& entry = outbox_.at(seq);
    entry.givenUp = false;
    entry.silentSinceMs = 0;
    db_->put(kOutboxEntryPrefix + std::to_string(seq), outboxEntryBytes(entry));
    const std::lock_guard<std::mutex> lock(outbound_->mutex);
    if (outbound_->courier) {
        outbound_->courier->submit(letterFor(seq, entry), loggedWatch(entry, {}));
    }
}

void Session::retryUnsent(const std::string& peerFingerprint)
{
    settleDeliveries();
    bool avatar = false;
    bool status = false;
    bool schedule = false;
    bool routing = false;
    bool epochs = false;
    std::vector<std::uint64_t> again;
    std::vector<std::uint64_t> renewed;
    for (const auto& [seq, entry] : outbox_) {
        if (!entry.givenUp || entry.peer != peerFingerprint) {
            continue;
        }
        const LetterTerms& terms = entry.terms;
        const bool current = !entry.establishes
            && (!terms.avatarDigest.empty() || !terms.statusDigest.empty() || terms.scheduleThrough != 0
                || terms.tellsRouting || terms.epochsThrough != 0);
        if (!current) {
            again.push_back(seq);
            continue;
        }
        avatar = avatar || !terms.avatarDigest.empty();
        status = status || !terms.statusDigest.empty();
        schedule = schedule || terms.scheduleThrough != 0;
        routing = routing || terms.tellsRouting;
        epochs = epochs || terms.epochsThrough != 0;
        renewed.push_back(seq);
    }
    for (const std::uint64_t seq : renewed) {
        eraseOutboxEntry(seq);
    }
    for (const std::uint64_t seq : again) {
        submitAgain(seq);
    }
    if (avatar) {
        maybeSendAvatarToContact(peerFingerprint, avatar_.empty());
    }
    if (status) {
        maybeSendStatusToContact(peerFingerprint, status_.empty());
    }
    if (schedule) {
        offerPresenceSchedule(peerFingerprint);
    }
    if (routing) {
        tellRoutingTo(peerFingerprint);
    }
    if (epochs) {
        sendEpochsTo(peerFingerprint);
    }
    tellUnsent(peerFingerprint);
}

void Session::runRoutingFanout()
{
    for (const std::string& peer : std::vector<std::string>(fanout_.contacts)) {
        tellRoutingTo(peer);
    }
}

void Session::noteRegistryTold()
{
    if (!fanout_.registry) {
        return;
    }
    fanout_.registry = false;
    persistRoutingFanout();
}

Task<> Session::replaceOwnAddress()
{
    requirePrimary("make a new address");
    requireSwitchedOn();
    if (cardB64_.empty()) {
        throw std::runtime_error("not registered: there is no address to replace");
    }
    const I2pMasterKey master = generateI2pMaster();
    i2pMaster_ = master.privateKeys;
    i2pAddress_ = master.host;
    persistI2pBlob("i2p-master", i2pMaster_);
    noteI2pMasterAt(nowMillis());
    issueAddressKeys();
    const bool moved = co_await sendDelegationAndCard();
    try {
        syncI2pMasterToSelf();
    } catch (const std::exception& error) {
        log::info("this account's other devices were not handed the new address: {}",
            error.what());
    }
    if (moved) {
        announceNewRouting();
    }
}

void Session::announceNewRouting()
{
    queueRoutingFanout();
    runRoutingFanout();
}

void Session::sendReceipt(const std::string& peerFingerprint, const std::string& refMessageId)
{
    if (!sendReceipts_) {
        return;
    }
    const auto found = contacts_.find(peerFingerprint);
    if (found == contacts_.end() || found->second.sendPass.empty()) {
        return;
    }
    if (!found->second.issuedToThem) {
        return;
    }
    nlohmann::json inner = envelope("receipt", newMessageId(), {
        {"ref", refMessageId},
    });
    bazarish::log::info("read receipt for {} on its way to {}", refMessageId,
        bazarish::log::redact(peerFingerprint));
    sendContent(peerFingerprint, std::move(inner), {}, /*establishOnFirstReply=*/false);
}

void Session::sendReaction(const std::string& peerFingerprint, const std::string& refMessageId,
    const std::string& emoji)
{
    if (!reactionWithinLimits(emoji)) {
        throw std::runtime_error("a reaction is at most "
            + std::to_string(kMaxReactionChars) + " characters");
    }
    nlohmann::json inner = envelope("reaction", newMessageId(), {
        {"ref", refMessageId},
        {"text", emoji},
    });
    sendContent(peerFingerprint, std::move(inner), {}, false, userAct());
}

void Session::sendPin(const std::string& peerFingerprint, const std::string& refMessageId,
    const bool incoming, const bool pinned)
{
    nlohmann::json inner = envelope(kTypePin, newMessageId(), {
        {"ref", refMessageId},
        {"pinned", pinned},
    });
    if (incoming) {
        inner["incoming"] = true;
    }
    sendContent(peerFingerprint, std::move(inner), {}, false, userAct());
}

void Session::sendChatClear(const std::string& peerFingerprint)
{
    nlohmann::json inner = envelope("chat.clear", newMessageId());
    sendContent(peerFingerprint, std::move(inner), {}, false, userAct());
}

void Session::sendChatTimer(const std::string& peerFingerprint, const std::int64_t seconds)
{
    if (!isChatTimerChoice(seconds)) {
        throw std::invalid_argument("not an auto-delete timer a chat can carry");
    }
    nlohmann::json inner
        = envelope(kTypeChatTimer, newMessageId(), {{"seconds", seconds}});
    sendContent(peerFingerprint, std::move(inner), {}, false, userAct());
}

void Session::setFileSource(std::shared_ptr<const FileSource> files)
{
    files_ = std::move(files);
}

void Session::setTransferHandler(TransferEventFn handler)
{
    {
        const std::lock_guard<std::mutex> lock(transfers_->mutex);
        transfers_->onEvent = std::move(handler);
    }
    {
        const std::lock_guard<std::mutex> waited(transfers_->calling);
    }
    if (torrents_ != nullptr) {
        torrents_->tellSeeding();
    }
}

void Session::emitTransferTo(TransferRegistry& registry, const TransferEvent& event)
{
    const std::lock_guard<std::mutex> calling(registry.calling);
    TransferEventFn handler;
    {
        const std::lock_guard<std::mutex> lock(registry.mutex);
        handler = registry.onEvent;
    }
    if (handler) {
        handler(event);
    }
}

void Session::sendMedia(const std::string& peerFingerprint, const std::string& location, const SourceCopy copy,
    const std::string& type,
    const SecretBytes& key, const std::string& e2eId, const DeliveryWatch& watch, const std::string& replyTo,
    const bool forwarded, const std::string& after, const Bytes& poster)
{
    if (type != kTypeVideo) {
        throw std::invalid_argument("media is a video");
    }
    if (isSavedChat(peerFingerprint)) {
        throw std::runtime_error("media cannot be kept in Saved messages");
    }
    const std::string id = e2eId.empty() ? newMessageId() : e2eId;
    const fs::path stored = fileVault_->fileFor(id);
    const bool kept = sharedContent(*fileVault_, stored).has_value();
    const std::string name = kept || files_->exists(location) ? files_->name(location) : std::string();
    if (name.empty()) {
        throw LocalError(LocalFailure::eFileUnreadable, "media is sent from a file on this device");
    }
    const std::string mime = guessMime(pathFromUtf8(name));
    if (!kept && name.size() <= kMaxMediaNameBytes) {
        const std::shared_ptr<std::istream> in = openSource(location, copy);
        const std::uint64_t length = streamLength(*in);
        if (length <= kMaxMediaBytes) {
            Bytes whole(static_cast<std::size_t>(length));
            in->read(reinterpret_cast<char*>(whole.data()), static_cast<std::streamsize>(whole.size()));
            if (static_cast<std::uint64_t>(in->gcount()) != length) {
                throw LocalError(LocalFailure::eFileUnreadable, "the media file changed while it was read");
            }
            nlohmann::json inner = envelope(type, id, {{"file", fileBody(name, mime, whole)}});
            addReferences(inner, replyTo, forwarded, after);
            putFile(id, whole);
            sendContent(peerFingerprint, std::move(inner), watch, /*establishOnFirstReply=*/true, userAct());
            return;
        }
    }
    torrentShelf().shareStored(id, peerFingerprint, [this, location, copy] { return openSource(location, copy); }, name,
        key, stored, true, TorrentReach::ePublic);
    pendingShares_[id]
        = PendingShare{peerFingerprint, type, name, mime, watch, replyTo, forwarded, after, MediaExtras{{}, {}, poster}};
}

void Session::requestMedia(const std::string& peerFingerprint, const std::string& e2eId)
{
    const auto found = offeredFiles_.find(e2eId);
    if (found == offeredFiles_.end() || found->second.peer != peerFingerprint || found->second.ticket.key.empty()
        || !found->second.files.empty()) {
        throw LocalError(LocalFailure::eFileGone, "this media was not offered by this contact");
    }
    torrentShelf().fetchMedia(e2eId, peerFingerprint, found->second.ticket, found->second.name,
        found->second.sha256, found->second.size, fileVault_->fileFor(e2eId), TorrentReach::ePublic);
}

void Session::requestFile(const std::string& peerFingerprint, const std::string& e2eId,
    const std::string& announcedSha256, const std::filesystem::path& dest)
{
    const auto found = offeredFiles_.find(e2eId);
    if (found == offeredFiles_.end() || found->second.peer != peerFingerprint
        || found->second.sha256 != announcedSha256) {
        throw LocalError(LocalFailure::eFileGone, "this file was not offered by this contact");
    }
    const bool playable = found->second.files.empty() && playableKind(found->second.name) != Playable::eNone;
    torrentShelf().fetch(e2eId, peerFingerprint, found->second.ticket, found->second.name, found->second.sha256,
        found->second.size, found->second.files, dest, found->second.own,
        playable ? fileVault_->fileFor(e2eId) : fs::path());
}

std::vector<TorrentItem> Session::downloads()
{
    std::vector<TorrentItem> items = torrents_ == nullptr ? std::vector<TorrentItem>() : torrents_->items();
    for (TorrentItem& item : items) {
        std::set<std::string> seeds;
        for (const bazarish::i2p::TorrentPeer& peer : item.state.peers) {
            if (peer.whole()) {
                seeds.insert(peer.host);
            } else {
                item.leechers.push_back(peer);
            }
        }
        // A tracker counts this host too, once it announced itself.
        const bool whole = item.state.length > 0 && item.state.left == 0;
        const int othersSeeding = std::max(0, item.state.swarmSeeders - (whole ? 1 : 0));
        const int othersFetching = std::max(0, item.state.swarmLeechers - (whole ? 0 : 1));
        item.seeders = std::max(static_cast<int>(seeds.size()), othersSeeding);
        item.leecherCount = std::max(static_cast<int>(item.leechers.size()), othersFetching);
    }
    return items;
}

void Session::addDownloadMagnet(const std::string& magnet, const std::filesystem::path& folder)
{
    torrentShelf().addMagnet(newMessageId(), magnet, folder);
}

void Session::addDownloadTorrent(const Bytes& torrentFile, const std::filesystem::path& folder)
{
    torrentShelf().addTorrentFile(newMessageId(), torrentFile, folder);
}

void Session::seedDownload(const std::string& location, const bool encrypted)
{
    const fs::path path = pathFromUtf8(location);
    const SecretBytes key = encrypted ? SecretBytes(randomBytes(kTorrentKeyBytes)) : SecretBytes();
    if (!fs::is_regular_file(path) && !fs::is_directory(path) && !files_->isTree(location)) {
        if (!files_->exists(location)) {
            throw LocalError(LocalFailure::eFileUnreadable, "only a file or folder on this device is seeded");
        }
        const std::string id = newMessageId();
        torrentShelf().shareStored(id, {}, sourceAt(location), files_->name(location), key, fileVault_->fileFor(id),
            false, TorrentReach::ePublic);
        return;
    }
    if (encrypted) {
        torrentShelf().share(newMessageId(), {}, path, files_->name(location), key);
        return;
    }
    torrentShelf().seed(newMessageId(), path);
}

Bytes Session::torrentFileOf(const std::string& id)
{
    return torrentShelf().torrentFile(id);
}

void Session::shareDownload(const std::string& peerFingerprint, const std::string& id,
    const std::string& e2eId, const DeliveryWatch& watch, const bool forwarded)
{
    std::optional<SharedFile> shared = torrentShelf().pass(id);
    if (!shared.has_value()) {
        shared = offeredShare(id);
    }
    if (!shared.has_value()) {
        throw LocalError(LocalFailure::eFileGone, "this download cannot be shared now");
    }
    const std::string sentId = e2eId.empty() ? newMessageId() : e2eId;
    const std::vector<SeedHandOff> handOffs = seedHandOffs(*shared, peerFingerprint);
    nlohmann::json file{
        {"name", shared->name},
        {"size", shared->size},
        {"mime", shared->files.empty() ? guessMime(pathFromUtf8(shared->name)) : std::string(kFolderMime)},
        {"torrent", torrentTicketToJson(withSeeders(shared->ticket, handOffs))},
    };
    if (!shared->sha256.empty()) {
        file["sha256"] = shared->sha256;
    }
    if (!shared->files.empty()) {
        file["files"] = folderFilesToJson(shared->files);
    }
    if (const std::optional<Bytes> poster = db_->get(kPosterKeyPrefix + id)) {
        file["poster"] = nlohmann::json::binary(*poster);
    }
    const std::string mime = file.at("mime").get<std::string>();
    nlohmann::json inner = envelope(kTypeFile, sentId, {{"file", file}});
    addReferences(inner, {}, forwarded, {});
    sendContent(peerFingerprint, std::move(inner), watch, /*establishOnFirstReply=*/true, userAct());
    handToSeeders(*shared, handOffs, shared->name, mime);
}

std::optional<SharedFile> Session::offeredShare(const std::string& e2eId) const
{
    const auto found = offeredFiles_.find(e2eId);
    if (found == offeredFiles_.end()) {
        return std::nullopt;
    }
    SharedFile shared;
    shared.ticket = found->second.ticket;
    shared.name = found->second.name;
    shared.sha256 = found->second.sha256;
    shared.size = found->second.size;
    shared.files = found->second.files;
    return shared;
}

void Session::cancelTransfer(const std::string& e2eId)
{
    removeDownload(e2eId, false);
}

void Session::seedAgain(const std::string& e2eId)
{
    if (torrents_ != nullptr) {
        torrents_->seedAgain(e2eId);
    }
}

void Session::pauseDownload(const std::string& id)
{
    if (torrents_ != nullptr) {
        torrents_->pause(id);
    }
}

void Session::seedForever(const std::string& id, const bool on)
{
    if (torrents_ != nullptr) {
        torrents_->seedForever(id, on);
    }
}

void Session::resumeDownload(const std::string& id)
{
    if (torrents_ != nullptr) {
        torrents_->resume(id);
    }
}

void Session::verifyDownload(const std::string& id)
{
    torrentShelf().verify(id);
}

std::vector<FolderFile> Session::downloadFiles(const std::string& id)
{
    return torrents_ == nullptr ? std::vector<FolderFile>() : torrents_->files(id);
}

void Session::removeDownload(const std::string& id, const bool withData)
{
    pendingShares_.erase(id);
    if (const std::optional<std::string> chat = torrents_ != nullptr ? torrents_->drop(id, withData) : std::nullopt;
        chat.has_value() && !chat->empty()) {
        emitTransferTo(*transfers_, TransferEvent{id, *chat, TransferState::eStopped, 0, 0, {}});
    }
}

void Session::relocateDownload(const std::string& id, const std::filesystem::path& path)
{
    torrentShelf().relocate(id, path);
}

void Session::forgetSentFilesFor(const std::string& peerFingerprint)
{
    std::erase_if(pendingShares_, [&](const auto& entry) { return entry.second.peer == peerFingerprint; });
    if (torrents_ != nullptr) {
        torrents_->dropAllFor(peerFingerprint);
    }
    if (std::erase_if(offeredFiles_, [&](const auto& entry) { return entry.second.peer == peerFingerprint; })
        > 0) {
        persistOfferedFiles();
    }
}

void Session::forgetOffered(const std::string& e2eId, const std::string& peerFingerprint)
{
    const auto found = offeredFiles_.find(e2eId);
    if (found != offeredFiles_.end() && found->second.peer == peerFingerprint) {
        offeredFiles_.erase(found);
        persistOfferedFiles();
    }
}

void Session::unsend(const std::string& e2eId)
{
    pendingShares_.erase(e2eId);
    if (torrents_ != nullptr) {
        torrents_->drop(e2eId);
    }
    if (offeredFiles_.erase(e2eId) > 0) {
        persistOfferedFiles();
    }
}

void Session::releaseI2pLinks()
{
    stopFacadeLinkFor(fingerprint());
    client_->releaseI2pLink();
}

void Session::stopRegistryWork()
{
    registryStop_.request_stop();
}

nlohmann::json Session::envelope(
    const std::string& type, const std::string& id, nlohmann::json payload) const
{
    return envelopeFrom(fingerprint(), type, id, std::move(payload));
}

void Session::sendContent(const std::string& peerFingerprint, nlohmann::json inner,
    const DeliveryWatch& watch, const bool establishOnFirstReply, const LetterTerms& terms,
    std::vector<nlohmann::json> ownCopies)
{
    std::vector<nlohmann::json> items;
    items.push_back(std::move(inner));
    sendContents(peerFingerprint, std::move(items), watch, establishOnFirstReply, terms, std::move(ownCopies));
}

void Session::sendContents(const std::string& peerFingerprint, std::vector<nlohmann::json> items,
    const DeliveryWatch& watch, const bool establishOnFirstReply, const LetterTerms& terms,
    std::vector<nlohmann::json> ownCopies)
{
    requireSwitchedOn();
    if (items.empty()) {
        throw std::invalid_argument("an envelope carries at least one message");
    }
    if (isSavedChat(peerFingerprint)) {
        const std::size_t last = items.size() - 1;
        for (std::size_t i = 0; i < items.size(); ++i) {
            saveToSelf(std::move(items[i]), i == last ? watch : DeliveryWatch{});
        }
        return;
    }
    if (isBlocked(peerFingerprint)) {
        throw std::runtime_error("this contact is blocked; unblock them to write to them");
    }
    const std::optional<std::int64_t> menuId = botMenus_.idFor(peerFingerprint);
    for (nlohmann::json& inner : items) {
        if (groupBlockSource_) {
            nlohmann::json block = groupBlockToJson(groupBlockSource_(peerFingerprint));
            // A relayed item counts the history itself: one envelope carries several steps of it.
            if (inner.contains("group")) {
                block.erase("history");
                block.update(inner.at("group"));
            }
            inner["group"] = std::move(block);
        }
        if (menuId && carriesMenuId(inner.value("type", std::string()))) {
            inner["menuId"] = *menuId;
        }
        if (echoesToOwnDevices(inner)) {
            ownCopies.push_back(inner);
        }
    }
    const auto found = contacts_.find(peerFingerprint);
    if (found == contacts_.end()) {
        throw std::runtime_error("unknown contact: " + peerFingerprint);
    }
    const Contact& contact = found->second;
    if (contact.servingSealingB64.empty()) {
        throw std::runtime_error("contact not established yet: " + peerFingerprint);
    }
    if (contact.sendPass.empty()) {
        throw std::runtime_error("no delivery pass for this contact yet: " + peerFingerprint);
    }
    const bool bootstrapIssued
        = establishOnFirstReply && !contact.issuedToThem && !bootstrapQueued(peerFingerprint);
    if (bootstrapIssued) {
        items.front()["bootstrap"] = bootstrapBlock(givePassTo(peerFingerprint));
    }

    for (nlohmann::json& inner : items) {
        signForContact(inner, peerFingerprint);
    }
    std::string envelopeIds;
    std::vector<std::string> ids;
    for (const nlohmann::json& inner : items) {
        if (!envelopeIds.empty()) {
            envelopeIds += kEnvelopeIdSeparator;
        }
        ids.push_back(inner.value("id", std::string()));
        envelopeIds += ids.back();
    }
    const std::string firstType = items.front().value("type", std::string("?"));
    Bytes plain = encodedBatch(items);
    if (plain.size() + kHybridSealOverheadBytes > kMaxMessagePayloadBytes) {
        throw std::runtime_error("this message is too large to send ("
            + std::to_string((plain.size() + kHybridSealOverheadBytes) / 1024) + " KiB; the limit is "
            + std::to_string(kMaxMessagePayloadBytes / 1024) + " KiB) - send it as a file");
    }

    OutboxEntry entry;
    entry.peer = peerFingerprint;
    entry.deliveryClass = kContentDeliveryClass;
    entry.deliveryId = deliveryIdFor(envelopeIds, peerFingerprint);
    entry.pass = fromBase64(contact.sendPass);
    entry.plain = std::move(plain);
    entry.kind = items.size() == 1 ? firstType : std::to_string(items.size()) + " messages";
    entry.ids = std::move(ids);
    entry.establishes = bootstrapIssued;
    entry.terms = terms;
    if (bootstrapIssued) {
        entry.terms.epochsThrough = cardEpochs().back().n;
    }
    entry.echoes = std::move(ownCopies);
    noteWire(true, entry.kind + " to " + wireName(peerFingerprint), "sending",
        "id " + entry.deliveryId.substr(0, kShortFingerprintChars) + ", pass "
            + toHex(entry.pass).substr(0, kPassPrefixChars));
    deliver(std::move(entry), watch);
    if (!epochFor(contact.epochs, epochClock_()).has_value()) {
        refreshContactEpochs(peerFingerprint, terms.byUser ? CardAsk::eUser : CardAsk::eMaintenance);
    }
}

std::string newMessageId()
{
    return toHex(randomBytes(kMessageIdBytes));
}

namespace {

// What the caller never received is read again: its items must not stay marked as awaiting an ack.
class SurfacedUnlessReturned {
public:
    SurfacedUnlessReturned(std::set<std::string>& awaitingAck,
        std::map<std::string, std::set<LetterKey>>& unrecorded, const std::vector<IncomingMessage>& surfaced)
        : awaitingAck_(awaitingAck)
        , unrecorded_(unrecorded)
        , surfaced_(surfaced)
        , unwinding_(std::uncaught_exceptions())
    {
    }
    SurfacedUnlessReturned(const SurfacedUnlessReturned&) = delete;
    SurfacedUnlessReturned& operator=(const SurfacedUnlessReturned&) = delete;
    ~SurfacedUnlessReturned()
    {
        if (std::uncaught_exceptions() <= unwinding_) {
            return;
        }
        for (const IncomingMessage& message : surfaced_) {
            awaitingAck_.erase(message.pendingId);
        }
        std::erase_if(unrecorded_, [this](const auto& item) { return !awaitingAck_.contains(item.first); });
    }

private:
    std::set<std::string>& awaitingAck_;
    std::map<std::string, std::set<LetterKey>>& unrecorded_;
    const std::vector<IncomingMessage>& surfaced_;
    const int unwinding_;
};

}  // namespace

Task<std::vector<IncomingMessage>> Session::readMailbox(const bool autoAckSurfaced, const std::size_t maxItems)
{
    flushPendingEchoes();
    co_await flushOwedAcks();
    const std::uint64_t network = bazarish::i2p::networkChanges();
    const auto request = [](Client& client) { return client.listPending(); };
    const std::vector<PendingEntry> waiting
        = co_await onServer(request, Line::eMail);
    tellServerAnswered(*serverAnswered_);
    serverPause_->serverSpoke();
    tellCourier([](OutboundCourier& courier) { courier.heard(kOwnMailboxRoute); });
    std::vector<PendingEntry> taking;
    bool whole = true;
    for (const PendingEntry& entry : waiting) {
        if (awaitingAck_.find(entry.id) != awaitingAck_.end() || keptMail_->holds(entry.id)) {
            continue;
        }
        if (maxItems > 0 && taking.size() >= maxItems) {
            whole = false;
            break;
        }
        taking.push_back(entry);
    }
    if (taking.empty()) {
        std::vector<IncomingMessage> taken = takeIn({}, autoAckSurfaced);
        noteMailboxRead(network);
        co_await settleOwedAcks();
        co_return taken;
    }
    std::vector<IncomingMessage> result;
    const SurfacedUnlessReturned unreturned(awaitingAck_, unrecordedLetters_, result);
    for (std::size_t begin = 0; begin < taking.size();) {
        const std::size_t end = fetchBatchEnd(taking, begin);
        const std::vector<PendingEntry> batch(taking.begin() + static_cast<std::ptrdiff_t>(begin),
            taking.begin() + static_cast<std::ptrdiff_t>(end));
        std::vector<MailboxItem> fetched;
        try {
            const auto fetch = [batch](Client& client) { return fetchMailbox(client, batch); };
            fetched = co_await onServer(fetch, Line::eMail);
        } catch (const std::exception& error) {
            if (begin == 0) {
                throw;
            }
            bazarish::log::warn("sync: the rest of the mailbox waits for the next pass: {}",
                error.what());
            whole = false;
            break;
        }
        std::vector<IncomingMessage> taken = takeIn(std::move(fetched), false);
        std::move(taken.begin(), taken.end(), std::back_inserter(result));
        begin = end;
    }
    if (whole) {
        noteMailboxRead(network);
    }
    if (autoAckSurfaced) {
        for (IncomingMessage& message : result) {
            releaseItem(std::exchange(message.pendingId, {}));
        }
    }
    co_await settleOwedAcks();
    co_return result;
}

Task<> Session::settleOwedAcks()
{
    try {
        co_await flushOwedAcks();
    } catch (const std::exception& error) {
        bazarish::log::warn("sync: acks stay owed until the next pass: {}", error.what());
    }
}

std::vector<IncomingMessage> Session::sync(const bool autoAckSurfaced, const std::size_t maxItems)
{
    return await(readMailbox(autoAckSurfaced, maxItems));
}

std::vector<IncomingMessage> Session::takeIn(
    std::vector<MailboxItem> items, const bool autoAckSurfaced)
{
    std::vector<IncomingMessage> result;
    const SurfacedUnlessReturned unreturned(awaitingAck_, unrecordedLetters_, result);
    std::set<std::string> establishedPeers;
    std::set<std::string> reaskedPeers;
    std::set<std::string> heardFrom;
    std::set<std::string> wroteToUs;
    std::set<std::string> movedPeers;
    std::set<std::string> askedToKnow;
    const log::Slow timedItems(
        "taking in " + std::to_string(items.size()) + " mailbox item(s)", kSlowStretch);
    settleErrands();
    runServerDuties();
    for (std::size_t at = 0; at < items.size() || appendReadyKept(items); ++at) {
        MailboxItem& item = items[at];
        const PendingEntry& entry = item.entry;
        if (awaitingAck_.find(entry.id) != awaitingAck_.end() || keptMail_->holds(entry.id)) {
            continue;
        }
        const log::Slow timedItem("taking in " + entry.id, kSlowStretch);
        try {
            const Bytes blob = std::move(item.blob);
            if (awaitsOwnEpochKey(hybrid::sealedKid(blob))) {
                if (!keepItem({entry, blob}, KeptCause::eEpochKey, toHex(hybrid::sealedKid(blob)))) {
                    dropUnreadable(entry.id, "too many items wait for a key already");
                }
                continue;
            }
            const SecretBytes plain = openItem(blob);
            std::vector<nlohmann::json> bodies = decodedBody(plain.bytes());
            const JsonWipe wipedBodies(bodies);
            if (entry.deliveryClass == kContactDeliveryClass
                && (bodies.size() != 1
                    || bodies.front().value("type", std::string()) != "contact.request")) {
                dropUnreadable(entry.id, "a contact delivery that is not one request");
                continue;
            }
            std::vector<IncomingMessage> surfaced;
            std::set<std::string> unreadFrom;
            std::string keepFor;
            KeptCause keptCause = KeptCause::eContactDevice;
            for (nlohmann::json& body : bodies) {
                std::string verifiedFrom;
                try {
                    std::optional<OfferedFile> offered;

                    std::string authorDevice;
                    bool byPrimary = false;
                    {
                        const std::string claimed = body.value("from", std::string());
                        std::optional<Author> signer;
                        std::string refusal;
                        try {
                            signer = authorOf(body, bookFor(claimed), fingerprint());
                        } catch (const std::exception& error) {
                            refusal = error.what();
                        }
                        if (!signer.has_value() && claimed == fingerprint() && unknownOwnDevice(body)
                            && listAskedFor_.insert(entry.id).second) {
                            wantDeviceList();
                        }
                        if (!signer.has_value() && &body == &bodies.front()
                            && (unknownDeviceOf(claimed, body)
                                || (claimed == fingerprint() && unknownOwnDevice(body)))) {
                            keepFor = claimed;
                            if (claimed != fingerprint() && askedToKnow.insert(claimed).second) {
                                askToKnow(claimed);
                            }
                            break;
                        }
                        if (!signer.has_value()) {
                            bazarish::log::warn("sync: dropping an item that does not name its "
                                                "author: {}", refusal);
                            noteWire(false, "unsigned item", "dropped", refusal);
                            if (unknownDeviceOf(claimed, body)) {
                                unreadFrom.insert(claimed);
                            }
                            continue;
                        }
                        const Author author = *signer;
                        if (author.account != claimed) {
                            bazarish::log::warn("sync: dropping an item signed by {} claiming to be {}",
                                bazarish::log::redact(author.account), bazarish::log::redact(claimed));
                            noteWire(false, "item signed by another key", "dropped", {});
                            continue;
                        }
                        if (claimed == fingerprint() && author.device == deviceId()) {
                            bazarish::log::info("sync: a letter of this device came back to it, dropped");
                            noteWire(false, "own letter", "dropped", {});
                            continue;
                        }
                        const LetterKey letter{claimed, author.device, body.value("id", std::string())};
                        if (letterTaken(letter)) {
                            bazarish::log::info("sync: a letter taken before came again, dropped");
                            noteWire(false, "letter taken before", "dropped", {});
                            continue;
                        }
                        unrecordedLetters_[entry.id].insert(letter);
                        authorDevice = author.device;
                        byPrimary = author.role == DeviceRole::ePrimary;
                        verifiedFrom = claimed;
                        if (claimed != fingerprint()) {
                            takeContactCert(claimed, carriedCert(body));
                            noteKnows(claimed, body);
                        }
                    }

                    if (body.at("v").get<int>() > kMessageFormatVersion) {
                        bazarish::log::info("sync: an item from a newer message format was not read");
                        noteWire(false, "item in a newer format", "dropped", {});
                        continue;
                    }

                    IncomingMessage message;
                    message.fromDevice = authorDevice;
                    const Bytes introducedCert = carriedCert(body);
                    if (body.value("type", std::string()) == "device.message"
                        && body.value("from", std::string()) == fingerprint()) {
                        const std::string peer = body.value("peer", std::string());
                        body = body.at("message");
                        body["from"] = peer;
                        message.sentByUs = true;
                    }
                    if (body.value("type", std::string()) == "device.saved"
                        && body.value("from", std::string()) == fingerprint()) {
                        body = body.at("message");
                        body["from"] = fingerprint();
                        message.sentByUs = true;
                    }
                    message.fromFingerprint = body.at("from").get<std::string>();
                    message.e2eId = body.value("id", std::string());
                    if (message.e2eId.empty() || message.e2eId.size() > kMaxMessageIdBytes) {
                        throw std::runtime_error("a message is named by an id of 1 to "
                            + std::to_string(kMaxMessageIdBytes) + " bytes");
                    }
                    message.sentAt = body.value("sentAt", static_cast<std::int64_t>(0));
                    message.forwarded = body.value("forwarded", false);
                    std::string type = body.value("type", std::string("text"));

                    const bool fromOurselves = message.fromFingerprint == fingerprint();
                    const auto sender = contacts_.find(message.fromFingerprint);
                    const bool known = sender != contacts_.end();
                    const bool asking = type == "contact.request";
                    if (!fromOurselves
                        && (isBlocked(message.fromFingerprint) || (!known && !asking))) {
                        continue;
                    }
                    if (!fromOurselves && !known && asking
                        && static_cast<std::size_t>(std::count_if(contacts_.begin(), contacts_.end(),
                               [this](const auto& held) {
                                   return !held.second.issuedToThem && !bootstrapQueued(held.first);
                               }))
                            >= kMaxPendingContactRequests) {
                        bazarish::log::info("sync: a contact request dropped: {} wait for an answer already",
                            kMaxPendingContactRequests);
                        noteWire(false, "contact request over the waiting limit", "dropped", {});
                        continue;
                    }
                    if (!fromOurselves && type != kTypeStory && storyHeld(message.e2eId)) {
                        bazarish::log::warn("{} from {} names the id of a story; dropped", type,
                            bazarish::log::redact(message.fromFingerprint));
                        continue;
                    }
                    if (!fromOurselves && known) {
                        heardFrom.insert(message.fromFingerprint);
                    }
                    if (!fromOurselves && known && !message.sentByUs) {
                        wroteToUs.insert(message.fromFingerprint);
                    }
                    if (!fromOurselves && !message.sentByUs && known && !asking
                        && !sender->second.issuedToThem
                        && !bootstrapQueued(message.fromFingerprint)) {
                        if (&body == &bodies.front() && mayKeepForAgreement()) {
                            keepFor = message.fromFingerprint;
                            keptCause = KeptCause::eAgreement;
                            break;
                        }
                        bazarish::log::info("sync: {} from {}, whose request is not agreed to, dropped",
                            type, bazarish::log::redact(message.fromFingerprint));
                        noteWire(false, type + " from an unanswered request", "dropped", {});
                        continue;
                    }

                    if (asking || body.contains("bootstrap")) {
                        Bootstrap offeredRouting = bootstrapFrom(body.at("bootstrap"));
                        Contact& peer = contacts_[message.fromFingerprint];
                        if (newerState(kRoutingSlotPrefix + message.fromFingerprint, message.sentAt)) {
                            if (!introducedCert.empty()) {
                                peer.devices.take({introducedCert}, std::nullopt);
                            }
                            applyBootstrap(peer, std::move(offeredRouting), byPrimary, epochClock_());
                            tellCourier([&](OutboundCourier& courier) {
                                courier.rekey(message.fromFingerprint, peer.epochs);
                            });
                        }
                        message.establishedContact = true;
                        establishedPeers.insert(message.fromFingerprint);
                    }

                    if (type == "contact.request" || type == "contact.accept") {
                        const std::string dn = body.value("dn", std::string());
                        Contact& peer = contacts_[message.fromFingerprint];
                        if (peer.displayName.empty()) {
                            const std::string chosen = chosenName(message.fromFingerprint);
                            if (!chosen.empty()) {
                                peer.displayName = safeContactName(chosen);
                                forgetChosenName(message.fromFingerprint);
                            } else if (!dn.empty()) {
                                peer.displayName = safeContactName(dn);
                            }
                        }
                    }

                    if (asking && known && contacts_[message.fromFingerprint].issuedToThem) {
                        contacts_[message.fromFingerprint].issuedToThem = false;
                        reaskedPeers.insert(message.fromFingerprint);
                    }

                    if (body.contains("group") && known && sender->second.kind == AccountKind::eChat) {
                        message.group = groupBlockFromJson(body.at("group"));
                        message.author = body.value("author", std::string());
                        message.contactable = body.value("contactable", false);
                        message.fromHost = body.value("fromHost", false);
                    }

                    if (type == "text" || type == "contact.request") {
                        message.contentType = type;
                        message.text = body.value("text", std::string());
                        if (type == "text") {
                            message.storyRef = body.value("story", std::string());
                            if (message.storyRef.size() > kMaxMessageIdBytes) {
                                message.storyRef.clear();
                            }
                        }
                    } else if (type == kTypeGroupState && message.group) {
                        message.contentType = type;
                    } else if (type == kTypeGroupReactions && message.group) {
                        message.contentType = type;
                        message.groupReactionsJson = body.at("reactions").dump();
                    } else if (type == kTypeGroupMembers && message.group) {
                        message.contentType = type;
                        message.memberList = memberListFromJson(body);
                    } else if (type == kTypeGroupMembersAsk) {
                        message.contentType = type;
                    } else if (type == kTypeImage) {
                        message.contentType = type;
                        const nlohmann::json& picture = body.at("image");
                        message.attachmentName = offeredName(picture.value("name", std::string()));
                        message.attachmentMime = picture.value("mime", std::string());
                        message.attachmentSize = picture.value("size", std::uint64_t{0});
                        message.text = body.value("text", std::string());
                        const nlohmann::json::binary_t& data = picture.at("data").get_binary();
                        putPicture(message.e2eId, Bytes(data.begin(), data.end()));
                    } else if (type == kTypeAudio) {
                        message.contentType = type;
                        const nlohmann::json& audio = body.at("audio");
                        message.attachmentMime = "audio/opus";
                        message.attachmentSize = audio.value("size", std::uint64_t{0});
                        message.attachmentDurationMs = audio.value("durationMs", std::int64_t{0});
                        const nlohmann::json::binary_t& data = audio.at("data").get_binary();
                        putVoice(message.e2eId, Bytes(data.begin(), data.end()));
                    } else if (type == kTypeFile || type == kTypeVideo) {
                        message.contentType = type;
                        const nlohmann::json& file = body.at("file");
                        if (type != kTypeFile && file.contains("files")) {
                            throw std::runtime_error("media is one file, not a folder");
                        }
                        message.attachmentRef = file.value("sha256", std::string());
                        message.attachmentName = offeredName(file.value("name", std::string()));
                        message.attachmentMime = file.value("mime", std::string());
                        message.attachmentSize = file.value("size", std::uint64_t{0});
                        message.text = body.value("text", std::string());
                        if (file.contains("data")) {
                            const nlohmann::json::binary_t& data = file.at("data").get_binary();
                            const Bytes carried(data.begin(), data.end());
                            if (carried.size() != message.attachmentSize
                                || toHex(sha256(carried)) != message.attachmentRef) {
                                throw std::runtime_error(
                                    "a file inside a message does not match its size or digest");
                            }
                            putFile(message.e2eId, carried);
                        } else {
                            std::vector<FolderFile> files;
                            if (file.contains("files")) {
                                files = folderFilesFromJson(file.at("files"));
                                if (folderSize(files) != message.attachmentSize) {
                                    throw std::runtime_error("a folder's files do not add up to its size");
                                }
                            }
                            if (!files.empty() || message.attachmentMime == kFolderMime) {
                                message.attachmentMime = files.empty() ? std::string() : std::string(kFolderMime);
                            }
                            if (file.contains("poster")) {
                                const nlohmann::json::binary_t& poster = file.at("poster").get_binary();
                                if (poster.size() <= kMaxPosterBytes) {
                                    putPoster(message.e2eId, Bytes(poster.begin(), poster.end()));
                                } else {
                                    bazarish::log::warn("a poster of {} bytes is over {} and is not kept",
                                        poster.size(), kMaxPosterBytes);
                                }
                            }
                            const auto held = offeredFiles_.find(message.e2eId);
                            if (held != offeredFiles_.end() && held->second.peer != message.fromFingerprint) {
                                throw std::runtime_error("a file offer takes the id of another contact's file");
                            }
                            message.fileOfferJson = file.dump();
                            offered = OfferedFile{message.fromFingerprint, torrentTicketFromJson(file.at("torrent")),
                                message.attachmentName, message.attachmentRef, message.attachmentSize,
                                std::move(files), message.sentByUs};
                        }
                    } else if (type == "bot.command") {
                        message.contentType = type;
                        message.commandName = body.value("command", std::string());
                        message.commandArgs = body.value("args", std::string());
                        message.text = "/" + message.commandName
                            + (message.commandArgs.empty() ? std::string() : " " + message.commandArgs);
                    } else if (type == "bot.callback") {
                        message.contentType = type;
                        message.callbackData = body.value("data", std::string());
                        message.refId = body.value("ref", std::string());
                    } else if (type == kTypeBotMenu && !message.sentByUs) {
                        const BotMenu menu = botMenuFromJson(body);
                        if (!botMenus_.admit(message.fromFingerprint, menu.id, message.sentAt)) {
                            continue;
                        }
                        db_->putText("bot-menus", botMenus_.toJson().dump());
                        message.contentType = type;
                        message.menuItemsJson = botMenuItemsJson(menu.items).dump();
                    } else if (type == "edit") {
                        message.contentType = type;
                        message.refId = body.value("ref", std::string());
                        message.text = body.value("text", std::string());
                    } else if (type == "delete" && body.value("story", false)) {
                        if (message.fromFingerprint == fingerprint()) {
                            const std::string ref = body.at("ref").get<std::string>();
                            if (storyBook().remove(fingerprint(), ref)) {
                                dropStoryMedia(ref);
                                persistStories();
                                message.contentType = kTypeStory;
                            }
                        }
                    } else if (type == "delete" && !message.sentByUs
                        && storyBook().remove(message.fromFingerprint, body.value("ref", std::string()))) {
                        dropStoryMedia(body.at("ref").get<std::string>());
                        persistStories();
                        message.contentType = kTypeStory;
                    } else if (type == "delete") {
                        message.contentType = type;
                        message.refId = body.value("ref", std::string());
                        message.refIncoming = body.value("incoming", false);
                        if (message.sentByUs) {
                            forgetSeedPlaces(message.fromFingerprint,
                                [&message](const std::string&, const SeedPlace& place) {
                                    return place.messageId == message.refId;
                                });
                        }
                    } else if (type == kTypePin) {
                        message.contentType = type;
                        message.refId = body.at("ref").get<std::string>();
                        message.refIncoming = body.value("incoming", false);
                        message.pinned = body.at("pinned").get<bool>();
                    } else if (type == "receipt") {
                        message.contentType = type;
                        message.refId = body.value("ref", std::string());
                    } else if (type == "reaction") {
                        message.contentType = type;
                        message.refId = body.value("ref", std::string());
                        message.text = body.value("text", std::string());
                        if (!reactionWithinLimits(message.text)) {
                            bazarish::log::info("oversized reaction from {} ignored",
                                bazarish::log::redact(message.fromFingerprint));
                            continue;
                        }
                        if (takeStoryReaction(message)) {
                            if (message.fromFingerprint != fingerprint() && !message.text.empty()) {
                                message.contentType = kTypeStoryReaction;
                                message.storyRef = message.refId;
                            } else {
                                message.contentType = kTypeStorySeen;
                            }
                        }
                    } else if (type == "call.invite" || type == "call.accept" || type == "call.decline"
                        || type == "call.end" || type == "call.ring" || type == "call.taken") {
                        handleCallSignal(type, message.fromFingerprint, body, message);
                    } else if (type == kTypeCallRecord) {
                        const std::string mark = body.value("outcome", std::string());
                        if (!message.sentByUs || !isCallMark(mark)) {
                            noteWire(false, "call record", "dropped", {});
                            continue;
                        }
                        message.contentType = type;
                        message.callId = body.value("callId", std::string());
                        message.callIncoming = body.value("incoming", false);
                        message.text = mark;
                    } else if (type.starts_with("device.")
                        && message.fromFingerprint != fingerprint()) {
                        bazarish::log::warn("sync: dropping a device message from {}",
                            bazarish::log::redact(message.fromFingerprint));
                        noteWire(false, "device message from a contact", "dropped", type);
                        continue;
                    } else if (type == "device.delegation-term") {
                        message.contentType = type;
                        if (newerState(type, message.sentAt)) {
                            const std::int64_t days = body.value("days", kDefaultDelegationDays);
                            if (days >= kMinDelegationDays && days <= kMaxDelegationDays
                                && days != delegationDays_) {
                                (void)takeDelegationDays(days);
                                if (isPrimary() && hasI2pDestination() && !myDest_.empty()) {
                                    begin(redelegate(), [](const std::exception_ptr& failure) {
                                        logFailure("the delegation was not renewed for its new term", failure);
                                    });
                                }
                            }
                        }
                    } else if (type == "device.contacts-request") {
                        message.contentType = type;
                        sendContactBookTo(message.fromDevice);
                        if (isPrimary()) {
                            sendRingToDevices({}, {message.fromDevice});
                        }
                    } else if (type == "device.contact") {
                        message.contentType = type;
                        if (body.contains("contact")
                            && newerState(
                                "contact:" + body.at("contact").value("peer", std::string()),
                                message.sentAt)) {
                            applyContactBook(nlohmann::json::array({body.at("contact")}));
                        }
                    } else if (type == "device.contacts") {
                        message.contentType = type;
                        if (body.contains("contacts") && newerState(type + ":" + message.fromDevice, message.sentAt)) {
                            applyContactBook(body.at("contacts"));
                        }
                    } else if (type == "device.i2p-master-request") {
                        message.contentType = type;
                        const std::string wanted = body.value("host", std::string());
                        const bool haveWanted = !i2pMaster_.empty()
                            && (wanted.empty() || i2pRoutingHost(i2pMaster_) == wanted);
                        if (haveWanted) {
                            try {
                                syncI2pMasterToSelf();
                            } catch (const std::exception& error) {
                                log::info("could not answer a device asking for our address: {}",
                                    error.what());
                            }
                        }
                    } else if (type == "device.cell") {
                        message.contentType = type;
                        if (message.fromFingerprint == fingerprint() && isPrimary()) {
                            takeCellRereadNote(body);
                        }
                    } else if (type == "device.aliases") {
                        message.contentType = type;
                        if (message.fromFingerprint == fingerprint()) {
                            try {
                                takeDevicesAliases(body);
                            } catch (const StorageError&) {
                                throw;
                            } catch (const std::exception& error) {
                                log::info("a device's names were not taken: {}", error.what());
                            }
                        }
                    } else if (type == "device.i2p-master") {
                        message.contentType = type;
                        if (message.fromFingerprint == fingerprint() && !newerI2pMaster(body)) {
                            log::info("ignoring an address letter no newer than the one this device holds");
                        } else if (message.fromFingerprint == fingerprint()) {
                            try {
                                const Bytes master
                                    = fromBase64(body.at("i2pMaster").get<std::string>());
                                const SecretBytes sealingPem
                                    = secretText(body.at("addressSealing"));
                                const std::int64_t sentAt = body.at("sentAt").get<std::int64_t>();
                                if (i2pMaster_.empty()) {
                                    replaceI2pMaster(master, sealingPem);
                                    noteI2pMasterAt(sentAt);
                                } else if (master == i2pMaster_) {
                                    adoptAddressKeys(sealingPem);
                                    noteI2pMasterAt(sentAt);
                                } else {
                                    offeredMaster_ = OfferedMaster{master, sealingPem, sentAt};
                                    runServerDuties();
                                }
                            } catch (const StorageError&) {
                                throw;
                            } catch (const std::exception& error) {
                                bazarish::log::warn("master key from another device rejected: {}",
                                    error.what());
                            }
                        }
                    } else if (type == "avatar") {
                        message.contentType = type;
                        try {
                            const nlohmann::json& av = body.at("avatar");
                            const nlohmann::json::binary_t& raw = av.at("data").get_binary();
                            const Bytes data(raw.begin(), raw.end());
                            storeContactAvatar(
                                message.fromFingerprint, data, av.value("mime", std::string()));
                            message.avatarData = std::string(data.begin(), data.end());
                        } catch (const StorageError&) {
                            throw;
                        } catch (const std::exception& error) {
                            bazarish::log::warn("contact avatar ignored: {}", error.what());
                        }
                    } else if (type == "status") {
                        message.contentType = type;
                        storeContactStatus(
                            message.fromFingerprint, body.value("status", std::string()));
                    } else if (type == "device.status") {
                        message.contentType = type;
                        if (message.fromFingerprint == fingerprint()) {
                            const std::string text = body.value("status", std::string());
                            if (acceptableStatus(text)) {
                                if (newerState(type, message.sentAt)) {
                                    storeOwnStatus(text);
                                }
                            } else {
                                bazarish::log::warn("own status from another device ignored");
                            }
                        }
                    } else if (type == "device.avatar") {
                        if (message.fromFingerprint == fingerprint() && newerState(type, message.sentAt)) {
                            message.contentType = type;
                            try {
                                const nlohmann::json& av = body.at("avatar");
                                const nlohmann::json::binary_t& raw = av.at("data").get_binary();
                                const Bytes data(raw.begin(), raw.end());
                                storeOwnAvatar(data, av.value("mime", std::string()));
                                message.avatarData = std::string(data.begin(), data.end());
                            } catch (const StorageError&) {
                                throw;
                            } catch (const std::exception& error) {
                                bazarish::log::warn("own avatar from another device ignored: {}",
                                    error.what());
                            }
                        }
                    } else if (type == "device.contact-name") {
                        message.contentType = type;
                        if (message.fromFingerprint == fingerprint()) {
                            const auto named = contacts_.find(body.value("peer", std::string()));
                            if (named != contacts_.end()
                                && newerState(type + ":" + named->first, message.sentAt)) {
                                named->second.displayName
                                    = safeContactName(body.value("name", std::string()));
                            }
                        }
                    } else if (type == "device.chat-pin") {
                        const std::string pinned = body.value("peer", std::string());
                        if (message.fromFingerprint == fingerprint()
                            && newerState(type + ":" + pinned, message.sentAt)) {
                            message.contentType = type;
                            message.refId = pinned;
                            message.text
                                = body.value("pinned", false) ? std::string("1") : std::string("0");
                        }
                    } else if (type == "device.read") {
                        if (message.fromFingerprint == fingerprint()) {
                            message.contentType = type;
                            message.refId = body.value("peer", std::string());
                            message.text = std::to_string(body.value("ts", std::int64_t{0}));
                        }
                    } else if (type == "device.chat-clear") {
                        if (message.fromFingerprint == fingerprint()) {
                            message.contentType = type;
                            message.refId = body.value("peer", std::string());
                            forgetSeedPlaces(
                                message.refId, [](const std::string&, const SeedPlace&) { return true; });
                        }
                    } else if (type == "device.account-name") {
                        if (message.fromFingerprint == fingerprint()) {
                            message.contentType = type;
                            const std::string name = body.value("name", std::string());
                            if (!name.empty() && name.size() <= kMaxAccountNameBytes && name != name_
                                && newerState(type, message.sentAt)) {
                                name_ = name;
                                client_->setAccountLabel(accountLabel());
                                persistMeta();
                            }
                            message.text = name_;
                        }
                    } else if (type == kTypeDeviceAccountServer) {
                        message.contentType = type;
                        if (message.fromFingerprint == fingerprint() && byPrimary
                            && newerState(type, message.sentAt)) {
                            try {
                                takeServerNotice(body);
                            } catch (const StorageError&) {
                                throw;
                            } catch (const std::exception& error) {
                                log::info("a device's server notice was not taken: {}", error.what());
                            }
                        }
                    } else if (type == kTypeDeviceServers) {
                        message.contentType = type;
                        if (message.fromFingerprint == fingerprint() && isPrimary()
                            && newerState(type, message.sentAt)) {
                            try {
                                const nlohmann::json servers = body.at("servers");
                                checkServers(servers);
                                message.text = servers.dump();
                            } catch (const std::exception& error) {
                                log::info("a device's own servers were not taken: {}", error.what());
                            }
                        }
                    } else if (type == "device.account-prefs") {
                        if (message.fromFingerprint == fingerprint()
                            && newerState(type, message.sentAt)) {
                            message.contentType = type;
                            const bool accept = body.value("acceptCalls", acceptCalls_);
                            const bool receipts = body.value("sendReceipts", sendReceipts_);
                            const bool presence = body.value("showPresence", showPresence_);
                            if (accept != acceptCalls_ || receipts != sendReceipts_
                                || presence != showPresence_) {
                                acceptCalls_ = accept;
                                sendReceipts_ = receipts;
                                showPresence_ = presence;
                                persistMeta();
                                if (presence_) {
                                    presence_->setShown(showPresence_);
                                }
                            }
                        }
                    } else if (type == "device.saved-clear") {
                        if (message.fromFingerprint == fingerprint()) {
                            message.contentType = type;
                        }
                    } else if (type == "device.contact-remove") {
                        if (message.fromFingerprint == fingerprint()) {
                            message.contentType = type;
                            message.refId = body.value("peer", std::string());
                            if (newerState("contact:" + message.refId, message.sentAt)) {
                                removeContact(message.refId);
                            }
                        }
                    } else if (type == "device.contact-block") {
                        if (message.fromFingerprint == fingerprint()) {
                            message.contentType = type;
                            message.refId = body.value("peer", std::string());
                            const bool blocked = body.value("blocked", false);
                            if (!message.refId.empty()
                                && newerState(type + ":" + message.refId, message.sentAt)) {
                                if (blocked) {
                                    blocked_.insert(message.refId);
                                } else {
                                    blocked_.erase(message.refId);
                                }
                                persistBlocked();
                            }
                            message.text = isBlocked(message.refId) ? std::string("1") : std::string("0");
                        }
                    } else if (type == "device.contact-accepted") {
                        if (message.fromFingerprint == fingerprint()) {
                            message.contentType = type;
                            message.refId = body.value("peer", std::string());
                            const auto known = contacts_.find(message.refId);
                            if (known != contacts_.end() && !known->second.issuedToThem) {
                                known->second.issuedToThem = true;
                                persistContacts();
                            }
                        }
                    } else if (type == "device.contact-prefs") {
                        if (message.fromFingerprint == fingerprint()) {
                            message.contentType = type;
                            message.refId = body.value("peer", std::string());
                            const auto known = contacts_.find(message.refId);
                            if (known != contacts_.end()
                                && newerState(type + ":" + message.refId, message.sentAt)) {
                                known->second.notifications = body.value("notifications", true);
                                known->second.allowCalls = body.value("allowCalls", true);
                                known->second.stories = body.value("stories", true);
                                persistContacts();
                                if (!known->second.stories) {
                                    dropStoriesOf(message.refId);
                                }
                            }
                        }
                    } else if (type == "chat.clear") {
                        message.contentType = type;
                    } else if (type == kTypeChatTimer
                        && isChatTimerChoice(body.value("seconds", std::int64_t{-1}))) {
                        message.contentType = type;
                        message.timerSeconds = body.at("seconds").get<std::int64_t>();
                    } else if (type == "contact.accept") {
                        message.contentType = type;
                    } else if (type == kTypeStory) {
                        if (!fromOurselves && !message.sentByUs) {
                            takeStory(message, body);
                        }
                    } else if (type == kTypeStorySeen) {
                        if (!fromOurselves && !message.sentByUs
                            && storyBook().addViewer(body.at("ref").get<std::string>(), message.fromFingerprint)) {
                            persistStories();
                            message.contentType = type;
                            message.refId = body.at("ref").get<std::string>();
                        }
                    } else if (type == kTypeDeviceStory) {
                        if (message.fromFingerprint == fingerprint()) {
                            takeOwnStory(body);
                            message.contentType = kTypeStory;
                        }
                    } else if (type == kTypeDeviceStorySeen) {
                        if (message.fromFingerprint == fingerprint()
                            && storyBook().markSeen(body.at("author").get<std::string>(), body.at("ref").get<std::string>())) {
                            persistStories();
                            message.contentType = kTypeStorySeen;
                        }
                    } else if (type == kTypeSeed) {
                        message.contentType = type;
                        if (message.sentByUs) {
                            takeSeedCopy(message, body.at("file"));
                        } else {
                            message.seedJson = body.at("seed").dump();
                        }
                    } else if (type == kTypeSeedStop) {
                        message.contentType = type;
                        message.refId = body.value("infohash", std::string());
                        message.seedStopAll = body.value("all", false);
                    } else if (type == kTypeSeederAck) {
                        message.contentType = type;
                        message.refId = body.at("ref").get<std::string>();
                    } else if (type == kTypeSeederState) {
                        message.contentType = type;
                        if (!fromOurselves && !message.sentByUs && sender != contacts_.end()
                            && sender->second.kind == AccountKind::eSeeder) {
                            takeSeederState(message, body);
                            takeStorySeederState(message.fromFingerprint, seederStateFromJson(body));
                        }
                    } else if (type == kTypeFileSeed) {
                        message.contentType = type;
                        message.refId = body.at("infohash").get<std::string>();
                        if (!fromOurselves && torrents_ != nullptr) {
                            torrents_->seedAsked(message.refId, message.fromFingerprint);
                        }
                    } else if (type == kTypePresenceSchedule) {
                        message.contentType = type;
                        if (!fromOurselves && !message.sentByUs) {
                            takePresenceSchedule(message.fromFingerprint, body);
                        }
                    } else if (type == kTypeAccountCard) {
                        message.contentType = type;
                        if (!fromOurselves && !message.sentByUs
                            && takeCardLetter(message.fromFingerprint, body)) {
                            movedPeers.insert(message.fromFingerprint);
                        }
                    } else if (type == kTypeContactKnows) {
                        message.contentType = type;
                    } else if (type == kTypeDeviceEpochs) {
                        message.contentType = type;
                        if (fromOurselves) {
                            takeOwnEpochs(message.fromDevice, body);
                        }
                    } else {
                        message.contentType = "unsupported";
                        message.rawType = type;
                        message.rawBody = nlohmann::json::to_cbor(body);
                    }

                    if (body.contains("keyboard")) {
                        const bool fromBot = message.sentByUs ? speaksAsBot(kind())
                                                              : (known && speaksAsBot(sender->second.kind));
                        if (fromBot && keyboardWithinLimits(body.at("keyboard"))) {
                            message.keyboardJson = body.at("keyboard").dump();
                        } else {
                            bazarish::log::info("sync: a keyboard from {} dropped",
                                bazarish::log::redact(message.fromFingerprint));
                        }
                    }
                    if (body.contains("menuId")) {
                        message.menuId = botMenuIdFromJson(body.at("menuId"));
                    }
                    if (body.contains("replyTo")) {
                        message.replyTo = body.value("replyTo", std::string());
                    }
                    message.after = body.value("after", std::string());
                    message.partOf = body.value("partOf", std::string());
                    if (message.partOf.size() > kMaxMessageIdBytes) {
                        throw std::runtime_error("partOf is longer than a message id may be");
                    }
                    if (!message.partOf.empty() && message.contentType == kTypeAudio) {
                        bazarish::log::error(
                            "a voice message is part of {}: a voice message joins no album",
                            message.partOf);
                        message.partOf.clear();
                    }
                    noteWire(false,
                        (message.contentType.empty() ? std::string("content")
                                                     : message.contentType)
                            + " from " + wireName(message.fromFingerprint),
                        {},
                        "id " + entry.id.substr(0, std::min(entry.id.size(), kShortFingerprintChars)));
                    if (offered.has_value()) {
                        offeredFiles_[message.e2eId] = std::move(*offered);
                        persistOfferedFiles();
                    }
                    if (message.contentType == "delete" && !message.refIncoming) {
                        forgetOffered(message.refId, message.fromFingerprint);
                    }
                    surfaced.push_back(std::move(message));
                } catch (const StorageError&) {
                    throw;
                } catch (const std::exception& error) {
                    bazarish::log::warn("sync: dropping an unreadable message: {}", error.what());
                    noteWire(false, "unreadable message", "dropped", error.what());
                    if (contacts_.contains(verifiedFrom) && !isBlocked(verifiedFrom)) {
                        unreadFrom.insert(verifiedFrom);
                    }
                }
            }
            if (!keepFor.empty()) {
                if (keepItem({entry, blob}, keptCause, keepFor)) {
                    unrecordedLetters_.erase(entry.id);
                    continue;
                }
                unreadFrom.insert(keepFor);
            }
            for (const std::string& peer : unreadFrom) {
                IncomingMessage note;
                note.contentType = kTypeUnreadable;
                note.fromFingerprint = peer;
                note.e2eId = entry.id;
                surfaced.push_back(std::move(note));
            }
            if (surfaced.empty()) {
                releaseItem(entry.id);
            } else {
                // The envelope is acknowledged with its last message, once all before it are kept.
                surfaced.back().pendingId = entry.id;
                awaitingAck_.insert(entry.id);
            }
            std::move(surfaced.begin(), surfaced.end(), std::back_inserter(result));
        } catch (const StorageError&) {
            throw;
        } catch (const std::exception& error) {
            dropUnreadable(entry.id, error.what());
        }
    }
    persistContacts();
    db_->forgetLettersBefore(nowMillis() - kLetterMemoryMs);

    for (const std::string& peer : reaskedPeers) {
        try {
            acceptContactRequest(peer);
        } catch (const StorageError&) {
            throw;
        } catch (const std::exception& error) {
            bazarish::log::warn("could not agree again to {}: {}",
                bazarish::log::redact(peer), error.what());
        }
    }

    for (const std::string& peer : establishedPeers) {
        sendActiveStoriesTo(peer);
        maybeSendAvatarToContact(peer);
        maybeSendStatusToContact(peer);
        offerPresenceSchedule(peer);
    }

    for (const std::string& peer : heardFrom) {
        const auto contact = contacts_.find(peer);
        if (contact != contacts_.end() && !epochFor(contact->second.epochs, epochClock_()).has_value()
            && queuedLetter(peer, [](const OutboxEntry&) { return true; })) {
            if (movedPeers.contains(peer)) {
                cardTries_.erase(peer);
            }
            refreshContactEpochs(peer, CardAsk::eEvent);
        }
    }

    if (presence_) {
        for (const std::string& peer : wroteToUs) {
            presence_->contactActive(peer);
        }
    }

    for (const std::string& peer : heardFrom) {
        if (queuedLetter(peer, [](const OutboxEntry& entry) { return entry.givenUp; })) {
            retryUnsent(peer);
        }
        noteExchange(peer);
        const auto contact = contacts_.find(peer);
        if (contact != contacts_.end() && !contact->second.dest.empty()) {
            tellCourier(
                [&contact](OutboundCourier& courier) { courier.heard(contact->second.dest); });
        }
    }

    askForMissingEpochKeys();
    if (std::find(contactsAskedBy_.begin(), contactsAskedBy_.end(), deviceId())
        == contactsAskedBy_.end()) {
        contactsAskedBy_.push_back(deviceId());
        persistMeta();
        try {
            askDevicesForContacts();
        } catch (const std::exception& error) {
            bazarish::log::warn("sync: could not ask for the address book: {}", error.what());
        }
    }
    if (autoAckSurfaced) {
        for (IncomingMessage& message : result) {
            releaseItem(std::exchange(message.pendingId, {}));
        }
    }
    return result;
}

bool Session::letterTaken(const LetterKey& letter) const
{
    return std::any_of(unrecordedLetters_.begin(), unrecordedLetters_.end(),
               [&letter](const auto& item) { return item.second.contains(letter); })
        || db_->letterTaken(letter);
}

void Session::recordLetters(const std::string& pendingId)
{
    const auto taken = unrecordedLetters_.find(pendingId);
    if (taken == unrecordedLetters_.end()) {
        return;
    }
    db_->keepLetters(taken->second, nowMillis());
    unrecordedLetters_.erase(taken);
}

Task<> Session::ackPending(const std::string pendingId)
{
    recordLetters(pendingId);
    forgetPending(pendingId);
    const auto request = [pendingId](Client& client) {
        client.ack({pendingId});
        return true;
    };
    (void)co_await onServer(request, Line::eMail);
}

void Session::askForMissingEpochKeys()
{
    const bool waitsForKey = std::any_of(kept_.begin(), kept_.end(),
        [](const auto& item) { return item.second.cause == KeptCause::eEpochKey; });
    const PresenceDay today = presenceDayOf(epochClock_());
    if ((!waitsForKey && (createsEpochs() || ring_->holds(currentEpoch()))) || epochKeysAskedDay_ == today) {
        return;
    }
    epochKeysAskedDay_ = today;
    try {
        askDevicesForContacts();
    } catch (const StorageError&) {
        throw;
    } catch (const std::exception& error) {
        bazarish::log::warn("sync: could not ask for the epoch keys this device misses: {}", error.what());
    }
}

void Session::onServerAnswered(std::function<void()> tell)
{
    const std::lock_guard<std::mutex> lock(serverAnswered_->mutex);
    serverAnswered_->tell = std::move(tell);
}

void Session::openOutboxWhenAnswered(MailWaitGate& gate)
{
    gate.onAnswered([outbound = std::weak_ptr<Outbound>(outbound_), pause = serverPause_,
                        news = courierNews_]() {
        if (pause->untilMs.exchange(0) != 0) {
            (*news)();
        }
        const std::shared_ptr<Outbound> held = outbound.lock();
        if (!held) {
            return;
        }
        const std::lock_guard<std::mutex> lock(held->mutex);
        if (held->courier) {
            held->courier->heard(kOwnMailboxRoute);
        }
    });
}

void Session::setAckSink(AckSink sink)
{
    ackSink_ = std::move(sink);
}

void Session::onUnreadableMail(std::function<void()> tell)
{
    unreadableMail_ = std::move(tell);
}

void Session::dropUnreadable(const std::string& pendingId, const std::string& why)
{
    bazarish::log::warn("sync: an unreadable mailbox item was released: {}", why);
    noteWire(false, "unreadable item", "dropped", why);
    releaseItem(pendingId);
    if (unreadableMail_) {
        unreadableMail_();
    }
}

bool Session::awaitsOwnEpochKey(const Bytes& kid) const
{
    if (namesDevice(kid) || ring_->holdsKid(kid)) {
        return false;
    }
    const std::optional<EpochKidParts> parts = parseEpochKid(kid);
    if (!parts.has_value() || parts->by == deviceId()
        || epochClock_() >= epochEnd(parts->n) + kEpochKeptAfterEndSeconds) {
        return false;
    }
    const std::optional<DeviceCertificate> maker = ownBook_.active(parts->by);
    return maker.has_value() && maker->role == DeviceRole::ePrimary;
}

bool Session::keepItem(const MailboxItem& item, const KeptCause cause, const std::string& waitsOn)
{
    if (!keptMail_->keep(item.entry.id)) {
        return false;
    }
    bazarish::log::info("sync: item {} is kept until {} arrives", item.entry.id, keptUntil(cause));
    kept_.insert_or_assign(item.entry.id, KeptItem{item, cause, waitsOn});
    return true;
}

bool Session::mayKeepForAgreement() const
{
    return !siblingDevices().empty()
        && std::count_if(kept_.begin(), kept_.end(),
               [](const auto& item) { return item.second.cause == KeptCause::eAgreement; })
        < kMaxKeptForAgreement;
}

std::string Session::keptUntil(const KeptCause cause)
{
    switch (cause) {
    case KeptCause::eEpochKey:
        return "its epoch key";
    case KeptCause::eContactDevice:
        return "its author's device";
    case KeptCause::eAgreement:
        return "word that its author's request was agreed to";
    }
    throw std::logic_error("a cause to keep an item without a name");
}

bool Session::keptIsReady(const KeptItem& kept, const bool ownKeys, const std::set<std::string>& devicesFor) const
{
    if (kept.cause == KeptCause::eEpochKey) {
        return ownKeys && !awaitsOwnEpochKey(fromHex(kept.waitsOn));
    }
    if (kept.cause == KeptCause::eContactDevice) {
        return devicesFor.contains(kept.waitsOn);
    }
    const auto author = contacts_.find(kept.waitsOn);
    return author == contacts_.end() || author->second.issuedToThem || bootstrapQueued(kept.waitsOn);
}

bool Session::keptMailReady() const
{
    return std::any_of(kept_.begin(), kept_.end(), [this](const auto& held) {
        return keptIsReady(held.second, ownKeysArrived_, devicesArrivedFor_);
    });
}

bool Session::appendReadyKept(std::vector<MailboxItem>& items)
{
    const bool ownKeys = std::exchange(ownKeysArrived_, false);
    const std::set<std::string> devicesFor = std::exchange(devicesArrivedFor_, {});
    bool added = false;
    for (auto held = kept_.begin(); held != kept_.end();) {
        const KeptItem& kept = held->second;
        if (!keptIsReady(kept, ownKeys, devicesFor)) {
            ++held;
            continue;
        }
        keptMail_->release(held->first);
        items.push_back(kept.item);
        added = true;
        held = kept_.erase(held);
    }
    return added;
}

void Session::releaseItem(const std::string& pendingId)
{
    if (pendingId.empty()) {
        return;
    }
    listAskedFor_.erase(pendingId);
    recordLetters(pendingId);
    awaitingAck_.insert(pendingId);
    if (!ackSink_) {
        owedAcks_.push_back(pendingId);
        return;
    }
    ackSink_(pendingId);
}

Task<> Session::flushOwedAcks()
{
    if (owedAcks_.empty()) {
        co_return;
    }
    const std::vector<std::string> owed = owedAcks_;
    const auto request = [owed](Client& client) {
        client.ack(owed);
        return true;
    };
    (void)co_await onServer(request, Line::eMail);
    for (const std::string& pendingId : owed) {
        awaitingAck_.erase(pendingId);
        std::erase(owedAcks_, pendingId);
    }
}

std::vector<Session::MailboxItem> Session::fetchMailbox(
    Client& client, const std::vector<PendingEntry>& batch)
{
    std::vector<std::string> ids;
    ids.reserve(batch.size());
    for (const PendingEntry& entry : batch) {
        ids.push_back(entry.id);
    }
    std::map<std::string, Bytes> served;
    for (FetchedItem& item : client.fetch(ids)) {
        served.emplace(std::move(item.id), std::move(item.blob));
    }
    std::vector<MailboxItem> items;
    for (const PendingEntry& entry : batch) {
        if (const auto found = served.find(entry.id); found != served.end()) {
            items.push_back({entry, std::move(found->second)});
        }
    }
    return items;
}

void Session::forgetPending(const std::string& pendingId)
{
    if (pendingId.empty()) {
        return;
    }
    awaitingAck_.erase(pendingId);
    unrecordedLetters_.erase(pendingId);
}

bool Session::canWriteTo(const std::string& peerFingerprint) const
{
    const auto known = contacts_.find(peerFingerprint);
    return known != contacts_.end() && !known->second.sendPass.empty();
}

namespace {

std::string pictureKey(const std::string& e2eId)
{
    return kPictureKeyPrefix + e2eId;
}

std::string voiceKey(const std::string& e2eId)
{
    return kVoiceKeyPrefix + e2eId;
}

}  // namespace

void Session::putPicture(const std::string& e2eId, const Bytes& bytes)
{
    if (db_->has(pictureKey(e2eId))) {
        return;
    }
    db_->put(pictureKey(e2eId), bytes);
}

std::optional<Bytes> Session::picture(const std::string& e2eId) const
{
    return db_->get(pictureKey(e2eId));
}

void Session::putFile(const std::string& e2eId, const Bytes& bytes)
{
    if (db_->has(kFileKeyPrefix + e2eId)) {
        return;
    }
    db_->put(kFileKeyPrefix + e2eId, bytes);
}

void Session::putPoster(const std::string& e2eId, const Bytes& bytes)
{
    if (!db_->has(kPosterKeyPrefix + e2eId)) {
        db_->put(kPosterKeyPrefix + e2eId, bytes);
    }
}

std::optional<Bytes> Session::fileBytes(const std::string& e2eId) const
{
    return db_->get(kFileKeyPrefix + e2eId);
}

void Session::dropMedia(const std::string& e2eId)
{
    for (const std::string& key : {pictureKey(e2eId), voiceKey(e2eId), kFileKeyPrefix + e2eId, kPosterKeyPrefix + e2eId}) {
        if (db_->has(key)) {
            db_->erase(key);
        }
    }
}

void Session::putVoice(const std::string& e2eId, const Bytes& bytes)
{
    if (db_->has(voiceKey(e2eId))) {
        return;
    }
    db_->put(voiceKey(e2eId), bytes);
}

std::optional<Bytes> Session::voice(const std::string& e2eId) const
{
    return db_->get(voiceKey(e2eId));
}

Task<> Session::closeAccountOnServer()
{
    requirePrimary("delete the account");
    const auto request = [](Client& client) {
        client.closeAccount();
        return true;
    };
    (void)co_await onServer(request);
}

void Session::onCourierNews(std::function<void()> tell)
{
    const std::lock_guard<std::mutex> lock(courierNews_->mutex);
    courierNews_->tell = std::move(tell);
}

void Session::onOwnDevicesChanged(std::function<void()> tell)
{
    ownDevicesChanged_ = std::move(tell);
}

void Session::flushPendingEchoes()
{
    settleErrands();
    runServerDuties();
    sendSharedFiles();
    sendSeedAsks();
    if (!switchedOff_ && letterWaits()) {
        resumeDeliveries();
    }
    settleDeliveries();
    takeNewerLeaseSets();
    keepEpochs();
    keepPresenceSchedules();
}

std::optional<std::chrono::milliseconds> Session::untilNextDue() const
{
    std::optional<std::chrono::milliseconds> soonest;
    const auto dueIn = [&soonest](const std::chrono::milliseconds in) {
        const std::chrono::milliseconds wait = std::max(in, std::chrono::milliseconds::zero());
        if (!soonest.has_value() || wait < *soonest) {
            soonest = wait;
        }
    };
    const auto dueAt = [&dueIn](const std::int64_t atSecond, const std::int64_t nowSecond) {
        dueIn(std::chrono::seconds(atSecond - nowSecond));
    };
    const auto dueNow = [&dueIn]() { dueIn(std::chrono::milliseconds::zero()); };

    {
        const std::lock_guard<std::mutex> lock(outbound_->mutex);
        if (!switchedOff_ && letterWaits() && !outbound_->courier) {
            dueNow();
        }
    }
    {
        const std::lock_guard<std::mutex> lock(settledQueue_->mutex);
        if (!settledQueue_->settled.empty() || !settledQueue_->silent.empty()) {
            dueNow();
        }
    }
    {
        const std::lock_guard<std::mutex> lock(newerLeaseSets_->mutex);
        if (!newerLeaseSets_->dests.empty()) {
            dueNow();
        }
    }
    if (errandsToSettle()) {
        dueNow();
    }
    if (const std::optional<std::int64_t> at = serverDutyAtMs(); at.has_value()) {
        dueIn(std::chrono::milliseconds(*at - nowMillis()));
    }
    {
        const std::lock_guard<std::mutex> lock(transfers_->mutex);
        if (!transfers_->shared.empty()) {
            dueNow();
        }
    }

    const std::int64_t epochUtc = epochClock_();
    if (const std::optional<EpochNumber> oldest = ring_->first(); oldest.has_value()) {
        dueAt(epochEnd(*oldest) + kEpochKeptAfterEndSeconds, epochUtc);
    }
    if (!switchedOff_) {
        const PresenceDay today = presenceDayOf(epochUtc);
        if (epochsCheckedDay_ != today) {
            dueNow();
        }
        dueAt(presenceDayStart(today + 1), epochUtc);
        std::optional<EpochNumber> publishedThrough;
        for (const auto& [peerFingerprint, at] : epochsDue_) {
            if (at > epochUtc) {
                dueAt(at, epochUtc);
                continue;
            }
            if (!publishedThrough.has_value()) {
                publishedThrough = publishedEpochsThrough();
            }
            if (!epochsWaitForCard(peerFingerprint, *publishedThrough)) {
                dueNow();
            }
        }
        if (cardMayBeStale_ && cardRetryAt_.has_value() && cardMayGoOut()) {
            dueAt(*cardRetryAt_, epochUtc);
        }
        if (createsEpochs()) {
            for (const auto& [n, at] : epochsMakeAt_) {
                dueAt(at, epochUtc);
            }
            const EpochNumber current = epochAt(epochUtc);
            if (!ring_->holds(current) && !epochsMakeAt_.contains(current)) {
                dueNow();
            }
            const EpochNumber last = std::max(current, ring_->last().value_or(current));
            if (!lessThanAnEpochAhead(last, epochUtc)) {
                dueAt(epochStart(last) + 1, epochUtc);
            } else if (!epochsMakeAt_.contains(last + 1)) {
                dueNow();
            }
        }
    }

    if (kind_ == AccountKind::eUser && !switchedOff_) {
        const std::int64_t presenceUtc = presenceClock_();
        const PresenceDay today = presenceDayOf(presenceUtc);
        if (presenceCheckedDay_ != today) {
            dueNow();
        }
        dueAt(presenceDayStart(today + 1), presenceUtc);
        for (const auto& [peerFingerprint, at] : presenceDue_) {
            dueAt(at, presenceUtc);
        }
    }
    return soonest;
}

void Session::settleDeliveries()
{
    std::vector<std::pair<std::uint64_t, DeliveryOutcome>> settled;
    std::vector<std::pair<std::uint64_t, std::int64_t>> silent;
    {
        const std::lock_guard<std::mutex> lock(settledQueue_->mutex);
        settled.swap(settledQueue_->settled);
        silent.swap(settledQueue_->silent);
    }
    for (const auto& [seq, sinceMs] : silent) {
        const auto found = outbox_.find(seq);
        if (found != outbox_.end()) {
            found->second.silentSinceMs = sinceMs;
            db_->put(kOutboxEntryPrefix + std::to_string(seq), outboxEntryBytes(found->second));
        }
    }
    for (const auto& [seq, outcome] : settled) {
        applySettled(seq, outcome);
    }
}

void Session::echoSentToSelf(const std::string& peerFingerprint, const nlohmann::json& inner)
{
    if (myDest_.empty() || myServingKeyB64_.empty()) {
        return;
    }
    const nlohmann::json echo = envelope("device.message", toHex(randomBytes(16)), {
        {"peer", peerFingerprint},
        {"message", inner},
    });
    submitSignedToSelf(echo, "device.message");
}

void Session::askDevicesForContacts()
{
    const std::vector<std::string> siblings = registeredSiblings();
    if (siblings.empty()) {
        return;
    }
    const nlohmann::json inner
        = envelope("device.contacts-request", toHex(randomBytes(16)), nlohmann::json::object());
    submitSignedToDevices(siblings, inner, "device.contacts-request");
}

nlohmann::json Session::contactBookEntry(
    const std::string& peerFingerprint, const Contact& contact) const
{
    nlohmann::json certs = nlohmann::json::array();
    for (const Bytes& der : contact.devices.activeCertDers()) {
        certs.push_back(toBase64(der));
    }
    nlohmann::json entry = {
        {"peer", peerFingerprint},
        {"kind", std::string(accountKindName(contact.kind))},
        {"pass", contact.sendPass},
        {"epochs", epochsJson(contact.epochs)},
        {"epochsSentThrough", contact.epochsSentThrough},
        {"dest", contact.dest},
        {"servingKey", contact.servingSealingB64},
        {"cardKey", contact.cardKey.empty() ? std::string() : linkKeyText(contact.cardKey)},
        {"name", contact.displayName},
        {"notifications", contact.notifications},
        {"allowCalls", contact.allowCalls},
        {"stories", contact.stories},
        {"issuedToThem", contact.issuedToThem},
        {"blocked", isBlocked(peerFingerprint)},
        {"certs", certs},
        {"card", toBase64(contact.card)},
    };
    if (sharePresence(kind_, contact.kind)) {
        entry["presence"] = presenceScheduleJson(contact.presence);
        entry["presenceSentThrough"] = contact.presenceSentThrough;
    }
    if (!contact.avatar.empty()) {
        entry["avatar"] = toBase64(contact.avatar);
        entry["avatarMime"] = contact.avatarMime;
    }
    entry["status"] = contact.status;
    if (const auto seeder = seeders_.find(peerFingerprint); seeder != seeders_.end()) {
        entry["seeder"] = seederStateToJson(seeder->second);
    }
    return entry;
}

void Session::sendContactBookTo(const std::string& toDevice)
{
    if (!ownSealing_.contains(toDevice) || contacts_.empty()) {
        return;
    }
    std::vector<nlohmann::json> chunk;
    std::size_t chunkBytes = 0;
    const auto flush = [&]() {
        if (chunk.empty()) {
            return;
        }
        const nlohmann::json inner = envelope("device.contacts", toHex(randomBytes(16)), {
            {"contacts", chunk},
        });
        submitSignedToDevices({toDevice}, inner, "device.contacts");
        chunk.clear();
        chunkBytes = 0;
    };
    for (const auto& [peerFingerprint, contact] : contacts_) {
        nlohmann::json entry = contactBookEntry(peerFingerprint, contact);
        std::size_t entryBytes = encodedBody(entry).size();
        if (entryBytes > kContactBookChunkBytes && entry.contains("avatar")) {
            entry.erase("avatar");
            entry.erase("avatarMime");
            entryBytes = encodedBody(entry).size();
        }
        if (chunkBytes + entryBytes > kContactBookChunkBytes) {
            flush();
        }
        chunkBytes += entryBytes;
        chunk.push_back(std::move(entry));
    }
    flush();
}

void Session::applyContactBook(const nlohmann::json& entries)
{
    bool changed = false;
    for (const nlohmann::json& entry : entries) {
        const std::string peerFingerprint = entry.value("peer", std::string());
        if (peerFingerprint.empty() || peerFingerprint == fingerprint()) {
            continue;
        }
        const bool isNew = contacts_.find(peerFingerprint) == contacts_.end();
        Contact& contact = contacts_[peerFingerprint];
        const auto fill = [](std::string& field, const std::string& value) {
            if (field.empty() && !value.empty()) {
                field = value;
            }
        };
        contact.epochs = mergedEpochs(contact.epochs, epochsFromJson(entry.at("epochs")), epochClock_());
        contact.epochsSentThrough
            = std::max(contact.epochsSentThrough, entry.at("epochsSentThrough").get<EpochNumber>());
        fill(contact.dest, entry.value("dest", std::string()));
        fill(contact.servingSealingB64, entry.value("servingKey", std::string()));
        if (const std::string cardKey = entry.value("cardKey", std::string());
            contact.cardKey.empty() && !cardKey.empty()) {
            contact.cardKey = linkKeyFromText(cardKey);
        }
        fill(contact.displayName, entry.value("name", std::string()));
        try {
            const Bytes cardDer = fromBase64(entry.at("card").get<std::string>());
            if (!cardDer.empty()) {
                const ContactCard card = ContactCard::verify(cardDer);
                if (card.fingerprint() != peerFingerprint) {
                    throw std::runtime_error("the card of another account");
                }
                takeContactCard(peerFingerprint, contact, card, cardDer);
            }
            std::vector<Bytes> certs;
            for (const nlohmann::json& cert : entry.at("certs")) {
                const Bytes der = fromBase64(cert.get<std::string>());
                if (DeviceCertificate::verify(der).root != peerFingerprint) {
                    throw std::runtime_error("a certificate of another account");
                }
                certs.push_back(der);
            }
            if (contact.devices.take(certs)) {
                devicesArrivedFor_.insert(peerFingerprint);
            }
        } catch (const std::exception& error) {
            bazarish::log::warn("another device's book of {} was not taken: {}",
                bazarish::log::redact(peerFingerprint), error.what());
        }
        if (isNew) {
            contact.kind = accountKindFromName(entry.at("kind").get<std::string>());
        }
        if (sharePresence(kind_, contact.kind)) {
            contact.presence = mergedSchedule(contact.presence,
                presenceScheduleFromJson(entry.at("presence")), presenceToday());
            contact.presenceSentThrough = std::max(contact.presenceSentThrough,
                entry.at("presenceSentThrough").get<PresenceDay>());
        }
        if (isNew) {
            contact.notifications = entry.value("notifications", true);
            contact.allowCalls = entry.value("allowCalls", true);
            contact.stories = entry.value("stories", true);
            contact.issuedToThem = entry.value("issuedToThem", false);
            contact.sendPass = entry.value("pass", std::string());
            if (entry.value("blocked", false)) {
                blocked_.insert(peerFingerprint);
            }
        }
        if (entry.contains("seeder") && !seeders_.contains(peerFingerprint)) {
            seeders_[peerFingerprint] = seederStateFromJson(entry.at("seeder"));
            persistSeeders();
        }
        if (contact.status.empty()) {
            if (const std::string status = entry.value("status", std::string());
                acceptableStatus(status)) {
                contact.status = status;
            }
        }
        if (contact.avatar.empty() && entry.contains("avatar")) {
            storeContactAvatar(peerFingerprint, fromBase64(entry.at("avatar").get<std::string>()),
                entry.value("avatarMime", std::string()));
        }
        changed = true;
    }
    if (changed) {
        persistContacts();
        db_->putText("blocked", nlohmann::json(blocked_).dump());
    }
}

void Session::setAudioBackend(AudioSourceFactory sourceFactory, AudioSinkFactory sinkFactory)
{
    audioSourceFactory_ = std::move(sourceFactory);
    audioSinkFactory_ = std::move(sinkFactory);
}

std::shared_ptr<bazarish::i2p::Endpoint> Session::openCallMediaSession()
{
    bazarish::i2p::EndpointConfig config;
    config.privacy = bazarish::i2p::Privacy::eMinimal;
    config.tunnelQuantity = bazarish::i2p::kCallTunnelQuantity;
    config.published = true;
    config.label = "Call media";
    config.accountLabel = accountLabel();
    config.traffic = bazarish::i2p::Traffic::eRaw;
    config.realtime = true;
    return i2pRouter().createEndpoint(config);
}

void Session::startCallMedia()
{
    call_.lastPacketAtMs = nowMillis();
    call_.transport = std::make_unique<I2pCallTransport>(*call_.dgram, call_.peerMediaDest);
    call_.media = std::make_unique<CallMedia>(*call_.transport, audioSourceFactory_(),
        audioSinkFactory_(), call_.mediaKey.bytes(),
        call_.initiator ? CallRole::eCaller : CallRole::eCallee);
    call_.media->setMuted(call_.muted);
    bazarish::log::info("call media: from {} to {}",
        bazarish::log::redact(call_.dgram->routingHost()),
        bazarish::log::redact(call_.peerMediaDest));
    try {
        call_.media->start();
    } catch (const std::exception&) {
        endCall();
        throw;
    }
}

void Session::clearCall()
{
    if (call_.media) {
        bazarish::log::info("call media: {} datagrams sent, {} received",
            call_.media->packetsSent(), call_.media->packetsReceived());
        call_.media->stop();
    }
    call_.media.reset();
    call_.transport.reset();
    call_.dgram.reset();
    call_.state = CallState::eIdle;
    call_.callId.clear();
    call_.peerFingerprint.clear();
    call_.peerMediaDest.clear();
    call_.mediaKey.clear();
    call_.initiator = false;
    call_.muted = false;
    call_.startedAtMs = 0;
    call_.invitedAtMs = 0;
    call_.answerByMs = 0;
    call_.peerRingingAtMs = 0;
    call_.lastPacketsReceived = 0;
    call_.lastPacketAtMs = 0;
}

void Session::announceCallTaken(const std::string& callId)
{
    const nlohmann::json inner = envelope("call.taken", toHex(randomBytes(16)), {
        {"callId", callId},
    });
    try {
        submitSignedToSelf(inner, "call.taken", {}, {},
            inner.at("sentAt").get<std::int64_t>() + kCallAnswerWindowMs);
    } catch (const std::exception& error) {
        bazarish::log::warn("other devices not told the call was taken: {}", error.what());
    }
}

void Session::sendCallSignal(const std::string& peerFingerprint, const std::string& type,
    nlohmann::json extra, const DeliveryWatch& watch)
{
    nlohmann::json inner = envelope(type, newMessageId());
    for (const auto& field : extra.items()) {
        inner[field.key()] = field.value();
    }
    LetterTerms terms;
    terms.notAfterMs = inner.at("sentAt").get<std::int64_t>() + kCallAnswerWindowMs;
    sendContent(peerFingerprint, std::move(inner), watch, false, terms);
}

void Session::requireAudioBackend() const
{
    if (!audioSourceFactory_ || !audioSinkFactory_) {
        throw std::runtime_error("this account has no audio to call with");
    }
}

void Session::startCall(const std::string& peerFingerprint)
{
    if (call_.state != CallState::eIdle) {
        throw std::runtime_error("a call is already in progress");
    }
    requireAudioBackend();
    if (contacts_.find(peerFingerprint) == contacts_.end()) {
        throw std::runtime_error("unknown contact: " + peerFingerprint);
    }
    call_.stage = CallStage::ePreparing;
    auto dgram = openCallMediaSession();
    const std::string callId = toHex(randomBytes(8));
    const SecretBytes mediaKey(randomBytes(kAeadKeyBytes));
    const std::int64_t invitedAt = nowMillis();
    sendCallSignal(peerFingerprint, "call.invite",
        {
            {"callId", callId},
                    {"dest", dgram->routingHost()},
            {"key", toBase64(mediaKey.bytes())},
            {"sentAt", invitedAt},
        });
    call_.state = CallState::eOutgoing;
    call_.callId = callId;
    call_.peerFingerprint = peerFingerprint;
    call_.mediaKey = mediaKey;
    call_.initiator = true;
    call_.muted = false;
    call_.startedAtMs = nowMillis();
    call_.invitedAtMs = invitedAt;
    call_.answerByMs = invitedAt + kCallAnswerWindowMs;
    call_.dgram = std::move(dgram);
    call_.stage = CallStage::eDelivering;
}

void Session::startAudioCall(const std::string& peerFingerprint)
{
    startCall(peerFingerprint);
}

void Session::acceptCall(const std::string& callId)
{
    if (call_.state != CallState::eIncoming || call_.callId != callId) {
        throw std::runtime_error("no matching incoming call");
    }
    requireAudioBackend();
    auto dgram = openCallMediaSession();
    sendCallSignal(call_.peerFingerprint, "call.accept",
        {{"callId", callId}, {"dest", dgram->routingHost()}});
    announceCallTaken(callId);
    call_.dgram = std::move(dgram);
    call_.state = CallState::eActive;
    call_.stage = CallStage::eOpening;
    startCallMedia();
}

void Session::setAcceptCalls(const bool accept)
{
    if (acceptCalls_ == accept) {
        return;
    }
    acceptCalls_ = accept;
    persistMeta();
    syncAccountPrefsToSelf();
}

void Session::setSendReceipts(const bool on)
{
    if (sendReceipts_ == on) {
        return;
    }
    sendReceipts_ = on;
    persistMeta();
    syncAccountPrefsToSelf();
}

void Session::setShowPresence(const bool on)
{
    if (showPresence_ == on) {
        return;
    }
    showPresence_ = on;
    persistMeta();
    syncAccountPrefsToSelf();
    if (presence_) {
        presence_->setShown(showPresence_);
    }
}

void Session::startPresence(PresenceSink sink)
{
    if (kind_ != AccountKind::eUser || presence_) {
        return;
    }
    PresenceAccount account;
    account.fingerprint = fingerprint();
    account.device = deviceId();
    account.deviceSigningPem = client_->credential().signing().privatePem();
    account.ring = ring_;
    account.seed = presenceSeed().bytes();
    account.shown = showPresence_;
    PresenceTimings timings;
    timings.utcNow = presenceClock_;
    presence_ = std::make_unique<Presence>(std::move(account),
        i2pPresenceNet(i2pDirFor(accountPath_), accountLabel()), std::move(sink), timings);
    setPresenceOrder(presenceOrder_);
}

void Session::setPresenceFocused(const bool focused)
{
    if (presence_) {
        presence_->setFocused(focused);
    }
}

void Session::setPresenceAway(const bool away)
{
    if (presence_) {
        presence_->setAway(away);
    }
}

void Session::leavePresence()
{
    if (presence_) {
        presence_->leave();
    }
}

void Session::setPresenceOrder(const std::vector<std::string>& chatOrder)
{
    presenceOrder_ = chatOrder;
    if (!presence_) {
        return;
    }
    std::vector<PresenceContact> ordered;
    for (const std::string& peerFingerprint : chatOrder) {
        const auto found = contacts_.find(peerFingerprint);
        if (found == contacts_.end() || isBlocked(peerFingerprint) || !found->second.issuedToThem
            || found->second.kind != AccountKind::eUser) {
            continue;
        }
        const Contact& contact = found->second;
        ordered.push_back(PresenceContact{
            peerFingerprint, contact.epochs, presenceDevices(contact.devices), contact.presence});
    }
    presence_->setContacts(std::move(ordered));
}

void Session::setPresenceClock(UtcClock clock)
{
    presenceClock_ = std::move(clock);
}

PresenceDay Session::presenceToday() const
{
    return presenceDayOf(presenceClock_());
}

bool Session::sendsPresenceTo(const std::string& peerFingerprint) const
{
    const auto found = contacts_.find(peerFingerprint);
    return kind_ == AccountKind::eUser && !switchedOff_ && found != contacts_.end()
        && found->second.kind == AccountKind::eUser && found->second.issuedToThem
        && !found->second.sendPass.empty() && !isBlocked(peerFingerprint)
        && !isSavedChat(peerFingerprint);
}

void Session::sendPresenceSchedule(const std::string& peerFingerprint)
{
    const PresenceSchedule schedule = presenceScheduleFrom(presenceSeed(), presenceToday());
    LetterTerms terms;
    terms.scheduleThrough = schedule.back().day;
    sendContent(peerFingerprint,
        envelope(kTypePresenceSchedule, newMessageId(), {{"days", presenceScheduleJson(schedule)}}),
        {}, false, terms);
}

bool Session::scheduleQueued(const std::string& peerFingerprint) const
{
    return queuedLetter(peerFingerprint, [](const OutboxEntry& entry) {
        return entry.terms.scheduleThrough != 0;
    }).has_value();
}

void Session::offerPresenceSchedule(const std::string& peerFingerprint)
{
    if (!sendsPresenceTo(peerFingerprint) || scheduleQueued(peerFingerprint)) {
        return;
    }
    presenceDue_.erase(peerFingerprint);
    try {
        sendPresenceSchedule(peerFingerprint);
    } catch (const std::exception& error) {
        bazarish::log::warn("presence: no schedule went to {}: {}",
            bazarish::log::redact(peerFingerprint), error.what());
    }
}

void Session::keepPresenceSchedules()
{
    if (kind_ != AccountKind::eUser || switchedOff_) {
        return;
    }
    const std::int64_t utc = presenceClock_();
    const PresenceDay today = presenceDayOf(utc);
    if (presenceCheckedDay_ != today) {
        presenceCheckedDay_ = today;
        bool trimmed = false;
        for (auto& [peerFingerprint, contact] : contacts_) {
            PresenceSchedule kept = trimmedSchedule(contact.presence, today);
            if (kept.size() != contact.presence.size()) {
                contact.presence = std::move(kept);
                trimmed = true;
            }
            const std::int64_t daysLeft
                = contact.presenceSentThrough >= today ? contact.presenceSentThrough - today + 1 : 0;
            if (daysLeft < kPresenceRefreshBelowDays && sendsPresenceTo(peerFingerprint)
                && !scheduleQueued(peerFingerprint)) {
                presenceDue_.try_emplace(peerFingerprint,
                    utc + static_cast<std::int64_t>(randomBelow(kPresenceScheduleSpreadSeconds)));
            }
        }
        if (trimmed) {
            persistContacts();
            setPresenceOrder(presenceOrder_);
        }
    }
    std::vector<std::string> ready;
    for (const auto& [peerFingerprint, dueAt] : presenceDue_) {
        if (dueAt <= utc) {
            ready.push_back(peerFingerprint);
        }
    }
    for (const std::string& peerFingerprint : ready) {
        offerPresenceSchedule(peerFingerprint);
        presenceDue_.erase(peerFingerprint);
    }
}

void Session::takePresenceSchedule(const std::string& peerFingerprint, const nlohmann::json& body)
{
    const auto found = contacts_.find(peerFingerprint);
    if (kind_ != AccountKind::eUser || found == contacts_.end()
        || found->second.kind != AccountKind::eUser || isBlocked(peerFingerprint)) {
        bazarish::log::info("presence: a schedule from {}, who has no presence here, was dropped",
            bazarish::log::redact(peerFingerprint));
        noteWire(false, "presence schedule from an account without presence", "dropped", {});
        return;
    }
    const PresenceDay today = presenceToday();
    const PresenceSchedule offered = offeredPresenceSchedule(body.at("days"));
    bazarish::log::info("presence: a schedule from {} covering {} day(s){}",
        bazarish::log::redact(peerFingerprint), offered.size(),
        offered.empty() ? std::string() : ", through " + presenceDayText(offered.back().day));
    PresenceSchedule kept = mergedSchedule(found->second.presence, offered, today);
    if (kept == found->second.presence) {
        return;
    }
    found->second.presence = std::move(kept);
    persistContacts();
    setPresenceOrder(presenceOrder_);
}

void Session::ensureOwnEpochs()
{
    const std::int64_t utc = epochClock_();
    const EpochNumber current = epochAt(utc);
    eraseEndedEpochKeys();
    if (!createsEpochs()) {
        return;
    }
    std::set<EpochNumber> wanted;
    if (!ring_->holds(current)) {
        wanted.insert(current);
    }
    for (EpochNumber n = std::max(current, ring_->last().value_or(current));
         lessThanAnEpochAhead(n, utc); ++n) {
        wanted.insert(n + 1);
    }
    std::erase_if(epochsMakeAt_, [&wanted](const auto& due) { return !wanted.contains(due.first); });
    std::set<EpochNumber> made;
    const std::string by = deviceId();
    const EpochGeneration generation = ownBook_.revocation().number;
    for (const EpochNumber n : wanted) {
        const auto due = epochsMakeAt_
                             .try_emplace(n,
                                 utc + static_cast<std::int64_t>(randomBelow(kEpochCreationSpreadSeconds)))
                             .first;
        if (due->second > utc) {
            continue;
        }
        epochsMakeAt_.erase(due);
        ring_->add(n, generation, by, Key::generateSealing());
        made.insert(n);
    }
    if (made.empty()) {
        return;
    }
    persistRing();
    bazarish::log::info("made the key of epoch {}", *made.rbegin());
    epochsCheckedDay_.reset();
    sendRingToDevices(made, registeredSiblings());
}

void Session::noteMailboxRead(const std::uint64_t network)
{
    mailboxReadOnNetwork_ = network;
}

// Keys another device made while this one was away come through the mailbox first.
bool Session::cardMayGoOut() const
{
    return !bazarish::i2p::networkDown()
        && mailboxReadOnNetwork_ == bazarish::i2p::networkChanges();
}

std::optional<ContactCard> Session::publishedCard() const
{
    if (cardB64_.empty()) {
        return std::nullopt;
    }
    return ContactCard::verify(fromBase64(cardB64_));
}

EpochNumber Session::publishedEpochsThrough() const
{
    return cardB64_.empty() ? 0 : ContactCard::verify(fromBase64(cardB64_)).epochs.back().n;
}

bool Session::epochsWaitForCard(
    const std::string& peerFingerprint, const EpochNumber publishedThrough) const
{
    const auto contact = contacts_.find(peerFingerprint);
    return contact != contacts_.end() && publishedThrough <= contact->second.epochsSentThrough;
}

bool Session::sendsEpochsTo(const std::string& peerFingerprint) const
{
    const auto found = contacts_.find(peerFingerprint);
    return !switchedOff_ && found != contacts_.end() && found->second.issuedToThem
        && !found->second.sendPass.empty()
        && !isBlocked(peerFingerprint) && !isSavedChat(peerFingerprint);
}

bool Session::epochsQueued(const std::string& peerFingerprint) const
{
    return queuedLetter(peerFingerprint, [](const OutboxEntry& entry) {
        return entry.terms.epochsThrough != 0;
    }).has_value();
}

void Session::sendEpochsTo(const std::string& peerFingerprint)
{
    if (cardB64_.empty()) {
        return;
    }
    LetterTerms terms;
    terms.epochsThrough = ContactCard::verify(fromBase64(cardB64_)).epochs.back().n;
    bazarish::log::info("the card with epochs through {} on its way to {}", terms.epochsThrough,
        bazarish::log::redact(peerFingerprint));
    sendContent(peerFingerprint, cardLetter(), {}, false, terms);
}

void Session::keepEpochs()
{
    eraseEndedEpochKeys();
    if (switchedOff_) {
        return;
    }
    ensureOwnEpochs();
    const std::int64_t utc = epochClock_();
    const PresenceDay today = presenceDayOf(utc);
    if (epochsCheckedDay_ != today) {
        epochsCheckedDay_ = today;
        std::vector<std::string> keyless;
        for (const auto& [peerFingerprint, contact] : contacts_) {
            if (createsEpochs() && sendsEpochsTo(peerFingerprint)
                && lessThanAnEpochAhead(contact.epochsSentThrough, utc)
                && !epochsQueued(peerFingerprint)) {
                epochsDue_.try_emplace(peerFingerprint,
                    utc + static_cast<std::int64_t>(randomBelow(kEpochsScheduleSpreadSeconds)));
            }
            if (!epochFor(contact.epochs, utc).has_value()
                && queuedLetter(peerFingerprint, [](const OutboxEntry& entry) { return !entry.givenUp; })) {
                keyless.push_back(peerFingerprint);
            }
        }
        for (const std::string& peerFingerprint : keyless) {
            refreshContactEpochs(peerFingerprint, CardAsk::eMaintenance);
        }
        cardMayBeStale_ = true;
    }
    if (cardMayBeStale_ && (!cardRetryAt_.has_value() || utc >= *cardRetryAt_)) {
        if (!cardMayGoOut()) {
            cardRetryAt_ = utc;
        } else {
            cardMayBeStale_ = !republishCardIfStale();
        }
    }
    std::optional<EpochNumber> publishedThrough;
    std::vector<std::string> ready;
    for (const auto& [peerFingerprint, dueAt] : epochsDue_) {
        if (dueAt > utc) {
            continue;
        }
        if (!publishedThrough.has_value()) {
            publishedThrough = publishedEpochsThrough();
        }
        if (!epochsWaitForCard(peerFingerprint, *publishedThrough)) {
            ready.push_back(peerFingerprint);
        }
    }
    for (const std::string& peerFingerprint : ready) {
        epochsDue_.erase(peerFingerprint);
        if (!createsEpochs() || !sendsEpochsTo(peerFingerprint) || epochsQueued(peerFingerprint)) {
            continue;
        }
        try {
            sendEpochsTo(peerFingerprint);
        } catch (const std::exception& error) {
            bazarish::log::warn("epochs not sent to {}: {}", bazarish::log::redact(peerFingerprint),
                error.what());
        }
    }
}

void Session::takeOwnEpochs(const std::string& fromDevice, const nlohmann::json& body)
{
    const std::optional<DeviceCertificate> sender = ownBook_.active(fromDevice);
    if (!sender.has_value() || sender->role != DeviceRole::ePrimary) {
        bazarish::log::warn("epoch keys not sent by a primary device of this account were dropped");
        noteWire(false, "epoch keys from a secondary device", "dropped", {});
        return;
    }
    nlohmann::json made = nlohmann::json::array();
    for (const nlohmann::json& key : body.at("epochs")) {
        const std::optional<DeviceCertificate> maker = ownBook_.active(key.at("by").get<std::string>());
        if (maker.has_value() && maker->role == DeviceRole::ePrimary) {
            made.push_back(key);
        }
    }
    const bool added = ring_->addAll(made);
    wipeJson(made);
    if (!added) {
        return;
    }
    ownKeysArrived_ = true;
    persistRing();
    epochsCheckedDay_.reset();
    tellCourier([this](OutboundCourier& courier) {
        courier.rekey(fingerprint(), ring_->inUse(currentEpoch()));
    });
}

void Session::sendRingToDevices(
    const std::set<EpochNumber>& numbers, std::vector<std::string> devices)
{
    std::erase_if(devices, [this](const std::string& device) { return !ownSealing_.contains(device); });
    SecretJson keys(numbers.empty() ? ring_->toJson() : ring_->toJson(numbers));
    nlohmann::json inner = envelope(kTypeDeviceEpochs, toHex(randomBytes(kDeliveryIdBytes)), nlohmann::json::object());
    inner["epochs"] = std::move(keys.value);
    submitSignedToDevices(devices, std::move(inner), kTypeDeviceEpochs);
}

void Session::dropUnmadeEpochs(Contact& contact) const
{
    contact.epochs = admittedEpochs(contact.epochs, revocationNumberOf(contact), epochClock_());
}

std::optional<std::int64_t> Session::revocationNumberOf(const Contact& contact)
{
    if (contact.card.empty()) {
        return std::nullopt;
    }
    return contact.devices.revocation().number;
}

void Session::takeContactCert(const std::string& peerFingerprint, const Bytes& certDer)
{
    const auto found = contacts_.find(peerFingerprint);
    if (certDer.empty() || found == contacts_.end() || isBlocked(peerFingerprint)) {
        return;
    }
    if (found->second.devices.take({certDer})) {
        devicesArrivedFor_.insert(peerFingerprint);
        persistContacts();
        setPresenceOrder(presenceOrder_);
    }
}

void Session::noteKnows(const std::string& peerFingerprint, const nlohmann::json& body)
{
    const auto found = contacts_.find(peerFingerprint);
    if (found == contacts_.end() || isBlocked(peerFingerprint) || !body.contains(kKnowsField)) {
        return;
    }
    const std::vector<std::string> knows = body.at(kKnowsField).get<std::vector<std::string>>();
    const bool knowsMe = std::find(knows.begin(), knows.end(), deviceId()) != knows.end();
    if (found->second.knowsMe != knowsMe) {
        found->second.knowsMe = knowsMe;
        persistContacts();
    }
    if (!knowsMe && body.value("type", std::string()) == kTypeContactKnows) {
        askToKnow(peerFingerprint);
    }
}

void Session::askToKnow(const std::string& peerFingerprint)
{
    const auto found = contacts_.find(peerFingerprint);
    if (found == contacts_.end() || found->second.sendPass.empty()
        || found->second.servingSealingB64.empty()) {
        return;
    }
    try {
        sendContent(peerFingerprint, envelope(kTypeContactKnows, newMessageId(), nlohmann::json::object()));
    } catch (const std::exception& error) {
        bazarish::log::warn("the devices known to {} were not sent: {}",
            bazarish::log::redact(peerFingerprint), error.what());
    }
}

void Session::signForContact(nlohmann::json& inner, const std::string& peerFingerprint) const
{
    nlohmann::json knows = nlohmann::json::array();
    bool knowsMe = false;
    if (const auto found = contacts_.find(peerFingerprint); found != contacts_.end()) {
        const std::vector<DeviceCertificate> devices = found->second.devices.activeDevices();
        const std::size_t skipped = devices.size() > kMaxKnownDevices ? devices.size() - kMaxKnownDevices : 0;
        for (std::size_t i = skipped; i < devices.size(); ++i) {
            knows.push_back(devices[i].device);
        }
        knowsMe = found->second.knowsMe;
    }
    inner[kKnowsField] = std::move(knows);
    signAuthorship(inner, client_->credential(), !knowsMe, peerFingerprint);
}

bool Session::takeCardLetter(const std::string& peerFingerprint, const nlohmann::json& body)
{
    const nlohmann::json& carried = body.at(kCardField);
    if (!carried.is_binary()) {
        throw std::runtime_error("a card letter carries the card as bytes");
    }
    const Bytes der(carried.get_binary().begin(), carried.get_binary().end());
    const ContactCard card = ContactCard::verify(der);
    if (card.fingerprint() != peerFingerprint) {
        throw std::runtime_error("a card letter carries another account's card");
    }
    const auto found = contacts_.find(peerFingerprint);
    if (found == contacts_.end() || isBlocked(peerFingerprint)) {
        return false;
    }
    return takeContactCard(peerFingerprint, found->second, card, der);
}

bool Session::takeContactCard(
    const std::string& peerFingerprint, Contact& contact, const ContactCard& card, const Bytes& der)
{
    if (!contact.card.empty() && card.issuedAt <= ContactCard::verify(contact.card).issuedAt) {
        return false;
    }
    if (card.issuedAt > epochClock_() + kClockSkewSeconds) {
        bazarish::log::warn("contact {} sent a card from the future, ignored", bazarish::log::redact(peerFingerprint));
        return false;
    }
    contact.devices.take({}, card.revocation);
    contact.card = der;
    contact.epochs = mergedEpochs(contact.epochs,
        admittedEpochs(card.epochs, card.revocation.number, epochClock_()), epochClock_());
    dropUnmadeEpochs(contact);
    const std::string servingKey = toBase64(card.servingSealingKeyDer);
    const bool moved = !contact.dest.empty()
        && (contact.dest != card.dest || contact.servingSealingB64 != servingKey);
    contact.dest = card.dest;
    contact.servingSealingB64 = servingKey;
    persistContacts();
    tellCourier([&](OutboundCourier& courier) {
        courier.rekey(peerFingerprint, contact.epochs);
        if (moved) {
            courier.readdress(peerFingerprint, contact.dest, card.servingSealingKeyDer);
        }
    });
    if (moved) {
        bazarish::log::info("contact {} answers at a new destination now",
            bazarish::log::redact(peerFingerprint));
    }
    setPresenceOrder(presenceOrder_);
    return moved;
}

Task<> Session::leaveAccount()
{
    requireSwitchedOn();
    const auto request = [departure = DeviceDeparture::issue(client_->credential(), epochClock_())](Client& client) {
        client.depart(departure);
        return true;
    };
    (void)co_await onServer(request);
    bazarish::log::info("this device left its account on the server");
}

Task<> Session::clearDeviceQueue(const std::string device)
{
    requirePrimary("clear another device's queue");
    requireSwitchedOn();
    if (device == deviceId()) {
        throw std::invalid_argument("a device does not clear its own queue");
    }
    const auto request = [device](Client& client) {
        client.clearDeviceQueue(device);
        return true;
    };
    (void)co_await onServer(request);
    co_await takeDeviceList();
}

Task<> Session::revokeDevice(const std::string device)
{
    requirePrimary("revoke a device");
    requireSwitchedOn();
    co_await takeDeviceList();
    if (ownBook_.active(device).has_value()) {
        revokeDevices({device});
    }
}

void Session::revokeDevices(const std::vector<std::string>& devices)
{
    std::vector<std::string> revoked = ownBook_.revocation().revoked;
    for (const std::string& device : devices) {
        if (device == deviceId()) {
            throw std::invalid_argument("a device does not revoke itself");
        }
        if (!ownBook_.active(device).has_value() && !reviewBook_.active(device).has_value()) {
            throw std::runtime_error("this account has no active device " + device);
        }
        revoked.push_back(device);
    }
    const std::int64_t number = ownBook_.revocation().number + 1;
    ownBook_.take({}, Revocation::of(number, std::move(revoked)));
    for (const std::string& device : devices) {
        ownSealing_.erase(device);
        ownListing_.erase(device);
        withdrawSelfDeliveriesTo(device);
    }
    persistOwnDevices();
    noteRevokedSeen();

    const EpochNumber current = currentEpoch();
    std::set<EpochNumber> made;
    for (EpochNumber n = current; n <= ring_->last().value_or(current); ++n) {
        ring_->add(n, number, deviceId(), Key::generateSealing());
        made.insert(n);
    }
    persistRing();
    bazarish::log::info("{} device(s) revoked under number {}: new keys from epoch {}", devices.size(),
        number, current);
    sendRingToDevices(made, siblingDevices());
    if (!cardB64_.empty()) {
        cardMayBeStale_ = !republishCardIfStale();
    }
}

bool Session::unknownDeviceOf(const std::string& peerFingerprint, const nlohmann::json& body) const
{
    if (peerFingerprint == fingerprint() || !contacts_.contains(peerFingerprint) || isBlocked(peerFingerprint)
        || !carriedCert(body).empty()) {
        return false;
    }
    std::string device;
    try {
        device = authorDevice(body);
    } catch (const std::exception&) {
        return false;
    }
    const DeviceBook& book = bookFor(peerFingerprint);
    return !book.active(device).has_value() && !book.revoked(device);
}

bool Session::unknownOwnDevice(const nlohmann::json& body) const
{
    std::string device;
    try {
        device = authorDevice(body);
    } catch (const std::exception&) {
        return false;
    }
    return !ownBook_.active(device).has_value() && !ownBook_.revoked(device);
}

std::vector<OwnDevice> Session::devicesToReview() const
{
    std::vector<OwnDevice> others;
    if (!reviewDevices_) {
        return others;
    }
    for (const OwnDevice& device : ownDevices()) {
        if (!device.current && !device.revoked) {
            others.push_back(device);
        }
    }
    for (const DeviceCertificate& cert : reviewBook_.activeDevices()) {
        if (cert.device != deviceId() && !ownBook_.active(cert.device).has_value()
            && !ownBook_.revoked(cert.device)) {
            others.push_back(OwnDevice{cert.device, cert.role, cert.issuedAt, false, false, false, false});
        }
    }
    return others;
}

Task<> Session::reviewDevices(const std::vector<std::string> revoke)
{
    requirePrimary("revoke a device");
    const std::vector<OwnDevice> offered = devicesToReview();
    for (const std::string& device : revoke) {
        if (std::none_of(offered.begin(), offered.end(),
                [&device](const OwnDevice& other) { return other.id == device; })) {
            throw std::invalid_argument("device " + device + " is not one this restore asks about");
        }
    }
    co_await takeDeviceList();
    std::vector<std::string> still;
    for (const std::string& device : revoke) {
        if (!ownBook_.revoked(device)) {
            still.push_back(device);
        }
    }
    if (!still.empty()) {
        revokeDevices(still);
    }
    reviewDevices_ = false;
    reviewBook_ = DeviceBook();
    db_->putText(kReviewDevicesRow, nlohmann::json::array().dump());
    persistMeta();
}

void Session::takeNewerLeaseSets()
{
    std::set<std::string> dests;
    {
        const std::lock_guard<std::mutex> lock(newerLeaseSets_->mutex);
        dests.swap(newerLeaseSets_->dests);
    }
    std::vector<std::string> keyless;
    for (const auto& [peer, contact] : contacts_) {
        if (dests.contains(contact.dest) && !epochFor(contact.epochs, epochClock_()).has_value()
            && queuedLetter(peer, [](const OutboxEntry&) { return true; })) {
            keyless.push_back(peer);
        }
    }
    for (const std::string& peer : keyless) {
        cardTries_[peer].brokenRetries = 0;
        refreshContactEpochs(peer, CardAsk::eEvent);
    }
}

void Session::presenceWatch(std::vector<std::string> peerFingerprints)
{
    if (presence_) {
        presence_->watch(std::move(peerFingerprints));
    }
}

void Session::presenceTyped(const std::string& peerFingerprint)
{
    if (presence_) {
        presence_->typed(peerFingerprint);
    }
}

void Session::presenceStoppedTyping(const std::string& peerFingerprint)
{
    if (presence_) {
        presence_->stoppedTyping(peerFingerprint);
    }
}

void Session::syncServers(const nlohmann::json& servers)
{
    requirePrimary("manage an own server");
    checkServers(servers);
    sendSelf({
        {"type", kTypeDeviceServers},
        {"servers", servers},
    });
}

void Session::syncAccountPrefsToSelf()
{
    try {
        sendSelf({
            {"type", "device.account-prefs"},
            {"acceptCalls", acceptCalls_},
            {"sendReceipts", sendReceipts_},
            {"showPresence", showPresence_},
        });
    } catch (const std::exception& error) {
        bazarish::log::warn("account-prefs self-sync failed: {}", error.what());
    }
}

void Session::declineCall(const std::string& callId, const DeliveryWatch& watch)
{
    if (call_.state != CallState::eIncoming || call_.callId != callId) {
        throw std::runtime_error("no matching incoming call");
    }
    sendCallSignal(
        call_.peerFingerprint, "call.decline", {{"callId", callId}, {"reason", "declined"}}, watch);
    logCompletedCall(CallOutcome::eDeclined);
    clearCall();
    announceCallTaken(callId);
}

void Session::endCall()
{
    if (call_.state == CallState::eIdle) {
        return;
    }
    const std::string peer = call_.peerFingerprint;
    const std::string callId = call_.callId;
    const CallOutcome outcome = call_.state == CallState::eActive
        ? CallOutcome::eAnswered
        : (call_.initiator ? CallOutcome::eCancelled : CallOutcome::eDeclined);
    logCompletedCall(outcome);
    clearCall();
    try {
        sendCallSignal(peer, "call.end", {{"callId", callId}});
    } catch (const std::exception& error) {
        bazarish::log::warn("end signal not delivered: {}", error.what());
    }
}

void Session::setCallMuted(const bool muted)
{
    call_.muted = muted;
    if (call_.media) {
        call_.media->setMuted(muted);
    }
}

Session::CallInfo Session::currentCall() const
{
    CallInfo info;
    info.state = call_.state;
    info.callId = call_.callId;
    info.peerFingerprint = call_.peerFingerprint;
    info.muted = call_.muted;
    info.connectedAtMs = call_.media ? call_.media->connectedAtMs() : 0;
    info.stage = info.connectedAtMs > 0 ? CallStage::eNone : call_.stage;
    if (call_.media) {
        info.inputLevel = call_.media->inputLevel();
        info.outputLevel = call_.media->outputLevel();
    }
    info.peerRinging = call_.peerRingingAtMs > 0;
    return info;
}

void Session::handleCallSignal(const std::string& type, const std::string& from,
    const nlohmann::json& body, IncomingMessage& message)
{
    message.contentType = type;
    message.callId = body.value("callId", std::string());

    if (type == "call.invite") {
        if (const auto known = contacts_.find(from);
            known != contacts_.end() && known->second.kind != AccountKind::eUser) {
            bazarish::log::error("call invite from {} ignored: a {} account does not call",
                bazarish::log::redact(from), accountKindName(known->second.kind));
            return;
        }
        const std::int64_t sentAt = body.value("sentAt", static_cast<std::int64_t>(0));
        const std::int64_t arrivedAt = nowMillis();
        const std::optional<std::int64_t> answerBy = callAnswerDeadline(sentAt, arrivedAt);
        if (!answerBy) {
            bazarish::log::info("call invite ignored: it came {} ms after it was sent",
                arrivedAt - sentAt);
            return;
        }
        if (std::find(endedCalls_.begin(), endedCalls_.end(), std::make_pair(from, message.callId))
            != endedCalls_.end()) {
            bazarish::log::info("call invite ignored: that call is already over");
            return;
        }
        if (call_.state != CallState::eIdle && call_.callId == message.callId) {
            bazarish::log::info("duplicate call invite ignored");
            return;
        }
        if (!acceptCalls_ || !contactCalls(from)) {
            try {
                if (showPresence_) {
                    sendCallSignal(from, "call.decline", {{"callId", message.callId}, {"reason", "refused"}});
                }
            } catch (const std::exception& error) {
                bazarish::log::warn("refusal not delivered: {}", error.what());
            }
            recordCall(from, message.callId, true, sentAt, CallOutcome::eRefusedHere, 0);
            message.text = "refused";
            return;
        }
        if (call_.state != CallState::eIdle) {
            try {
                if (showPresence_) {
                    sendCallSignal(from, "call.decline", {{"callId", message.callId}, {"reason", "busy"}});
                }
            } catch (const std::exception& error) {
                bazarish::log::warn("busy signal not delivered: {}", error.what());
            }
            recordCall(from, message.callId, true, sentAt, CallOutcome::eMissed, 0);
            message.text = "busy";
            return;
        }
        SecretBytes key;
        try {
            key = SecretBytes(fromBase64(body.value("key", std::string())));
        } catch (const std::exception& error) {
            bazarish::log::warn("call invite dropped, key unreadable: {}", error.what());
            return;
        }
        if (key.size() != kAeadKeyBytes) {
            return;
        }
        if (!isB33I2pHost(body.value("dest", std::string()))) {
            bazarish::log::warn("call invite dropped: its media address is not a b33");
            return;
        }
        call_.state = CallState::eIncoming;
        call_.callId = message.callId;
        call_.peerFingerprint = from;
        call_.peerMediaDest = body.value("dest", std::string());
        call_.mediaKey = std::move(key);
        call_.initiator = false;
        call_.muted = false;
        call_.startedAtMs = arrivedAt;
        call_.invitedAtMs = sentAt;
        call_.answerByMs = *answerBy;
        try {
            if (showPresence_) {
                sendCallSignal(from, "call.ring", {{"callId", message.callId}});
            }
        } catch (const std::exception& error) {
            bazarish::log::warn("ring signal not delivered: {}", error.what());
        }
        return;
    }

    if (type == "call.ring") {
        if (call_.state == CallState::eOutgoing && call_.callId == message.callId
            && from == call_.peerFingerprint) {
            call_.peerRingingAtMs = nowMillis();
            call_.stage = CallStage::eRinging;
        }
        return;
    }

    if (type == "call.taken") {
        if (from == fingerprint() && call_.state == CallState::eIncoming
            && call_.callId == message.callId) {
            clearCall();
        }
        return;
    }

    if (type == "call.accept") {
        if (call_.state == CallState::eOutgoing && call_.callId == message.callId
            && from == call_.peerFingerprint) {
            if (!isB33I2pHost(body.value("dest", std::string()))) {
                bazarish::log::warn("call accept dropped: its media address is not a b33");
                return;
            }
            call_.peerMediaDest = body.value("dest", std::string());
            call_.state = CallState::eActive;
            call_.stage = CallStage::eOpening;
            startCallMedia();
        }
        return;
    }

    if (!message.callId.empty()) {
        endedCalls_.emplace_back(from, message.callId);
        if (endedCalls_.size() > kEndedCallsRemembered) {
            endedCalls_.pop_front();
        }
    }
    if (call_.state != CallState::eIdle && call_.callId == message.callId
        && from == call_.peerFingerprint) {
        if (type == "call.decline" && call_.state != CallState::eOutgoing) {
            return;
        }
        CallOutcome outcome;
        if (type == "call.decline") {
            const std::string reason = body.value("reason", std::string());
            if (reason == "busy") {
                outcome = CallOutcome::eBusy;
            } else if (reason == "refused") {
                outcome = CallOutcome::eRefused;
            } else {
                outcome = CallOutcome::eDeclined;
            }
        } else if (call_.state == CallState::eActive) {
            outcome = CallOutcome::eAnswered;
        } else if (call_.state == CallState::eIncoming) {
            outcome = CallOutcome::eMissed;
        } else {
            outcome = CallOutcome::eDeclined;
        }
        const bool refusedOutgoing = type == "call.decline";
        const std::string peer = call_.peerFingerprint;
        logCompletedCall(outcome);
        clearCall();
        if (refusedOutgoing) {
            try {
                sendCallSignal(peer, "call.end", {{"callId", message.callId}});
            } catch (const std::exception& error) {
                bazarish::log::warn("end signal not delivered: {}", error.what());
            }
        }
    }
}

void Session::logCompletedCall(const CallOutcome outcome)
{
    if (call_.peerFingerprint.empty()) {
        return;
    }
    const std::int64_t connectedAtMs = call_.media ? call_.media->connectedAtMs() : 0;
    const std::int64_t durationSec = (outcome == CallOutcome::eAnswered && connectedAtMs > 0)
        ? (nowMillis() - connectedAtMs) / 1000
        : 0;
    recordCall(call_.peerFingerprint, call_.callId, !call_.initiator, call_.invitedAtMs, outcome,
        durationSec);
}

void Session::recordCall(const std::string& peer, const std::string& callId, const bool incoming,
    const std::int64_t invitedAtMs, const CallOutcome outcome, const std::int64_t durationSec)
{
    CompletedCall completed{peer, incoming, outcome, durationSec, std::nullopt};
    if (!callId.empty()) {
        nlohmann::json inner = envelope(kTypeCallRecord, callRecordId(callId),
            {{"callId", callId}, {"incoming", incoming}, {"outcome", callMark(outcome)}});
        if (invitedAtMs > 0) {
            inner["sentAt"] = invitedAtMs;
        }
        IncomingMessage record;
        record.fromFingerprint = peer;
        record.sentByUs = true;
        record.contentType = kTypeCallRecord;
        record.e2eId = inner.at("id").get<std::string>();
        record.sentAt = inner.at("sentAt").get<std::int64_t>();
        record.callId = callId;
        record.callIncoming = incoming;
        record.text = inner.at("outcome").get<std::string>();
        completed.record = std::move(record);
        try {
            echoSentToSelf(peer, inner);
        } catch (const std::exception& error) {
            bazarish::log::warn("the call was not recorded on our other devices: {}", error.what());
        }
    }
    pendingCallLog_.push_back(std::move(completed));
}

std::vector<Session::CompletedCall> Session::takeCallLog()
{
    std::vector<CompletedCall> out = std::move(pendingCallLog_);
    pendingCallLog_.clear();
    return out;
}

void Session::tickCalls()
{
    if (call_.startedAtMs == 0) {
        return;
    }
    if (call_.state == CallState::eActive && call_.media && call_.media->broken()) {
        const std::string peer = call_.peerFingerprint;
        const std::string callId = call_.callId;
        logCompletedCall(CallOutcome::eAnswered);
        clearCall();
        bazarish::log::info("call with {} ended: its media failed", bazarish::log::redact(peer));
        try {
            sendCallSignal(peer, "call.end", {{"callId", callId}});
        } catch (const std::exception& error) {
            bazarish::log::warn("end signal not delivered: {}", error.what());
        }
        return;
    }
    if (call_.state == CallState::eActive && call_.media) {
        const std::uint64_t received = call_.media->packetsReceived();
        if (received != call_.lastPacketsReceived) {
            call_.lastPacketsReceived = received;
            call_.lastPacketAtMs = nowMillis();
        } else if (call_.lastPacketAtMs > 0
            && nowMillis() - call_.lastPacketAtMs > kMediaSilenceTimeoutMs) {
            const std::string peer = call_.peerFingerprint;
            logCompletedCall(CallOutcome::eAnswered);
            clearCall();
            bazarish::log::info("call with {} ended: media went silent",
                bazarish::log::redact(peer));
            return;
        }
    }
    if (nowMillis() <= call_.answerByMs) {
        return;
    }
    if (call_.state == CallState::eOutgoing) {
        const std::string peer = call_.peerFingerprint;
        const std::string callId = call_.callId;
        if (call_.peerRingingAtMs == 0) {
            bazarish::log::warn("call to {}: no device of theirs reported ringing",
                bazarish::log::redact(peer));
        }
        logCompletedCall(CallOutcome::eNoAnswer);
        clearCall();
        try {
            sendCallSignal(peer, "call.end", {{"callId", callId}});
        } catch (const std::exception& error) {
            bazarish::log::warn("end signal not delivered: {}", error.what());
        }
    } else if (call_.state == CallState::eIncoming) {
        logCompletedCall(CallOutcome::eMissed);
        clearCall();
    }
}

bool Session::hasOwnRouting() const
{
    return !myDest_.empty() && !myServingKeyB64_.empty();
}

Task<bool> Session::refreshOwnCard()
{
    requirePrimary("publish the card");
    if (cardB64_.empty()) {
        throw std::runtime_error("not registered: nothing to refresh");
    }
    const DestinationInfo serving = co_await servedOrOwnDestination();
    const PublishResult result = co_await publishCard(serving, UnknownAccount::eRefuse);
    co_return adoptOwnCard(result.cardDer);
}

Task<DestinationInfo> Session::servedOrOwnDestination()
{
    const auto request = [](Client& client) {
        try {
            return client.myDestination();
        } catch (const ApiError& error) {
            if (error.code != ErrorCode::eAccountUnknown) {
                throw;
            }
            return DestinationInfo{};
        }
    };
    DestinationInfo serving = co_await onServer(request);
    if (serving.dest.empty()) {
        serving.dest = ensureI2pDestination();
    }
    ensureAddressKeys();
    serving.servingSealingKeyDer = servingSealingDer();
    co_return serving;
}

std::string Session::contactInviteUri(const std::string& peerFingerprint) const
{
    const auto found = contacts_.find(peerFingerprint);
    if (found == contacts_.end()) {
        throw std::runtime_error("not a contact");
    }
    if (found->second.dest.empty()) {
        throw std::runtime_error("no address held for this contact");
    }
    Descriptor descriptor;
    descriptor.fingerprint = peerFingerprint;
    descriptor.dest = found->second.dest;
    descriptor.cardKey = found->second.cardKey;
    descriptor.name = found->second.displayName;
    return encodeDescriptor(descriptor);
}

std::string Session::accountLabel() const
{
    constexpr std::size_t kAccountLabelFingerprintChars = 8;
    return name_.empty() ? fingerprint().substr(0, kAccountLabelFingerprintChars) : name_;
}

std::string Session::inviteUri() const
{
    if (myDest_.empty()) {
        throw std::runtime_error("register first: no destination to publish");
    }
    Descriptor descriptor;
    descriptor.fingerprint = fingerprint();
    descriptor.dest = myDest_;
    descriptor.cardKey = cardKey_;
    descriptor.name = name_;
    return encodeDescriptor(descriptor);
}

void Session::changePassphrase(const fs::path& accountFile, const std::string& oldPassphrase,
    const std::string& newPassphrase)
{
    accountkey::rekey(accountFile, oldPassphrase, newPassphrase);
    AccountDb db(accountFile, newPassphrase);
    nlohmann::json meta = parseJson(db.text("meta"));
    meta["encrypted"] = !newPassphrase.empty();
    db.putText("meta", meta.dump(2));
}

Session::PairingOffer Session::startPairing(PairingEventFn onEvent, const DeviceRole role)
{
    const std::string code = newPairCode();
    const SecretBytes key(newLinkKey());
    PairBundleFn makeBundle = pairingBundle(role, key);
    const std::size_t size = makeBundle(DevicePublic::of(DeviceKeys::generate())).size();
    if (size > kMaxPairBundleBytes) {
        std::string reason = "this account takes ";
        reason += std::to_string(size);
        reason += " bytes, and pairing carries at most ";
        reason += std::to_string(kMaxPairBundleBytes);
        throw LocalError(LocalFailure::eAccountTooLarge, reason);
    }

    const std::shared_ptr<PairingRegistry> registry = pairing_;
    const auto cancel = std::make_shared<std::atomic<bool>>(false);
    {
        const std::lock_guard<std::mutex> lock(registry->mutex);
        if (registry->cancel) {
            throw LocalError(
                LocalFailure::ePairingBusy, "this account is already waiting for a device");
        }
    }
    if (registry->worker.joinable()) {
        registry->worker.join();
    }

    const std::shared_ptr<bazarish::i2p::Endpoint> endpoint
        = publishPairDest(i2pRouter(), tunnelPrivacy(), accountLabel());

    PairingOffer offer;
    offer.code = code;
    offer.uri
        = encodePairLink(
            PairLink{endpoint->routingHost(), client_->endpoint().reseeds, key});
    {
        const std::lock_guard<std::mutex> lock(registry->mutex);
        registry->cancel = cancel;
        registry->endpoint = endpoint;
        registry->onEvent = std::move(onEvent);
    }

    registry->worker
        = std::thread([registry, cancel, endpoint, makeBundle = std::move(makeBundle), code, key]() {
        const auto say = [&registry, &cancel](const PairingEvent& event) {
            PairingEventFn handler;
            {
                const std::lock_guard<std::mutex> lock(registry->mutex);
                if (registry->cancel != cancel) {
                    return;
                }
                handler = registry->onEvent;
            }
            if (handler) {
                handler(event);
            }
        };
        try {
            PairingEvent publishing;
            publishing.stage = PairingStage::ePublishing;
            say(publishing);
            const bool published
                = endpoint->waitReady(std::chrono::seconds(kPublishWaitSeconds));
            if (!published && !cancel->load()) {
                if (bazarish::i2p::networkDown()) {
                    throw LinkError(
                        LinkFailure::eNoNetwork, "no network to publish the pairing address on");
                }
                throw LinkError(
                    LinkFailure::eI2pUnreachable, "could not publish the pairing address");
            }
            if (published) {
                PairingEvent waiting;
                waiting.stage = PairingStage::eWaiting;
                say(waiting);
                const PairProgressFn onProgress
                    = [&say](const std::uint64_t done, const std::uint64_t total) {
                          PairingEvent sending;
                          sending.stage = PairingStage::eSending;
                          sending.done = done;
                          sending.total = total;
                          say(sending);
                      };
                const PairRefusedFn onWrongCode = [&say](const int wrongCodes) {
                    PairingEvent refused;
                    refused.stage = PairingStage::eWrongCode;
                    refused.wrongCodes = wrongCodes;
                    say(refused);
                };
                const PairServeResult result = servePairBundle(
                    *endpoint, makeBundle, code, key.bytes(), onProgress, onWrongCode, *cancel);
                PairingEvent settled;
                settled.wrongCodes = result.wrongCodes;
                if (result.delivered) {
                    settled.stage = PairingStage::eDone;
                    say(settled);
                } else if (result.wrongCodes >= kMaxWrongCodes) {
                    settled.stage = PairingStage::eRefused;
                    say(settled);
                }
            }
        } catch (const std::exception& error) {
            PairingEvent failed;
            failed.stage = PairingStage::eFailed;
            failed.error = error.what();
            failed.cause = causeOf(error);
            say(failed);
        }
        endpoint->stop();
        const std::lock_guard<std::mutex> lock(registry->mutex);
        if (registry->cancel == cancel) {
            registry->cancel.reset();
            registry->endpoint.reset();
            registry->onEvent = nullptr;
        }
    });

    return offer;
}

void Session::stopPairing()
{
    const std::shared_ptr<PairingRegistry> registry = pairing_;
    std::shared_ptr<bazarish::i2p::Endpoint> endpoint;
    {
        const std::lock_guard<std::mutex> lock(registry->mutex);
        if (registry->cancel) {
            registry->cancel->store(true);
            registry->cancel.reset();
            endpoint = registry->endpoint.lock();
            registry->endpoint.reset();
            registry->onEvent = nullptr;
        }
    }
    if (endpoint) {
        endpoint->stop();
    }
    if (registry->worker.joinable()) {
        registry->worker.join();
    }
}

PairBundleFn Session::pairingBundle(const DeviceRole role, const SecretBytes& linkKey)
{
    requirePrimary("add a device");
    nlohmann::json base = bundleBase();
    if (role == DeviceRole::ePrimary) {
        base[kBundleRootField] = root_->privatePem();
        carryWallet(base);
    }
    return [base = std::move(base), rootPem = root_->privatePem(), role, linkKey](
               const DevicePublic& device) {
        nlohmann::json bundle = base;
        bundle[kBundleDeviceField] = {{kBundleDeviceCertField,
            toBase64(DeviceCertificate::issue(
                Identity::fromPrivatePem(rootPem), device, role, systemUtcSeconds()))}};
        const SecretBytes text = wipedText(bundle);
        wipeJson(bundle);
        return sealPairBundle(linkKey.bytes(), text.bytes());
    };
}

Bytes Session::exportAccountBytes(const std::string& password, const DeviceRole role)
{
    const SecretBytes bundle(accountBundle(role));
    return accountkey::sealBackup(bundle.bytes(), password);
}

nlohmann::json Session::bundleBase()
{
    eraseEndedEpochKeys();
    const nlohmann::json meta = parseJson(db_->text("meta"));
    nlohmann::json avatars = nlohmann::json::object();
    for (const auto& [contactFp, contact] : contacts_) {
        if (!contact.avatar.empty()) {
            avatars[contactFp] = toBase64(contact.avatar);
        }
    }
    nlohmann::json certs = nlohmann::json::array();
    for (const Bytes& der : ownBook_.activeCertDers()) {
        certs.push_back(toBase64(der));
    }
    nlohmann::json bundle = {
        {"v", kBundleFormatVersion},
        {kBundleDevicesField, certs},
        {"epochs", ring_->toJson()},
        {"i2pMaster", toBase64(i2pMaster_)},
        {"addressSealingPem", addressSealing_ ? addressSealing_->privatePem() : std::string()},
        {"meta", meta},
        {"contacts", contactsToJson()},
        {"avatar", toBase64(avatar_)},
        {"contactAvatars", avatars},
        {"blocked", nlohmann::json(blocked_)},
    };
    if (kind_ == AccountKind::eUser) {
        bundle["presenceSeed"] = toBase64(presenceSeed().bytes());
    }
    return bundle;
}

Bytes Session::accountBundle(const DeviceRole role)
{
    requirePrimary("export the account");
    nlohmann::json bundle = bundleBase();
    if (role == DeviceRole::ePrimary) {
        bundle[kBundleRootField] = root_->privatePem();
        carryWallet(bundle);
    } else {
        const DeviceKeys device = DeviceKeys::generate();
        bundle[kBundleDeviceField] = {
            {kBundleDeviceCertField,
                toBase64(DeviceCertificate::issue(
                    *root_, DevicePublic::of(device), DeviceRole::eSecondary, epochClock_()))},
            {kBundleDeviceSigningField, device.signingPem()},
            {kBundleDeviceSealingField, device.sealingPem()},
        };
    }
    SecretBytes text = wipedText(bundle);
    wipeJson(bundle);
    return text.release();
}

void Session::exportAccount(
    const fs::path& outFile, const std::string& password, const DeviceRole role)
{
    const Bytes sealed = exportAccountBytes(password, role);
    writePrivateFile(outFile, std::string(sealed.begin(), sealed.end()));
}

AccountKind Session::bundleKind(const Bytes& sealed, const std::string& password)
{
    const SecretBytes bundle = accountkey::openBackup(sealed, password);
    return bundleKindOf(bundle.bytes());
}

AccountKind Session::bundleKindOf(const Bytes& plain)
{
    const nlohmann::json bundle = readBundle(plain);
    return accountKindFromName(bundle.at("meta").at("kind").get<std::string>());
}

void Session::importAccountBytes(const Bytes& sealed, const fs::path& accountFile,
    const std::string& password, const std::string& atRestPassphrase)
{
    const SecretBytes bundle = accountkey::openBackup(sealed, password);
    importAccountBundle(bundle.bytes(), accountFile, atRestPassphrase);
    AccountDb db(accountFile, atRestPassphrase);
    if (db.text(kRootRow).empty()) {
        return;
    }
    nlohmann::json meta = parseJson(db.text("meta"));
    meta["reviewDevices"] = true;
    db.putText("meta", meta.dump(2));
}

void Session::importAccountBundle(
    const Bytes& plain, const fs::path& accountFile, const std::string& atRestPassphrase)
{
    const SecretJson held(readBundle(plain));
    const nlohmann::json& bundle = held.value;
    const AccountKind kind = accountKindFromName(bundle.at("meta").at("kind").get<std::string>());
    std::optional<Identity> root;
    if (bundle.contains(kBundleRootField)) {
        root.emplace(Identity::fromPrivatePem(bundle.at(kBundleRootField).get<std::string>()));
    }
    std::optional<DeviceKeys> device;
    Bytes certDer;
    if (bundle.contains(kBundleDeviceField)) {
        const nlohmann::json& carried = bundle.at(kBundleDeviceField);
        device.emplace(DeviceKeys::fromPems(carried.at(kBundleDeviceSigningField).get<std::string>(),
            carried.at(kBundleDeviceSealingField).get<std::string>()));
        certDer = fromBase64(carried.at(kBundleDeviceCertField).get<std::string>());
    } else {
        if (!root.has_value()) {
            throw std::runtime_error("this backup carries neither the account's root nor a device");
        }
        device.emplace(DeviceKeys::generate());
        certDer = DeviceCertificate::issue(
            *root, DevicePublic::of(*device), DeviceRole::ePrimary, systemUtcSeconds());
    }
    const DeviceCredential credential(Identity::fromPrivatePem(device->signingPem()), certDer);
    if (!credential.cert().sealsWith(device->sealing().publicDer())) {
        throw std::runtime_error("this device's certificate names another sealing key");
    }
    if ((credential.cert().role == DeviceRole::ePrimary) != root.has_value()
        || (root.has_value() && root->fingerprint() != credential.account())) {
        throw std::runtime_error("a primary device comes with its account's root, a secondary without");
    }
    DeviceBook book;
    if (const std::string card = bundle.at("meta").value("card", std::string()); !card.empty()) {
        const ContactCard verified = ContactCard::verify(fromBase64(card));
        if (verified.fingerprint() != credential.account()) {
            throw std::runtime_error("this backup's card is of another account");
        }
        if (verified.revocation.revokes(credential.device())) {
            throw std::runtime_error("this device was revoked from its account");
        }
        book.take({}, verified.revocation);
    }
    book.take({certDer});
    const std::map<std::string, Bytes> sealing{{credential.device(), device->sealing().publicDer()}};

    AccountDb db(accountFile, atRestPassphrase);
    if (root.has_value()) {
        db.putText(kRootRow, root->privatePem());
    }
    storeDevice(db, *device, certDer);
    db.putText(kOwnDevicesRow, ownDevicesJson(book, sealing, 0, {}).dump());
    nlohmann::json review = nlohmann::json::array();
    for (const nlohmann::json& cert : bundle.at(kBundleDevicesField)) {
        const DeviceCertificate verified = DeviceCertificate::verify(fromBase64(cert.get<std::string>()));
        if (verified.root != credential.account()) {
            throw std::runtime_error("this backup names a device of another account");
        }
        review.push_back(cert);
    }
    db.putText(kReviewDevicesRow, review.dump());
    EpochRing ring;
    ring.addAll(bundle.at("epochs"));
    static_cast<void>(ring.eraseEnded(systemUtcSeconds()));
    db.put(kEpochRingRow, ring.toText().bytes());
    if (kind == AccountKind::eUser) {
        db.put(kPresenceSeedRow,
            PresenceSeed(fromBase64(bundle.at("presenceSeed").get<std::string>())).bytes());
    }

    nlohmann::json meta = bundle.at("meta");
    meta["encrypted"] = !atRestPassphrase.empty();
    meta["install"] = toHex(randomBytes(kInstallTokenBytes));

    db.putText("meta", meta.dump(2));
    nlohmann::json contacts = bundle.at("contacts");
    for (auto& [peer, entry] : contacts.items()) {
        entry["knowsMe"] = false;
    }
    db.putText("contacts", contacts.dump());
    db.putText("blocked", bundle.at("blocked").dump());
    if (const Bytes master = fromBase64(bundle.at("i2pMaster").get<std::string>());
        !master.empty()) {
        db.put("i2p-master", master);
    }
    if (const std::string sealingPem = bundle.at("addressSealingPem").get<std::string>();
        !sealingPem.empty()) {
        db.putText(kAddressSealingRow, Key::fromPrivatePem(sealingPem).privatePem());
    }
    if (const Bytes avatar = fromBase64(bundle.at("avatar").get<std::string>()); !avatar.empty()) {
        db.put("avatar.self", avatar);
    }
    importCarriedWallet(db, bundle, root.has_value());
    for (const auto& [contactFp, encoded] : bundle.at("contactAvatars").items()) {
        const Bytes avatar = fromBase64(encoded.get<std::string>());
        if (!avatar.empty()) {
            db.put("avatar-" + contactFp, avatar);
        }
    }
}

void Session::importAccount(const fs::path& bundleFile, const fs::path& accountFile,
    const std::string& password, const std::string& atRestPassphrase)
{
    const std::string sealed = readFileText(bundleFile);
    importAccountBytes(Bytes(sealed.begin(), sealed.end()), accountFile, password,
        atRestPassphrase);
}

StoryBook& Session::storyBook()
{
    if (!storyBook_.has_value()) {
        loadStories();
    }
    return *storyBook_;
}

void Session::loadStories()
{
    if (!db_->has(kStoriesRow)) {
        storyBook_.emplace(fingerprint());
        return;
    }
    const nlohmann::json stored = parseJson(db_->text(kStoriesRow));
    storyBook_.emplace(StoryBook::fromJson(fingerprint(), stored.at("book")));
    for (const nlohmann::json& item : stored.at("pending")) {
        PendingStory pending;
        pending.story = storyFromJson(item.at("story"));
        pending.name = item.at("name").get<std::string>();
        pending.mime = item.at("mime").get<std::string>();
        pending.infoHash = item.at("infoHash").get<std::string>();
        pending.body = item.at("body");
        pending.askedSeeders = item.at("asked").get<std::map<std::string, std::string>>();
        pending.refusedBy = item.at("refused").get<std::set<std::string>>();
        pending.refusal = static_cast<StoryRefusal>(item.at("refusal").get<int>());
        if (pending.infoHash.empty() && pending.refusal == StoryRefusal::eNone) {
            pending.refusal = StoryRefusal::eInterrupted;
        }
        pendingStories_[pending.story.id] = std::move(pending);
    }
}

void Session::persistStories() const
{
    nlohmann::json pending = nlohmann::json::array();
    for (const auto& [id, held] : pendingStories_) {
        pending.push_back({
            {"story", storyToJson(held.story)},
            {"name", held.name},
            {"mime", held.mime},
            {"infoHash", held.infoHash},
            {"body", held.body},
            {"asked", held.askedSeeders},
            {"refused", held.refusedBy},
            {"refusal", static_cast<int>(held.refusal)},
        });
    }
    db_->putText(kStoriesRow, nlohmann::json{{"book", storyBook_->toJson()}, {"pending", pending}}.dump());
}

std::vector<std::string> Session::storyAudienceNow(const StoryAudience& audience) const
{
    std::vector<std::string> peers;
    for (const auto& [peer, contact] : contacts_) {
        if (contact.kind == AccountKind::eUser && contact.issuedToThem && !contact.sendPass.empty()
            && !contact.servingSealingB64.empty() && peer != fingerprint() && !isBlocked(peer)
            && audience.takes(peer)) {
            peers.push_back(peer);
        }
    }
    return peers;
}

nlohmann::json Session::storyEnvelope(const Story& story) const
{
    return envelope(kTypeStory, story.id, storyPayload(story));
}

nlohmann::json Session::storyPayload(const Story& story) const
{
    nlohmann::json body = storyBody(story);
    if (story.kind == StoryKind::eVideo) {
        if (const std::optional<Bytes> poster = db_->get(kPosterKeyPrefix + story.id)) {
            body["video"]["poster"] = nlohmann::json::binary(*poster);
        }
    }
    if (story.kind == StoryKind::eImage) {
        const std::optional<Bytes> bytes = picture(story.id);
        if (!bytes.has_value()) {
            throw std::runtime_error("a photo story's picture is not in the profile");
        }
        body["image"] = imageBody({}, story.mime, *bytes);
    }
    return body;
}

void Session::sendStoryTo(const std::string& peerFingerprint, const Story& story)
{
    LetterTerms terms;
    terms.notAfterMs = story.expiresAt;
    try {
        sendContent(peerFingerprint, storyEnvelope(story), {}, false, terms);
    } catch (const StorageError&) {
        throw;
    } catch (const std::exception& error) {
        bazarish::log::warn("story to {} not sent: {}", bazarish::log::redact(peerFingerprint), error.what());
    }
}

void Session::sendActiveStoriesTo(const std::string& peerFingerprint)
{
    if (!storyBook_.has_value()) {
        return;
    }
    const std::int64_t now = nowMillis();
    for (const Story& story : storyBook_->of(fingerprint())) {
        if (story.expiresAt <= now || !story.audience.has_value()) {
            continue;
        }
        const std::vector<std::string> audience = storyAudienceNow(*story.audience);
        if (std::find(audience.begin(), audience.end(), peerFingerprint) != audience.end()) {
            sendStoryTo(peerFingerprint, story);
        }
    }
}

void Session::syncStoryToSelf(const Story& story)
{
    try {
        sendSelf({
            {"type", kTypeDeviceStory},
            {"id", story.id},
            {"story", storyPayload(story)},
            {"audience", storyAudienceToJson(*story.audience)},
        });
    } catch (const StorageError&) {
        throw;
    } catch (const std::exception& error) {
        bazarish::log::warn("story self-sync failed: {}", error.what());
    }
}

bool Session::canPublishStory() const
{
    if (!storyBook_.has_value()) {
        return false;
    }
    const std::int64_t now = nowMillis();
    const std::size_t publishing = static_cast<std::size_t>(std::count_if(pendingStories_.begin(),
        pendingStories_.end(), [](const auto& entry) { return entry.second.refusal == StoryRefusal::eNone; }));
    return storyBook_->of(fingerprint()).size() + publishing < kMaxActiveStories && storyBook_->canPublish(now);
}

bool Session::storySeederReady() const
{
    return std::any_of(seeders_.begin(), seeders_.end(),
        [this](const auto& entry) { return isActiveSeeder(entry.first); });
}

std::optional<StoryAudience> Session::lastStoryAudience() const
{
    return storyBook_.has_value() ? storyBook_->lastAudience() : std::nullopt;
}

std::string Session::publishPhotoStory(const Bytes& bytes, const std::string& name, const std::string& mime,
    const std::string& text, const int lifeDays, const StoryAudience& audience)
{
    requireSwitchedOn();
    if (!canPublishStory()) {
        throw std::runtime_error("an account has at most " + std::to_string(kMaxActiveStories) + " stories");
    }
    if (bytes.empty() || bytes.size() > kMaxPictureBytes) {
        throw std::invalid_argument("a photo story is at most " + std::to_string(kMaxPictureBytes) + " bytes");
    }
    if (name.size() > kMaxMediaNameBytes || mime.size() > kMaxMediaMimeBytes) {
        throw std::invalid_argument("a photo's name and type are at most "
            + std::to_string(kMaxMediaNameBytes) + " bytes each");
    }
    const std::int64_t now = nowMillis();
    Story story;
    story.id = newMessageId();
    story.author = fingerprint();
    story.sentAt = now;
    story.expiresAt = storyEnd(now, lifeDays);
    story.text = text;
    story.mime = mime;
    story.audience = audience;
    putPicture(story.id, bytes);
    storyBook().addOwn(story);
    persistStories();
    for (const std::string& peer : storyAudienceNow(audience)) {
        sendStoryTo(peer, story);
    }
    syncStoryToSelf(story);
    return story.id;
}

std::string Session::publishVideoStory(const std::string& location, const SourceCopy copy, const Bytes& poster,
    const std::string& text,
    const int lifeDays, const StoryAudience& audience)
{
    requireSwitchedOn();
    if (!canPublishStory()) {
        throw std::runtime_error("an account has at most " + std::to_string(kMaxActiveStories) + " stories");
    }
    if (!storySeederReady()) {
        throw LocalError(LocalFailure::eNoSeeder, "a video story is sent only through a seeder");
    }
    if (poster.size() > kMaxPosterBytes) {
        throw std::invalid_argument("a poster is at most " + std::to_string(kMaxPosterBytes) + " bytes");
    }
    const std::string name = files_->name(location);
    if (name.empty() || name.size() > kMaxMediaNameBytes) {
        throw LocalError(LocalFailure::eFileUnreadable, "a video story is sent from a file on this device");
    }
    const std::uint64_t size = streamLength(*files_->stream(location));
    if (size > kMaxStoryVideoBytes) {
        throw std::invalid_argument(
            "a video story is at most " + std::to_string(kMaxStoryVideoBytes) + " bytes");
    }
    const std::int64_t now = nowMillis();
    PendingStory pending;
    pending.story.id = newMessageId();
    pending.story.author = fingerprint();
    pending.story.sentAt = now;
    pending.story.expiresAt = storyEnd(now, lifeDays);
    pending.story.text = text;
    pending.story.kind = StoryKind::eVideo;
    pending.story.audience = audience;
    pending.story.video = {{"name", name}, {"size", size}};
    pending.name = name;
    pending.mime = guessMime(pathFromUtf8(name));
    const std::string id = pending.story.id;
    if (!poster.empty()) {
        putPoster(id, poster);
    }
    const SecretBytes key(randomBytes(kTorrentKeyBytes));
    pendingStories_[id] = std::move(pending);
    persistStories();
    try {
        torrentShelf().shareStored(id, {}, [this, location, copy] { return openSource(location, copy); }, name, key,
            fileVault_->fileFor(id), true, TorrentReach::ePeersOnly);
    } catch (...) {
        pendingStories_.erase(id);
        dropStoryMedia(id);
        persistStories();
        throw;
    }
    return id;
}

void Session::storyBuilt(const std::string& id, const SharedFile& file)
{
    PendingStory& pending = pendingStories_.at(id);
    pending.infoHash = file.ticket.infoHash;
    pending.body = {
        {"name", pending.name},
        {"size", file.size},
        {"sha256", file.sha256},
        {"mime", pending.mime},
        {"torrent", torrentTicketToJson(file.ticket)},
    };
    if (file.torrentFile.size() > kMaxMediaBytes) {
        pending.refusal = StoryRefusal::eTooLarge;
    }
    for (const auto& [peer, state] : seeders_) {
        if (pending.refusal != StoryRefusal::eNone || !isActiveSeeder(peer)) {
            continue;
        }
        const bazarish::i2p::Keys keys = bazarish::i2p::Keys::generate();
        try {
            sendContent(peer, envelope(kTypeSeed, newMessageId(),
                {{"seed", seedRequestToJson(SeedRequest{file.torrentFile, file.ticket.peers, keys.blob(),
                    pending.story.expiresAt})}}));
            pending.askedSeeders.emplace(peer, plainLeaseSetHost(keys.publicBase64()));
        } catch (const StorageError&) {
            throw;
        } catch (const std::exception& error) {
            bazarish::log::warn("a story was not handed to the seeder {}: {}", bazarish::log::redact(peer),
                error.what());
        }
    }
    if (pending.askedSeeders.empty() && pending.refusal == StoryRefusal::eNone) {
        pending.refusal = StoryRefusal::eNoSeeder;
    }
    persistStories();
}

void Session::takeStorySeederState(const std::string& seeder, const SeederState& state)
{
    std::vector<std::pair<std::string, std::string>> seeded;
    bool changed = false;
    for (auto& [id, pending] : pendingStories_) {
        if (pending.refusal != StoryRefusal::eNone || pending.infoHash.empty()
            || !pending.askedSeeders.contains(seeder)) {
            continue;
        }
        for (const SeedFileState& file : state.files) {
            if (file.infoHash != pending.infoHash) {
                continue;
            }
            const std::optional<StoryRefusal> refusal = storyRefusalOf(file.phase);
            if (file.phase == SeedPhase::eSeeding) {
                seeded.emplace_back(id, pending.askedSeeders.at(seeder));
            } else if (refusal.has_value()) {
                pending.refusedBy.insert(seeder);
                if (pending.refusedBy.size() == pending.askedSeeders.size()) {
                    pending.refusal = *refusal;
                }
                changed = true;
            } else {
                pending.percent = std::max(pending.percent, file.percent);
            }
        }
    }
    if (changed) {
        persistStories();
    }
    for (const auto& [id, host] : seeded) {
        storySeeded(id, {host});
    }
}

void Session::storySeeded(const std::string& id, const std::vector<std::string>& hosts)
{
    const auto found = pendingStories_.find(id);
    if (found == pendingStories_.end()) {
        return;
    }
    PendingStory pending = std::move(found->second);
    pendingStories_.erase(found);
    TorrentTicket ticket = torrentTicketFromJson(pending.body.at("torrent"));
    ticket.peers = hosts;
    pending.body["torrent"] = torrentTicketToJson(ticket);
    Story story = std::move(pending.story);
    story.video = std::move(pending.body);
    storyBook().addOwn(story);
    persistStories();
    torrentShelf().release(id);
    for (const std::string& peer : storyAudienceNow(*story.audience)) {
        sendStoryTo(peer, story);
    }
    syncStoryToSelf(story);
}

void Session::takeStory(IncomingMessage& message, const nlohmann::json& body)
{
    const auto contact = contacts_.find(message.fromFingerprint);
    if (contact == contacts_.end() || contact->second.kind != AccountKind::eUser || !contact->second.stories) {
        return;
    }
    if (mediaIdTaken(message.e2eId)) {
        bazarish::log::warn("a story from {} names an id this account already holds media under; refused",
            bazarish::log::redact(message.fromFingerprint));
        return;
    }
    Story story = storyFromBody(body, message.e2eId, message.fromFingerprint, message.sentAt);
    Bytes photo;
    if (story.kind == StoryKind::eImage) {
        const nlohmann::json::binary_t& raw = body.at("image").at("data").get_binary();
        photo.assign(raw.begin(), raw.end());
        if (photo.empty() || photo.size() > kMaxPictureBytes) {
            return;
        }
    }
    keepStoryPoster(story);
    const StoryBook::Taken taken = storyBook().take(story, nowMillis());
    for (const std::string& evicted : taken.evicted) {
        dropStoryMedia(evicted);
    }
    if (!taken.taken) {
        persistStories();
        return;
    }
    if (!photo.empty()) {
        putPicture(story.id, photo);
    }
    persistStories();
    message.contentType = kTypeStory;
    if (story.kind == StoryKind::eVideo && storyFetching_) {
        fetchStoryVideo(story);
    }
}

void Session::takeOwnStory(const nlohmann::json& body)
{
    Story story = storyFromBody(body.at("story"), body.at("id").get<std::string>(), fingerprint(), nowMillis());
    story.sentAt = story.expiresAt - kMaxStoryLifeDays * kStoryDayMs;
    story.audience = storyAudienceFromJson(body.at("audience"));
    if (story.kind == StoryKind::eImage) {
        const nlohmann::json::binary_t& raw = body.at("story").at("image").at("data").get_binary();
        putPicture(story.id, Bytes(raw.begin(), raw.end()));
    }
    keepStoryPoster(story);
    storyBook().addOwn(story);
    persistStories();
    if (story.kind == StoryKind::eVideo && storyFetching_) {
        fetchStoryVideo(story);
    }
}

void Session::fetchStoryVideo(const Story& story)
{
    if (!contactStories(story.author)) {
        return;
    }
    if (hasStoredMedia(fileVault_->fileFor(story.id)) || torrentShelf().listed(story.id)) {
        return;
    }
    const TorrentTicket ticket = torrentTicketFromJson(story.video.at("torrent"));
    torrentShelf().fetchMedia(story.id, story.author, ticket, story.video.at("name").get<std::string>(),
        story.video.at("sha256").get<std::string>(), story.video.at("size").get<std::uint64_t>(),
        fileVault_->fileFor(story.id), TorrentReach::ePeersOnly);
}

// The poster is kept apart: the book is stored as text JSON, which carries no binary.
void Session::keepStoryPoster(Story& story)
{
    if (story.kind != StoryKind::eVideo || !story.video.contains("poster")) {
        return;
    }
    const nlohmann::json::binary_t raw = story.video.at("poster").get_binary();
    story.video.erase("poster");
    if (!raw.empty() && raw.size() <= kMaxPosterBytes) {
        putPoster(story.id, Bytes(raw.begin(), raw.end()));
    }
}

bool Session::storyHeld(const std::string& id)
{
    const std::vector<Story> held = storyBook().all();
    return std::any_of(held.begin(), held.end(), [&](const Story& story) { return story.id == id; })
        || pendingStories_.contains(id);
}

bool Session::mediaIdTaken(const std::string& id)
{
    if (db_->has(pictureKey(id)) || db_->has(voiceKey(id)) || db_->has(kFileKeyPrefix + id)
        || db_->has(kPosterKeyPrefix + id)) {
        return true;
    }
    if (offeredFiles_.contains(id) || pendingStories_.contains(id) || hasStoredMedia(fileVault_->fileFor(id))) {
        return true;
    }
    if (torrents_ != nullptr && torrents_->listed(id)) {
        return true;
    }
    return storyHeld(id);
}

void Session::dropStoryMedia(const std::string& id)
{
    db_->erase(pictureKey(id));
    db_->erase(kPosterKeyPrefix + id);
    if (torrents_ != nullptr) {
        torrents_->drop(id, true);
    }
    clearStoredMedia(fileVault_->fileFor(id));
}

void Session::dropStoriesOf(const std::string& author)
{
    const std::vector<Story> held = storyBook().of(author);
    for (const Story& story : held) {
        storyBook().remove(author, story.id);
        dropStoryMedia(story.id);
    }
    if (!held.empty()) {
        persistStories();
    }
}

void Session::openStory(const std::string& author, const std::string& id)
{
    if (!storyBook().markSeen(author, id)) {
        return;
    }
    persistStories();
    if (author == fingerprint()) {
        return;
    }
    if (contacts_.contains(author)) {
        sendContent(author, envelope(kTypeStorySeen, newMessageId(), {{"ref", id}}));
    }
    try {
        sendSelf({{"type", kTypeDeviceStorySeen}, {"ref", id}, {"author", author}});
    } catch (const StorageError&) {
        throw;
    } catch (const std::exception& error) {
        bazarish::log::warn("story-seen self-sync failed: {}", error.what());
    }
}

void Session::reactToStory(const std::string& author, const std::string& id, const std::string& emoji)
{
    if (author == fingerprint() || !storyBook().find(author, id).has_value()) {
        return;
    }
    sendReaction(author, id, emoji);
    if (storyBook().setReaction(author, id, fingerprint(), emoji)) {
        persistStories();
    }
}

// A reaction to a story lands on the story: on the author's own, or, echoed from another device, on the one read.
bool Session::takeStoryReaction(const IncomingMessage& message)
{
    const bool own = message.fromFingerprint == fingerprint();
    for (const Story& story : storyBook().all()) {
        if (story.id != message.refId) {
            continue;
        }
        const bool fits = own ? story.author != fingerprint() : story.author == fingerprint();
        if (!fits) {
            return false;
        }
        const std::string reactor = own ? fingerprint() : message.fromFingerprint;
        if (storyBook().setReaction(story.author, story.id, reactor, message.text)) {
            persistStories();
        }
        return true;
    }
    return false;
}

void Session::fetchStory(const std::string& author, const std::string& id)
{
    const std::optional<Story> story = storyBook().find(author, id);
    if (story.has_value() && story->kind == StoryKind::eVideo) {
        if (torrentShelf().listed(id)) {
            torrentShelf().resume(id);
            return;
        }
        fetchStoryVideo(*story);
    }
}

void Session::setStoryFetching(const bool asItComes)
{
    storyFetching_ = asItComes;
}

void Session::deleteStory(const std::string& id)
{
    const auto pending = pendingStories_.find(id);
    if (pending != pendingStories_.end()) {
        for (const auto& [seeder, host] : pending->second.askedSeeders) {
            stopSeeding(seeder, pending->second.infoHash);
        }
        pendingStories_.erase(pending);
        dropStoryMedia(id);
        persistStories();
        return;
    }
    const std::optional<Story> story = storyBook().find(fingerprint(), id);
    if (!story.has_value()) {
        return;
    }
    for (const std::string& peer : storyAudienceNow(*story->audience)) {
        sendContent(peer, envelope(kTypeDelete, newMessageId(), {{"ref", id}}));
    }
    if (story->kind == StoryKind::eVideo) {
        const std::string infoHash = torrentTicketFromJson(story->video.at("torrent")).infoHash;
        for (const auto& [seeder, state] : seeders_) {
            if (isActiveSeeder(seeder)) {
                stopSeeding(seeder, infoHash);
            }
        }
    }
    storyBook().remove(fingerprint(), id);
    dropStoryMedia(id);
    persistStories();
    try {
        sendSelf({{"type", kTypeDelete}, {"ref", id}, {"story", true}});
    } catch (const StorageError&) {
        throw;
    } catch (const std::exception& error) {
        bazarish::log::warn("story delete self-sync failed: {}", error.what());
    }
}

std::vector<Session::StoryItem> Session::stories() const
{
    std::vector<StoryItem> items;
    if (!storyBook_.has_value()) {
        return items;
    }
    for (const Story& story : storyBook_->all()) {
        StoryItem item{story, StoryPhase::eReady};
        if (story.kind == StoryKind::eVideo && !hasStoredMedia(fileVault_->fileFor(story.id))) {
            item.phase = StoryPhase::eNotFetched;
        }
        items.push_back(std::move(item));
    }
    for (const auto& [id, pending] : pendingStories_) {
        items.push_back(StoryItem{pending.story,
            pending.refusal == StoryRefusal::eNone ? StoryPhase::ePublishing : StoryPhase::eFailed, pending.percent,
            pending.refusal});
    }
    return items;
}

void Session::sweepStories()
{
    if (!storyBook_.has_value()) {
        return;
    }
    const std::int64_t now = nowMillis();
    std::vector<std::string> ended = storyBook_->sweep(now);
    for (auto at = pendingStories_.begin(); at != pendingStories_.end();) {
        if (at->second.story.expiresAt > now) {
            ++at;
            continue;
        }
        ended.push_back(at->first);
        at = pendingStories_.erase(at);
    }
    for (const std::string& id : ended) {
        dropStoryMedia(id);
    }
    if (!ended.empty()) {
        persistStories();
    }
    if (!storyFetching_) {
        return;
    }
    for (const Story& story : storyBook_->all()) {
        if (story.kind == StoryKind::eVideo) {
            fetchStoryVideo(story);
        }
    }
}


}  // namespace bazarish::client
