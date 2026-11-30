// Bazarish project (c) 2026
#include "TorrentShelf.hpp"

#include "TorrentBuild.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/Clock.hpp>
#include <bazarish/Crypto.hpp>
#include <bazarish/I2pAddress.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/PathText.hpp>
#include <bazarish/SecretBytes.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <utility>

namespace bazarish::client {

namespace {

constexpr std::chrono::seconds kPollEvery{2};
constexpr std::chrono::milliseconds kProgressEvery{500};
constexpr std::size_t kCheckChunkBytes = 1024 * 1024;
// A fetched file is seeded this long after it is whole, and on while someone still takes it.
constexpr std::int64_t kAfterFetchSeedMs = 5 * 60 * 1000;
constexpr std::size_t kInfoHashHexChars = 2 * bazarish::i2p::kInfoHashBytes;
constexpr std::size_t kKeyHexChars = 2 * kTorrentKeyBytes;
constexpr std::size_t kMaxTicketPeers = 8;
constexpr char kKindShare[] = "share";
constexpr char kKindFetch[] = "fetch";
constexpr std::string_view kSchemeEnd = "://";
// The trackers i2pd-android offers, by b32: the embedded router keeps no address book.
constexpr std::array<std::string_view, 4> kPublicTrackers{
    "http://w7tpbzncbcocrqtwwm3nezhnnsw4ozadvi2hmvzdhrqzfxfum7wa.b32.i2p/a",  // opentracker.dg2.i2p
    "http://punzipidirfqspstvzpj6gb4tkuykqp6quurj6e23bgxcxhdoe7q.b32.i2p/a",  // opentracker.r4sas.i2p
    "http://by7luzwhx733fhc5ug2o75dcaunblq2ztlshzd7qvptaoa73nqua.b32.i2p/a",  // opentracker.skank.i2p
    "http://2rv2kch37xsn2fqdz6huyevq76njop4inumscnspklh3ufo7mkwa.b32.i2p/a",  // tracker.insulaocculta.i2p
};

bool isHex(const std::string& text, const std::size_t chars)
{
    return text.size() == chars && std::all_of(text.begin(), text.end(), [](const char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}

bool isPlainB32(const std::string& host)
{
    return isB32I2pHost(host) && !isB33I2pHost(host);
}

bool isB32Tracker(const std::string& url)
{
    const std::size_t scheme = url.find(kSchemeEnd);
    if (scheme == std::string::npos) {
        return false;
    }
    const std::size_t start = scheme + kSchemeEnd.size();
    return isPlainB32(url.substr(start, url.find_first_of(":/", start) - start));
}

// The fetched file's own bytes against the digest its message names; false on a stop request too.
bool fileMatches(const std::filesystem::path& path, const std::string& sha256, const std::stop_token& stop)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw LocalError(LocalFailure::eFileUnreadable, "the fetched file cannot be read back");
    }
    Sha256 digest;
    std::vector<unsigned char> chunk(kCheckChunkBytes);
    while (in) {
        if (stop.stop_requested()) {
            return false;
        }
        in.read(reinterpret_cast<char*>(chunk.data()), static_cast<std::streamsize>(chunk.size()));
        digest.update(ByteView(chunk.data(), static_cast<std::size_t>(in.gcount())));
    }
    if (in.bad()) {
        throw LocalError(LocalFailure::eFileUnreadable, "the fetched file cannot be read back");
    }
    return toHex(digest.digest()) == sha256;
}

std::shared_ptr<const TorrentCipher> cipherOf(const std::string& key)
{
    return key.empty() ? nullptr : std::make_shared<const TorrentCipher>(SecretBytes(fromHex(key)));
}

}  // namespace

nlohmann::json torrentTicketToJson(const TorrentTicket& ticket)
{
    nlohmann::json json{
        {"infohash", ticket.infoHash},
        {"peers", ticket.peers},
        {"until", ticket.untilMs},
    };
    if (!ticket.key.empty()) {
        json["key"] = ticket.key;
    }
    return json;
}

TorrentTicket torrentTicketFromJson(const nlohmann::json& json)
{
    TorrentTicket ticket;
    ticket.infoHash = json.at("infohash").get<std::string>();
    ticket.key = json.value("key", std::string());
    ticket.peers = json.at("peers").get<std::vector<std::string>>();
    ticket.untilMs = json.at("until").get<std::int64_t>();
    if (!isHex(ticket.infoHash, kInfoHashHexChars)
        || (!ticket.key.empty() && !isHex(ticket.key, kKeyHexChars))) {
        throw std::invalid_argument("a torrent's info hash or key is malformed");
    }
    if (ticket.peers.empty() || ticket.peers.size() > kMaxTicketPeers
        || !std::all_of(ticket.peers.begin(), ticket.peers.end(), isPlainB32)) {
        throw std::invalid_argument("a torrent names one to eight plain b32 peers");
    }
    return ticket;
}

// What a share's preparation or a fetch's check leaves for the poll; its thread owns nothing else.
struct TorrentShelf::Work {
    std::atomic<bool> done{false};
    std::optional<BuiltTorrent> built;
    bool matched = false;
    std::string error;
    FailureCause cause;
};

struct TorrentShelf::Entry {
    std::string kind;
    std::string fileId;
    std::string peer;
    TorrentTicket ticket;
    std::string name;
    std::string sha256;
    std::uint64_t size = 0;
    // The file itself; empty for a torrent saved into folder under its own name.
    std::filesystem::path path;
    std::filesystem::path folder;
    std::vector<std::string> trackers;
    Bytes torrentFile;
    bool done = false;
    bool stopped = false;
    std::string error;
    std::int64_t seedUntilMs = 0;
    std::int64_t addedAtMs = 0;
    bazarish::i2p::TorrentState state;
    std::shared_ptr<const TorrentCipher> cipher;
    std::shared_ptr<bazarish::i2p::TorrentHost> host;
    std::shared_ptr<Work> work;
    // Declared last: destroyed first, it stops and joins before the rest goes.
    std::jthread worker;

    // One added in Downloads is seeded for as long as it is listed.
    bool listedOnly() const
    {
        return peer.empty();
    }
};

TorrentShelf::TorrentShelf(bazarish::i2p::Router& router, std::filesystem::path stateRoot,
    std::string accountLabel, TransferEventFn onEvent, PersistFn persist, SharedFn onShared)
    : router_(router)
    , stateRoot_(std::move(stateRoot))
    , accountLabel_(std::move(accountLabel))
    , onEvent_(std::move(onEvent))
    , persist_(std::move(persist))
    , onShared_(std::move(onShared))
    , poller_([this](const std::stop_token& stop) { run(stop); })
{
}

TorrentShelf::~TorrentShelf()
{
    poller_.request_stop();
    poller_.join();
    const std::lock_guard<std::mutex> lock(mutex_);
    for (auto& [id, entry] : entries_) {
        entry->worker = {};
        if (entry->host != nullptr) {
            entry->host->stop();
        }
    }
}

void TorrentShelf::restore(const std::string& saved)
{
    const nlohmann::json stored = nlohmann::json::parse(saved);
    const std::lock_guard<std::mutex> busy(busy_);
    const std::lock_guard<std::mutex> lock(mutex_);
    for (const nlohmann::json& item : stored) {
        auto entry = std::make_shared<Entry>();
        entry->kind = item.at("kind").get<std::string>();
        entry->fileId = item.at("fileId").get<std::string>();
        entry->peer = item.at("peer").get<std::string>();
        const nlohmann::json& ticket = item.at("ticket");
        entry->ticket.infoHash = ticket.at("infohash").get<std::string>();
        entry->ticket.key = ticket.value("key", std::string());
        entry->ticket.peers = ticket.at("peers").get<std::vector<std::string>>();
        entry->ticket.untilMs = ticket.at("until").get<std::int64_t>();
        entry->name = item.at("name").get<std::string>();
        entry->sha256 = item.at("sha256").get<std::string>();
        entry->size = item.at("size").get<std::uint64_t>();
        entry->path = pathFromUtf8(item.at("path").get<std::string>());
        entry->folder = pathFromUtf8(item.at("folder").get<std::string>());
        entry->trackers = item.at("trackers").get<std::vector<std::string>>();
        entry->torrentFile = fromBase64(item.at("torrent").get<std::string>());
        entry->done = item.at("done").get<bool>();
        entry->stopped = item.at("stopped").get<bool>();
        entry->error = item.at("error").get<std::string>();
        entry->seedUntilMs = item.at("seedUntil").get<std::int64_t>();
        entry->addedAtMs = item.at("addedAt").get<std::int64_t>();
        entry->cipher = cipherOf(entry->ticket.key);
        entries_[entry->fileId] = std::move(entry);
    }
}

void TorrentShelf::share(const std::string& fileId, const std::string& peer,
    const std::filesystem::path& file, const std::string& name, const std::int64_t untilMs)
{
    const std::lock_guard<std::mutex> busy(busy_);
    const SecretBytes key(randomBytes(kTorrentKeyBytes));
    auto entry = std::make_shared<Entry>();
    entry->kind = kKindShare;
    entry->fileId = fileId;
    entry->peer = peer;
    entry->name = name;
    entry->path = file;
    entry->size = std::filesystem::file_size(file);
    entry->cipher = std::make_shared<const TorrentCipher>(key);
    entry->ticket.key = toHex(key.bytes());
    entry->seedUntilMs = untilMs;
    build(entry, encryptedTorrentName(key, name));
}

void TorrentShelf::seed(const std::string& id, const std::filesystem::path& file)
{
    const std::lock_guard<std::mutex> busy(busy_);
    auto entry = std::make_shared<Entry>();
    entry->kind = kKindShare;
    entry->fileId = id;
    entry->name = utf8OfPath(file.filename());
    entry->path = file;
    entry->size = std::filesystem::file_size(file);
    build(entry, entry->name);
}

void TorrentShelf::build(const std::shared_ptr<Entry>& entry, const std::string& torrentName)
{
    entry->work = std::make_shared<Work>();
    entry->worker = std::jthread([work = entry->work, file = entry->path, torrentName,
                                     cipher = entry->cipher, onEvent = onEvent_, fileId = entry->fileId,
                                     peer = entry->peer](const std::stop_token& stop) {
        auto shown = std::chrono::steady_clock::now();
        const BuildProgressFn progress = [&](const std::uint64_t read, const std::uint64_t total) {
            const auto now = std::chrono::steady_clock::now();
            if (!peer.empty() && now - shown >= kProgressEvery) {
                shown = now;
                onEvent(TransferEvent{fileId, peer, TransferState::eRequested, read, total, {},
                    TransferStage::eEncrypting});
            }
        };
        runWork(work,
            [&](const std::stop_token& asked) {
                work->built = cipher != nullptr ? buildTorrent(file, torrentName, *cipher, asked, progress)
                                                : buildTorrent(file, torrentName, asked, progress);
            },
            stop);
    });
    list(entry);
    report(*entry, TransferEvent{entry->fileId, entry->peer, TransferState::eRequested, 0, 0, {},
                       TransferStage::eEncrypting});
}

void TorrentShelf::fetch(const std::string& fileId, const std::string& peer,
    const TorrentTicket& ticket, const std::string& name, const std::string& sha256,
    const std::uint64_t size, const std::filesystem::path& dest)
{
    const std::lock_guard<std::mutex> busy(busy_);
    dropHeld(fileId);
    auto entry = std::make_shared<Entry>();
    entry->kind = kKindFetch;
    entry->fileId = fileId;
    entry->peer = peer;
    entry->ticket = ticket;
    entry->name = name;
    entry->sha256 = sha256;
    entry->size = size;
    entry->path = dest;
    entry->cipher = cipherOf(ticket.key);
    list(entry);
    open(*entry);
    save();
    report(*entry, TransferEvent{fileId, peer, TransferState::eRequested, 0, size, {},
                       TransferStage::eConnecting});
}

void TorrentShelf::addMagnet(const std::string& id, const std::string& magnet,
    const std::filesystem::path& folder)
{
    const bazarish::i2p::TorrentMagnet parsed = bazarish::i2p::parseTorrentMagnet(magnet);
    const std::lock_guard<std::mutex> busy(busy_);
    auto entry = std::make_shared<Entry>();
    entry->kind = kKindFetch;
    entry->fileId = id;
    entry->ticket.infoHash = bazarish::i2p::torrentHashText(parsed.infoHash);
    entry->name = parsed.name;
    entry->folder = folder;
    std::copy_if(parsed.trackers.begin(), parsed.trackers.end(), std::back_inserter(entry->trackers),
        isB32Tracker);
    list(entry);
    open(*entry);
    save();
}

void TorrentShelf::addTorrentFile(const std::string& id, const Bytes& torrentFile,
    const std::filesystem::path& folder)
{
    const bazarish::i2p::TorrentMeta meta = bazarish::i2p::readTorrentFile(torrentFile);
    const std::lock_guard<std::mutex> busy(busy_);
    auto entry = std::make_shared<Entry>();
    entry->kind = kKindFetch;
    entry->fileId = id;
    entry->ticket.infoHash = bazarish::i2p::torrentHashText(meta.infoHash);
    entry->name = meta.name;
    entry->size = meta.length;
    entry->folder = folder;
    entry->torrentFile = torrentFile;
    list(entry);
    open(*entry);
    save();
}

void TorrentShelf::list(std::shared_ptr<Entry> entry)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    if (!entry->ticket.infoHash.empty()
        && std::any_of(entries_.begin(), entries_.end(), [&](const auto& listed) {
               return listed.second->ticket.infoHash == entry->ticket.infoHash;
           })) {
        throw LocalError(LocalFailure::eTorrentListed, "this torrent is already in Downloads");
    }
    entry->addedAtMs = nowMillis();
    entries_[entry->fileId] = std::move(entry);
}

std::optional<SharedFile> TorrentShelf::pass(const std::string& id, const std::int64_t untilMs)
{
    const std::lock_guard<std::mutex> busy(busy_);
    std::shared_ptr<Entry> entry;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = entries_.find(id);
        if (found == entries_.end()) {
            return std::nullopt;
        }
        entry = found->second;
    }
    const std::uint64_t size = entry->size > 0 ? entry->size : entry->state.length;
    if (entry->work != nullptr || entry->ticket.infoHash.empty() || !entry->error.empty() || size == 0) {
        return std::nullopt;
    }
    if (entry->host == nullptr) {
        if (!router_.running()) {
            return std::nullopt;
        }
        entry->stopped = false;
        open(*entry);
    }
    if (!entry->listedOnly()) {
        entry->seedUntilMs = std::max(entry->seedUntilMs, untilMs);
    }
    save();
    SharedFile shared;
    shared.ticket = entry->ticket;
    shared.ticket.untilMs = untilMs;
    shared.ticket.peers = {entry->host->host()};
    for (const std::string& peer : entry->ticket.peers) {
        if (shared.ticket.peers.size() < kMaxTicketPeers
            && std::find(shared.ticket.peers.begin(), shared.ticket.peers.end(), peer)
                == shared.ticket.peers.end()) {
            shared.ticket.peers.push_back(peer);
        }
    }
    shared.name = entry->name.empty() ? entry->state.name : entry->name;
    shared.sha256 = entry->sha256;
    shared.size = size;
    return shared;
}

std::vector<TorrentItem> TorrentShelf::items()
{
    const std::lock_guard<std::mutex> busy(busy_);
    const std::lock_guard<std::mutex> lock(mutex_);
    std::vector<TorrentItem> items;
    for (const auto& [id, entry] : entries_) {
        TorrentItem item;
        item.id = id;
        item.peer = entry->peer;
        item.name = entry->name.empty() ? entry->state.name : entry->name;
        item.encrypted = entry->cipher != nullptr;
        item.own = entry->kind == kKindShare;
        item.preparing = entry->work != nullptr && entry->host == nullptr;
        item.size = entry->size > 0 ? entry->size : entry->state.length;
        item.seedUntilMs = entry->listedOnly() ? 0 : entry->seedUntilMs;
        item.addedAtMs = entry->addedAtMs;
        item.state = entry->state;
        if (entry->stopped) {
            item.state.phase = entry->error.empty() ? bazarish::i2p::TorrentPhase::eStopped
                                                    : bazarish::i2p::TorrentPhase::eFailed;
            item.state.error = entry->error;
            item.state.downloadRate = 0;
            item.state.uploadRate = 0;
            item.state.connections = 0;
        }
        items.push_back(std::move(item));
    }
    return items;
}

std::optional<std::string> TorrentShelf::drop(const std::string& fileId)
{
    const std::lock_guard<std::mutex> busy(busy_);
    return dropHeld(fileId);
}

std::optional<std::string> TorrentShelf::dropHeld(const std::string& fileId)
{
    std::shared_ptr<Entry> entry;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = entries_.find(fileId);
        if (found == entries_.end()) {
            return std::nullopt;
        }
        entry = found->second;
        entries_.erase(found);
    }
    entry->worker = {};
    if (entry->host != nullptr) {
        entry->host->stop();
    }
    if (entry->kind == kKindFetch && !entry->done) {
        std::vector<std::filesystem::path> files = entry->state.files;
        if (!entry->path.empty()) {
            files.push_back(entry->path);
        }
        for (const std::filesystem::path& file : files) {
            std::error_code ignored;
            std::filesystem::remove(std::filesystem::path(file).concat(".part"), ignored);
        }
    }
    std::error_code ignored;
    std::filesystem::remove_all(stateRoot_ / entry->fileId, ignored);
    save();
    return entry->peer;
}

void TorrentShelf::dropAllFor(const std::string& peer)
{
    const std::lock_guard<std::mutex> busy(busy_);
    std::vector<std::string> ids;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [id, entry] : entries_) {
            if (entry->peer == peer) {
                ids.push_back(id);
            }
        }
    }
    for (const std::string& id : ids) {
        dropHeld(id);
    }
}

void TorrentShelf::open(Entry& entry)
{
    bazarish::i2p::TorrentHostConfig config;
    config.label = entry.kind == kKindShare ? "Shared file" : "Fetched file";
    config.accountLabel = accountLabel_;
    config.stateDir = stateRoot_ / entry.fileId;
    // An encrypted torrent is never announced: its peers come with its ticket.
    if (entry.cipher == nullptr) {
        config.dht = true;
        config.trackers.assign(kPublicTrackers.begin(), kPublicTrackers.end());
        config.trackers.insert(config.trackers.end(), entry.trackers.begin(), entry.trackers.end());
    }
    entry.host = router_.openTorrents(config);
    entry.state = {};
    entry.state.phase = entry.torrentFile.empty() ? bazarish::i2p::TorrentPhase::eFetchingInfo
                                                  : bazarish::i2p::TorrentPhase::eChecking;
    bazarish::i2p::TorrentAdd add;
    add.torrentFile = entry.torrentFile;
    add.infoHash = bazarish::i2p::torrentHashFromText(entry.ticket.infoHash);
    add.name = entry.name;
    add.dataPath = entry.path;
    add.dataDir = entry.folder;
    if (entry.cipher != nullptr) {
        add.dataLength = entry.size;
        add.cipher = [cipher = entry.cipher](const std::uint64_t offset, std::uint8_t* const data,
                         const std::size_t size) { cipher->apply(offset, data, size); };
    }
    if (entry.kind == kKindFetch) {
        add.peers = entry.ticket.peers;
    }
    entry.host->add(add);
    if (entry.kind == kKindShare) {
        entry.ticket.peers = {entry.host->host()};
    }
}

void TorrentShelf::halt(Entry& entry, const std::string& error)
{
    entry.worker = {};
    entry.work = nullptr;
    if (entry.host != nullptr) {
        entry.host->stop();
        entry.host = nullptr;
    }
    entry.stopped = true;
    entry.error = error;
}

void TorrentShelf::run(const std::stop_token& stop)
{
    std::mutex sleep;
    std::condition_variable_any woken;
    while (!stop.stop_requested()) {
        {
            std::unique_lock<std::mutex> lock(sleep);
            woken.wait_for(lock, stop, kPollEvery, [] { return false; });
        }
        if (stop.stop_requested()) {
            return;
        }
        try {
            poll(nowMillis());
        } catch (const std::exception& error) {
            bazarish::log::warn("torrents: {}", error.what());
        }
    }
}

void TorrentShelf::poll(const std::int64_t nowMs)
{
    const std::lock_guard<std::mutex> busy(busy_);
    std::vector<std::shared_ptr<Entry>> entries;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [id, entry] : entries_) {
            entries.push_back(entry);
        }
    }
    bool changed = false;
    for (const std::shared_ptr<Entry>& entry : entries) {
        changed = settle(entry, nowMs) || changed;
    }
    if (changed) {
        save();
    }
}

bool TorrentShelf::settle(const std::shared_ptr<Entry>& entry, const std::int64_t nowMs)
{
    const bool working = entry->work != nullptr;
    if (working && !entry->work->done.load(std::memory_order_acquire)) {
        return false;
    }
    if (working) {
        const std::shared_ptr<Work> work = std::move(entry->work);
        entry->worker = {};
        if (!work->error.empty()) {
            if (work->cause.local != LocalFailure::eStopped) {
                report(*entry, TransferEvent{entry->fileId, entry->peer, TransferState::eFailed, 0,
                                   entry->size, work->error, TransferStage::eNone, work->cause});
            }
            if (entry->kind == kKindShare && !entry->listedOnly()) {
                onShared_(entry->fileId, std::nullopt);
                dropHeld(entry->fileId);
                return false;
            }
            halt(*entry, work->error);
            return true;
        }
        if (entry->kind == kKindShare) {
            entry->sha256 = work->built->sha256;
            entry->torrentFile = work->built->content;
            entry->ticket.infoHash = bazarish::i2p::torrentHashText(work->built->infoHash);
            open(*entry);
            if (!entry->listedOnly()) {
                onShared_(entry->fileId, SharedFile{entry->ticket, entry->name, entry->sha256, entry->size});
            }
            report(*entry, TransferEvent{entry->fileId, entry->peer, TransferState::eRequested, 0,
                               entry->size, {}, TransferStage::eWaiting});
            return true;
        }
        if (!work->matched) {
            std::error_code ignored;
            std::filesystem::remove(entry->path, ignored);
            report(*entry, TransferEvent{entry->fileId, entry->peer, TransferState::eFailed, 0,
                               entry->size, "the file does not match its digest", TransferStage::eNone,
                               linkCause(LinkFailure::eServerMalformed)});
            halt(*entry, "the file does not match its digest");
            return true;
        }
        entry->done = true;
        entry->seedUntilMs = nowMs + kAfterFetchSeedMs;
        report(*entry, TransferEvent{entry->fileId, entry->peer, TransferState::eDone, entry->size,
                           entry->size, {}, TransferStage::eNone});
        return true;
    }
    if (entry->stopped) {
        return false;
    }
    if (!entry->listedOnly() && nowMs > entry->seedUntilMs && (entry->kind == kKindShare || entry->done)) {
        halt(*entry, {});
        return true;
    }
    if (entry->host == nullptr) {
        if (!router_.running()) {
            return false;
        }
        open(*entry);
    }
    const std::vector<bazarish::i2p::TorrentState> states = entry->host->states();
    if (states.empty()) {
        return false;
    }
    entry->state = states.front();
    const bazarish::i2p::TorrentState& state = entry->state;
    if (state.phase == bazarish::i2p::TorrentPhase::eFailed) {
        report(*entry, TransferEvent{entry->fileId, entry->peer, TransferState::eFailed, 0, entry->size,
                           state.error, TransferStage::eNone, localCause(LocalFailure::eFileUnwritable)});
        halt(*entry, state.error);
        return true;
    }
    if (entry->kind == kKindShare) {
        if (!entry->done && state.uploadRate > 0) {
            report(*entry, TransferEvent{entry->fileId, entry->peer, TransferState::eRunning,
                               std::min<std::uint64_t>(state.uploaded, entry->size), entry->size, {},
                               TransferStage::eSending});
        }
        if (!entry->done && state.uploaded >= entry->size) {
            entry->done = true;
            report(*entry, TransferEvent{entry->fileId, entry->peer, TransferState::eDone, entry->size,
                               entry->size, {}, TransferStage::eNone});
            return true;
        }
        return false;
    }
    if (entry->done) {
        if (state.uploadRate > 0) {
            entry->seedUntilMs = std::max(entry->seedUntilMs, nowMs + kAfterFetchSeedMs);
        }
        return false;
    }
    if (entry->cipher == nullptr && entry->size == 0 && state.length > 0) {
        entry->size = state.length;
    }
    if (state.phase != bazarish::i2p::TorrentPhase::eSeeding || state.left > 0) {
        const bool flowing = state.phase == bazarish::i2p::TorrentPhase::eDownloading
            && state.connections > 0;
        const std::uint64_t got = std::min<std::uint64_t>(state.length - state.left, entry->size);
        report(*entry, TransferEvent{entry->fileId, entry->peer,
                           flowing ? TransferState::eRunning : TransferState::eRequested, got, entry->size,
                           {}, flowing ? TransferStage::eReceiving : TransferStage::eConnecting});
        return false;
    }
    if (entry->sha256.empty()) {
        entry->done = true;
        entry->seedUntilMs = nowMs + kAfterFetchSeedMs;
        report(*entry, TransferEvent{entry->fileId, entry->peer, TransferState::eDone, entry->size,
                           entry->size, {}, TransferStage::eNone});
        return true;
    }
    entry->work = std::make_shared<Work>();
    entry->worker = std::jthread([work = entry->work, path = entry->path, sha256 = entry->sha256](
                                     const std::stop_token& stop) {
        runWork(work, [&](const std::stop_token& asked) { work->matched = fileMatches(path, sha256, asked); },
            stop);
    });
    report(*entry, TransferEvent{entry->fileId, entry->peer, TransferState::eRunning, entry->size,
                       entry->size, {}, TransferStage::eReceiving});
    return false;
}

void TorrentShelf::report(const Entry& entry, const TransferEvent& event) const
{
    if (!entry.listedOnly()) {
        onEvent_(event);
    }
}

void TorrentShelf::save()
{
    nlohmann::json stored = nlohmann::json::array();
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [id, entry] : entries_) {
            if (entry->ticket.infoHash.empty()) {
                continue;
            }
            stored.push_back({
                {"kind", entry->kind},
                {"fileId", entry->fileId},
                {"peer", entry->peer},
                {"ticket", torrentTicketToJson(entry->ticket)},
                {"name", entry->name},
                {"sha256", entry->sha256},
                {"size", entry->size},
                {"path", utf8OfPath(entry->path)},
                {"folder", utf8OfPath(entry->folder)},
                {"trackers", entry->trackers},
                {"torrent", toBase64(entry->torrentFile)},
                {"done", entry->done},
                {"stopped", entry->stopped},
                {"error", entry->error},
                {"seedUntil", entry->seedUntilMs},
                {"addedAt", entry->addedAtMs},
            });
        }
    }
    persist_(stored.dump());
}

void TorrentShelf::runWork(const std::shared_ptr<Work>& work,
    const std::function<void(const std::stop_token&)>& job, const std::stop_token& stop)
{
    try {
        job(stop);
        if (stop.stop_requested()) {
            throw LocalError(LocalFailure::eStopped, "stopped");
        }
    } catch (const std::exception& error) {
        work->error = error.what();
        work->cause = causeOf(error);
        if (work->error.empty()) {
            work->error = "failed";
        }
    }
    work->done.store(true, std::memory_order_release);
}

}  // namespace bazarish::client
