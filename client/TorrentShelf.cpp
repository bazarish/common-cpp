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
#include <condition_variable>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace bazarish::client {

namespace {

constexpr std::chrono::seconds kPollEvery{2};
// A fetched file is seeded this long after it is whole, and on while someone still takes it.
constexpr std::int64_t kAfterFetchSeedMs = 5 * 60 * 1000;
constexpr std::size_t kInfoHashHexChars = 2 * bazarish::i2p::kInfoHashBytes;
constexpr std::size_t kKeyHexChars = 2 * kTorrentKeyBytes;
constexpr std::size_t kMaxTicketPeers = 8;
constexpr char kKindShare[] = "share";
constexpr char kKindFetch[] = "fetch";

bool isHex(const std::string& text, const std::size_t chars)
{
    return text.size() == chars && std::all_of(text.begin(), text.end(), [](const char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}

bazarish::i2p::TorrentCipherFn cipherFn(const std::shared_ptr<const TorrentCipher>& cipher)
{
    return [cipher](const std::uint64_t offset, std::uint8_t* const data, const std::size_t size) {
        cipher->apply(offset, data, size);
    };
}

}  // namespace

nlohmann::json torrentTicketToJson(const TorrentTicket& ticket)
{
    return {
        {"infohash", ticket.infoHash},
        {"key", ticket.key},
        {"peers", ticket.peers},
        {"until", ticket.untilMs},
    };
}

TorrentTicket torrentTicketFromJson(const nlohmann::json& json)
{
    TorrentTicket ticket;
    ticket.infoHash = json.at("infohash").get<std::string>();
    ticket.key = json.at("key").get<std::string>();
    ticket.peers = json.at("peers").get<std::vector<std::string>>();
    ticket.untilMs = json.at("until").get<std::int64_t>();
    if (!isHex(ticket.infoHash, kInfoHashHexChars) || !isHex(ticket.key, kKeyHexChars)) {
        throw std::invalid_argument("a torrent's info hash or key is malformed");
    }
    if (ticket.peers.empty() || ticket.peers.size() > kMaxTicketPeers
        || std::any_of(ticket.peers.begin(), ticket.peers.end(), [](const std::string& peer) {
               return !isB32I2pHost(peer) || isB33I2pHost(peer);
           })) {
        throw std::invalid_argument("a torrent names one to eight plain b32 peers");
    }
    return ticket;
}

struct TorrentShelf::Entry {
    std::string kind;
    std::string fileId;
    std::string peer;
    TorrentTicket ticket;
    std::string sha256;
    std::uint64_t size = 0;
    std::filesystem::path path;
    Bytes torrentFile;
    bool done = false;
    std::int64_t seedUntilMs = 0;
    std::shared_ptr<const TorrentCipher> cipher;
    std::shared_ptr<bazarish::i2p::TorrentHost> host;
};

TorrentShelf::TorrentShelf(bazarish::i2p::Router& router, std::filesystem::path stateRoot,
    std::string accountLabel, TransferEventFn onEvent, PersistFn persist)
    : router_(router)
    , stateRoot_(std::move(stateRoot))
    , accountLabel_(std::move(accountLabel))
    , onEvent_(std::move(onEvent))
    , persist_(std::move(persist))
    , poller_([this](const std::stop_token& stop) { run(stop); })
{
}

TorrentShelf::~TorrentShelf()
{
    poller_.request_stop();
    poller_.join();
    const std::lock_guard<std::mutex> lock(mutex_);
    for (auto& [id, entry] : entries_) {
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
        entry->ticket = torrentTicketFromJson(item.at("ticket"));
        entry->sha256 = item.at("sha256").get<std::string>();
        entry->size = item.at("size").get<std::uint64_t>();
        entry->path = pathFromUtf8(item.at("path").get<std::string>());
        entry->torrentFile = fromBase64(item.value("torrent", std::string()));
        entry->done = item.at("done").get<bool>();
        entry->seedUntilMs = item.at("seedUntil").get<std::int64_t>();
        entry->cipher = std::make_shared<const TorrentCipher>(SecretBytes(fromHex(entry->ticket.key)));
        entries_[entry->fileId] = std::move(entry);
    }
}

SharedFile TorrentShelf::share(const std::string& fileId, const std::string& peer,
    const std::filesystem::path& file, const std::string& name, const std::int64_t untilMs)
{
    const std::lock_guard<std::mutex> busy(busy_);
    const SecretBytes key(randomBytes(kTorrentKeyBytes));
    auto entry = std::make_shared<Entry>();
    entry->kind = kKindShare;
    entry->fileId = fileId;
    entry->peer = peer;
    entry->path = file;
    entry->cipher = std::make_shared<const TorrentCipher>(key);
    entry->sha256 = toHex(sha256File(file));
    entry->size = std::filesystem::file_size(file);
    const BuiltTorrent built = buildTorrent(file, encryptedTorrentName(key, name), *entry->cipher);
    entry->torrentFile = built.content;
    entry->ticket.infoHash = bazarish::i2p::torrentHashText(built.infoHash);
    entry->ticket.key = toHex(key.bytes());
    entry->ticket.untilMs = untilMs;
    entry->seedUntilMs = untilMs;
    open(*entry);
    entry->ticket.peers = {entry->host->host()};
    SharedFile shared{entry->ticket, entry->sha256, entry->size};
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        entries_[fileId] = std::move(entry);
    }
    save();
    onEvent_(TransferEvent{fileId, peer, TransferState::eRequested, 0, shared.size, {},
        TransferStage::eWaiting});
    return shared;
}

void TorrentShelf::fetch(const std::string& fileId, const std::string& peer,
    const TorrentTicket& ticket, const std::string& sha256, const std::uint64_t size,
    const std::filesystem::path& dest)
{
    const std::lock_guard<std::mutex> busy(busy_);
    auto entry = std::make_shared<Entry>();
    entry->kind = kKindFetch;
    entry->fileId = fileId;
    entry->peer = peer;
    entry->ticket = ticket;
    entry->sha256 = sha256;
    entry->size = size;
    entry->path = dest;
    entry->cipher = std::make_shared<const TorrentCipher>(SecretBytes(fromHex(ticket.key)));
    open(*entry);
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        entries_[fileId] = std::move(entry);
    }
    save();
    onEvent_(TransferEvent{fileId, peer, TransferState::eRequested, 0, size, {},
        TransferStage::eConnecting});
}

bool TorrentShelf::drop(const std::string& fileId)
{
    const std::lock_guard<std::mutex> busy(busy_);
    return dropHeld(fileId);
}

bool TorrentShelf::dropHeld(const std::string& fileId)
{
    std::shared_ptr<Entry> entry;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = entries_.find(fileId);
        if (found == entries_.end()) {
            return false;
        }
        entry = found->second;
        entries_.erase(found);
    }
    if (entry->host != nullptr) {
        entry->host->stop();
    }
    if (entry->kind == kKindFetch && !entry->done) {
        std::error_code ignored;
        std::filesystem::remove(std::filesystem::path(entry->path).concat(".part"), ignored);
    }
    std::error_code ignored;
    std::filesystem::remove_all(stateRoot_ / entry->fileId, ignored);
    save();
    return true;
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
    config.dht = false;
    entry.host = router_.openTorrents(config);
    bazarish::i2p::TorrentAdd add;
    add.torrentFile = entry.torrentFile;
    add.infoHash = bazarish::i2p::torrentHashFromText(entry.ticket.infoHash);
    add.dataPath = entry.path;
    add.dataLength = entry.size;
    add.cipher = cipherFn(entry.cipher);
    if (entry.kind == kKindFetch) {
        add.peers = entry.ticket.peers;
    }
    entry.host->add(add);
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
        if (nowMs > entry->seedUntilMs && (entry->kind == kKindShare || entry->done)) {
            dropHeld(entry->fileId);
            continue;
        }
        if (entry->host == nullptr) {
            if (!router_.ready()) {
                continue;
            }
            open(*entry);
        }
        const std::vector<bazarish::i2p::TorrentState> states = entry->host->states();
        if (states.empty()) {
            continue;
        }
        const bazarish::i2p::TorrentState& state = states.front();
        if (state.phase == bazarish::i2p::TorrentPhase::eFailed) {
            onEvent_(TransferEvent{entry->fileId, entry->peer, TransferState::eFailed, 0, entry->size,
                state.error, TransferStage::eNone, localCause(LocalFailure::eFileUnwritable)});
            dropHeld(entry->fileId);
            continue;
        }
        if (entry->kind == kKindShare) {
            if (!entry->done && state.uploadRate > 0) {
                onEvent_(TransferEvent{entry->fileId, entry->peer, TransferState::eRunning,
                    std::min<std::uint64_t>(state.uploaded, entry->size), entry->size, {},
                    TransferStage::eSending});
            }
            if (!entry->done && state.uploaded >= entry->size) {
                entry->done = true;
                changed = true;
                onEvent_(TransferEvent{entry->fileId, entry->peer, TransferState::eDone,
                    entry->size, entry->size, {}, TransferStage::eNone});
            }
            continue;
        }
        if (entry->done) {
            if (state.uploadRate > 0) {
                entry->seedUntilMs = std::max(entry->seedUntilMs, nowMs + kAfterFetchSeedMs);
            }
            continue;
        }
        if (state.phase != bazarish::i2p::TorrentPhase::eSeeding || state.left > 0) {
            const bool flowing = state.phase == bazarish::i2p::TorrentPhase::eDownloading
                && state.connections > 0;
            onEvent_(TransferEvent{entry->fileId, entry->peer,
                flowing ? TransferState::eRunning : TransferState::eRequested,
                state.length - state.left, entry->size, {},
                flowing ? TransferStage::eReceiving : TransferStage::eConnecting});
            continue;
        }
        if (toHex(sha256File(entry->path)) != entry->sha256) {
            std::error_code ignored;
            std::filesystem::remove(entry->path, ignored);
            onEvent_(TransferEvent{entry->fileId, entry->peer, TransferState::eFailed, 0,
                entry->size, "the file does not match its digest", TransferStage::eNone,
                linkCause(LinkFailure::eServerMalformed)});
            dropHeld(entry->fileId);
            continue;
        }
        entry->done = true;
        entry->seedUntilMs = nowMs + kAfterFetchSeedMs;
        changed = true;
        onEvent_(TransferEvent{entry->fileId, entry->peer, TransferState::eDone, entry->size,
            entry->size, {}, TransferStage::eNone});
    }
    if (changed) {
        save();
    }
}

void TorrentShelf::save()
{
    nlohmann::json stored = nlohmann::json::array();
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [id, entry] : entries_) {
            stored.push_back({
                {"kind", entry->kind},
                {"fileId", entry->fileId},
                {"peer", entry->peer},
                {"ticket", torrentTicketToJson(entry->ticket)},
                {"sha256", entry->sha256},
                {"size", entry->size},
                {"path", utf8OfPath(entry->path)},
                {"torrent", toBase64(entry->torrentFile)},
                {"done", entry->done},
                {"seedUntil", entry->seedUntilMs},
            });
        }
    }
    persist_(stored.dump());
}

}  // namespace bazarish::client
