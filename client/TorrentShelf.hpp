// Bazarish project (c) 2026
#pragma once

#include "TransferEvents.hpp"

#include <bazarish/I2p.hpp>
#include <bazarish/I2pTorrents.hpp>

#include <nlohmann/json.hpp>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace bazarish::client {

struct TorrentTicket {
    std::string infoHash;
    std::string key;
    std::vector<std::string> peers;
    std::int64_t untilMs = 0;
};

nlohmann::json torrentTicketToJson(const TorrentTicket& ticket);
TorrentTicket torrentTicketFromJson(const nlohmann::json& json);

struct SharedFile {
    TorrentTicket ticket;
    std::string sha256;
    std::uint64_t size = 0;
};

// The account's encrypted torrents, one I2P destination each: files it shares and files it fetches.
class TorrentShelf {
public:
    using PersistFn = std::function<void(const std::string&)>;

    TorrentShelf(bazarish::i2p::Router& router, std::filesystem::path stateRoot,
        std::string accountLabel, TransferEventFn onEvent, PersistFn persist);
    ~TorrentShelf();
    TorrentShelf(const TorrentShelf&) = delete;
    TorrentShelf& operator=(const TorrentShelf&) = delete;

    void restore(const std::string& saved);

    SharedFile share(const std::string& fileId, const std::string& peer,
        const std::filesystem::path& file, const std::string& name, std::int64_t untilMs);
    void fetch(const std::string& fileId, const std::string& peer, const TorrentTicket& ticket,
        const std::string& sha256, std::uint64_t size, const std::filesystem::path& dest);
    // Stops sharing or fetching; a fetched part is deleted, a shared file stays.
    bool drop(const std::string& fileId);
    void dropAllFor(const std::string& peer);

private:
    struct Entry;

    void run(const std::stop_token& stop);
    bool dropHeld(const std::string& fileId);
    void open(Entry& entry);
    void poll(std::int64_t nowMs);
    void save();

    bazarish::i2p::Router& router_;
    const std::filesystem::path stateRoot_;
    const std::string accountLabel_;
    const TransferEventFn onEvent_;
    const PersistFn persist_;
    // Held through every change and every poll, so a torrent never stops under a poll.
    std::mutex busy_;
    std::mutex mutex_;
    std::map<std::string, std::shared_ptr<Entry>> entries_;
    std::jthread poller_;
};

}  // namespace bazarish::client
