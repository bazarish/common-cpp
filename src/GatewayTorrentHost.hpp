// Bazarish project (c) 2026
#pragma once

#include <bazarish/GatewayProtocol.hpp>
#include <bazarish/I2pTorrents.hpp>

#include <condition_variable>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stop_token>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace bazarish::i2p {

// What a torrent host asks of its gateway session.
struct GatewayCalls {
    std::function<std::uint32_t()> nextId;
    // The answer under ref; throws when none comes, or once a stop is asked for.
    std::function<gateway::Frame(const Bytes& frame, std::uint32_t ref, const std::stop_token& stop)> call;
    std::function<void(const Bytes& frame)> send;
};

// Torrents run by the gateway; their bytes stay here, in files or a store, and travel as storage reads and writes.
class GatewayTorrentHost final : public TorrentHost {
public:
    // Without keys the gateway picks them and the answer to open carries them.
    GatewayTorrentHost(GatewayCalls calls, TorrentHostConfig config, std::optional<Keys> keys);
    ~GatewayTorrentHost() override;
    GatewayTorrentHost(const GatewayTorrentHost&) = delete;
    GatewayTorrentHost& operator=(const GatewayTorrentHost&) = delete;

    // Opens the host on the gateway, with every torrent added so far; gives the host's id there.
    std::uint32_t open();
    Keys keys() const;
    // On the worker: open again on a new session, then tell reopened the new id.
    void reopenLater(std::function<void(std::uint32_t)> reopened);

    void tookStates(const nlohmann::json& body);
    void tookStorageRead(const gateway::Frame& frame);
    void tookStorageWrite(const gateway::Frame& frame);

    std::string host() const override;
    bool ready() const override;
    void add(const TorrentAdd& torrent) override;
    void connect(const TorrentHash& infoHash, const std::vector<std::string>& peers) override;
    std::vector<TorrentState> states() const override;
    Bytes torrentFile(const TorrentHash& infoHash) const override;
    void remove(const TorrentHash& infoHash, bool deleteData) override;
    void stop() override;

private:
    struct Placed {
        std::filesystem::path path;
        std::uint64_t offset = 0;
        std::uint64_t length = 0;
        // Bytes kept on disk; past them the file reads as zeros.
        std::uint64_t stored = 0;
        bool padding = false;
    };
    struct Held {
        TorrentAdd add;
        Bytes torrentFile;
        std::vector<Placed> files;
        std::filesystem::path root;
        bool folder = false;
        std::optional<TorrentState> state;
        // Why the files its info named were not taken; the torrent reads as failed.
        std::string refusal;
        // The gateway checks pieces too, but only what was checked here reaches the file or a reader.
        std::uint64_t checkedPrefix = 0;
        bool checkingPrefix = false;
        bool checkedWhole = false;
        bool finishing = false;
        // Known once the info is.
        std::uint64_t length = 0;
        std::uint64_t pieceLength = 0;
        // Ranges [from, to) of the torrent's own bytes, written by the gateway or found whole here.
        std::map<std::uint64_t, std::uint64_t> known;
    };

    void ask(gateway::FrameType type, const nlohmann::json& body);
    void close(std::uint32_t id);
    void sendAdd(const Held& held, bool whole, const Bytes& have);
    // Files all there are taken whole, unchecked; of parts, only the pieces that match are not fetched again.
    void sendResumed(Held& held);
    static bool checksFirst(const Held& held);
    static std::uint64_t heldPrefix(const Held& held, const Bytes& bitfield);
    void resume(const TorrentHash& infoHash);
    void resumeAdded(const TorrentHash& infoHash);
    // The bitfield of the pieces the parts hold, and whether they hold every piece; nothing once stopped.
    std::optional<std::pair<Bytes, bool>> checkParts(const Held& held) const;
    // How far from the start every piece holds against its hash, looking at pieces past `from` up to `upTo`.
    std::uint64_t checkPrefix(const Held& held, std::uint64_t from, std::uint64_t upTo) const;
    void checkArrived(const TorrentHash& infoHash, std::uint64_t upTo);
    void finishArrived(const TorrentHash& infoHash);
    // False until the torrent's info is known.
    bool place(Held& held) const;
    // Takes only the info asked for, its files only where nothing is yet; gives why not, or nothing.
    std::string placeArrived(Held& held, const std::string& torrentBase64) const;
    static bool whole(const Held& held);
    static bool anyPart(const Held& held);
    static void measure(Held& held);
    static void knowPieces(Held& held, const Bytes& bitfield);
    static bool vaulted(const Held& held, std::uint64_t index);
    static bool vaultedAny(const Held& held, std::uint64_t from, std::uint64_t to);
    static Bytes checkedPieces(const Held& held);
    // Only the torrent's own bytes go back: a cipher over anything else hands out its keystream.
    static bool mayRead(const Held& held, std::uint64_t offset, std::uint64_t size);
    // Only into parts, never over what was checked here.
    static bool mayWrite(const Held& held, std::uint64_t offset, std::uint64_t size);
    static void reserve(const Held& held);
    static void completeFiles(const Held& held);
    bool readStored(const Held& held, std::uint64_t offset, Bytes& out) const;
    bool writeStored(const Held& held, std::uint64_t offset, Bytes data) const;
    enum class Once { eRunning, eStoppedToo };
    void post(std::function<void()> work, Once when = Once::eRunning);
    bool storageBacklogged();
    void work();

    const GatewayCalls calls_;
    const TorrentHostConfig config_;
    mutable std::mutex mutex_;
    std::optional<Keys> keys_;
    std::uint32_t id_ = 0;
    std::string host_;
    bool ready_ = false;
    bool stopped_ = false;
    bool reopening_ = false;
    std::stop_source stopping_;
    std::map<TorrentHash, Held> torrents_;
    std::mutex queueMutex_;
    std::condition_variable queued_;
    struct Work {
        std::function<void()> run;
        Once when = Once::eRunning;
    };
    std::deque<Work> queue_;
    bool quitting_ = false;
    std::thread worker_;
};

}  // namespace bazarish::i2p
