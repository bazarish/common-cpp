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
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace bazarish::i2p {

// What a torrent host asks of its gateway session.
struct GatewayCalls {
    std::function<std::uint32_t()> nextId;
    // The answer under ref; throws when none comes.
    std::function<gateway::Frame(const Bytes& frame, std::uint32_t ref)> call;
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
    void findPeers(const TorrentHash& infoHash, const DhtNode& node) override;
    std::optional<DhtNode> dhtNode() const override;
    Bytes dhtState() const override;
    void addDhtPeer(const TorrentHash& infoHash, const std::string& peer) override;
    void pingDhtNode(const DhtNode& node) override;
    void announceAndFind(const TorrentHash& infoHash, std::function<void(std::vector<std::string>)> found) override;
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
    };

    void ask(gateway::FrameType type, const nlohmann::json& body);
    void close(std::uint32_t id);
    void sendAdd(const Held& held, bool whole, const Bytes& have);
    // Files all there are taken whole, unchecked; of parts, only the pieces that match are not fetched again.
    void sendResumed(const Held& held);
    // The bitfield of the pieces the parts hold, and whether they hold every piece.
    std::pair<Bytes, bool> checkParts(const Held& held) const;
    // False until the torrent's info is known.
    bool place(Held& held) const;
    // Takes only the info asked for, its files only where nothing is yet; gives why not, or nothing.
    std::string placeArrived(Held& held, const std::string& torrentBase64) const;
    static bool whole(const Held& held);
    static bool anyPart(const Held& held);
    static void reserve(const Held& held);
    static void completeFiles(const Held& held);
    bool readStored(const Held& held, std::uint64_t offset, Bytes& out) const;
    bool writeStored(const Held& held, std::uint64_t offset, Bytes data) const;
    void post(std::function<void()> work);
    void work();

    const GatewayCalls calls_;
    const TorrentHostConfig config_;
    mutable std::mutex mutex_;
    std::optional<Keys> keys_;
    std::uint32_t id_ = 0;
    std::string host_;
    std::uint16_t dhtPort_ = 0;
    bool ready_ = false;
    bool stopped_ = false;
    std::map<TorrentHash, Held> torrents_;
    std::mutex queueMutex_;
    std::condition_variable queued_;
    std::deque<std::function<void()>> queue_;
    bool quitting_ = false;
    std::thread worker_;
};

}  // namespace bazarish::i2p
