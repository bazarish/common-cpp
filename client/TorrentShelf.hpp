// Bazarish project (c) 2026
#pragma once

#include "FileTransfer.hpp"
#include "FileVault.hpp"
#include "TorrentBuild.hpp"
#include "TransferEvents.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/I2p.hpp>
#include <bazarish/I2pTorrents.hpp>
#include <bazarish/SecretBytes.hpp>

#include <nlohmann/json.hpp>

#include <chrono>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <functional>
#include <istream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace bazarish::client {

// A torrent as one account tells another of it; a plain torrent has no key.
struct TorrentTicket {
    std::string infoHash;
    SecretBytes key;
    std::vector<std::string> peers;
};

nlohmann::json torrentTicketToJson(const TorrentTicket& ticket);
TorrentTicket torrentTicketFromJson(const nlohmann::json& json);

// freedesktop.org shared-mime-info: a folder.
inline constexpr char kFolderMime[] = "inode/directory";

std::uint64_t folderSize(const std::vector<FolderFile>& files);
nlohmann::json folderFilesToJson(const std::vector<FolderFile>& files);
// Each path made safe to save under a folder; throws when two of them land on one file.
std::vector<FolderFile> folderFilesFromJson(const nlohmann::json& json);

struct SharedFile {
    TorrentTicket ticket;
    std::string name;
    // Empty for a plain torrent taken from elsewhere: its pieces are all that is checked.
    std::string sha256;
    std::uint64_t size = 0;
    // A folder's files; empty for a single file.
    std::vector<FolderFile> files;
    Bytes torrentFile;
};

enum class DataLoss { eNone, eMissing, eChanged };

// A peers-only torrent is announced on no tracker: its peers come from its ticket.
enum class TorrentReach { ePublic, ePeersOnly };

struct TorrentItem {
    std::string id;
    // The chat the torrent came with, empty for one added in Downloads.
    std::string peer;
    std::string name;
    // The file, or the folder its files are saved in; empty while it is not known.
    std::filesystem::path path;
    bool folder = false;
    bool encrypted = false;
    bool own = false;
    bool preparing = false;
    DataLoss lost = DataLoss::eNone;
    std::uint64_t size = 0;
    // 0 while it is seeded for as long as its data is there.
    std::int64_t seedUntilMs = 0;
    bool endless = false;
    std::int64_t addedAtMs = 0;
    bazarish::i2p::TorrentState state;
    // Its data, whole or in part, is still where it is kept.
    bool onDisk = false;
    // Kept encrypted in the account's store, not at a path of the user's.
    bool stored = false;
    // Hex; empty for a plain torrent.
    std::string key;
    // Its bytes are being matched against the digest it was shared with.
    bool checking = false;
    bool verifiable = false;
    // By hand, by its term or by a failure; one not opened yet since the start is not.
    bool stopped = false;
    // A fetch that is whole and, when it was shared with a digest, matched it.
    bool fetched = false;
    // Its bytes were not those of the digest or the size it was shared with; they are deleted.
    bool refused = false;
    // When its bytes last matched on this run; 0 if they were not checked.
    std::int64_t matchedAtMs = 0;
    // Peers holding every piece: connected, seeding it for this account, or counted by a tracker.
    int seeders = 0;
    // The connected peers still fetching it.
    std::vector<bazarish::i2p::TorrentPeer> leechers;
    // Connected or counted by a tracker, whichever is more.
    int leecherCount = 0;
    // Names this device as a peer while it is open.
    std::string magnet;
};

// A chat's file that finds no peer for this long stops; its part stays, and it is resumed by hand.
inline constexpr std::chrono::milliseconds kPeerSearch = std::chrono::minutes(10);

// The torrents an account shares and fetches, each from its own one-time I2P destination.
class TorrentShelf {
public:
    using PersistFn = std::function<void(const std::string&)>;
    using SharedFn = std::function<void(const std::string& fileId, const std::optional<SharedFile>& shared)>;
    using AskSeedFn = std::function<void(const std::string& peer, const std::string& infoHash)>;
    using SourceFn = std::function<std::shared_ptr<std::istream>()>;

    // onShared is told on the shelf's thread once a shared file is seeded, or with nothing when it cannot be;
    // askSeed, when a file fetched from a chat has no peers, to ask that chat to seed it.
    TorrentShelf(bazarish::i2p::Router& router, std::shared_ptr<const FileVault> vault,
        std::shared_ptr<const FileSource> files, std::string accountLabel, TransferEventFn onEvent, PersistFn persist,
        SharedFn onShared, AskSeedFn askSeed, std::chrono::milliseconds peerSearch = kPeerSearch);
    ~TorrentShelf();
    TorrentShelf(const TorrentShelf&) = delete;
    TorrentShelf& operator=(const TorrentShelf&) = delete;

    void restore(const std::string& saved);

    // An encrypted torrent of the file or folder, for the chat with peer.
    void share(const std::string& fileId, const std::string& peer,
        const std::filesystem::path& path, const std::string& name, const SecretBytes& key);
    // A copy in the account's store, made from source unless one is there; with no key, a plain torrent.
    void shareStored(const std::string& fileId, const std::string& peer, const SourceFn& source,
        const std::string& name, const SecretBytes& key, const std::filesystem::path& stored, bool faststart,
        TorrentReach reach);
    void fetchMedia(const std::string& fileId, const std::string& peer, const TorrentTicket& ticket,
        const std::string& name, const std::string& sha256, std::uint64_t size, const std::filesystem::path& stored,
        TorrentReach reach);
    // A plain torrent of the file or folder, seeded while listed.
    void seed(const std::string& id, const std::filesystem::path& path);
    // dest is the file, or with files the folder they are saved in; mine, the account's own file, seeds as sent.
    // With a note path, a file played while it comes: fetched in order, its complete prefix and place noted there.
    void fetch(const std::string& fileId, const std::string& peer, const TorrentTicket& ticket,
        const std::string& name, const std::string& sha256, std::uint64_t size,
        const std::vector<FolderFile>& files, const std::filesystem::path& dest, bool mine,
        const std::filesystem::path& note = {});
    // A plain torrent by a magnet link or a .torrent file, saved into the folder under its own name.
    void addMagnet(const std::string& id, const std::string& magnet, const std::filesystem::path& folder);
    void addTorrentFile(const std::string& id, const Bytes& torrentFile, const std::filesystem::path& folder);
    // The torrent as it is, its key too, with this device as its one peer.
    std::optional<SharedFile> pass(const std::string& id);
    // A torrent shared in a chat is seeded again for a while when its data is still there.
    void seedAgain(const std::string& fileId);
    void seedAsked(const std::string& infoHash, const std::string& asker);
    // Seeded while its data is there, or back to a term that ends an hour from now.
    void seedForever(const std::string& fileId, bool on);
    void setSwitchedOff(bool off);
    void pause(const std::string& fileId);
    void resume(const std::string& fileId);
    // Seeds it on from path once path's bytes match the digest it was shared with.
    void relocate(const std::string& fileId, const std::filesystem::path& path);
    // Matches its bytes against the digest it was shared with; a mismatch marks it changed.
    void verify(const std::string& fileId);
    void tellSeeding();
    std::vector<TorrentItem> items();
    // A folder's files, by their paths inside it.
    std::vector<FolderFile> files(const std::string& fileId);
    // As it travels: an encrypted one gives what its ciphertext is.
    Bytes torrentFile(const std::string& fileId);
    // Stops it and takes it off the list; a part not yet whole is deleted, a fetched file too with withData,
    // a shared one never. Gives its chat.
    std::optional<std::string> drop(const std::string& fileId, bool withData = false);
    // Stops it and takes it off the list; its stored copy passes to the caller.
    void release(const std::string& fileId);
    bool listed(const std::string& fileId);
    void dropAllFor(const std::string& peer);

private:
    struct Entry;
    struct Work;

    static void runWork(const std::shared_ptr<Work>& work,
        const std::function<void(const std::stop_token&)>& job, const std::stop_token& stop);

    std::vector<std::shared_ptr<Entry>> listed();
    void run(const std::stop_token& stop);
    // Off the poll, at a low priority: a seeded torrent whose data went or changed stops.
    void watchData(const std::stop_token& stop);
    void checkData(const std::stop_token& stop);
    void stopLost(Entry& entry, DataLoss loss);
    void build(const std::shared_ptr<Entry>& entry, const std::string& torrentName);
    void list(std::shared_ptr<Entry> entry);
    // Under mutex_: refuses a torrent listed under any id but except.
    void streamIfPlayable(Entry& entry) const;
    void requireUnlisted(const std::string& infoHash, const std::string& except) const;
    std::optional<std::string> dropHeld(const std::string& fileId, bool keepStored = false);
    std::shared_ptr<Entry> find(const std::string& fileId);
    void check(Entry& entry, const std::filesystem::path& path, bool resume);
    void open(Entry& entry);
    // A fetch's parts, its files too when whole, and the folders left empty.
    static void removeFetched(const Entry& entry, bool whole);
    void halt(Entry& entry, const std::string& error);
    void wake(Entry& entry);
    // True once a chat's fetch has gone the whole search without a peer.
    bool searchedInVain(Entry& entry, bool stalled) const;
    void fail(Entry& entry, const std::exception& error);
    void poll(std::int64_t nowMs);
    // True when the saved state changed.
    bool settle(const std::shared_ptr<Entry>& entry, std::int64_t nowMs);
    void report(const Entry& entry, TransferEvent event) const;
    void reseed(Entry& entry, std::int64_t nowMs);
    void reportSeeding(const Entry& entry) const;
    void finishFetch(Entry& entry, std::int64_t nowMs);
    void save();

    bazarish::i2p::Router& router_;
    const std::shared_ptr<const FileVault> vault_;
    const std::shared_ptr<const FileSource> files_;
    const std::string accountLabel_;
    const TransferEventFn onEvent_;
    const PersistFn persist_;
    const SharedFn onShared_;
    const AskSeedFn askSeed_;
    const std::chrono::milliseconds peerSearch_;
    // Held through every change and every poll, so a torrent never stops under a poll.
    std::mutex busy_;
    std::mutex mutex_;
    std::map<std::string, std::shared_ptr<Entry>> entries_;
    bool switchedOff_ = false;
    std::jthread poller_;
    std::jthread checker_;
};

}  // namespace bazarish::client
