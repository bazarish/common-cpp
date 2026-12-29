// Bazarish project (c) 2026
#include "TorrentShelf.hpp"

#include "FileTransfer.hpp"
#include "I2pRouter.hpp"
#include "MediaStore.hpp"
#include "Seeder.hpp"
#include "TorrentBuild.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/Clock.hpp>
#include <bazarish/Crypto.hpp>
#include <bazarish/I2pAddress.hpp>
#include <bazarish/I2pTorrentPool.hpp>
#include <bazarish/Limits.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/PathText.hpp>
#include <bazarish/PlainText.hpp>
#include <bazarish/SecretBytes.hpp>
#include <bazarish/StopWake.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <fstream>
#include <iterator>
#include <limits>
#include <numeric>
#include <set>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <utility>

#if defined(_WIN32)
#include <windows.h>
#elif defined(__APPLE__)
#include <pthread.h>
#include <sys/qos.h>
#else
#include <sys/resource.h>
#include <unistd.h>
#endif

namespace bazarish::client {

namespace {

constexpr std::chrono::seconds kPollEvery{2};
constexpr std::chrono::milliseconds kProgressEvery{500};
constexpr std::size_t kCheckChunkBytes = 1024 * 1024;
constexpr std::int64_t kSeedForMs = 60 * 60 * 1000;
constexpr std::int64_t kAfterFetchSeedMs = 5 * 60 * 1000;
constexpr std::int64_t kSeedPastUploadMs = 5 * 60 * 1000;
// i2pd dials a ticket's peers once, as it would a tracker's answer; the ticket is asked again this often.
constexpr std::int64_t kRedialMs = 30 * 1000;
// i2pd keeps a peer that gives nothing for as long as keep-alives flow, so silence counts as no peer.
constexpr std::int64_t kStalledMs = 60 * 1000;
constexpr std::chrono::seconds kDataCheckEvery{60};
#if defined(__linux__)
// The weakest nice value Linux gives.
constexpr int kBackgroundNice = 19;
#endif
constexpr std::size_t kInfoHashHexChars = 2 * bazarish::i2p::kInfoHashBytes;
constexpr std::size_t kKeyHexChars = 2 * kTorrentKeyBytes;
constexpr char kKindShare[] = "share";
constexpr char kKindFetch[] = "fetch";
constexpr std::string_view kSchemeEnd = "://";
constexpr char kPathSeparator = '/';
// What i2pd's Torrent::AdjustName changes in a name another client saves.
constexpr std::string_view kNotInTorrentNames = "\\:<>\"|?*";
constexpr unsigned char kFirstPrintable = 0x20;
constexpr char kDigestMismatch[] = "the file does not match its digest";
constexpr char kLengthMismatch[] = "the torrent is not as long as the file it carries";
constexpr std::int64_t kResumeSaveEveryMs = 30 * 1000;

std::int64_t millisBetween(const std::chrono::steady_clock::time_point from, const std::chrono::steady_clock::time_point to)
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(to - from).count();
}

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

// Nanoseconds since the Unix epoch: libstdc++'s file clock counts from 2174, before which every count is negative.
std::int64_t writtenAt(const std::filesystem::path& path, std::error_code& failed)
{
    const std::filesystem::file_time_type written = std::filesystem::last_write_time(path, failed);
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::file_clock::to_sys(written).time_since_epoch()).count();
}

// The fetched files' own bytes against the digest their message names; false on a stop request too.
bool contentMatches(const std::vector<bazarish::i2p::TorrentDataFile>& files, const std::string& sha256,
    const std::stop_token& stop)
{
    Sha256 digest;
    std::vector<unsigned char> chunk(kCheckChunkBytes);
    for (const bazarish::i2p::TorrentDataFile& file : files) {
        std::ifstream in(file.path, std::ios::binary);
        if (!in) {
            throw LocalError(LocalFailure::eFileUnreadable, "the fetched file cannot be read back");
        }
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
    }
    return toHex(digest.digest()) == sha256;
}

void requireFitsMessage(const std::vector<FolderFile>& files)
{
    if (folderFilesToJson(files).dump().size() > kMaxMediaBytes) {
        throw LocalError(LocalFailure::eFolderTooBig, "a folder holds too many files to share");
    }
}

std::vector<FolderFile> filesToShare(const std::filesystem::path& path)
{
    if (!std::filesystem::is_directory(path)) {
        return {};
    }
    std::vector<FolderFile> files = listFolder(path);
    requireFitsMessage(files);
    return files;
}

bool keptByTorrents(const FolderFile& file)
{
    return std::none_of(file.path.begin(), file.path.end(), [](const char c) {
        return static_cast<unsigned char>(c) < kFirstPrintable || kNotInTorrentNames.find(c) != std::string_view::npos;
    });
}

int leechersOf(const bazarish::i2p::TorrentState& state)
{
    return static_cast<int>(std::count_if(state.peers.begin(), state.peers.end(),
        [](const bazarish::i2p::TorrentPeer& peer) { return !peer.whole(); }));
}

std::vector<FolderFile> filesUnder(const std::filesystem::path& root,
    const std::vector<bazarish::i2p::TorrentDataFile>& data)
{
    std::vector<FolderFile> files;
    for (const bazarish::i2p::TorrentDataFile& file : data) {
        std::string path;
        for (const std::filesystem::path& part : file.path.lexically_relative(root)) {
            path += (path.empty() ? "" : std::string(1, kPathSeparator)) + utf8OfPath(part);
        }
        files.push_back(FolderFile{std::move(path), file.length});
    }
    return files;
}

std::optional<std::vector<TreeFile>> treeOf(const FileSource& source, const std::filesystem::path& tree)
{
    std::optional<std::vector<TreeFile>> files = source.treeFiles(utf8OfPath(tree), kMaxFolderFiles);
    if (files.has_value()) {
        std::sort(files->begin(), files->end(),
            [](const TreeFile& a, const TreeFile& b) { return a.path < b.path; });
    }
    return files;
}

std::vector<TreeFile>::const_iterator foundIn(const std::vector<TreeFile>& tree, const std::string& path)
{
    const auto found = std::lower_bound(tree.begin(), tree.end(), path,
        [](const TreeFile& file, const std::string& wanted) { return file.path < wanted; });
    return found != tree.end() && found->path == path ? found : tree.end();
}

std::int64_t nanosOf(const std::int64_t ms)
{
    return std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::milliseconds(ms)).count();
}

std::vector<FolderFile> treeFolder(const FileSource& source, const std::filesystem::path& tree)
{
    const std::optional<std::vector<TreeFile>> listed = treeOf(source, tree);
    if (!listed.has_value()) {
        throw LocalError(LocalFailure::eFileUnreadable, "the folder does not answer");
    }
    if (listed->size() > kMaxFolderFiles) {
        throw LocalError(LocalFailure::eFolderTooBig, "a folder holds too many files to share");
    }
    if (listed->empty()) {
        throw LocalError(LocalFailure::eFolderEmpty, "a folder with no files is not shared");
    }
    std::vector<FolderFile> files;
    for (const TreeFile& file : *listed) {
        files.push_back(FolderFile{file.path, file.size});
    }
    requireFitsMessage(files);
    return files;
}

// A tree's files one after another at a torrent offset; the file read last stays open.
class TreeReader {
public:
    TreeReader(std::shared_ptr<const FileSource> source, const std::vector<FolderFile>& files,
        const std::vector<TreeFile>& listed)
        : source_(std::move(source))
    {
        for (const FolderFile& file : files) {
            const auto found = foundIn(listed, file.path);
            if (found == listed.end() || found->size != file.size) {
                throw LocalError(LocalFailure::eFileGone, "a file of the folder is gone or changed");
            }
            parts_.push_back(Part{found->location, end_, file.size});
            end_ += file.size;
        }
    }

    // Zeros past the last file: an encrypted torrent's padding.
    void read(std::uint64_t offset, ByteBuffer out)
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        while (!out.empty()) {
            if (offset >= end_) {
                std::fill(out.begin(), out.end(), static_cast<unsigned char>(0));
                return;
            }
            const auto part = std::prev(std::upper_bound(parts_.begin(), parts_.end(), offset,
                [](const std::uint64_t at, const Part& candidate) { return at < candidate.start; }));
            const auto index = static_cast<std::size_t>(part - parts_.begin());
            const std::uint64_t within = offset - part->start;
            if (in_ == nullptr || open_ != index) {
                in_ = source_->stream(part->location);
                open_ = index;
                at_ = 0;
            }
            if (at_ != within) {
                in_->clear();
                in_->seekg(static_cast<std::streamoff>(within));
                at_ = within;
            }
            const auto take = static_cast<std::size_t>(std::min<std::uint64_t>(out.size(), part->size - within));
            in_->read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(take));
            if (static_cast<std::size_t>(in_->gcount()) != take) {
                in_ = nullptr;
                throw LocalError(LocalFailure::eFileUnreadable, "a file of the folder gave fewer bytes than it had");
            }
            at_ += take;
            out = out.subspan(take);
            offset += take;
        }
    }

private:
    struct Part {
        std::string location;
        std::uint64_t start = 0;
        std::uint64_t size = 0;
    };

    const std::shared_ptr<const FileSource> source_;
    std::vector<Part> parts_;
    std::uint64_t end_ = 0;
    std::mutex mutex_;
    std::unique_ptr<std::istream> in_;
    std::size_t open_ = 0;
    std::uint64_t at_ = 0;
};

std::shared_ptr<TreeReader> treeReader(
    std::shared_ptr<const FileSource> source, const std::filesystem::path& tree, const std::vector<FolderFile>& files)
{
    const std::optional<std::vector<TreeFile>> listed = treeOf(*source, tree);
    if (!listed.has_value()) {
        throw LocalError(LocalFailure::eFileGone, "the folder no longer answers");
    }
    return std::make_shared<TreeReader>(std::move(source), files, *listed);
}

std::shared_ptr<const bazarish::i2p::TorrentStore> treeStore(
    std::shared_ptr<TreeReader> reader, std::shared_ptr<const TorrentCipher> cipher)
{
    return std::make_shared<const bazarish::i2p::TorrentStore>(bazarish::i2p::TorrentStore{
        [reader = std::move(reader), cipher = std::move(cipher)](const std::uint64_t offset, const ByteBuffer data) {
            try {
                reader->read(offset, data);
            } catch (const std::exception& error) {
                // error-hiding: allowed - a store answers false, and the engine leaves the piece unserved
                bazarish::log::warn("torrents: a seeded folder's file cannot be read: {}", error.what());
                return false;
            }
            if (cipher != nullptr) {
                cipher->apply(offset, data);
            }
            return true;
        },
        [](std::uint64_t, ByteView) { return false; }});
}

bool treeMatches(TreeReader& reader, const std::uint64_t size, const std::string& sha256, const std::stop_token& stop)
{
    Sha256 digest;
    std::vector<unsigned char> chunk(kCheckChunkBytes);
    for (std::uint64_t offset = 0; offset < size; offset += chunk.size()) {
        if (stop.stop_requested()) {
            return false;
        }
        const ByteBuffer part
            = ByteBuffer(chunk).first(static_cast<std::size_t>(std::min<std::uint64_t>(chunk.size(), size - offset)));
        reader.read(offset, part);
        digest.update(part);
    }
    return toHex(digest.digest()) == sha256;
}

void lowerThreadPriority()
{
#if defined(_WIN32)
    const bool lowered = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_LOWEST) != 0;
#elif defined(__APPLE__)
    const bool lowered = pthread_set_qos_class_self_np(QOS_CLASS_BACKGROUND, 0) == 0;
#else
    // Linux keeps a nice value for each thread.
    const bool lowered = setpriority(PRIO_PROCESS, static_cast<id_t>(gettid()), kBackgroundNice) == 0;
#endif
    if (!lowered) {
        bazarish::log::warn("torrents: the data check runs at the normal priority");
    }
}

// What a data check reads, copied so it runs off the shelf's lock.
struct DataProbe {
    std::shared_ptr<const FileSource> tree;
    std::filesystem::path path;
    std::vector<FolderFile> files;
    std::vector<bazarish::i2p::TorrentDataFile> data;
    bool stored = false;
    std::int64_t stamp = 0;

    DataLoss lossNow() const
    {
        if (tree != nullptr) {
            return treeLossNow();
        }
        std::error_code failed;
        for (const bazarish::i2p::TorrentDataFile& file : data) {
            if (!std::filesystem::is_regular_file(file.path, failed)) {
                return DataLoss::eMissing;
            }
            if (stored || stamp == 0) {
                continue;
            }
            const std::uintmax_t length = std::filesystem::file_size(file.path, failed);
            const std::int64_t written = writtenAt(file.path, failed);
            if (failed || length != file.length || written > stamp) {
                return DataLoss::eChanged;
            }
        }
        return DataLoss::eNone;
    }

    DataLoss treeLossNow() const
    {
        const std::optional<std::vector<TreeFile>> now = treeOf(*tree, path);
        if (!now.has_value()) {
            return DataLoss::eMissing;
        }
        for (const FolderFile& file : files) {
            const auto found = foundIn(*now, file.path);
            if (found == now->end()) {
                return DataLoss::eMissing;
            }
            if (stamp != 0 && (found->size != file.size || nanosOf(found->modifiedMs) > stamp)) {
                return DataLoss::eChanged;
            }
        }
        return DataLoss::eNone;
    }

    std::int64_t newestWrite() const
    {
        std::int64_t newest = 0;
        if (tree != nullptr) {
            const std::optional<std::vector<TreeFile>> now = treeOf(*tree, path);
            for (const TreeFile& file : now.value_or(std::vector<TreeFile>())) {
                newest = std::max(newest, nanosOf(file.modifiedMs));
            }
            return newest;
        }
        std::error_code failed;
        for (const bazarish::i2p::TorrentDataFile& file : data) {
            const std::int64_t written = writtenAt(file.path, failed);
            if (!failed) {
                newest = std::max(newest, written);
            }
        }
        return newest;
    }
};

void removeLogged(const std::filesystem::path& path)
{
    std::error_code failed;
    std::filesystem::remove(path, failed);
    if (failed) {
        bazarish::log::warn("torrents: {} was not removed: {}", utf8OfPath(path), failed.message());
    }
}

std::filesystem::path partOf(const std::filesystem::path& path)
{
    std::filesystem::path part = path;
    part += bazarish::i2p::kTorrentPartSuffix;
    return part;
}

void removeEmptyFolders(const std::filesystem::path& root)
{
    std::error_code walked;
    std::vector<std::filesystem::path> folders;
    for (auto it = std::filesystem::recursive_directory_iterator(root, walked);
         !walked && it != std::filesystem::recursive_directory_iterator(); it.increment(walked)) {
        std::error_code kind;
        if (it->is_directory(kind) && !it->is_symlink(kind)) {
            folders.push_back(it->path());
        }
    }
    std::sort(folders.begin(), folders.end(), std::greater<>());
    folders.push_back(root);
    for (const std::filesystem::path& folder : folders) {
        std::error_code emptied;
        if (std::filesystem::is_empty(folder, emptied) && !emptied) {
            removeLogged(folder);
        }
    }
}

DataLoss dataLossOf(const int stored)
{
    const auto loss = static_cast<DataLoss>(stored);
    switch (loss) {
    case DataLoss::eNone:
    case DataLoss::eMissing:
    case DataLoss::eChanged:
        return loss;
    }
    throw std::runtime_error("a saved torrent names a data loss there is none of");
}


std::shared_ptr<const TorrentCipher> cipherOf(const SecretBytes& key)
{
    return key.empty() ? nullptr : std::make_shared<const TorrentCipher>(key);
}

SecretBytes keyFromHex(const std::string& text)
{
    if (!text.empty() && !isHex(text, kKeyHexChars)) {
        throw std::invalid_argument("a torrent's key is malformed");
    }
    return SecretBytes(fromHex(text));
}

}  // namespace

std::uint64_t folderSize(const std::vector<FolderFile>& files)
{
    return std::accumulate(files.begin(), files.end(), std::uint64_t{0},
        [](const std::uint64_t sum, const FolderFile& file) { return sum + file.size; });
}

nlohmann::json folderFilesToJson(const std::vector<FolderFile>& files)
{
    nlohmann::json json = nlohmann::json::array();
    for (const FolderFile& file : files) {
        json.push_back({{"path", file.path}, {"size", file.size}});
    }
    return json;
}

std::vector<FolderFile> folderFilesFromJson(const nlohmann::json& json)
{
    if (!json.is_array() || json.empty() || json.size() > kMaxFolderFiles) {
        throw std::invalid_argument("a folder names one to ten thousand files");
    }
    std::vector<FolderFile> files;
    std::set<std::string> taken;
    std::set<std::string> folders;
    std::uint64_t total = 0;
    for (const nlohmann::json& item : json) {
        const std::string offered = item.at("path").get<std::string>();
        FolderFile file;
        file.size = item.at("size").get<std::uint64_t>();
        for (std::size_t start = 0; start <= offered.size();) {
            const std::size_t end = std::min(offered.find(kPathSeparator, start), offered.size());
            if (!file.path.empty()) {
                folders.insert(asciiLower(file.path));
                file.path += kPathSeparator;
            }
            file.path += safeFileName(std::string_view(offered).substr(start, end - start));
            start = end + 1;
        }
        if (file.size == 0 || !taken.insert(asciiLower(file.path)).second) {
            throw std::invalid_argument("a folder names an empty file or one file twice");
        }
        if (file.size > std::numeric_limits<std::uint64_t>::max() - total) {
            throw std::invalid_argument("a folder's files add up to more than a size can hold");
        }
        total += file.size;
        files.push_back(std::move(file));
    }
    if (std::any_of(folders.begin(), folders.end(), [&](const std::string& folder) { return taken.contains(folder); })) {
        throw std::invalid_argument("a folder names a file where it names a folder");
    }
    return files;
}

nlohmann::json torrentTicketToJson(const TorrentTicket& ticket)
{
    nlohmann::json json{
        {"infohash", ticket.infoHash},
        {"peers", ticket.peers},
    };
    if (!ticket.key.empty()) {
        json["key"] = toHex(ticket.key.bytes());
    }
    return json;
}

TorrentTicket torrentTicketFromJson(const nlohmann::json& json)
{
    TorrentTicket ticket;
    ticket.infoHash = json.at("infohash").get<std::string>();
    ticket.key = keyFromHex(json.value("key", std::string()));
    ticket.peers = json.at("peers").get<std::vector<std::string>>();
    if (!isHex(ticket.infoHash, kInfoHashHexChars)) {
        throw std::invalid_argument("a torrent's info hash is malformed");
    }
    if (ticket.peers.empty() || ticket.peers.size() > kMaxSeedPeers
        || !std::all_of(ticket.peers.begin(), ticket.peers.end(), isPlainB32)) {
        throw std::invalid_argument("a torrent names one to eight plain b32 peers");
    }
    return ticket;
}

// What a share's preparation or a fetch's check leaves for the poll; its thread owns nothing else.
struct TorrentShelf::Work {
    std::atomic<bool> done{false};
    std::optional<BuiltTorrent> built;
    std::optional<StoredMedia> media;
    bool matched = false;
    std::optional<std::filesystem::path> relocated;
    // A match goes on seeding; a check of a stopped one leaves it stopped.
    bool resume = true;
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
    // The file, or the folder files are in; empty for a torrent saved into folder under its own name.
    std::filesystem::path path;
    std::vector<FolderFile> files;
    std::filesystem::path folder;
    std::vector<std::string> trackers;
    bool peersOnly = false;
    Bytes torrentFile;
    bool done = false;
    // Its chat was told of the share; a saved one was.
    bool told = false;
    bool mine = false;
    bool stopped = false;
    // Stopped by the user: a peer's ask does not seed it again.
    bool paused = false;
    bool stored = false;
    // Set for a folder the platform lends as a tree at path: read through it, never at path.
    std::shared_ptr<const FileSource> tree;
    // A fetch played while it comes; empty for any other.
    std::filesystem::path note;
    // A chat's file seeded for as long as its data is there, not for a term.
    bool endless = false;
    DataLoss lost = DataLoss::eNone;
    // The newest write time of the data when its bytes were last known to match; 0 until then.
    std::int64_t stamp = 0;
    std::int64_t matchedAtMs = 0;
    int toldPeers = 0;
    std::uint64_t toldRate = 0;
    std::uint64_t toldHave = 0;
    std::string error;
    std::int64_t seedUntilMs = 0;
    std::int64_t addedAtMs = 0;
    std::int64_t dialedAtMs = 0;
    std::int64_t askedAtMs = 0;
    std::uint64_t gotBytes = 0;
    std::int64_t movedAtMs = 0;
    // Steady, so a sleeping device does not count as searching.
    std::optional<std::chrono::steady_clock::time_point> aloneSince;
    Bytes have;
    std::int64_t haveSavedAtMs = 0;
    bazarish::i2p::TorrentState state;
    std::shared_ptr<const TorrentCipher> cipher;
    // Kept with the torrent: a ticket names its b32 until the ticket ends; the address goes out only after open.
    std::optional<bazarish::i2p::Keys> keys;
    std::shared_ptr<bazarish::i2p::TorrentHost> host;
    std::shared_ptr<Work> work;
    // Declared last: destroyed first, it stops and joins before the rest goes.
    std::jthread worker;

    // One added in Downloads is seeded for as long as it is listed.
    bool listedOnly() const
    {
        return peer.empty();
    }

    bool encrypted() const
    {
        return cipher != nullptr || (stored && !ticket.key.empty());
    }

    bool seedsData() const
    {
        return kind == kKindShare || done;
    }

    std::vector<bazarish::i2p::TorrentDataFile> dataFilesAt(const std::filesystem::path& at) const
    {
        if (at.empty()) {
            return state.files;
        }
        if (files.empty()) {
            return {{at, size}};
        }
        std::vector<bazarish::i2p::TorrentDataFile> data;
        for (const FolderFile& file : files) {
            data.push_back({folderFilePath(at, file), file.size});
        }
        return data;
    }

    DataProbe probe() const
    {
        return tree != nullptr ? DataProbe{tree, path, files, {}, stored, stamp}
                               : DataProbe{nullptr, path, {}, dataFilesAt(path), stored, stamp};
    }

    DataLoss lossNow() const
    {
        return probe().lossNow();
    }

    std::int64_t newestWrite() const
    {
        return probe().newestWrite();
    }

    // Matched against the digest it was shared with, for a new place or a check.
    bool checkable() const
    {
        return seedsData() && work == nullptr && !sha256.empty();
    }

    bool anyData() const
    {
        std::error_code failed;
        const std::vector<bazarish::i2p::TorrentDataFile> data = dataFilesAt(path);
        return std::any_of(data.begin(), data.end(), [&](const bazarish::i2p::TorrentDataFile& file) {
            return std::filesystem::exists(file.path, failed)
                || std::filesystem::exists(partOf(file.path), failed);
        });
    }
};

TorrentShelf::TorrentShelf(bazarish::i2p::Router& router, std::shared_ptr<const FileVault> vault,
    std::shared_ptr<const FileSource> files, std::string accountLabel, TransferEventFn onEvent, PersistFn persist,
    SharedFn onShared, AskSeedFn askSeed, const std::chrono::milliseconds peerSearch)
    : router_(router)
    , vault_(std::move(vault))
    , files_(std::move(files))
    , accountLabel_(std::move(accountLabel))
    , onEvent_(std::move(onEvent))
    , persist_(std::move(persist))
    , onShared_(std::move(onShared))
    , askSeed_(std::move(askSeed))
    , peerSearch_(peerSearch)
    , poller_([this](const std::stop_token& stop) { run(stop); })
    , checker_([this](const std::stop_token& stop) { watchData(stop); })
{
}

TorrentShelf::~TorrentShelf()
{
    checker_.request_stop();
    checker_.join();
    poller_.request_stop();
    poller_.join();
    bool moved = false;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (auto& [id, entry] : entries_) {
            entry->worker = {};
            if (entry->host == nullptr) {
                continue;
            }
            try {
                entry->host->stop();
            } catch (const std::exception& error) {
                // error-hiding: allowed - a destructor cannot throw; the other fetches still stop and save
                bazarish::log::warn("torrents: {} did not stop on close, its progress is not saved: {}", id,
                    error.what());
                continue;
            }
            if (!entry->seedsData() && !entry->state.have.empty() && entry->state.have != entry->have) {
                entry->have = entry->state.have;
                moved = true;
            }
        }
    }
    if (!moved) {
        return;
    }
    try {
        save();
    } catch (const std::exception& error) {
        // error-hiding: allowed - a destructor cannot throw
        bazarish::log::warn("torrents: the fetch progress was not saved on close, the pieces since the last save "
                            "will be fetched again: {}",
            error.what());
    }
}

void TorrentShelf::restore(const std::string& saved)
{
    const nlohmann::json stored = nlohmann::json::parse(saved);
    const std::lock_guard<std::mutex> busy(busy_);
    const std::lock_guard<std::mutex> lock(mutex_);
    for (const nlohmann::json& item : stored) {
        auto entry = std::make_shared<Entry>();
        if (item.contains("keys")) {
            entry->keys = bazarish::i2p::Keys::fromBlob(fromBase64(item.at("keys").get<std::string>()));
        }
        entry->kind = item.at("kind").get<std::string>();
        entry->fileId = item.at("fileId").get<std::string>();
        entry->peer = item.at("peer").get<std::string>();
        const nlohmann::json& ticket = item.at("ticket");
        entry->ticket.infoHash = ticket.at("infohash").get<std::string>();
        entry->ticket.key = keyFromHex(ticket.value("key", std::string()));
        entry->ticket.peers = ticket.at("peers").get<std::vector<std::string>>();
        entry->name = item.at("name").get<std::string>();
        entry->sha256 = item.at("sha256").get<std::string>();
        entry->size = item.at("size").get<std::uint64_t>();
        entry->path = pathFromUtf8(item.at("path").get<std::string>());
        for (const nlohmann::json& file : item.at("files")) {
            entry->files.push_back(FolderFile{file.at("path").get<std::string>(), file.at("size").get<std::uint64_t>()});
        }
        entry->folder = pathFromUtf8(item.at("folder").get<std::string>());
        entry->trackers = item.at("trackers").get<std::vector<std::string>>();
        entry->peersOnly = item.value("peersOnly", false);
        entry->torrentFile = fromBase64(item.at("torrent").get<std::string>());
        entry->done = item.at("done").get<bool>();
        entry->mine = item.value("mine", false);
        entry->stamp = item.value("stamp", std::int64_t{0});
        entry->lost = dataLossOf(item.value("lost", 0));
        entry->stopped = item.at("stopped").get<bool>();
        entry->paused = item.value("paused", false);
        entry->error = item.at("error").get<std::string>();
        entry->seedUntilMs = item.at("seedUntil").get<std::int64_t>();
        entry->addedAtMs = item.at("addedAt").get<std::int64_t>();
        entry->stored = item.value("stored", false);
        entry->tree = item.value("tree", false) ? files_ : nullptr;
        entry->note = pathFromUtf8(item.value("note", std::string()));
        entry->endless = item.value("forever", false);
        entry->have = fromBase64(item.value("have", std::string()));
        if (entry->endless && !entry->paused && entry->error.empty() && entry->lost == DataLoss::eNone) {
            entry->stopped = false;
        }
        entry->cipher = entry->stored ? nullptr : cipherOf(entry->ticket.key);
        entry->told = true;
        entries_[entry->fileId] = std::move(entry);
    }
}

void TorrentShelf::share(const std::string& fileId, const std::string& peer,
    const std::filesystem::path& path, const std::string& name, const SecretBytes& key)
{
    const bool tree = files_->isTree(utf8OfPath(path));
    std::vector<FolderFile> files = tree ? treeFolder(*files_, path) : filesToShare(path);
    const std::lock_guard<std::mutex> busy(busy_);
    auto entry = std::make_shared<Entry>();
    entry->kind = kKindShare;
    entry->fileId = fileId;
    entry->peer = peer;
    entry->name = name;
    entry->path = path;
    entry->size = files.empty() ? std::filesystem::file_size(path) : folderSize(files);
    entry->files = std::move(files);
    entry->tree = tree ? files_ : nullptr;
    entry->cipher = std::make_shared<const TorrentCipher>(key);
    entry->ticket.key = key;
    build(entry, encryptedTorrentName(key, name));
}

void TorrentShelf::shareStored(const std::string& fileId, const std::string& peer, const SourceFn& source,
    const std::string& name, const SecretBytes& key, const std::filesystem::path& stored, const bool faststart,
    const TorrentReach reach)
{
    const std::optional<StoredMedia> kept = sharedContent(*vault_, stored);
    const std::shared_ptr<std::istream> input = kept.has_value() ? nullptr : source();
    const std::uint64_t size = kept.has_value() ? kept->size : streamLength(*input);
    const std::lock_guard<std::mutex> busy(busy_);
    auto entry = std::make_shared<Entry>();
    entry->kind = kKindShare;
    entry->fileId = fileId;
    entry->peer = peer;
    entry->name = name;
    entry->path = stored;
    entry->stored = true;
    entry->peersOnly = reach == TorrentReach::ePeersOnly;
    entry->size = size;
    entry->ticket.key = key;
    entry->work = std::make_shared<Work>();
    entry->worker = std::jthread([work = entry->work, vault = vault_, input, stored, key, kept, faststart,
                                     torrentName = key.empty() ? name : encryptedTorrentName(key, name),
                                     onEvent = onEvent_, fileId, peer](const std::stop_token& stop) {
        const auto started = std::chrono::steady_clock::now();
        auto shown = started;
        const std::uint64_t passes = kept.has_value() ? 1 : 2;
        std::uint64_t passed = 0;
        const BuildProgressFn progress = [&](const std::uint64_t read, const std::uint64_t total) {
            const auto now = std::chrono::steady_clock::now();
            if (!peer.empty() && now - shown >= kProgressEvery) {
                shown = now;
                onEvent(TransferEvent{fileId, peer, TransferState::eRequested, passed * total + read, passes * total,
                    {}, TransferStage::eEncrypting});
            }
        };
        runWork(work,
            [&](const std::stop_token& asked) {
                work->media = kept.has_value() ? *kept
                                               : storeMedia(*vault, *input, key, stored, faststart, asked, progress);
                bindSharedContent(*vault, stored, *work->media);
                const auto storedAt = std::chrono::steady_clock::now();
                passed = passes - 1;
                work->built = buildTorrent(key.empty() ? work->media->size : paddedTorrentLength(work->media->size),
                    [&](const std::uint64_t offset, const ByteBuffer out) {
                        if (!vault->read(stored, offset, out)) {
                            throw LocalError(LocalFailure::eFileUnreadable, "the stored media cannot be read back");
                        }
                    },
                    torrentName, asked, progress);
                bazarish::log::info("torrents: {} ({} bytes) stored in {} ms, hashed in {} ms", fileId,
                    work->media->size, millisBetween(started, storedAt),
                    millisBetween(storedAt, std::chrono::steady_clock::now()));
            },
            stop);
    });
    list(entry);
    report(*entry, TransferEvent{entry->fileId, entry->peer, TransferState::eRequested, 0, 0, {},
                       TransferStage::eEncrypting});
}

void TorrentShelf::fetchMedia(const std::string& fileId, const std::string& peer, const TorrentTicket& ticket,
    const std::string& name, const std::string& sha256, const std::uint64_t size, const std::filesystem::path& stored,
    const TorrentReach reach)
{
    const std::lock_guard<std::mutex> busy(busy_);
    if (const std::shared_ptr<Entry> listed = find(fileId)) {
        if (hasStoredMedia(listed->path)) {
            if (listed->stopped && !listed->seedsData() && listed->error.empty() && listed->work == nullptr) {
                wake(*listed);
            }
            return;
        }
        dropHeld(fileId);
    }
    if (!hasStoredMedia(stored)) {
        clearStoredMedia(stored);
    }
    auto entry = std::make_shared<Entry>();
    entry->kind = kKindFetch;
    entry->fileId = fileId;
    entry->peer = peer;
    entry->ticket = ticket;
    entry->name = name;
    entry->sha256 = sha256;
    entry->size = size;
    entry->path = stored;
    entry->stored = true;
    entry->peersOnly = reach == TorrentReach::ePeersOnly;
    list(entry);
    open(*entry);
    save();
    report(*entry, TransferEvent{fileId, peer, TransferState::eRequested, 0, size, {}, TransferStage::eConnecting});
}

void TorrentShelf::seed(const std::string& id, const std::filesystem::path& path)
{
    const bool tree = files_->isTree(utf8OfPath(path));
    std::vector<FolderFile> files = tree ? treeFolder(*files_, path) : filesToShare(path);
    if (!std::all_of(files.begin(), files.end(), keptByTorrents)) {
        throw LocalError(LocalFailure::eFolderNames, "a file name in the folder is not kept by torrents");
    }
    const std::lock_guard<std::mutex> busy(busy_);
    auto entry = std::make_shared<Entry>();
    entry->kind = kKindShare;
    entry->fileId = id;
    entry->name = files_->name(utf8OfPath(path));
    entry->path = path;
    entry->size = files.empty() ? std::filesystem::file_size(path) : folderSize(files);
    entry->files = std::move(files);
    entry->tree = tree ? files_ : nullptr;
    build(entry, entry->name);
}

void TorrentShelf::build(const std::shared_ptr<Entry>& entry, const std::string& torrentName)
{
    entry->work = std::make_shared<Work>();
    entry->worker = std::jthread([work = entry->work, root = entry->path, files = entry->files, torrentName,
                                     tree = entry->tree, cipher = entry->cipher, onEvent = onEvent_, fileId = entry->fileId,
                                     peer = entry->peer, vault = vault_,
                                     size = entry->size](const std::stop_token& stop) {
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
                if (tree != nullptr) {
                    const std::shared_ptr<TreeReader> reader = treeReader(tree, root, files);
                    work->built = buildTorrent(files,
                        [&reader](const std::uint64_t offset, const ByteBuffer out) { reader->read(offset, out); },
                        torrentName, cipher, asked, progress);
                } else if (cipher == nullptr) {
                    work->built = buildTorrent(root, files, torrentName, asked, progress);
                } else {
                    work->built = buildTorrent(root, files, torrentName, *cipher, asked, progress);
                }
                if (cipher == nullptr) {
                    return;
                }
                bindSharedContent(*vault, vault->fileFor(fileId), StoredMedia{size, work->built->sha256});
            },
            stop);
    });
    list(entry);
    report(*entry, TransferEvent{entry->fileId, entry->peer, TransferState::eRequested, 0, 0, {},
                       TransferStage::eEncrypting});
}

void TorrentShelf::fetch(const std::string& fileId, const std::string& peer,
    const TorrentTicket& ticket, const std::string& name, const std::string& sha256,
    const std::uint64_t size, const std::vector<FolderFile>& files, const std::filesystem::path& dest,
    const bool mine, const std::filesystem::path& note)
{
    const std::lock_guard<std::mutex> busy(busy_);
    const bool replacing = files.empty() && std::filesystem::is_regular_file(dest);
    if (!replacing && std::filesystem::exists(dest)) {
        throw LocalError(LocalFailure::eFileUnwritable, "a download is saved where nothing is yet");
    }
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        requireUnlisted(ticket.infoHash, fileId);
    }
    dropHeld(fileId);
    if (!note.empty()) {
        noteStoredMediaHave(*vault_, note, 0);
        noteStreamedAt(*vault_, note, dest);
    }
    auto entry = std::make_shared<Entry>();
    entry->kind = kKindFetch;
    entry->fileId = fileId;
    entry->peer = peer;
    entry->ticket = ticket;
    entry->name = name;
    entry->sha256 = sha256;
    entry->size = size;
    entry->path = dest;
    entry->files = files;
    entry->mine = mine;
    entry->note = note;
    entry->cipher = cipherOf(ticket.key);
    list(entry);
    std::error_code failed;
    // i2pd takes a file already at the destination for the whole download.
    if (replacing && !std::filesystem::remove(dest, failed)) {
        dropHeld(fileId);
        throw LocalError(LocalFailure::eFileUnwritable, "the file being replaced cannot be removed");
    }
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
    std::copy_if(parsed.peers.begin(), parsed.peers.end(), std::back_inserter(entry->ticket.peers), isPlainB32);
    streamIfPlayable(*entry);
    list(entry);
    open(*entry);
    save();
}

void TorrentShelf::addTorrentFile(const std::string& id, const Bytes& torrentFile,
    const std::filesystem::path& folder)
{
    const bazarish::i2p::TorrentMeta meta = bazarish::i2p::readTorrentFile(torrentFile);
    if (std::filesystem::exists(folder / pathFromUtf8(meta.name))) {
        throw LocalError(LocalFailure::eFileUnwritable, "a download is saved where nothing is yet");
    }
    const std::lock_guard<std::mutex> busy(busy_);
    auto entry = std::make_shared<Entry>();
    entry->kind = kKindFetch;
    entry->fileId = id;
    entry->ticket.infoHash = bazarish::i2p::torrentHashText(meta.infoHash);
    entry->name = meta.name;
    entry->size = meta.length;
    entry->folder = folder;
    entry->torrentFile = torrentFile;
    streamIfPlayable(*entry);
    list(entry);
    open(*entry);
    save();
}

void TorrentShelf::streamIfPlayable(Entry& entry) const
{
    if (playableKind(entry.name) != Playable::eNone) {
        entry.note = vault_->fileFor(entry.fileId);
    }
}

void TorrentShelf::requireUnlisted(const std::string& infoHash, const std::string& except) const
{
    if (!infoHash.empty() && std::any_of(entries_.begin(), entries_.end(), [&](const auto& listed) {
            return listed.first != except && listed.second->ticket.infoHash == infoHash;
        })) {
        throw LocalError(LocalFailure::eTorrentListed, "this torrent is already in Downloads");
    }
}

void TorrentShelf::list(std::shared_ptr<Entry> entry)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    requireUnlisted(entry->ticket.infoHash, {});
    entry->addedAtMs = nowMillis();
    entry->endless = entry->listedOnly();
    entries_[entry->fileId] = std::move(entry);
}

std::optional<SharedFile> TorrentShelf::pass(const std::string& id)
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
    std::vector<FolderFile> files = entry->files.empty() && entry->cipher == nullptr && entry->state.folder
        ? filesUnder(entry->state.root, entry->state.files)
        : entry->files;
    requireFitsMessage(files);
    if (entry->host == nullptr) {
        if (switchedOff_ || !router_.running()) {
            return std::nullopt;
        }
        entry->stopped = false;
        entry->paused = false;
        open(*entry);
    }
    if (!entry->listedOnly()) {
        entry->seedUntilMs = std::max(entry->seedUntilMs, nowMillis() + kSeedForMs);
    }
    save();
    reportSeeding(*entry);
    SharedFile shared;
    shared.ticket = entry->ticket;
    shared.ticket.peers = {entry->host->host()};
    shared.name = entry->name.empty() ? entry->state.name : entry->name;
    shared.sha256 = entry->sha256;
    shared.size = size;
    shared.files = std::move(files);
    shared.torrentFile = entry->torrentFile;
    return shared;
}

void TorrentShelf::seedAgain(const std::string& fileId)
{
    const std::lock_guard<std::mutex> busy(busy_);
    std::shared_ptr<Entry> entry;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = entries_.find(fileId);
        if (found == entries_.end()) {
            return;
        }
        entry = found->second;
    }
    reseed(*entry, nowMillis());
}

void TorrentShelf::seedAsked(const std::string& infoHash, const std::string& asker)
{
    const std::lock_guard<std::mutex> busy(busy_);
    std::shared_ptr<Entry> entry;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = std::find_if(entries_.begin(), entries_.end(), [&](const auto& listed) {
            return listed.second->ticket.infoHash == infoHash && listed.second->peer == asker;
        });
        if (found == entries_.end()) {
            bazarish::log::info("torrents: asked to seed a torrent this device does not hold");
            return;
        }
        entry = found->second;
    }
    if (entry->paused) {
        bazarish::log::info("torrents: a peer asked to seed {}, which the user paused", entry->fileId);
        return;
    }
    reseed(*entry, nowMillis());
}

void TorrentShelf::reseed(Entry& entry, const std::int64_t nowMs)
{
    if (!entry.seedsData()) {
        bazarish::log::info("torrents: not seeding {} again: this device only fetches it", entry.fileId);
        return;
    }
    if (entry.work != nullptr) {
        bazarish::log::info("torrents: not seeding {} again yet: it is still being prepared", entry.fileId);
        return;
    }
    if (const DataLoss loss = entry.lossNow(); loss != DataLoss::eNone) {
        bazarish::log::info("torrents: not seeding {} again: its data is {}", entry.fileId,
            loss == DataLoss::eMissing ? "gone" : "changed");
        entry.lost = loss;
        if (!entry.stopped) {
            halt(entry, {});
        }
        save();
        reportSeeding(entry);
        return;
    }
    entry.lost = DataLoss::eNone;
    entry.seedUntilMs = std::max(entry.seedUntilMs, nowMs + kSeedForMs);
    entry.stopped = false;
    entry.paused = false;
    entry.error.clear();
    save();
    reportSeeding(entry);
}

void TorrentShelf::tellSeeding()
{
    const std::lock_guard<std::mutex> busy(busy_);
    for (const std::shared_ptr<Entry>& entry : listed()) {
        reportSeeding(*entry);
    }
}

void TorrentShelf::relocate(const std::string& fileId, const std::filesystem::path& path)
{
    const std::lock_guard<std::mutex> busy(busy_);
    std::shared_ptr<Entry> entry;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = entries_.find(fileId);
        if (found == entries_.end()) {
            throw LocalError(LocalFailure::eFileGone, "this download is no longer listed");
        }
        entry = found->second;
    }
    if (!entry->checkable()) {
        throw LocalError(LocalFailure::eFileGone, "only a shared or fetched file is given a new place");
    }
    const bool folder = !entry->files.empty();
    if (folder ? !std::filesystem::is_directory(path) : !std::filesystem::is_regular_file(path)) {
        throw LocalError(LocalFailure::eFileUnreadable, "a file takes a file's place and a folder a folder's");
    }
    check(*entry, path, true);
}

void TorrentShelf::verify(const std::string& fileId)
{
    const std::lock_guard<std::mutex> busy(busy_);
    std::shared_ptr<Entry> entry;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = entries_.find(fileId);
        if (found == entries_.end()) {
            throw LocalError(LocalFailure::eFileGone, "this download is no longer listed");
        }
        entry = found->second;
    }
    if (!entry->checkable() || entry->lost == DataLoss::eMissing) {
        throw LocalError(LocalFailure::eFileGone, "only a shared or fetched file is checked");
    }
    check(*entry, entry->path, !entry->stopped);
}

void TorrentShelf::check(Entry& entry, const std::filesystem::path& path, const bool resume)
{
    halt(entry, {});
    entry.work = std::make_shared<Work>();
    entry.work->relocated = path;
    entry.work->resume = resume;
    if (entry.stored) {
        entry.worker = std::jthread([work = entry.work, vault = vault_, file = path, key = entry.ticket.key,
                                        size = entry.size, sha256 = entry.sha256](const std::stop_token& stop) {
            runWork(work,
                [&](const std::stop_token& asked) {
                    work->matched
                        = storedMediaMatches(*vault, file, key, size, sha256, asked);
                },
                stop);
        });
        return;
    }
    if (entry.tree != nullptr) {
        entry.worker = std::jthread([work = entry.work, tree = entry.tree, path, files = entry.files,
                                        size = entry.size, sha256 = entry.sha256](const std::stop_token& stop) {
            runWork(work,
                [&](const std::stop_token& asked) {
                    work->matched = treeMatches(*treeReader(tree, path, files), size, sha256, asked);
                },
                stop);
        });
        return;
    }
    entry.worker = std::jthread([work = entry.work, files = entry.dataFilesAt(path), sha256 = entry.sha256](
                                    const std::stop_token& stop) {
        runWork(work, [&](const std::stop_token& asked) { work->matched = contentMatches(files, sha256, asked); },
            stop);
    });
}

void TorrentShelf::seedForever(const std::string& fileId, const bool on)
{
    const std::lock_guard<std::mutex> busy(busy_);
    const std::shared_ptr<Entry> entry = find(fileId);
    if (entry == nullptr || !entry->seedsData() || entry->endless == on) {
        return;
    }
    entry->endless = on;
    if (!on) {
        entry->seedUntilMs = nowMillis() + kSeedForMs;
    }
    save();
}

void TorrentShelf::setSwitchedOff(const bool off)
{
    const std::lock_guard<std::mutex> busy(busy_);
    switchedOff_ = off;
    if (!off) {
        return;
    }
    for (const std::shared_ptr<Entry>& entry : listed()) {
        if (entry->host != nullptr) {
            if (!entry->seedsData() && !entry->state.have.empty()) {
                entry->have = entry->state.have;
            }
            entry->host->stop();
            entry->host = nullptr;
        }
        entry->state.phase = bazarish::i2p::TorrentPhase::eStopped;
    }
    save();
}

void TorrentShelf::pause(const std::string& fileId)
{
    const std::lock_guard<std::mutex> busy(busy_);
    const std::shared_ptr<Entry> entry = find(fileId);
    if (entry == nullptr || entry->stopped || entry->work != nullptr) {
        return;
    }
    halt(*entry, {});
    entry->paused = true;
    save();
    if (entry->seedsData()) {
        reportSeeding(*entry);
    } else if (!entry->listedOnly()) {
        report(*entry, TransferEvent{entry->fileId, entry->peer, TransferState::eRequested, 0, entry->size, {},
                           TransferStage::ePaused});
    }
}

void TorrentShelf::resume(const std::string& fileId)
{
    const std::lock_guard<std::mutex> busy(busy_);
    const std::shared_ptr<Entry> entry = find(fileId);
    if (entry == nullptr || !entry->stopped || !entry->error.empty() || entry->work != nullptr) {
        return;
    }
    if (entry->seedsData()) {
        reseed(*entry, nowMillis());
        return;
    }
    wake(*entry);
}

void TorrentShelf::wake(Entry& entry)
{
    entry.stopped = false;
    entry.paused = false;
    save();
    report(entry, TransferEvent{entry.fileId, entry.peer, TransferState::eRequested, 0, entry.size, {},
                      TransferStage::eConnecting});
}

bool TorrentShelf::searchedInVain(Entry& entry, const bool stalled) const
{
    if (!stalled || entry.listedOnly()) {
        entry.aloneSince.reset();
        return false;
    }
    const auto now = std::chrono::steady_clock::now();
    if (!entry.aloneSince.has_value()) {
        entry.aloneSince = now;
    }
    return now - *entry.aloneSince >= peerSearch_;
}

std::shared_ptr<TorrentShelf::Entry> TorrentShelf::find(const std::string& fileId)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto found = entries_.find(fileId);
    return found == entries_.end() ? nullptr : found->second;
}

bool TorrentShelf::listed(const std::string& fileId)
{
    return find(fileId) != nullptr;
}

Bytes TorrentShelf::torrentFile(const std::string& fileId)
{
    const std::lock_guard<std::mutex> busy(busy_);
    const std::shared_ptr<Entry> entry = find(fileId);
    if (entry == nullptr || entry->torrentFile.empty()) {
        throw LocalError(LocalFailure::eFileGone, "this download has no torrent file yet");
    }
    return entry->torrentFile;
}

std::vector<FolderFile> TorrentShelf::files(const std::string& fileId)
{
    const std::lock_guard<std::mutex> busy(busy_);
    const std::shared_ptr<Entry> entry = find(fileId);
    if (entry == nullptr) {
        return {};
    }
    if (!entry->files.empty()) {
        return entry->files;
    }
    if (entry->state.folder && entry->cipher == nullptr) {
        return filesUnder(entry->state.root, entry->state.files);
    }
    const std::string name = entry->name.empty() ? entry->state.name : entry->name;
    return {FolderFile{name, entry->size > 0 ? entry->size : entry->state.length}};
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
        item.path = entry->path.empty() ? entry->state.root : entry->path;
        item.folder = !entry->files.empty() || (entry->cipher == nullptr && entry->state.folder);
        item.encrypted = entry->encrypted();
        item.own = entry->kind == kKindShare;
        item.checking = entry->work != nullptr && entry->work->relocated.has_value();
        // A share or a whole fetch reads as downloading until the engine finds its files there.
        item.preparing = !item.checking
            && ((entry->work != nullptr && entry->host == nullptr)
                || (entry->seedsData() && !entry->stopped
                    && entry->state.phase != bazarish::i2p::TorrentPhase::eSeeding
                    && entry->state.phase != bazarish::i2p::TorrentPhase::eFailed));
        item.stored = entry->stored;
        item.key = toHex(entry->ticket.key.bytes());
        item.onDisk
            = !entry->stored && entry->lost != DataLoss::eMissing && (entry->tree != nullptr || entry->anyData());
        item.stopped = entry->stopped;
        item.fetched = entry->done;
        item.verifiable = entry->checkable() && entry->lost != DataLoss::eMissing;
        item.matchedAtMs = entry->matchedAtMs;
        item.lost = entry->stopped ? entry->lost : DataLoss::eNone;
        item.size = entry->size > 0 ? entry->size : entry->state.length;
        item.seedUntilMs = entry->endless ? 0 : entry->seedUntilMs;
        item.endless = entry->endless;
        item.addedAtMs = entry->addedAtMs;
        item.state = entry->state;
        if (!entry->ticket.infoHash.empty()) {
            bazarish::i2p::TorrentMagnet magnet;
            magnet.infoHash = bazarish::i2p::torrentHashFromText(entry->ticket.infoHash);
            magnet.name = entry->state.name.empty() ? item.name : entry->state.name;
            magnet.trackers.assign(bazarish::kTrackers.begin(), bazarish::kTrackers.end());
            magnet.trackers.insert(magnet.trackers.end(), entry->trackers.begin(), entry->trackers.end());
            if (entry->host != nullptr && !entry->host->host().empty()) {
                magnet.peers.push_back(entry->host->host());
            }
            item.magnet = bazarish::i2p::torrentMagnet(magnet);
        }
        if (entry->stopped) {
            item.state.phase = entry->error.empty() ? bazarish::i2p::TorrentPhase::eStopped
                                                    : bazarish::i2p::TorrentPhase::eFailed;
            item.state.error = entry->error;
            item.refused = entry->error == kDigestMismatch || entry->error == kLengthMismatch;
            item.state.downloadRate = 0;
            item.state.uploadRate = 0;
            item.state.connections = 0;
            item.state.peers.clear();
        }
        items.push_back(std::move(item));
    }
    return items;
}

std::optional<std::string> TorrentShelf::drop(const std::string& fileId, const bool withData)
{
    const std::lock_guard<std::mutex> busy(busy_);
    const std::shared_ptr<Entry> entry = find(fileId);
    std::optional<std::string> chat = dropHeld(fileId);
    if (entry != nullptr && withData && entry->kind == kKindFetch && !entry->stored) {
        removeFetched(*entry, true);
    }
    return chat;
}

void TorrentShelf::release(const std::string& fileId)
{
    const std::lock_guard<std::mutex> busy(busy_);
    static_cast<void>(dropHeld(fileId, true));
}

std::optional<std::string> TorrentShelf::dropHeld(const std::string& fileId, const bool keepStored)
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
        removeFetched(*entry, false);
    }
    if (!entry->note.empty()) {
        removeStoredMedia(entry->note);
    }
    if (entry->stored && entry->listedOnly() && !keepStored) {
        removeStoredMedia(entry->path);
    }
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
    if (switchedOff_) {
        return;
    }
    const std::string label = entry.kind == kKindShare ? "Shared file" : "Fetched file";
    bazarish::i2p::TorrentHostConfig config;
    if (entry.peersOnly) {
        config.label = label;
    } else {
        config = bazarish::i2p::publicTorrentShape(label);
    }
    config.accountLabel = accountLabel_;
    config.trackers.insert(config.trackers.end(), entry.trackers.begin(), entry.trackers.end());
    std::shared_ptr<bazarish::i2p::TorrentHost> host;
    if (entry.keys.has_value()) {
        host = router_.openTorrents(config, *entry.keys);
    } else {
        bazarish::i2p::OpenedTorrents opened = openFreshTorrents(router_, config);
        entry.keys = std::move(opened.keys);
        host = std::move(opened.host);
    }
    entry.state.phase = entry.torrentFile.empty() ? bazarish::i2p::TorrentPhase::eFetchingInfo
                                                  : bazarish::i2p::TorrentPhase::eChecking;
    bazarish::i2p::TorrentAdd add;
    add.torrentFile = entry.torrentFile;
    add.infoHash = bazarish::i2p::torrentHashFromText(entry.ticket.infoHash);
    add.name = entry.name;
    add.dataPath = entry.path;
    add.dataDir = entry.folder;
    if (entry.tree != nullptr) {
        add.dataPath.clear();
        add.store = treeStore(treeReader(entry.tree, entry.path, entry.files), entry.cipher);
        add.whole = true;
    } else if (entry.cipher != nullptr) {
        if (entry.files.empty()) {
            add.dataPath = entry.path.parent_path();
            add.layout.emplace_back(entry.path.filename(), entry.size);
        }
        for (const FolderFile& file : entry.files) {
            add.layout.emplace_back(pathFromUtf8(file.path), file.size);
        }
        add.cipher = [cipher = entry.cipher](const std::uint64_t offset, const ByteBuffer data) {
            cipher->apply(offset, data);
        };
    }
    if (entry.stored) {
        add.dataPath.clear();
        add.store = vaultStore(vault_, entry.path);
        add.whole = entry.seedsData();
    }
    add.have = entry.seedsData() ? Bytes() : entry.have;
    add.sequential = (entry.stored || !entry.note.empty()) && entry.kind == kKindFetch;
    entry.dialedAtMs = 0;
    try {
        host->add(add);
    } catch (...) {
        host->stop();
        throw;
    }
    entry.host = host;
    if (entry.kind == kKindShare) {
        entry.ticket.peers = {entry.host->host()};
    }
}

void TorrentShelf::removeFetched(const Entry& entry, const bool whole)
{
    if (entry.stored) {
        clearStoredMedia(entry.path);
        return;
    }
    std::vector<std::filesystem::path> files;
    for (const bazarish::i2p::TorrentDataFile& file : entry.state.files) {
        files.push_back(file.path);
    }
    if (files.empty() && entry.files.empty() && !entry.path.empty()) {
        files.push_back(entry.path);
    }
    for (const FolderFile& file : entry.files) {
        files.push_back(folderFilePath(entry.path, file));
    }
    for (const std::filesystem::path& file : files) {
        if (whole) {
            removeLogged(file);
        }
        removeLogged(partOf(file));
    }
    if (!entry.files.empty() || entry.state.folder) {
        removeEmptyFolders(entry.path.empty() ? entry.state.root : entry.path);
    }
}

void TorrentShelf::halt(Entry& entry, const std::string& error)
{
    if (!entry.seedsData() && !entry.state.have.empty()) {
        entry.have = entry.state.have;
    }
    entry.worker = {};
    entry.work = nullptr;
    if (entry.host != nullptr) {
        entry.host->stop();
        entry.host = nullptr;
    }
    entry.stopped = true;
    entry.error = error;
    entry.aloneSince.reset();
}

void TorrentShelf::run(const std::stop_token& stop)
{
    std::mutex sleep;
    std::condition_variable_any woken;
    const StopWake wake(stop, sleep, woken);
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

void TorrentShelf::watchData(const std::stop_token& stop)
{
    lowerThreadPriority();
    std::mutex sleep;
    std::condition_variable_any woken;
    const StopWake wake(stop, sleep, woken);
    while (!stop.stop_requested()) {
        {
            std::unique_lock<std::mutex> lock(sleep);
            woken.wait_for(lock, stop, kDataCheckEvery, [] { return false; });
        }
        if (stop.stop_requested()) {
            return;
        }
        try {
            checkData(stop);
        } catch (const std::exception& error) {
            bazarish::log::warn("torrents: the data check failed: {}", error.what());
        }
    }
}

void TorrentShelf::checkData(const std::stop_token& stop)
{
    std::vector<std::pair<std::shared_ptr<Entry>, DataProbe>> probes;
    {
        const std::lock_guard<std::mutex> busy(busy_);
        for (const std::shared_ptr<Entry>& entry : listed()) {
            if (entry->seedsData() && !entry->stopped && entry->work == nullptr) {
                probes.emplace_back(entry, entry->probe());
            }
        }
    }
    for (const auto& [entry, probe] : probes) {
        if (stop.stop_requested()) {
            return;
        }
        const DataLoss loss = probe.lossNow();
        const std::int64_t newest = loss == DataLoss::eNone && probe.stamp == 0 ? probe.newestWrite() : 0;
        const std::lock_guard<std::mutex> busy(busy_);
        if (find(entry->fileId) != entry || !entry->seedsData() || entry->stopped || entry->work != nullptr
            || entry->path != probe.path || entry->stamp != probe.stamp) {
            continue;
        }
        if (loss != DataLoss::eNone) {
            stopLost(*entry, loss);
            save();
        } else if (probe.stamp == 0) {
            entry->stamp = newest;
        }
    }
}

void TorrentShelf::stopLost(Entry& entry, const DataLoss loss)
{
    bazarish::log::info("torrents: {} is no longer seeded: its data is {}", entry.fileId,
        loss == DataLoss::eMissing ? "gone" : "changed");
    entry.lost = loss;
    halt(entry, {});
    reportSeeding(entry);
}

std::vector<std::shared_ptr<TorrentShelf::Entry>> TorrentShelf::listed()
{
    const std::lock_guard<std::mutex> lock(mutex_);
    std::vector<std::shared_ptr<Entry>> entries;
    for (const auto& [id, entry] : entries_) {
        entries.push_back(entry);
    }
    return entries;
}

void TorrentShelf::poll(const std::int64_t nowMs)
{
    const std::lock_guard<std::mutex> busy(busy_);
    bool changed = false;
    for (const std::shared_ptr<Entry>& entry : listed()) {
        try {
            changed = settle(entry, nowMs) || changed;
        } catch (const std::exception& error) {
            bazarish::log::warn("torrents: {} failed: {}", entry->fileId, error.what());
            fail(*entry, error);
            changed = true;
        }
    }
    if (changed) {
        save();
    }
}

bool TorrentShelf::settle(const std::shared_ptr<Entry>& entry, const std::int64_t nowMs)
{
    if (switchedOff_) {
        return false;
    }
    const bool working = entry->work != nullptr;
    if (working && !entry->work->done.load(std::memory_order_acquire)) {
        return false;
    }
    if (working) {
        const std::shared_ptr<Work> work = std::move(entry->work);
        entry->worker = {};
        if (work->relocated.has_value()) {
            if (work->error.empty() && work->matched) {
                entry->path = *work->relocated;
                entry->lost = DataLoss::eNone;
                entry->stamp = entry->newestWrite();
                entry->matchedAtMs = nowMs;
                if (work->resume) {
                    entry->stopped = false;
                    entry->paused = false;
                    entry->error.clear();
                    if (entry->seedsData()) {
                        entry->seedUntilMs = std::max(entry->seedUntilMs, nowMs + kSeedForMs);
                    }
                    open(*entry);
                }
            } else {
                entry->lost = DataLoss::eChanged;
            }
            reportSeeding(*entry);
            return true;
        }
        if (!work->error.empty()) {
            if (work->cause.local != LocalFailure::eStopped) {
                report(*entry, TransferEvent{entry->fileId, entry->peer, TransferState::eFailed, 0,
                                   entry->size, work->error, TransferStage::eNone, work->cause});
            }
            if (entry->kind == kKindShare) {
                onShared_(entry->fileId, std::nullopt);
                if (!entry->listedOnly()) {
                    dropHeld(entry->fileId);
                    return false;
                }
            }
            halt(*entry, work->error);
            return true;
        }
        if (entry->kind == kKindShare) {
            entry->sha256 = work->media ? work->media->sha256 : work->built->sha256;
            if (work->media) {
                entry->size = work->media->size;
                noteStoredMediaHave(*vault_, entry->path, entry->size);
            }
            entry->torrentFile = work->built->content;
            entry->ticket.infoHash = bazarish::i2p::torrentHashText(work->built->infoHash);
            entry->seedUntilMs = nowMs + kSeedForMs;
            entry->stamp = entry->newestWrite();
            open(*entry);
            onShared_(entry->fileId,
                SharedFile{entry->ticket, entry->name, entry->sha256, entry->size, entry->files, entry->torrentFile});
            entry->told = true;
            report(*entry, TransferEvent{entry->fileId, entry->peer, TransferState::eDone, entry->size,
                               entry->size, {}, TransferStage::eNone});
            reportSeeding(*entry);
            return true;
        }
        if (!work->matched) {
            halt(*entry, kDigestMismatch);
            removeFetched(*entry, true);
            report(*entry, TransferEvent{entry->fileId, entry->peer, TransferState::eFailed, 0,
                               entry->size, kDigestMismatch, TransferStage::eNone,
                               linkCause(LinkFailure::eServerMalformed)});
            return true;
        }
        if (entry->stored) {
            noteStoredMediaHave(*vault_, entry->path, entry->size);
        }
        finishFetch(*entry, nowMs);
        return true;
    }
    if (entry->stopped) {
        return false;
    }
    if (entry->seedsData() && !entry->endless && nowMs > entry->seedUntilMs) {
        halt(*entry, {});
        reportSeeding(*entry);
        return true;
    }
    if (entry->host == nullptr) {
        if (!router_.running()) {
            return false;
        }
        if (const DataLoss loss = entry->seedsData() ? entry->lossNow() : DataLoss::eNone; loss != DataLoss::eNone) {
            stopLost(*entry, loss);
            return true;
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
                           state.error, TransferStage::eNone,
                           state.untold ? linkCause(LinkFailure::eGatewayUnreachable)
                                        : localCause(LocalFailure::eFileUnwritable)});
        halt(*entry, state.error);
        reportSeeding(*entry);
        return true;
    }
    if (!entry->seedsData() && entry->size > 0 && state.length > 0
        && state.length != (entry->encrypted() ? paddedTorrentLength(entry->size) : entry->size)) {
        halt(*entry, kLengthMismatch);
        removeFetched(*entry, true);
        report(*entry, TransferEvent{entry->fileId, entry->peer, TransferState::eFailed, 0, entry->size,
                           kLengthMismatch, TransferStage::eNone, linkCause(LinkFailure::eServerMalformed)});
        return true;
    }
    if (!entry->seedsData() && !state.have.empty() && state.have != entry->have
        && nowMs - entry->haveSavedAtMs >= kResumeSaveEveryMs) {
        entry->have = state.have;
        entry->haveSavedAtMs = nowMs;
        save();
    }
    if (entry->torrentFile.empty() && state.length > 0) {
        entry->torrentFile = entry->host->torrentFile(state.infoHash);
        save();
        // i2pd drops the peer that gave the info and waits for a new connection to learn its pieces.
        entry->dialedAtMs = 0;
    }
    // Moved a whole term at a time, so it is saved seldom and survives a restart.
    if (state.uploadRate > 0 && entry->seedsData() && entry->seedUntilMs < nowMs + kSeedPastUploadMs) {
        entry->seedUntilMs = nowMs + kSeedForMs;
        save();
    }
    if (entry->seedsData()) {
        if (entry->toldPeers != leechersOf(state) || entry->toldRate != state.uploadRate) {
            entry->toldPeers = leechersOf(state);
            entry->toldRate = state.uploadRate;
            reportSeeding(*entry);
        }
        return false;
    }
    const std::uint64_t gotNow = state.length - state.left;
    if (entry->movedAtMs == 0 || gotNow > entry->gotBytes) {
        entry->gotBytes = gotNow;
        entry->movedAtMs = nowMs;
    }
    const bool stalled = state.connections == 0 || nowMs - entry->movedAtMs >= kStalledMs;
    if (searchedInVain(*entry, stalled && (state.length == 0 || state.left > 0))) {
        bazarish::log::info("torrents: {} found no peer and stopped", entry->fileId);
        halt(*entry, {});
        report(*entry, TransferEvent{entry->fileId, entry->peer, TransferState::eFailed, 0, entry->size,
                           "no peer was found", TransferStage::eNone, localCause(LocalFailure::eNoPeers)});
        return true;
    }
    // A lookup from a destination without tunnels fails at once and silently.
    if (stalled && entry->host->ready() && nowMs - entry->dialedAtMs >= kRedialMs) {
        const bazarish::i2p::TorrentHash infoHash = bazarish::i2p::torrentHashFromText(entry->ticket.infoHash);
        if (!entry->ticket.peers.empty()) {
            entry->host->connect(infoHash, entry->ticket.peers);
        }
        entry->dialedAtMs = nowMs;
    }
    if (stalled && !entry->listedOnly() && nowMs - entry->askedAtMs >= kAskSeedEveryMs) {
        askSeed_(entry->peer, entry->ticket.infoHash);
        entry->askedAtMs = nowMs;
    }
    if (!entry->encrypted() && entry->size == 0 && state.length > 0) {
        entry->size = state.length;
    }
    if (!entry->note.empty() && state.prefix != entry->toldHave) {
        if (entry->path.empty() && !state.folder && !state.files.empty()) {
            noteStreamedAt(*vault_, entry->note, state.files.front().path);
        }
        entry->toldHave = state.prefix;
        noteStoredMediaHave(*vault_, entry->note, std::min<std::uint64_t>(state.prefix, entry->size));
    }
    if (entry->stored && state.prefix != entry->toldHave) {
        entry->toldHave = state.prefix;
        noteStoredMediaHave(*vault_, entry->path, std::min<std::uint64_t>(state.prefix, entry->size));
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
        finishFetch(*entry, nowMs);
        return true;
    }
    entry->work = std::make_shared<Work>();
    if (entry->stored) {
        entry->worker = std::jthread([work = entry->work, vault = vault_, file = entry->path, key = entry->ticket.key,
                                         size = entry->size, sha256 = entry->sha256](const std::stop_token& stop) {
            runWork(work,
                [&](const std::stop_token& asked) {
                    work->matched
                        = storedMediaMatches(*vault, file, key, size, sha256, asked);
                },
                stop);
        });
    } else {
        entry->worker = std::jthread([work = entry->work, files = state.files, sha256 = entry->sha256](
                                         const std::stop_token& stop) {
            runWork(work,
                [&](const std::stop_token& asked) { work->matched = contentMatches(files, sha256, asked); }, stop);
        });
    }
    report(*entry, TransferEvent{entry->fileId, entry->peer, TransferState::eRunning, entry->size,
                       entry->size, {}, TransferStage::eReceiving});
    return false;
}

void TorrentShelf::fail(Entry& entry, const std::exception& error)
{
    report(entry, TransferEvent{entry.fileId, entry.peer, TransferState::eFailed, 0, entry.size, error.what(),
                      TransferStage::eNone, causeOf(error)});
    if (entry.kind == kKindShare && !entry.told) {
        onShared_(entry.fileId, std::nullopt);
        if (!entry.listedOnly()) {
            dropHeld(entry.fileId);
            return;
        }
    }
    halt(entry, error.what());
    reportSeeding(entry);
}

void TorrentShelf::finishFetch(Entry& entry, const std::int64_t nowMs)
{
    if (!entry.note.empty()) {
        removeStoredMedia(entry.note);
        entry.note.clear();
    }
    report(entry, TransferEvent{entry.fileId, entry.peer, TransferState::eDone, entry.size, entry.size, {},
                      TransferStage::eNone, {}, entry.stored ? std::filesystem::path() : entry.path});
    entry.done = true;
    entry.have.clear();
    entry.stamp = entry.newestWrite();
    entry.seedUntilMs = nowMs + (entry.mine ? kSeedForMs : kAfterFetchSeedMs);
    reportSeeding(entry);
}

void TorrentShelf::report(const Entry& entry, TransferEvent event) const
{
    if (!entry.listedOnly()) {
        event.fetching = entry.kind == kKindFetch && !entry.done;
        onEvent_(event);
    }
}

void TorrentShelf::reportSeeding(const Entry& entry) const
{
    if (!entry.seedsData() || entry.work != nullptr) {
        return;
    }
    const DataLoss loss = !entry.stopped || entry.lost != DataLoss::eNone ? entry.lost : entry.lossNow();
    const TransferStage stage = !entry.stopped     ? TransferStage::eSeeding
        : loss == DataLoss::eMissing               ? TransferStage::eFileMissing
        : loss == DataLoss::eChanged               ? TransferStage::eFileChanged
                                                   : TransferStage::eNotSeeded;
    TransferEvent event{entry.fileId, entry.peer, TransferState::eRequested, 0, entry.size, {}, stage};
    event.peers = entry.stopped ? 0 : leechersOf(entry.state);
    event.rate = entry.stopped ? 0 : entry.state.uploadRate;
    report(entry, event);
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
                {"files", folderFilesToJson(entry->files)},
                {"folder", utf8OfPath(entry->folder)},
                {"trackers", entry->trackers},
                {"peersOnly", entry->peersOnly},
                {"torrent", toBase64(entry->torrentFile)},
                {"done", entry->done},
                {"mine", entry->mine},
                {"stamp", entry->stamp},
                {"lost", static_cast<int>(entry->lost)},
                {"stopped", entry->stopped},
                {"paused", entry->paused},
                {"error", entry->error},
                {"seedUntil", entry->seedUntilMs},
                {"forever", entry->endless},
                {"addedAt", entry->addedAtMs},
                {"stored", entry->stored},
                {"tree", entry->tree != nullptr},
                {"note", utf8OfPath(entry->note)},
                {"have", toBase64(entry->have)},
            });
            if (entry->keys.has_value()) {
                stored.back()["keys"] = toBase64(entry->keys->blob());
            }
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
