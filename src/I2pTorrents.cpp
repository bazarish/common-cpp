// Bazarish project (c) 2026
#include "I2pTorrentsEmbedded.hpp"
#include "TorrentData.hpp"

#include "bazarish/Bytes.hpp"
#include "bazarish/I2pAddress.hpp"
#include "bazarish/Log.hpp"
#include "bazarish/PathText.hpp"

#include <utility>

#include <boost/asio.hpp>

#include "Base.h"
#include "Destination.h"
#include "HTTP.h"
#include "Identity.h"
#include "Torrents.h"
#include "TorrentsDHT.h"
#include "TorrentsTunnel.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <functional>
#include <future>
#include <set>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <unordered_set>

namespace i2pd = ::i2p;

namespace bazarish::i2p {

namespace {

constexpr std::string_view kB32Suffix = ".b32.i2p";
constexpr std::string_view kNoTorrentsDir;
// i2pd: a DHT file name starting with a zero byte is never saved.
constexpr std::array<char, 1> kUnsavedDht{'\0'};
// BEP 9: magnet:?xt=urn:btih:<hash>&dn=<name>&tr=<tracker>
constexpr std::string_view kMagnetPrefix = "magnet:?";
constexpr std::string_view kMagnetHash = "xt=urn:btih:";
constexpr std::string_view kMagnetName = "dn=";
constexpr std::string_view kMagnetTracker = "tr=";
constexpr std::string_view kMagnetPeer = "x.pe=";

// RFC 3986: every byte but the unreserved ones goes as %XX.
std::string percentEncoded(const std::string_view text)
{
    static constexpr std::string_view kHex = "0123456789ABCDEF";
    constexpr int kHighNibble = 4;
    constexpr unsigned kLowNibble = 0x0F;
    std::string out;
    for (const unsigned char c : text) {
        if (std::isalnum(c) || c == '-' || c == '.' || c == '_' || c == '~') {
            out += static_cast<char>(c);
        } else {
            out += '%';
            out += kHex[c >> kHighNibble];
            out += kHex[c & kLowNibble];
        }
    }
    return out;
}
// BEP 3: a metainfo file is a dictionary, its info under the key "info".
constexpr std::string_view kTorrentInfoHead = "d4:info";
constexpr std::uint8_t kBencodeEnd = 'e';

i2pd::torrents::Torrent::InfoHash toI2pd(const TorrentHash& hash)
{
    i2pd::torrents::Torrent::InfoHash out;
    std::copy(hash.begin(), hash.end(), out.begin());
    return out;
}

std::filesystem::path dataRootOf(const i2pd::torrents::Torrent& torrent, const std::string& name)
{
    if (!torrent.GetDataPath().empty()) {
        return torrent.GetDataPath();
    }
    return !torrent.GetDataDir().empty() ? torrent.GetDataDir() / std::filesystem::path(name) : torrent.GetFullPath();
}

void removeLogged(const std::filesystem::path& path)
{
    std::error_code failed;
    std::filesystem::remove(path, failed);
    if (failed) {
        bazarish::log::warn("torrents: {} was not removed: {}", utf8OfPath(path), failed.message());
    }
}

bool strictlyUnder(const std::filesystem::path& folder, const std::filesystem::path& root)
{
    const std::filesystem::path relative = folder.lexically_relative(root);
    return !relative.empty() && relative != "." && *relative.begin() != "..";
}

TorrentHash fromI2pd(const i2pd::torrents::Torrent::InfoHash& hash)
{
    TorrentHash out{};
    std::copy(hash.begin(), hash.end(), out.begin());
    return out;
}

std::unordered_set<i2pd::data::IdentHash> identsOf(const std::vector<std::string>& hosts)
{
    std::unordered_set<i2pd::data::IdentHash> idents;
    for (const std::string& host : hosts) {
        std::string_view name = host;
        if (!name.ends_with(kB32Suffix)) {
            throw std::invalid_argument("a torrent peer is a b32 address: " + host);
        }
        name.remove_suffix(kB32Suffix.size());
        i2pd::data::IdentHash ident;
        if (ident.FromBase32(name) != i2pd::data::IdentHash::len) {
            throw std::invalid_argument("a torrent peer is a b32 address: " + host);
        }
        idents.insert(ident);
    }
    return idents;
}

TorrentPhase phaseOf(const i2pd::torrents::Torrent& torrent)
{
    if (torrent.GetError() != i2pd::torrents::eTorrentErrorNoError) {
        return TorrentPhase::eFailed;
    }
    if (!torrent.IsValid()) {
        return TorrentPhase::eFetchingInfo;
    }
    switch (torrent.GetStatus()) {
    case i2pd::torrents::eTorrentStatusStopped:
        return TorrentPhase::eStopped;
    case i2pd::torrents::eTorrentStatusQueuedToVerifyLocalData:
    case i2pd::torrents::eTorrentStatusVerifyingLocalData:
        return TorrentPhase::eChecking;
    case i2pd::torrents::eTorrentStatusQueuedToDownload:
    case i2pd::torrents::eTorrentStatusDownloading:
        return TorrentPhase::eDownloading;
    case i2pd::torrents::eTorrentStatusQueuedToSeed:
    case i2pd::torrents::eTorrentStatusSeeding:
        return TorrentPhase::eSeeding;
    }
    return TorrentPhase::eFailed;
}

template <typename Result, typename Work>
Result onService(i2pd::torrents::TorrentsTunnel& tunnel, Work work)
{
    std::packaged_task<Result()> task(std::move(work));
    std::future<Result> result = task.get_future();
    boost::asio::post(tunnel.GetService(), [&task]() { task(); });
    return result.get();
}

class EmbeddedTorrentHost final : public TorrentHost {
public:
    EmbeddedTorrentHost(std::shared_ptr<i2pd::client::ClientDestination> dest,
        const TorrentHostConfig& config, std::shared_ptr<const void> lanes, const bool ownsDestination)
        : lanes_(std::move(lanes))
        , dest_(std::move(dest))
        , host_(dest_->GetIdentHash().ToBase32() + std::string(kB32Suffix))
        , ownsDestination_(ownsDestination)
    {
        if (ownsDestination_) {
            dest_->Start();
        }
        std::string trackers;
        for (const std::string& tracker : config.trackers) {
            trackers += trackers.empty() ? tracker : "," + tracker;
        }
        tunnel_ = std::make_shared<i2pd::torrents::TorrentsTunnel>(config.label, dest_, kNoTorrentsDir, trackers,
            config.dht, std::string_view(kUnsavedDht.data(), kUnsavedDht.size()), false);
        if (const std::unique_ptr<i2pd::torrents::TorrentsDHT>& dht = tunnel_->GetDHT();
            dht != nullptr && !config.dhtState.empty()) {
            dht->Import(std::vector<std::uint8_t>(config.dhtState.begin(), config.dhtState.end()));
        }
        tunnel_->Start();
    }

    ~EmbeddedTorrentHost() override
    {
        stop();
    }

    std::string host() const override
    {
        return host_;
    }

    bool ready() const override
    {
        return dest_ != nullptr && dest_->IsReady();
    }

    void add(const TorrentAdd& wanted) override
    {
        requireRunning();
        std::shared_ptr<i2pd::torrents::Torrent> torrent;
        if (wanted.torrentFile.empty()) {
            torrent = std::make_shared<i2pd::torrents::Torrent>(toI2pd(wanted.infoHash));
        } else {
            torrent = std::make_shared<i2pd::torrents::Torrent>(std::string_view(
                reinterpret_cast<const char*>(wanted.torrentFile.data()), wanted.torrentFile.size()));
            if (!torrent->IsValid()) {
                throw std::invalid_argument("not a torrent the engine can take");
            }
            if (fromI2pd(torrent->GetInfoHash()) != wanted.infoHash) {
                throw std::invalid_argument("the torrent is not the one asked for");
            }
        }
        if (wanted.torrentFile.empty() && !wanted.name.empty()) {
            torrent->SetName(wanted.name);
        }
        if (wanted.cipher) {
            torrent->SetCipher([cipher = wanted.cipher](const std::size_t offset, std::uint8_t* const data,
                                   const std::size_t size) { cipher(offset, ByteBuffer(data, size)); });
        }
        torrent->SetResume(std::vector<std::uint8_t>(wanted.have.begin(), wanted.have.end()));
        if (wanted.store != nullptr) {
            const std::shared_ptr<const TorrentStore> store = wanted.store;
            torrent->SetStorage(
                std::make_shared<const i2pd::torrents::TorrentStorage>(i2pd::torrents::TorrentStorage{
                    [store](const std::uint64_t offset, std::uint8_t* const data, const std::size_t size) {
                        return store->read(offset, ByteBuffer(data, size));
                    },
                    [store](const std::uint64_t offset, const std::uint8_t* const data, const std::size_t size) {
                        return store->write(offset, ByteView(data, size));
                    }}),
                wanted.whole);
        }
        torrent->SetDataPath(wanted.dataPath);
        torrent->SetFresh(wanted.torrentFile.empty());
        torrent->SetSequential(wanted.sequential);
        torrent->SetDataDir(wanted.dataDir);
        if (!wanted.layout.empty()) {
            std::vector<std::pair<std::filesystem::path, std::size_t>> layout;
            for (const auto& [path, length] : wanted.layout) {
                layout.emplace_back(path, static_cast<std::size_t>(length));
            }
            torrent->SetLayout(layout);
            if (torrent->GetError() != i2pd::torrents::eTorrentErrorNoError) {
                throw std::invalid_argument("the torrent is not one file to lay out");
            }
        }
        const auto [added, id] = tunnel_->AddTorrent(torrent);
        if (added == nullptr || id == 0) {
            throw std::runtime_error("the torrent engine refused the torrent");
        }
        if (!wanted.peers.empty()) {
            connect(wanted.infoHash, wanted.peers);
        }
    }

    void connect(const TorrentHash& infoHash, const std::vector<std::string>& peers) override
    {
        requireRunning();
        const std::shared_ptr<i2pd::torrents::TorrentsTunnel> tunnel = tunnel_;
        for (const i2pd::data::IdentHash& ident : identsOf(peers)) {
            // A cached lease set may name a peer's previous run: its tunnels are gone until it expires.
            boost::asio::post(tunnel->GetService(), [tunnel, ident, hash = toI2pd(infoHash)]() {
                // A refusal reaches the callback too, with no lease set.
                (void)tunnel->GetLocalDestination()->RequestDestination(ident,
                    [tunnel, ident, hash](const std::shared_ptr<i2pd::data::LeaseSet>& found) {
                        if (found == nullptr) {
                            return;
                        }
                        boost::asio::post(tunnel->GetService(), [tunnel, ident, hash]() {
                            const std::shared_ptr<i2pd::torrents::Torrent> torrent = tunnel->FindTorrent(hash);
                            if (torrent != nullptr) {
                                std::unordered_set<i2pd::data::IdentHash> peer{ident};
                                tunnel->ConnectToNewPeers(torrent, peer, i2pd::torrents::ePeerConnectionOriginTracker);
                            }
                        });
                    });
            });
        }
    }

    void findPeers(const TorrentHash& infoHash, const DhtNode& node) override
    {
        requireRunning();
        const i2pd::data::IdentHash ident = *identsOf({node.host}).begin();
        const std::shared_ptr<i2pd::torrents::TorrentsTunnel> tunnel = tunnel_;
        boost::asio::post(tunnel->GetService(), [tunnel, ident, port = node.port, hash = toI2pd(infoHash)]() {
            const std::unique_ptr<i2pd::torrents::TorrentsDHT>& dht = tunnel->GetDHT();
            const std::shared_ptr<i2pd::torrents::Torrent> torrent = tunnel->FindTorrent(hash);
            if (dht == nullptr || torrent == nullptr) {
                return;
            }
            // The node joins the table once it answers; until then the lookup finds no one to ask.
            dht->SendPingQuery(ident, port);
            dht->GetPeersAndAnnounce(torrent);
        });
    }

    std::optional<DhtNode> dhtNode() const override
    {
        requireRunning();
        return onService<std::optional<DhtNode>>(*tunnel_, [tunnel = tunnel_, host = host_]() -> std::optional<DhtNode> {
            const std::unique_ptr<i2pd::torrents::TorrentsDHT>& dht = tunnel->GetDHT();
            if (dht == nullptr) {
                return std::nullopt;
            }
            return DhtNode{host, dht->GetPort()};
        });
    }

    Bytes dhtState() const override
    {
        requireRunning();
        return onService<Bytes>(*tunnel_, [tunnel = tunnel_]() {
            const std::unique_ptr<i2pd::torrents::TorrentsDHT>& dht = tunnel->GetDHT();
            if (dht == nullptr) {
                return Bytes{};
            }
            const std::vector<std::uint8_t> state = dht->Export();
            return Bytes(state.begin(), state.end());
        });
    }

    void addDhtPeer(const TorrentHash& infoHash, const std::string& peer) override
    {
        requireRunning();
        const i2pd::data::IdentHash ident = *identsOf({peer}).begin();
        const std::shared_ptr<i2pd::torrents::TorrentsTunnel> tunnel = tunnel_;
        boost::asio::post(tunnel->GetService(), [tunnel, ident, hash = toI2pd(infoHash)]() {
            if (const std::unique_ptr<i2pd::torrents::TorrentsDHT>& dht = tunnel->GetDHT(); dht != nullptr) {
                dht->AddPeer(hash, ident);
            }
        });
    }

    void pingDhtNode(const DhtNode& node) override
    {
        requireRunning();
        const i2pd::data::IdentHash ident = *identsOf({node.host}).begin();
        const std::shared_ptr<i2pd::torrents::TorrentsTunnel> tunnel = tunnel_;
        boost::asio::post(tunnel->GetService(), [tunnel, ident, port = node.port]() {
            if (const std::unique_ptr<i2pd::torrents::TorrentsDHT>& dht = tunnel->GetDHT(); dht != nullptr) {
                dht->SendPingQuery(ident, port);
            }
        });
    }

    void announceAndFind(const TorrentHash& infoHash, std::function<void(std::vector<std::string>)> found) override
    {
        requireRunning();
        const std::shared_ptr<i2pd::torrents::TorrentsTunnel> tunnel = tunnel_;
        boost::asio::post(tunnel->GetService(), [tunnel, hash = toI2pd(infoHash), found = std::move(found)]() {
            const std::unique_ptr<i2pd::torrents::TorrentsDHT>& dht = tunnel->GetDHT();
            if (dht == nullptr) {
                return;
            }
            dht->GetPeersAndAnnounce(hash, [found](const std::unordered_set<i2pd::data::IdentHash>& peers) {
                std::vector<std::string> hosts;
                hosts.reserve(peers.size());
                for (const i2pd::data::IdentHash& peer : peers) {
                    hosts.push_back(peer.ToBase32() + std::string(kB32Suffix));
                }
                found(std::move(hosts));
            });
        });
    }

    std::vector<TorrentState> states() const override
    {
        requireRunning();
        return onService<std::vector<TorrentState>>(*tunnel_, [tunnel = tunnel_]() {
            std::vector<TorrentState> states;
            for (const std::shared_ptr<i2pd::torrents::Torrent>& torrent : tunnel->GetTorrents()) {
                TorrentState state;
                state.infoHash = fromI2pd(torrent->GetInfoHash());
                state.name = std::string(torrent->GetName());
                state.phase = phaseOf(*torrent);
                if (torrent->IsValid()) {
                    state.length = torrent->GetLength();
                    state.left = torrent->GetLeft();
                    const std::vector<std::uint8_t> have = torrent->CreateBitfield().first;
                    state.have.assign(have.begin(), have.end());
                }
                state.uploaded = torrent->GetUploaded();
                state.downloaded = torrent->GetDownloaded();
                state.prefix = torrent->GetCompletePrefix();
                state.downloadRate = torrent->GetDownloadRate();
                state.uploadRate = torrent->GetUploadRate();
                for (std::size_t tracker = 0; tracker < tunnel->GetNumTrackers(); ++tracker) {
                    state.swarmSeeders = std::max(state.swarmSeeders, torrent->GetNumSeeders(tracker));
                    state.swarmLeechers = std::max(state.swarmLeechers, torrent->GetNumLeechers(tracker));
                }
                for (const std::shared_ptr<i2pd::torrents::PeerConnection>& peer : torrent->GetConnections()) {
                    ++state.connections;
                    const boost::dynamic_bitset<>& pieces = peer->GetRemoteBitfield();
                    if (const std::optional<i2pd::data::IdentHash> ident = peer->GetRemoteIdentHash()) {
                        state.peers.push_back(TorrentPeer{ident->ToBase32() + std::string(kB32Suffix),
                            static_cast<std::uint32_t>(pieces.count()), static_cast<std::uint32_t>(pieces.size())});
                    }
                }
                if (torrent->IsPlaced()) {
                    for (const std::shared_ptr<i2pd::torrents::TorrentFile>& file : torrent->GetFiles()) {
                        if (!file->IsPadding()) {
                            state.files.push_back(TorrentDataFile{file->GetFullFilePath(), file->GetDataLength()});
                        }
                    }
                    state.folder = !torrent->IsSingleFile();
                    state.root = !state.folder && !state.files.empty() ? state.files.front().path
                                                                       : dataRootOf(*torrent, state.name);
                }
                state.error = std::string(torrent->GetErrorStr());
                states.push_back(std::move(state));
            }
            return states;
        });
    }

    Bytes torrentFile(const TorrentHash& infoHash) const override
    {
        requireRunning();
        return onService<Bytes>(*tunnel_, [tunnel = tunnel_, hash = toI2pd(infoHash)]() {
            const std::shared_ptr<i2pd::torrents::Torrent> torrent = tunnel->FindTorrent(hash);
            if (torrent == nullptr || !torrent->IsValid()) {
                return Bytes{};
            }
            const std::vector<std::uint8_t> info = torrent->GetInfo();
            Bytes file(kTorrentInfoHead.begin(), kTorrentInfoHead.end());
            file.insert(file.end(), info.begin(), info.end());
            file.push_back(kBencodeEnd);
            return file;
        });
    }

    void remove(const TorrentHash& infoHash, const bool deleteData) override
    {
        requireRunning();
        onService<void>(*tunnel_, [tunnel = tunnel_, hash = toI2pd(infoHash), deleteData]() {
            for (const int id : tunnel->GetTorrentIDs()) {
                const std::shared_ptr<i2pd::torrents::Torrent> torrent = tunnel->FindTorrentByID(id);
                if (torrent == nullptr || torrent->GetInfoHash() != hash) {
                    continue;
                }
                TorrentData data;
                if (torrent->IsPlaced()) {
                    for (const std::shared_ptr<i2pd::torrents::TorrentFile>& file : torrent->GetFiles()) {
                        if (!file->IsPadding()) {
                            data.files.push_back(file->GetFullFilePath());
                        }
                    }
                    data.root = dataRootOf(*torrent, std::string(torrent->GetName()));
                    data.ownRoot = !torrent->IsSingleFile() && torrent->GetDataPath().empty();
                }
                if (!tunnel->RemoveTorrent(id, false)) {
                    throw std::runtime_error("the torrent engine would not remove the torrent");
                }
                if (deleteData) {
                    boost::asio::post(tunnel->GetDiskIOService(), [data]() { removeTorrentData(data); });
                }
                return;
            }
        });
    }

    void stop() override
    {
        if (tunnel_ != nullptr) {
            tunnel_->Stop();
        }
        if (dest_ == nullptr) {
            return;
        }
        if (!ownsDestination_) {
            tunnel_.reset();
            dest_.reset();
            return;
        }
        // i2pd stops a destination on its own thread; the objects live until that work is done.
        const std::shared_ptr<i2pd::client::ClientDestination> closing = std::move(dest_);
        const std::shared_ptr<i2pd::torrents::TorrentsTunnel> tunnel = std::move(tunnel_);
        boost::asio::post(closing->GetService(), [closing, tunnel]() {
            const std::shared_ptr<i2pd::stream::StreamingDestination> streaming
                = closing->GetStreamingDestination();
            closing->Stop();
            boost::asio::post(closing->GetService(), [closing, streaming, tunnel]() {});
        });
    }

private:
    void requireRunning() const
    {
        if (tunnel_ == nullptr) {
            throw std::logic_error("the torrent host is stopped");
        }
    }

    const std::shared_ptr<const void> lanes_;
    std::shared_ptr<i2pd::client::ClientDestination> dest_;
    std::string host_;
    const bool ownsDestination_;
    std::shared_ptr<i2pd::torrents::TorrentsTunnel> tunnel_;
};

}  // namespace

void removeTorrentData(const TorrentData& data)
{
    std::set<std::filesystem::path, std::greater<>> folders;
    for (const std::filesystem::path& file : data.files) {
        removeLogged(file);
        std::filesystem::path part = file;
        part += kTorrentPartSuffix;
        removeLogged(part);
        for (std::filesystem::path folder = file.parent_path(); strictlyUnder(folder, data.root);
             folder = folder.parent_path()) {
            folders.insert(folder);
        }
    }
    if (data.ownRoot) {
        folders.insert(data.root);
    }
    for (const std::filesystem::path& folder : folders) {
        std::error_code failed;
        if (std::filesystem::is_empty(folder, failed) && !failed) {
            removeLogged(folder);
        }
    }
}

std::shared_ptr<TorrentHost> makeEmbeddedTorrentHost(std::shared_ptr<i2pd::client::ClientDestination> dest,
    const TorrentHostConfig& config, std::shared_ptr<const void> lanes, const bool ownsDestination)
{
    return std::make_shared<EmbeddedTorrentHost>(std::move(dest), config, std::move(lanes), ownsDestination);
}

std::string torrentHashText(const TorrentHash& infoHash)
{
    return toHex(Bytes(infoHash.begin(), infoHash.end()));
}

TorrentHash torrentHashFromText(const std::string& text)
{
    const Bytes bytes = fromHex(text);
    if (bytes.size() != kInfoHashBytes) {
        throw std::invalid_argument("an info hash is 20 bytes");
    }
    TorrentHash hash{};
    std::copy(bytes.begin(), bytes.end(), hash.begin());
    return hash;
}

TorrentMagnet parseTorrentMagnet(std::string_view magnet)
{
    if (!magnet.starts_with(kMagnetPrefix)) {
        throw std::invalid_argument("not a magnet link");
    }
    magnet.remove_prefix(kMagnetPrefix.size());
    TorrentMagnet parsed;
    bool hashed = false;
    while (!magnet.empty()) {
        const std::size_t end = magnet.find('&');
        const std::string_view param = magnet.substr(0, end);
        magnet = end == std::string_view::npos ? std::string_view() : magnet.substr(end + 1);
        if (param.starts_with(kMagnetHash)) {
            std::string hash(param.substr(kMagnetHash.size()));
            std::transform(hash.begin(), hash.end(), hash.begin(),
                [](const unsigned char c) { return static_cast<char>(std::tolower(c)); });
            if (hash.size() == 2 * kInfoHashBytes) {
                parsed.infoHash = torrentHashFromText(hash);
            } else if (i2pd::data::Base32ToByteStream(hash, parsed.infoHash.data(), kInfoHashBytes)
                != kInfoHashBytes) {
                throw std::invalid_argument("a magnet link's hash is malformed");
            }
            hashed = true;
        } else if (param.starts_with(kMagnetName)) {
            parsed.name = i2pd::http::UrlDecode(param.substr(kMagnetName.size()));
        } else if (param.starts_with(kMagnetTracker)) {
            parsed.trackers.push_back(i2pd::http::UrlDecode(param.substr(kMagnetTracker.size())));
        } else if (param.starts_with(kMagnetPeer)) {
            parsed.peers.push_back(i2pd::http::UrlDecode(param.substr(kMagnetPeer.size())));
        }
    }
    if (!hashed) {
        throw std::invalid_argument("a magnet link names no hash");
    }
    return parsed;
}

std::string torrentMagnet(const TorrentMagnet& magnet)
{
    std::string link(kMagnetPrefix);
    link += kMagnetHash;
    link += torrentHashText(magnet.infoHash);
    const auto add = [&](const std::string_view key, const std::string& value) {
        link += '&';
        link += key;
        link += percentEncoded(value);
    };
    if (!magnet.name.empty()) {
        add(kMagnetName, magnet.name);
    }
    for (const std::string& tracker : magnet.trackers) {
        add(kMagnetTracker, tracker);
    }
    for (const std::string& peer : magnet.peers) {
        add(kMagnetPeer, peer);
    }
    return link;
}

TorrentMeta readTorrentFile(const Bytes& torrentFile)
{
    const i2pd::torrents::Torrent torrent(
        std::string_view(reinterpret_cast<const char*>(torrentFile.data()), torrentFile.size()));
    if (!torrent.IsValid()) {
        throw std::invalid_argument("not a torrent the engine can take");
    }
    return TorrentMeta{fromI2pd(torrent.GetInfoHash()), std::string(torrent.GetName()), torrent.GetLength()};
}

struct TorrentPieceCopy::Parsed {
    Parsed(const Bytes& torrentFile, const TorrentStore& from, const TorrentStore& to)
        : source(textOf(torrentFile))
        , target(textOf(torrentFile))
    {
        if (!source.IsValid()) {
            throw std::invalid_argument("not a torrent the engine can take");
        }
        source.SetStorage(storageOf(from), true);
        target.SetStorage(storageOf(to), false);
    }

    static std::string_view textOf(const Bytes& torrentFile)
    {
        return std::string_view(reinterpret_cast<const char*>(torrentFile.data()), torrentFile.size());
    }

    static std::shared_ptr<const i2pd::torrents::TorrentStorage> storageOf(const TorrentStore& store)
    {
        return std::make_shared<const i2pd::torrents::TorrentStorage>(i2pd::torrents::TorrentStorage{
            [read = store.read](const std::uint64_t offset, std::uint8_t* const data, const std::size_t size) {
                return read(offset, ByteBuffer(data, size));
            },
            [write = store.write](const std::uint64_t offset, const std::uint8_t* const data, const std::size_t size) {
                return write(offset, ByteView(data, size));
            }});
    }

    i2pd::torrents::Torrent source;
    i2pd::torrents::Torrent target;
};

TorrentPieceCopy::TorrentPieceCopy(const Bytes& torrentFile, TorrentStore from, TorrentStore to)
    : parsed_(std::make_unique<Parsed>(torrentFile, from, to))
{
}

TorrentPieceCopy::~TorrentPieceCopy() = default;

TorrentMeta TorrentPieceCopy::meta() const
{
    const i2pd::torrents::Torrent& torrent = parsed_->source;
    return TorrentMeta{fromI2pd(torrent.GetInfoHash()), std::string(torrent.GetName()), torrent.GetLength()};
}

std::size_t TorrentPieceCopy::pieces() const
{
    return parsed_->source.GetNumPieces();
}

std::uint64_t TorrentPieceCopy::pieceBytes(const std::size_t index) const
{
    return parsed_->source.GetPiece(static_cast<int>(index)).GetSize();
}

bool TorrentPieceCopy::copy(const std::size_t index)
{
    const int at = static_cast<int>(index);
    i2pd::torrents::Piece& piece = parsed_->source.GetPiece(at);
    bool done = true;
    for (i2pd::torrents::PieceFileFragment& fragment : parsed_->source.GetPieceFileFragments(at)) {
        done = done && piece.Load(std::move(fragment));
    }
    done = done && piece.VerifyHash();
    for (i2pd::torrents::PieceFileFragment& fragment : parsed_->target.GetPieceFileFragments(at)) {
        done = done && piece.Dump(std::move(fragment));
    }
    piece.Complete();
    piece.Reset();
    return done;
}

}  // namespace bazarish::i2p
