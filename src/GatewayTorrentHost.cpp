// Bazarish project (c) 2026
#include "GatewayTorrentHost.hpp"
#include "TorrentData.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/Log.hpp>

#include "Torrents.h"

#include <algorithm>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string_view>
#include <system_error>

namespace i2pd = ::i2p;

namespace bazarish::i2p {

namespace {

using Ranges = std::map<std::uint64_t, std::uint64_t>;

constexpr unsigned kBitsPerByte = 8;
constexpr std::size_t kMaxQueuedStorageBytes = 64 * 1024 * 1024;
constexpr std::size_t kMaxQueuedStorageWork = kMaxQueuedStorageBytes / gateway::kStorageChunkBytes;
// A BitTorrent bitfield names its first piece by the high bit of the first byte.
constexpr std::uint8_t kFirstPieceBit = 0x80;

void addRange(Ranges& ranges, std::uint64_t from, std::uint64_t to)
{
    if (from >= to) {
        return;
    }
    auto at = ranges.upper_bound(from);
    if (at != ranges.begin() && std::prev(at)->second >= from) {
        --at;
        from = at->first;
        to = std::max(to, at->second);
        at = ranges.erase(at);
    }
    while (at != ranges.end() && at->first <= to) {
        to = std::max(to, at->second);
        at = ranges.erase(at);
    }
    ranges.emplace(from, to);
}

bool covers(const Ranges& ranges, const std::uint64_t from, const std::uint64_t to)
{
    auto at = ranges.upper_bound(from);
    if (at == ranges.begin()) {
        return false;
    }
    return std::prev(at)->second >= to;
}

bool hasPiece(const Bytes& bitfield, const std::uint64_t index)
{
    const std::uint64_t byte = index / kBitsPerByte;
    return byte < bitfield.size() && (bitfield[byte] & (kFirstPieceBit >> (index % kBitsPerByte))) != 0;
}

std::filesystem::path partOf(const std::filesystem::path& path)
{
    std::filesystem::path part = path;
    part += kTorrentPartSuffix;
    return part;
}

// The file as it is kept now: whole, or still a part.
std::filesystem::path keptAt(const std::filesystem::path& path)
{
    std::error_code ignored;
    return std::filesystem::exists(path, ignored) ? path : partOf(path);
}

}  // namespace

GatewayTorrentHost::GatewayTorrentHost(GatewayCalls calls, TorrentHostConfig config, std::optional<Keys> keys)
    : calls_(std::move(calls))
    , config_(std::move(config))
    , keys_(std::move(keys))
    , worker_([this]() { work(); })
{
}

GatewayTorrentHost::~GatewayTorrentHost()
{
    stop();
    {
        const std::lock_guard<std::mutex> lock(queueMutex_);
        quitting_ = true;
    }
    queued_.notify_all();
    worker_.join();
}

std::uint32_t GatewayTorrentHost::open()
{
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (stopped_) {
            throw std::logic_error("bazarish::i2p: the torrent host has stopped");
        }
    }
    const std::uint32_t id = calls_.nextId();
    nlohmann::json body = {
        {"trackers", config_.trackers},
    };
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (keys_.has_value()) {
            body["keys"] = toBase64(keys_->blob());
        }
    }
    gateway::Frame answer;
    try {
        answer = calls_.call(
            gateway::encodeJson(gateway::FrameType::eTorrentsOpen, id, body), id, stopping_.get_token());
    } catch (...) {
        if (stopping_.stop_requested()) {
            close(id);
        }
        throw;
    }
    if (answer.type != gateway::FrameType::eOk) {
        throw std::runtime_error("bazarish::i2p: the gateway would not run torrents: "
            + gateway::bodyJson(answer).value("message", std::string()));
    }
    const nlohmann::json said = gateway::bodyJson(answer);
    std::vector<TorrentHash> known;
    bool late = false;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        late = stopped_;
    }
    if (late) {
        close(id);
        throw std::logic_error("bazarish::i2p: the torrent host stopped while it opened");
    }
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        id_ = id;
        host_ = said.at("host").get<std::string>();
        if (!keys_.has_value()) {
            keys_ = Keys::fromBlob(fromBase64(said.at("keys").get<std::string>()));
        }
        ready_ = false;
        reopening_ = false;
        for (auto& [hash, held] : torrents_) {
            held.state.reset();
            if (held.refusal.empty()) {
                known.push_back(hash);
            }
        }
    }
    for (const TorrentHash& hash : known) {
        resume(hash);
    }
    return id;
}

Keys GatewayTorrentHost::keys() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    if (!keys_.has_value()) {
        throw std::logic_error("bazarish::i2p: the torrent host has not opened");
    }
    return *keys_;
}

void GatewayTorrentHost::reopenLater(std::function<void(std::uint32_t)> reopened)
{
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        reopening_ = true;
    }
    post([this, reopened = std::move(reopened)]() {
        try {
            reopened(open());
        } catch (const std::exception& error) {
            bazarish::log::warn("i2p: the gateway's torrents were not reopened: {}", error.what());
        }
    });
}

void GatewayTorrentHost::ask(const gateway::FrameType type, const nlohmann::json& body)
{
    const std::uint32_t ref = calls_.nextId();
    nlohmann::json withHost = body;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (stopped_) {
            throw std::logic_error("bazarish::i2p: the torrent host has stopped");
        }
        withHost["host"] = id_;
    }
    const std::vector<Bytes> frames = gateway::encodeJsonParts(type, ref, withHost);
    std::for_each(frames.begin(), frames.end() - 1, calls_.send);
    const gateway::Frame answer = calls_.call(frames.back(), ref, stopping_.get_token());
    if (answer.type != gateway::FrameType::eOk) {
        throw std::runtime_error("bazarish::i2p: the gateway refused " + std::string(gateway::frameTypeName(type))
            + ": " + gateway::bodyJson(answer).value("message", std::string()));
    }
}

void GatewayTorrentHost::sendAdd(const Held& held, const bool whole, const Bytes& have)
{
    nlohmann::json body = {
        {"infohash", torrentHashText(held.add.infoHash)},
        {"name", held.add.name},
        {"peers", held.add.peers},
        {"sequential", held.add.sequential},
        {"whole", whole},
    };
    if (!held.torrentFile.empty()) {
        body["torrent"] = toBase64(held.torrentFile);
    }
    if (!have.empty()) {
        body["have"] = toBase64(have);
    }
    ask(gateway::FrameType::eTorrentAdd, body);
}

bool GatewayTorrentHost::checksFirst(const Held& held)
{
    if (held.add.store != nullptr) {
        return !held.add.whole && !held.checkedWhole && !held.torrentFile.empty();
    }
    return !held.files.empty() && !whole(held);
}

void GatewayTorrentHost::sendResumed(Held& held)
{
    if (!checksFirst(held)) {
        const bool all = held.add.store != nullptr ? held.add.whole || held.checkedWhole : whole(held);
        sendAdd(held, all, held.add.store != nullptr && !held.checkedWhole ? held.add.have : Bytes());
        return;
    }
    if (held.add.store == nullptr) {
        reserve(held);
    }
    const std::optional<std::pair<Bytes, bool>> checked = checkParts(held);
    if (!checked.has_value()) {
        return;
    }
    const auto& [have, all] = *checked;
    knowPieces(held, have);
    held.checkedPrefix = heldPrefix(held, have);
    held.checkedWhole = all;
    if (all && held.add.store == nullptr) {
        completeFiles(held);
    }
    sendAdd(held, all, all ? Bytes() : have);
}

void GatewayTorrentHost::resume(const TorrentHash& infoHash)
{
    Held held;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = torrents_.find(infoHash);
        if (found == torrents_.end()) {
            return;
        }
        held = found->second;
    }
    sendResumed(held);
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = torrents_.find(infoHash);
        if (found != torrents_.end()) {
            found->second.known = std::move(held.known);
            found->second.checkedPrefix = held.checkedPrefix;
            found->second.checkedWhole = held.checkedWhole;
            return;
        }
    }
    ask(gateway::FrameType::eTorrentRemove, {{"infohash", torrentHashText(infoHash)}});
}

void GatewayTorrentHost::resumeAdded(const TorrentHash& infoHash)
{
    try {
        resume(infoHash);
    } catch (const std::exception& error) {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = torrents_.find(infoHash);
        if (stopped_ || reopening_ || found == torrents_.end()) {
            return;
        }
        bazarish::log::warn("i2p: the gateway was not told of a torrent: {}", error.what());
        TorrentState failed;
        failed.infoHash = infoHash;
        failed.phase = TorrentPhase::eFailed;
        failed.error = error.what();
        failed.untold = dynamic_cast<const std::filesystem::filesystem_error*>(&error) == nullptr;
        found->second.state = std::move(failed);
    }
}

namespace {

std::unique_ptr<i2pd::torrents::Torrent> readable(const Bytes& torrentFile,
    const std::vector<std::pair<std::filesystem::path, std::uint64_t>>& fileLayout,
    std::function<bool(std::uint64_t, Bytes&)> read)
{
    auto parsed = std::make_unique<i2pd::torrents::Torrent>(
        std::string_view(reinterpret_cast<const char*>(torrentFile.data()), torrentFile.size()));
    if (!fileLayout.empty()) {
        std::vector<std::pair<std::filesystem::path, std::size_t>> layout;
        for (const auto& [path, length] : fileLayout) {
            layout.emplace_back(path, static_cast<std::size_t>(length));
        }
        parsed->SetLayout(layout);
    }
    parsed->SetStorage(std::make_shared<const i2pd::torrents::TorrentStorage>(i2pd::torrents::TorrentStorage{
                           [read = std::move(read)](const std::uint64_t offset, std::uint8_t* const data,
                               const std::size_t size) {
                               Bytes out(size);
                               if (!read(offset, out)) {
                                   return false;
                               }
                               std::copy(out.begin(), out.end(), data);
                               return true;
                           },
                           [](std::uint64_t, const std::uint8_t*, std::size_t) { return false; }}),
        false);
    return parsed;
}

void markHeld(i2pd::torrents::Piece& piece)
{
    piece.Complete();
    piece.Reset();
}

bool pieceHolds(i2pd::torrents::Torrent& parsed, const std::size_t index)
{
    i2pd::torrents::Piece& piece = parsed.GetPiece(static_cast<int>(index));
    bool loaded = true;
    for (i2pd::torrents::PieceFileFragment& fragment : parsed.GetPieceFileFragments(static_cast<int>(index))) {
        loaded = piece.Load(std::move(fragment)) && loaded;
    }
    const bool holds = loaded && piece.VerifyHash();
    if (holds) {
        markHeld(piece);
    } else {
        piece.InvalidateAllBlocks();
    }
    return holds;
}

}  // namespace

std::optional<std::pair<Bytes, bool>> GatewayTorrentHost::checkParts(const Held& held) const
{
    const std::unique_ptr<i2pd::torrents::Torrent> parsed = readable(held.torrentFile, held.add.layout,
        [this, &held](const std::uint64_t offset, Bytes& out) { return readStored(held, offset, out); });
    for (std::size_t index = 0; index < parsed->GetNumPieces(); ++index) {
        if (stopping_.stop_requested()) {
            return std::nullopt;
        }
        if (std::min(held.length, (index + 1) * held.pieceLength) <= held.checkedPrefix) {
            markHeld(parsed->GetPiece(static_cast<int>(index)));
        } else {
            (void)pieceHolds(*parsed, index);
        }
    }
    auto [bitfield, all] = parsed->CreateBitfield();
    return std::pair(Bytes(bitfield.begin(), bitfield.end()), static_cast<bool>(all));
}

std::uint64_t GatewayTorrentHost::checkPrefix(const Held& held, const std::uint64_t from, const std::uint64_t upTo) const
{
    const std::unique_ptr<i2pd::torrents::Torrent> parsed = readable(held.torrentFile, held.add.layout,
        [this, &held](const std::uint64_t offset, Bytes& out) { return readStored(held, offset, out); });
    const std::uint64_t pieceLength = parsed->GetPieceLength();
    const std::uint64_t length = parsed->GetLength();
    std::uint64_t checked = from - from % pieceLength;
    for (std::size_t index = static_cast<std::size_t>(checked / pieceLength); index < parsed->GetNumPieces(); ++index) {
        const std::uint64_t end = std::min(length, (index + 1) * pieceLength);
        if (end > upTo || stopping_.stop_requested() || !pieceHolds(*parsed, index)) {
            break;
        }
        checked = end;
    }
    return checked;
}

bool GatewayTorrentHost::place(Held& held) const
{
    if (held.torrentFile.empty()) {
        return false;
    }
    i2pd::torrents::Torrent parsed(
        std::string_view(reinterpret_cast<const char*>(held.torrentFile.data()), held.torrentFile.size()));
    if (!parsed.IsValid()) {
        throw std::invalid_argument("not a torrent the engine can take");
    }
    if (!held.add.layout.empty()) {
        std::vector<std::pair<std::filesystem::path, std::size_t>> layout;
        for (const auto& [path, length] : held.add.layout) {
            layout.emplace_back(path, static_cast<std::size_t>(length));
        }
        parsed.SetLayout(layout);
        if (parsed.GetError() != i2pd::torrents::eTorrentErrorNoError) {
            throw std::invalid_argument("the torrent is not one file to lay out");
        }
    }
    const std::filesystem::path base = !held.add.dataPath.empty()
        ? held.add.dataPath
        : held.add.dataDir / std::filesystem::path(std::string(parsed.GetName()));
    held.files.clear();
    std::uint64_t offset = 0;
    for (const std::shared_ptr<i2pd::torrents::TorrentFile>& file : parsed.GetFiles()) {
        Placed placed;
        placed.path = parsed.IsSingleFile() ? base : base / file->GetFullFilePath();
        placed.offset = offset;
        placed.length = file->GetFileLength();
        placed.stored = file->GetDataLength();
        placed.padding = file->IsPadding();
        offset += placed.length;
        held.files.push_back(std::move(placed));
    }
    held.folder = !parsed.IsSingleFile();
    held.root = held.folder || held.files.empty() ? base : held.files.front().path;
    return true;
}

std::string GatewayTorrentHost::placeArrived(Held& held, const std::string& torrentBase64) const
{
    try {
        Bytes torrentFile = fromBase64(torrentBase64);
        if (readTorrentFile(torrentFile).infoHash != held.add.infoHash) {
            return "the torrent's info is not the one asked for";
        }
        held.torrentFile = std::move(torrentFile);
        place(held);
        measure(held);
    } catch (const std::invalid_argument& refused) {
        held.torrentFile.clear();
        held.files.clear();
        return refused.what();
    }
    if (held.add.store != nullptr) {
        return {};
    }
    std::error_code ignored;
    if (std::any_of(held.files.begin(), held.files.end(),
            [&](const Placed& file) { return !file.padding && std::filesystem::exists(file.path, ignored); })) {
        held.files.clear();
        held.folder = false;
        held.root.clear();
        return "the torrent would take files already there";
    }
    reserve(held);
    return {};
}

void GatewayTorrentHost::measure(Held& held)
{
    if (held.torrentFile.empty()) {
        return;
    }
    i2pd::torrents::Torrent parsed(
        std::string_view(reinterpret_cast<const char*>(held.torrentFile.data()), held.torrentFile.size()));
    if (!parsed.IsValid()) {
        throw std::invalid_argument("not a torrent the engine can take");
    }
    held.length = parsed.GetLength();
    held.pieceLength = parsed.GetPieceLength();
    if (held.add.store != nullptr && held.add.whole) {
        addRange(held.known, 0, held.length);
    } else if (held.add.store != nullptr) {
        knowPieces(held, held.add.have);
    }
}

bool GatewayTorrentHost::vaulted(const Held& held, const std::uint64_t index)
{
    return hasPiece(held.add.have, index);
}

bool GatewayTorrentHost::vaultedAny(const Held& held, const std::uint64_t from, const std::uint64_t to)
{
    if (held.pieceLength == 0) {
        return false;
    }
    for (std::uint64_t index = from / held.pieceLength; index * held.pieceLength < to; ++index) {
        if (vaulted(held, index)) {
            return true;
        }
    }
    return false;
}

Bytes GatewayTorrentHost::checkedPieces(const Held& held)
{
    Bytes bits;
    if (held.pieceLength == 0) {
        return bits;
    }
    const std::uint64_t pieces = (held.length + held.pieceLength - 1) / held.pieceLength;
    bits.assign(static_cast<std::size_t>((pieces + kBitsPerByte - 1) / kBitsPerByte), 0);
    for (std::uint64_t index = 0; index < pieces; ++index) {
        if (std::min(held.length, (index + 1) * held.pieceLength) <= held.checkedPrefix || vaulted(held, index)) {
            bits[static_cast<std::size_t>(index / kBitsPerByte)] |= static_cast<std::uint8_t>(kFirstPieceBit >> (index % kBitsPerByte));
        }
    }
    return bits;
}

std::uint64_t GatewayTorrentHost::heldPrefix(const Held& held, const Bytes& bitfield)
{
    std::uint64_t index = 0;
    while (index * held.pieceLength < held.length && hasPiece(bitfield, index)) {
        ++index;
    }
    return std::min(held.length, index * held.pieceLength);
}

void GatewayTorrentHost::knowPieces(Held& held, const Bytes& bitfield)
{
    if (held.pieceLength == 0) {
        return;
    }
    for (std::uint64_t index = 0; index * held.pieceLength < held.length; ++index) {
        if (hasPiece(bitfield, index)) {
            addRange(held.known, index * held.pieceLength, std::min(held.length, (index + 1) * held.pieceLength));
        }
    }
}

namespace {

template <typename Files>
bool anyDone(const Files& files, const std::uint64_t offset, const std::uint64_t end)
{
    std::error_code ignored;
    return std::any_of(files.begin(), files.end(), [&](const auto& file) {
        return !file.padding && offset < file.offset + file.length && file.offset < end
            && std::filesystem::exists(file.path, ignored);
    });
}

template <typename Files>
bool allDone(const Files& files, const std::uint64_t offset, const std::uint64_t end)
{
    std::error_code ignored;
    return std::all_of(files.begin(), files.end(), [&](const auto& file) {
        return file.padding || end <= file.offset || file.offset + file.length <= offset
            || std::filesystem::exists(file.path, ignored);
    });
}

}  // namespace

bool GatewayTorrentHost::mayRead(const Held& held, const std::uint64_t offset, const std::uint64_t size)
{
    if (size == 0 || offset > held.length || size > held.length - offset) {
        return false;
    }
    if (covers(held.known, offset, offset + size)) {
        return true;
    }
    return held.add.store == nullptr && !held.files.empty() && allDone(held.files, offset, offset + size);
}

bool GatewayTorrentHost::mayWrite(const Held& held, const std::uint64_t offset, const std::uint64_t size)
{
    if (size == 0 || offset > held.length || size > held.length - offset) {
        return false;
    }
    if (held.checkedWhole || offset < held.checkedPrefix) {
        return false;
    }
    if (held.add.store != nullptr) {
        return !held.add.whole && !vaultedAny(held, offset, offset + size);
    }
    return !held.files.empty() && !anyDone(held.files, offset, offset + size);
}

bool GatewayTorrentHost::whole(const Held& held)
{
    if (held.files.empty()) {
        return false;
    }
    std::error_code ignored;
    return std::all_of(held.files.begin(), held.files.end(), [&](const Placed& file) {
        return file.padding || std::filesystem::exists(file.path, ignored);
    });
}

bool GatewayTorrentHost::anyPart(const Held& held)
{
    std::error_code ignored;
    return std::any_of(held.files.begin(), held.files.end(), [&](const Placed& file) {
        return !file.padding && std::filesystem::exists(partOf(file.path), ignored);
    });
}

void GatewayTorrentHost::reserve(const Held& held)
{
    for (const Placed& file : held.files) {
        std::error_code ignored;
        if (file.padding || std::filesystem::exists(file.path, ignored)
            || std::filesystem::exists(partOf(file.path), ignored)) {
            continue;
        }
        std::filesystem::create_directories(file.path.parent_path());
        std::ofstream(partOf(file.path), std::ios::binary).close();
        std::filesystem::resize_file(partOf(file.path), file.stored);
    }
}

void GatewayTorrentHost::completeFiles(const Held& held)
{
    for (const Placed& file : held.files) {
        std::error_code ignored;
        if (!file.padding && std::filesystem::exists(partOf(file.path), ignored)) {
            std::filesystem::rename(partOf(file.path), file.path);
        }
    }
}

void GatewayTorrentHost::add(const TorrentAdd& torrent)
{
    Held held;
    held.add = torrent;
    held.torrentFile = torrent.torrentFile;
    measure(held);
    if (torrent.store == nullptr) {
        place(held);
    }
    if (checksFirst(held) && (torrent.store != nullptr || anyPart(held))) {
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            torrents_[torrent.infoHash] = std::move(held);
        }
        post([this, infoHash = torrent.infoHash]() { resumeAdded(infoHash); });
        return;
    }
    if (checksFirst(held)) {
        reserve(held);
        sendAdd(held, false, {});
    } else {
        sendResumed(held);
    }
    const std::lock_guard<std::mutex> lock(mutex_);
    torrents_[torrent.infoHash] = std::move(held);
}

void GatewayTorrentHost::connect(const TorrentHash& infoHash, const std::vector<std::string>& peers)
{
    ask(gateway::FrameType::eTorrentConnect, {{"infohash", torrentHashText(infoHash)}, {"peers", peers}});
}

std::string GatewayTorrentHost::host() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return host_;
}

bool GatewayTorrentHost::ready() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return ready_;
}

std::vector<TorrentState> GatewayTorrentHost::states() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    std::vector<TorrentState> states;
    for (const auto& [hash, held] : torrents_) {
        if (!held.state.has_value()) {
            continue;
        }
        TorrentState state = *held.state;
        if (!held.checkedWhole && state.phase == TorrentPhase::eSeeding) {
            state.phase = TorrentPhase::eChecking;
        }
        state.prefix = std::min(state.prefix, held.checkedPrefix);
        if (!held.checkedWhole) {
            state.have = checkedPieces(held);
        }
        if (held.add.store != nullptr) {
            states.push_back(std::move(state));
            continue;
        }
        state.root = held.root;
        state.folder = held.folder;
        for (const Placed& file : held.files) {
            if (!file.padding) {
                state.files.push_back(TorrentDataFile{file.path, file.stored});
            }
        }
        states.push_back(std::move(state));
    }
    return states;
}

Bytes GatewayTorrentHost::torrentFile(const TorrentHash& infoHash) const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto found = torrents_.find(infoHash);
    return found == torrents_.end() ? Bytes() : found->second.torrentFile;
}

void GatewayTorrentHost::remove(const TorrentHash& infoHash, const bool deleteData)
{
    ask(gateway::FrameType::eTorrentRemove, {{"infohash", torrentHashText(infoHash)}});
    Held held;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = torrents_.find(infoHash);
        if (found == torrents_.end()) {
            return;
        }
        held = std::move(found->second);
        torrents_.erase(found);
    }
    if (deleteData && held.add.store == nullptr) {
        TorrentData data;
        for (const Placed& file : held.files) {
            if (!file.padding) {
                data.files.push_back(file.path);
            }
        }
        data.root = held.root;
        data.ownRoot = held.folder && held.add.dataPath.empty();
        post([data]() { removeTorrentData(data); }, Once::eStoppedToo);
    }
}

void GatewayTorrentHost::stop()
{
    std::uint32_t id = 0;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (stopped_) {
            return;
        }
        stopped_ = true;
        id = id_;
    }
    (void)stopping_.request_stop();
    if (id != 0) {
        close(id);
    }
}

void GatewayTorrentHost::close(const std::uint32_t id)
{
    calls_.send(gateway::encodeJson(gateway::FrameType::eTorrentsStop, calls_.nextId(), {{"host", id}}));
}

void GatewayTorrentHost::tookStates(const nlohmann::json& body)
{
    std::vector<TorrentHash> completed;
    std::vector<std::pair<TorrentHash, std::uint64_t>> arrived;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        ready_ = body.value("ready", false);
        for (const nlohmann::json& one : body.at("torrents")) {
            TorrentState state = gateway::torrentStateFromJson(one);
            const auto found = torrents_.find(state.infoHash);
            if (found == torrents_.end()) {
                continue;
            }
            Held& held = found->second;
            if (held.torrentFile.empty() && held.refusal.empty() && one.contains("torrent")) {
                held.refusal = placeArrived(held, one.at("torrent").get<std::string>());
            }
            if (!held.refusal.empty()) {
                state.phase = TorrentPhase::eFailed;
                state.error = held.refusal;
            }
            if (held.refusal.empty() && !held.torrentFile.empty()) {
                if (state.length > 0 && state.left == 0 && state.phase == TorrentPhase::eSeeding && !held.checkedWhole
                    && !held.finishing) {
                    held.finishing = true;
                    completed.push_back(state.infoHash);
                } else if (state.prefix > held.checkedPrefix && !held.checkingPrefix) {
                    held.checkingPrefix = true;
                    arrived.emplace_back(state.infoHash, state.prefix);
                }
            }
            held.state = std::move(state);
        }
    }
    for (const auto& [hash, upTo] : arrived) {
        post([this, hash, upTo]() { checkArrived(hash, upTo); });
    }
    for (const TorrentHash& hash : completed) {
        post([this, hash]() { finishArrived(hash); });
    }
}

void GatewayTorrentHost::checkArrived(const TorrentHash& infoHash, const std::uint64_t upTo)
{
    Held held;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = torrents_.find(infoHash);
        if (found == torrents_.end()) {
            return;
        }
        held = found->second;
    }
    std::uint64_t checked = held.checkedPrefix;
    try {
        checked = checkPrefix(held, held.checkedPrefix, upTo);
    } catch (const std::exception& error) {
        bazarish::log::warn("i2p: the fetched pieces could not be checked: {}", error.what());
    }
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto found = torrents_.find(infoHash);
    if (found != torrents_.end()) {
        found->second.checkedPrefix = std::max(found->second.checkedPrefix, checked);
        found->second.checkingPrefix = false;
    }
}

void GatewayTorrentHost::finishArrived(const TorrentHash& infoHash)
{
    Held held;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = torrents_.find(infoHash);
        if (found == torrents_.end()) {
            return;
        }
        held = found->second;
    }
    bool whole = false;
    try {
        const std::optional<std::pair<Bytes, bool>> checked = checkParts(held);
        if (!checked.has_value()) {
            return;
        }
        whole = checked->second;
    } catch (const std::exception& error) {
        bazarish::log::warn("i2p: the fetched pieces could not be checked: {}", error.what());
    }
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = torrents_.find(infoHash);
        if (found == torrents_.end()) {
            return;
        }
        found->second.finishing = false;
        if (!whole) {
            found->second.refusal = "the gateway passed pieces that do not match the torrent";
            bazarish::log::warn("i2p: {}", found->second.refusal);
            return;
        }
        found->second.checkedWhole = true;
        if (found->second.state.has_value()) {
            found->second.checkedPrefix = found->second.state->length;
        }
    }
    if (held.add.store != nullptr) {
        return;
    }
    try {
        completeFiles(held);
    } catch (const std::exception& error) {
        bazarish::log::warn("i2p: a fetched file was not put in place: {}", error.what());
    }
}

bool GatewayTorrentHost::readStored(const Held& held, const std::uint64_t offset, Bytes& out) const
{
    if (held.add.store != nullptr) {
        return held.add.store->read(offset, out);
    }
    std::fill(out.begin(), out.end(), 0);
    const std::uint64_t end = offset + out.size();
    for (const Placed& file : held.files) {
        const std::uint64_t from = std::max(offset, file.offset);
        const std::uint64_t to = std::min(end, file.offset + file.length);
        if (from >= to || file.padding) {
            continue;
        }
        std::error_code ignored;
        const std::filesystem::path at = keptAt(file.path);
        if (!std::filesystem::exists(at, ignored)) {
            return false;
        }
        const std::uint64_t storedEnd = file.offset + file.stored;
        if (from >= storedEnd) {
            continue;
        }
        std::ifstream in(at, std::ios::binary);
        in.seekg(static_cast<std::streamoff>(from - file.offset));
        in.read(reinterpret_cast<char*>(out.data() + (from - offset)),
            static_cast<std::streamsize>(std::min(to, storedEnd) - from));
        if (!in) {
            return false;
        }
    }
    if (held.add.cipher) {
        held.add.cipher(offset, out);
    }
    return true;
}

bool GatewayTorrentHost::writeStored(const Held& held, const std::uint64_t offset, Bytes data) const
{
    if (held.add.store != nullptr) {
        return held.add.store->write(offset, data);
    }
    if (held.add.cipher) {
        held.add.cipher(offset, data);
    }
    const std::uint64_t end = offset + data.size();
    for (const Placed& file : held.files) {
        const std::uint64_t from = std::max(offset, file.offset);
        const std::uint64_t to = std::min({end, file.offset + file.length, file.offset + file.stored});
        if (from >= to || file.padding) {
            continue;
        }
        std::fstream out(keptAt(file.path), std::ios::binary | std::ios::in | std::ios::out);
        out.seekp(static_cast<std::streamoff>(from - file.offset));
        out.write(reinterpret_cast<const char*>(data.data() + (from - offset)), static_cast<std::streamsize>(to - from));
        if (!out) {
            return false;
        }
    }
    return true;
}

void GatewayTorrentHost::tookStorageRead(const gateway::Frame& frame)
{
    if (storageBacklogged()) {
        calls_.send(gateway::encodeJson(gateway::FrameType::eStorageDone, frame.ref, {{"fault", gateway::kStorageFaultMissing}}));
        return;
    }
    post([this, frame]() {
        const nlohmann::json body = gateway::bodyJson(frame);
        const TorrentHash hash = torrentHashFromText(body.at("infohash").get<std::string>());
        const std::uint64_t offset = body.at("offset").get<std::uint64_t>();
        const std::size_t length = body.at("length").get<std::size_t>();
        Bytes out(std::min(length, gateway::kStorageChunkBytes));
        Held held;
        bool allowed = false;
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            const auto found = torrents_.find(hash);
            if (found != torrents_.end()) {
                allowed = mayRead(found->second, offset, out.size());
                held.add.cipher = found->second.add.cipher;
                held.add.store = found->second.add.store;
                held.files = found->second.files;
            }
        }
        if (!allowed || !readStored(held, offset, out)) {
            calls_.send(gateway::encodeJson(gateway::FrameType::eStorageDone, frame.ref, {{"fault", gateway::kStorageFaultMissing}}));
            return;
        }
        calls_.send(gateway::encode(gateway::FrameType::eStorageData, frame.ref, out));
    });
}

void GatewayTorrentHost::tookStorageWrite(const gateway::Frame& frame)
{
    if (storageBacklogged()) {
        calls_.send(gateway::encodeJson(gateway::FrameType::eStorageDone, frame.ref, {{"fault", gateway::kStorageFaultUnwritable}}));
        return;
    }
    post([this, frame]() {
        gateway::StorageWrite write = gateway::decodeStorageWrite(frame);
        const std::uint64_t size = write.data.size();
        Held held;
        bool allowed = false;
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            const auto found = torrents_.find(write.infoHash);
            if (found != torrents_.end()) {
                allowed = mayWrite(found->second, write.offset, size);
                held.add.cipher = found->second.add.cipher;
                held.add.store = found->second.add.store;
                held.files = found->second.files;
            }
        }
        const bool written = allowed && writeStored(held, write.offset, std::move(write.data));
        if (written) {
            const std::lock_guard<std::mutex> lock(mutex_);
            const auto found = torrents_.find(write.infoHash);
            if (found != torrents_.end()) {
                addRange(found->second.known, write.offset, write.offset + size);
            }
        }
        calls_.send(gateway::encodeJson(gateway::FrameType::eStorageDone, frame.ref,
            written ? nlohmann::json::object() : nlohmann::json{{"fault", gateway::kStorageFaultUnwritable}}));
    });
}

bool GatewayTorrentHost::storageBacklogged()
{
    const std::lock_guard<std::mutex> lock(queueMutex_);
    if (queue_.size() < kMaxQueuedStorageWork) {
        return false;
    }
    bazarish::log::warn("i2p: the gateway asked for more storage work than {} at once; refused", kMaxQueuedStorageWork);
    return true;
}

void GatewayTorrentHost::post(std::function<void()> work, const Once when)
{
    {
        const std::lock_guard<std::mutex> lock(queueMutex_);
        queue_.push_back(Work{std::move(work), when});
    }
    queued_.notify_one();
}

void GatewayTorrentHost::work()
{
    for (;;) {
        Work next;
        {
            std::unique_lock<std::mutex> lock(queueMutex_);
            queued_.wait(lock, [&]() { return quitting_ || !queue_.empty(); });
            if (queue_.empty()) {
                return;
            }
            next = std::move(queue_.front());
            queue_.pop_front();
        }
        if (next.when == Once::eRunning && stopping_.stop_requested()) {
            continue;
        }
        try {
            next.run();
        } catch (const std::exception& error) {
            bazarish::log::warn("i2p: a gateway torrent's file work failed: {}", error.what());
        }
    }
}

}  // namespace bazarish::i2p
