// Bazarish project (c) 2026
#include "TorrentShelf.hpp"

#include "FailureCause.hpp"
#include "FileTransfer.hpp"
#include "MediaStore.hpp"
#include "TorrentBuild.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/Clock.hpp>
#include <bazarish/Crypto.hpp>
#include <bazarish/I2p.hpp>
#include <bazarish/I2pTorrentPool.hpp>
#include <bazarish/I2pTorrents.hpp>

#include "LocalTree.hpp"
#include "TestUtil.hpp"

#include <algorithm>
#include <cstdio>
#include <functional>
#include <fstream>
#include <iterator>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using namespace bazarish;
using namespace bazarish::client;

namespace {

constexpr std::size_t kFileBytes = 600 * 1024;
constexpr std::size_t kNestedBytes = 40 * 1024 + 9;
// Their list outgrows a message long before the file count limit.
constexpr std::size_t kCrowdedFiles = 2200;
constexpr std::size_t kLongNameBytes = 230;
// Longer than one poll of the shelf.
constexpr std::chrono::seconds kPollWindow{3};
constexpr std::chrono::seconds kCopyRemovalWait{5};
constexpr std::chrono::milliseconds kCopyRemovalPoll{50};
// The shelf checks seeded data once a minute.
constexpr std::chrono::seconds kDataCheckReach{90};
// Past a plain fetch's few minutes of seeding and short of the sender's hour.
constexpr std::int64_t kAfterFetchSeedReach = 30 * 60 * 1000;
// A few polls long, in place of the ten minutes.
constexpr std::chrono::seconds kShortSearch{5};
constexpr std::size_t kB32Chars = 52;
constexpr std::size_t kInfoHashHexChars = 2 * i2p::kInfoHashBytes;
constexpr char kTrackerB32[] = "http://w7tpbzncbcocrqtwwm3nezhnnsw4ozadvi2hmvzdhrqzfxfum7wa.b32.i2p/a";
constexpr char kTrackerByName[] = "http://tracker.example.i2p/a";
constexpr char kWarmLabel[] = "Warm torrents";
constexpr std::size_t kWarmDepth = 2;

SecretBytes freshKey()
{
    return SecretBytes(randomBytes(kTorrentKeyBytes));
}

std::shared_ptr<const FileVault> vaultIn(const std::filesystem::path& dir)
{
    return std::make_shared<const FileVault>(dir, freshKey());
}

std::optional<TorrentItem> itemOf(TorrentShelf& shelf, const std::string& id)
{
    for (const TorrentItem& item : shelf.items()) {
        if (item.id == id) {
            return item;
        }
    }
    return std::nullopt;
}

Bytes readAll(const std::filesystem::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

void overwrite(const std::filesystem::path& path, const Bytes& bytes)
{
    std::ofstream(path, std::ios::binary | std::ios::trunc)
        .write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}

bool failsWith(const std::function<void()>& run, const LocalFailure failure)
{
    try {
        run();
    } catch (const LocalError& error) {
        return error.failure == failure;
    }
    return false;
}

bool refusedAsListed(const std::function<void()>& add)
{
    try {
        add();
    } catch (const LocalError& error) {
        return error.failure == LocalFailure::eTorrentListed;
    }
    return false;
}

class Recorder {
public:
    TransferEventFn sink()
    {
        return [this](const TransferEvent& event) {
            const std::lock_guard<std::mutex> lock(mutex_);
            events_.push_back(event);
        };
    }

    // Whether the first event of id in state was told as this device taking the bytes.
    bool fetchingIn(const std::string& id, const TransferState state)
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const TransferEvent& event : events_) {
            if (event.e2eId == id && event.state == state) {
                return event.fetching;
            }
        }
        return false;
    }

    bool saw(const std::string& id, const TransferStage stage)
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const TransferEvent& event : events_) {
            if (event.e2eId == id && event.stage == stage) {
                return true;
            }
        }
        return false;
    }

    std::optional<FailureCause> failure(const std::string& id)
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const TransferEvent& event : events_) {
            if (event.e2eId == id && event.state == TransferState::eFailed) {
                return event.cause;
            }
        }
        return std::nullopt;
    }

    std::filesystem::path savedTo(const std::string& id)
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const TransferEvent& event : events_) {
            if (event.e2eId == id && event.state == TransferState::eDone) {
                return event.savedTo;
            }
        }
        return {};
    }

private:
    std::mutex mutex_;
    std::vector<TransferEvent> events_;
};

class Asked {
public:
    TorrentShelf::AskSeedFn sink()
    {
        return [this](const std::string& peer, const std::string& infoHash) {
            const std::lock_guard<std::mutex> lock(mutex_);
            asks_.emplace_back(peer, infoHash);
        };
    }

    std::size_t count(const std::string& peer, const std::string& infoHash)
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        return static_cast<std::size_t>(std::count(asks_.begin(), asks_.end(), std::pair(peer, infoHash)));
    }

private:
    std::mutex mutex_;
    std::vector<std::pair<std::string, std::string>> asks_;
};

class SharedSeen {
public:
    TorrentShelf::SharedFn sink()
    {
        return [this](const std::string& fileId, const std::optional<SharedFile>& shared) {
            const std::lock_guard<std::mutex> lock(mutex_);
            told_[fileId] = shared;
        };
    }

    bool told(const std::string& fileId)
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        return told_.count(fileId) > 0;
    }

    std::optional<SharedFile> find(const std::string& fileId)
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = told_.find(fileId);
        return found == told_.end() ? std::nullopt : found->second;
    }

    void forget(const std::string& fileId)
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        told_.erase(fileId);
    }

private:
    std::mutex mutex_;
    std::map<std::string, std::optional<SharedFile>> told_;
};

class Saved {
public:
    TorrentShelf::PersistFn sink()
    {
        return [this](const std::string& text) {
            const std::lock_guard<std::mutex> lock(mutex_);
            text_ = text;
        };
    }

    std::string text()
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        return text_;
    }

private:
    std::mutex mutex_;
    std::string text_;
};

}  // namespace

int main()
try {
    const testutil::ScratchDir dir("torrent-shelf");
    const std::filesystem::path file = dir.path() / "report.bin";
    const Bytes plain = randomBytes(kFileBytes);
    std::ofstream(file, std::ios::binary)
        .write(reinterpret_cast<const char*>(plain.data()), static_cast<std::streamsize>(plain.size()));

    i2p::RouterConfig config;
    config.dataDir = dir.path() / "router";
    i2p::Router router(config);
    router.start();
    Asked asked;

    Recorder sharerEvents;
    Saved sharerSaved;
    SharedFile shared;
    std::string sharerText;
    {
        SharedSeen seen;
        TorrentShelf sharer(router, vaultIn(dir.path() / "a"), localFiles(), "a", sharerEvents.sink(), sharerSaved.sink(), seen.sink(), asked.sink());
        sharer.share("f1", "bob", file, "report.bin", freshKey());
        CHECK(sharerEvents.saw("f1", TransferStage::eEncrypting));
        CHECK(testutil::waitFor([&]() { return seen.find("f1").has_value(); }));
        shared = *seen.find("f1");
        CHECK(shared.size == kFileBytes);
        CHECK(shared.sha256 == toHex(sha256(plain)));
        CHECK(shared.ticket.peers.size() == 1);
        CHECK(testutil::waitFor([&]() { return sharerEvents.saw("f1", TransferStage::eSeeding); }));
        const TorrentTicket again = torrentTicketFromJson(torrentTicketToJson(shared.ticket));
        CHECK(again.infoHash == shared.ticket.infoHash && again.key == shared.ticket.key
            && again.peers == shared.ticket.peers);
        CHECK(testutil::waitFor([&]() { return sharerSaved.text().find("\"f1\"") != std::string::npos; }));
        sharerText = sharerSaved.text();
    }
    CHECK(std::filesystem::exists(file));

    {
        nlohmann::json bad = torrentTicketToJson(shared.ticket);
        bad["key"] = "00";
        CHECK_THROWS(torrentTicketFromJson(bad));
        bad = torrentTicketToJson(shared.ticket);
        bad["peers"] = nlohmann::json::array();
        CHECK_THROWS(torrentTicketFromJson(bad));
        bad["peers"] = {std::string(56, 'a') + ".b32.i2p"};
        CHECK_THROWS(torrentTicketFromJson(bad));
        bad = torrentTicketToJson(shared.ticket);
        bad["infohash"] = std::string(40, 'g');
        CHECK_THROWS(torrentTicketFromJson(bad));
    }

    {
        Recorder events;
        Saved saved;
        SharedSeen none;
        const std::shared_ptr<const FileVault> fetcherVault = vaultIn(dir.path() / "b");
        TorrentShelf fetcher(router, fetcherVault, localFiles(), "b", events.sink(), saved.sink(), none.sink(), asked.sink());
        const std::filesystem::path dest = dir.path() / "copy.bin";
        const std::filesystem::path part = std::filesystem::path(dest).concat(".part");
        CHECK(failsWith([&]() {
            fetcher.fetch("f7", "alice", shared.ticket, "report.bin", shared.sha256, shared.size, {}, dir.path(), false);
        }, LocalFailure::eFileUnwritable));
        CHECK(failsWith([&]() {
            fetcher.fetch("f7", "alice", shared.ticket, "report", shared.sha256, shared.size,
                {FolderFile{"report.bin", shared.size}}, dir.path(), false);
        }, LocalFailure::eFileUnwritable));
        CHECK(fetcher.items().empty());
        std::ofstream(dest, std::ios::binary) << "replaced by the download";
        fetcher.fetch("f1", "alice", shared.ticket, "report.bin", shared.sha256, shared.size, {}, dest, false);
        CHECK(!std::filesystem::exists(dest));
        CHECK(events.saw("f1", TransferStage::eConnecting));
        CHECK(testutil::waitFor([&]() { return asked.count("alice", shared.ticket.infoHash) == 1; }));
        std::this_thread::sleep_for(kPollWindow);
        CHECK(asked.count("alice", shared.ticket.infoHash) == 1);
        std::ofstream(part, std::ios::binary) << "partial";
        CHECK(saved.text().find("\"fetch\"") != std::string::npos);
        CHECK(refusedAsListed([&]() {
            fetcher.fetch("f8", "alice", shared.ticket, "report.bin", shared.sha256, shared.size, {}, dest, false);
        }));
        fetcher.addMagnet("f9", "magnet:?xt=urn:btih:" + std::string(kInfoHashHexChars, 'a'), dir.path() / "magnets");
        CHECK(refusedAsListed([&]() {
            fetcher.fetch("f9", "alice", shared.ticket, "report.bin", shared.sha256, shared.size, {},
                dir.path() / "elsewhere.bin", false);
        }));
        CHECK(itemOf(fetcher, "f9").has_value());
        CHECK(fetcher.drop("f9"));
        std::printf("TestTorrentShelf: a fetch refused as listed leaves the download under its id alone\n");
        CHECK(fetcher.drop("f1") == std::optional<std::string>("alice"));
        CHECK(!std::filesystem::exists(part));
        CHECK(saved.text() == "[]");
        CHECK(!fetcher.drop("f1"));

        const std::filesystem::path victim = dir.path() / "victim";
        std::filesystem::create_directories(victim);
        std::ofstream(victim / "keep.bin", std::ios::binary) << "kept";
        for (const std::string& hostileId : {victim.string(), std::string("../victim")}) {
            fetcher.fetch(hostileId, "alice", shared.ticket, "report.bin", shared.sha256, shared.size, {}, dest, false);
            CHECK(fetcher.drop(hostileId));
            CHECK(std::filesystem::exists(victim / "keep.bin"));
        }
        std::printf("TestTorrentShelf: a message's id never names a folder outside the shelf\n");

        const std::filesystem::path kept = fetcherVault->fileFor("v1");
        const auto keep = [&]() {
            fetcher.fetchMedia(
                "v1", "alice", shared.ticket, "report.bin", shared.sha256, shared.size, kept, TorrentReach::ePublic);
        };
        keep();
        const std::int64_t firstAdded = itemOf(fetcher, "v1")->addedAtMs;
        std::filesystem::create_directories(kept.parent_path());
        std::ofstream(kept, std::ios::binary) << "whole";
        std::this_thread::sleep_for(kPollWindow);
        keep();
        CHECK(itemOf(fetcher, "v1")->addedAtMs == firstAdded);
        std::filesystem::remove(kept);
        keep();
        CHECK(itemOf(fetcher, "v1")->addedAtMs > firstAdded);
        CHECK(fetcher.drop("v1"));
        std::printf("TestTorrentShelf: a kept file found gone is fetched again from nothing\n");
    }

    {
        Recorder events;
        Saved saved;
        SharedSeen none;
        const std::shared_ptr<const FileVault> vault = vaultIn(dir.path() / "alone");
        TorrentShelf alone(router, vault, localFiles(), "alone", events.sink(), saved.sink(), none.sink(),
            asked.sink(), kShortSearch);
        const auto stopped = [&alone](const std::string& id) {
            const std::optional<TorrentItem> item = itemOf(alone, id);
            return item && item->state.phase == i2p::TorrentPhase::eStopped;
        };
        const std::filesystem::path stored = vault->fileFor("m1");
        const auto fetchMedia = [&]() {
            alone.fetchMedia("m1", "alice", shared.ticket, "report.bin", shared.sha256, shared.size, stored,
                TorrentReach::ePublic);
        };
        fetchMedia();
        const std::int64_t added = itemOf(alone, "m1")->addedAtMs;
        const std::string magnetHash(kInfoHashHexChars, 'b');
        alone.addMagnet("d1", "magnet:?xt=urn:btih:" + magnetHash, dir.path() / "alone-magnets");
        CHECK(!events.failure("m1").has_value());
        CHECK(testutil::waitFor([&]() { return events.failure("m1").has_value(); }));
        CHECK(events.failure("m1")->local == LocalFailure::eNoPeers);
        CHECK(stopped("m1"));
        std::filesystem::create_directories(stored.parent_path());
        std::ofstream(stored, std::ios::binary) << "part";
        fetchMedia();
        CHECK(itemOf(alone, "m1")->addedAtMs == added);
        CHECK(testutil::waitFor([&]() { return !stopped("m1"); }));
        CHECK(testutil::waitFor([&]() { return stopped("m1"); }));
        CHECK(std::filesystem::exists(stored));
        alone.resume("m1");
        CHECK(testutil::waitFor([&]() { return !stopped("m1"); }));
        CHECK(!stopped("d1"));
        std::printf("TestTorrentShelf: a chat's fetch with no peer stops, keeps its part and goes on when asked\n");
    }

    {
        Recorder events;
        Saved saved;
        SharedSeen none;
        TorrentShelf restored(router, vaultIn(dir.path() / "a"), localFiles(), "a", events.sink(), saved.sink(), none.sink(), asked.sink());
        restored.restore(sharerText);
        restored.tellSeeding();
        CHECK(events.saw("f1", TransferStage::eSeeding));
        const std::optional<SharedFile> again = restored.pass("f1");
        CHECK(again && again->ticket.peers.front() == shared.ticket.peers.front());
        restored.dropAllFor("bob");
        CHECK(saved.text() == "[]");
        CHECK(std::filesystem::exists(file));
    }

    {
        const std::filesystem::path locked = dir.path() / "locked.bin";
        std::filesystem::copy_file(file, locked);
        std::filesystem::permissions(locked, std::filesystem::perms::none);
        Recorder events;
        Saved saved;
        SharedSeen seen;
        TorrentShelf refusing(router, vaultIn(dir.path() / "f"), localFiles(), "f", events.sink(), saved.sink(), seen.sink(), asked.sink());
        refusing.share("f4", "bob", locked, "locked.bin", freshKey());
        CHECK(testutil::waitFor([&]() { return seen.told("f4"); }));
        CHECK(!seen.find("f4").has_value());
        CHECK(!refusing.drop("f4"));
        std::filesystem::permissions(locked, std::filesystem::perms::owner_all);
    }

    for (const auto& [intact, mine] : std::vector<std::pair<bool, bool>>{{true, false}, {false, false}, {true, true}}) {
        const std::filesystem::path copy = dir.path() / (!intact ? "spoilt.bin" : mine ? "mine.bin" : "whole.bin");
        Bytes bytes = plain;
        if (!intact) {
            bytes.front() ^= 1;
        }
        std::ofstream(copy, std::ios::binary)
            .write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        nlohmann::json fetched = nlohmann::json::parse(sharerText);
        fetched[0]["kind"] = "fetch";
        fetched[0]["fileId"] = "f9";
        fetched[0]["path"] = copy.string();
        fetched[0]["done"] = false;
        fetched[0]["mine"] = mine;
        const std::shared_ptr<const FileVault> vault = vaultIn(dir.path() / "e");
        const std::filesystem::path note = vault->fileFor("f9-" + std::to_string(intact) + std::to_string(mine));
        noteStreamedAt(*vault, note, copy);
        fetched[0]["note"] = note.string();
        Recorder events;
        Saved saved;
        SharedSeen none;
        TorrentShelf checking(router, vault, localFiles(), "e", events.sink(), saved.sink(), none.sink(), asked.sink());
        checking.restore(fetched.dump());
        const auto ended = [&]() {
            return events.saw("f9", TransferStage::eNone);
        };
        CHECK(testutil::waitFor(ended));
        CHECK(std::filesystem::exists(copy) == intact);
        if (intact) {
            CHECK(testutil::waitFor([&]() { return saved.text().find("\"done\":true") != std::string::npos; }));
            CHECK(events.savedTo("f9") == copy);
            CHECK(itemOf(checking, "f9")->fetched && !itemOf(checking, "f9")->refused);
            CHECK(!itemOf(checking, "f9")->stopped);
            CHECK(events.saw("f9", TransferStage::eSeeding));
            CHECK(events.fetchingIn("f9", TransferState::eDone));
            CHECK(!streamedAt(*vault, note).has_value());
            CHECK((itemOf(checking, "f9")->seedUntilMs > nowMillis() + kAfterFetchSeedReach) == mine);
        } else {
            CHECK(testutil::waitFor([&]() {
                const std::optional<TorrentItem> item = itemOf(checking, "f9");
                return item && item->state.phase == i2p::TorrentPhase::eFailed;
            }));
            CHECK(saved.text().find("does not match") != std::string::npos);
            CHECK(itemOf(checking, "f9")->refused && !itemOf(checking, "f9")->fetched);
            CHECK(itemOf(checking, "f9")->stopped);
            CHECK(!checking.pass("f9").has_value());
        }
    }

    {
        nlohmann::json shorter = nlohmann::json::parse(sharerText);
        shorter[0]["kind"] = "fetch";
        shorter[0]["fileId"] = "f11";
        shorter[0]["path"] = (dir.path() / "shorter.bin").string();
        shorter[0]["done"] = false;
        shorter[0]["size"] = shared.size / 2;
        Recorder events;
        Saved saved;
        SharedSeen none;
        TorrentShelf checking(router, vaultIn(dir.path() / "g"), localFiles(), "g", events.sink(), saved.sink(), none.sink(), asked.sink());
        checking.restore(shorter.dump());
        CHECK(testutil::waitFor([&]() {
            const std::optional<TorrentItem> item = itemOf(checking, "f11");
            return item && item->state.phase == i2p::TorrentPhase::eFailed;
        }));
        CHECK(saved.text().find("not as long") != std::string::npos);
        CHECK(itemOf(checking, "f11")->refused);
        CHECK(!std::filesystem::exists(dir.path() / "shorter.bin.part"));
    }
    std::printf("TestTorrentShelf: an encrypted torrent longer than its file's size is refused\n");

    {
        const std::filesystem::path kept = dir.path() / "kept.bin";
        std::filesystem::copy_file(file, kept);
        nlohmann::json waiting = nlohmann::json::parse(sharerText);
        waiting[0]["kind"] = "fetch";
        waiting[0]["fileId"] = "w1";
        waiting[0]["path"] = kept.string();
        waiting[0]["torrent"] = "";
        waiting[0]["done"] = false;
        waiting[0]["ticket"]["infohash"] = std::string(40, 'b');
        Recorder events;
        Saved saved;
        SharedSeen none;
        TorrentShelf dropping(router, vaultIn(dir.path() / "w"), localFiles(), "w", events.sink(), saved.sink(), none.sink(), asked.sink());
        const std::filesystem::path fetched = dir.path() / "fetched.bin";
        std::filesystem::copy_file(file, fetched);
        nlohmann::json done = waiting[0];
        done["fileId"] = "w2";
        done["path"] = fetched.string();
        done["done"] = true;
        done["ticket"]["infohash"] = std::string(40, 'c');
        waiting.push_back(done);
        dropping.restore(waiting.dump());
        CHECK(dropping.drop("w1"));
        CHECK(std::filesystem::exists(kept));
        CHECK(dropping.drop("w2", true));
        CHECK(!std::filesystem::exists(fetched));
    }

    {
        Recorder events;
        Saved saved;
        SharedSeen seen;
        TorrentShelf stopping(router, vaultIn(dir.path() / "d"), localFiles(), "d", events.sink(), saved.sink(), seen.sink(), asked.sink());
        stopping.share("f3", "bob", file, "report.bin", freshKey());
        CHECK(stopping.drop("f3"));
        std::this_thread::sleep_for(kPollWindow);
        CHECK(!seen.told("f3"));
        CHECK(std::filesystem::exists(file));
    }

    {
        const std::filesystem::path lapse = dir.path() / "lapse.bin";
        std::filesystem::copy_file(file, lapse);
        Saved saved;
        SharedSeen seen;
        std::string lapsedText;
        {
            Recorder events;
            TorrentShelf sharing(router, vaultIn(dir.path() / "c"), localFiles(), "c", events.sink(), saved.sink(), seen.sink(), asked.sink());
            sharing.share("f2", "bob", lapse, "report.bin", freshKey());
            CHECK(testutil::waitFor([&]() { return events.saw("f2", TransferStage::eSeeding); }));
            CHECK(testutil::waitFor([&]() { return saved.text().find("\"f2\"") != std::string::npos; }));
            nlohmann::json lapsed = nlohmann::json::parse(saved.text());
            lapsed[0]["seedUntil"] = nowMillis() - 1;
            lapsedText = lapsed.dump();
        }
        Recorder events;
        TorrentShelf lapsing(router, vaultIn(dir.path() / "c"), localFiles(), "c", events.sink(), saved.sink(), seen.sink(), asked.sink());
        lapsing.restore(lapsedText);
        CHECK(testutil::waitFor([&]() { return events.saw("f2", TransferStage::eNotSeeded); }));
        CHECK(testutil::waitFor([&]() {
            const std::optional<TorrentItem> item = itemOf(lapsing, "f2");
            return item && item->state.phase == i2p::TorrentPhase::eStopped;
        }));
        CHECK(testutil::waitFor([&]() { return saved.text().find("\"stopped\":true") != std::string::npos; }));
        lapsing.seedAsked(seen.find("f2")->ticket.infoHash, "eve");
        CHECK(itemOf(lapsing, "f2")->state.phase == i2p::TorrentPhase::eStopped);
        std::printf("TestTorrentShelf: only the peer the file was shared with can ask to seed it\n");
        lapsing.seedAsked(seen.find("f2")->ticket.infoHash, "bob");
        CHECK(events.saw("f2", TransferStage::eSeeding));
        CHECK(testutil::waitFor([&]() {
            const std::optional<TorrentItem> item = itemOf(lapsing, "f2");
            return item && item->state.phase != i2p::TorrentPhase::eStopped && item->seedUntilMs > nowMillis();
        }));
        const std::optional<SharedFile> passed = lapsing.pass("f2");
        CHECK(passed.has_value() && passed->name == "report.bin" && !passed->ticket.key.empty());
        CHECK(passed->files.empty());
        CHECK(passed->ticket.infoHash == seen.find("f2")->ticket.infoHash);
        CHECK(passed->ticket.peers == seen.find("f2")->ticket.peers);
        lapsing.pause("f2");
        lapsing.seedAsked(seen.find("f2")->ticket.infoHash, "bob");
        CHECK(itemOf(lapsing, "f2")->state.phase == i2p::TorrentPhase::eStopped);
        lapsing.resume("f2");
        CHECK(itemOf(lapsing, "f2")->state.phase != i2p::TorrentPhase::eStopped);
        std::printf("TestTorrentShelf: a peer's ask to seed does not undo a pause\n");
        std::filesystem::remove(lapse);
        lapsing.seedAsked(seen.find("f2")->ticket.infoHash, "bob");
        CHECK(events.saw("f2", TransferStage::eFileMissing));
        CHECK(itemOf(lapsing, "f2")->state.phase == i2p::TorrentPhase::eStopped);
        lapsing.seedAgain("f2");
        const std::optional<TorrentItem> gone = itemOf(lapsing, "f2");
        CHECK(gone && gone->state.phase == i2p::TorrentPhase::eStopped);
        CHECK(lapsing.drop("f2"));
        lapsing.seedAsked(seen.find("f2")->ticket.infoHash, "bob");
        CHECK(!itemOf(lapsing, "f2").has_value());
        std::printf("TestTorrentShelf: an ask to seed a deleted or removed file starts nothing\n");
    }

    {
        const std::filesystem::path moved = dir.path() / "moved.bin";
        const std::filesystem::path placed = dir.path() / "placed.bin";
        const std::filesystem::path other = dir.path() / "other.bin";
        std::filesystem::copy_file(file, moved);
        std::ofstream(other, std::ios::binary) << std::string(std::filesystem::file_size(file), 'x');
        Recorder events;
        Saved saved;
        SharedSeen seen;
        TorrentShelf sharing(router, vaultIn(dir.path() / "m"), localFiles(), "m", events.sink(), saved.sink(), seen.sink(), asked.sink());
        sharing.share("m1", "bob", moved, "report.bin", freshKey());
        CHECK(testutil::waitFor([&]() { return events.saw("m1", TransferStage::eSeeding); }));
        CHECK(!events.fetchingIn("m1", TransferState::eDone));
        std::filesystem::rename(moved, placed);
        CHECK(testutil::waitFor([&]() { return events.saw("m1", TransferStage::eFileMissing); }, kDataCheckReach));
        CHECK(itemOf(sharing, "m1")->lost == DataLoss::eMissing);
        CHECK(failsWith([&]() { sharing.relocate("m1", dir.path()); }, LocalFailure::eFileUnreadable));
        sharing.relocate("m1", other);
        CHECK(testutil::waitFor([&]() { return events.saw("m1", TransferStage::eFileChanged); }));
        CHECK(itemOf(sharing, "m1")->lost == DataLoss::eChanged);
        sharing.relocate("m1", placed);
        CHECK(testutil::waitFor([&]() {
            const std::optional<TorrentItem> item = itemOf(sharing, "m1");
            return item && item->lost == DataLoss::eNone && item->state.phase != i2p::TorrentPhase::eStopped;
        }));
        CHECK(itemOf(sharing, "m1")->onDisk && itemOf(sharing, "m1")->verifiable);
        sharing.verify("m1");
        CHECK(itemOf(sharing, "m1")->checking);
        CHECK(testutil::waitFor([&]() {
            const std::optional<TorrentItem> item = itemOf(sharing, "m1");
            return item->matchedAtMs > 0 && item->state.phase != i2p::TorrentPhase::eStopped;
        }));
        sharing.pause("m1");
        CHECK(events.saw("m1", TransferStage::eNotSeeded));
        CHECK(itemOf(sharing, "m1")->state.phase == i2p::TorrentPhase::eStopped);
        std::filesystem::copy_file(placed, other, std::filesystem::copy_options::overwrite_existing);
        std::ofstream(placed, std::ios::binary | std::ios::in | std::ios::out) << 'x';
        sharing.verify("m1");
        CHECK(testutil::waitFor([&]() { return itemOf(sharing, "m1")->lost == DataLoss::eChanged; }));
        CHECK(itemOf(sharing, "m1")->state.phase == i2p::TorrentPhase::eStopped);
        std::filesystem::copy_file(other, placed, std::filesystem::copy_options::overwrite_existing);
        sharing.relocate("m1", placed);
        CHECK(testutil::waitFor([&]() { return itemOf(sharing, "m1")->lost == DataLoss::eNone; }));
        sharing.seedForever("m1", true);
        CHECK(itemOf(sharing, "m1")->endless && itemOf(sharing, "m1")->seedUntilMs == 0);
        sharing.seedForever("m1", false);
        CHECK(!itemOf(sharing, "m1")->endless && itemOf(sharing, "m1")->seedUntilMs > 0);
        sharing.pause("m1");
        sharing.resume("m1");
        CHECK(itemOf(sharing, "m1")->state.phase != i2p::TorrentPhase::eStopped);
        std::ofstream(placed, std::ios::binary | std::ios::app) << "more";
        CHECK(testutil::waitFor([&]() { return itemOf(sharing, "m1")->lost == DataLoss::eChanged; }, kDataCheckReach));
        sharing.drop("m1", true);
        CHECK(std::filesystem::exists(placed) && itemOf(sharing, "m1") == std::nullopt);
        std::printf("TestTorrentShelf: a shared file is checked, stopped and resumed; its removal keeps the file\n");
    }

    {
        Recorder events;
        Saved saved;
        SharedSeen seen;
        TorrentShelf plainShelf(router, vaultIn(dir.path() / "p"), localFiles(), "p", events.sink(), saved.sink(), seen.sink(), asked.sink());
        const std::filesystem::path empty = dir.path() / "empty.bin";
        std::ofstream(empty, std::ios::binary).close();
        plainShelf.seed("z1", empty);
        plainShelf.share("z2", "bob", empty, "empty.bin", freshKey());
        CHECK(testutil::waitFor([&]() {
            const std::optional<TorrentItem> item = itemOf(plainShelf, "z1");
            return item && item->state.phase == i2p::TorrentPhase::eFailed;
        }));
        CHECK(testutil::waitFor([&]() { return seen.told("z2"); }));
        CHECK(!seen.find("z2").has_value() && !itemOf(plainShelf, "z2").has_value());
        CHECK(plainShelf.drop("z1"));
        std::printf("TestTorrentShelf: a torrent the engine refuses fails alone, a share's chat is told\n");
        plainShelf.seed("s1", file);
        CHECK(itemOf(plainShelf, "s1")->preparing);
        CHECK(testutil::waitFor([&]() { return plainShelf.pass("s1").has_value(); }));
        const SharedFile passed = *plainShelf.pass("s1");
        CHECK(passed.ticket.key.empty() && passed.sha256 == toHex(sha256(plain)) && passed.size == kFileBytes);
        CHECK(passed.name == "report.bin");
        plainShelf.share("e1", "", file, "report.bin", freshKey());
        CHECK(testutil::waitFor([&]() { return !itemOf(plainShelf, "e1")->magnet.empty(); }));
        const TorrentItem sealed = *itemOf(plainShelf, "e1");
        CHECK(sealed.encrypted && sealed.magnet.find("&tr=") != std::string::npos);
        CHECK(sealed.magnet.find("&x.pe=") != std::string::npos);
        CHECK(!plainShelf.torrentFile("e1").empty() && plainShelf.pass("e1")->ticket.key.size() > 0);
        CHECK(plainShelf.drop("e1") == std::optional<std::string>(""));
        plainShelf.pause("s1");
        CHECK(itemOf(plainShelf, "s1")->state.phase == i2p::TorrentPhase::eStopped);
        plainShelf.resume("s1");
        CHECK(itemOf(plainShelf, "s1")->state.phase != i2p::TorrentPhase::eStopped);
        plainShelf.setSwitchedOff(true);
        CHECK(itemOf(plainShelf, "s1")->state.phase == i2p::TorrentPhase::eStopped);
        CHECK(!plainShelf.pass("s1").has_value());
        plainShelf.setSwitchedOff(false);
        CHECK(testutil::waitFor([&]() { return itemOf(plainShelf, "s1")->state.phase != i2p::TorrentPhase::eStopped; }));
        CHECK(plainShelf.pass("s1").has_value());
        const nlohmann::json json = torrentTicketToJson(passed.ticket);
        CHECK(!json.contains("key"));
        CHECK(torrentTicketFromJson(json).key.empty());
        const TorrentItem item = *itemOf(plainShelf, "s1");
        CHECK(!item.encrypted && item.own && item.peer.empty() && item.seedUntilMs == 0 && item.endless);
        plainShelf.seedForever("s1", false);
        CHECK(!itemOf(plainShelf, "s1")->endless && itemOf(plainShelf, "s1")->seedUntilMs > nowMillis());
        plainShelf.seedForever("s1", true);
        CHECK(itemOf(plainShelf, "s1")->endless && itemOf(plainShelf, "s1")->seedUntilMs == 0);
        CHECK(seen.told("s1") && !events.saw("s1", TransferStage::eEncrypting));

        {
            const nlohmann::json listedNow = nlohmann::json::parse(saved.text());
            const auto seeded = std::find_if(listedNow.begin(), listedNow.end(),
                [](const nlohmann::json& entry) { return entry.at("fileId") == "s1"; });
            CHECK(seeded != listedNow.end());
            nlohmann::json shorterPlain = nlohmann::json::array({*seeded});
            shorterPlain[0].erase("keys");
            shorterPlain[0]["kind"] = "fetch";
            shorterPlain[0]["fileId"] = "p11";
            shorterPlain[0]["path"] = (dir.path() / "plain-shorter.bin").string();
            shorterPlain[0]["done"] = false;
            shorterPlain[0]["forever"] = false;
            shorterPlain[0]["size"] = kFileBytes / 2;
            Recorder shorterEvents;
            Saved shorterSaved;
            SharedSeen none;
            TorrentShelf checking(router, vaultIn(dir.path() / "q"), localFiles(), "q", shorterEvents.sink(),
                shorterSaved.sink(), none.sink(), asked.sink());
            checking.restore(shorterPlain.dump());
            CHECK(testutil::waitFor([&]() {
                const std::optional<TorrentItem> item = itemOf(checking, "p11");
                return item && item->state.phase == i2p::TorrentPhase::eFailed;
            }));
            CHECK(shorterSaved.text().find("not as long") != std::string::npos);
            CHECK(!std::filesystem::exists(dir.path() / "plain-shorter.bin.part"));
        }
        std::printf("TestTorrentShelf: a plain torrent longer than its file's size is refused\n");

        const BuiltTorrent built = buildTorrent(file, {}, "report.bin");
        CHECK(bazarish::i2p::torrentHashText(built.infoHash) == passed.ticket.infoHash);
        CHECK(refusedAsListed([&]() { plainShelf.addTorrentFile("t1", built.content, dir.path() / "elsewhere"); }));
        CHECK(plainShelf.drop("s1") == std::optional<std::string>(""));
        CHECK(std::filesystem::exists(file));

        const std::filesystem::path folder = dir.path() / "downloads";
        std::filesystem::create_directories(folder);
        plainShelf.addTorrentFile("t1", built.content, folder);
        const TorrentItem fromFile = *itemOf(plainShelf, "t1");
        CHECK(fromFile.name == "report.bin" && fromFile.size == kFileBytes && !fromFile.own);
        CHECK(testutil::waitFor([&]() {
            const std::optional<TorrentItem> listed = itemOf(plainShelf, "t1");
            return listed && !listed->state.files.empty();
        }));
        CHECK(itemOf(plainShelf, "t1")->state.files.front().path == folder / "report.bin");
        CHECK_THROWS(plainShelf.addTorrentFile("t2", Bytes{'d', 'e'}, folder));
        CHECK(plainShelf.drop("t1"));
        CHECK(!std::filesystem::exists(folder / "report.bin.part"));

        const std::string hash = std::string(40, 'a');
        plainShelf.addMagnet("m1",
            "magnet:?xt=urn:btih:" + hash + "&dn=some%20name&tr=" + kTrackerB32 + "&tr=" + kTrackerByName,
            folder);
        CHECK(itemOf(plainShelf, "m1")->name == "some name");
        const i2p::TorrentMagnet again = i2p::parseTorrentMagnet(itemOf(plainShelf, "m1")->magnet);
        CHECK(i2p::torrentHashText(again.infoHash) == hash && again.name == "some name");
        CHECK(std::find(again.trackers.begin(), again.trackers.end(), kTrackerB32) != again.trackers.end());
        const std::string peer = std::string(52, 'a') + ".b32.i2p";
        plainShelf.addMagnet("m4", "magnet:?xt=urn:btih:" + std::string(40, 'c') + "&x.pe=" + peer + "&x.pe=host.i2p",
            folder);
        CHECK(saved.text().find(peer) != std::string::npos);
        CHECK(saved.text().find("host.i2p") == std::string::npos);
        CHECK(plainShelf.drop("m4"));
        const auto noteOf = [&saved](const std::string& id) {
            const nlohmann::json listed = nlohmann::json::parse(saved.text());
            const auto found = std::find_if(
                listed.begin(), listed.end(), [&id](const nlohmann::json& entry) { return entry.at("fileId") == id; });
            CHECK(found != listed.end());
            return found->at("note").get<std::string>();
        };
        plainShelf.addMagnet("m5", "magnet:?xt=urn:btih:" + std::string(40, 'd') + "&dn=song.mp3", folder);
        CHECK(!noteOf("m5").empty());
        CHECK(noteOf("m1").empty());
        CHECK(plainShelf.drop("m5"));
        const std::int64_t addedAt = itemOf(plainShelf, "m1")->addedAtMs;
        CHECK(addedAt > 0);
        CHECK(saved.text().find(kTrackerB32) != std::string::npos);
        CHECK(saved.text().find(kTrackerByName) == std::string::npos);
        CHECK(!plainShelf.pass("m1").has_value());
        CHECK(refusedAsListed([&]() {
            plainShelf.addMagnet("m2", "magnet:?xt=urn:btih:VKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVK", folder);
        }));
        CHECK_THROWS(plainShelf.addMagnet("m3", "magnet:?dn=nothing", folder));
        CHECK_THROWS(plainShelf.addMagnet("m3", "https://example.org/", folder));
        CHECK_THROWS(plainShelf.addMagnet("m3", "magnet:?xt=urn:btih:zz", folder));
        const std::string text = saved.text();
        CHECK(plainShelf.drop("m1"));

        Saved restoredSaved;
        TorrentShelf restored(router, vaultIn(dir.path() / "q"), localFiles(), "q", events.sink(), restoredSaved.sink(), seen.sink(), asked.sink());
        restored.restore(text);
        const std::optional<TorrentItem> back = itemOf(restored, "m1");
        CHECK(back && back->name == "some name" && !back->encrypted && back->peer.empty());
        CHECK(back->addedAtMs == addedAt);
    }

    const std::filesystem::path album = dir.path() / "album";
    std::filesystem::create_directories(album / "inner");
    const Bytes nested = randomBytes(kNestedBytes);
    std::ofstream(album / "inner" / "one.bin", std::ios::binary)
        .write(reinterpret_cast<const char*>(nested.data()), static_cast<std::streamsize>(nested.size()));
    std::filesystem::copy_file(file, album / "two.bin");
    const std::vector<FolderFile> albumFiles{{"inner/one.bin", kNestedBytes}, {"two.bin", kFileBytes}};
    Bytes albumBytes = nested;
    albumBytes.insert(albumBytes.end(), plain.begin(), plain.end());

    {
        Recorder events;
        Saved saved;
        SharedSeen seen;
        TorrentShelf sharer(router, vaultIn(dir.path() / "g"), localFiles(), "g", events.sink(), saved.sink(), seen.sink(), asked.sink());
        sharer.share("g1", "bob", album, "album", freshKey());
        CHECK(testutil::waitFor([&]() { return seen.find("g1").has_value(); }));
        const SharedFile folderShared = *seen.find("g1");
        CHECK(folderShared.files == albumFiles);
        CHECK(folderShared.size == albumBytes.size() && folderShared.sha256 == toHex(sha256(albumBytes)));
        CHECK(!folderShared.ticket.key.empty());
        const TorrentItem item = *itemOf(sharer, "g1");
        CHECK(item.folder && item.path == album && item.encrypted);
        CHECK(testutil::waitFor([&]() { return saved.text().find("inner/one.bin") != std::string::npos; }));
        const std::string sharedText = saved.text();
        CHECK(sharer.drop("g1"));
        CHECK(std::filesystem::exists(album / "two.bin"));

        for (const bool intact : {true, false}) {
            const std::filesystem::path copy = dir.path() / (intact ? "album-whole" : "album-spoilt");
            std::filesystem::copy(album, copy, std::filesystem::copy_options::recursive);
            if (!intact) {
                std::fstream spoil(copy / "two.bin", std::ios::binary | std::ios::in | std::ios::out);
                spoil.put('\0').put('\1');
            }
            nlohmann::json fetched = nlohmann::json::parse(sharedText);
            fetched[0]["kind"] = "fetch";
            fetched[0]["fileId"] = "g9";
            fetched[0]["path"] = copy.string();
            fetched[0]["done"] = false;
            Recorder fetchEvents;
            Saved fetchSaved;
            SharedSeen none;
            TorrentShelf checking(router, vaultIn(dir.path() / "h"), localFiles(), "h", fetchEvents.sink(), fetchSaved.sink(), none.sink(), asked.sink());
            checking.restore(fetched.dump());
            CHECK(testutil::waitFor([&]() { return fetchEvents.saw("g9", TransferStage::eNone); }));
            CHECK(std::filesystem::exists(copy) == intact);
            if (intact) {
                CHECK(testutil::waitFor([&]() { return fetchSaved.text().find("\"done\":true") != std::string::npos; }));
                const TorrentItem fetchedItem = *itemOf(checking, "g9");
                CHECK(fetchedItem.folder && fetchedItem.path == copy);
                CHECK(fetchedItem.state.files.size() == albumFiles.size());
                CHECK(fetchedItem.state.files.back().length == kFileBytes);
                const std::optional<SharedFile> passed = checking.pass("g9");
                CHECK(passed && toHex(passed->ticket.key.bytes()) == fetched[0]["ticket"]["key"].get<std::string>());
                CHECK(passed->ticket.infoHash == fetched[0]["ticket"]["infohash"].get<std::string>());
            }
        }
    }

    {
        const std::shared_ptr<const FileSource> lent = std::make_shared<const testutil::LocalTree>();
        const std::filesystem::path plainAlbum = dir.path() / "lent-plain";
        const std::filesystem::path sealedAlbum = dir.path() / "lent-sealed";
        std::filesystem::copy(album, plainAlbum, std::filesystem::copy_options::recursive);
        std::filesystem::copy(album, sealedAlbum, std::filesystem::copy_options::recursive);
        Recorder events;
        Saved saved;
        SharedSeen seen;
        {
            TorrentShelf lending(router, vaultIn(dir.path() / "l"), lent, "l", events.sink(), saved.sink(), seen.sink(), asked.sink());
            lending.seed("l1", pathFromUtf8(testutil::LocalTree::at(plainAlbum)));
            CHECK(testutil::waitFor([&]() { return lending.pass("l1").has_value(); }));
            const SharedFile seeded = *lending.pass("l1");
            CHECK(seeded.name == "lent-plain" && seeded.files == albumFiles && seeded.sha256 == toHex(sha256(albumBytes)));
            const BuiltTorrent built = buildTorrent(plainAlbum, albumFiles, "lent-plain");
            CHECK(i2p::torrentHashText(built.infoHash) == seeded.ticket.infoHash);
            lending.share("l2", "bob", pathFromUtf8(testutil::LocalTree::at(sealedAlbum)), "lent-sealed", freshKey());
            CHECK(testutil::waitFor([&]() { return seen.find("l2").has_value(); }));
            CHECK(seen.find("l2")->files == albumFiles && seen.find("l2")->sha256 == toHex(sha256(albumBytes)));
            CHECK(testutil::waitFor([&]() { return events.saw("l2", TransferStage::eSeeding); }));
            std::uintmax_t kept = 0;
            if (std::filesystem::exists(dir.path() / "l")) {
                for (const auto& entry : std::filesystem::recursive_directory_iterator(dir.path() / "l")) {
                    kept += entry.is_regular_file() ? entry.file_size() : 0;
                }
            }
            CHECK(kept < kNestedBytes);
            lending.verify("l2");
            CHECK(testutil::waitFor([&]() { return itemOf(lending, "l2")->matchedAtMs > 0; }));
            std::printf("TestTorrentShelf: a lent tree is seeded and checked where it is, nothing copied\n");
        }
        TorrentShelf reopened(router, vaultIn(dir.path() / "l"), lent, "l", events.sink(), saved.sink(), seen.sink(), asked.sink());
        reopened.restore(saved.text());
        for (const char* const id : {"l1", "l2"}) {
            CHECK(testutil::waitFor([&]() {
                const std::optional<TorrentItem> item = itemOf(reopened, id);
                return item && item->folder && item->onDisk && item->state.phase == i2p::TorrentPhase::eSeeding;
            }));
        }
        std::printf("TestTorrentShelf: a lent tree is seeded again after a restart\n");
        std::ofstream(plainAlbum / "two.bin", std::ios::binary | std::ios::in | std::ios::out) << 'x';
        std::filesystem::last_write_time(plainAlbum / "two.bin",
            std::filesystem::last_write_time(plainAlbum / "two.bin") + std::chrono::seconds(1));
        std::filesystem::rename(sealedAlbum, dir.path() / "lent-moved");
        CHECK(testutil::waitFor([&]() { return itemOf(reopened, "l1")->lost == DataLoss::eChanged; }, kDataCheckReach));
        CHECK(testutil::waitFor([&]() { return itemOf(reopened, "l2")->lost == DataLoss::eMissing; }, kDataCheckReach));
        CHECK(!itemOf(reopened, "l2")->onDisk);
        std::printf("TestTorrentShelf: a lent tree changed or moved away stops its seeding\n");
    }

    {
        Recorder events;
        Saved saved;
        SharedSeen seen;
        TorrentShelf plainShelf(router, vaultIn(dir.path() / "k"), localFiles(), "k", events.sink(), saved.sink(), seen.sink(), asked.sink());
        plainShelf.seed("s2", album);
        CHECK(testutil::waitFor([&]() { return plainShelf.pass("s2").has_value(); }));
        const SharedFile passed = *plainShelf.pass("s2");
        CHECK(passed.ticket.key.empty() && passed.name == "album" && passed.files == albumFiles);
        CHECK(passed.sha256 == toHex(sha256(albumBytes)));
        const BuiltTorrent built = buildTorrent(album, albumFiles, "album");
        CHECK(bazarish::i2p::torrentHashText(built.infoHash) == passed.ticket.infoHash);
        const std::string seededText = saved.text();
        CHECK(plainShelf.drop("s2"));
        {
            i2p::TorrentHostConfig config;
            const std::shared_ptr<i2p::TorrentHost> host = router.openTorrents(config, i2p::Keys::generate());
            i2p::TorrentAdd add;
            add.torrentFile = built.content;
            add.infoHash = built.infoHash;
            add.dataDir = album.parent_path();
            host->add(add);
            CHECK(i2p::readTorrentFile(host->torrentFile(built.infoHash)).infoHash == built.infoHash);
            CHECK(host->torrentFile(i2p::TorrentHash{}).empty());
            host->stop();
            const std::shared_ptr<i2p::TorrentHost> laying = router.openTorrents(config, i2p::Keys::generate());
            add.dataDir.clear();
            add.dataPath = dir.path() / "laid-out";
            add.layout = {{"one.bin", kFileBytes}};
            CHECK_THROWS(laying->add(add));
            laying->stop();
            std::printf("TestTorrentShelf: a layout takes only a torrent of one file\n");
        }

        const std::filesystem::path folder = dir.path() / "plain-downloads";
        std::filesystem::create_directories(folder);
        std::filesystem::copy(album, folder / "album", std::filesystem::copy_options::recursive);
        CHECK(failsWith([&]() { plainShelf.addTorrentFile("t3", built.content, folder); },
            LocalFailure::eFileUnwritable));
        CHECK(!itemOf(plainShelf, "t3").has_value() && std::filesystem::exists(folder / "album" / "two.bin"));
        std::printf("TestTorrentShelf: a .torrent never takes files already in the folder\n");

        nlohmann::json chatFetched = nlohmann::json::parse(seededText);
        CHECK(chatFetched.size() == 1);
        const std::string source = std::string(kB32Chars, 'a') + ".b32.i2p";
        chatFetched[0]["kind"] = "fetch";
        chatFetched[0]["done"] = true;
        chatFetched[0]["fileId"] = "t4";
        chatFetched[0]["ticket"]["peers"] = {source};
        Saved passedSaved;
        TorrentShelf passing(router, vaultIn(dir.path() / "r"), localFiles(), "r", events.sink(), passedSaved.sink(), seen.sink(), asked.sink());
        passing.restore(chatFetched.dump());
        CHECK(testutil::waitFor([&]() { return passing.pass("t4").has_value(); }));
        const SharedFile passedOn = *passing.pass("t4");
        CHECK(passedOn.ticket.peers.size() == 1 && passedOn.ticket.peers.front() != source);

        const std::filesystem::path weird = dir.path() / "weird";
        std::filesystem::create_directories(weird);
        std::filesystem::copy_file(file, weird / "a:b.bin");
        CHECK(failsWith([&]() { plainShelf.seed("s3", weird); }, LocalFailure::eFolderNames));

        const std::filesystem::path crowded = dir.path() / "crowded";
        std::filesystem::create_directories(crowded);
        for (std::size_t i = 0; i < kCrowdedFiles; ++i) {
            std::ofstream(crowded / (std::to_string(i) + std::string(kLongNameBytes, 'n'))) << 'x';
        }
        CHECK(failsWith([&]() { plainShelf.seed("s4", crowded); }, LocalFailure::eFolderTooBig));
        CHECK(failsWith([&]() { plainShelf.share("s4", "bob", crowded, "crowded", freshKey()); },
            LocalFailure::eFolderTooBig));
        CHECK(!itemOf(plainShelf, "s4").has_value());
    }

    {
        const auto listed = [](const std::vector<std::pair<std::string, std::uint64_t>>& items) {
            nlohmann::json json = nlohmann::json::array();
            for (const auto& [path, size] : items) {
                json.push_back({{"path", path}, {"size", size}});
            }
            return json;
        };
        CHECK(folderFilesFromJson(folderFilesToJson(albumFiles)) == albumFiles);
        const std::vector<FolderFile> escaped = folderFilesFromJson(listed({{"../../etc/passwd", 1}, {"a\\..\\b", 2}}));
        for (const FolderFile& one : escaped) {
            for (std::size_t start = 0; start <= one.path.size();) {
                const std::size_t end = std::min(one.path.find('/', start), one.path.size());
                const std::string part = one.path.substr(start, end - start);
                CHECK(!part.empty() && part != "." && part != "..");
                start = end + 1;
            }
        }
        CHECK_THROWS(folderFilesFromJson(nlohmann::json::array()));
        CHECK_THROWS(folderFilesFromJson(listed({{"a.bin", 0}})));
        CHECK_THROWS(folderFilesFromJson(listed({{"a.bin", 1}, {"A.BIN", 1}})));
        CHECK_THROWS(folderFilesFromJson(listed({{"a", 1}, {"a/b.bin", 1}})));
        CHECK_THROWS(folderFilesFromJson(listed({{"a/b.bin", 1}, {"a", 1}})));
        constexpr std::uint64_t kLargestSize = std::numeric_limits<std::uint64_t>::max();
        CHECK(folderSize(folderFilesFromJson(listed({{"a.bin", kLargestSize - 1}, {"b.bin", 1}}))) == kLargestSize);
        CHECK_THROWS(folderFilesFromJson(listed({{"a.bin", kLargestSize}, {"b.bin", 1}})));
    }

    {
        Recorder events;
        Saved saved;
        SharedSeen seen;
        const std::shared_ptr<const FileVault> vault = vaultIn(dir.path() / "r");
        TorrentShelf resending(router, vault, localFiles(), "r", events.sink(), saved.sink(), seen.sink(), asked.sink());
        const auto sentAgain = [&](const std::string& id, const std::function<void()>& send) {
            seen.forget(id);
            send();
            CHECK(testutil::waitFor([&]() { return seen.told(id); }));
            return seen.find(id);
        };

        const std::filesystem::path sent = dir.path() / "sent.bin";
        overwrite(sent, plain);
        const SecretBytes fileKey = freshKey();
        const auto sendFile = [&]() { resending.share("r1", "bob", sent, "sent.bin", fileKey); };
        const std::optional<SharedFile> first = sentAgain("r1", sendFile);
        CHECK(first && first->sha256 == toHex(sha256(plain)));
        const std::optional<SharedFile> unchanged = sentAgain("r1", sendFile);
        CHECK(unchanged && unchanged->sha256 == first->sha256 && unchanged->ticket.key == first->ticket.key);
        std::printf("TestTorrentShelf: a file sent again unchanged is shared as before\n");

        Bytes edited = plain;
        edited.back() ^= 1;
        overwrite(sent, edited);
        CHECK(!sentAgain("r1", sendFile).has_value());
        CHECK(events.failure("r1") == localCause(LocalFailure::eFileChanged));
        CHECK(!itemOf(resending, "r1").has_value());
        CHECK(sharedContent(*vault, vault->fileFor("r1"))->sha256 == first->sha256);
        std::printf("TestTorrentShelf: a file changed since it was sent is refused under its key\n");

        const std::filesystem::path folder = dir.path() / "resent-folder";
        std::filesystem::create_directories(folder);
        overwrite(folder / "one.bin", plain);
        overwrite(folder / "two.bin", plain);
        const SecretBytes folderKey = freshKey();
        const auto sendFolder = [&]() { resending.share("r2", "bob", folder, "resent-folder", folderKey); };
        CHECK(sentAgain("r2", sendFolder).has_value());
        CHECK(sentAgain("r2", sendFolder).has_value());
        overwrite(folder / "two.bin", edited);
        CHECK(!sentAgain("r2", sendFolder).has_value());
        CHECK(events.failure("r2") == localCause(LocalFailure::eFileChanged));
        std::printf("TestTorrentShelf: a folder changed since it was sent is refused under its key\n");

        const std::filesystem::path clip = dir.path() / "clip.bin";
        overwrite(clip, plain);
        const SecretBytes clipKey = freshKey();
        const std::filesystem::path stored = vault->fileFor("r3");
        const auto sendClip = [&]() {
            resending.shareStored("r3", "bob", [&]() { return localFiles()->stream(clip.string()); }, "clip.bin",
                clipKey, stored, true, TorrentReach::ePublic);
        };
        const std::optional<SharedFile> clipFirst = sentAgain("r3", sendClip);
        CHECK(clipFirst && clipFirst->sha256 == toHex(sha256(plain)));
        const Bytes storedBytes = readAll(stored);
        const std::filesystem::file_time_type storedAt = std::filesystem::last_write_time(stored);
        overwrite(clip, edited);
        const std::optional<SharedFile> fromStore = sentAgain("r3", sendClip);
        CHECK(fromStore && fromStore->sha256 == clipFirst->sha256 && fromStore->size == clipFirst->size);
        std::filesystem::remove(clip);
        const std::optional<SharedFile> sourceGone = sentAgain("r3", sendClip);
        CHECK(sourceGone && sourceGone->sha256 == clipFirst->sha256);
        CHECK(readAll(stored) == storedBytes && std::filesystem::last_write_time(stored) == storedAt);
        std::printf("TestTorrentShelf: a video sent again comes from its stored copy, its source unread\n");

        const std::filesystem::path copyFolder = dir.path() / "converted-job";
        std::filesystem::create_directories(copyFolder);
        const std::filesystem::path copy = copyFolder / "clip.mp4";
        overwrite(copy, plain);
        const SecretBytes copyKey = freshKey();
        const std::optional<SharedFile> fromCopy = sentAgain("r4", [&]() {
            resending.shareStored("r4", "bob",
                [&]() { return readThenRemove(localFiles()->stream(copy.string()), copy); }, "clip.mp4", copyKey,
                vault->fileFor("r4"), true, TorrentReach::ePublic);
        });
        CHECK(fromCopy && fromCopy->sha256 == toHex(sha256(plain)));
        const auto copyGoneBy = std::chrono::steady_clock::now() + kCopyRemovalWait;
        while (std::filesystem::exists(copyFolder) && std::chrono::steady_clock::now() < copyGoneBy) {
            std::this_thread::sleep_for(kCopyRemovalPoll);
        }
        CHECK(!std::filesystem::exists(copyFolder));
        CHECK(sentAgain("r4", [&]() {
            resending.shareStored("r4", "bob",
                [&]() { return readThenRemove(localFiles()->stream(copy.string()), copy); }, "clip.mp4", copyKey,
                vault->fileFor("r4"), true, TorrentReach::ePublic);
        }).has_value());
        std::printf("TestTorrentShelf: a converted copy is removed with its folder once stored\n");

        const std::filesystem::path storyCopy = vault->fileFor("r5");
        CHECK(sentAgain("r5", [&]() {
            resending.shareStored("r5", {}, [&]() { return localFiles()->stream(sent.string()); }, "story.mp4",
                freshKey(), storyCopy, true, TorrentReach::ePeersOnly);
        }).has_value());
        resending.release("r5");
        CHECK(!itemOf(resending, "r5").has_value() && hasStoredMedia(storyCopy));
        std::printf("TestTorrentShelf: a released share leaves its stored copy to the caller\n");
    }

    {
        const auto warmHosts = [&router]() {
            std::set<std::string> hosts;
            for (const i2p::LocalDestination& held : router.localDestinations()) {
                if (held.label == kWarmLabel && !held.closing) {
                    hosts.insert(held.host);
                }
            }
            return hosts;
        };
        i2p::TorrentPool pool(router, i2p::publicTorrentShape(kWarmLabel), kWarmDepth);
        const std::set<std::string> first = warmHosts();
        CHECK(pool.held() == kWarmDepth && first.size() == kWarmDepth);
        i2p::TorrentHostConfig wanted = i2p::publicTorrentShape("Fetched file");
        CHECK(pool.fits(wanted));
        i2p::TorrentHostConfig extraTracker = wanted;
        extraTracker.trackers.emplace_back(kTrackerByName);
        i2p::TorrentHostConfig otherPrivacy = wanted;
        otherPrivacy.privacy = i2p::Privacy::eMax;
        CHECK(!pool.fits(extraTracker) && !pool.fits(otherPrivacy));
        const i2p::OpenedTorrents taken = pool.take();
        CHECK(pool.held() == kWarmDepth && first.count(taken.host->host()) == 1);
        CHECK(taken.host->host() == i2p::routingHost(taken.keys.publicBase64(), false));
        router.retagTorrents(*taken.host, "Fetched file", "alice");
        const std::vector<i2p::LocalDestination> listed = router.localDestinations();
        CHECK(std::any_of(listed.begin(), listed.end(), [&taken](const i2p::LocalDestination& held) {
            return held.host == taken.host->host() && held.label == "Fetched file" && held.accountLabel == "alice";
        }));
        const i2p::OpenedTorrents next = pool.take();
        CHECK(next.host->host() != taken.host->host() && first.count(next.host->host()) == 1);
        next.host->stop();
        const std::set<std::string> beforeFlush = warmHosts();
        pool.flush();
        CHECK(pool.held() == kWarmDepth);
        CHECK(testutil::waitFor([&warmHosts]() { return warmHosts().size() == kWarmDepth; }));
        const std::set<std::string> afterFlush = warmHosts();
        CHECK(std::none_of(afterFlush.begin(), afterFlush.end(),
            [&beforeFlush](const std::string& host) { return beforeFlush.count(host) > 0; }));
        taken.host->stop();
        std::printf("TestTorrentShelf: a warm torrent pool hands out its oldest host and opens another\n");
    }

    const std::shared_ptr<i2p::TorrentHost> outliving = router.openTorrents({}, i2p::Keys::generate());
    router.stop();
    CHECK(outliving->states().empty());
    outliving->stop();
    std::printf("TestTorrentShelf: a torrent host is asked after its router stopped\n");
    std::fprintf(stderr, "TestTorrentShelf passed\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
