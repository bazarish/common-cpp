// Bazarish project (c) 2026
#include "TorrentShelf.hpp"

#include "FailureCause.hpp"
#include "TorrentBuild.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/Clock.hpp>
#include <bazarish/Crypto.hpp>
#include <bazarish/I2p.hpp>
#include <bazarish/I2pTorrents.hpp>

#include "TestUtil.hpp"

#include <cstdio>
#include <functional>
#include <fstream>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

using namespace bazarish;
using namespace bazarish::client;

namespace {

constexpr std::size_t kFileBytes = 600 * 1024;
constexpr std::int64_t kHourMs = 60 * 60 * 1000;
// Longer than one poll of the shelf.
constexpr std::chrono::seconds kPollWindow{3};
constexpr char kTrackerB32[] = "http://w7tpbzncbcocrqtwwm3nezhnnsw4ozadvi2hmvzdhrqzfxfum7wa.b32.i2p/a";
constexpr char kTrackerByName[] = "http://tracker.example.i2p/a";

std::optional<TorrentItem> itemOf(TorrentShelf& shelf, const std::string& id)
{
    for (const TorrentItem& item : shelf.items()) {
        if (item.id == id) {
            return item;
        }
    }
    return std::nullopt;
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

private:
    std::mutex mutex_;
    std::vector<TransferEvent> events_;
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
    CHECK(router.capabilities().torrents);

    Recorder sharerEvents;
    Saved sharerSaved;
    SharedFile shared;
    std::string sharerText;
    {
        SharedSeen seen;
        TorrentShelf sharer(router, dir.path() / "a", "a", sharerEvents.sink(), sharerSaved.sink(), seen.sink());
        sharer.share("f1", "bob", file, "report.bin", nowMillis() + kHourMs);
        CHECK(sharerEvents.saw("f1", TransferStage::eEncrypting));
        CHECK(testutil::waitFor([&]() { return seen.find("f1").has_value(); }));
        shared = *seen.find("f1");
        CHECK(shared.size == kFileBytes);
        CHECK(shared.sha256 == toHex(sha256(plain)));
        CHECK(shared.ticket.peers.size() == 1);
        CHECK(testutil::waitFor([&]() { return sharerEvents.saw("f1", TransferStage::eWaiting); }));
        const TorrentTicket again = torrentTicketFromJson(torrentTicketToJson(shared.ticket));
        CHECK(again.infoHash == shared.ticket.infoHash && again.key == shared.ticket.key
            && again.peers == shared.ticket.peers && again.untilMs == shared.ticket.untilMs);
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
        TorrentShelf fetcher(router, dir.path() / "b", "b", events.sink(), saved.sink(), none.sink());
        const std::filesystem::path dest = dir.path() / "copy.bin";
        const std::filesystem::path part = std::filesystem::path(dest).concat(".part");
        fetcher.fetch("f1", "alice", shared.ticket, "report.bin", shared.sha256, shared.size, dest);
        CHECK(events.saw("f1", TransferStage::eConnecting));
        std::ofstream(part, std::ios::binary) << "partial";
        CHECK(saved.text().find("\"fetch\"") != std::string::npos);
        CHECK(refusedAsListed([&]() {
            fetcher.fetch("f8", "alice", shared.ticket, "report.bin", shared.sha256, shared.size, dest);
        }));
        CHECK(fetcher.drop("f1") == std::optional<std::string>("alice"));
        CHECK(!std::filesystem::exists(part));
        CHECK(saved.text() == "[]");
        CHECK(!fetcher.drop("f1"));
    }

    {
        Recorder events;
        Saved saved;
        SharedSeen none;
        TorrentShelf restored(router, dir.path() / "a", "a", events.sink(), saved.sink(), none.sink());
        restored.restore(sharerText);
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
        TorrentShelf refusing(router, dir.path() / "f", "f", events.sink(), saved.sink(), seen.sink());
        refusing.share("f4", "bob", locked, "locked.bin", nowMillis() + kHourMs);
        CHECK(testutil::waitFor([&]() { return seen.told("f4"); }));
        CHECK(!seen.find("f4").has_value());
        CHECK(!refusing.drop("f4"));
        std::filesystem::permissions(locked, std::filesystem::perms::owner_all);
    }

    for (const bool intact : {true, false}) {
        const std::filesystem::path copy = dir.path() / (intact ? "whole.bin" : "spoilt.bin");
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
        Recorder events;
        Saved saved;
        SharedSeen none;
        TorrentShelf checking(router, dir.path() / "e", "e", events.sink(), saved.sink(), none.sink());
        checking.restore(fetched.dump());
        const auto ended = [&]() {
            return events.saw("f9", TransferStage::eNone);
        };
        CHECK(testutil::waitFor(ended));
        CHECK(std::filesystem::exists(copy) == intact);
        if (intact) {
            CHECK(testutil::waitFor([&]() { return saved.text().find("\"done\":true") != std::string::npos; }));
        } else {
            CHECK(testutil::waitFor([&]() {
                const std::optional<TorrentItem> item = itemOf(checking, "f9");
                return item && item->state.phase == i2p::TorrentPhase::eFailed;
            }));
            CHECK(saved.text().find("does not match") != std::string::npos);
            CHECK(!checking.pass("f9", nowMillis() + kHourMs).has_value());
        }
    }

    {
        Recorder events;
        Saved saved;
        SharedSeen seen;
        TorrentShelf stopping(router, dir.path() / "d", "d", events.sink(), saved.sink(), seen.sink());
        stopping.share("f3", "bob", file, "report.bin", nowMillis() + kHourMs);
        CHECK(stopping.drop("f3"));
        std::this_thread::sleep_for(kPollWindow);
        CHECK(!seen.told("f3"));
        CHECK(std::filesystem::exists(file));
    }

    {
        Recorder events;
        Saved saved;
        SharedSeen seen;
        TorrentShelf lapsing(router, dir.path() / "c", "c", events.sink(), saved.sink(), seen.sink());
        lapsing.share("f2", "bob", file, "report.bin", nowMillis() - 1);
        CHECK(testutil::waitFor([&]() { return seen.find("f2").has_value(); }));
        CHECK(testutil::waitFor([&]() {
            const std::optional<TorrentItem> item = itemOf(lapsing, "f2");
            return item && item->state.phase == i2p::TorrentPhase::eStopped;
        }));
        CHECK(testutil::waitFor([&]() { return saved.text().find("\"stopped\":true") != std::string::npos; }));
        CHECK(std::filesystem::exists(file));
        const std::optional<SharedFile> passed = lapsing.pass("f2", nowMillis() + kHourMs);
        CHECK(passed.has_value() && passed->name == "report.bin" && !passed->ticket.key.empty());
        CHECK(passed->ticket.infoHash == seen.find("f2")->ticket.infoHash);
        CHECK(passed->ticket.peers.size() == 1 && passed->ticket.peers != seen.find("f2")->ticket.peers);
        const std::optional<TorrentItem> again = itemOf(lapsing, "f2");
        CHECK(again && again->state.phase != i2p::TorrentPhase::eStopped && again->encrypted && again->own);
    }

    {
        Recorder events;
        Saved saved;
        SharedSeen seen;
        TorrentShelf plainShelf(router, dir.path() / "p", "p", events.sink(), saved.sink(), seen.sink());
        plainShelf.seed("s1", file);
        CHECK(itemOf(plainShelf, "s1")->preparing);
        CHECK(testutil::waitFor([&]() { return plainShelf.pass("s1", nowMillis() + kHourMs).has_value(); }));
        const SharedFile passed = *plainShelf.pass("s1", nowMillis() + kHourMs);
        CHECK(passed.ticket.key.empty() && passed.sha256 == toHex(sha256(plain)) && passed.size == kFileBytes);
        CHECK(passed.name == "report.bin");
        const nlohmann::json json = torrentTicketToJson(passed.ticket);
        CHECK(!json.contains("key"));
        CHECK(torrentTicketFromJson(json).key.empty());
        const TorrentItem item = *itemOf(plainShelf, "s1");
        CHECK(!item.encrypted && item.own && item.peer.empty() && item.seedUntilMs == 0);
        CHECK(!seen.told("s1") && !events.saw("s1", TransferStage::eEncrypting));

        const BuiltTorrent built = buildTorrent(file, "report.bin");
        CHECK(bazarish::i2p::torrentHashText(built.infoHash) == passed.ticket.infoHash);
        CHECK(refusedAsListed([&]() { plainShelf.addTorrentFile("t1", built.content, dir.path()); }));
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
        CHECK(itemOf(plainShelf, "t1")->state.files.front() == folder / "report.bin");
        CHECK_THROWS(plainShelf.addTorrentFile("t2", Bytes{'d', 'e'}, folder));
        CHECK(plainShelf.drop("t1"));
        CHECK(!std::filesystem::exists(folder / "report.bin.part"));

        const std::string hash = std::string(40, 'a');
        plainShelf.addMagnet("m1",
            "magnet:?xt=urn:btih:" + hash + "&dn=some%20name&tr=" + kTrackerB32 + "&tr=" + kTrackerByName,
            folder);
        CHECK(itemOf(plainShelf, "m1")->name == "some name");
        const std::int64_t addedAt = itemOf(plainShelf, "m1")->addedAtMs;
        CHECK(addedAt > 0);
        CHECK(saved.text().find(kTrackerB32) != std::string::npos);
        CHECK(saved.text().find(kTrackerByName) == std::string::npos);
        CHECK(!plainShelf.pass("m1", nowMillis() + kHourMs).has_value());
        CHECK(refusedAsListed([&]() {
            plainShelf.addMagnet("m2", "magnet:?xt=urn:btih:VKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVK", folder);
        }));
        CHECK_THROWS(plainShelf.addMagnet("m3", "magnet:?dn=nothing", folder));
        CHECK_THROWS(plainShelf.addMagnet("m3", "https://example.org/", folder));
        CHECK_THROWS(plainShelf.addMagnet("m3", "magnet:?xt=urn:btih:zz", folder));
        const std::string text = saved.text();
        CHECK(plainShelf.drop("m1"));

        Saved restoredSaved;
        TorrentShelf restored(router, dir.path() / "q", "q", events.sink(), restoredSaved.sink(), seen.sink());
        restored.restore(text);
        const std::optional<TorrentItem> back = itemOf(restored, "m1");
        CHECK(back && back->name == "some name" && !back->encrypted && back->peer.empty());
        CHECK(back->addedAtMs == addedAt);
    }

    router.stop();
    std::fprintf(stderr, "TestTorrentShelf passed\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
