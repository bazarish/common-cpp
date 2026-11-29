// Bazarish project (c) 2026
#include "TorrentShelf.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/Clock.hpp>
#include <bazarish/Crypto.hpp>
#include <bazarish/I2p.hpp>

#include "TestUtil.hpp"

#include <cstdio>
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
        fetcher.fetch("f1", "alice", shared.ticket, shared.sha256, shared.size, dest);
        CHECK(events.saw("f1", TransferStage::eConnecting));
        std::ofstream(part, std::ios::binary) << "partial";
        CHECK(saved.text().find("\"fetch\"") != std::string::npos);
        CHECK(fetcher.drop("f1"));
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
            CHECK(testutil::waitFor([&]() { return saved.text() == "[]"; }));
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
        CHECK(testutil::waitFor([&]() { return saved.text() == "[]"; }));
        CHECK(std::filesystem::exists(file));
    }

    router.stop();
    std::fprintf(stderr, "TestTorrentShelf passed\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
