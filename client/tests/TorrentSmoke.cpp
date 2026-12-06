// Bazarish project (c) 2026
#include "FileVault.hpp"
#include "TorrentBuild.hpp"
#include "TorrentShelf.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/I2p.hpp>
#include <bazarish/I2pTorrents.hpp>
#include <bazarish/SecretBytes.hpp>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <atomic>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <thread>

using namespace std::chrono;
using namespace bazarish;

namespace {

constexpr seconds kRouterWait{600};
constexpr seconds kReportEvery{10};

const char* phaseName(const i2p::TorrentPhase phase)
{
    switch (phase) {
    case i2p::TorrentPhase::eFetchingInfo:
        return "info";
    case i2p::TorrentPhase::eChecking:
        return "checking";
    case i2p::TorrentPhase::eDownloading:
        return "downloading";
    case i2p::TorrentPhase::eSeeding:
        return "seeding";
    case i2p::TorrentPhase::eStopped:
        return "stopped";
    case i2p::TorrentPhase::eFailed:
        return "failed";
    }
    return "?";
}

std::unique_ptr<i2p::Router> startRouter(const std::string& dir)
{
    i2p::RouterConfig config;
    config.dataDir = dir;
    auto router = std::make_unique<i2p::Router>(config);
    if (!router->running()) {
        router->start();
    }
    std::printf("[torrent] waiting for the router\n");
    if (!router->waitReady(kRouterWait)) {
        std::printf("[torrent] router not ready\n");
        std::exit(EXIT_FAILURE);
    }
    return router;
}

const client::TorrentShelf::AskSeedFn noAsk = [](const std::string&, const std::string&) {};

void report(const i2p::TorrentHost& host, const steady_clock::time_point start)
{
    for (const i2p::TorrentState& state : host.states()) {
        std::printf("[torrent] t=%llds %s left=%llu/%llu down=%llu up=%llu rate=%llu/%llu conns=%d %s\n",
            static_cast<long long>(duration_cast<seconds>(steady_clock::now() - start).count()),
            phaseName(state.phase), static_cast<unsigned long long>(state.left),
            static_cast<unsigned long long>(state.length),
            static_cast<unsigned long long>(state.downloaded),
            static_cast<unsigned long long>(state.uploaded),
            static_cast<unsigned long long>(state.downloadRate),
            static_cast<unsigned long long>(state.uploadRate), state.connections,
            state.error.c_str());
    }
    std::fflush(stdout);
}

void reportShelf(bazarish::client::TorrentShelf& shelf, const steady_clock::time_point start)
{
    for (const client::TorrentItem& item : shelf.items()) {
        std::printf("[torrent] t=%llds %s %s size=%llu progress=%.3f down=%llu up=%llu conns=%d %s\n",
            static_cast<long long>(duration_cast<seconds>(steady_clock::now() - start).count()),
            item.preparing ? "preparing" : phaseName(item.state.phase), item.name.c_str(),
            static_cast<unsigned long long>(item.size),
            item.state.length > 0
                ? static_cast<double>(item.state.length - item.state.left) / static_cast<double>(item.state.length)
                : 0.0,
            static_cast<unsigned long long>(item.state.downloadRate),
            static_cast<unsigned long long>(item.state.uploadRate), item.state.connections,
            item.state.error.c_str());
    }
    std::fflush(stdout);
}

}  // namespace

// torrent_smoke share <routerDir> <vaultDir> <file|folder> <ticket.json>
// torrent_smoke take <routerDir> <vaultDir> <ticket.json> <dest>
// torrent_smoke seed-plain <routerDir> <vaultDir> <file>
// torrent_smoke magnet <routerDir> <vaultDir> <magnet> <folder>
// torrent_smoke seed <routerDir> <file>
// torrent_smoke fetch <routerDir> <torrent|-> <infohash> <keyhex> <peer.b32.i2p> <out> <size>
SecretBytes freshKey()
{
    return SecretBytes(bazarish::randomBytes(bazarish::client::kTorrentKeyBytes));
}

std::shared_ptr<const client::FileVault> vaultAt(const std::filesystem::path& dir)
{
    return std::make_shared<const client::FileVault>(dir, freshKey());
}

int main(int argc, char** argv)
{
    const std::string mode = argc > 1 ? argv[1] : "";
    const auto start = steady_clock::now();
    if (mode == "share" && argc == 6) {
        const auto router = startRouter(argv[2]);
        const std::string out = argv[5];
        client::TorrentShelf shelf(*router, vaultAt(argv[3]), client::localFiles(), "torrent smoke", [](const client::TransferEvent&) {},
            [](const std::string&) {},
            [out](const std::string&, const std::optional<client::SharedFile>& shared) {
                if (!shared) {
                    std::printf("[torrent] not shared\n");
                    std::exit(EXIT_FAILURE);
                }
                const nlohmann::json ticket{{"ticket", client::torrentTicketToJson(shared->ticket)},
                    {"name", shared->name}, {"sha256", shared->sha256}, {"size", shared->size},
                    {"files", client::folderFilesToJson(shared->files)}};
                std::ofstream(out) << ticket.dump();
                std::printf("[torrent] shared files=%zu size=%llu\n", shared->files.size(),
                    static_cast<unsigned long long>(shared->size));
            },
            noAsk);
        const std::filesystem::path path = argv[4];
        shelf.share("s", "peer", path, path.filename().string(), freshKey());
        for (;;) {
            reportShelf(shelf, start);
            std::this_thread::sleep_for(kReportEvery);
        }
    }
    if (mode == "take" && argc == 6) {
        const auto router = startRouter(argv[2]);
        std::ifstream in(argv[4]);
        const nlohmann::json ticket = nlohmann::json::parse(in);
        std::atomic<int> ended{0};
        client::TorrentShelf shelf(*router, vaultAt(argv[3]), client::localFiles(), "torrent smoke",
            [&ended](const client::TransferEvent& event) {
                if (event.state == client::TransferState::eDone) {
                    ended = 1;
                } else if (event.state == client::TransferState::eFailed) {
                    std::printf("[torrent] failed: %s\n", event.error.c_str());
                    ended = 2;
                }
            },
            [](const std::string&) {}, [](const std::string&, const std::optional<client::SharedFile>&) {}, noAsk);
        shelf.fetch("f", "peer", client::torrentTicketFromJson(ticket.at("ticket")),
            ticket.at("name").get<std::string>(), ticket.at("sha256").get<std::string>(),
            ticket.at("size").get<std::uint64_t>(),
            ticket.at("files").empty() ? std::vector<client::FolderFile>()
                                       : client::folderFilesFromJson(ticket.at("files")),
            argv[5], false);
        while (ended == 0) {
            reportShelf(shelf, start);
            std::this_thread::sleep_for(kReportEvery);
        }
        std::printf("[torrent] %s t=%llds\n", ended == 1 ? "done" : "failed",
            static_cast<long long>(duration_cast<seconds>(steady_clock::now() - start).count()));
        return ended == 1 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (mode == "seed-plain" && argc == 5) {
        const auto router = startRouter(argv[2]);
        client::TorrentShelf shelf(*router, vaultAt(argv[3]), client::localFiles(), "torrent smoke", [](const client::TransferEvent&) {},
            [](const std::string&) {}, [](const std::string&, const std::optional<client::SharedFile>&) {}, noAsk);
        shelf.seed("s", argv[4]);
        bool told = false;
        for (;;) {
            if (!told) {
                if (const auto shared = shelf.pass("s")) {
                    std::printf("[torrent] magnet=magnet:?xt=urn:btih:%s peer=%s\n",
                        shared->ticket.infoHash.c_str(), shared->ticket.peers.front().c_str());
                    told = true;
                }
            }
            reportShelf(shelf, start);
            std::this_thread::sleep_for(kReportEvery);
        }
    }
    if (mode == "magnet" && argc == 6) {
        const auto router = startRouter(argv[2]);
        client::TorrentShelf shelf(*router, vaultAt(argv[3]), client::localFiles(), "torrent smoke", [](const client::TransferEvent&) {},
            [](const std::string&) {}, [](const std::string&, const std::optional<client::SharedFile>&) {}, noAsk);
        shelf.addMagnet("m", argv[4], argv[5]);
        for (;;) {
            reportShelf(shelf, start);
            const auto items = shelf.items();
            if (!items.empty() && items.front().state.phase == i2p::TorrentPhase::eSeeding
                && items.front().state.left == 0 && items.front().state.length > 0) {
                std::printf("[torrent] done\n");
                return EXIT_SUCCESS;
            }
            std::this_thread::sleep_for(kReportEvery);
        }
    }
    if (mode == "seed" && argc == 4) {
        const auto router = startRouter(argv[2]);
        const std::filesystem::path file = argv[3];
        const SecretBytes key(randomBytes(client::kTorrentKeyBytes));
        const client::TorrentCipher cipher(key);
        const client::BuiltTorrent built = client::buildTorrent(
            file, {}, client::encryptedTorrentName(key, file.filename().string()), cipher);
        std::ofstream(file.string() + ".torrent", std::ios::binary)
            .write(reinterpret_cast<const char*>(built.content.data()),
                static_cast<std::streamsize>(built.content.size()));
        i2p::TorrentHostConfig config;
        config.label = "torrent smoke seed";
        const auto host = router->openTorrents(config, i2p::Keys::generate());
        i2p::TorrentAdd add;
        add.torrentFile = built.content;
        add.infoHash = built.infoHash;
        add.dataPath = file.parent_path();
        add.layout = {{file.filename(), std::filesystem::file_size(file)}};
        add.cipher = [&cipher](const std::uint64_t offset, const ByteBuffer data) { cipher.apply(offset, data); };
        host->add(add);
        std::printf("[torrent] host=%s infohash=%s key=%s\n", host->host().c_str(),
            i2p::torrentHashText(built.infoHash).c_str(), toHex(key.bytes()).c_str());
        for (;;) {
            report(*host, start);
            std::this_thread::sleep_for(kReportEvery);
        }
    }
    if (mode == "fetch" && argc == 9) {
        const auto router = startRouter(argv[2]);
        const SecretBytes key(fromHex(argv[5]));
        const client::TorrentCipher cipher(key);
        i2p::TorrentHostConfig config;
        config.label = "torrent smoke fetch";
        const auto host = router->openTorrents(config, i2p::Keys::generate());
        i2p::TorrentAdd add;
        if (std::string(argv[3]) != "-") {
            std::ifstream in(argv[3], std::ios::binary);
            add.torrentFile = Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
        }
        add.infoHash = i2p::torrentHashFromText(argv[4]);
        const std::filesystem::path dest = argv[7];
        add.dataPath = dest.parent_path();
        add.layout = {{dest.filename(), std::stoull(argv[8])}};
        add.cipher = [&cipher](const std::uint64_t offset, const ByteBuffer data) { cipher.apply(offset, data); };
        add.peers = {argv[6]};
        host->add(add);
        std::printf("[torrent] host=%s\n", host->host().c_str());
        for (;;) {
            report(*host, start);
            const auto states = host->states();
            if (!states.empty() && states.front().phase == i2p::TorrentPhase::eSeeding
                && states.front().left == 0) {
                const auto name = client::decryptedTorrentName(key, states.front().name);
                std::printf("[torrent] done, name=%s\n", name ? name->c_str() : "?");
                return EXIT_SUCCESS;
            }
            host->connect(add.infoHash, add.peers);
            std::this_thread::sleep_for(kReportEvery);
        }
    }
    std::fprintf(stderr, "usage: torrent_smoke seed|fetch ...\n");
    return EXIT_FAILURE;
}
