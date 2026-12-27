// Bazarish project (c) 2026
#include <bazarish/Bytes.hpp>
#include <bazarish/I2p.hpp>
#include <bazarish/Log.hpp>

#include "TestUtil.hpp"

#include <Crypto.h>
#include <Identity.h>
#include <RouterInfo.h>
#include <version.h>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <future>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace fs = std::filesystem;
namespace i2pd = ::i2p;
using namespace bazarish;

namespace {

constexpr int kRouters = 3;
constexpr int kPort = 20000;
constexpr std::size_t kIvBytes = 16;
constexpr std::chrono::milliseconds kAtOnce{500};
constexpr char kMainNetId[] = "2";
constexpr char kFailed[] = "Reseed: Failed to reseed from ";

Bytes routerRecord(const bool addressed)
{
    const auto keys = i2pd::data::PrivateKeys::CreateRandomKeys();
    i2pd::data::LocalRouterInfo info;
    info.SetRouterIdentity(keys.GetPublic());
    info.SetProperty("netId", kMainNetId);
    info.SetProperty("router.version", I2P_VERSION);
    if (addressed) {
        i2pd::crypto::X25519Keys staticKey;
        staticKey.GenerateKeys();
        const Bytes iv = randomBytes(kIvBytes);
        info.AddNTCP2Address(staticKey.GetPublicKey(), iv.data(), kPort, i2pd::data::RouterInfo::AddressCaps::eV4);
    }
    info.CreateBuffer(keys);
    return Bytes(info.GetBuffer(), info.GetBuffer() + info.GetBufferLen());
}

bool reseedFailed(const fs::path& dir, const bool addressed)
{
    fs::create_directories(dir);
    std::vector<Bytes> records;
    for (int i = 0; i < kRouters; ++i) {
        records.push_back(routerRecord(addressed));
    }
    const Bytes archive = bazarish::i2p::packReseedSu3(records, "bazarish@example");
    bazarish::i2p::RouterConfig config;
    config.dataDir = dir / "router";
    config.reseedFile = dir / "seeds.su3";
    std::ofstream(config.reseedFile, std::ios::binary)
        .write(reinterpret_cast<const char*>(archive.data()), static_cast<std::streamsize>(archive.size()));

    bool failed = false;
    log::setTap([&failed](const log::Level, const std::string_view, const std::string_view message) {
        failed = failed || message.find(kFailed) != std::string_view::npos;
    });
    {
        bazarish::i2p::Router router(config);
        router.start();
    }
    log::setTap({});
    return failed;
}

class ReseedServer {
public:
    ReseedServer()
        : acceptor_(loop_, Tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0))
    {
        take();
        thread_ = std::thread([this]() { loop_.run(); });
    }

    ~ReseedServer()
    {
        loop_.stop();
        thread_.join();
    }

    std::string url() const
    {
        return "https://127.0.0.1:" + std::to_string(acceptor_.local_endpoint().port()) + "/i2pseeds.su3";
    }

    void hold() { holding_ = true; }
    bool holds() const { return held_.load(); }

    void letGo()
    {
        boost::asio::post(loop_, [this]() {
            holding_ = false;
            taken_.clear();
        });
    }

private:
    using Tcp = boost::asio::ip::tcp;

    void take()
    {
        acceptor_.async_accept([this](const boost::system::error_code& error, Tcp::socket socket) {
            if (error) {
                return;
            }
            if (holding_) {
                taken_.push_back(std::move(socket));
                held_ = true;
            }
            take();
        });
    }

    boost::asio::io_context loop_;
    Tcp::acceptor acceptor_;
    std::vector<Tcp::socket> taken_;
    std::atomic<bool> holding_{false};
    std::atomic<bool> held_{false};
    std::thread thread_;
};

void testRunningAnswersWhileARouterReseeds(const fs::path& dir)
{
    fs::create_directories(dir);
    ReseedServer server;
    bazarish::i2p::RouterConfig config;
    config.dataDir = dir / "router";
    config.reseedFile = server.url();
    bazarish::i2p::Router router(config);
    CHECK(router.running());
    router.stop();
    CHECK(!router.running());

    server.hold();
    std::thread starting([&router]() { router.start(); });
    const bool reseeding = testutil::waitFor([&server]() { return server.holds(); });
    std::future<bool> running = std::async(std::launch::async, [&router]() { return router.running(); });
    const bool atOnce = running.wait_for(kAtOnce) == std::future_status::ready;
    server.letGo();
    starting.join();
    CHECK(reseeding);
    CHECK(atOnce);
    CHECK(!running.get());
    CHECK(router.running());
}

}  // namespace

int main()
try {
    const testutil::ScratchDir scratch("reseed-rejected");
    bazarish::i2p::setI2pLogLevel(bazarish::i2p::I2pLogLevel::eWarn);
    CHECK(reseedFailed(scratch.path() / "rejected", false));
    CHECK(!reseedFailed(scratch.path() / "accepted", true));
    testRunningAnswersWhileARouterReseeds(scratch.path() / "reseeding");
    std::printf("TestReseedRejected passed\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
