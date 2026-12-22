// Bazarish project (c) 2026
#include <bazarish/Bytes.hpp>
#include <bazarish/I2p.hpp>
#include <bazarish/Log.hpp>

#include "TestUtil.hpp"

#include <Identity.h>
#include <RouterInfo.h>
#include <version.h>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;
namespace i2pd = ::i2p;
using namespace bazarish;

namespace {

constexpr int kRouters = 3;
constexpr int kPort = 20000;
constexpr std::size_t kStaticKeyBytes = 32;
constexpr std::size_t kIvBytes = 16;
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
        const Bytes staticKey = randomBytes(kStaticKeyBytes);
        const Bytes iv = randomBytes(kIvBytes);
        info.AddNTCP2Address(staticKey.data(), iv.data(), kPort, i2pd::data::RouterInfo::AddressCaps::eV4);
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

}  // namespace

int main()
try {
    const testutil::ScratchDir scratch("reseed-rejected");
    bazarish::i2p::setI2pLogLevel(bazarish::i2p::I2pLogLevel::eWarn);
    CHECK(reseedFailed(scratch.path() / "rejected", false));
    CHECK(!reseedFailed(scratch.path() / "accepted", true));
    std::printf("TestReseedRejected passed\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
