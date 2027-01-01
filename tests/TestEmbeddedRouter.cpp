// Bazarish project (c) 2026
#include <bazarish/Bytes.hpp>
#include <bazarish/I2p.hpp>

#include "TestRouter.hpp"
#include "TestUtil.hpp"

#include <SSU2.h>
#include <Transports.h>
#include <boost/asio/post.hpp>

#include <chrono>
#include <filesystem>
#include <future>
#include <memory>

namespace fs = std::filesystem;

namespace {

constexpr auto kSnapshotPatience = std::chrono::seconds(2);
constexpr auto kPauseAfter = std::chrono::seconds(2);
constexpr auto kPausePatience = std::chrono::seconds(30);
constexpr auto kTransportBusy = kSnapshotPatience * 2;

}  // namespace

int main()
try {
    const testutil::ScratchDir scratch("embedded-router");
    const fs::path& dir = scratch.path();
    {
        bazarish::i2p::RouterConfig config = bazarish::i2p::offlineRouter(dir);
        config.pauseAfter = kPauseAfter;
        bazarish::i2p::Router router(config);
        CHECK(router.running());
        auto* const ssu2 = ::i2p::transport::transports.GetSSU2Server();
        CHECK(ssu2 != nullptr);

        std::promise<void> release;
        std::shared_future<void> released = release.get_future().share();
        boost::asio::post(ssu2->GetService(), [released]() { released.wait(); });

        const auto asked = std::chrono::steady_clock::now();
        CHECK_THROWS(router.transportPeers());
        CHECK(std::chrono::steady_clock::now() - asked < kTransportBusy);

        release.set_value();
        std::promise<void> drained;
        boost::asio::post(ssu2->GetService(), [&drained]() { drained.set_value(); });
        drained.get_future().wait();
        CHECK(router.transportPeers().empty());

        bazarish::i2p::networkLost();
        CHECK(!::i2p::transport::transports.IsOnline());
        bazarish::i2p::networkChanged();
        CHECK(::i2p::transport::transports.IsOnline());

        {
            const std::shared_ptr<bazarish::i2p::Endpoint> streams = router.createEndpoint({});
            CHECK_THROWS(streams->sendRawDatagram(streams->routingHost(), bazarish::ByteView()));
            CHECK_THROWS(streams->receiveRawDatagram(std::chrono::milliseconds::zero()));
            bazarish::i2p::EndpointConfig rawConfig;
            rawConfig.traffic = bazarish::i2p::Traffic::eRaw;
            const std::shared_ptr<bazarish::i2p::Endpoint> raw = router.createEndpoint(rawConfig);
            CHECK(raw->receiveRawDatagram(std::chrono::milliseconds::zero()).empty());
        }

        CHECK(!router.paused());
        CHECK(testutil::waitFor([&router]() { return router.paused(); }, kPausePatience));
        CHECK(!::i2p::transport::transports.IsOnline());
        bazarish::i2p::networkChanged();
        CHECK(!::i2p::transport::transports.IsOnline());
        {
            const std::shared_ptr<bazarish::i2p::Endpoint> woken = router.createEndpoint({});
            CHECK(!router.paused());
            CHECK(::i2p::transport::transports.IsOnline());
            woken->stop();
            CHECK(testutil::waitFor([&router]() { return router.paused(); }, kPausePatience));
        }

        router.stop();
        CHECK(!router.running());
        CHECK_THROWS(router.createEndpoint(bazarish::i2p::EndpointConfig{}));
    }
    bazarish::i2p::networkLost();
    {
        bazarish::i2p::Router router(bazarish::i2p::offlineRouter(dir));
        CHECK(!::i2p::transport::transports.IsOnline());
        bazarish::i2p::networkChanged();
        CHECK(::i2p::transport::transports.IsOnline());
    }
    return 0;
} catch (...) {
    return testutil::failed();
}
