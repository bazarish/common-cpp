// Bazarish project (c) 2026
#include "bazarish/I2p.hpp"

#include "FakeGateway.hpp"
#include "TestUtil.hpp"

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>

#include <chrono>
#include <cstdio>
#include <memory>
#include <string>
#include <thread>

using namespace bazarish;

namespace {

constexpr std::chrono::seconds kReadyWithin{10};
constexpr std::chrono::seconds kDialFor{60};
constexpr std::chrono::seconds kEndsWithin{5};
constexpr std::chrono::milliseconds kDialUnderWay{300};
const std::string kNobody = std::string(52, 'n') + ".b32.i2p";

}  // namespace

int main()
try {
    http::Server server(http::Server::Options{});
    test::FakeGateway fake;
    const int port = fake.start(server);
    CHECK(port > 0);

    i2p::RouterConfig config;
    config.backend = i2p::Backend::eGateway;
    config.gatewayHost = "127.0.0.1";
    config.gatewayPort = port;
    config.gatewayPath = test::kFakeGatewayPath;
    config.gatewayFingerprint = fake.fingerprint();
    config.gatewayTls = false;
    i2p::Router router(config);
    router.start();
    CHECK(router.waitReady(kReadyWithin));

    i2p::EndpointConfig dialling;
    dialling.published = false;
    const std::shared_ptr<i2p::Endpoint> endpoint = router.createEndpoint(dialling);
    CHECK(endpoint->waitReady(kReadyWithin));

    std::unique_ptr<i2p::Stream> reached;
    const auto started = std::chrono::steady_clock::now();
    std::thread dial([&]() { reached = endpoint->connect(kNobody, kDialFor); });
    std::this_thread::sleep_for(kDialUnderWay);
    endpoint->stop();
    dial.join();
    CHECK(reached == nullptr);
    CHECK(std::chrono::steady_clock::now() - started < kEndsWithin);
    CHECK(endpoint->connect(kNobody, kDialFor) == nullptr);
    CHECK(std::chrono::steady_clock::now() - started < kEndsWithin);

    router.stop();
    CHECK(!router.running());

    router.start();
    boost::asio::io_context loop;
    boost::asio::ip::tcp::acceptor mute(
        loop, boost::asio::ip::tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
    router.repointGateway({config.gatewayHost, mute.local_endpoint().port(), config.gatewayPath,
        config.gatewayFingerprint, {}, false});
    const boost::asio::ip::tcp::socket taken = mute.accept();
    const auto stopping = std::chrono::steady_clock::now();
    router.stop();
    CHECK(std::chrono::steady_clock::now() - stopping < kEndsWithin);

    server.stop();
    std::printf("TestGatewayDialStop ok\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
