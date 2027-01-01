// Bazarish project (c) 2027
#include "bazarish/I2p.hpp"

#include "FakeGateway.hpp"
#include "TestUtil.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <memory>
#include <thread>
#include <vector>

using namespace bazarish;

namespace {

constexpr std::chrono::seconds kReadyWithin{5};
constexpr int kMakers = 8;
constexpr int kEndpointsEach = 1500;

}  // namespace

// The word that an endpoint is ready comes once: on the heels of the create's answer it must not be lost.
int main()
try {
    http::Server server(http::Server::Options{});
    test::FakeGateway fake;
    fake.tellReadinessAfterAnswer();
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

    std::atomic<int> neverReady{0};
    std::vector<std::jthread> makers;
    for (int maker = 0; maker < kMakers; ++maker) {
        makers.emplace_back([&router, &neverReady]() {
            for (int made = 0; made < kEndpointsEach && neverReady.load() == 0; ++made) {
                const std::shared_ptr<i2p::Endpoint> endpoint = router.createEndpoint(i2p::EndpointConfig{});
                neverReady += endpoint->waitReady(kReadyWithin) ? 0 : 1;
                endpoint->stop();
            }
        });
    }
    makers.clear();
    CHECK(neverReady.load() == 0);

    router.stop();
    server.stop();
    std::printf("TestGatewayReadiness ok\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
