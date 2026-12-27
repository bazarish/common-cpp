// Bazarish project (c) 2026
#include "GatewayAddress.hpp"
#include "I2pRouter.hpp"

#include "TestUtil.hpp"

#include <bazarish/Crypto.hpp>

#include <boost/asio/buffer.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/write.hpp>

#include <chrono>
#include <filesystem>
#include <future>
#include <stdexcept>
#include <string>

using namespace bazarish::client;

namespace {

constexpr char kLoopback[] = "127.0.0.1";
constexpr std::chrono::seconds kAtOnce{1};

}  // namespace

int main()
try {
    const testutil::ScratchDir scratch("transport-choice");
    const std::filesystem::path& dataDir = scratch.path();

    CHECK(applyI2pTransport([]() { refuseI2pTransport("the saved gateway is not usable"); }));
    CHECK_THROWS((void)sharedI2pRouter(dataDir));

    const std::string nobodyListening
        = "https://127.0.0.1:1/p#" + bazarish::Identity::generate().fingerprint();
    const GatewayAddress gateway = GatewayAddress::parse(nobodyListening).value();
    {
        using Tcp = boost::asio::ip::tcp;
        boost::asio::io_context loop;
        Tcp::acceptor slowSam(loop, Tcp::endpoint(boost::asio::ip::make_address(kLoopback), 0));
        CHECK(applyI2pTransport([&slowSam]() {
            clearGatewayTransport();
            setSamTransport(kLoopback, slowSam.local_endpoint().port());
        }));
        std::future<void> made = std::async(std::launch::async, [&dataDir]() { (void)sharedI2pRouter(dataDir); });
        Tcp::socket asked = slowSam.accept();
        std::future<bool> chosen = std::async(std::launch::async, [&gateway]() {
            return applyI2pTransport([&gateway]() {
                setGatewayTransport(gateway);
                setSamTransport({}, 0);
            });
        });
        const bool atOnce = chosen.wait_for(kAtOnce) == std::future_status::ready;
        boost::asio::write(asked, boost::asio::buffer(std::string("HELLO REPLY RESULT=OK VERSION=3.3\n")));
        CHECK(atOnce);
        CHECK(chosen.get());
        CHECK_THROWS(made.get());
        CHECK(!sharedI2pRouterIfRunning().has_value());
    }

    bool set = false;
    CHECK(!applyI2pTransport([&set]() { set = true; }));
    CHECK(!set);

    retireI2pRouter();
    CHECK(!sharedI2pRouterIfRunning().has_value());
    CHECK_THROWS((void)sharedI2pRouter(dataDir));
    CHECK(!applyI2pTransport([]() {}));

    return 0;
} catch (...) {
    return testutil::failed();
}
