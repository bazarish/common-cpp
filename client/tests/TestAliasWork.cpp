// Bazarish project (c) 2026
#include "Session.hpp"

#include <bazarish/RegistryAnchors.hpp>
#include <bazarish/RegistryReader.hpp>
#include <bazarish/RegistryWallet.hpp>

#include "TestUtil.hpp"

#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>

using namespace bazarish;
using namespace bazarish::client;

namespace {

struct Gate {
    std::mutex mutex;
    std::condition_variable changed;
    bool asked = false;
    bool released = false;
};

}  // namespace

int main()
try {
    const testutil::ScratchDir scratch("alias-work");
    const std::filesystem::path dir = scratch.path() / "a";
    CHECK(std::filesystem::create_directories(dir));
    ServerEndpoint endpoint;
    endpoint.serverFingerprint = Identity::generate().fingerprint();
    endpoint.facades = {Facade{"127.0.0.1", 9}};
    const std::unique_ptr<Session> session
        = Session::create(dir / "account.db", AccountKind::eUser, endpoint, "at-rest secret");
    CHECK(session->isPrimary());

    const auto gate = std::make_shared<Gate>();
    session->setRegistryLinkMaker([gate] {
        registry::RegistryLink link;
        link.get = [gate](const std::string&, const std::string&) -> std::optional<Bytes> {
            std::unique_lock<std::mutex> lock(gate->mutex);
            gate->asked = true;
            gate->changed.notify_all();
            gate->changed.wait(lock, [&gate] { return gate->released; });
            return std::nullopt;
        };
        link.freshPath = [] {};
        link.readHosts = {"registry-host"};
        link.root = registry::builtInRoot();
        link.floor = std::make_shared<registry::HeadFloor>(0, 0, [](std::uint64_t, std::uint64_t) {});
        link.clock = [] { return std::uint64_t{0}; };
        return link;
    });

    std::mutex sessionMutex;
    const Session::AliasHold hold = [&](const std::function<void(Session&)>& step) {
        const std::lock_guard<std::mutex> lock(sessionMutex);
        step(*session);
    };

    bool refused = false;
    std::thread holder([&] {
        try {
            Session::AliasWork work(hold);
            (void)work.aliasWalletReady();
        } catch (const std::exception&) {
            refused = true;
        }
    });
    {
        std::unique_lock<std::mutex> lock(gate->mutex);
        gate->changed.wait(lock, [&gate] { return gate->asked; });
    }
    const bool freeWhileAsking = sessionMutex.try_lock();
    if (freeWhileAsking) {
        sessionMutex.unlock();
    }
    {
        const std::lock_guard<std::mutex> lock(gate->mutex);
        gate->released = true;
    }
    gate->changed.notify_all();
    holder.join();

    CHECK(freeWhileAsking);
    CHECK(refused);
    std::printf("TestAliasWork OK\n");
    return EXIT_SUCCESS;
} catch (const std::exception& e) {
    std::fprintf(stderr, "FAIL: unexpected exception: %s\n", e.what());
    return EXIT_FAILURE;
}
