// Bazarish project (c) 2026
#include "Session.hpp"

#include <bazarish/RegistryAnchors.hpp>
#include <bazarish/RegistryCbor.hpp>
#include <bazarish/RegistryCodec.hpp>
#include <bazarish/RegistryReader.hpp>
#include <bazarish/RegistryWallet.hpp>
#include <bazarish/SparseMerkle.hpp>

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

Bytes slotAnswer(const Identity& root, const registry::Leaf& leaf, const std::uint64_t time)
{
    const Identity headKey = Identity::generate();
    registry::SparseTree slots;
    const Bytes key = registry::slotKey(leaf.slot);
    const Bytes body = registry::encodeLeaf(leaf);
    slots.set(key, registry::sparseLeafHash(key, body));
    registry::Head head;
    head.epoch = 1;
    head.seq = 1;
    head.time = time;
    head.logRoot = Bytes(registry::kDigestBytes, 1);
    head.stateRoot = slots.root();
    head.cellRoot = Bytes(registry::kDigestBytes, 2);
    const Bytes headBytes = registry::encodeHead(head);
    const Bytes cert = registry::encodeHeadCert(
        registry::HeadCert{registry::publicKeyOf(headKey), Key::generateSealing().publicDer(), 0, time});
    const registry::SignedHead signedHead{headBytes, registry::signBody(headKey, registry::kHeadDomain, headBytes),
        registry::RootSigned{cert, registry::signBody(root, registry::kHeadKeyDomain, cert)}};
    return registry::canonicalCbor({{"head", registry::binary(registry::encodeSignedHead(signedHead))},
        {"proof", registry::proofJson(slots.prove(key))}, {"leaf", registry::binary(body)}});
}

void checkErrandKnowsItsNames()
{
    constexpr std::uint32_t kNinthTerm = 9;
    constexpr std::uint64_t kEnds = 1'800'000'000;
    const Identity account = Identity::generate();
    const Identity root = Identity::generate();
    const AliasQuery name{"errandname"};
    const registry::SlotRef slot = registry::deriveSlot(name).slot;
    const registry::OwnerKey owner
        = registry::publicKeyOf(registry::ownerIdentity(registry::nameSeedOf(account), slot, kNinthTerm));
    const registry::Leaf leaf{slot, 0, registry::Term{owner, 1, kEnds, 0}, std::nullopt, std::nullopt};

    const auto seenAt = [&](const std::uint64_t time, const std::uint32_t ownerIndex) {
        Session::AliasErrandContext context;
        context.rootPem = account.privatePem();
        context.names = {Session::AliasErrandName{name, ownerIndex}};
        context.registry = [&root, &leaf, time] {
            registry::RegistryLink link;
            link.get = [answer = slotAnswer(root, leaf, time)](const std::string&, const std::string&) {
                return std::optional<Bytes>(answer);
            };
            link.readHosts = {"registry-host"};
            link.root = registry::publicKeyOf(root);
            link.floor = std::make_shared<registry::HeadFloor>(0, 0, [](std::uint64_t, std::uint64_t) {});
            link.clock = [time] { return time; };
            return link;
        };
        const Session::AliasErrandResult result = Session::runAliasErrand(context);
        CHECK(result.ok && result.seen.size() == 1);
        return result.seen.front();
    };
    CHECK(seenAt(kEnds - 1, kNinthTerm).ours);
    CHECK(seenAt(kEnds - 1, kNinthTerm).notAfter == static_cast<std::int64_t>(kEnds));
    CHECK(!seenAt(kEnds - 1, 0).ours);
    CHECK(seenAt(kEnds + registry::kFreezeSeconds - 1, kNinthTerm).ours);
    CHECK(!seenAt(kEnds + registry::kFreezeSeconds, kNinthTerm).ours);
}

}  // namespace

int main()
try {
    checkErrandKnowsItsNames();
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
