// Bazarish project (c) 2026
#include "ResolverAsk.hpp"
#include "ResolverStub.hpp"

#include "TestUtil.hpp"

#include <bazarish/Certificates.hpp>
#include <bazarish/Clock.hpp>
#include <bazarish/Crypto.hpp>

#include <cstdint>
#include <string>

using namespace bazarish;
using namespace bazarish::client;

namespace {

constexpr std::int64_t kDelegationSeconds = 7 * kSecondsPerDay;
constexpr char kStubResolverDest[] = "flkbeyqjykssca6o7qlbwgq4fr2hry7kw2ursn2sh3lt3acox6gqaaaa.b32.i2p";

}  // namespace

int main()
try {
    const std::int64_t now = nowSeconds();
    const Identity root = Identity::generate();
    const Identity delegated = Identity::generate();
    ResolverStub stub(delegated, DelegationCertificate::issue(root, delegated, now, now + kDelegationSeconds));
    const ResolverCoordinate resolver{root.fingerprint(), kStubResolverDest};
    int keyAsks = 0;
    const FetchTransport transport = [&](const std::string&, const std::string& op, const Bytes& body) {
        if (op == kChannelOp) {
            ++keyAsks;
        }
        return stub.answer(op, body,
            [](const std::string&, const Bytes&) {
                FetchOutcome answered;
                answered.ok = true;
                return answered;
            },
            now);
    };

    CHECK(askResolver(resolver, transport, "status", {}, now).ok);
    CHECK(askResolver(resolver, transport, "status", {}, now + kDelegationSeconds).ok);
    CHECK(keyAsks == 1);
    CHECK_THROWS(askResolver(resolver, transport, "status", {}, now + kDelegationSeconds + 1));
    CHECK(keyAsks == 2);
    return 0;
} catch (...) {
    return testutil::failed();
}
