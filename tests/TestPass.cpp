// Bazarish project (c) 2026
#include "bazarish/Pass.hpp"

#include "bazarish/Bytes.hpp"

#include "TestUtil.hpp"

#include <cstdio>
#include <cstdlib>
#include <functional>
#include <stdexcept>
#include <string>

using namespace bazarish;

namespace {

const std::string kAlice = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const std::string kBob = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

constexpr int kRepeats = 64;

bool throws(const std::function<void()>& what)
{
    try {
        what();
    } catch (const std::exception&) {
        return true;
    }
    return false;
}

}  // namespace

int main()
try {
    const Bytes secret = randomBytes(kDeliverySecretSize);
    const Bytes other = randomBytes(kDeliverySecretSize);

    const Bytes forBob = deliveryPass(secret, kBob);
    CHECK(forBob.size() == kDeliveryPassSize);
    for (int i = 0; i < kRepeats; ++i) {
        CHECK(deliveryPass(secret, kBob) == forBob);
    }
    CHECK(deliveryPass(secret, kAlice) != forBob);
    CHECK(deliveryPass(other, kBob) != forBob);

    Bytes counting(kDeliverySecretSize);
    for (std::size_t i = 0; i < counting.size(); ++i) {
        counting[i] = static_cast<std::uint8_t>(i);
    }
    CHECK(toHex(deliveryPass(counting, kBob)) == "d99f97959539757f664b115a24b45fae4124b7eca4fb117dae1ef7965a1a1117");

    CHECK(throws([&]() { deliveryPass(Bytes{1, 2, 3}, kBob); }));
    CHECK(throws([&]() { deliveryPass(secret, ""); }));

    const Bytes handle = deliveryPassHandle(forBob);
    CHECK(handle.size() == kDeliveryPassSize);
    CHECK(handle != forBob);
    CHECK(deliveryPassHandle(forBob) == handle);
    CHECK(deliveryPassHandle(deliveryPass(secret, kAlice)) != handle);
    CHECK(throws([&]() { deliveryPassHandle(Bytes{1, 2, 3}); }));

    std::printf("TestPass: ok\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
