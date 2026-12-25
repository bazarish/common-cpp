// Bazarish project (c) 2026
#include "bazarish/DeviceSleep.hpp"
#include "bazarish/HttpServer.hpp"
#include "bazarish/WebSocketClient.hpp"

#include "TestUtil.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <mutex>
#include <thread>
#include <vector>

using namespace bazarish;
using device::SleepProofClock;

namespace {

std::atomic<std::int64_t> gSleptNs{0};

}  // namespace

// Stands in for the library's clock: the test moves it on as a sleep would.
SleepProofClock::time_point SleepProofClock::now() noexcept
{
    return time_point(std::chrono::duration_cast<duration>(
                          std::chrono::steady_clock::now().time_since_epoch())
        + duration(gSleptNs.load()));
}

namespace {

constexpr const char* kPath = "/sleep";
constexpr std::chrono::minutes kSilence{3};
constexpr std::chrono::seconds kProbeWait{15};
constexpr std::chrono::milliseconds kSettle{300};
constexpr std::chrono::seconds kPatience{10};
constexpr std::chrono::seconds kEarlier{5};
const std::vector<unsigned char> kProbe = {9};

std::mutex gMutex;
std::vector<SleepProofClock::time_point> gAlarms;
std::atomic<int> gStirs{0};

void sleepFor(const std::chrono::nanoseconds span)
{
    gSleptNs += span.count();
}

std::size_t alarms()
{
    const std::lock_guard<std::mutex> lock(gMutex);
    return gAlarms.size();
}

SleepProofClock::time_point lastAlarm()
{
    const std::lock_guard<std::mutex> lock(gMutex);
    return gAlarms.back();
}

void checkOnlyAnEarlierWakeIsAsked()
{
    device::wakeBy(SleepProofClock::now() + kSilence);
    CHECK(alarms() == 0);
    CHECK(!device::maySleep());
    device::setSleepHooks({[]() { ++gStirs; },
        [](const SleepProofClock::time_point at) {
            const std::lock_guard<std::mutex> lock(gMutex);
            gAlarms.push_back(at);
        }});
    CHECK(device::maySleep());

    const SleepProofClock::time_point due = SleepProofClock::now() + kSilence;
    device::wakeBy(due);
    device::wakeBy(due + kEarlier);
    CHECK(alarms() == 1);
    device::wakeBy(due - kEarlier);
    CHECK(alarms() == 2);
    device::woke();
    device::wakeBy(due);
    CHECK(alarms() == 2);
    sleepFor(kSilence);
    device::woke();
    device::wakeBy(due + kSilence);
    CHECK(alarms() == 3);
    sleepFor(kSilence * 2);
    device::woke();
    device::wakeBy(SleepProofClock::now() - kEarlier);
    CHECK(alarms() == 3);
}

void checkProbeAfterSleep()
{
    http::Server::Options options;
    options.port = 0;
    http::Server server(options);
    std::atomic<int> probes{0};
    std::atomic<bool> answering{true};
    http::SocketRoutes routes;
    routes.silenceLimit = kSilence;
    routes.message = [&](const http::SocketPtr& socket, const std::vector<unsigned char>& message) {
        ++probes;
        if (answering.load()) {
            socket->send(message);
        }
    };
    server.upgrade(kPath, routes);
    http::SocketDial dial;
    dial.host = "127.0.0.1";
    dial.port = server.start();
    dial.path = kPath;
    dial.tls = false;
    dial.silenceBeforeProbe = []() { return std::chrono::milliseconds(kSilence); };
    dial.probeTimeout = kProbeWait;
    std::atomic<bool> closed{false};
    const http::SocketDialResult dialled = http::openSocket(dial,
        [](const http::SocketPtr&, const std::vector<unsigned char>&) {},
        [&closed](const http::SocketPtr&) { closed = true; });
    CHECK(dialled.socket != nullptr);

    const std::size_t before = alarms();
    dialled.socket->setProbe([weak = std::weak_ptr<http::Socket>(dialled.socket)]() {
        if (const http::SocketPtr held = weak.lock()) {
            held->send(kProbe);
        }
    });
    CHECK(testutil::waitFor([&]() { return alarms() > before; }, kPatience));
    dialled.socket->deviceWoke();
    std::this_thread::sleep_for(kSettle);
    CHECK(probes.load() == 0);

    const int stirsBefore = gStirs.load();
    sleepFor(kSilence);
    device::woke();
    dialled.socket->deviceWoke();
    CHECK(testutil::waitFor([&]() { return probes.load() == 1; }, kPatience));
    CHECK(testutil::waitFor([&]() { return gStirs.load() >= stirsBefore + 2; }, kPatience));
    std::this_thread::sleep_for(kSettle);
    CHECK(dialled.socket->open());

    answering = false;
    sleepFor(kSilence);
    device::woke();
    dialled.socket->deviceWoke();
    CHECK(testutil::waitFor([&]() { return probes.load() == 2; }, kPatience));
    CHECK(testutil::waitFor(
        [&]() { return lastAlarm() <= SleepProofClock::now() + kProbeWait; }, kPatience));
    std::this_thread::sleep_for(kSettle);
    CHECK(!closed.load());
    sleepFor(kProbeWait);
    device::woke();
    dialled.socket->deviceWoke();
    CHECK(testutil::waitFor([&]() { return closed.load(); }, kPatience));
    server.stop();
}

}  // namespace

int main()
try {
    checkOnlyAnEarlierWakeIsAsked();
    checkProbeAfterSleep();
    std::printf("TestDeviceSleep ok\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
