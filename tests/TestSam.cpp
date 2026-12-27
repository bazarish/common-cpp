// Bazarish project (c) 2026
#include "bazarish/Sam.hpp"
#include "bazarish/I2p.hpp"
#include "bazarish/I2pAddress.hpp"
#include "bazarish/I2pFront.hpp"

#include "FakeSamRouter.hpp"
#include "TestUtil.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <chrono>
#include <functional>
#include <cstdio>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <csignal>
#include <deque>
#include <future>
#include <thread>
#include <vector>

using namespace bazarish;
using namespace bazarish::samtest;

namespace {

constexpr std::chrono::milliseconds kStrangerWait{300};
// One accept of a taking loop: short, so the loop notices it is done.
constexpr std::chrono::seconds kTakeWait{1};

const std::string kB33 = "a2pbgr7utvu7l5hgvsgc5p5chkylyj7ipplkyykxekjp66enh7hxiwxr.b32.i2p";

sam::SessionConfig streamConfig()
{
    sam::SessionConfig config;
    config.privateKeys = kPrivateKeys;
    config.style = sam::Style::eStream;
    config.privacy = i2p::Privacy::eMinimal;
    config.tunnelQuantity = 2;
    config.published = false;
    return config;
}

constexpr std::chrono::seconds kReady{30};
constexpr std::chrono::seconds kDial{5};
constexpr std::chrono::milliseconds kAcceptWait{5000};
constexpr std::size_t kHeldReadBytes = 64;
constexpr std::chrono::milliseconds kStillHeld{500};
constexpr std::chrono::milliseconds kWokenWithin{2000};
constexpr std::chrono::milliseconds kAtOnce{500};
constexpr std::chrono::milliseconds kRefusingSpan{1000};
constexpr std::size_t kMostRefusedAccepts = 15;
constexpr std::chrono::seconds kProbeStale{6};

std::optional<sam::ProbeFailure> probeFailure(const sam::RouterAddress& router)
{
    try {
        (void)sam::probe(router);
    } catch (const sam::ProbeFailed& failed) {
        return failed.failure();
    }
    return std::nullopt;
}

void testProbe()
{
    FakeRouter router;
    CHECK(sam::probe(router.address()) == "3.3");
    CHECK(contains(router.waitForCommand("HELLO VERSION"), "MAX=3.3"));

    sam::RouterAddress nobody = router.address();
    nobody.controlPort = 1;
    CHECK(probeFailure(nobody) == sam::ProbeFailure::eNoRouter);
}

void readFully(sam::Stream& stream, const bazarish::ByteBuffer buffer)
{
    std::size_t read = 0;
    while (read < buffer.size()) {
        const std::size_t got = stream.readSome(buffer.subspan(read));
        CHECK(got > 0);
        read += got;
    }
}

void testSessionCreate()
{
    FakeRouter router;
    const sam::Session session(router.address(), streamConfig(), kReady);

    const std::string create = router.waitForCommand("SESSION CREATE");
    CHECK(contains(create, "STYLE=STREAM"));
    CHECK(contains(create, "DESTINATION=" + kPrivateKeys));
    CHECK(contains(create, "SIGNATURE_TYPE=7"));
    CHECK(contains(create, "i2cp.leaseSetType=5"));
    CHECK(contains(create, "i2cp.dontPublishLeaseSet=true"));
    CHECK(contains(create, "inbound.length=1"));
    CHECK(contains(create, "outbound.lengthVariance=0"));
    CHECK(contains(create, "inbound.quantity=2"));
    CHECK(!contains(create, "PORT="));

    CHECK(session.publicDestination() == kDestination);
    CHECK(session.privateKeys() == kPrivateKeys);
    CHECK(session.routingHost() == kB33);
    CHECK(session.alive());
}

void testPlainSessionCreate()
{
    FakeRouter router;
    sam::SessionConfig config = streamConfig();
    config.blinded = false;
    const sam::Session session(router.address(), config, kReady);

    const std::string create = router.waitForCommand("SESSION CREATE");
    CHECK(contains(create, "i2cp.leaseSetType=3"));
    CHECK(!contains(create, "i2cp.leaseSetType=5"));
    CHECK(session.routingHost() == plainLeaseSetHost(kDestination));
    CHECK(session.routingHost() != kB33);
}

void testConnectAndEcho()
{
    FakeRouter router;
    sam::Session session(router.address(), streamConfig(), kReady);
    const std::unique_ptr<sam::Stream> stream = session.connect(kB33, kDial);
    CHECK(stream != nullptr);

    const std::string connect = router.waitForCommand("STREAM CONNECT");
    CHECK(contains(connect, "DESTINATION=" + kB33));
    CHECK(contains(connect, "SILENT=false"));

    const std::string sent = "the frame";
    stream->writeAll(bazarish::viewOf(sent));
    std::string back(sent.size(), '\0');
    readFully(*stream, bazarish::bufferOf(back));
    CHECK(back == sent);
}

void testRefusalCarriesItsCode()
{
    FakeRouter router;
    sam::Session session(router.address(), streamConfig(), kReady);

    router.setStreamStatus("STREAM STATUS RESULT=CANT_REACH_PEER MESSAGE=\"LeaseSet not found\"\n");
    sam::Result unreachable = sam::Result::eOk;
    try {
        (void)session.connect(kB33, kDial);
    } catch (const sam::Error& error) {
        unreachable = error.result();
    }
    CHECK(unreachable == sam::Result::eCantReachPeer);

    router.setStreamStatus("STREAM STATUS RESULT=INVALID_KEY\n");
    sam::Result badKey = sam::Result::eOk;
    try {
        (void)session.connect(kB33, kDial);
    } catch (const sam::Error& error) {
        badKey = error.result();
    }
    CHECK(badKey == sam::Result::eInvalidKey);
}

std::size_t countCommands(const FakeRouter& router, const std::string& prefix)
{
    std::size_t count = 0;
    for (const std::string& line : router.commands()) {
        count += line.starts_with(prefix) ? 1 : 0;
    }
    return count;
}

void testAcceptOverTheBridge()
{
    FakeRouter router;
    sam::Session session(router.address(), streamConfig(), kReady);

    const std::string payload = "hello from the other side";
    router.deliverIncoming(kDestination + " FROM_PORT=0 TO_PORT=0", payload);

    std::string peer;
    const std::unique_ptr<sam::Stream> stream = session.accept(peer, kAcceptWait);
    CHECK(stream != nullptr);
    CHECK(peer == kDestination);
    std::string body(payload.size(), '\0');
    readFully(*stream, bazarish::bufferOf(body));
    CHECK(body == payload);

    const std::string accept = router.waitForCommand("STREAM ACCEPT");
    CHECK(valueOf(accept, "ID") == session.id());
    CHECK(contains(accept, "SILENT=false"));

    std::string nobody;
    CHECK(session.accept(nobody, std::chrono::milliseconds(100)) == nullptr);
    CHECK(session.accept(nobody, std::chrono::milliseconds(100)) == nullptr);
    CHECK(countCommands(router, "STREAM ACCEPT") == 2);

    std::atomic<int> taken{0};
    const auto wait = [&session, &taken]() {
        std::string from;
        if (session.accept(from, kAcceptWait) != nullptr) {
            ++taken;
        }
    };
    std::thread first(wait);
    std::thread second(wait);
    router.deliverIncoming(kDestination, payload);
    first.join();
    second.join();
    CHECK(taken.load() == 1);
    CHECK(countCommands(router, "STREAM FORWARD") == 0);
}

void testRawDatagrams()
{
    FakeRouter router;
    sam::SessionConfig config = streamConfig();
    config.style = sam::Style::eRaw;
    config.published = true;
    sam::Session session(router.address(), config, kReady);

    const std::string create = router.waitForCommand("SESSION CREATE");
    CHECK(contains(create, "STYLE=RAW"));
    CHECK(contains(create, "HOST=127.0.0.1"));
    CHECK(contains(create, "PORT="));
    CHECK(!contains(create, "dontPublishLeaseSet"));
    CHECK(!contains(create, "leaseSetAuthType"));
    CHECK(!contains(create, "leaseSetPrivKey"));

    const std::string payload = "audio frame";
    session.sendDatagram(kB33, viewOf(payload));
    const std::string handed = router.takeDatagram();
    CHECK(handed.starts_with("3.0 "));
    CHECK(contains(handed, " " + kB33 + "\n" + payload));

    router.forwardDatagramFromElsewhere("forged frame");
    CHECK(session.receiveDatagram(kStrangerWait).empty());
    router.forwardDatagram(payload);
    const std::vector<std::uint8_t> received = session.receiveDatagram(std::chrono::milliseconds(5000));
    CHECK(std::string(received.begin(), received.end()) == payload);
}

void testLeaseSetReaders()
{
    FakeRouter router;
    sam::SessionConfig config = streamConfig();
    config.style = sam::Style::eRaw;
    config.leaseSetReaders = {"readerA=", "readerB="};
    config.leaseSetReaderKey = "ownKey=";
    sam::Session session(router.address(), config, kReady);

    const std::string create = router.waitForCommand("SESSION CREATE");
    CHECK(contains(create, " i2cp.leaseSetAuthType=1 "));
    CHECK(contains(create, " i2cp.leaseSetClient.dh.r0=r0:readerA= "));
    CHECK(contains(create, " i2cp.leaseSetClient.dh.r1=r1:readerB= "));
    CHECK(contains(create, " i2cp.leaseSetPrivKey=ownKey= "));
}

bool waitUntil(const std::function<bool()>& condition)
{
    for (int waited = 0; waited < kWaitSeconds * 1000 / kPollSliceMs && !condition(); ++waited) {
        std::this_thread::sleep_for(std::chrono::milliseconds(kPollSliceMs));
    }
    return condition();
}

i2p::RouterConfig samAt(const FakeRouter& router)
{
    i2p::RouterConfig config;
    config.backend = i2p::Backend::eSam;
    config.samHost = "127.0.0.1";
    config.samControlPort = router.address().controlPort;
    return config;
}

void testSessionIsLostWhenTheRouterDropsIt()
{
    FakeRouter router;
    sam::Session session(router.address(), streamConfig(), kReady);
    CHECK(router.waitForCommand("SESSION CREATE", 1) != "");

    router.dropConnections();

    CHECK(waitUntil([&session]() { return !session.alive(); }));
    std::this_thread::sleep_for(kStrangerWait);
    CHECK(!session.alive());
    std::size_t creates = 0;
    for (const std::string& line : router.commands()) {
        creates += line.starts_with("SESSION CREATE") ? 1 : 0;
    }
    CHECK(creates == 1);
    std::string peer;
    CHECK_THROWS(session.accept(peer, kAcceptWait));
}

void testEndpointBuildsAnotherSessionAfterADrop()
{
    FakeRouter router;
    i2p::Router over(samAt(router));
    over.start();
    i2p::EndpointConfig wanted;
    wanted.keys = i2p::Keys::generate();
    const std::shared_ptr<i2p::Endpoint> endpoint = over.createEndpoint(wanted);
    CHECK(waitUntil([&endpoint]() { return endpoint->ready(); }));
    CHECK(!endpoint->lost());
    const std::string first = router.waitForCommand("SESSION CREATE");

    router.dropConnections();

    const std::string again = router.waitForCommand("SESSION CREATE", 2);
    CHECK(again != "");
    CHECK(valueOf(again, "DESTINATION") == valueOf(first, "DESTINATION"));
    CHECK(waitUntil([&endpoint]() { return endpoint->ready(); }));
    CHECK(!endpoint->lost());
}

void testEndpointWaitsOutARouterRestart()
{
    std::unique_ptr<FakeRouter> router = std::make_unique<FakeRouter>();
    const std::uint16_t control = router->address().controlPort;
    const std::uint16_t datagrams = router->address().datagramPort;
    i2p::Router over(samAt(*router));
    over.start();
    i2p::EndpointConfig wanted;
    wanted.keys = i2p::Keys::generate();
    const std::shared_ptr<i2p::Endpoint> endpoint = over.createEndpoint(wanted);
    CHECK(waitUntil([&endpoint]() { return endpoint->ready(); }));

    router.reset();
    CHECK(waitUntil([&endpoint]() { return !endpoint->ready(); }));
    std::this_thread::sleep_for(kStrangerWait);

    router = std::make_unique<FakeRouter>(control, datagrams);

    CHECK(router->waitForCommand("SESSION CREATE") != "");
    CHECK(waitUntil([&endpoint]() { return endpoint->ready(); }));
    CHECK(!endpoint->lost());
}

void testEndpointWaitsOutARouterThatDropsTheCreate()
{
    FakeRouter router;
    router.dropCreates(1);
    i2p::Router over(samAt(router));
    over.start();
    i2p::EndpointConfig wanted;
    wanted.keys = i2p::Keys::generate();
    const std::shared_ptr<i2p::Endpoint> endpoint = over.createEndpoint(wanted);
    CHECK(router.waitForCommand("SESSION CREATE", 2) != "");
    CHECK(waitUntil([&endpoint]() { return endpoint->ready(); }));
    CHECK(!endpoint->lost());
}

// Taken the way a server takes its streams: whatever accept throws ends the taking.
struct Taker {
    explicit Taker(i2p::Endpoint& endpoint)
        : thread([this, &endpoint]() {
            while (running) {
                try {
                    std::string peer;
                    if (endpoint.accept(peer, kTakeWait) != nullptr) {
                        ++taken;
                    }
                } catch (const std::exception&) {
                    threw = true;
                    return;
                }
            }
        })
    {
    }
    ~Taker()
    {
        running = false;
        thread.join();
    }
    std::atomic<bool> running{true};
    std::atomic<bool> threw{false};
    std::atomic<int> taken{0};
    std::thread thread;
};

void testEndpointAcceptOutlivesADroppedSession()
{
    FakeRouter router;
    i2p::Router over(samAt(router));
    over.start();
    i2p::EndpointConfig wanted;
    wanted.keys = i2p::Keys::generate();
    const std::shared_ptr<i2p::Endpoint> endpoint = over.createEndpoint(wanted);
    CHECK(waitUntil([&endpoint]() { return endpoint->ready(); }));
    Taker taker(*endpoint);
    CHECK(router.waitForCommand("STREAM ACCEPT") != "");

    router.dropConnections();
    CHECK(router.waitForCommand("STREAM ACCEPT", 2) != "");
    router.deliverIncoming(kDestination, "after the drop");

    CHECK(waitUntil([&taker]() { return taker.taken.load() == 1; }));
    CHECK(!taker.threw.load());
}

void testEndpointAcceptSkipsABrokenStream()
{
    FakeRouter router;
    i2p::Router over(samAt(router));
    over.start();
    i2p::EndpointConfig wanted;
    wanted.keys = i2p::Keys::generate();
    const std::shared_ptr<i2p::Endpoint> endpoint = over.createEndpoint(wanted);
    CHECK(waitUntil([&endpoint]() { return endpoint->ready(); }));
    Taker taker(*endpoint);
    CHECK(router.waitForCommand("STREAM ACCEPT") != "");

    router.deliverBroken();
    router.deliverIncoming(kDestination, "after the broken one");

    CHECK(waitUntil([&taker]() { return taker.taken.load() == 1; }));
    CHECK(!taker.threw.load());
}

void testFrontOutlivesAClientThatResets()
{
    FakeRouter router;
    router.keepIncomingOpen();
    i2p::Router over(samAt(router));
    over.start();
    const int listener = ::socket(AF_INET, SOCK_STREAM, 0);
    CHECK(listener >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(::bind(listener, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0);
    CHECK(::listen(listener, 1) == 0);
    socklen_t length = sizeof(addr);
    CHECK(::getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &length) == 0);
    I2pFront front(over, i2p::Keys::generate(), "127.0.0.1", ntohs(addr.sin_port), true);

    for (const std::string asked : {"the first", "the second"}) {
        router.deliverIncoming(kDestination, asked + "\n");
        const int fd = ::accept(listener, nullptr, nullptr);
        CHECK(fd >= 0);
        CHECK(readLine(fd) == asked);
        router.resetIncoming();
        CHECK(readLine(fd).empty());
        ::close(fd);
    }
    front.stop();
    ::close(listener);
}

void testNoRouterCarriesItsCode()
{
    std::uint16_t control = 0;
    {
        FakeRouter router;
        control = router.address().controlPort;
    }
    const sam::RouterAddress gone{"127.0.0.1", control, 0};
    try {
        sam::Session session(gone, streamConfig(), kReady);
        CHECK(false);
    } catch (const sam::Error& error) {
        CHECK(error.result() == sam::Result::eNoRouter);
    }
}

void testEndpointTellsADestinationThatNeverCameUp()
{
    FakeRouter router;
    router.refuseSessions();
    i2p::Router over(samAt(router));
    over.start();
    i2p::EndpointConfig wanted;
    wanted.keys = i2p::Keys::generate();
    const std::shared_ptr<i2p::Endpoint> endpoint = over.createEndpoint(wanted);
    CHECK(waitUntil([&endpoint]() { return endpoint->lost(); }));
    std::string peer;
    CHECK_THROWS(endpoint->accept(peer, std::chrono::duration_cast<std::chrono::seconds>(kAcceptWait)));
}

void testStopWakesAHeldRead()
{
    FakeRouter router;
    i2p::Router over(samAt(router));
    over.start();
    i2p::EndpointConfig wanted;
    wanted.keys = i2p::Keys::generate();
    const std::shared_ptr<i2p::Endpoint> endpoint = over.createEndpoint(wanted);
    CHECK(waitUntil([&endpoint]() { return endpoint->ready(); }));
    const std::unique_ptr<i2p::Stream> stream
        = endpoint->connect(kB33, std::chrono::duration_cast<std::chrono::seconds>(kDial));
    CHECK(stream != nullptr);
    std::future<bool> held = std::async(std::launch::async, [&stream]() {
        std::array<unsigned char, kHeldReadBytes> chunk{};
        try {
            return stream->readSome(bazarish::ByteBuffer(chunk)) == 0;
        } catch (const std::exception&) {
            return true;
        }
    });
    CHECK(held.wait_for(kStillHeld) == std::future_status::timeout);
    endpoint->stop();
    const bool woken = held.wait_for(kWokenWithin) == std::future_status::ready;
    if (!woken) {
        router.dropConnections();
    }
    CHECK(woken);
    CHECK(held.get());
}

std::chrono::steady_clock::duration timeOf(const std::function<void()>& work)
{
    const auto started = std::chrono::steady_clock::now();
    work();
    return std::chrono::steady_clock::now() - started;
}

void testADestinationStillBuildingGoesAtOnce()
{
    FakeRouter router;
    router.muteOn("SESSION CREATE");
    i2p::Router over(samAt(router));
    i2p::EndpointConfig wanted;
    wanted.keys = i2p::Keys::generate();
    std::shared_ptr<i2p::Endpoint> endpoint = over.createEndpoint(wanted);
    CHECK(router.waitForCommand("SESSION CREATE") != "");
    CHECK(timeOf([&endpoint]() { endpoint.reset(); }) < kAtOnce);
}

void testASessionGoesAtOnce()
{
    FakeRouter router;
    for (int again = 0; again < 3; ++again) {
        std::optional<sam::Session> session;
        session.emplace(router.address(), streamConfig(), kReady);
        CHECK(timeOf([&session]() { session.reset(); }) < kAtOnce);
    }
}

void testStopEndsADial()
{
    FakeRouter router;
    router.muteOn("STREAM CONNECT");
    i2p::Router over(samAt(router));
    i2p::EndpointConfig wanted;
    wanted.keys = i2p::Keys::generate();
    const std::shared_ptr<i2p::Endpoint> endpoint = over.createEndpoint(wanted);
    std::future<bool> dialed = std::async(std::launch::async, [&endpoint]() {
        return endpoint->connect(kB33, std::chrono::duration_cast<std::chrono::seconds>(kDial)) == nullptr;
    });
    CHECK(router.waitForCommand("STREAM CONNECT") != "");
    endpoint->stop();
    CHECK(dialed.wait_for(kAtOnce) == std::future_status::ready);
    CHECK(dialed.get());
}

void testReadyNeverWaitsForAMuteRouter()
{
    FakeRouter router;
    i2p::Router over(samAt(router));
    CHECK(over.ready());
    router.muteOn("HELLO VERSION");
    std::this_thread::sleep_for(kProbeStale);
    CHECK(timeOf([&over]() { CHECK(over.ready()); }) < kAtOnce);
    CHECK(router.waitForCommand("HELLO VERSION", 2) != "");
    CHECK(timeOf([&over]() { over.stop(); }) < kAtOnce);
}

void testReadyFollowsTheRouter()
{
    std::unique_ptr<FakeRouter> router = std::make_unique<FakeRouter>();
    const std::uint16_t control = router->address().controlPort;
    i2p::Router over(samAt(*router));
    router.reset();
    CHECK(waitUntil([&over]() { return !over.ready(); }));
    router = std::make_unique<FakeRouter>(control, 0);
    std::this_thread::sleep_for(kProbeStale);
    CHECK(over.waitReady(kDial));
}

void testSessionAnswersAPing()
{
    FakeRouter router;
    const sam::Session session(router.address(), streamConfig(), kReady);
    router.sayToSession("NOTHING ASKED FOR\nPING 1735300000\n");
    CHECK(router.waitForCommand("PONG") == "PONG 1735300000");
    CHECK(session.alive());
}

void testRefusedAcceptsArePaced()
{
    FakeRouter router;
    router.refuseAccepts();
    i2p::Router over(samAt(router));
    i2p::EndpointConfig wanted;
    wanted.keys = i2p::Keys::generate();
    const std::shared_ptr<i2p::Endpoint> endpoint = over.createEndpoint(wanted);
    CHECK(waitUntil([&endpoint]() { return endpoint->ready(); }));
    const Taker taker(*endpoint);
    std::this_thread::sleep_for(kRefusingSpan);
    CHECK(countCommands(router, "STREAM ACCEPT") <= kMostRefusedAccepts);
    CHECK(!taker.threw.load());
}

void testStopWakesAHeldAccept()
{
    FakeRouter router;
    i2p::Router over(samAt(router));
    over.start();
    i2p::EndpointConfig wanted;
    wanted.keys = i2p::Keys::generate();
    const std::shared_ptr<i2p::Endpoint> endpoint = over.createEndpoint(wanted);
    CHECK(waitUntil([&endpoint]() { return endpoint->ready(); }));
    std::future<bool> held = std::async(std::launch::async, [&endpoint]() {
        std::string peer;
        return endpoint->accept(peer, std::chrono::duration_cast<std::chrono::seconds>(kAcceptWait)) == nullptr;
    });
    CHECK(held.wait_for(kStillHeld) == std::future_status::timeout);
    endpoint->stop();
    CHECK(held.wait_for(kWokenWithin) == std::future_status::ready);
    CHECK(held.get());
}

void testCloseWakesAHeldRead()
{
    FakeRouter router;
    i2p::Router over(samAt(router));
    over.start();
    i2p::EndpointConfig wanted;
    wanted.keys = i2p::Keys::generate();
    const std::shared_ptr<i2p::Endpoint> endpoint = over.createEndpoint(wanted);
    CHECK(waitUntil([&endpoint]() { return endpoint->ready(); }));
    const std::unique_ptr<i2p::Stream> stream
        = endpoint->connect(kB33, std::chrono::duration_cast<std::chrono::seconds>(kDial));
    CHECK(stream != nullptr);
    std::future<bool> held = std::async(std::launch::async, [&stream]() {
        std::array<unsigned char, kHeldReadBytes> chunk{};
        try {
            return stream->readSome(bazarish::ByteBuffer(chunk)) == 0;
        } catch (const std::exception&) {
            return true;
        }
    });
    CHECK(held.wait_for(kStillHeld) == std::future_status::timeout);
    stream->close();
    const bool woken = held.wait_for(kWokenWithin) == std::future_status::ready;
    if (!woken) {
        router.dropConnections();
    }
    CHECK(woken);
    CHECK(held.get());
}

void testWaitsForAHeldDestination()
{
    FakeRouter router;
    router.holdDestination(1);
    i2p::RouterConfig config;
    config.backend = i2p::Backend::eSam;
    config.samHost = "127.0.0.1";
    config.samControlPort = router.address().controlPort;
    i2p::Router over(config);
    over.start();
    i2p::EndpointConfig wanted;
    wanted.keys = i2p::Keys::generate();
    const std::shared_ptr<i2p::Endpoint> endpoint = over.createEndpoint(wanted);
    CHECK(router.waitForCommand("SESSION CREATE", 2) != "");
    for (int waited = 0; waited < kWaitSeconds * 1000 / kPollSliceMs && !endpoint->ready();
         ++waited) {
        std::this_thread::sleep_for(std::chrono::milliseconds(kPollSliceMs));
    }
    CHECK(endpoint->ready());
}

void testDatagramsWaitForAHeldDestination()
{
    FakeRouter router;
    router.holdDestination(2);
    i2p::Router over(samAt(router));
    over.start();
    i2p::EndpointConfig wanted;
    wanted.keys = i2p::Keys::generate();
    wanted.traffic = i2p::Traffic::eRaw;
    const std::shared_ptr<i2p::Endpoint> endpoint = over.createEndpoint(wanted);
    const std::string payload = "presence frame";
    endpoint->sendRawDatagram(kB33, viewOf(payload));
    CHECK(endpoint->receiveRawDatagram(kStrangerWait).empty());
    CHECK(waitUntil([&endpoint]() { return endpoint->ready(); }));
    std::size_t creates = 0;
    for (const std::string& line : router.commands()) {
        if (line.starts_with("SESSION CREATE")) {
            CHECK(contains(line, "STYLE=RAW"));
            ++creates;
        }
    }
    CHECK(creates == 3);
    std::printf("TestSam: datagrams wait out a destination the router still holds\n");
}

void testRefusesWhatIsNotLoopback()
{
    sam::RouterAddress elsewhere;
    elsewhere.host = "10.0.0.1";
    CHECK(probeFailure(elsewhere) == sam::ProbeFailure::eBadAddress);
    sam::RouterAddress unnamed;
    unnamed.host = "localhost";
    CHECK(probeFailure(unnamed) == sam::ProbeFailure::eBadAddress);
}

void testRefusesAnEndlessReply()
{
    std::uint16_t port = 0;
    const int listener = ::socket(AF_INET, SOCK_STREAM, 0);
    CHECK(listener >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(::bind(listener, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0);
    CHECK(::listen(listener, 1) == 0);
    sockaddr_in bound{};
    socklen_t length = sizeof(bound);
    CHECK(::getsockname(listener, reinterpret_cast<sockaddr*>(&bound), &length) == 0);
    port = ntohs(bound.sin_port);

    std::atomic<bool> stop{false};
    std::thread flooder([listener, &stop]() {
        const int fd = ::accept(listener, nullptr, nullptr);
        if (fd < 0) {
            return;
        }
        const std::string chunk(4096, 'x');
        while (!stop) {
            if (::write(fd, chunk.data(), chunk.size()) <= 0) {
                break;
            }
        }
        ::close(fd);
    });

    sam::RouterAddress flooding;
    flooding.controlPort = port;
    const std::optional<sam::ProbeFailure> failure = probeFailure(flooding);
    stop = true;
    flooder.join();
    ::close(listener);
    CHECK(failure == sam::ProbeFailure::eMalformed);
}

std::optional<sam::ProbeFailure> probeAnsweredWith(const std::string& line)
{
    const int listener = ::socket(AF_INET, SOCK_STREAM, 0);
    CHECK(listener >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(::bind(listener, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0);
    CHECK(::listen(listener, 1) == 0);
    sockaddr_in bound{};
    socklen_t length = sizeof(bound);
    CHECK(::getsockname(listener, reinterpret_cast<sockaddr*>(&bound), &length) == 0);

    std::thread answerer([listener, &line]() {
        const int fd = ::accept(listener, nullptr, nullptr);
        if (fd < 0) {
            return;
        }
        char hello = 0;
        while (::read(fd, &hello, 1) == 1 && hello != '\n') {
        }
        const ssize_t written = ::write(fd, line.data(), line.size());
        CHECK(written == static_cast<ssize_t>(line.size()));
        ::close(fd);
    });
    sam::RouterAddress asked;
    asked.controlPort = ntohs(bound.sin_port);
    const std::optional<sam::ProbeFailure> failure = probeFailure(asked);
    answerer.join();
    ::close(listener);
    return failure;
}

void testProbeTellsARefusalFromAStrangeAnswer()
{
    CHECK(!probeAnsweredWith("HELLO REPLY RESULT=OK VERSION=3.3\n").has_value());
    CHECK(probeAnsweredWith("HELLO REPLY RESULT=NOVERSION\n") == sam::ProbeFailure::eRefused);
    CHECK(probeAnsweredWith("HELLO REPLY RESULT=OK\n") == sam::ProbeFailure::eMalformed);
    CHECK(probeAnsweredWith("SESSION STATUS RESULT=OK\n") == sam::ProbeFailure::eMalformed);
    CHECK(probeAnsweredWith("") == sam::ProbeFailure::eNoRouter);
}

}  // namespace

int main()
try {
    // On the BSDs a write to a hung-up socket signals rather than fails.
    ::signal(SIGPIPE, SIG_IGN);
    testProbe();
    testSessionCreate();
    testPlainSessionCreate();
    testConnectAndEcho();
    testRefusalCarriesItsCode();
    testAcceptOverTheBridge();
    testRawDatagrams();
    testLeaseSetReaders();
    testSessionIsLostWhenTheRouterDropsIt();
    testEndpointBuildsAnotherSessionAfterADrop();
    testEndpointWaitsOutARouterRestart();
    testEndpointWaitsOutARouterThatDropsTheCreate();
    testEndpointAcceptOutlivesADroppedSession();
    testEndpointAcceptSkipsABrokenStream();
    testFrontOutlivesAClientThatResets();
    testNoRouterCarriesItsCode();
    testEndpointTellsADestinationThatNeverCameUp();
    testStopWakesAHeldRead();
    testStopWakesAHeldAccept();
    testADestinationStillBuildingGoesAtOnce();
    testASessionGoesAtOnce();
    testStopEndsADial();
    testReadyNeverWaitsForAMuteRouter();
    testReadyFollowsTheRouter();
    testSessionAnswersAPing();
    testRefusedAcceptsArePaced();
    testCloseWakesAHeldRead();
    testWaitsForAHeldDestination();
    testDatagramsWaitForAHeldDestination();
    testRefusesWhatIsNotLoopback();
    testRefusesAnEndlessReply();
    testProbeTellsARefusalFromAStrangeAnswer();
    std::printf("TestSam ok\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
