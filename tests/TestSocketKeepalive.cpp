// Bazarish project (c) 2026
#include "bazarish/HttpServer.hpp"
#include "bazarish/WebSocket.hpp"
#include "bazarish/WebSocketClient.hpp"

#include "TestUtil.hpp"

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/websocket.hpp>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <iterator>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace asio = boost::asio;
namespace beast = boost::beast;
namespace websocket = boost::beast::websocket;
using asio::ip::tcp;
using namespace bazarish;
using namespace bazarish::http;

namespace {

constexpr const char* kLoopback = "127.0.0.1";
constexpr const char* kPath = "/keep";
constexpr std::chrono::seconds kSilence{1};
constexpr std::chrono::seconds kProbeWait{1};
constexpr std::chrono::seconds kServerSilence{2};
constexpr std::chrono::milliseconds kBusyEvery{300};
constexpr std::chrono::seconds kBusyFor{3};
constexpr std::chrono::milliseconds kQuietFor{3500};
constexpr std::chrono::seconds kWatchFor{3};
constexpr std::chrono::seconds kPatience{10};
constexpr int kLeastQuietProbes = 2;
const std::vector<unsigned char> kProbe = {9};
constexpr std::chrono::milliseconds kDrawnSilences[] = {
    std::chrono::milliseconds(300), std::chrono::milliseconds(1200),
    std::chrono::milliseconds(600), std::chrono::milliseconds(1500)};
constexpr std::size_t kDrawnCount = std::size(kDrawnSilences);
constexpr std::chrono::milliseconds kGapTolerance{250};
constexpr std::chrono::milliseconds kBeforeActing{100};

SocketDial dialTo(const int port)
{
    SocketDial dial;
    dial.host = kLoopback;
    dial.port = port;
    dial.path = kPath;
    dial.tls = false;
    dial.silenceBeforeProbe = []() { return std::chrono::milliseconds(kSilence); };
    dial.probeTimeout = kProbeWait;
    return dial;
}

void probeWith(const SocketPtr& socket)
{
    socket->setProbe([weak = std::weak_ptr<Socket>(socket)]() {
        if (const SocketPtr held = weak.lock()) {
            held->send(kProbe);
        }
    });
}

// A raw client that never pings; it counts the pings it is sent and when its socket ends.
struct RawWatch {
    int pings = 0;
    bool ended = false;
};

RawWatch watchRaw(const int port, const std::chrono::seconds span)
{
    asio::io_context io;
    tcp::socket socket(io);
    socket.connect(tcp::endpoint(asio::ip::make_address(kLoopback),
        static_cast<unsigned short>(port)));
    websocket::stream<tcp::socket> stream(std::move(socket));
    stream.handshake(kLoopback, kPath);
    RawWatch watch;
    stream.control_callback([&watch](const websocket::frame_type kind, const beast::string_view) {
        if (kind == websocket::frame_type::ping) {
            ++watch.pings;
        }
    });
    beast::flat_buffer buffer;
    stream.async_read(buffer, [&watch](const boost::system::error_code& error, std::size_t) {
        watch.ended = static_cast<bool>(error);
    });
    io.run_for(span);
    return watch;
}

void checkProbesOnlyAfterSilence()
{
    Server::Options options;
    options.port = 0;
    Server server(options);
    std::atomic<int> messages{0};
    std::atomic<int> probes{0};
    SocketRoutes routes;
    routes.silenceLimit = kServerSilence;
    routes.message = [&](const SocketPtr& socket, const std::vector<unsigned char>& message) {
        ++(message == kProbe ? probes : messages);
        socket->send(message);
    };
    server.upgrade(kPath, routes);
    const int port = server.start();
    CHECK(port > 0);

    std::atomic<bool> closed{false};
    const SocketDialResult dialled = openSocket(dialTo(port),
        [](const SocketPtr&, const std::vector<unsigned char>&) {},
        [&closed](const SocketPtr&) { closed = true; });
    CHECK(dialled.socket != nullptr);
    probeWith(dialled.socket);
    const std::vector<unsigned char> note = {1, 2, 3};
    const auto busyUntil = std::chrono::steady_clock::now() + kBusyFor;
    while (std::chrono::steady_clock::now() < busyUntil) {
        dialled.socket->send(note);
        std::this_thread::sleep_for(kBusyEvery);
    }
    CHECK(messages.load() > 1);
    CHECK(probes.load() == 0);

    std::this_thread::sleep_for(kQuietFor);
    CHECK(probes.load() >= kLeastQuietProbes);
    CHECK(dialled.socket->open());
    CHECK(!closed.load());
    dialled.socket->close();

    const RawWatch quiet = watchRaw(port, kWatchFor);
    CHECK(quiet.pings == 0);
    CHECK(quiet.ended);
    server.stop();

    Server pinging(options);
    SocketRoutes beastRoutes;
    beastRoutes.idleTimeout = kServerSilence;
    pinging.upgrade(kPath, beastRoutes);
    const int pingingPort = pinging.start();
    CHECK(pingingPort > 0);
    const RawWatch pinged = watchRaw(pingingPort, kWatchFor);
    CHECK(pinged.pings > 0);
    pinging.stop();
}

bool closeTo(const std::chrono::steady_clock::duration gap, const std::chrono::milliseconds drawn)
{
    const auto off = gap > drawn ? gap - drawn : drawn - gap;
    std::printf("probe gap %lld ms, drawn %lld ms\n",
        static_cast<long long>(std::chrono::duration_cast<std::chrono::milliseconds>(gap).count()),
        static_cast<long long>(drawn.count()));
    return off < kGapTolerance;
}

// Every quiet spell waits its own drawn time, counted from the last thing either side sent.
void checkEachSilenceDrawn()
{
    Server::Options options;
    options.port = 0;
    Server server(options);
    std::mutex mutex;
    std::vector<std::chrono::steady_clock::time_point> probes;
    SocketRoutes routes;
    routes.silenceLimit = kServerSilence;
    routes.message = [&](const SocketPtr& socket, const std::vector<unsigned char>& message) {
        if (message == kProbe) {
            const std::lock_guard<std::mutex> lock(mutex);
            probes.push_back(std::chrono::steady_clock::now());
        }
        socket->send(message);
    };
    server.upgrade(kPath, routes);
    const int port = server.start();
    CHECK(port > 0);
    const auto probeCount = [&]() {
        const std::lock_guard<std::mutex> lock(mutex);
        return probes.size();
    };

    std::atomic<std::size_t> draws{0};
    SocketDial dial = dialTo(port);
    dial.silenceBeforeProbe = [&draws]() { return kDrawnSilences[draws++ % kDrawnCount]; };
    const auto opened = std::chrono::steady_clock::now();
    const SocketDialResult dialled = openSocket(dial,
        [](const SocketPtr&, const std::vector<unsigned char>&) {}, nullptr);
    CHECK(dialled.socket != nullptr);
    probeWith(dialled.socket);
    CHECK(testutil::waitFor([&]() { return probeCount() == kDrawnCount; }, kPatience));
    std::vector<std::chrono::steady_clock::time_point> heard;
    {
        const std::lock_guard<std::mutex> lock(mutex);
        heard = probes;
    }
    CHECK(closeTo(heard[0] - opened, kDrawnSilences[0]));
    for (std::size_t i = 1; i < kDrawnCount; ++i) {
        CHECK(closeTo(heard[i] - heard[i - 1], kDrawnSilences[i]));
    }

    std::this_thread::sleep_for(kBeforeActing);
    const auto acted = std::chrono::steady_clock::now();
    dialled.socket->send({1});
    CHECK(testutil::waitFor([&]() { return probeCount() == kDrawnCount + 1; }, kPatience));
    std::chrono::steady_clock::time_point afterActing;
    {
        const std::lock_guard<std::mutex> lock(mutex);
        afterActing = probes.back();
    }
    // The first wait and one after each answer, then one for the message and one for its echo.
    CHECK(closeTo(afterActing - acted, kDrawnSilences[(kDrawnCount + 2) % kDrawnCount]));
    dialled.socket->close();
    server.stop();
}

void checkDeadLinkEnds()
{
    asio::io_context io;
    tcp::acceptor door(io, tcp::endpoint(asio::ip::make_address(kLoopback), 0));
    const int port = door.local_endpoint().port();
    std::atomic<bool> accepted{false};
    std::atomic<bool> closed{false};
    std::thread deaf([&door, &accepted, &closed]() {
        tcp::socket taken = door.accept();
        websocket::stream<tcp::socket> stream(std::move(taken));
        stream.accept();
        accepted = true;
        CHECK(testutil::waitFor([&closed]() { return closed.load(); }, kPatience));
    });

    const auto started = std::chrono::steady_clock::now();
    const SocketDialResult dialled = openSocket(dialTo(port),
        [](const SocketPtr&, const std::vector<unsigned char>&) {},
        [&closed](const SocketPtr&) { closed = true; });
    CHECK(dialled.socket != nullptr);
    probeWith(dialled.socket);
    CHECK(testutil::waitFor([&closed]() { return closed.load(); }));
    const auto took = std::chrono::steady_clock::now() - started;
    CHECK(took >= kSilence + kProbeWait);
    CHECK(took < kPatience);
    CHECK(accepted.load());
    deaf.join();
}

}  // namespace

int main()
try {
    checkProbesOnlyAfterSilence();
    checkEachSilenceDrawn();
    checkDeadLinkEnds();
    std::printf("TestSocketKeepalive ok\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
