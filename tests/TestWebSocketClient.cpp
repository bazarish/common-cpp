// Bazarish project (c) 2026
#include "bazarish/WebSocketClient.hpp"

#include "bazarish/WebSocket.hpp"
#include "TestUtil.hpp"

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>

#include <chrono>
#include <condition_variable>
#include <functional>
#include <memory>
#include <mutex>
#include <stop_token>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace asio = boost::asio;
using asio::ip::tcp;
using namespace bazarish;
using namespace bazarish::http;

namespace {

constexpr const char* kLoopback = "127.0.0.1";
constexpr const char* kPath = "/socket";
constexpr const char* kProtocol = "test/1";
constexpr int kDeadlineSeconds = 1;
constexpr int kPatienceSeconds = 10;
constexpr const char* kAnswerPath = "/answer";
constexpr int kKeptRounds = 3;
constexpr const char* kUnknownPath = "/nothing";
constexpr int kPromptSeconds = 3;

class MuteListener {
public:
    MuteListener()
        : acceptor_(loop_, tcp::endpoint(asio::ip::make_address(kLoopback), 0))
    {
        take();
        thread_ = std::thread([this]() { loop_.run(); });
    }

    ~MuteListener()
    {
        loop_.stop();
        thread_.join();
    }

    int port() const { return acceptor_.local_endpoint().port(); }

private:
    void take()
    {
        acceptor_.async_accept([this](const boost::system::error_code& error, tcp::socket taken) {
            if (error) {
                return;
            }
            held_.push_back(std::move(taken));
            take();
        });
    }

    asio::io_context loop_;
    tcp::acceptor acceptor_;
    std::thread thread_;
    std::vector<tcp::socket> held_;
};

SocketDial dialTo(const int port)
{
    SocketDial dial;
    dial.host = kLoopback;
    dial.port = port;
    dial.path = kPath;
    dial.tls = false;
    dial.subprotocol = kProtocol;
    dial.connectTimeout = std::chrono::seconds(kDeadlineSeconds);
    return dial;
}

int secondsTaken(const std::function<void()>& work)
{
    const auto started = std::chrono::steady_clock::now();
    work();
    return static_cast<int>(std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now() - started)
                                .count());
}

}  // namespace

int main()
try {
    {
        MuteListener mute;
        KeptAnswer asked;
        const int askTook = secondsTaken([&]() {
            KeptConnection connection(dialTo(mute.port()));
            CHECK(connection.connected());
            asked = connection.get(kAnswerPath, Fetch::eDocument, {});
        });
        CHECK(!asked.reached);
        CHECK(!asked.error.empty());
        CHECK(askTook < kPatienceSeconds);

        SocketDialResult dialled;
        const int dialTook = secondsTaken([&]() {
            dialled = openSocket(
                dialTo(mute.port()), [](const SocketPtr&, const std::vector<unsigned char>&) {},
                [](const SocketPtr&) {});
        });
        CHECK(dialled.socket == nullptr);
        CHECK(!dialled.error.empty());
        CHECK(dialTook < kPatienceSeconds);

        std::stop_source stop;
        SocketDial patient = dialTo(mute.port());
        patient.connectTimeout = std::chrono::seconds(kPatienceSeconds);
        patient.stop = stop.get_token();
        KeptConnection cut(patient);
        CHECK(cut.connected());
        std::thread stopper([&stop]() {
            std::this_thread::sleep_for(std::chrono::seconds(kDeadlineSeconds));
            CHECK(stop.request_stop());
        });
        std::thread other([&patient]() {
            const SocketDialResult stopped = openSocket(
                patient, [](const SocketPtr&, const std::vector<unsigned char>&) {}, [](const SocketPtr&) {});
            CHECK(stopped.socket == nullptr);
        });
        const int cutTook = secondsTaken([&]() {
            CHECK(!cut.get(kAnswerPath, Fetch::eDocument, {}).reached);
            other.join();
            CHECK(!KeptConnection(patient).connected());
        });
        stopper.join();
        CHECK(cutTook < kPromptSeconds);
    }

    {
        Server::Options options;
        options.port = 0;
        Server server(options);

        std::mutex mutex;
        std::condition_variable changed;
        std::vector<std::string> echoed;

        SocketRoutes routes;
        routes.subprotocol = kProtocol;
        routes.message = [](const SocketPtr& socket, const std::vector<unsigned char>& message) {
            socket->send(std::vector<unsigned char>(message.rbegin(), message.rend()));
        };
        server.upgrade(kPath, routes);
        server.get(kAnswerPath, [](const Request&) {
            return Response{200, "text/plain", {}, "here"};
        });

        const int port = server.start();
        CHECK(port > 0);

        KeptConnection connection(dialTo(port));
        CHECK(connection.connected());
        for (int round = 0; round < kKeptRounds; ++round) {
            const KeptAnswer answer
                = connection.get(kAnswerPath, Fetch::eImage, {{"Cookie", "a=b"}});
            CHECK(answer.reached);
            CHECK(answer.status == 200);
            CHECK(answer.bytes == std::string("here").size());
            CHECK(answer.error.empty());
        }
        CHECK(connection.connected());

        const SocketDialResult dialled = openSocket(dialTo(port),
            [&](const SocketPtr&, const std::vector<unsigned char>& message) {
                {
                    const std::lock_guard<std::mutex> lock(mutex);
                    echoed.push_back(std::string(message.begin(), message.end()));
                }
                changed.notify_all();
            },
            [](const SocketPtr&) {});
        CHECK(dialled.error.empty());
        CHECK(dialled.socket != nullptr);

        const std::string sent = "hello";
        dialled.socket->send(std::vector<unsigned char>(sent.begin(), sent.end()));
        {
            std::unique_lock<std::mutex> lock(mutex);
            CHECK(changed.wait_for(lock, std::chrono::seconds(kPatienceSeconds),
                [&]() { return !echoed.empty(); }));
            CHECK(echoed.front() == std::string(sent.rbegin(), sent.rend()));
        }
        dialled.socket->close();
        server.stop();
    }

    {
        Server::Options options;
        options.port = 0;
        options.readTimeout = std::chrono::seconds(kDeadlineSeconds);
        Server server(options);
        SocketRoutes routes;
        routes.subprotocol = kProtocol;
        routes.message = [](const SocketPtr& socket, const std::vector<unsigned char>& message) {
            socket->send(message);
        };
        server.upgrade(kPath, routes);
        const int port = server.start();
        CHECK(port > 0);

        std::mutex mutex;
        std::condition_variable changed;
        bool echoed = false;
        const SocketDialResult dialled = openSocket(dialTo(port),
            [&](const SocketPtr&, const std::vector<unsigned char>&) {
                {
                    const std::lock_guard<std::mutex> lock(mutex);
                    echoed = true;
                }
                changed.notify_all();
            },
            [](const SocketPtr&) {});
        CHECK(dialled.socket != nullptr);
        std::this_thread::sleep_for(std::chrono::seconds(3 * kDeadlineSeconds));
        CHECK(dialled.socket->open());
        const std::string sent = "still here";
        dialled.socket->send(std::vector<unsigned char>(sent.begin(), sent.end()));
        {
            std::unique_lock<std::mutex> lock(mutex);
            CHECK(changed.wait_for(
                lock, std::chrono::seconds(kPatienceSeconds), [&]() { return echoed; }));
        }
        dialled.socket->close();
        server.stop();
    }

    {
        Server::Options options;
        options.port = 0;
        Server server(options);
        SocketRoutes routes;
        routes.subprotocol = kProtocol;
        routes.message = [](const SocketPtr& socket, const std::vector<unsigned char>&) { socket->close(); };
        server.upgrade(kPath, routes);
        SocketDial dial = dialTo(server.start());
        dial.silenceBeforeProbe = []() { return std::chrono::seconds(kPatienceSeconds); };
        const std::vector<std::function<void(Socket&)>> lateCalls = {
            [](Socket& socket) { socket.redrawKeepalive(); },
            [](Socket& socket) { socket.closeWhenSent(); },
            [](Socket& socket) { socket.setProbe([]() {}); },
            [](Socket& socket) { socket.deviceWoke(); },
            [](Socket& socket) { socket.send({'b'}); },
            [](Socket& socket) { socket.close(); },
        };
        for (const std::function<void(Socket&)>& late : lateCalls) {
            SocketPtr socket = openSocket(
                dial, [](const SocketPtr&, const std::vector<unsigned char>&) {}, [](const SocketPtr&) {})
                                   .socket;
            CHECK(socket != nullptr);
            socket->send({'a'});
            CHECK(testutil::waitFor([&]() { return !socket->open(); }));
            socket->close();
            late(*socket);
            const std::weak_ptr<Socket> left = socket;
            socket.reset();
            CHECK(left.expired());
        }
        server.stop();
    }

    {
        Server::Options options;
        options.port = 0;
        Server server(options);
        SocketRoutes routes;
        routes.subprotocol = kProtocol;
        server.upgrade(kPath, routes);
        SocketDial dial = dialTo(server.start());
        dial.path = kUnknownPath;
        dial.connectTimeout = std::chrono::seconds(kPatienceSeconds);
        SocketDialResult refused;
        const int took = secondsTaken([&]() {
            refused = openSocket(
                dial, [](const SocketPtr&, const std::vector<unsigned char>&) {}, [](const SocketPtr&) {});
        });
        CHECK(refused.socket == nullptr);
        CHECK(!refused.error.empty());
        CHECK(took < kPromptSeconds);
        server.stop();
    }

    std::printf("TestWebSocketClient ok\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
