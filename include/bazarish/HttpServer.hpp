// Bazarish project (c) 2026
#pragma once

#include <utility>

#include <boost/asio/any_io_executor.hpp>

#include "bazarish/Auth.hpp"
#include "bazarish/Limits.hpp"

#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace bazarish::http {

struct Request {
    std::string method;
    std::string path;
    std::string target;
    std::map<std::string, std::string> headers;
    std::vector<std::string> captures;
    std::string body;

    std::string header(const std::string& name) const;
    std::string cookie(const std::string& name) const;
    std::string query(const std::string& key) const;
    std::string param(const std::string& key) const;
    bool hasHeader(const std::string& name) const;
};

struct Response {
    int status = 200;
    std::string contentType = "application/json";
    std::map<std::string, std::string> headers;
    std::string body;
};

// A route registered with this method answers every method its path is asked with.
inline constexpr char kAnyMethod[] = "*";

using Handler = std::function<Response(const Request&)>;
using Responder = std::function<void(Response)>;
using AsyncHandler = std::function<std::optional<Response>(const Request&, Responder respond)>;

struct SocketRoutes;

auth::Headers collectAuthHeaders(const Request& request);

std::optional<Response> operatorRefusal(const Request& request, std::int64_t now,
    const std::vector<std::string>& operators, auth::ReplayCache& replayCache);

using Filler = std::function<void(const Request&, Response&)>;
Handler filled(Filler handler);

class Server {
public:
    static constexpr std::size_t kMaxSocketQueueBytes = 64 * 1024 * 1024;

    struct Options {
        std::string host = "127.0.0.1";
        int port = 0;
        int threads = 4;
        std::size_t maxHeadBytes = 64 * 1024;
        std::size_t maxTargetBytes = 8 * 1024;
        // A page a person signs in to: no other site may show it inside a frame.
        bool denyFraming = false;
        std::size_t maxBodyBytes = kMaxRequestBodyBytes;
        std::chrono::seconds readTimeout{120};
        // Below the 90 s systemd gives a service to stop.
        std::chrono::seconds stopGrace{20};
        std::string certificate;
        std::string key;
        std::vector<std::string> clientPins;
        // No port; when set, Host must name one of them.
        std::vector<std::string> hosts;
        std::optional<Response> refusal;
        std::string serverName;
        // Off: routes run on the server's threads and are reached only through dispatch.
        bool listen = true;
    };

    explicit Server(Options options);
    ~Server();

    Server(const Server&) = delete;
    Server& operator=(const Server&) = delete;

    void route(const std::string& method, const std::string& pattern, Handler handler);
    void upgrade(const std::string& pattern, SocketRoutes routes);
    void routeAsync(const std::string& method, const std::string& pattern, AsyncHandler handler);
    void get(const std::string& pattern, Handler handler);
    void getAsync(const std::string& pattern, AsyncHandler handler);
    void post(const std::string& pattern, Handler handler);
    void put(const std::string& pattern, Handler handler);
    void del(const std::string& pattern, Handler handler);

    void dispatch(const Request& request, Responder respond);

    int start();
    void stop();
    int port() const;
    boost::asio::any_io_executor executor() const;

private:
    struct Impl;
    std::shared_ptr<Impl> impl_;
};

}  // namespace bazarish::http
