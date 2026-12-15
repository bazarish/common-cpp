// Bazarish project (c) 2026
#pragma once

#include <bazarish/Auth.hpp>
#include <bazarish/Certificates.hpp>
#include <bazarish/Crypto.hpp>
#include <bazarish/HttpServer.hpp>
#include <bazarish/Tunnel.hpp>

#include <atomic>
#include <cstdio>
#include <ctime>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace bazarish::teststub {

inline constexpr const char* kCallerHeader = "x-bazarish-test-caller";
inline constexpr const char* kCallerDeviceHeader = "x-bazarish-test-device";
inline constexpr const char* kCallerCertHeader = "x-bazarish-test-cert";

class Tunnel {
public:
    Tunnel(bazarish::http::Server& server, const Identity& serverIdentity, const Key& sealing,
        const ServerCard::Service service)
        : sealing_(Key::fromPrivatePem(sealing.privatePem()))
        , fingerprint_(serverIdentity.fingerprint())
    {
        const bool node = service == ServerCard::Service::eServerService;
        const Bytes card = ServerCard::issue(serverIdentity, service,
            Key::fromPublicDer(sealing.publicDer()));
        server.get(node ? bazarish::tunnel::kNodeCardPath : bazarish::tunnel::kServerCardPath,
            [card](const bazarish::http::Request&) {
                bazarish::http::Response response;
                response.contentType = "application/octet-stream";
                response.body = std::string(card.begin(), card.end());
                return response;
            });
        server.routeAsync("POST",
            node ? bazarish::tunnel::kNodeTunnelPath : bazarish::tunnel::kTunnelPath,
            [this, &server](const bazarish::http::Request& request,
                bazarish::http::Responder respond) -> std::optional<bazarish::http::Response> {
                try {
                    serve(server, request, std::move(respond));
                } catch (const std::exception& error) {
                    std::fprintf(stderr, "tunnel stub: %s\n", error.what());
                    bazarish::http::Response failed;
                    failed.status = 500;
                    return failed;
                }
                return std::nullopt;
            });
    }

    int opened() const
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        return opened_;
    }

    void refuseNext() { refuseNext_ = true; }

    void refuseNextOpaquely() { refuseOpaquely_ = true; }

    void answerNextWithTheLastAnswer() { replayAnswer_ = true; }

    void answerNextMalformed() { malformNext_ = true; }

private:
    void serve(bazarish::http::Server& server, const bazarish::http::Request& request,
        bazarish::http::Responder respond)
    {
        const Bytes frame(request.body.begin(), request.body.end());
        const auto sealed = [respond](const Bytes& body) {
            bazarish::http::Response response;
            response.contentType = "application/octet-stream";
            response.body = std::string(body.begin(), body.end());
            respond(std::move(response));
        };
        if (bazarish::tunnel::isHello(frame)) {
            const bazarish::tunnel::Hello hello = bazarish::tunnel::openHello(frame, sealing_);
            const auth::DeviceCaller caller = auth::verifyDeviceRequest(hello.signature,
                static_cast<std::int64_t>(std::time(nullptr)), bazarish::tunnel::kHelloMethod,
                bazarish::tunnel::kHelloPath, bazarish::tunnel::helloSigned(hello.secret, fingerprint_).bytes(),
                replays_);
            {
                const std::lock_guard<std::mutex> lock(mutex_);
                secrets_.push_back({hello.secret, caller.user, caller.device, caller.certDer, 0});
                ++opened_;
            }
            sealed(bazarish::tunnel::sealWelcome(
                {static_cast<std::int64_t>(std::time(nullptr)) + 3600},
                Key::fromPublicDer(hello.replyKeyDer)));
            return;
        }

        const std::string handle = bazarish::tunnel::handleOf(frame);
        SecretBytes key;
        std::string caller;
        std::string device;
        Bytes certDer;
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            for (Opened& open : secrets_) {
                for (std::uint64_t seq = open.lastSeq + 1;
                    seq <= open.lastSeq + kHandleWindow; ++seq) {
                    if (auth::sessionHandle(open.secret, seq) == handle) {
                        open.lastSeq = seq;
                        key = bazarish::tunnel::deriveTunnelKey(open.secret,
                            auth::sessionIdOf(open.secret, auth::HashEra::eKeyDigest), auth::HashEra::eKeyDigest);
                        caller = open.user;
                        device = open.device;
                        certDer = open.certDer;
                        break;
                    }
                }
                if (!key.empty()) {
                    break;
                }
            }
        }
        if (key.empty()) {
            std::fprintf(stderr, "tunnel stub: no session for handle %s\n", handle.c_str());
            bazarish::http::Response response;
            response.status = 400;
            respond(std::move(response));
            return;
        }

        if (refuseOpaquely_) {
            refuseOpaquely_ = false;
            sealed(randomBytes(kOpaqueRefusalBytes));
            return;
        }
        if (malformNext_) {
            malformNext_ = false;
            const std::string unreadable = "not an encoded response";
            sealed(bazarish::tunnel::carry(handle, key, bazarish::tunnel::Direction::eAnswer,
                SecretBytes(Bytes(unreadable.begin(), unreadable.end()))));
            return;
        }
        if (replayAnswer_) {
            replayAnswer_ = false;
            const std::lock_guard<std::mutex> lock(mutex_);
            sealed(lastAnswer_);
            return;
        }
        if (refuseNext_) {
            refuseNext_ = false;
            bazarish::tunnel::Response inner;
            inner.status = 401;
            inner.contentType = "application/json";
            const std::string body
                = R"({"error":{"code":"SESSION_INVALID","message":"gone"}})";
            inner.body = Bytes(body.begin(), body.end());
            sealed(bazarish::tunnel::carry(handle, key, bazarish::tunnel::Direction::eAnswer,
                bazarish::tunnel::encodeResponse(inner)));
            return;
        }

        const bazarish::tunnel::Request carried
            = bazarish::tunnel::decodeRequest(bazarish::tunnel::open(
                frame, key, bazarish::tunnel::Direction::eRequest, handle));
        bazarish::http::Request inner;
        inner.method = carried.method;
        inner.path = carried.path;
        inner.target = carried.query.empty() ? carried.path : carried.path + "?" + carried.query;
        inner.body = std::string(carried.body.bytes().begin(), carried.body.bytes().end());
        for (const auto& [name, value] : carried.headers) {
            std::string lowered = name;
            for (char& c : lowered) {
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            }
            inner.headers[lowered] = value;
        }
        inner.headers[kCallerHeader] = caller;
        inner.headers[kCallerDeviceHeader] = device;
        inner.headers[kCallerCertHeader] = toBase64(certDer);
        server.dispatch(inner, [this, sealed, handle, key](bazarish::http::Response answer) {
            bazarish::tunnel::Response out;
            out.status = answer.status;
            out.contentType = answer.contentType;
            out.body = Bytes(answer.body.begin(), answer.body.end());
            const Bytes frame
                = bazarish::tunnel::carry(handle, key, bazarish::tunnel::Direction::eAnswer,
                    bazarish::tunnel::encodeResponse(out));
            {
                const std::lock_guard<std::mutex> lock(mutex_);
                lastAnswer_ = frame;
            }
            sealed(frame);
        });
    }

    static constexpr std::uint64_t kHandleWindow = 64;

    static constexpr std::size_t kOpaqueRefusalBytes = 64;

    struct Opened {
        SecretBytes secret;
        std::string user;
        std::string device;
        Bytes certDer;
        std::uint64_t lastSeq = 0;
    };

    Key sealing_;
    std::string fingerprint_;
    auth::ReplayCache replays_;
    mutable std::mutex mutex_;
    std::vector<Opened> secrets_;
    int opened_ = 0;
    std::atomic<bool> refuseNext_{false};
    std::atomic<bool> refuseOpaquely_{false};
    std::atomic<bool> replayAnswer_{false};
    std::atomic<bool> malformNext_{false};
    Bytes lastAnswer_;
};

}  // namespace bazarish::teststub
