// Bazarish project (c) 2026
#include "FederationFetch.hpp"

#include "I2pRouter.hpp"
#include "LinkFailure.hpp"
#include "PresenceSeed.hpp"
#include "WatchedStream.hpp"

#include <bazarish/Address.hpp>
#include <bazarish/FederationFrame.hpp>
#include <bazarish/I2pHttp.hpp>
#include <bazarish/JsonRead.hpp>
#include <bazarish/Limits.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/PathText.hpp>
#include <bazarish/PrivateFile.hpp>
#include <bazarish/RegistryAnchors.hpp>
#include <bazarish/SealedPeer.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <thread>
#include <stdexcept>
#include <type_traits>

namespace bazarish::client {

constexpr int kReplySeconds = 90;
constexpr char kContactLookupLabel[] = "Contact lookup";
constexpr char kSignInLabel[] = "Sign-in";
constexpr char kServerLabel[] = "Own server";
constexpr char kRegistryLabel[] = "Alias registry";
constexpr char kRegistrySealedPath[] = "/api/sealed";
constexpr char kRegistryFloorFile[] = "registry-floor";
constexpr std::size_t kMaxLoginReceiptBytes = 4 * 1024;
constexpr std::size_t kMaxRegistryAnswerBytes = 1024 * 1024;
constexpr unsigned kMaxRegistryPuzzleThreads = 4;

namespace {

thread_local std::function<void(FetchStage)> stageSink;

std::shared_ptr<bazarish::i2p::Endpoint> takeThrowawayDest(bazarish::i2p::Router& router,
    const bazarish::i2p::Privacy privacy, const std::string& accountLabel,
    const std::string& target,
    const char* const label = kContactLookupLabel,
    const std::stop_token& stop = {})
{
    std::shared_ptr<bazarish::i2p::Endpoint> endpoint = acquireWarmDest(privacy);
    if (endpoint) {
        sayStage(FetchStage::eTakingDest);
        router.retagEndpoint(*endpoint, label, accountLabel);
        return endpoint;
    }
    sayStage(FetchStage::eBuildingDest);
    bazarish::i2p::EndpointConfig config;
    config.privacy = privacy;
    config.published = false;
    config.label = label;
    config.accountLabel = accountLabel;
    config.target = target;
    endpoint = router.createEndpoint(config);
    if (!endpoint->waitReady(std::chrono::seconds(kOwnTunnelsSeconds), stop)) {
        if (stop.stop_requested()) {
            throw std::runtime_error("federation fetch: the work was stopped");
        }
        throw LinkError(
            LinkFailure::eTunnelsBuilding, "federation fetch: this device has no I2P tunnels yet");
    }
    return endpoint;
}

template <class Stream>
void sendI2pHttpRequest(Stream& stream, const std::string& method,
    const std::string& host, const std::string& path,
    const std::map<std::string, std::string>& headers, const std::string& body)
{
    // One write: a far end that answers the head alone and closes would fail a second one, and its answer would be lost.
    stream.writeAll(viewOf(buildI2pHttpRequest(method, host, path, headers, body.size()) + body));
}

// Null when the host is not reached in time; the read deadline is set for what follows.
std::unique_ptr<bazarish::i2p::Stream> dialI2pHttp(bazarish::i2p::Endpoint& endpoint,
    const std::string& host, const std::chrono::seconds dialFor,
    const std::chrono::seconds waitFor)
{
    sayStage(FetchStage::eReaching);
    std::unique_ptr<bazarish::i2p::Stream> stream = endpoint.connect(host, dialFor);
    if (stream) {
        stream->setReadTimeout(waitFor);
    }
    return stream;
}

FetchOutcome exchange(WatchedStream& stream, const std::string& op, const Bytes& sealed)
{
    const FederationFetchResult reply = federationSendFetch(stream, op, sealed);
    FetchOutcome outcome;
    outcome.ok = reply.ok;
    outcome.sealed = reply.sealed;
    outcome.errorCode = reply.errorCode;
    return outcome;
}

FetchOutcome fetchOver(
    bazarish::i2p::Endpoint& endpoint, const std::string& dest, const std::string& op, const Bytes& sealed)
{
    const std::unique_ptr<bazarish::i2p::Stream> stream = dialI2pHttp(endpoint, dest,
        std::chrono::seconds(kDialSeconds), std::chrono::seconds(kReplySeconds));
    if (!stream) {
        throw FetchFailed(
            FetchFailure::eLeaseSetNotFound, "federation fetch: no lease set of " + dest + " found");
    }
    sayStage(FetchStage::eWaiting);
    WatchedStream watched(*stream);
    try {
        return exchange(watched, op, sealed);
    } catch (const std::logic_error&) {
        throw;
    } catch (const std::exception& error) {
        if (!watched.failed()) {
            throw FetchFailed(FetchFailure::eProtocol,
                "federation fetch: " + dest + " answered what does not read: " + error.what());
        }
        if (!stream->answered()) {
            throw FetchFailed(FetchFailure::eNotConnected,
                "federation fetch: " + dest + " did not answer: " + error.what());
        }
        throw FetchFailed(FetchFailure::eBrokeAfterOpen,
            "federation fetch: the answer of " + dest + " broke off: " + error.what());
    }
}

// Empty when the stream failed under the exchange: the site gave no answer.
template <class Exchange>
auto siteAnswer(bazarish::i2p::Stream& stream, const std::string& host, Exchange exchange)
    -> std::optional<std::invoke_result_t<Exchange, WatchedStream&>>
{
    WatchedStream watched(stream);
    try {
        return exchange(watched);
    } catch (const std::exception& error) {
        if (watched.failed()) {
            log::info("{} gave no whole answer: {}", log::redact(host), error.what());
            return std::nullopt;
        }
        std::string reason = "the site's answer does not read: ";
        reason += error.what();
        throw LinkError(LinkFailure::eServerMalformed, reason);
    }
}

}  // namespace

void tellFetchStages(std::function<void(FetchStage)> tell)
{
    stageSink = std::move(tell);
}

void sayStage(const FetchStage stage)
{
    if (stageSink) {
        stageSink(stage);
    }
}

std::shared_ptr<bazarish::i2p::Endpoint> openSiteLink(bazarish::i2p::Router& router,
    const bazarish::i2p::Privacy privacy, const std::string& accountLabel, const std::string& host)
{
    bazarish::i2p::EndpointConfig config;
    config.privacy = privacy;
    config.published = false;
    config.label = kServerLabel;
    config.accountLabel = accountLabel;
    config.target = host;
    sayStage(FetchStage::eBuildingDest);
    std::shared_ptr<bazarish::i2p::Endpoint> endpoint = router.createEndpoint(config);
    if (!endpoint->waitReady(std::chrono::seconds(kOwnTunnelsSeconds))) {
        throw LinkError(LinkFailure::eTunnelsBuilding, "this device has no I2P tunnels yet");
    }
    return endpoint;
}

std::optional<SiteReply> askSiteOverI2p(bazarish::i2p::Endpoint& endpoint, const std::string& host,
    const std::string& method, const std::string& target, const std::map<std::string, std::string>& headers,
    const std::string& body, const std::size_t maxAnswerBytes)
{
    const auto stream
        = dialI2pHttp(endpoint, host, std::chrono::seconds(kDialSeconds), std::chrono::seconds(kReplySeconds));
    if (!stream) {
        return std::nullopt;
    }
    const std::optional<I2pHttpResponse> response = siteAnswer(*stream, host, [&](WatchedStream& watched) {
        sendI2pHttpRequest(watched, method, host, target, headers, body);
        sayStage(FetchStage::eWaiting);
        return readI2pHttpResponse(watched, maxAnswerBytes);
    });
    if (!response) {
        return std::nullopt;
    }
    const auto type = response->headers.find("content-type");
    return SiteReply{response->status, type == response->headers.end() ? std::string() : type->second,
        response->body};
}

FetchOutcome federationFetchOverI2p(bazarish::i2p::Router& router, const std::string& dest,
    const std::string& op, const Bytes& sealed, const bazarish::i2p::Privacy privacy,
    const std::string& accountLabel, const std::stop_token& stop)
{
    const std::shared_ptr<bazarish::i2p::Endpoint> endpoint
        = takeThrowawayDest(router, privacy, accountLabel, dest, kContactLookupLabel, stop);
    const std::stop_callback cut(stop, [&endpoint]() { endpoint->stop(); });
    return fetchOver(*endpoint, dest, op, sealed);
}

std::optional<SiteReply> postLoginOverI2p(bazarish::i2p::Router& router,
    const service::LoginCallback& callback, const std::string& sealedAnswer,
    const bazarish::i2p::Privacy privacy, const std::string& accountLabel)
{
    const std::shared_ptr<bazarish::i2p::Endpoint> endpoint
        = takeThrowawayDest(router, privacy, accountLabel, callback.host, kSignInLabel);
    const auto stream = dialI2pHttp(*endpoint, callback.host, std::chrono::seconds(kDialSeconds),
        std::chrono::seconds(kReplySeconds));
    if (!stream) {
        return std::nullopt;
    }
    const std::optional<I2pHttpResponse> response = siteAnswer(*stream, callback.host, [&](WatchedStream& watched) {
        sendI2pHttpRequest(watched, "POST", callback.host, callback.path,
            {{"Content-Type", "application/json"}}, sealedAnswer);
        sayStage(FetchStage::eWaiting);
        return readI2pHttpResponse(watched, kMaxLoginReceiptBytes);
    });
    if (!response) {
        return std::nullopt;
    }
    return SiteReply{response->status, {}, response->body};
}

std::optional<Bytes> getLoginChallengeOverI2p(bazarish::i2p::Router& router,
    const service::LoginCallback& address, const bazarish::i2p::Privacy privacy,
    const std::string& accountLabel, const std::atomic<bool>& cancelled)
{
    const std::shared_ptr<bazarish::i2p::Endpoint> endpoint
        = takeThrowawayDest(router, privacy, accountLabel, address.host, kSignInLabel);
    if (cancelled.load()) {
        return std::nullopt;
    }
    const auto stream = dialI2pHttp(*endpoint, address.host, std::chrono::seconds(kDialSeconds),
        std::chrono::seconds(kReplySeconds));
    if (!stream || cancelled.load()) {
        return std::nullopt;
    }
    const std::optional<I2pHttpResponse> response
        = siteAnswer(*stream, address.host, [&](WatchedStream& watched) {
              sendI2pHttpRequest(watched, "GET", address.host, address.path, {}, {});
              sayStage(FetchStage::eWaiting);
              return readI2pHttpResponse(
                  watched, service::kLoginChallengeMax + kAeadNonceBytes + kAeadTagBytes);
          });
    if (!response) {
        return std::nullopt;
    }
    if (response->status != kI2pHttpOk) {
        std::string reason = "the site answered HTTP ";
        reason += std::to_string(response->status);
        throw LinkError(LinkFailure::eServerRefused, reason);
    }
    return Bytes(response->body.begin(), response->body.end());
}

namespace {

std::optional<Bytes> askRegistryHost(bazarish::i2p::Endpoint& endpoint, const std::string& host,
    const std::string& method, const std::string& path, const Bytes& body)
{
    const auto stream
        = dialI2pHttp(endpoint, host, std::chrono::seconds(kDialSeconds), std::chrono::seconds(kReplySeconds));
    if (!stream) {
        return std::nullopt;
    }
    const std::map<std::string, std::string> headers = body.empty()
        ? std::map<std::string, std::string>{}
        : std::map<std::string, std::string>{{"Content-Type", "application/octet-stream"}};
    const std::optional<I2pHttpResponse> response = siteAnswer(*stream, host, [&](WatchedStream& watched) {
        sayStage(FetchStage::eSending);
        sendI2pHttpRequest(watched, method, host, path, headers, std::string(body.begin(), body.end()));
        sayStage(FetchStage::eWaiting);
        return readI2pHttpResponse(watched, kMaxRegistryAnswerBytes);
    });
    if (!response.has_value() || response->status != kI2pHttpOk) {
        return std::nullopt;
    }
    return Bytes(response->body.begin(), response->body.end());
}

class RegistryPath {
public:
    RegistryPath(bazarish::i2p::Router& router, const bazarish::i2p::Privacy privacy, std::string accountLabel,
        std::stop_token stop)
        : router_(router), privacy_(privacy), accountLabel_(std::move(accountLabel)), stop_(std::move(stop))
    {
    }

    std::shared_ptr<bazarish::i2p::Endpoint> endpoint()
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (!endpoint_) {
            endpoint_ = takeThrowawayDest(router_, privacy_, accountLabel_, std::string(), kRegistryLabel, stop_);
            if (stop_.stop_requested()) {
                endpoint_->stop();
            }
        }
        return endpoint_;
    }

    void fresh()
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        endpoint_.reset();
    }

    void stop()
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (endpoint_) {
            endpoint_->stop();
        }
    }

private:
    bazarish::i2p::Router& router_;
    const bazarish::i2p::Privacy privacy_;
    const std::string accountLabel_;
    const std::stop_token stop_;
    std::mutex mutex_;
    std::shared_ptr<bazarish::i2p::Endpoint> endpoint_;
};

std::optional<Bytes> askRegistryPeer(bazarish::i2p::Endpoint& endpoint, peer::Client& peers, const std::string& addressText,
    const std::string& method, const std::string& target, const Bytes& body)
{
    const std::optional<tunnel::Response> answer = peers.ask(peer::parseAddress(addressText),
        peer::requestFor(method, target, body),
        [&endpoint](const std::string& host, const std::string& rawMethod, const std::string& path, const Bytes& rawBody) {
            return askRegistryHost(endpoint, host, rawMethod, path, rawBody);
        });
    if (!answer.has_value() || answer->status != kI2pHttpOk) {
        return std::nullopt;
    }
    return answer->body;
}

}  // namespace

std::shared_ptr<registry::HeadFloor> registryFloorIn(const std::filesystem::path& dir)
{
    static std::mutex mutex;
    static std::map<std::filesystem::path, std::shared_ptr<registry::HeadFloor>> floors;
    const std::lock_guard<std::mutex> lock(mutex);
    std::shared_ptr<registry::HeadFloor>& held = floors[dir];
    if (held) {
        return held;
    }
    std::filesystem::create_directories(dir);
    const std::filesystem::path file = dir / kRegistryFloorFile;
    std::uint64_t epoch = 0;
    std::uint64_t seq = 0;
    if (std::filesystem::exists(file)) {
        std::istringstream stored(readFileText(file));
        if (!(stored >> epoch >> seq)) {
            throw std::runtime_error("the registry floor at " + utf8OfPath(file) + " does not read");
        }
    }
    held = std::make_shared<registry::HeadFloor>(epoch, seq, [file](const std::uint64_t newEpoch, const std::uint64_t newSeq) {
        writePrivateFile(file, std::to_string(newEpoch) + " " + std::to_string(newSeq));
    });
    return held;
}

registry::RegistryLink registryLinkOverI2p(bazarish::i2p::Router& router, const bazarish::i2p::Privacy privacy,
    const std::string& accountLabel, std::shared_ptr<registry::HeadFloor> floor, const std::stop_token& stop)
{
    const auto path = std::make_shared<RegistryPath>(router, privacy, accountLabel, stop);
    const auto pathStop
        = std::make_shared<std::stop_callback<std::function<void()>>>(stop, std::function<void()>([path] { path->stop(); }));
    const auto cards = std::make_shared<peer::Client>(
        router.backend() == bazarish::i2p::Backend::eGateway ? peer::Padding::eBuckets : peer::Padding::eNone);
    registry::RegistryLink link;
    link.get = [path, pathStop, cards](const std::string& address, const std::string& target) {
        return askRegistryPeer(*path->endpoint(), *cards, address, "GET", target, {});
    };
    link.postSealed = [path, pathStop, cards](const Bytes& sealed) {
        return askRegistryPeer(
            *path->endpoint(), *cards, registry::masterPeerAddress(), "POST", kRegistrySealedPath, sealed);
    };
    link.freshPath = [path] { path->fresh(); };
    link.readHosts = registry::builtInHosts();
    link.relayHosts.assign(std::begin(registry::kRelayAddresses), std::end(registry::kRelayAddresses));
    link.root = registry::builtInRoot();
    link.floor = std::move(floor);
    link.clock = [] { return static_cast<std::uint64_t>(systemUtcSeconds()); };
    link.puzzleThreads = std::clamp(std::thread::hardware_concurrency(), 1U, kMaxRegistryPuzzleThreads);
    return link;
}

}  // namespace bazarish::client
