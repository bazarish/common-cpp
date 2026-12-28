// Bazarish project (c) 2026
#include "LoginSigner.hpp"

#include "FederationFetch.hpp"
#include "I2pRouter.hpp"
#include "LinkFailure.hpp"

#include <bazarish/Auth.hpp>
#include <bazarish/Links.hpp>
#include <bazarish/SealedPeer.hpp>
#include <bazarish/Log.hpp>

#include <ctime>
#include <exception>
#include <stdexcept>
#include <utility>

namespace bazarish::client {

namespace {

constexpr std::size_t kMaxServerAnswerBytes = 256 * 1024 * 1024;

// A restarted host left the leases held here; without a new lookup they are used until they expire.
void lookUpAgain(bazarish::i2p::Router& router, const bazarish::i2p::Endpoint& link, const std::string& host)
{
    if (!router.capabilities().leaseSetRefresh || link.lost()) {
        return;
    }
    try {
        (void)router.refreshLeaseSet(link.routingHost(), host);
    } catch (const std::exception& error) {
        log::info("the lease set of {} was not looked up: {}", log::redact(host), error.what());
    }
}

}  // namespace

LoginSigner::LoginSigner(Identity identity, std::string accountLabel, std::filesystem::path i2pDataDir)
    : identity_(std::move(identity))
    , accountLabel_(std::move(accountLabel))
    , i2pDataDir_(std::move(i2pDataDir))
{
}

std::string signLoginChallenge(const Identity& identity, const std::string& challenge)
{
    const service::LoginConsumer consumer = service::readLoginConsumer(challenge);
    const std::optional<service::LoginCallback> callback = service::readLoginCallback(challenge);
    std::string places;
    for (const std::string& place : consumer.place) {
        places += places.empty() ? place : ", " + place;
    }
    log::info("signing a login for \"{}\" at {} as {}{}", consumer.name, places,
        consumer.role, callback ? ", to be sent to " + log::redact(callback->host) : "");
    return service::signLoginBlob(
        identity, static_cast<std::int64_t>(std::time(nullptr)), challenge);
}

std::string LoginSigner::sign(const std::string& challenge) const
{
    return signLoginChallenge(identity_, challenge);
}

std::optional<int> LoginSigner::send(const std::string& challenge) const
{
    const std::optional<service::LoginCallback> callback = service::readLoginCallback(challenge);
    if (!callback) {
        throw std::runtime_error("this challenge names no address to send the signature to");
    }
    const service::KeyedLoginLink keyed = service::splitLoginKey(challenge);
    if (!keyed.key.has_value()) {
        throw std::runtime_error("this link names no key to send the signature under");
    }
    bazarish::i2p::Router& router = readySharedI2pRouter();
    const std::string blob = sign(challenge);
    log::info("sending a login signature to {}", log::redact(callback->host));
    const std::string answer = service::sealLoginAnswer(*keyed.key, {canonicalLink(keyed.link), blob});
    const std::optional<SiteReply> reply = postLoginOverI2p(router, *callback, answer, tunnelPrivacy(), accountLabel_);
    if (!reply) {
        return std::nullopt;
    }
    if (answeredWell(reply->status)
        && !service::loginReceiptHolds(*keyed.key, service::loginAnswerNonce(answer), reply->body)) {
        throw LoginUnconfirmed("the site answered without a receipt for the signature");
    }
    return reply->status;
}

std::optional<std::string> LoginSigner::fetch(
    const std::string& link, const std::atomic<bool>& cancelled) const
{
    const std::optional<service::LoginCallback> address = service::readLoginChallengeLink(link);
    if (!address) {
        throw std::runtime_error("this is not a link to a challenge");
    }
    const std::optional<Bytes> key = service::splitLoginKey(link).key;
    if (!key.has_value()) {
        throw std::runtime_error("this link names no key to fetch the challenge under");
    }
    bazarish::i2p::Router& router = readySharedI2pRouter();
    log::info("fetching a login challenge from {}", log::redact(address->host));
    const std::optional<Bytes> sealed
        = getLoginChallengeOverI2p(router, *address, tunnelPrivacy(), accountLabel_, cancelled);
    if (!sealed) {
        return std::nullopt;
    }
    const std::string challenge = [&]() {
        try {
            std::string opened = service::openLoginChallenge(*key, *sealed);
            service::requireChallengeReturnsTo(opened, address->host);
            return opened;
        } catch (const std::exception& error) {
            throw LinkError(LinkFailure::eServerMalformed, error.what());
        }
    }();
    if (service::splitLoginKey(challenge).key.has_value()) {
        throw LinkError(
            LinkFailure::eServerMalformed, "the fetched challenge carries a key of its own");
    }
    return service::withLoginKey(challenge, *key);
}

std::optional<SiteReply> LoginSigner::askServer(const std::string& address, const std::string& method,
    const std::string& target, const std::string& contentType, const std::string& body) const
{
    const peer::Address host = peer::parseAddress(address);
    if (builtInRouterStarting()) {
        sayStage(FetchStage::eStartingRouter);
    }
    if (bootstrapI2pRouter(i2pDataDir_) == I2pBootstrap::eEmpty) {
        throw LinkError(LinkFailure::eI2pUnreachable, "no reseed answered: this device has no network database");
    }
    bazarish::i2p::Router& router = sharedI2pRouter(i2pDataDir_);
    std::shared_ptr<bazarish::i2p::Endpoint> link;
    {
        const std::lock_guard<std::mutex> lock(linksMutex_);
        std::shared_ptr<bazarish::i2p::Endpoint>& held = serverLinks_[host.host];
        if (!held || held->lost()) {
            held = openSiteLink(router, tunnelPrivacy(), accountLabel_, host.host);
        }
        link = held;
        if (!serverPeer_) {
            serverPeer_ = std::make_unique<peer::Client>(
                router.backend() == bazarish::i2p::Backend::eGateway ? peer::Padding::eBuckets : peer::Padding::eNone);
        }
    }
    const Bytes bytes(body.begin(), body.end());
    tunnel::Request request = peer::requestFor(method, target, bytes);
    const auth::Headers signedHeaders = auth::signRequestTo(
        identity_, host.fingerprint, static_cast<std::int64_t>(std::time(nullptr)), method, target, bytes);
    request.headers.insert(signedHeaders.begin(), signedHeaders.end());
    request.contentType = contentType;
    const peer::RawAsk raw = [&link, &router](const std::string& to, const std::string& rawMethod, const std::string& path,
                                 const Bytes& rawBody) -> std::optional<Bytes> {
        const std::optional<SiteReply> reply = askSiteOverI2p(*link, to, rawMethod, path, {},
            std::string(rawBody.begin(), rawBody.end()), kMaxServerAnswerBytes);
        if (!reply.has_value()) {
            lookUpAgain(router, *link, to);
        }
        if (!reply.has_value() || !answeredWell(reply->status)) {
            return std::nullopt;
        }
        return Bytes(reply->body.begin(), reply->body.end());
    };
    const std::optional<tunnel::Response> answer = serverPeer_->ask(host, request, raw);
    if (!answer.has_value()) {
        return std::nullopt;
    }
    return SiteReply{answer->status, answer->contentType, std::string(answer->body.begin(), answer->body.end())};
}

}  // namespace bazarish::client
