// Bazarish project (c) 2026
#include "bazarish/SealedPeer.hpp"
#include "bazarish/RegistryAnchors.hpp"

#include "TestUtil.hpp"

#include <optional>

using namespace bazarish;

namespace {

constexpr int kStatusOk = 200;
constexpr int kStatusBadRequest = 400;
constexpr int kStatusUnavailable = 503;
constexpr std::size_t kLargeBody = 40 * 1024;
constexpr std::size_t kHugeBody = 300 * 1024;
constexpr std::size_t kLengthBytes = 4;

tunnel::Request read(const std::string& path, const std::string& query)
{
    tunnel::Request request;
    request.method = "GET";
    request.path = path;
    request.query = query;
    return request;
}

std::optional<http::Response> answerOf(http::Server& server, const http::Request& request)
{
    std::optional<http::Response> answer;
    server.dispatch(request, [&answer](http::Response response) { answer = std::move(response); });
    return answer;
}

}  // namespace

int main()
try {
    const peer::NodeKey node = peer::makeNodeKey();
    const std::string fingerprint = node.identity.fingerprint();

    {
        const std::string host = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst.b32.i2p";
        const peer::Address parsed = peer::parseAddress(host + "#" + fingerprint);
        CHECK(parsed.host == host);
        CHECK(parsed.fingerprint == fingerprint);
        CHECK(peer::formatAddress(parsed) == host + "#" + fingerprint);
        CHECK_THROWS(peer::parseAddress(host));
        CHECK_THROWS(peer::parseAddress("#" + fingerprint));
        CHECK_THROWS(peer::parseAddress(host + "#short"));
    }

    {
        const std::vector<std::string> hosts = registry::builtInHosts();
        CHECK(hosts.front() == registry::masterPeerAddress());
        CHECK(peer::parseAddress(hosts.front()).host == registry::kMasterAddress);
        for (const std::string& anchor : hosts) {
            CHECK(peer::parseAddress(anchor).host.ends_with(".b32.i2p"));
        }
    }

    {
        const peer::NodeKey reread = peer::nodeKeyFromPem(peer::nodeKeyPem(node));
        CHECK(reread.identity.fingerprint() == fingerprint);
        CHECK(reread.sealing.publicDer() == node.sealing.publicDer());
    }

    {
        const Bytes card = peer::issueCard(node);
        CHECK(peer::cardSealingKey(card, fingerprint).publicDer() == node.sealing.publicDer());
        const std::string other = Identity::generate().fingerprint();
        bool wrong = false;
        try {
            peer::cardSealingKey(card, other);
        } catch (const peer::WrongPeer&) {
            wrong = true;
        }
        CHECK(wrong);
    }

    {
        using peer::Padding;
        for (const std::size_t size : {std::size_t{0}, std::size_t{100}, kLargeBody}) {
            const SecretBytes message(randomBytes(size));
            CHECK(peer::unframe(peer::frame(message, Padding::eBuckets)) == message);
            CHECK(peer::unframe(peer::frame(message, Padding::eNone)) == message);
            CHECK(peer::frame(message, Padding::eNone).size() == message.size() + kLengthBytes);
        }
        CHECK(peer::frame(SecretBytes(randomBytes(100)), Padding::eBuckets).size() == peer::kBuckets[0]);
        CHECK(peer::frame(SecretBytes(randomBytes(kLargeBody)), Padding::eBuckets).size() == peer::kBuckets[3]);
        const SecretBytes huge(randomBytes(kHugeBody));
        const SecretBytes hugeFramed = peer::frame(huge, Padding::eBuckets);
        CHECK(hugeFramed.size() == 3 * std::end(peer::kBuckets)[-1]);
        CHECK(peer::unframe(hugeFramed) == huge);
        SecretBytes tampered = peer::frame(SecretBytes(randomBytes(10)), Padding::eBuckets);
        tampered.data()[tampered.size() - 1] = 1;
        CHECK_THROWS(peer::unframe(tampered));
        CHECK_THROWS(peer::unframe(SecretBytes(Bytes{0, 0, 1})));
        CHECK_THROWS(peer::unframe(SecretBytes(Bytes{0, 0, 0, 9, 1})));
    }

    {
        http::Server::Options options;
        http::Server face(options);
        http::Server inner(options);
        inner.get("/api/slot/{segment}/{segment}", [](const http::Request& request) {
            http::Response response;
            response.contentType = "application/cbor";
            response.body = request.captures.at(0) + "/" + request.captures.at(1) + "?" + request.query("x");
            return response;
        });
        inner.get("/probe", [](const http::Request& request) {
            http::Response response;
            response.body = request.header("x-probe");
            return response;
        });
        const auto held = std::make_shared<const peer::NodeKey>(peer::nodeKeyFromPem(peer::nodeKeyPem(node)));
        peer::serve(face, [held] { return held; }, inner);

        http::Request cardAsk;
        cardAsk.method = "GET";
        cardAsk.path = peer::kCardPath;
        cardAsk.target = peer::kCardPath;
        const std::optional<http::Response> card = answerOf(face, cardAsk);
        CHECK(card.has_value() && card->status == kStatusOk);
        const Key sealing = peer::cardSealingKey(Bytes(card->body.begin(), card->body.end()), fingerprint);

        const peer::SealedRequest sealed
            = peer::sealRequest(read("/api/slot/5/ab", "x=1"), sealing, peer::Padding::eBuckets);
        http::Request ask;
        ask.method = "POST";
        ask.path = peer::kSealedPath;
        ask.target = peer::kSealedPath;
        ask.body.assign(sealed.frame.begin(), sealed.frame.end());
        const std::optional<http::Response> answered = answerOf(face, ask);
        CHECK(answered.has_value() && answered->status == kStatusOk);
        CHECK(answered->body.size() > peer::kBuckets[0]);
        const tunnel::Response opened = peer::openAnswer(Bytes(answered->body.begin(), answered->body.end()), sealed.reply);
        CHECK(opened.status == kStatusOk);
        CHECK(opened.contentType == "application/cbor");
        CHECK(std::string(opened.body.begin(), opened.body.end()) == "5/ab?1");
        CHECK_THROWS(peer::openAnswer(Bytes(answered->body.begin(), answered->body.end()), Key::generateSealing()));

        const peer::SealedRequest direct = peer::sealRequest(read("/api/slot/5/ab", "x=2"), sealing, peer::Padding::eNone);
        ask.body.assign(direct.frame.begin(), direct.frame.end());
        const std::optional<http::Response> unpadded = answerOf(face, ask);
        CHECK(unpadded.has_value() && unpadded->status == kStatusOk);
        CHECK(unpadded->body.size() < peer::kBuckets[0]);
        const tunnel::Response directOpened = peer::openAnswer(Bytes(unpadded->body.begin(), unpadded->body.end()), direct.reply);
        CHECK(std::string(directOpened.body.begin(), directOpened.body.end()) == "5/ab?2");

        tunnel::Request probe = read("/probe", "");
        probe.headers["X-Probe"] = "kept";
        const peer::SealedRequest probed = peer::sealRequest(probe, sealing, peer::Padding::eNone);
        http::Request probeAsk = ask;
        probeAsk.body.assign(probed.frame.begin(), probed.frame.end());
        const std::optional<http::Response> probeAnswer = answerOf(face, probeAsk);
        CHECK(probeAnswer.has_value() && probeAnswer->status == kStatusOk);
        const tunnel::Response probeOpened
            = peer::openAnswer(Bytes(probeAnswer->body.begin(), probeAnswer->body.end()), probed.reply);
        CHECK(std::string(probeOpened.body.begin(), probeOpened.body.end()) == "kept");

        const std::optional<http::Response> replayed = answerOf(face, ask);
        CHECK(replayed.has_value() && replayed->status == kStatusBadRequest);

        const peer::SealedRequest toOther
            = peer::sealRequest(read("/api/head", ""), Key::generateSealing(), peer::Padding::eNone);
        ask.body.assign(toOther.frame.begin(), toOther.frame.end());
        const std::optional<http::Response> refused = answerOf(face, ask);
        CHECK(refused.has_value() && refused->status == kStatusBadRequest);

        http::Server keyless(options);
        peer::serve(keyless, [] { return std::shared_ptr<const peer::NodeKey>(); }, inner);
        const std::optional<http::Response> noCard = answerOf(keyless, cardAsk);
        CHECK(noCard.has_value() && noCard->status == kStatusUnavailable);

        http::Request plain;
        plain.method = "GET";
        plain.path = "/api/slot/5/ab";
        plain.target = plain.path;
        const std::optional<http::Response> unknown = answerOf(face, plain);
        CHECK(unknown.has_value() && unknown->status != kStatusOk);
    }

    return 0;
} catch (...) {
    return testutil::failed();
}
