// Bazarish project (c) 2026
#include "Session.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/KeyedSeal.hpp>
#include <bazarish/Links.hpp>
#include <bazarish/LoginChallenge.hpp>
#include <bazarish/Portal.hpp>

#include "TestUtil.hpp"

#include <nlohmann/json.hpp>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <optional>
#include <string>

using namespace bazarish;
using namespace bazarish::client;

namespace {

std::int64_t now()
{
    return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch())
        .count();
}

service::LoginConsumer portalConsumer()
{
    return service::LoginConsumer{
        "Bazarish server service", {"http://node.example"}, "Account owner"};
}

nlohmann::json envelopeWith(const service::LoginConsumer& consumer)
{
    return nlohmann::json{
        {"v", service::kLoginChallengeVersion},
        {"nonce", toHex(randomBytes(16))},
        {"ts", now()},
        {"consumer",
            {{"name", consumer.name}, {"place", consumer.place}, {"role", consumer.role}}},
        {"tag", "irrelevant-to-the-client"},
    };
}

std::string encodedChallenge(const nlohmann::json& envelope)
{
    return service::encodeLoginChallenge(envelope.dump());
}

const std::string kSiteHost = std::string(52, 'a') + ".b32.i2p";
const std::string kBlindedHost = std::string(56, 'b') + ".b32.i2p";

service::LoginConsumer siteConsumer()
{
    return service::LoginConsumer{
        "An I2P site", {"https://site.example", "http://" + kSiteHost, kBlindedHost}, "Member"};
}

std::string withCallback(const nlohmann::json& callback)
{
    nlohmann::json envelope = envelopeWith(siteConsumer());
    envelope["callback"] = callback;
    return encodedChallenge(envelope);
}

void testCallbacks(const Session& session)
{
    const std::optional<service::LoginCallback> none
        = service::readLoginCallback(encodedChallenge(envelopeWith(siteConsumer())));
    CHECK(!none.has_value());

    const std::optional<service::LoginCallback> plain
        = service::readLoginCallback(withCallback("http://" + kSiteHost + "/login?step=2&x=%20"));
    CHECK(plain.has_value() && plain->host == kSiteHost && plain->path == "/login?step=2&x=%20");
    const std::optional<service::LoginCallback> blinded
        = service::readLoginCallback(withCallback("http://" + kBlindedHost + "/in"));
    CHECK(blinded.has_value() && blinded->host == kBlindedHost);

    const std::string elsewhere = std::string(52, 'c') + ".b32.i2p";
    for (const std::string& refused : {
             "https://" + kSiteHost + "/login",
             "http://" + kSiteHost + ":8080/login",
             "http://" + kSiteHost,
             "http://" + kSiteHost + "/a b",
             "http://" + kSiteHost + "/login#here",
             "http://" + kSiteHost + "/say\"hi\"",
             "http://" + kSiteHost + "/back\\slash",
             "http://" + kSiteHost + "/<b>",
             std::string("http://site.example/login"),
             "http://user@" + kSiteHost + "/login",
         }) {
        CHECK_THROWS(service::readLoginCallback(withCallback(refused)));
        CHECK_THROWS(session.signLogin(withCallback(refused)));
    }
    CHECK_THROWS(service::readLoginCallback(withCallback(42)));

    service::LoginChallenge site("site-secret", siteConsumer());
    const std::string issued = site.issue(now(), "http://" + kSiteHost + "/login");
    CHECK(service::readLoginCallback(issued)->path == "/login");
    CHECK(service::verifyLoginBlob(session.signLogin(issued), now(), issued)
        == session.fingerprint());
    CHECK(site.verify(issued, session.signLogin(issued), now()) == session.fingerprint());

    const std::string unlisted = site.issue(now(), "http://" + elsewhere + "/login");
    CHECK(service::readLoginCallback(unlisted)->host == elsewhere);
    CHECK(site.verify(unlisted, session.signLogin(unlisted), now()) == session.fingerprint());

    const auto edited = [](const std::string& challenge, const auto& change) {
        nlohmann::json envelope = nlohmann::json::parse(service::decodeLoginChallenge(challenge));
        change(envelope);
        return encodedChallenge(envelope);
    };
    const auto fresh = [&] { return site.issue(now(), "http://" + kSiteHost + "/login"); };
    for (const std::string& forged : {
             edited(fresh(),
                 [&](nlohmann::json& e) { e["callback"] = "http://" + elsewhere + "/login"; }),
             edited(fresh(), [](nlohmann::json& e) { e["callback"] = "http://" + kSiteHost + "/x"; }),
             edited(fresh(), [](nlohmann::json& e) { e.erase("callback"); }),
             edited(site.issue(now()),
                 [](nlohmann::json& e) { e["callback"] = "http://" + kSiteHost + "/login"; }),
         }) {
        CHECK_THROWS(site.verify(forged, session.signLogin(forged), now()));
    }

    const std::int64_t minted = now();
    CHECK(service::loginChallengeExpiresAt(site.issue(minted))
        == minted + service::kLoginWindowSeconds);
    nlohmann::json undated = envelopeWith(siteConsumer());
    undated.erase("ts");
    CHECK_THROWS(service::loginChallengeExpiresAt(encodedChallenge(undated)));
}

void testChallengeLinks()
{
    const std::string at = webLink(std::string(kSignKind) + service::kLoginLinkField);
    CHECK(!service::readLoginChallengeLink(encodedChallenge(envelopeWith(siteConsumer())))
            .has_value());
    const std::optional<service::LoginCallback> link
        = service::readLoginChallengeLink(at + kSiteHost + "/login/c/5f3c");
    CHECK(link.has_value() && link->host == kSiteHost && link->path == "/login/c/5f3c");
    CHECK(service::readLoginChallengeLink(std::string(kSchemeLinkPrefix) + kSignKind
              + service::kLoginLinkField + kSiteHost + "/login/c/5f3c")
              ->host
        == kSiteHost);
    for (const std::string& refused : {
             at + "site.example/login/c/5f3c",
             at + kSiteHost,
             at + kSiteHost + ":8080/c",
             at + "http://" + kSiteHost + "/c",
             at + kSiteHost + "/a b",
             at + kSiteHost + "/" + std::string(service::kLoginCallbackMax, 'c'),
         }) {
        CHECK_THROWS(service::readLoginChallengeLink(refused));
    }

    service::requireChallengeReturnsTo(withCallback("http://" + kSiteHost + "/in"), kSiteHost);
    CHECK_THROWS(service::requireChallengeReturnsTo(
        withCallback("http://" + kBlindedHost + "/in"), kSiteHost));
    CHECK_THROWS(service::requireChallengeReturnsTo(
        encodedChallenge(envelopeWith(siteConsumer())), kSiteHost));
}

void testKeyedLinks()
{
    const Bytes key = newLinkKey();
    const std::string at = std::string(kSchemeLinkPrefix) + kSignKind + service::kLoginLinkField
        + kSiteHost + "/login/c/5f3c";
    const service::KeyedLoginLink keyedAt = service::splitLoginKey(service::withLoginKey(at, key));
    CHECK(keyedAt.link == at && keyedAt.key == key);
    const std::optional<service::LoginCallback> place
        = service::readLoginChallengeLink(service::withLoginKey(at, key));
    CHECK(place.has_value() && place->path == "/login/c/5f3c");
    CHECK(!service::splitLoginKey(at).key.has_value());
    CHECK_THROWS(service::splitLoginKey(at + service::kLoginKeyField + "short"));

    service::LoginChallenge site("site-secret", siteConsumer());
    const std::string challenge = site.issue(now(), "http://" + kSiteHost + "/login/callback");
    const std::string keyed = service::withLoginKey(challenge, key);
    CHECK(service::readLoginConsumer(keyed) == siteConsumer());
    CHECK(service::readLoginCallback(keyed)->host == kSiteHost);
    const Identity signer = Identity::generate();
    CHECK(service::verifyLoginBlob(service::signLoginBlob(signer, now(), keyed), now(), challenge)
        == signer.fingerprint());

    CHECK(service::openLoginChallenge(key, service::sealLoginChallenge(key, challenge)) == challenge);
    CHECK_THROWS(service::openLoginChallenge(newLinkKey(), service::sealLoginChallenge(key, challenge)));

    const service::LoginAnswer answer{challenge, service::signLoginBlob(signer, now(), challenge)};
    const std::string body = service::sealLoginAnswer(key, answer);
    CHECK(body.find(answer.blob) == std::string::npos);
    const std::optional<service::LoginAnswer> opened = service::openLoginAnswer(key, body);
    CHECK(opened.has_value() && opened->challenge == challenge && opened->blob == answer.blob);
    CHECK(!service::openLoginAnswer(newLinkKey(), body).has_value());
    nlohmann::json renamed = nlohmann::json::parse(body);
    renamed["nonce"] = toHex(randomBytes(16));
    CHECK(!service::openLoginAnswer(key, renamed.dump()).has_value());
    const std::string receipt = service::loginReceipt(key, body);
    CHECK(service::loginReceiptHolds(key, service::loginAnswerNonce(body), receipt));
    CHECK(!service::loginReceiptHolds(newLinkKey(), service::loginAnswerNonce(body), receipt));
    CHECK(!service::loginReceiptHolds(key, toHex(randomBytes(16)), receipt));
    CHECK(!service::loginReceiptHolds(key, service::loginAnswerNonce(body), "{}"));
    CHECK(!service::loginReceiptHolds(key, service::loginAnswerNonce(body), R"({"ok": true})"));
    CHECK(!service::loginReceiptHolds(key, service::loginAnswerNonce(body), "not json"));
    CHECK(!service::loginReceiptHolds(key, service::loginAnswerNonce(body), R"({"receipt": "!"})"));
    CHECK(service::loginAnswerNonce(body)
        == nlohmann::json::parse(service::decodeLoginChallenge(challenge))
               .at("nonce")
               .get<std::string>());
}

}  // namespace

int main()
try {
    namespace fs = std::filesystem;
    const testutil::ScratchDir scratch("login");
    const fs::path dir = scratch.path() / "account.db";

    testKeyedLinks();

    {
        const std::unique_ptr<Session> session = Session::create(dir, AccountKind::eUser, "pw", "alice");
        const std::string fingerprint = session->fingerprint();
        service::LoginChallenge portal("portal-secret", portalConsumer());
        const std::string challenge = portal.issue(now());

        const std::string blob = session->signLogin(challenge);
        CHECK(!blob.empty());

        CHECK(service::verifyLoginBlob(blob, now(), challenge) == fingerprint);

        CHECK_THROWS(service::verifyLoginBlob(blob, now(), portal.issue(now())));

        CHECK_THROWS(service::verifyLoginBlob(blob + "x", now(), challenge));

        CHECK_THROWS(service::verifyLoginBlob(blob, now() + 100000, challenge));

        CHECK_THROWS(session->signLogin("portal-challenge-" + toHex(randomBytes(16))));
        const std::string text = envelopeWith(portalConsumer()).dump();
        CHECK_THROWS(session->signLogin(toBase64(Bytes(text.begin(), text.end()))));
        CHECK_THROWS(session->signLogin(challenge + "&c=x"));
        CHECK_THROWS(session->signLogin(
            webLink(kInviteKind) + challenge.substr(schemeLink(kSignKind).size())));
        CHECK_THROWS(session->signLogin(encodedChallenge(
            {{"v", service::kLoginChallengeVersion}, {"nonce", "abc"}, {"ts", now()}})));

        service::LoginConsumer partial = portalConsumer();
        partial.role.clear();
        CHECK_THROWS(session->signLogin(encodedChallenge(envelopeWith(partial))));

        service::LoginConsumer overlong = portalConsumer();
        overlong.name = std::string(service::kConsumerNameMax + 1, 'a');
        CHECK_THROWS(session->signLogin(encodedChallenge(envelopeWith(overlong))));
        service::LoginConsumer painted = portalConsumer();
        painted.name = "Your server\nplace: somewhere-else.i2p";
        CHECK_THROWS(session->signLogin(encodedChallenge(envelopeWith(painted))));
        service::LoginConsumer separated = portalConsumer();
        separated.name = "Your server\u2028place: somewhere-else.i2p";
        CHECK_THROWS(session->signLogin(encodedChallenge(envelopeWith(separated))));
        service::LoginConsumer paintedPlace = portalConsumer();
        paintedPlace.place = {"http://node.example\nsomewhere-else.i2p"};
        CHECK_THROWS(session->signLogin(encodedChallenge(envelopeWith(paintedPlace))));
        service::LoginConsumer crowded = portalConsumer();
        crowded.place.clear();
        for (std::size_t i = 0; i <= service::kConsumerPlacesMax; ++i) {
            crowded.place.push_back("http://node" + std::to_string(i) + ".example");
        }
        CHECK_THROWS(session->signLogin(encodedChallenge(envelopeWith(crowded))));

        service::LoginConsumer both = portalConsumer();
        both.place = {"https://node.example", "http://node.b32.i2p"};
        CHECK(!session->signLogin(encodedChallenge(envelopeWith(both))).empty());

        nlohmann::json future = envelopeWith(portalConsumer());
        future["v"] = service::kLoginChallengeVersion + 1;
        CHECK_THROWS(session->signLogin(encodedChallenge(future)));

        testCallbacks(*session);
        testChallengeLinks();
    }

    std::printf("TestLogin: all checks passed\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
