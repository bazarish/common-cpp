// Bazarish project (c) 2026
#include "Client.hpp"
#include "KeptMail.hpp"
#include "Session.hpp"

#include "DeviceTestKit.hpp"
#include "TunnelStub.hpp"

#include <bazarish/Auth.hpp>
#include <bazarish/Certificates.hpp>
#include <bazarish/Crypto.hpp>
#include <bazarish/DeliveryEnvelope.hpp>
#include <bazarish/Errors.hpp>
#include <bazarish/Hybrid.hpp>
#include <bazarish/KeyedSeal.hpp>
#include <bazarish/Pass.hpp>
#include <bazarish/Resolve.hpp>
#include <bazarish/ServerDescriptor.hpp>

#include <bazarish/HttpServer.hpp>

#include "TestUtil.hpp"

#include <functional>
#include <nlohmann/json.hpp>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <stdexcept>
#include <string>
#include <thread>

using namespace bazarish;
using namespace bazarish::client;

namespace {

constexpr std::uint64_t kMailboxUsed = 1234;
constexpr std::uint64_t kMailboxQuota = 50000;
constexpr std::uint64_t kDevicesVersion = 7;
constexpr std::int64_t kOverviewExpires = 1900000000;

std::string requireCaller(const http::Request& request)
{
    const std::string caller = request.header(bazarish::teststub::kCallerHeader);
    if (caller.empty()) {
        throw std::runtime_error("no caller: this request did not come through the tunnel");
    }
    return caller;
}

using StubHandler = std::function<void(const http::Request&, http::Response&)>;

http::Handler stub(StubHandler handler)
{
    return [handler = std::move(handler)](const http::Request& request) {
        http::Response response;
        handler(request, response);
        return response;
    };
}

http::Server::Options localOptions()
{
    http::Server::Options options;
    options.port = 0;
    return options;
}

void respondJson(http::Response& response, const nlohmann::json& body)
{
    response.contentType = "application/json";
    response.body = body.dump();
}

}  // namespace

int main()
try {
    bazarish::setSelfHostedFacadeOnLoopback(true);
    const Identity serverIdentity = Identity::generate();
    const std::string serverFp = serverIdentity.fingerprint();
    const Key servingSealing = Key::generateSealing();
    const std::string aliceDest = "dlkbeyqjykssca6o7qlbwgq4fr2hry7kw2ursn2sh3lt3acox6gqaaaa.b32.i2p";
    const std::string bobDest = "elkbeyqjykssca6o7qlbwgq4fr2hry7kw2ursn2sh3lt3acox6gqaaaa.b32.i2p";

    const devicetest::Account alice;
    const devicetest::Account bob;
    const Bytes bobCardKey = newLinkKey();
    const Bytes aliceCardKey = newLinkKey();

    http::Server server(localOptions());

    server.post("/v1/account/card",
        stub([&](const http::Request& request, http::Response& response) {
            const std::string user = requireCaller(request);
            const Bytes der
                = fromBase64(nlohmann::json::parse(request.body).at("card").get<std::string>());
            const ContactCard card = ContactCard::verify(der);
            CHECK(card.fingerprint() == user);
            CHECK(card.epochs.size() == kCardEpochs);
            CHECK(card.dest == aliceDest);
            CHECK(card.servingSealingKeyDer == servingSealing.publicDer());
            CHECK(linkKeyFromText(nlohmann::json::parse(request.body).at("cardKey").get<std::string>())
                == aliceCardKey);
            respondJson(response, {{"quotaBytes", 10 * 1024 * 1024}, {"approval", "approved"},
                {"held", false}, {"registrationMessage", ""}});
        }));

    server.get("/v1/messaging/destination",
        stub([&](const http::Request& request, http::Response& response) {
            (void)requireCaller(request);
            respondJson(response, {{"dest", aliceDest}});
        }));

    const FetchTransport plainDial = [&](const std::string& toDest, const std::string& op,
                                          const Bytes& sealed) {
        FetchOutcome outcome;
        if (op == "card") {
            CHECK(toDest == bobDest);
            const std::optional<SecretBytes> opened = KeyedSeal(bobCardKey, kCardRequestLabel).open(sealed);
            if (!opened.has_value()) {
                return outcome;
            }
            const CardFetchQuery query = cardFetchQueryFromJson(nlohmann::json::parse(opened->bytes()));
            CHECK(query.fingerprint == bob.fingerprint());
            outcome.ok = true;
            ContactCard card;
            card.issuedAt = static_cast<std::int64_t>(std::time(nullptr));
            card.dest = bobDest;
            const EpochNumber current = epochAt(card.issuedAt);
            card.epochs = {{current, kFirstEpochGeneration, bob.keys.id(), Key::generateSealing().publicDer()},
                {current + 1, kFirstEpochGeneration, bob.keys.id(), Key::generateSealing().publicDer()}};
            card.servingSealingKeyDer = servingSealing.publicDer();
            outcome.sealed = KeyedSeal(bobCardKey, kCardReplyLabel).seal(card.issue(bob.root));
            return outcome;
        }

        CHECK(false);
        return outcome;
    };

    const FetchTransport directDial
        = [&](const std::string& toDest, const std::string& op, const Bytes& body) {
              return plainDial(toDest, op, body);
          };

    server.post("/v1/messaging/clients",
        stub([&](const http::Request& request, http::Response& response) {
            (void)requireCaller(request);
            CHECK(request.header(teststub::kCallerDeviceHeader) == alice.keys.id());
            CHECK(nlohmann::json::parse(request.body).at("install") == "install01");
            CHECK(fromBase64(nlohmann::json::parse(request.body).at("sealing").get<std::string>())
                == alice.keys.sealing().publicDer());
            respondJson(response, {{"ok", true}});
        }));

    server.post("/v1/messaging/passes",
        stub([&](const http::Request& request, http::Response& response) {
            (void)requireCaller(request);
            const nlohmann::json asked = nlohmann::json::parse(request.body).at("passes");
            CHECK(asked.size() == 2);
            CHECK(fromBase64(asked.at(0).get<std::string>()).size() == kDeliveryPassSize);
            respondJson(response, {{"ok", true}});
        }));

    std::atomic<int> revokesAsked{0};
    server.post("/v1/messaging/passes/revoke",
        stub([&](const http::Request& request, http::Response& response) {
            (void)requireCaller(request);
            CHECK(nlohmann::json::parse(request.body).at("passes").size() == 1);
            ++revokesAsked;
            respondJson(response, {{"ok", true}});
        }));

    server.get("/v1/messaging/pending",
        stub([&](const http::Request& request, http::Response& response) {
            (void)requireCaller(request);
            respondJson(response,
                {{"pending",
                    nlohmann::json::array({{{"id", "blob1"}, {"class", "content"}, {"bytes", 9}},
                        {{"id", "blob2"}, {"class", "contact"}, {"bytes", 4}}})}});
        }));

    std::string waitedWith;
    std::string waitedDevices;
    server.get(kEventsPath,
        stub([&](const http::Request& request, http::Response& response) {
            (void)requireCaller(request);
            waitedWith = request.query(kEventsDeferredKey);
            waitedDevices = request.query(kEventsDevicesKey);
            respondJson(response,
                {{"pending",
                     nlohmann::json::array({{{"id", "blob1"}, {"class", "content"}, {"bytes", 9}},
                         {{"id", "blob2"}, {"class", "contact"}, {"bytes", 4}}})},
                    {"usedBytes", kMailboxUsed}, {"quotaBytes", kMailboxQuota},
                    {"devicesVersion", kDevicesVersion}});
        }));

    std::string overviewQuery;
    server.get("/v1/messaging/overview",
        stub([&](const http::Request& request, http::Response& response) {
            (void)requireCaller(request);
            overviewQuery = request.query("hold") + "/" + request.query("since");
            respondJson(response,
                {{"version", "v2"}, {"dest", aliceDest}, {"state", "active"},
                    {"transientExpires", kOverviewExpires}, {"usedBytes", kMailboxUsed},
                    {"quotaBytes", kMailboxQuota}, {"devicesVersion", kDevicesVersion},
                    {"clients",
                        nlohmann::json::array({{{"device", "phone"}, {"current", true},
                            {"queue", 0}}, {{"device", "laptop"}, {"current", false},
                            {"queue", 3}}})}});
        }));

    std::string statusQuery;
    server.get("/v1/account/i2p-status",
        stub([&](const http::Request& request, http::Response& response) {
            (void)requireCaller(request);
            statusQuery = request.query("hold") + "/" + request.query("since");
            respondJson(response,
                {{"approval", "approved"}, {"held", false}, {"registrationMessage", ""}, {"transientExpires", 0}});
        }));

    server.post("/v1/messaging/fetch",
        stub([&](const http::Request& request, http::Response& response) {
            (void)requireCaller(request);
            CHECK(nlohmann::json::parse(request.body).at("ids")
                == nlohmann::json::array({"blob1", "gone"}));
            const std::string opaque("\x01\x02\x03opaque", 9);
            nlohmann::json items = nlohmann::json::array();
            items.push_back({{"id", "blob1"},
                {"blob",
                    nlohmann::json::binary(std::vector<std::uint8_t>(opaque.begin(), opaque.end()))}});
            const std::vector<std::uint8_t> answer = nlohmann::json::to_cbor({{"items", items}});
            response.contentType = "application/cbor";
            response.body = std::string(answer.begin(), answer.end());
        }));

    server.post("/v1/messaging/ack",
        stub([&](const http::Request& request, http::Response& response) {
            (void)requireCaller(request);
            CHECK(nlohmann::json::parse(request.body).at("ids")
                == nlohmann::json::array({"blob1", "blob2"}));
            respondJson(response, {{"ok", true}});
        }));

    const Identity stubServerIdentity = Identity::generate();
    const Key stubServerSealing = Key::generateSealing();
    const Key stubNodeSealing = Key::generateSealing();
    bazarish::teststub::Tunnel tunnelStub(
        server, stubServerIdentity, stubServerSealing, ServerCard::Service::eMessaging);
    bazarish::teststub::Tunnel nodeTunnelStub(
        server, stubServerIdentity, stubNodeSealing, ServerCard::Service::eServerService);
    const int port = server.start();
    CHECK(port > 0);

    ServerEndpoint endpoint;
    endpoint.serverFingerprint = stubServerIdentity.fingerprint();
    endpoint.facades = {Facade{"127.0.0.1", port}};

    Client client(alice.device.copy(), endpoint);

    {
        DestinationInfo serving = client.myDestination();
        CHECK(serving.dest == aliceDest);
        CHECK(serving.servingSealingKeyDer.empty());
        serving.servingSealingKeyDer = servingSealing.publicDer();
        ContactCard content;
        const EpochNumber current = epochAt(nowSeconds());
        content.epochs = {{current, kFirstEpochGeneration, alice.keys.id(), Key::generateSealing().publicDer()},
            {current + 1, kFirstEpochGeneration, alice.keys.id(), Key::generateSealing().publicDer()}};
        const PublishResult result = client.publishCard(content, alice.root, aliceCardKey, serving, 0);
        CHECK(!result.approvalPending);
        CHECK(result.dest == aliceDest);
        CHECK(result.servingSealingKeyDer == servingSealing.publicDer());
        CHECK(!result.cardDer.empty());
    }

    {
        const Descriptor descriptor{bob.fingerprint(), bobDest, bobCardKey};
        const ContactInfo info = client.fetchCard(descriptor, directDial);
        CHECK(info.cardKey == bobCardKey);
        CHECK_THROWS(client.fetchCard(Descriptor{bob.fingerprint(), bobDest, newLinkKey()}, directDial));
        CHECK(info.card.fingerprint() == bob.fingerprint());
        CHECK(info.card.dest == bobDest);
        CHECK(info.card.servingSealingKey().publicDer() == servingSealing.publicDer());
        CHECK(info.card.epochs.size() == kCardEpochs);
    }


    {
        client.registerThisDevice("install01", alice.keys.sealing().publicDer());
        client.registerPasses({Bytes(kDeliveryPassSize, 0x44), Bytes(kDeliveryPassSize, 0x55)});
        client.revokePasses({Bytes(kDeliveryPassSize, 0x44)});
        CHECK(revokesAsked == 1);
    }

    {
        const std::vector<PendingEntry> pending = client.listPending();
        CHECK(pending.size() == 2);
        CHECK(pending[0].id == "blob1");
        CHECK(pending[0].deliveryClass == "content");
        CHECK(pending[1].deliveryClass == "contact");
        CHECK(pending[0].bytes == 9);

        const std::vector<FetchedItem> fetched = client.fetch({"blob1", "gone"});
        CHECK(fetched.size() == 1);
        CHECK(fetched[0].id == "blob1");
        CHECK(fetched[0].blob.size() == 9);
        CHECK(fetched[0].blob[0] == 0x01);

        client.ack({"blob1", "blob2"});
    }

    {
        const Key recipientSealing = Key::fromPublicDer(servingSealing.publicDer());
        const Bytes pass = Bytes(kDeliveryPassSize, 0x33);
        const Bytes sealed = sealDeliveryEnvelope(
            DeliveryEnvelope{"content", bob.fingerprint(), "msg-1", pass, keyDigest(Bytes{0x01}),
                Bytes(kDeliveryAnswerKeyBytes, 0x07)},
            recipientSealing);
        const Bytes plain = hybrid::unseal(sealed, servingSealing).bytes();
        const nlohmann::json inner = nlohmann::json::parse(plain.begin(), plain.end());
        CHECK(inner.at("class") == "content");
        CHECK(inner.at("mailbox") == bob.fingerprint());
        CHECK(inner.at("deliveryId") == "msg-1");
        CHECK(fromBase64(inner.at("pass").get<std::string>()) == pass);
    }

    {
        KeptMail kept;
        CHECK(kept.keep("blob1"));
        DevicesWatch devices;
        devices.hold(kDevicesVersion - 1);
        int moved = 0;
        devices.onMoved([&moved]() { ++moved; });
        const std::vector<PendingEntry> news
            = Session::waitForMail(client, Client::MailWait::eHeld, kept, devices);
        CHECK(waitedWith == "blob1");
        CHECK(waitedDevices == std::to_string(kDevicesVersion - 1));
        CHECK(moved == 1);
        CHECK(devices.moved());
        devices.hold(kDevicesVersion);
        CHECK(!devices.moved());
        (void)Session::waitForMail(client, Client::MailWait::eHeld, kept, devices);
        CHECK(moved == 1);
        CHECK(news.size() == 1 && news.front().id == "blob2");
        CHECK((client.lastMailboxUsage() == MailboxUsage{kMailboxUsed, kMailboxQuota}));
        for (std::size_t i = 0; kept.ids().size() < kMaxDeferredMailItems; ++i) {
            CHECK(kept.keep("held-" + std::to_string(i)));
        }
        CHECK(!kept.keep("one-too-many"));
    }

    {
        const AccountOverview atOnce = client.overview();
        CHECK(overviewQuery == "/");
        CHECK(atOnce.version == "v2");
        CHECK(atOnce.dest == aliceDest);
        CHECK(atOnce.transientExpires == kOverviewExpires);
        CHECK((atOnce.usage == MailboxUsage{kMailboxUsed, kMailboxQuota}));
        CHECK(atOnce.devices.size() == 2 && atOnce.devices[1].queued == 3);
        CHECK(overviewFromJson(overviewToJson(atOnce)) == atOnce);
        (void)client.overview("v1");
        CHECK(overviewQuery == "1/v1");
        CHECK(client.awaitApprovalChange(kApprovalPending).approved());
        CHECK(statusQuery == "1/pending");
    }

    server.stop();

    std::fprintf(stderr, "TestClient passed\n");
    {
        const std::string key = "0123456789abcdef0123456789abcdef";
        const std::string first = deliveryIdFor(key, "msg-1", "mailbox-a");
        CHECK(first.size() == 32);
        CHECK(deliveryIdFor(key, "msg-1", "mailbox-a") == first);
        CHECK(deliveryIdFor(key, "msg-1", "mailbox-b") != first);
        CHECK(deliveryIdFor(key, "msg-2", "mailbox-a") != first);
        CHECK(deliveryIdFor("another-secret", "msg-1", "mailbox-a") != first);
    }

    return 0;
} catch (...) {
    return testutil::failed();
}
