// Bazarish project (c) 2026
#include "bazarish/GatewayChannel.hpp"
#include "bazarish/JsonRead.hpp"
#include "bazarish/Hybrid.hpp"

#include "TestUtil.hpp"

#include <algorithm>
#include <chrono>
#include <limits>
#include <random>
#include <set>
#include <string>
#include <vector>

using namespace bazarish;
using namespace bazarish::gateway;

namespace {

constexpr int kDraws = 16;
// CBOR heads and tags around a padded message.
constexpr std::size_t kFraming = 64;
constexpr std::uint64_t kSeed = 1112;
constexpr std::size_t kFullSocketBytes = 1024 * 1024;
constexpr std::size_t kMessageBytes = 300;
constexpr std::uint32_t kStorageRef = 7;
constexpr std::uint32_t kMessageRef = 9;
constexpr int kRecords = 4000;
// Two samples of kRecords from one distribution part by more than this once in a million.
constexpr double kSameDistribution = 0.06;
constexpr std::size_t kMailWaitBytes = 1300;
constexpr std::size_t kAnswerBytes = 500;
constexpr std::size_t kDistinctLengths = 200;
// Half the lengths a ping can take, met over the drawn pings.
constexpr std::size_t kDistinctPingLengths = kMaxPingPayloadBytes / 2;
constexpr std::uint32_t kAnyRef = 7;
constexpr std::uint64_t kAnyCredit = 123456;
constexpr std::size_t kVoiceBytes = 160;
constexpr int kKeepaliveBins = 4;
// A bin of a uniform draw holds a quarter of kRecords, give or take far less than a twentieth.
constexpr int kKeepaliveBinSlack = 20;

class SeededRandom final : public shape::RandomSource {
public:
    explicit SeededRandom(const std::uint64_t seed) : engine_(seed) {}
    std::uint64_t next() override { return engine_(); }

private:
    std::mt19937_64 engine_;
};

class Captured final : public http::Socket {
public:
    void send(std::vector<unsigned char> message) override { sent.push_back(std::move(message)); }
    std::size_t pending() const override { return backlog; }
    void close() override {}
    void closeWhenSent() override {}
    bool open() const override { return true; }
    void setWritten(std::function<void()> told) override { written = std::move(told); }

    std::vector<std::vector<unsigned char>> sent;
    std::size_t backlog = 0;
    std::function<void()> written;
};

double kolmogorovSmirnov(std::vector<std::size_t> one, std::vector<std::size_t> two)
{
    std::sort(one.begin(), one.end());
    std::sort(two.begin(), two.end());
    double widest = 0;
    std::size_t i = 0;
    std::size_t j = 0;
    while (i < one.size() && j < two.size()) {
        const std::size_t at = std::min(one[i], two[j]);
        while (i < one.size() && one[i] == at) {
            ++i;
        }
        while (j < two.size() && two[j] == at) {
            ++j;
        }
        const double gap = static_cast<double>(i) / static_cast<double>(one.size())
            - static_cast<double>(j) / static_cast<double>(two.size());
        widest = std::max(widest, gap < 0 ? -gap : gap);
    }
    return widest;
}

std::string anyHost()
{
    return std::string(52, 'a') + ".b32.i2p";
}

std::vector<Bytes> datagrams()
{
    return {encodeRawSend(kAnyRef, anyHost(), randomBytes(kVoiceBytes)),
        encode(FrameType::eRawRecv, kAnyRef, randomBytes(kVoiceBytes))};
}

std::vector<Bytes> frameClasses()
{
    return {encodeCredit(kAnyRef, kAnyCredit),
        encodeJson(FrameType::eEndpointStatus, kAnyRef,
            {{"ready", true}, {"host", anyHost()}, {"tunnelsIn", 3},
                {"tunnelsOut", 3}, {"leaseSets", 1}, {"localRoute", false}}),
        encode(FrameType::eStreamData, kAnyRef, randomBytes(kAnswerBytes)),
        encode(FrameType::eStreamData, kAnyRef, randomBytes(kMailWaitBytes)),
        datagrams().front(), datagrams().back()};
}

void checkRecordPadding(const SecretBytes& sessionKey, const Bytes& salt)
{
    Records clientSide(sessionKey, salt, Side::eClient);
    Records gatewaySide(sessionKey, salt, Side::eGateway);
    SeededRandom random(kSeed);
    const std::vector<Bytes> classes = frameClasses();
    std::vector<std::vector<std::size_t>> lengths(classes.size());
    for (std::size_t kind = 0; kind < classes.size(); ++kind) {
        CHECK(kRecordHeaderBytes + classes[kind].size() <= kRecordPadFloor);
        std::set<std::size_t> distinct;
        for (int i = 0; i < kRecords; ++i) {
            const Bytes record
                = clientSide.seal(padRecord(classes[kind], kRecordActive, random));
            CHECK(record.size() >= static_cast<std::size_t>(kRecordPadFloor) + kAeadTagBytes);
            CHECK(record.size() <= static_cast<std::size_t>(kRecordPadCeiling) + kAeadTagBytes);
            lengths[kind].push_back(record.size());
            distinct.insert(record.size());
            const std::optional<Bytes> opened = gatewaySide.open(record);
            CHECK(opened.has_value());
            const std::optional<RecordBody> body = unpadRecord(*opened);
            CHECK(body.has_value());
            CHECK(body->frame == classes[kind]);
            CHECK(body->flags == kRecordActive);
        }
        CHECK(distinct.size() > kDistinctLengths);
    }
    for (std::size_t one = 0; one < classes.size(); ++one) {
        for (std::size_t two = one + 1; two < classes.size(); ++two) {
            const double distance = kolmogorovSmirnov(lengths[one], lengths[two]);
            std::printf("record lengths, class %zu against %zu: KS %.4f\n", one, two, distance);
            CHECK(distance < kSameDistribution);
        }
    }

    const Bytes bulk = encode(FrameType::eStreamData, kAnyRef, randomBytes(kMaxBodyBytes));
    std::set<std::size_t> bulkLengths;
    for (int i = 0; i < kDraws; ++i) {
        const Bytes plaintext = padRecord(bulk, 0, random);
        CHECK(plaintext.size() >= kRecordHeaderBytes + bulk.size());
        CHECK(plaintext.size() <= kMaxPaddedBytes);
        bulkLengths.insert(plaintext.size());
        CHECK(unpadRecord(plaintext)->frame == bulk);
    }
    CHECK(bulkLengths.size() > 1);
    CHECK_THROWS(padRecord(Bytes(kMaxFrameBytes + 1, 0), 0, random));

    CHECK(!unpadRecord(Bytes{}).has_value());
    CHECK(!unpadRecord(Bytes{0, 0}).has_value());
    Bytes lying = padRecord(classes.front(), 0, random);
    std::fill_n(lying.begin() + kRecordFlagsBytes, kRecordLengthBytes,
        std::numeric_limits<std::uint8_t>::max());
    CHECK(!unpadRecord(lying).has_value());
    std::set<std::size_t> pingLengths;
    for (int i = 0; i < kRecords; ++i) {
        const std::string ping = pingCarrying(kRecordActive, random);
        CHECK(ping.size() >= kRecordFlagsBytes && ping.size() <= kMaxPingPayloadBytes);
        CHECK(flagsOfPing(ping) == kRecordActive);
        pingLengths.insert(ping.size());
    }
    CHECK(pingLengths.size() > kDistinctPingLengths);
    CHECK(flagsOfPing(pingCarrying(0, random)) == 0);
    CHECK(!flagsOfPing(std::string()).has_value());
    CHECK(!flagsOfPing(std::string(kMaxPingPayloadBytes + 1, '\0')).has_value());

    const std::shared_ptr<Captured> captured = std::make_shared<Captured>();
    std::size_t told = 0;
    ChannelSocket channel(captured,
        std::make_shared<Records>(sessionKey, salt, Side::eClient),
        ChannelHooks{[]() { return kRecordActive; }, [&told]() { ++told; }});
    Records remote(sessionKey, salt, Side::eGateway);
    std::vector<std::vector<std::size_t>> sentLengths(classes.size());
    for (int i = 0; i < kRecords; ++i) {
        for (std::size_t kind = 0; kind < classes.size(); ++kind) {
            channel.send(std::vector<unsigned char>(classes[kind].begin(), classes[kind].end()));
            const std::vector<unsigned char>& wire = captured->sent.back();
            sentLengths[kind].push_back(wire.size());
            const std::optional<Bytes> opened = remote.open(Bytes(wire.begin(), wire.end()));
            CHECK(opened.has_value());
            CHECK(unpadRecord(*opened)->frame == classes[kind]);
            CHECK(unpadRecord(*opened)->flags == kRecordActive);
        }
    }
    CHECK(told == classes.size() * static_cast<std::size_t>(kRecords));
    for (std::size_t kind = 1; kind < classes.size(); ++kind) {
        const double distance = kolmogorovSmirnov(sentLengths.front(), sentLengths[kind]);
        std::printf("sent records, class 0 against %zu: KS %.4f\n", kind, distance);
        CHECK(distance < kSameDistribution);
    }
}

Bytes frameOf(Records& remote, const std::vector<unsigned char>& wire)
{
    const std::optional<Bytes> opened = remote.open(Bytes(wire.begin(), wire.end()));
    CHECK(opened.has_value());
    return unpadRecord(*opened)->frame;
}

void checkStorageYields(const SecretBytes& sessionKey, const Bytes& salt)
{
    const std::shared_ptr<Captured> captured = std::make_shared<Captured>();
    ChannelSocket channel(captured, std::make_shared<Records>(sessionKey, salt, Side::eClient));
    Records remote(sessionKey, salt, Side::eGateway);
    StorageWrite write;
    write.data.assign(kStorageChunkBytes, 0);
    const Bytes storage = encodeStorageWrite(kStorageRef, write);
    const Bytes message = encode(FrameType::eStreamData, kMessageRef, Bytes(kMessageBytes, 0));

    captured->backlog = kFullSocketBytes;
    channel.send(std::vector<unsigned char>(storage.begin(), storage.end()));
    CHECK(captured->sent.empty());
    CHECK(channel.pending() >= kFullSocketBytes + storage.size());
    channel.send(std::vector<unsigned char>(message.begin(), message.end()));
    CHECK(captured->sent.size() == 1);

    captured->written();
    CHECK(captured->sent.size() == 1);
    captured->backlog = 0;
    captured->written();
    CHECK(captured->sent.size() == 2);
    CHECK(frameOf(remote, captured->sent[0]) == message);
    CHECK(frameOf(remote, captured->sent[1]) == storage);
}

void checkIdleKeepalive(const bool foreground)
{
    CHECK(kForegroundKeepaliveMax < kBackgroundKeepaliveMin);
    CHECK(kBackgroundKeepaliveMax + kPongTimeout < kSilenceLimit);
    SeededRandom random(kSeed);
    const std::chrono::milliseconds least
        = foreground ? kForegroundKeepaliveMin : kBackgroundKeepaliveMin;
    const std::chrono::milliseconds most
        = foreground ? kForegroundKeepaliveMax : kBackgroundKeepaliveMax;
    const double binWidth = static_cast<double>((most - least).count()) / kKeepaliveBins;
    std::vector<int> bins(kKeepaliveBins, 0);
    std::set<std::chrono::milliseconds::rep> distinct;
    for (int i = 0; i < kRecords; ++i) {
        const std::chrono::milliseconds wait = drawIdleKeepalive(random, foreground);
        CHECK(wait >= least);
        CHECK(wait <= most);
        CHECK(wait + kPongTimeout + kSilenceMargin <= kSilenceLimit);
        distinct.insert(wait.count());
        const auto bin = static_cast<std::size_t>(static_cast<double>((wait - least).count()) / binWidth);
        ++bins.at(std::min(bin, bins.size() - 1));
    }
    CHECK(distinct.size() > kDistinctLengths);
    for (const int filled : bins) {
        CHECK(filled > kRecords / kKeepaliveBins - kRecords / kKeepaliveBinSlack);
    }
}

std::size_t widest(const Bytes& sent, const Bytes& paddedBody)
{
    const nlohmann::json framed = bazarish::parseCbor(paddedBody);
    return sent.size() - framed.at(1).get_binary().size() + kHandshakePadMax + kFraming;
}

}  // namespace

int main()
try {
    checkIdleKeepalive(true);
    checkIdleKeepalive(false);
    const Identity gatewayIdentity = Identity::generate();
    const Key gatewaySealing = Key::generateSealing();
    const std::string fingerprint = gatewayIdentity.fingerprint();
    const Cover cover(fingerprint);

    const Bytes card = issueCard(gatewayIdentity, gatewaySealing);
    CHECK(cardSealingKey(card, fingerprint).publicDer() == gatewaySealing.publicDer());
    CHECK_THROWS(cardSealingKey(card, Identity::generate().fingerprint()));
    const Bytes coveredCard = cover.seal(padded(card));
    CHECK(!Cover(Identity::generate().fingerprint()).open(coveredCard).has_value());
    CHECK(unpadded(cover.open(coveredCard)->bytes()) == card);

    std::set<std::size_t> lengths;
    for (int i = 0; i < kDraws; ++i) {
        lengths.insert(cover.seal(padded(card)).size());
    }
    CHECK(lengths.size() > 1);
    CHECK(widest(coveredCard, cover.open(coveredCard)->bytes()) <= kMaxRecordBytes);

    const Bytes nonce = randomBytes(kOpeningNonceBytes);
    const OpeningCard opening = readOpeningCard(cover.open(cover.seal(openingCard(card, nonce)))->bytes(), fingerprint);
    CHECK(opening.nonce == nonce);
    CHECK(opening.sealing.publicDer() == gatewaySealing.publicDer());
    CHECK_THROWS(readOpeningCard(openingCard(card, randomBytes(kOpeningNonceBytes + 1)), fingerprint));
    CHECK_THROWS(readOpeningCard(openingCard(card, nonce), Identity::generate().fingerprint()));

    const Hello hello = makeHello(cover, opening);
    const std::optional<Key> client = openHello(cover, hello.message, gatewaySealing, nonce);
    CHECK(client.has_value());
    CHECK(client->publicDer() == hello.ephemeral.publicDer());
    CHECK(!openHello(Cover(Identity::generate().fingerprint()), hello.message, gatewaySealing, nonce));
    CHECK(!openHello(cover, hello.message, Key::generateSealing(), nonce));
    CHECK(!openHello(cover, hello.message, gatewaySealing, randomBytes(kOpeningNonceBytes)));
    CHECK(!openHello(cover, hello.message, gatewaySealing, {}));

    Welcome welcome;
    welcome.sessionKey = SecretBytes(randomBytes(kSessionKeyBytes));
    welcome.salt = randomBytes(kTicketBytes);
    for (std::size_t i = 0; i < kTicketsHeld; ++i) {
        welcome.tickets.push_back(randomBytes(kTicketBytes));
    }
    const Bytes answer = makeWelcome(cover, welcome, *client, gatewayIdentity);
    CHECK(widest(hello.message, hybrid::unseal(cover.open(hello.message)->bytes(), gatewaySealing).bytes())
        <= kMaxRecordBytes);
    CHECK(widest(answer, hybrid::unseal(cover.open(answer)->bytes(), hello.ephemeral).bytes()) <= kMaxRecordBytes);
    const std::optional<Welcome> taken = openWelcome(cover, answer, hello.ephemeral, fingerprint);
    CHECK(taken.has_value());
    CHECK(taken->sessionKey == welcome.sessionKey);
    CHECK(taken->tickets == welcome.tickets);
    const Hello other = makeHello(cover, opening);
    CHECK_THROWS(openWelcome(cover, answer, other.ephemeral, fingerprint));
    const Identity impostor = Identity::generate();
    const Bytes forged = makeWelcome(cover, welcome, *client, impostor);
    CHECK_THROWS(openWelcome(cover, forged, hello.ephemeral, fingerprint));

    Records clientSide(welcome.sessionKey, welcome.salt, Side::eClient);
    Records gatewaySide(welcome.sessionKey, welcome.salt, Side::eGateway);
    const Bytes frame = {1, 2, 3, 4};
    const Bytes first = clientSide.seal(frame);
    const Bytes second = clientSide.seal(frame);
    CHECK(first != second);
    CHECK(gatewaySide.open(first) == frame);
    Bytes tampered = second;
    tampered.back() ^= 1;
    CHECK(!gatewaySide.open(tampered).has_value());
    CHECK(gatewaySide.open(second) == frame);
    CHECK(clientSide.open(gatewaySide.seal(frame)) == frame);

    const Bytes ticket = welcome.tickets.front();
    Records joining(welcome.sessionKey, ticket, Side::eClient);
    Records joined(welcome.sessionKey, ticket, Side::eGateway);
    const Bytes join = makeJoin(ticket, joining);
    CHECK(ticketOf(join) == ticket);
    const std::optional<Bytes> asked = joined.open(joinRecordOf(join));
    CHECK(asked.has_value() && unpadded(*asked).empty());
    const std::optional<Bytes> told = joining.open(makeJoined(joined));
    CHECK(told.has_value() && isJoined(*told));
    Records otherSocket(welcome.sessionKey, welcome.tickets.back(), Side::eGateway);
    CHECK(!otherSocket.open(joining.seal(frame)).has_value());

    std::set<std::size_t> refusals;
    std::set<std::size_t> answers;
    for (int i = 0; i < kDraws; ++i) {
        Records any(welcome.sessionKey, ticket, Side::eGateway);
        refusals.insert(refusedJoin().size());
        answers.insert(makeJoined(any).size());
    }
    for (const std::set<std::size_t>* const sizes : {&refusals, &answers}) {
        CHECK(sizes->size() > 1);
        CHECK(*sizes->begin() >= kHandshakePadMin);
        CHECK(*sizes->rbegin() <= kHandshakePadMax + kFraming);
    }

    checkRecordPadding(welcome.sessionKey, welcome.salt);
    checkStorageYields(welcome.sessionKey, welcome.salt);
    std::printf("TestGatewayChannel ok\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
