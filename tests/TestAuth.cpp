// Bazarish project (c) 2026
#include "bazarish/Auth.hpp"

#include "TestUtil.hpp"

#include <limits>
#include <stdexcept>
#include <string>

using namespace bazarish;

namespace {

constexpr std::int64_t kNow = 1780000000;

}  // namespace

int main()
try {
    const Identity identity = Identity::generate();
    const Bytes body = {'{', '}'};

    const auth::Headers headers
        = auth::signRequest(identity, kNow, "POST", "/v1/messaging/tokens", body);
    CHECK(auth::verifyRequest(headers, kNow, "POST", "/v1/messaging/tokens", body)
        == identity.fingerprint());

    CHECK(auth::verifyRequest(headers, kNow + auth::kAuthFreshnessWindowSeconds, "POST",
              "/v1/messaging/tokens", body)
        == identity.fingerprint());
    CHECK_THROWS(auth::verifyRequest(headers, kNow + auth::kAuthFreshnessWindowSeconds + 1,
        "POST", "/v1/messaging/tokens", body));
    CHECK_THROWS(auth::verifyRequest(headers, kNow - auth::kAuthFreshnessWindowSeconds - 1,
        "POST", "/v1/messaging/tokens", body));

    CHECK_THROWS(auth::verifyRequest(headers, kNow, "DELETE", "/v1/messaging/tokens", body));
    CHECK_THROWS(auth::verifyRequest(headers, kNow, "POST", "/v1/messaging/clients", body));
    CHECK_THROWS(auth::verifyRequest(headers, kNow, "POST", "/v1/messaging/tokens",
        Bytes{'{', ' ', '}'}));

    for (const char* const name : {auth::kHeaderKeys, auth::kHeaderTimestamp,
             auth::kHeaderSignatureClassical, auth::kHeaderSignaturePq}) {
        auth::Headers broken = headers;
        broken.erase(name);
        CHECK_THROWS(auth::verifyRequest(broken, kNow, "POST", "/v1/messaging/tokens", body));
    }
    {
        auth::Headers broken = headers;
        std::string& sig = broken[auth::kHeaderSignaturePq];
        sig[0] = sig[0] == 'A' ? 'B' : 'A';
        CHECK_THROWS(auth::verifyRequest(broken, kNow, "POST", "/v1/messaging/tokens", body));
    }

    const Identity other = Identity::generate();
    const auth::Headers otherHeaders
        = auth::signRequest(other, kNow, "POST", "/v1/messaging/tokens", body);
    CHECK(auth::verifyRequest(otherHeaders, kNow, "POST", "/v1/messaging/tokens", body)
        != identity.fingerprint());

    {
        auth::ReplayCache cache;
        const auth::Headers first
            = auth::signRequest(identity, kNow, "POST", "/v1/messaging/ack", body);
        CHECK(auth::verifyRequest(first, kNow, "POST", "/v1/messaging/ack", body, cache)
            == identity.fingerprint());
        CHECK_THROWS(auth::verifyRequest(first, kNow, "POST", "/v1/messaging/ack", body, cache));
        const auth::Headers other
            = auth::signRequest(identity, kNow, "POST", "/v1/messaging/clients", body);
        CHECK(auth::verifyRequest(other, kNow, "POST", "/v1/messaging/clients", body, cache)
            == identity.fingerprint());
        const auth::Headers resigned
            = auth::signRequest(identity, kNow, "POST", "/v1/messaging/ack", body);
        CHECK(auth::verifyRequest(resigned, kNow, "POST", "/v1/messaging/ack", body, cache)
            == identity.fingerprint());
        CHECK(resigned.at(auth::kHeaderNonce) != first.at(auth::kHeaderNonce));

        auth::Headers renonced = first;
        renonced[auth::kHeaderNonce] = resigned.at(auth::kHeaderNonce);
        CHECK_THROWS(
            auth::verifyRequest(renonced, kNow, "POST", "/v1/messaging/ack", body, cache));
        CHECK_THROWS(auth::verifyRequest(first, kNow + auth::kAuthFreshnessWindowSeconds + 1,
            "POST", "/v1/messaging/ack", body, cache));
    }

    {
        const Identity root = Identity::generate();
        const DeviceKeys deviceKeys = DeviceKeys::generate();
        const DeviceCredential device(Identity::fromPrivatePem(deviceKeys.signingPem()),
            DeviceCertificate::issue(root, DevicePublic::of(deviceKeys), DeviceRole::eSecondary, kNow));
        auth::ReplayCache cache;
        const auth::Headers signedByDevice
            = auth::signDeviceRequest(device, kNow, "POST", "/v1/messaging/ack", body);
        CHECK(signedByDevice.count(auth::kHeaderKeys) == 0);
        const auth::DeviceCaller caller = auth::verifyDeviceRequest(
            signedByDevice, kNow, "POST", "/v1/messaging/ack", body, cache);
        CHECK(caller.user == root.fingerprint());
        CHECK(caller.device == deviceKeys.id());
        CHECK(caller.role == DeviceRole::eSecondary);
        CHECK_THROWS(auth::verifyDeviceRequest(
            signedByDevice, kNow, "POST", "/v1/messaging/ack", body, cache));
        CHECK_THROWS(auth::verifyDeviceRequest(
            auth::signDeviceRequest(device, kNow, "POST", "/v1/messaging/ack", body), kNow, "POST",
            "/v1/messaging/pending", body, cache));
        CHECK_THROWS(auth::verifyDeviceRequest(
            auth::signDeviceRequest(device, kNow, "POST", "/v1/messaging/ack", body),
            kNow + auth::kAuthFreshnessWindowSeconds + 1, "POST", "/v1/messaging/ack", body, cache));

        const DeviceKeys otherKeys = DeviceKeys::generate();
        auth::Headers borrowed = auth::signDeviceRequest(
            DeviceCredential(Identity::fromPrivatePem(otherKeys.signingPem()),
                DeviceCertificate::issue(Identity::generate(), DevicePublic::of(otherKeys),
                    DeviceRole::ePrimary, kNow)),
            kNow, "POST", "/v1/messaging/ack", body);
        borrowed[auth::kHeaderDevice] = toBase64(device.certDer());
        CHECK_THROWS(
            auth::verifyDeviceRequest(borrowed, kNow, "POST", "/v1/messaging/ack", body, cache));
        CHECK_THROWS(auth::verifyDeviceRequest(
            auth::signRequest(identity, kNow, "POST", "/v1/messaging/ack", body), kNow, "POST",
            "/v1/messaging/ack", body, cache));
    }

    {
        const SecretBytes secret(randomBytes(32));
        const std::string sessionId = auth::sessionIdOf(secret);
        CHECK(sessionId == toHex(keyDigest(secret.bytes())).substr(0, auth::kSessionIdChars));
        const SecretBytes key = auth::deriveSessionKey(secret, sessionId);
        CHECK(key.bytes()
            == hkdfSha256(secret.bytes(), Bytes(sessionId.begin(), sessionId.end()), "bazarish session v2", 32));

        CHECK(auth::deriveSessionKey(secret, sessionId) == key);
        CHECK(!(auth::deriveSessionKey(SecretBytes(randomBytes(32)), sessionId) == key));
        CHECK(!(auth::deriveSessionKey(secret, "00000000000000000000000000000000") == key));

        const std::string handle1 = auth::sessionHandle(secret, 1);
        const std::string handle2 = auth::sessionHandle(secret, 2);
        CHECK(handle1 != handle2);
        CHECK(auth::sessionHandle(secret, 1) == handle1);
        CHECK(auth::sessionHandle(SecretBytes(randomBytes(32)), 1) != handle1);

        constexpr std::uint64_t kSeq = 7;
        const auth::Headers maced = auth::macRequest(
            auth::sessionHandle(secret, kSeq), key, kSeq, kNow, "POST", "/v1/messaging/ack", body);
        CHECK(auth::hasSessionHeaders(maced));
        CHECK(!auth::hasSessionHeaders(
            auth::signRequest(identity, kNow, "POST", "/v1/messaging/ack", body)));
        CHECK(auth::verifyMac(maced, key, kNow, "POST", "/v1/messaging/ack", body)
            == kSeq);

        CHECK_THROWS(auth::verifyMac(maced, key, kNow, "GET", "/v1/messaging/ack", body));
        CHECK_THROWS(
            auth::verifyMac(maced, key, kNow, "POST", "/v1/messaging/pending", body));
        CHECK_THROWS(auth::verifyMac(
            maced, key, kNow, "POST", "/v1/messaging/ack", Bytes{'x'}));
        CHECK_THROWS(auth::verifyMac(maced, auth::deriveSessionKey(SecretBytes(randomBytes(32)), sessionId),
            kNow, "POST", "/v1/messaging/ack", body));

        {
            auth::Headers renumbered = maced;
            renumbered[auth::kHeaderSeq] = std::to_string(kSeq + 1);
            CHECK_THROWS(
                auth::verifyMac(renumbered, key, kNow, "POST", "/v1/messaging/ack", body));
        }

        CHECK(auth::verifyMac(maced, key, kNow + auth::kAuthFreshnessWindowSeconds, "POST",
                  "/v1/messaging/ack", body)
            == kSeq);
        CHECK_THROWS(auth::verifyMac(maced, key, kNow + auth::kAuthFreshnessWindowSeconds + 1,
            "POST", "/v1/messaging/ack", body));
        CHECK_THROWS(auth::verifyMac(maced, key, kNow - auth::kAuthFreshnessWindowSeconds - 1,
            "POST", "/v1/messaging/ack", body));

        {
            auth::Headers broken = maced;
            broken.erase(auth::kHeaderSession);
            CHECK(!auth::hasSessionHeaders(broken));
        }

        for (const char* const name :
            {auth::kHeaderSeq, auth::kHeaderTimestamp, auth::kHeaderMac}) {
            auth::Headers broken = maced;
            broken.erase(name);
            CHECK_THROWS(
                auth::verifyMac(broken, key, kNow, "POST", "/v1/messaging/ack", body));
        }
        {
            auth::Headers trailing = maced;
            trailing[auth::kHeaderTimestamp] += "x";
            CHECK_THROWS(auth::verifyMac(trailing, key, kNow, "POST", "/v1/messaging/ack", body));
            auth::Headers lowest = maced;
            lowest[auth::kHeaderTimestamp] = std::to_string(std::numeric_limits<std::int64_t>::min());
            CHECK_THROWS(auth::verifyMac(lowest, key, kNow, "POST", "/v1/messaging/ack", body));
            auth::Headers seqTail = maced;
            seqTail[auth::kHeaderSeq] += " ";
            CHECK_THROWS(auth::verifyMac(seqTail, key, kNow, "POST", "/v1/messaging/ack", body));
        }
        {
            auth::Headers broken = maced;
            std::string& mac = broken[auth::kHeaderMac];
            mac[0] = mac[0] == 'a' ? 'b' : 'a';
            CHECK_THROWS(
                auth::verifyMac(broken, key, kNow, "POST", "/v1/messaging/ack", body));
        }
    }

    {
        auth::ReplayCache cache;
        const auth::Headers signedHeaders
            = auth::signRequest(identity, kNow, "GET", "/healthz", Bytes{});
        CHECK_THROWS(auth::authorizeRequest(
            signedHeaders, kNow, "GET", "/healthz", Bytes{}, {other.fingerprint()}, cache));
        CHECK_THROWS(
            auth::authorizeRequest(signedHeaders, kNow, "GET", "/healthz", Bytes{}, {}, cache));
        auth::Headers tampered = signedHeaders;
        std::string& sig = tampered[auth::kHeaderSignatureClassical];
        sig[0] = sig[0] == 'A' ? 'B' : 'A';
        CHECK_THROWS(auth::authorizeRequest(
            tampered, kNow, "GET", "/healthz", Bytes{}, {identity.fingerprint()}, cache));
        CHECK(auth::authorizeRequest(signedHeaders, kNow, "GET", "/healthz", Bytes{},
                  {other.fingerprint(), identity.fingerprint()}, cache)
            == identity.fingerprint());
        CHECK_THROWS(auth::authorizeRequest(
            signedHeaders, kNow, "GET", "/healthz", Bytes{}, {identity.fingerprint()}, cache));
        const auth::Headers resigned
            = auth::signRequest(identity, kNow, "GET", "/healthz", Bytes{});
        CHECK(auth::authorizeRequest(
                  resigned, kNow, "GET", "/healthz", Bytes{}, {identity.fingerprint()}, cache)
            == identity.fingerprint());
    }

    {
        auth::Headers padded = auth::signRequest(identity, kNow, "GET", "/healthz", Bytes{});
        const std::string nonce = padded.at(auth::kHeaderNonce);
        for (const std::string& other : {nonce + nonce, std::string("AAAA")}) {
            padded[auth::kHeaderNonce] = other;
            try {
                (void)auth::verifyRequest(padded, kNow, "GET", "/healthz", Bytes{});
                CHECK(false);
            } catch (const std::runtime_error& refusal) {
                CHECK(std::string(refusal.what()).find("nonce is not") != std::string::npos);
            }
        }
    }

    {
        const std::string nodeA = Identity::generate().fingerprint();
        const std::string nodeB = Identity::generate().fingerprint();
        auth::ReplayCache cacheA;
        auth::ReplayCache cacheB;
        const auth::Headers toA = auth::signRequestTo(identity, nodeA, kNow, "POST", "/ui/admins/join", body);
        CHECK_THROWS(auth::verifyRequestTo(toA, nodeB, kNow, "POST", "/ui/admins/join", body, cacheB));
        CHECK_THROWS(auth::authorizeRequestTo(
            toA, nodeB, kNow, "POST", "/ui/admins/join", body, {identity.fingerprint()}, cacheB));
        CHECK_THROWS(auth::verifyRequest(toA, kNow, "POST", "/ui/admins/join", body));
        CHECK(auth::verifyRequestTo(toA, nodeA, kNow, "POST", "/ui/admins/join", body, cacheA)
            == identity.fingerprint());
        CHECK_THROWS(auth::verifyRequestTo(toA, nodeA, kNow, "POST", "/ui/admins/join", body, cacheA));
        CHECK_THROWS(auth::verifyRequestTo(auth::signRequest(identity, kNow, "POST", "/ui/admins/join", body), nodeA,
            kNow, "POST", "/ui/admins/join", body, cacheA));
        CHECK(auth::authorizeRequestTo(auth::signRequestTo(identity, nodeA, kNow, "GET", "/ui/state", {}), nodeA, kNow,
                  "GET", "/ui/state", {}, {identity.fingerprint()}, cacheA)
            == identity.fingerprint());
        CHECK_THROWS(auth::signRequestTo(identity, {}, kNow, "GET", "/ui/state", {}));
        CHECK_THROWS(auth::verifyRequestTo(toA, {}, kNow, "POST", "/ui/admins/join", body, cacheA));
    }

    {
        auth::ReplayCache cache;
        for (std::size_t i = 0; i < auth::kReplayCacheEntries; ++i) {
            CHECK(cache.checkAndRecord(std::to_string(i), kNow, kNow));
        }
        CHECK(cache.checkAndRecord("one more", kNow, kNow));
        CHECK(!cache.checkAndRecord("one more", kNow, kNow));
        CHECK(cache.checkAndRecord("0", kNow, kNow));
        CHECK(!cache.checkAndRecord(std::to_string(auth::kReplayCacheEntries - 1), kNow, kNow));
    }

    return 0;
} catch (...) {
    return testutil::failed();
}
