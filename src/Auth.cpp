// Bazarish project (c) 2026
#include "bazarish/Auth.hpp"
#include "bazarish/JsonRead.hpp"

#include <bazarish/Hmac.hpp>

#include <openssl/crypto.h>

#include <nlohmann/json.hpp>

#include <charconv>
#include <stdexcept>
#include <system_error>

namespace {

const std::string& requireHeader(const bazarish::auth::Headers& headers, const char* const name)
{
    const auto found = headers.find(name);
    if (found == headers.end() || found->second.empty()) {
        throw std::runtime_error(std::string("missing auth header: ") + name);
    }
    return found->second;
}

template <typename Number>
Number decimalHeader(const bazarish::auth::Headers& headers, const char* const name)
{
    const std::string& text = requireHeader(headers, name);
    Number value{};
    const auto [end, failed] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (failed != std::errc() || end != text.data() + text.size()) {
        throw std::runtime_error(std::string("auth header is not a decimal number: ") + name);
    }
    return value;
}

}  // namespace

namespace bazarish::auth {

const char* const kHeaderSession = "X-Bazarish-Session";
const char* const kHeaderSeq = "X-Bazarish-Seq";
const char* const kHeaderMac = "X-Bazarish-Mac";

const char* const kHeaderKeys = "X-Bazarish-Keys";
const char* const kHeaderTimestamp = "X-Bazarish-Timestamp";
const char* const kHeaderSignatureClassical = "X-Bazarish-Sig-Classical";
const char* const kHeaderSignaturePq = "X-Bazarish-Sig-Pq";
const char* const kHeaderNonce = "X-Bazarish-Nonce";
const char* const kHeaderDevice = "X-Bazarish-Device";

namespace {

constexpr char kSessionKeyInfo[] = "bazarish session v2";
constexpr std::size_t kSessionKeyBytes = 32;
constexpr char kAudienceVersion[] = "v3";

std::string canonicalFromDigest(const std::int64_t timestamp, const std::string& method,
    const std::string& target, const Bytes& body)
{
    return "v2\n" + std::to_string(timestamp) + "\n" + method + "\n" + target + "\n" + toHex(keyDigest(body)) + "\n";
}

std::int64_t freshTimestamp(const Headers& headers, const std::int64_t now)
{
    const auto timestamp = decimalHeader<std::int64_t>(headers, kHeaderTimestamp);
    if (timestamp < now - kAuthFreshnessWindowSeconds
        || timestamp > now + kAuthFreshnessWindowSeconds) {
        throw std::runtime_error("auth timestamp outside the freshness window");
    }
    return timestamp;
}

}  // namespace

std::string makeCanonicalString(const std::int64_t timestamp, const std::string& method,
    const std::string& target, const Bytes& body)
{
    return canonicalFromDigest(timestamp, method, target, body);
}

namespace {

Bytes signatureCanonical(const std::string& audience, const std::int64_t timestamp, const std::string& method,
    const std::string& target, const Bytes& body, const std::string& nonce)
{
    const std::string named = audience.empty() ? std::string() : std::string(kAudienceVersion) + "\n" + audience + "\n";
    const std::string canonical = named + canonicalFromDigest(timestamp, method, target, body) + nonce + "\n";
    return Bytes(canonical.begin(), canonical.end());
}

std::string macCanonical(const std::int64_t timestamp, const std::string& method,
    const std::string& target, const Bytes& body, const std::uint64_t seq)
{
    return makeCanonicalString(timestamp, method, target, body) + std::to_string(seq) + "\n";
}

}  // namespace

std::string sessionIdOf(const SecretBytes& secret)
{
    return toHex(keyDigest(secret.bytes())).substr(0, kSessionIdChars);
}

SecretBytes deriveSessionKey(const SecretBytes& secret, const std::string& sessionId)
{
    return SecretBytes(
        hkdfSha256(secret.bytes(), Bytes(sessionId.begin(), sessionId.end()), kSessionKeyInfo, kSessionKeyBytes));
}

std::string sessionHandle(const SecretBytes& secret, const std::uint64_t seq)
{
    return bazarish::service::hmacSha256Hex(secret, "handle|" + std::to_string(seq));
}

Headers macRequest(const std::string& handle, const SecretBytes& sessionKey, const std::uint64_t seq,
    const std::int64_t timestamp, const std::string& method, const std::string& target, const Bytes& body)
{
    Headers headers;
    headers[kHeaderSession] = handle;
    headers[kHeaderSeq] = std::to_string(seq);
    headers[kHeaderTimestamp] = std::to_string(timestamp);
    headers[kHeaderMac]
        = bazarish::service::hmacSha256Hex(sessionKey, macCanonical(timestamp, method, target, body, seq));
    return headers;
}

bool hasSessionHeaders(const Headers& headers)
{
    return headers.find(kHeaderSession) != headers.end()
        && headers.find(kHeaderMac) != headers.end();
}

std::uint64_t verifyMac(const Headers& headers, const SecretBytes& sessionKey, const std::int64_t now,
    const std::string& method, const std::string& target, const Bytes& body)
{
    const std::int64_t timestamp = freshTimestamp(headers, now);
    const auto seq = decimalHeader<std::uint64_t>(headers, kHeaderSeq);
    const std::string expected
        = bazarish::service::hmacSha256Hex(sessionKey, macCanonical(timestamp, method, target, body, seq));
    const std::string presented = requireHeader(headers, kHeaderMac);
    if (expected.size() != presented.size()
        || CRYPTO_memcmp(expected.data(), presented.data(), expected.size()) != 0) {
        throw std::runtime_error("session MAC verification failed");
    }
    return seq;
}

namespace {

Headers signedWith(const Identity& identity, const std::string& audience, const std::int64_t timestamp,
    const std::string& method, const std::string& target, const Bytes& body)
{
    const std::string nonce = toBase64(randomBytes(kAuthNonceBytes));
    const Bytes canonical = signatureCanonical(audience, timestamp, method, target, body, nonce);
    Headers headers;
    headers[kHeaderTimestamp] = std::to_string(timestamp);
    headers[kHeaderNonce] = nonce;
    headers[kHeaderSignatureClassical] = toBase64(sign(identity.classical(), canonical));
    headers[kHeaderSignaturePq] = toBase64(sign(identity.pq(), canonical));
    return headers;
}

Headers signedWithKeys(const Identity& identity, const std::string& audience, const std::int64_t timestamp,
    const std::string& method, const std::string& target, const Bytes& body)
{
    const nlohmann::json keys = {
        {"c", toBase64(identity.classical().publicDer())},
        {"pq", toBase64(identity.pq().publicDer())},
    };
    const std::string keysText = keys.dump();
    Headers headers = signedWith(identity, audience, timestamp, method, target, body);
    headers[kHeaderKeys] = toBase64(Bytes(keysText.begin(), keysText.end()));
    return headers;
}

const std::string& requireAudience(const std::string& audience)
{
    if (audience.empty()) {
        throw std::invalid_argument("auth: a call to a node names that node");
    }
    return audience;
}

}  // namespace

Headers signRequest(const Identity& identity, const std::int64_t timestamp,
    const std::string& method, const std::string& target, const Bytes& body)
{
    return signedWithKeys(identity, {}, timestamp, method, target, body);
}

Headers signRequestTo(const Identity& identity, const std::string& audience, const std::int64_t timestamp,
    const std::string& method, const std::string& target, const Bytes& body)
{
    return signedWithKeys(identity, requireAudience(audience), timestamp, method, target, body);
}

Headers signDeviceRequest(const DeviceCredential& credential, const std::int64_t timestamp,
    const std::string& method, const std::string& target, const Bytes& body)
{
    Headers headers = signedWith(credential.signing(), {}, timestamp, method, target, body);
    headers[kHeaderDevice] = toBase64(credential.certDer());
    return headers;
}

namespace {

struct Presented {
    Bytes canonical;
    Bytes classical;
    Bytes pq;
};

Presented presented(const Headers& headers, const std::string& audience, const std::int64_t now,
    const std::string& method, const std::string& target, const Bytes& body)
{
    const std::string nonce = requireHeader(headers, kHeaderNonce);
    if (fromBase64(nonce).size() != kAuthNonceBytes) {
        throw std::runtime_error("auth nonce is not " + std::to_string(kAuthNonceBytes) + " bytes");
    }
    return Presented{signatureCanonical(audience, freshTimestamp(headers, now), method, target, body, nonce),
        fromBase64(requireHeader(headers, kHeaderSignatureClassical)),
        fromBase64(requireHeader(headers, kHeaderSignaturePq))};
}

std::string verifiedSigner(const Headers& headers, const std::string& audience, const std::int64_t now,
    const std::string& method, const std::string& target, const Bytes& body)
{
    const Presented signature = presented(headers, audience, now, method, target, body);
    const Bytes keysRaw = fromBase64(requireHeader(headers, kHeaderKeys));
    const nlohmann::json keys = parseJson(keysRaw);
    const Bytes classicalDer = fromBase64(keys.at("c").get<std::string>());
    const Bytes pqDer = fromBase64(keys.at("pq").get<std::string>());

    const Key classical = Key::fromPublicDer(classicalDer);
    const Key pq = Key::fromPublicDer(pqDer);
    if (!classical.isA(kClassicalSigningAlgorithm)) {
        throw std::runtime_error("auth classical key is not Ed25519");
    }
    if (!pq.isA(kPqSigningAlgorithm)) {
        throw std::runtime_error("auth pq key is not ML-DSA-65");
    }
    if (!verify(classical, signature.canonical, signature.classical)) {
        throw std::runtime_error("auth classical signature verification failed");
    }
    if (!verify(pq, signature.canonical, signature.pq)) {
        throw std::runtime_error("auth pq signature verification failed");
    }
    return hybridFingerprint(classicalDer, pqDer);
}

}  // namespace

std::string verifyRequest(const Headers& headers, const std::int64_t now,
    const std::string& method, const std::string& target, const Bytes& body)
{
    return verifiedSigner(headers, {}, now, method, target, body);
}

namespace {

void requireFirstUse(const Headers& headers, const std::int64_t now, ReplayCache& replayCache)
{
    const auto timestamp = decimalHeader<std::int64_t>(headers, kHeaderTimestamp);
    if (!replayCache.checkAndRecord(requireHeader(headers, kHeaderNonce), timestamp, now)) {
        throw std::runtime_error("auth request replay detected");
    }
}

std::string authorized(const std::string& caller, const Headers& headers, const std::int64_t now,
    const std::vector<std::string>& authorizedFingerprints, ReplayCache& replayCache)
{
    for (const std::string& fingerprint : authorizedFingerprints) {
        if (!fingerprint.empty() && fingerprint == caller) {
            requireFirstUse(headers, now, replayCache);
            return caller;
        }
    }
    throw std::runtime_error("auth caller is not an authorized operator");
}

}  // namespace

std::string authorizeRequest(const Headers& headers, const std::int64_t now,
    const std::string& method, const std::string& target, const Bytes& body,
    const std::vector<std::string>& authorizedFingerprints, ReplayCache& replayCache)
{
    return authorized(
        verifiedSigner(headers, {}, now, method, target, body), headers, now, authorizedFingerprints, replayCache);
}

std::string authorizeRequestTo(const Headers& headers, const std::string& audience, const std::int64_t now,
    const std::string& method, const std::string& target, const Bytes& body,
    const std::vector<std::string>& authorizedFingerprints, ReplayCache& replayCache)
{
    return authorized(verifiedSigner(headers, requireAudience(audience), now, method, target, body), headers, now,
        authorizedFingerprints, replayCache);
}

bool ReplayCache::checkAndRecord(
    const std::string& nonce, const std::int64_t timestamp, const std::int64_t now)
{
    const std::lock_guard<std::mutex> lock(mutex_);

    if (now > lastSweep_) {
        const std::int64_t cutoff = now - kAuthFreshnessWindowSeconds;
        for (auto it = seen_.begin(); it != seen_.end();) {
            if (it->second < cutoff) {
                it = seen_.erase(it);
            } else {
                ++it;
            }
        }
        lastSweep_ = now;
        std::erase_if(order_, [this](const std::string& held) { return !seen_.contains(held); });
    }
    if (!seen_.emplace(nonce, timestamp).second) {
        return false;
    }
    order_.push_back(nonce);
    if (order_.size() > kReplayCacheEntries) {
        seen_.erase(order_.front());
        order_.pop_front();
    }
    return true;
}

std::string verifyRequest(const Headers& headers, const std::int64_t now,
    const std::string& method, const std::string& target, const Bytes& body,
    ReplayCache& replayCache)
{
    const std::string fingerprint = verifiedSigner(headers, {}, now, method, target, body);
    requireFirstUse(headers, now, replayCache);
    return fingerprint;
}

std::string verifyRequestTo(const Headers& headers, const std::string& audience, const std::int64_t now,
    const std::string& method, const std::string& target, const Bytes& body, ReplayCache& replayCache)
{
    const std::string fingerprint = verifiedSigner(headers, requireAudience(audience), now, method, target, body);
    requireFirstUse(headers, now, replayCache);
    return fingerprint;
}

DeviceCaller verifyDeviceRequest(const Headers& headers, const std::int64_t now,
    const std::string& method, const std::string& target, const Bytes& body,
    ReplayCache& replayCache)
{
    const Presented signature = presented(headers, {}, now, method, target, body);
    Bytes certDer = fromBase64(requireHeader(headers, kHeaderDevice));
    const DeviceCertificate cert = DeviceCertificate::verify(certDer);
    cert.requireSigned(signature.canonical, signature.classical, signature.pq);
    requireFirstUse(headers, now, replayCache);
    return DeviceCaller{cert.root, cert.device, cert.role, std::move(certDer)};
}

}  // namespace bazarish::auth
