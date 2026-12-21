// Bazarish project (c) 2026
#pragma once

#include "bazarish/Bytes.hpp"
#include "bazarish/Crypto.hpp"
#include "bazarish/Devices.hpp"
#include "bazarish/SecretBytes.hpp"

#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace bazarish::auth {

inline constexpr std::int64_t kAuthFreshnessWindowSeconds = 300;

extern const char* const kHeaderKeys;
extern const char* const kHeaderTimestamp;
extern const char* const kHeaderSignatureClassical;
extern const char* const kHeaderSignaturePq;
extern const char* const kHeaderNonce;
extern const char* const kHeaderDevice;

// Ed25519 is deterministic: without a nonce a retry is indistinguishable from a replay.
inline constexpr std::size_t kAuthNonceBytes = 16;

using Headers = std::map<std::string, std::string>;

extern const char* const kHeaderSession;
extern const char* const kHeaderSeq;
extern const char* const kHeaderMac;

inline constexpr std::int64_t kSessionMinLifetimeSeconds = 3600;
inline constexpr std::int64_t kSessionMaxLifetimeSeconds = 7200;

inline constexpr std::size_t kSessionIdChars = 32;

std::string sessionIdOf(const SecretBytes& secret);

SecretBytes deriveSessionKey(const SecretBytes& secret, const std::string& sessionId);

std::string sessionHandle(const SecretBytes& secret, std::uint64_t seq);

// The signed target is the request target as sent: the path, and ?query when it has one.
Headers macRequest(const std::string& handle, const SecretBytes& sessionKey, std::uint64_t seq,
    std::int64_t timestamp, const std::string& method, const std::string& target, const Bytes& body);

std::uint64_t verifyMac(const Headers& headers, const SecretBytes& sessionKey, std::int64_t now,
    const std::string& method, const std::string& target, const Bytes& body);

bool hasSessionHeaders(const Headers& headers);

std::string makeCanonicalString(std::int64_t timestamp, const std::string& method,
    const std::string& target, const Bytes& body);

Headers signRequest(const Identity& identity, std::int64_t timestamp,
    const std::string& method, const std::string& target, const Bytes& body);

std::string verifyRequest(const Headers& headers, std::int64_t now, const std::string& method,
    const std::string& target, const Bytes& body);

inline constexpr std::size_t kReplayCacheEntries = 1 << 16;

class ReplayCache {
public:
    bool checkAndRecord(const std::string& nonce, std::int64_t timestamp, std::int64_t now);

private:
    std::mutex mutex_;
    std::unordered_map<std::string, std::int64_t> seen_;
    std::deque<std::string> order_;
    std::int64_t lastSweep_ = 0;
};

std::string authorizeRequest(const Headers& headers, std::int64_t now,
    const std::string& method, const std::string& target, const Bytes& body,
    const std::vector<std::string>& authorizedFingerprints, ReplayCache& replayCache);

std::string verifyRequest(const Headers& headers, std::int64_t now, const std::string& method,
    const std::string& target, const Bytes& body, ReplayCache& replayCache);

// The signature names the node it is for, so that node cannot pass the call on to another.
Headers signRequestTo(const Identity& identity, const std::string& audience, std::int64_t timestamp,
    const std::string& method, const std::string& target, const Bytes& body);

std::string authorizeRequestTo(const Headers& headers, const std::string& audience, std::int64_t now,
    const std::string& method, const std::string& target, const Bytes& body,
    const std::vector<std::string>& authorizedFingerprints, ReplayCache& replayCache);

std::string verifyRequestTo(const Headers& headers, const std::string& audience, std::int64_t now,
    const std::string& method, const std::string& target, const Bytes& body, ReplayCache& replayCache);

// Signed by a device key; the device's certificate rides along and names the account.
Headers signDeviceRequest(const DeviceCredential& credential, std::int64_t timestamp,
    const std::string& method, const std::string& target, const Bytes& body);

struct DeviceCaller {
    std::string user;
    std::string device;
    DeviceRole role = DeviceRole::eSecondary;
    Bytes certDer;
};

DeviceCaller verifyDeviceRequest(const Headers& headers, std::int64_t now,
    const std::string& method, const std::string& target, const Bytes& body,
    ReplayCache& replayCache);

}  // namespace bazarish::auth
