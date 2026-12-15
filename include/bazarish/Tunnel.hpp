// Bazarish project (c) 2026
#pragma once

#include "bazarish/Auth.hpp"
#include "bazarish/Bytes.hpp"
#include "bazarish/Crypto.hpp"
#include "bazarish/SecretBytes.hpp"

#include <cstdint>
#include <map>
#include <string>

namespace bazarish::tunnel {

inline constexpr int kFrameVersion = 1;

inline constexpr const char* kTunnelPath = "/t";
inline constexpr const char* kServerCardPath = "/v1/server/card";

inline constexpr const char* kNodeTunnelPath = "/n";
inline constexpr const char* kNodeCardPath = "/v1/node/card";

inline constexpr const char* kHelloMethod = "BZ-TUNNEL";
inline constexpr const char* kHelloPath = "/hello";

struct Request {
    std::string method;
    std::string path;
    std::string query;
    std::map<std::string, std::string> headers;
    SecretBytes body;
    std::string contentType;
};

struct Response {
    int status = 0;
    std::string contentType;
    Bytes body;
};

// TEMP until 2026-12-25: era is what each side offers; a side from before keyDigest says nothing.
struct Hello {
    SecretBytes secret;
    Bytes replyKeyDer;
    auth::Headers signature;
    auth::HashEra era = auth::HashEra::eKeyDigest;
};

struct Welcome {
    std::int64_t expiresUnix = 0;
    auth::HashEra era = auth::HashEra::eKeyDigest;
};

SecretBytes deriveTunnelKey(const SecretBytes& secret, const std::string& sessionId, auth::HashEra era);

// What a hello's signature covers: the secret and the fingerprint of the server it is for.
SecretBytes helloSigned(const SecretBytes& secret, const std::string& serverFingerprint);

Bytes sealHello(const Hello& hello, const Key& serverSealingPublic);
Hello openHello(const Bytes& frame, const Key& serverSealingPrivate);

Bytes sealWelcome(const Welcome& welcome, const Key& replyKeyPublic);
Welcome openWelcome(const Bytes& sealed, const Key& replyKeyPrivate);

enum class Direction { eRequest, eAnswer };

// Sealed under a key of its own for the direction and the handle, so an answer opens only for its request.
Bytes carry(const std::string& handle, const SecretBytes& tunnelKey, Direction direction,
    const SecretBytes& plaintext);
std::string handleOf(const Bytes& frame);
bool isHello(const Bytes& frame);
SecretBytes open(
    const Bytes& frame, const SecretBytes& tunnelKey, Direction direction, const std::string& handle);

SecretBytes encodeRequest(const Request& request);
Request decodeRequest(const SecretBytes& plaintext);
SecretBytes encodeResponse(const Response& response);
Response decodeResponse(const SecretBytes& plaintext);

}  // namespace bazarish::tunnel
