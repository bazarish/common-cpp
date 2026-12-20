// Bazarish project (c) 2026
#pragma once

#include <bazarish/Auth.hpp>
#include <bazarish/Bytes.hpp>
#include <bazarish/Clock.hpp>
#include <bazarish/Crypto.hpp>
#include <bazarish/HttpClient.hpp>
#include <bazarish/SealedPeer.hpp>

#include <map>
#include <string>

namespace testutil {

using Headers = std::map<std::string, std::string>;

inline constexpr char kLoopback[] = "127.0.0.1";

inline bazarish::http::ClientResponse call(const int port, const std::string& method,
    const std::string& target, const Headers& headers = {}, const std::string& body = {},
    const bazarish::http::ClientOptions& options = {})
{
    bazarish::http::ClientRequest request;
    request.method = method;
    request.target = target;
    request.headers = headers;
    request.body = body;
    if (!body.empty()) {
        request.contentType = "application/json";
    }
    return bazarish::http::request(kLoopback, port, request, options);
}

inline bazarish::http::ClientResponse callTls(const int port, const std::string& pin,
    const std::string& method, const std::string& target, const Headers& headers = {},
    const std::string& body = {})
{
    bazarish::http::ClientOptions options;
    options.tls = true;
    options.pin = pin;
    return call(port, method, target, headers, body, options);
}

// A request to a management face goes sealed to the node key its card shows.
inline bazarish::http::ClientResponse sealedCall(const int port, const std::string& method,
    const std::string& target, const Headers& headers = {}, const std::string& body = {})
{
    const bazarish::http::ClientResponse card = call(port, "GET", bazarish::peer::kCardPath);
    if (card.status != 200) {
        return card;
    }
    const bazarish::Bytes cardBytes(card.body.begin(), card.body.end());
    const bazarish::Key sealing
        = bazarish::peer::cardSealingKey(cardBytes, bazarish::peer::cardFingerprint(cardBytes));
    bazarish::tunnel::Request inner
        = bazarish::peer::requestFor(method, target, bazarish::Bytes(body.begin(), body.end()));
    inner.headers = headers;
    if (!body.empty()) {
        inner.contentType = "application/json";
    }
    const bazarish::peer::SealedRequest sealed
        = bazarish::peer::sealRequest(inner, sealing, bazarish::peer::Padding::eNone);
    bazarish::http::ClientRequest request;
    request.method = "POST";
    request.target = bazarish::peer::kSealedPath;
    request.body.assign(sealed.frame.begin(), sealed.frame.end());
    request.contentType = "application/octet-stream";
    bazarish::http::ClientResponse answered = bazarish::http::request(kLoopback, port, request, {});
    if (answered.status != 200) {
        return answered;
    }
    const bazarish::tunnel::Response opened = bazarish::peer::openAnswer(
        bazarish::Bytes(answered.body.begin(), answered.body.end()), sealed.reply);
    bazarish::http::ClientResponse result;
    result.status = opened.status;
    result.contentType = opened.contentType;
    result.body.assign(opened.body.begin(), opened.body.end());
    return result;
}

inline Headers signedHeaders(const bazarish::Identity& identity, const std::string& method,
    const std::string& path, const std::string& body)
{
    const bazarish::auth::Headers signature = bazarish::auth::signRequest(identity,
        bazarish::nowSeconds(), method, path, bazarish::Bytes(body.begin(), body.end()));
    return Headers(signature.begin(), signature.end());
}

inline Headers signedHeadersTo(const bazarish::Identity& identity, const std::string& audience,
    const std::string& method, const std::string& path, const std::string& body)
{
    const bazarish::auth::Headers signature = bazarish::auth::signRequestTo(identity, audience,
        bazarish::nowSeconds(), method, path, bazarish::Bytes(body.begin(), body.end()));
    return Headers(signature.begin(), signature.end());
}

inline Headers deviceHeaders(const bazarish::DeviceCredential& device, const std::string& method,
    const std::string& path, const std::string& body)
{
    const bazarish::auth::Headers signature = bazarish::auth::signDeviceRequest(device,
        bazarish::nowSeconds(), method, path, bazarish::Bytes(body.begin(), body.end()));
    return Headers(signature.begin(), signature.end());
}

}  // namespace testutil
