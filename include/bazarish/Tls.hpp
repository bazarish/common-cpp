// Bazarish project (c) 2026
#pragma once

#include "bazarish/Bytes.hpp"

#include <filesystem>
#include <string>
#include <string_view>

typedef struct ssl_st SSL;

namespace bazarish::tls {

struct Credential {
    std::filesystem::path certificate;
    std::filesystem::path key;
    std::string pin;
};

Credential selfSigned(const std::filesystem::path& stateDir);

std::string pinOf(SSL* connection);
std::string pinOfCertificate(const std::filesystem::path& certificate);
// Empty when the bytes are not a certificate.
std::string pinOfDer(const Bytes& certificate);
bool isPin(std::string_view text);

}  // namespace bazarish::tls
