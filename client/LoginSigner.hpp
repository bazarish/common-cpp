// Bazarish project (c) 2026
#pragma once

#include <bazarish/Crypto.hpp>
#include <bazarish/Portal.hpp>
#include <bazarish/SealedPeer.hpp>

#include "FederationFetch.hpp"

#include <atomic>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>

namespace bazarish::client {

std::string signLoginChallenge(const Identity& identity, const std::string& challenge);

class LoginUnconfirmed : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class LoginSigner {
public:
    LoginSigner(Identity identity, std::string accountLabel, std::filesystem::path i2pDataDir);

    std::string sign(const std::string& challenge) const;

    // The HTTP status; empty if unreached.
    std::optional<int> send(const std::string& challenge) const;

    // Checked to return where it came from, and carrying the link's key on; empty if unreached.
    std::optional<std::string> fetch(
        const std::string& link, const std::atomic<bool>& cancelled) const;

    std::optional<SiteReply> askServer(const std::string& address, const std::string& method,
        const std::string& target, const std::string& contentType, const std::string& body) const;

private:
    Identity identity_;
    std::string accountLabel_;
    std::filesystem::path i2pDataDir_;
    mutable std::mutex linksMutex_;
    mutable std::map<std::string, std::shared_ptr<bazarish::i2p::Endpoint>> serverLinks_;
    mutable std::unique_ptr<peer::Client> serverPeer_;
};

}  // namespace bazarish::client
