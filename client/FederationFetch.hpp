// Bazarish project (c) 2026
#pragma once

#include "Client.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/I2p.hpp>
#include <bazarish/Portal.hpp>
#include <bazarish/RegistryWallet.hpp>

#include <atomic>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>

namespace bazarish::client {

enum class FetchStage {
    eStartingRouter,
    eTakingDest,
    eBuildingDest,
    eReaching,
    eSending,
    eWaiting
};

void tellFetchStages(std::function<void(FetchStage)> tell);
void sayStage(FetchStage stage);

FetchOutcome federationFetchOverI2p(bazarish::i2p::Router& router, const std::string& dest,
    const std::string& op, const Bytes& sealed, bazarish::i2p::Privacy privacy,
    const std::string& accountLabel, const std::stop_token& stop = {});

struct SiteReply {
    int status = 0;
    std::string contentType;
    std::string body;
};

// The site's answer; empty when the site could not be reached.
std::optional<SiteReply> postLoginOverI2p(bazarish::i2p::Router& router,
    const service::LoginCallback& callback, const std::string& sealedAnswer,
    bazarish::i2p::Privacy privacy, const std::string& accountLabel);

// The challenge as it came, sealed; empty when the site could not be reached or the asker gave up.
std::optional<Bytes> getLoginChallengeOverI2p(bazarish::i2p::Router& router,
    const service::LoginCallback& address, bazarish::i2p::Privacy privacy,
    const std::string& accountLabel, const std::atomic<bool>& cancelled);

std::shared_ptr<bazarish::i2p::Endpoint> openSiteLink(bazarish::i2p::Router& router,
    bazarish::i2p::Privacy privacy, const std::string& accountLabel, const std::string& host);

std::optional<SiteReply> askSiteOverI2p(bazarish::i2p::Endpoint& endpoint, const std::string& host,
    const std::string& method, const std::string& target, const std::map<std::string, std::string>& headers,
    const std::string& body, std::size_t maxAnswerBytes);

// The registry head this device has seen newest, kept in a file under dir; one per dir in a process.
std::shared_ptr<registry::HeadFloor> registryFloorIn(const std::filesystem::path& dir);

registry::RegistryLink registryLinkOverI2p(bazarish::i2p::Router& router, bazarish::i2p::Privacy privacy,
    const std::string& accountLabel, std::shared_ptr<registry::HeadFloor> floor, const std::stop_token& stop = {});

}  // namespace bazarish::client
