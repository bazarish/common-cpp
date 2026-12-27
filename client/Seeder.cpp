// Bazarish project (c) 2026
#include "Seeder.hpp"

#include <bazarish/I2pAddress.hpp>

#include <array>
#include <stdexcept>
#include <utility>

namespace bazarish::client {

namespace {

constexpr std::array<std::pair<SeederService, const char*>, 3> kServiceNames{{
    {SeederService::ePending, "pending"},
    {SeederService::eActive, "active"},
    {SeederService::eSuspended, "suspended"},
}};

constexpr std::array<std::pair<SeedPhase, const char*>, 8> kPhaseNames{{
    {SeedPhase::eConnecting, "connecting"},
    {SeedPhase::eFetching, "fetching"},
    {SeedPhase::eSeeding, "seeding"},
    {SeedPhase::ePaused, "paused"},
    {SeedPhase::eTooLarge, "too-large"},
    {SeedPhase::eRefused, "refused"},
    {SeedPhase::eEvicted, "evicted"},
    {SeedPhase::eNoRoom, "no-room"},
}};

template <typename Enum, std::size_t N>
std::string nameOf(const std::array<std::pair<Enum, const char*>, N>& names, const Enum value)
{
    for (const auto& [known, name] : names) {
        if (known == value) {
            return name;
        }
    }
    throw std::logic_error("a seeder value without a name");
}

template <typename Enum, std::size_t N>
Enum valueOf(const std::array<std::pair<Enum, const char*>, N>& names, const std::string& name)
{
    for (const auto& [known, text] : names) {
        if (name == text) {
            return known;
        }
    }
    throw std::runtime_error("not a seeder value: " + name);
}

std::vector<std::string> peersFrom(const nlohmann::json& json)
{
    std::vector<std::string> peers = json.get<std::vector<std::string>>();
    if (peers.size() > kMaxSeedPeers) {
        throw std::runtime_error("a seed request names too many peers");
    }
    for (const std::string& peer : peers) {
        if (!isB32I2pHost(peer)) {
            throw std::runtime_error("a seed request's peer is not a b32 address");
        }
    }
    return peers;
}

}  // namespace

std::string seederServiceName(const SeederService service)
{
    return nameOf(kServiceNames, service);
}

SeederService seederServiceFromName(const std::string& name)
{
    return valueOf(kServiceNames, name);
}

std::string seedPhaseName(const SeedPhase phase)
{
    return nameOf(kPhaseNames, phase);
}

SeedPhase seedPhaseFromName(const std::string& name)
{
    return valueOf(kPhaseNames, name);
}

nlohmann::json seederStateToJson(const SeederState& state)
{
    nlohmann::json files = nlohmann::json::array();
    for (const SeedFileState& file : state.files) {
        files.push_back({
            {"infohash", file.infoHash},
            {"state", seedPhaseName(file.phase)},
            {"percent", file.percent},
            {"peers", file.peers},
        });
    }
    nlohmann::json json{
        {"service", seederServiceName(state.service)},
        {"used", state.used},
        {"quota", state.quota},
        {"files", std::move(files)},
    };
    return json;
}

SeederState seederStateFromJson(const nlohmann::json& json)
{
    SeederState state;
    state.service = seederServiceFromName(json.at("service").get<std::string>());
    state.used = json.at("used").get<std::uint64_t>();
    state.quota = json.at("quota").get<std::uint64_t>();
    const nlohmann::json& files = json.at("files");
    if (files.size() > kMaxSeederFiles) {
        throw std::runtime_error("a seeder state names too many files");
    }
    for (const nlohmann::json& file : files) {
        SeedFileState item;
        item.infoHash = file.at("infohash").get<std::string>();
        item.phase = seedPhaseFromName(file.at("state").get<std::string>());
        item.percent = file.at("percent").get<int>();
        item.peers = file.at("peers").get<int>();
        if (item.percent < 0 || item.percent > kFullPercent || item.peers < 0) {
            throw std::runtime_error("a seeder state's file is out of range");
        }
        state.files.push_back(std::move(item));
    }
    return state;
}

nlohmann::json seedRequestToJson(const SeedRequest& request)
{
    nlohmann::json json{
        {"torrent", toBase64(request.torrentFile)},
        {"peers", request.peers},
        {"keys", toBase64(request.keys)},
    };
    if (request.until.has_value()) {
        json["until"] = *request.until;
    }
    return json;
}

SeedRequest seedRequestFromJson(const nlohmann::json& json)
{
    SeedRequest request;
    request.torrentFile = fromBase64(json.at("torrent").get<std::string>());
    request.peers = peersFrom(json.at("peers"));
    request.keys = fromBase64(json.at("keys").get<std::string>());
    if (json.contains("until")) {
        request.until = json.at("until").get<std::int64_t>();
    }
    return request;
}

bool isSettled(const SeedPhase phase)
{
    return phase != SeedPhase::eConnecting && phase != SeedPhase::eFetching;
}

nlohmann::json seedCopyToJson(const SeedCopy& copy)
{
    return {
        {"infohash", copy.infoHash},
        {"name", copy.name},
        {"mime", copy.mime},
        {"size", copy.size},
        {"encrypted", copy.encrypted},
        {"host", copy.host},
    };
}

SeedCopy seedCopyFromJson(const nlohmann::json& json)
{
    SeedCopy copy;
    copy.infoHash = json.at("infohash").get<std::string>();
    copy.name = json.at("name").get<std::string>();
    copy.mime = json.at("mime").get<std::string>();
    copy.size = json.at("size").get<std::uint64_t>();
    copy.encrypted = json.at("encrypted").get<bool>();
    copy.host = json.at("host").get<std::string>();
    return copy;
}

}  // namespace bazarish::client
