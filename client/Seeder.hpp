// Bazarish project (c) 2026
#pragma once

#include <bazarish/Bytes.hpp>

#include <nlohmann/json.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace bazarish::client {

inline constexpr std::size_t kMaxSeedPeers = 8;
inline constexpr std::size_t kMaxSeederFiles = 256;
inline constexpr int kFullPercent = 100;
inline constexpr std::int64_t kAskSeedEveryMs = 10 * 60 * 1000;

enum class SeederService { ePending, eActive, eSuspended };

enum class SeedPhase { eConnecting, eFetching, eSeeding, ePaused, eTooLarge, eRefused, eEvicted, eNoRoom };

bool isSettled(SeedPhase phase);

struct SeedFileState {
    std::string infoHash;
    SeedPhase phase = SeedPhase::eConnecting;
    int percent = 0;
    int peers = 0;

    friend bool operator==(const SeedFileState&, const SeedFileState&) = default;
};

struct SeederState {
    SeederService service = SeederService::ePending;
    std::uint64_t used = 0;
    std::uint64_t quota = 0;
    std::vector<SeedFileState> files;
};

// keys are the destination the seeder fetches, seeds and announces the file from.
struct SeedRequest {
    Bytes torrentFile;
    std::vector<std::string> peers;
    Bytes keys;
    std::optional<std::int64_t> until = std::nullopt;
};

struct SeedCopy {
    std::string infoHash;
    std::string name;
    std::string mime;
    std::uint64_t size = 0;
    bool encrypted = false;
    // The address the seeder serves the file at.
    std::string host;
};

std::string seederServiceName(SeederService service);
SeederService seederServiceFromName(const std::string& name);
std::string seedPhaseName(SeedPhase phase);
SeedPhase seedPhaseFromName(const std::string& name);

nlohmann::json seederStateToJson(const SeederState& state);
SeederState seederStateFromJson(const nlohmann::json& json);
nlohmann::json seedRequestToJson(const SeedRequest& request);
SeedRequest seedRequestFromJson(const nlohmann::json& json);
nlohmann::json seedCopyToJson(const SeedCopy& copy);
SeedCopy seedCopyFromJson(const nlohmann::json& json);

}  // namespace bazarish::client
