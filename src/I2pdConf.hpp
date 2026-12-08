// Bazarish project (c) 2026
#pragma once

#include "bazarish/I2p.hpp"

#include "Log.h"

#include <filesystem>
#include <memory>
#include <string>
#include <vector>

namespace bazarish::i2p::engine {

inline constexpr char kConfFileName[] = "i2pd.conf";

// api::InitI2P with the data dir's i2pd.conf, written with the role's settings when missing.
void initEngine(const std::filesystem::path& dataDir, std::vector<std::string> args, Role role);

// What i2pd's daemon applies from its config, which an embedding never runs.
void applyRouterOptions();

// api::StartI2P's router start, with the transports, time sync and client services the config names.
class EngineRun {
public:
    explicit EngineRun(::i2p::log::LogSink sink);
    ~EngineRun();

    EngineRun(const EngineRun&) = delete;
    EngineRun& operator=(const EngineRun&) = delete;

private:
    void startClientServices();
    void stop();

    struct Parts;
    std::unique_ptr<Parts> parts_;
};

}  // namespace bazarish::i2p::engine
