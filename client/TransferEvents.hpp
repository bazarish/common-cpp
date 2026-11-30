// Bazarish project (c) 2026
#pragma once

#include "FailureCause.hpp"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>

namespace bazarish::client {

enum class TransferState {
    eRequested,
    eRunning,
    eDone,
    eFailed,
};

enum class TransferStage {
    eNone,
    eAsking,
    eAwaitingAnswer,
    eEncrypting,
    eMakingAddress,
    ePublishing,
    eWaiting,
    eSending,
    eConnecting,
    eReceiving,
};

struct TransferEvent {
    std::string e2eId;
    std::string peer;
    TransferState state = TransferState::eRequested;
    std::uint64_t bytes = 0;
    std::uint64_t total = 0;
    std::string error;
    TransferStage stage = TransferStage::eNone;
    FailureCause cause = {};
    std::filesystem::path savedTo = {};
};

using TransferEventFn = std::function<void(const TransferEvent&)>;

}  // namespace bazarish::client
