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
    eStopped,
};

enum class TransferStage {
    eNone,
    eAsking,
    eAwaitingAnswer,
    eEncrypting,
    eMakingAddress,
    ePublishing,
    eSending,
    eConnecting,
    eReceiving,
    // Stopped here, resumed from where it is.
    ePaused,
    eSeeding,
    eNotSeeded,
    eFileMissing,
    eFileChanged,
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
    // Seeding: the peers still fetching it, and the bytes a second they take.
    int peers = 0;
    std::uint64_t rate = 0;
    // This device takes the bytes rather than gives them, whoever sent the message.
    bool fetching = false;
};

using TransferEventFn = std::function<void(const TransferEvent&)>;

}  // namespace bazarish::client
