// Bazarish project (c) 2026
#pragma once

#include "bazarish/Bytes.hpp"
#include "bazarish/RegistryKeys.hpp"
#include "bazarish/SecretBytes.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

namespace bazarish::registry {

inline constexpr std::size_t kBoxSaltBytes = 32;
// Measured: the largest descriptor is 397 bytes.
inline constexpr std::size_t kRecordPadBytes = 1024;
inline constexpr std::size_t kCellBytes = 64 * 1024;
inline constexpr std::size_t kCellPadBytes = kCellBytes - kAeadTagBytes;

struct SealedBox {
    Bytes salt;
    Bytes ct;
};

SealedBox sealRecord(const SecretBytes& bindingKey, const SlotRef& slot, std::uint64_t seq,
    const Bytes& ownerId, const std::optional<std::string>& descriptor);

struct RecordContent {
    std::optional<std::string> descriptor;
};

std::optional<RecordContent> openRecord(const SecretBytes& bindingKey, const SlotRef& slot,
    std::uint64_t seq, const Bytes& ownerId, const SealedBox& box);

SealedBox sealCell(const SecretBytes& sealSeed, const Bytes& cellId, std::uint64_t seq,
    const Bytes& content);
std::optional<SecretBytes> openCell(
    const SecretBytes& sealSeed, const Bytes& cellId, std::uint64_t seq, const SealedBox& box);

}  // namespace bazarish::registry
