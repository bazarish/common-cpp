// Bazarish project (c) 2026
#pragma once

#include <bazarish/Bytes.hpp>

#include <cstdint>
#include <filesystem>
#include <optional>
#include <vector>

namespace bazarish::client {

struct Mp4Part {
    Bytes bytes;
    std::uint64_t offset = 0;
    std::uint64_t length = 0;
};

// ISO/IEC 14496-12: the movie box moved before the media data; nothing when it already is or cannot be.
std::optional<std::vector<Mp4Part>> mp4FaststartParts(const std::filesystem::path& file);

std::uint64_t partsLength(const std::vector<Mp4Part>& parts);

}  // namespace bazarish::client
