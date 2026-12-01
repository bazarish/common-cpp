// Bazarish project (c) 2026
#include "Mp4Faststart.hpp"

#include <array>
#include <fstream>
#include <limits>
#include <string_view>

namespace bazarish::client {

namespace {

namespace fs = std::filesystem;

// ISO/IEC 14496-12: a box is a 32-bit size and a four-character type; size 1 puts a 64-bit size after the type,
// size 0 runs to the end of the file.
constexpr std::uint64_t kHeaderBytes = 8;
constexpr std::uint64_t kLargeHeaderBytes = 16;
constexpr std::uint32_t kLargeSizeMark = 1;
constexpr std::uint32_t kToEndMark = 0;
// A full box carries a version and flags before its fields.
constexpr std::size_t kFullBoxBytes = 4;
constexpr std::size_t kCountBytes = 4;
constexpr std::size_t kStcoEntryBytes = 4;
constexpr std::size_t kCo64EntryBytes = 8;
constexpr std::uint64_t kMaxMovieBytes = 64ULL * 1024 * 1024;
constexpr int kBitsPerByte = 8;

struct Box {
    std::string type;
    std::uint64_t offset = 0;
    std::uint64_t size = 0;
    std::uint64_t header = 0;
};

std::uint64_t readBig(const std::uint8_t* data, const std::size_t bytes)
{
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < bytes; ++i) {
        value = (value << kBitsPerByte) | data[i];
    }
    return value;
}

void writeBig(std::uint8_t* data, const std::size_t bytes, std::uint64_t value)
{
    for (std::size_t i = bytes; i > 0; --i) {
        data[i - 1] = static_cast<std::uint8_t>(value);
        value >>= kBitsPerByte;
    }
}

std::optional<std::vector<Box>> topLevelBoxes(std::ifstream& in, const std::uint64_t fileSize)
{
    std::vector<Box> boxes;
    std::uint64_t at = 0;
    while (at < fileSize) {
        std::array<std::uint8_t, kLargeHeaderBytes> head{};
        if (fileSize - at < kHeaderBytes) {
            return std::nullopt;
        }
        in.seekg(static_cast<std::streamoff>(at));
        in.read(reinterpret_cast<char*>(head.data()), kHeaderBytes);
        Box box;
        box.offset = at;
        box.type.assign(reinterpret_cast<const char*>(head.data() + kCountBytes), kCountBytes);
        const auto size32 = static_cast<std::uint32_t>(readBig(head.data(), kCountBytes));
        box.header = kHeaderBytes;
        if (size32 == kLargeSizeMark) {
            if (fileSize - at < kLargeHeaderBytes) {
                return std::nullopt;
            }
            in.read(reinterpret_cast<char*>(head.data() + kHeaderBytes), kLargeHeaderBytes - kHeaderBytes);
            box.size = readBig(head.data() + kHeaderBytes, kLargeHeaderBytes - kHeaderBytes);
            box.header = kLargeHeaderBytes;
        } else {
            box.size = size32 == kToEndMark ? fileSize - at : size32;
        }
        if (!in || box.size < box.header || box.size > fileSize - at) {
            return std::nullopt;
        }
        boxes.push_back(box);
        at += box.size;
    }
    return boxes;
}

bool shiftChunkOffsets(
    Bytes& movie, const std::size_t from, const std::size_t to, const std::uint64_t shift, const std::uint64_t before)
{
    std::size_t at = from;
    while (at + kHeaderBytes <= to) {
        std::uint64_t size = readBig(movie.data() + at, kCountBytes);
        std::size_t header = kHeaderBytes;
        if (size == kLargeSizeMark) {
            if (at + kLargeHeaderBytes > to) {
                return false;
            }
            size = readBig(movie.data() + at + kHeaderBytes, kLargeHeaderBytes - kHeaderBytes);
            header = kLargeHeaderBytes;
        }
        if (size < header || size > to - at) {
            return false;
        }
        const std::string_view type(reinterpret_cast<const char*>(movie.data() + at + kCountBytes), kCountBytes);
        const std::size_t body = at + header;
        const std::size_t end = at + static_cast<std::size_t>(size);
        if (type == "trak" || type == "mdia" || type == "minf" || type == "stbl") {
            if (!shiftChunkOffsets(movie, body, end, shift, before)) {
                return false;
            }
        } else if (type == "stco" || type == "co64") {
            const std::size_t entryBytes = type == "stco" ? kStcoEntryBytes : kCo64EntryBytes;
            if (body + kFullBoxBytes + kCountBytes > end) {
                return false;
            }
            const std::uint64_t count = readBig(movie.data() + body + kFullBoxBytes, kCountBytes);
            const std::size_t entries = body + kFullBoxBytes + kCountBytes;
            if (count > (end - entries) / entryBytes) {
                return false;
            }
            const std::uint64_t limit = entryBytes == kStcoEntryBytes ? std::numeric_limits<std::uint32_t>::max()
                                                                       : std::numeric_limits<std::uint64_t>::max();
            for (std::uint64_t i = 0; i < count; ++i) {
                std::uint8_t* const entry = movie.data() + entries + i * entryBytes;
                const std::uint64_t offset = readBig(entry, entryBytes);
                if (offset >= before) {
                    continue;
                }
                if (offset > limit - shift) {
                    return false;
                }
                writeBig(entry, entryBytes, offset + shift);
            }
        } else if (type == "cmov") {
            return false;
        }
        at = end;
    }
    return at == to;
}

}  // namespace

std::uint64_t partsLength(const std::vector<Mp4Part>& parts)
{
    std::uint64_t total = 0;
    for (const Mp4Part& part : parts) {
        total += part.bytes.empty() ? part.length : part.bytes.size();
    }
    return total;
}

std::optional<std::vector<Mp4Part>> mp4FaststartParts(const fs::path& file)
{
    std::ifstream in(file, std::ios::binary);
    if (!in) {
        return std::nullopt;
    }
    const std::uint64_t fileSize = fs::file_size(file);
    const std::optional<std::vector<Box>> boxes = topLevelBoxes(in, fileSize);
    if (!boxes || boxes->empty() || boxes->front().type != "ftyp") {
        return std::nullopt;
    }
    const Box* movie = nullptr;
    const Box* firstMedia = nullptr;
    for (const Box& box : *boxes) {
        if (box.type == "moov") {
            movie = &box;
        } else if (box.type == "mdat" && firstMedia == nullptr) {
            firstMedia = &box;
        } else if (box.type == "moof") {
            return std::nullopt;
        }
    }
    if (movie == nullptr || firstMedia == nullptr || movie->offset < firstMedia->offset
        || movie->size > kMaxMovieBytes) {
        return std::nullopt;
    }
    Bytes moov(static_cast<std::size_t>(movie->size));
    in.seekg(static_cast<std::streamoff>(movie->offset));
    in.read(reinterpret_cast<char*>(moov.data()), static_cast<std::streamsize>(moov.size()));
    if (!in || !shiftChunkOffsets(moov, static_cast<std::size_t>(movie->header), moov.size(), movie->size, movie->offset)) {
        return std::nullopt;
    }
    std::vector<Mp4Part> parts;
    for (const Box& box : *boxes) {
        if (&box == firstMedia) {
            parts.push_back(Mp4Part{std::move(moov), 0, 0});
        }
        if (&box != movie) {
            parts.push_back(Mp4Part{{}, box.offset, box.size});
        }
    }
    return parts;
}

}  // namespace bazarish::client
