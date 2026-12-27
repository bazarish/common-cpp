// Bazarish project (c) 2026
#include "bazarish/RegistryCbor.hpp"
#include "bazarish/JsonRead.hpp"

#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using bazarish::Bytes;

// RFC 8949 3.1 major types.
constexpr unsigned kMajorUnsigned = 0;
constexpr unsigned kMajorNegative = 1;
constexpr unsigned kMajorBytes = 2;
constexpr unsigned kMajorText = 3;
constexpr unsigned kMajorArray = 4;
constexpr unsigned kMajorMap = 5;
constexpr unsigned kMajorShift = 5;
constexpr unsigned char kFalse = 0xf4;
constexpr unsigned char kTrue = 0xf5;
constexpr unsigned char kNull = 0xf6;
constexpr std::uint64_t kInlineLimit = 24;
constexpr unsigned char kFollows1 = 24;
constexpr unsigned char kFollows2 = 25;
constexpr unsigned char kFollows4 = 26;
constexpr unsigned char kFollows8 = 27;
constexpr std::uint64_t kMax1 = 0xff;
constexpr std::uint64_t kMax2 = 0xffff;
constexpr std::uint64_t kMax4 = 0xffffffff;
constexpr std::size_t kWidth1 = 1;
constexpr std::size_t kWidth2 = 2;
constexpr std::size_t kWidth4 = 4;
constexpr std::size_t kWidth8 = 8;

void writeHead(Bytes& out, const unsigned major, const std::uint64_t argument)
{
    const unsigned char type = static_cast<unsigned char>(major << kMajorShift);
    if (argument < kInlineLimit) {
        out.push_back(static_cast<unsigned char>(type | argument));
    } else if (argument <= kMax1) {
        out.push_back(type | kFollows1);
        bazarish::appendBigEndian(out, argument, kWidth1);
    } else if (argument <= kMax2) {
        out.push_back(type | kFollows2);
        bazarish::appendBigEndian(out, argument, kWidth2);
    } else if (argument <= kMax4) {
        out.push_back(type | kFollows4);
        bazarish::appendBigEndian(out, argument, kWidth4);
    } else {
        out.push_back(type | kFollows8);
        bazarish::appendBigEndian(out, argument, kWidth8);
    }
}

void writeText(Bytes& out, const std::string& text)
{
    writeHead(out, kMajorText, text.size());
    out.insert(out.end(), text.begin(), text.end());
}

void write(Bytes& out, const nlohmann::json& value)
{
    switch (value.type()) {
    case nlohmann::json::value_t::null:
        out.push_back(kNull);
        return;
    case nlohmann::json::value_t::boolean:
        out.push_back(value.get<bool>() ? kTrue : kFalse);
        return;
    case nlohmann::json::value_t::number_unsigned:
        writeHead(out, kMajorUnsigned, value.get<std::uint64_t>());
        return;
    case nlohmann::json::value_t::number_integer: {
        const std::int64_t number = value.get<std::int64_t>();
        if (number >= 0) {
            writeHead(out, kMajorUnsigned, static_cast<std::uint64_t>(number));
        } else {
            writeHead(out, kMajorNegative, static_cast<std::uint64_t>(-(number + 1)));
        }
        return;
    }
    case nlohmann::json::value_t::string:
        writeText(out, value.get_ref<const std::string&>());
        return;
    case nlohmann::json::value_t::binary: {
        const nlohmann::json::binary_t& binary = value.get_binary();
        if (binary.has_subtype()) {
            throw std::invalid_argument("registry CBOR carries no tags");
        }
        writeHead(out, kMajorBytes, binary.size());
        out.insert(out.end(), binary.begin(), binary.end());
        return;
    }
    case nlohmann::json::value_t::array:
        writeHead(out, kMajorArray, value.size());
        for (const nlohmann::json& item : value) {
            write(out, item);
        }
        return;
    case nlohmann::json::value_t::object: {
        // std::string compares as unsigned char: the bytewise order RFC 8949 4.2.1 asks for.
        std::vector<std::pair<std::string, Bytes>> entries;
        entries.reserve(value.size());
        for (const auto& [key, item] : value.items()) {
            Bytes keyBytes;
            writeText(keyBytes, key);
            Bytes itemBytes;
            write(itemBytes, item);
            entries.emplace_back(std::string(keyBytes.begin(), keyBytes.end()), std::move(itemBytes));
        }
        std::sort(entries.begin(), entries.end(),
            [](const auto& a, const auto& b) { return a.first < b.first; });
        writeHead(out, kMajorMap, entries.size());
        for (const auto& [key, item] : entries) {
            out.insert(out.end(), key.begin(), key.end());
            out.insert(out.end(), item.begin(), item.end());
        }
        return;
    }
    case nlohmann::json::value_t::number_float:
        throw std::invalid_argument("registry CBOR carries no floats");
    case nlohmann::json::value_t::discarded:
        break;
    }
    throw std::invalid_argument("registry CBOR: a discarded value");
}

}  // namespace

namespace bazarish::registry {

Bytes canonicalCbor(const nlohmann::json& value)
{
    Bytes out;
    write(out, value);
    return out;
}

nlohmann::json parseCanonicalCbor(const Bytes& bytes, const std::size_t maxValues)
{
    nlohmann::json value = parseCbor(bytes, maxValues);
    if (canonicalCbor(value) != bytes) {
        throw std::invalid_argument("registry CBOR is not in its canonical form");
    }
    return value;
}

}  // namespace bazarish::registry
