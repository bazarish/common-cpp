// Bazarish project (c) 2026
#pragma once

#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace bazarish {

using Bytes = std::vector<unsigned char>;
using ByteView = std::span<const unsigned char>;
using ByteBuffer = std::span<unsigned char>;

ByteView viewOf(std::string_view text);

// The value fills the field's whole width.
void putBigEndian(ByteBuffer field, std::uint64_t value);
std::uint64_t getBigEndian(ByteView field);
void appendBigEndian(Bytes& out, std::uint64_t value, std::size_t width);
ByteBuffer bufferOf(std::string& text);

std::string toHex(const Bytes& data);
// Either case; -1 for anything else.
int hexDigitValue(char c);
Bytes fromHex(const std::string& text);

// RFC 4648, lowercase, no padding.
std::string toBase32(const Bytes& data);

// Standard alphabet with padding.
// RFC 4648: three bytes become four characters.
inline constexpr std::size_t kBase64GroupBytes = 3;
inline constexpr std::size_t kBase64GroupChars = 4;
// OpenSSL takes base64 lengths as int and aborts on one whose encoding does not fit in an int.
inline constexpr std::size_t kMaxBase64InputBytes
    = static_cast<std::size_t>(std::numeric_limits<int>::max()) / kBase64GroupChars * kBase64GroupBytes;
inline constexpr std::size_t kMaxBase64TextBytes
    = static_cast<std::size_t>(std::numeric_limits<int>::max());

std::string toBase64(const Bytes& data);
Bytes fromBase64(const std::string& text);

std::string toBase64Url(const Bytes& data);
Bytes fromBase64Url(const std::string& text);

// Cryptographically secure (OpenSSL RAND).
Bytes randomBytes(std::size_t count);
// Uniform in [0, bound); 0 when bound is 0.
std::uint64_t randomBelow(std::uint64_t bound);
// Uniform in [low, high]; low when high is below it.
std::uint64_t randomBetween(std::uint64_t low, std::uint64_t high);

template <typename T>
void shuffleSecurely(std::vector<T>& items)
{
    for (std::size_t i = items.size(); i > 1; --i) {
        std::swap(items[i - 1], items[static_cast<std::size_t>(randomBelow(i))]);
    }
}

}  // namespace bazarish
