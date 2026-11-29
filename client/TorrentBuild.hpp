// Bazarish project (c) 2026
#pragma once

#include <bazarish/Bytes.hpp>
#include <bazarish/SecretBytes.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace bazarish::client {

inline constexpr std::size_t kTorrentKeyBytes = 32;
inline constexpr std::string_view kEncryptedTorrentPrefix = "bazarish-encrypted-";

using InfoHash = std::array<std::uint8_t, 20>;

// AES-256-CTR keyed from a file key, the counter at offset / 16: any range transforms on its own.
class TorrentCipher {
public:
    explicit TorrentCipher(const SecretBytes& fileKey);

    void apply(std::uint64_t offset, std::uint8_t* data, std::size_t size) const;

private:
    SecretBytes key_;
};

std::string encryptedTorrentName(const SecretBytes& fileKey, const std::string& name);
std::optional<std::string> decryptedTorrentName(
    const SecretBytes& fileKey, std::string_view torrentName);

struct BuiltTorrent {
    Bytes content;
    InfoHash infoHash{};
};

BuiltTorrent buildTorrent(const std::filesystem::path& file, const std::string& name);
// Pieces are hashed over the cipher's output: peers check ciphertext.
BuiltTorrent buildTorrent(const std::filesystem::path& file, const std::string& name,
    const TorrentCipher& cipher);

std::size_t torrentPieceBytes(std::uint64_t fileBytes);

}  // namespace bazarish::client
