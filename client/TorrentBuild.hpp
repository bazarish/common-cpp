// Bazarish project (c) 2026
#pragma once

#include <bazarish/Bytes.hpp>
#include <bazarish/I2pTorrents.hpp>
#include <bazarish/SecretBytes.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

namespace bazarish::client {

inline constexpr std::size_t kTorrentKeyBytes = 32;
inline constexpr std::string_view kEncryptedTorrentPrefix = "bazarish-encrypted-";

// AES-256-CTR keyed from a file key, the counter at offset / 16: any range transforms on its own.
class TorrentCipher {
public:
    explicit TorrentCipher(const SecretBytes& fileKey);

    void apply(std::uint64_t offset, ByteBuffer data) const;

private:
    SecretBytes key_;
};

std::string encryptedTorrentName(const SecretBytes& fileKey, const std::string& name);
std::optional<std::string> decryptedTorrentName(
    const SecretBytes& fileKey, std::string_view torrentName);

// i2pd's MAX_NUM_TORRENT_FILES.
inline constexpr std::size_t kMaxFolderFiles = 10000;

// A file of a shared folder: its path under the folder, '/'-separated UTF-8.
struct FolderFile {
    std::string path;
    std::uint64_t size = 0;

    bool operator==(const FolderFile&) const = default;
};

// The folder's regular files sorted by path; links and empty files are left out.
std::vector<FolderFile> listFolder(const std::filesystem::path& folder);
std::filesystem::path folderFilePath(const std::filesystem::path& folder, const FolderFile& file);

struct BuiltTorrent {
    Bytes content;
    bazarish::i2p::TorrentHash infoHash{};
    // Of the files' own bytes one after another, read in the same pass.
    std::string sha256;
};

using BuildProgressFn = std::function<void(std::uint64_t read, std::uint64_t total)>;

// root is the file itself when files is empty. A stop request ends the reading with LocalFailure::eStopped.
BuiltTorrent buildTorrent(const std::filesystem::path& root, const std::vector<FolderFile>& files,
    const std::string& name, const std::stop_token& stop = {}, const BuildProgressFn& progress = {});
// One file of all the files, padded to paddedTorrentLength; pieces are hashed over the cipher's output.
BuiltTorrent buildTorrent(const std::filesystem::path& root, const std::vector<FolderFile>& files,
    const std::string& name, const TorrentCipher& cipher, const std::stop_token& stop = {},
    const BuildProgressFn& progress = {});

using TorrentReadFn = std::function<void(std::uint64_t offset, ByteBuffer out)>;

BuiltTorrent buildTorrent(std::uint64_t length, const TorrentReadFn& read, const std::string& name,
    const std::stop_token& stop = {}, const BuildProgressFn& progress = {});
// The files' bytes read one after another; with a cipher, one file padded to paddedTorrentLength.
BuiltTorrent buildTorrent(const std::vector<FolderFile>& files, const TorrentReadFn& read, const std::string& name,
    const std::shared_ptr<const TorrentCipher>& cipher, const std::stop_token& stop,
    const BuildProgressFn& progress);

// Padme (Nikitin et al., PURBs, 2019): only the top ~log2(log2 L) bits of the length stay.
std::uint64_t paddedTorrentLength(std::uint64_t length);

std::size_t torrentPieceBytes(std::uint64_t fileBytes);

}  // namespace bazarish::client
