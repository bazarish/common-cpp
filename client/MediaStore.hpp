// Bazarish project (c) 2026
#pragma once

#include "FileVault.hpp"
#include "TorrentBuild.hpp"

#include <bazarish/SecretBytes.hpp>

#include <array>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <istream>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>

namespace bazarish::client {

// Beside a stored file: how many bytes from its start are in, for a reader in another process.
inline constexpr char kHaveSuffix[] = ".have";
// Beside the have note of a file fetched for playing: where that file is being saved.
inline constexpr char kAtSuffix[] = ".at";
// Beside a file shared under a key: the length and digest of the content the key was first used on.
inline constexpr char kSharedSuffix[] = ".shared";

enum class Playable { eNone, eAudio, eVideo };

// A sound or video the player takes, by its name.
Playable playableKind(std::string_view name);

inline constexpr std::uint64_t kMaxDrawnFileBytes = 10 * 1024 * 1024;
inline constexpr std::array<std::string_view, 3> kPictureExtensions{".jpg", ".jpeg", ".png"};
bool drawnAsPicture(std::string_view name, std::uint64_t size);

inline constexpr std::size_t kMediaHeadBytes = 12;
// The opening bytes of a container the player is given; anything else, a playlist above all, is not played.
bool knownMediaHead(std::string_view head);

struct StoredMedia {
    std::uint64_t size = 0;
    std::string sha256;
};

// No key keeps the bytes plain and unpadded; a source unlike the bytes already at dest fails as changed.
StoredMedia storeMedia(const FileVault& vault, std::istream& source, const SecretBytes& key,
    const std::filesystem::path& dest, bool faststart, const std::stop_token& stop = {},
    const BuildProgressFn& progress = {});
bool storedMediaMatches(const FileVault& vault, const std::filesystem::path& file, const SecretBytes& key,
    std::uint64_t size, const std::string& sha256, const std::stop_token& stop = {});
void readStoredMedia(const FileVault& vault, const std::filesystem::path& file, const SecretBytes& key,
    std::uint64_t size, const std::function<void(ByteView chunk)>& sink);

bool hasStoredMedia(const std::filesystem::path& file);
std::optional<StoredMedia> sharedContent(const FileVault& vault, const std::filesystem::path& file);
// Notes content as the first under file's key; fails as changed when other content was.
void bindSharedContent(const FileVault& vault, const std::filesystem::path& file, const StoredMedia& content);
std::uint64_t storedMediaHave(const FileVault& vault, const std::filesystem::path& file);
void noteStoredMediaHave(const FileVault& vault, const std::filesystem::path& file, std::uint64_t have);
void noteStreamedAt(const FileVault& vault, const std::filesystem::path& note, const std::filesystem::path& data);
std::optional<std::filesystem::path> streamedAt(const FileVault& vault, const std::filesystem::path& note);
void removeStoredMedia(const std::filesystem::path& file);
// Before a fetch from nothing: a fresh file has nothing to clear.
void clearStoredMedia(const std::filesystem::path& file);
std::uint64_t mediaDirBytes(const std::filesystem::path& mediaDir);

}  // namespace bazarish::client
