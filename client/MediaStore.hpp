// Bazarish project (c) 2026
#pragma once

#include "TorrentBuild.hpp"

#include <bazarish/SecretBytes.hpp>

#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>

namespace bazarish::client {

// i2pd keeps a torrent's data under this suffix until it is whole.
inline constexpr char kPartSuffix[] = ".part";
// Beside a stored file: how many bytes from its start are in, for a reader in another process.
inline constexpr char kHaveSuffix[] = ".have";
// Beside the have note of a file fetched for playing: where that file is being saved.
inline constexpr char kAtSuffix[] = ".at";

enum class Playable { eNone, eAudio, eVideo };

// A sound or video the player takes, by its name.
Playable playableKind(std::string_view name);

std::filesystem::path mediaDirOf(const std::filesystem::path& accountDb);
// Named by the message, never by the file: the name says nothing of the content.
std::filesystem::path mediaPathOf(const std::filesystem::path& mediaDir, const std::string& e2eId);
std::string mediaFileName(const std::string& e2eId);

struct StoredMedia {
    std::uint64_t size = 0;
    std::string sha256;
};

// An MP4 or MOV goes in with its index first; anything else as it is.
StoredMedia storeMedia(const std::filesystem::path& source, const SecretBytes& key,
    const std::filesystem::path& dest, const std::stop_token& stop = {}, const BuildProgressFn& progress = {});
bool storedMediaMatches(const std::filesystem::path& file, const SecretBytes& key, std::uint64_t size,
    const std::string& sha256, const std::stop_token& stop = {});
void readStoredMedia(const std::filesystem::path& file, const SecretBytes& key, std::uint64_t size,
    const std::function<void(const std::uint8_t* data, std::size_t size)>& sink);
void decryptStoredMedia(const std::filesystem::path& file, const SecretBytes& key, std::uint64_t size,
    const std::filesystem::path& dest);

std::optional<std::filesystem::path> storedMediaData(const std::filesystem::path& file);
std::uint64_t storedMediaHave(const std::filesystem::path& file);
void noteStoredMediaHave(const std::filesystem::path& file, std::uint64_t have);
void noteStreamedAt(const std::filesystem::path& note, const std::filesystem::path& data);
std::optional<std::filesystem::path> streamedAt(const std::filesystem::path& note);
void removeStoredMedia(const std::filesystem::path& file);
// Before a fetch from nothing: a fresh file has nothing to clear.
void clearStoredMedia(const std::filesystem::path& file);
std::uint64_t mediaDirBytes(const std::filesystem::path& mediaDir);

}  // namespace bazarish::client
