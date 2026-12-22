// Bazarish project (c) 2026
#pragma once

#include <bazarish/Bytes.hpp>
#include <bazarish/I2pTorrents.hpp>
#include <bazarish/SecretBytes.hpp>

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string_view>

namespace bazarish::client {

class FileVault {
public:
    FileVault(std::filesystem::path dir, const SecretBytes& accountSecret);

    const std::filesystem::path& dir() const { return dir_; }
    std::filesystem::path fileFor(std::string_view id) const;

    [[nodiscard]] bool read(const std::filesystem::path& file, std::uint64_t offset, ByteBuffer data) const;
    [[nodiscard]] bool write(const std::filesystem::path& file, std::uint64_t offset, ByteView data) const;

    void putNote(const std::filesystem::path& note, ByteView content) const;
    std::optional<Bytes> note(const std::filesystem::path& note) const;

private:
    void apply(const std::filesystem::path& file, ByteView nonce, std::uint64_t offset, ByteBuffer data) const;

    const std::filesystem::path dir_;
    const SecretBytes key_;
    const SecretBytes cipherKey_;
};

std::filesystem::path fileVaultDirOf(const std::filesystem::path& accountDb);

std::shared_ptr<const bazarish::i2p::TorrentStore> vaultStore(
    std::shared_ptr<const FileVault> vault, const std::filesystem::path& file);

}  // namespace bazarish::client
