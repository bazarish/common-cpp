// Bazarish project (c) 2026
#include "FileVault.hpp"

#include "FailureCause.hpp"

#include <bazarish/Crypto.hpp>
#include <bazarish/Hmac.hpp>
#include <bazarish/PathText.hpp>

#include <algorithm>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>

namespace bazarish::client {

namespace {

namespace fs = std::filesystem;

constexpr std::string_view kVaultLabel = "bz-filestorage";
constexpr std::string_view kNameLabel = "name";
constexpr std::string_view kIvLabel = "iv";
constexpr std::string_view kCipherLabel = "cipher";
constexpr std::size_t kNameBytes = 16;
constexpr std::size_t kNoteNonceBytes = 16;
constexpr char kVaultDirSuffix[] = ".vault";
constexpr char kFreshSuffix[] = ".new";

Bytes labelled(const std::string_view label, const ByteView tail)
{
    Bytes out(label.begin(), label.end());
    out.insert(out.end(), tail.begin(), tail.end());
    return out;
}

SecretBytes vaultKeyOf(const SecretBytes& accountSecret)
{
    if (accountSecret.empty()) {
        throw std::invalid_argument("a file vault is keyed by the account's secret");
    }
    return service::hmacSha256(accountSecret, viewOf(kVaultLabel));
}

}  // namespace

FileVault::FileVault(fs::path dir, const SecretBytes& accountSecret)
    : dir_(std::move(dir))
    , key_(vaultKeyOf(accountSecret))
    , cipherKey_(service::hmacSha256(key_, viewOf(kCipherLabel)))
{
}

fs::path FileVault::fileFor(const std::string_view id) const
{
    const SecretBytes mac = service::hmacSha256(key_, labelled(kNameLabel, viewOf(id)));
    return dir_ / toHex(Bytes(mac.bytes().begin(), mac.bytes().begin() + kNameBytes));
}

void FileVault::apply(const fs::path& file, const ByteView nonce, const std::uint64_t offset, const ByteBuffer data) const
{
    if (file.parent_path() != dir_) {
        throw std::logic_error("a file of the vault lives in the vault's folder");
    }
    Bytes seed = labelled(kIvLabel, viewOf(utf8OfPath(file.filename())));
    seed.insert(seed.end(), nonce.begin(), nonce.end());
    const SecretBytes iv = service::hmacSha256(key_, seed);
    AesCounter start{};
    std::copy_n(iv.bytes().begin(), start.size(), start.begin());
    aes256CtrAt(cipherKey_, start, offset, data);
}

bool FileVault::read(const fs::path& file, const std::uint64_t offset, const ByteBuffer data) const
{
    std::ifstream in(file, std::ios::binary);
    if (!in) {
        return false;
    }
    in.seekg(static_cast<std::streamoff>(offset));
    in.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(data.size()));
    if (static_cast<std::size_t>(in.gcount()) != data.size()) {
        return false;
    }
    apply(file, {}, offset, data);
    return true;
}

bool FileVault::write(const fs::path& file, const std::uint64_t offset, const ByteView data) const
{
    Bytes sealed(data.begin(), data.end());
    apply(file, {}, offset, sealed);
    std::error_code made;
    fs::create_directories(dir_, made);
    if (made) {
        return false;
    }
    if (!std::ofstream(file, std::ios::binary | std::ios::app)) {
        return false;
    }
    std::fstream out(file, std::ios::binary | std::ios::in | std::ios::out);
    out.seekp(static_cast<std::streamoff>(offset));
    out.write(reinterpret_cast<const char*>(sealed.data()), static_cast<std::streamsize>(sealed.size()));
    return static_cast<bool>(out.flush());
}

void FileVault::putNote(const fs::path& note, const ByteView content) const
{
    const Bytes nonce = randomBytes(kNoteNonceBytes);
    Bytes sealed(content.begin(), content.end());
    apply(note, nonce, 0, sealed);
    fs::create_directories(dir_);
    fs::path fresh = note;
    fresh += kFreshSuffix;
    {
        std::ofstream out(fresh, std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char*>(nonce.data()), static_cast<std::streamsize>(nonce.size()));
        out.write(reinterpret_cast<const char*>(sealed.data()), static_cast<std::streamsize>(sealed.size()));
        if (!out.flush()) {
            throw LocalError(LocalFailure::eFileUnwritable, "a note of the file store cannot be written");
        }
    }
    fs::rename(fresh, note);
}

std::optional<Bytes> FileVault::note(const fs::path& note) const
{
    if (!fs::exists(note)) {
        return std::nullopt;
    }
    std::ifstream in(note, std::ios::binary);
    if (!in) {
        throw LocalError(LocalFailure::eFileUnreadable, "a note of the file store cannot be read");
    }
    Bytes all((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (in.bad()) {
        throw LocalError(LocalFailure::eFileUnreadable, "a note of the file store cannot be read");
    }
    if (all.size() < kNoteNonceBytes) {
        throw LocalError(LocalFailure::eFileUnreadable, "a note of the file store is cut short");
    }
    Bytes content(all.begin() + kNoteNonceBytes, all.end());
    apply(note, ByteView(all).first(kNoteNonceBytes), 0, content);
    return content;
}

fs::path fileVaultDirOf(const fs::path& accountDb)
{
    fs::path dir = accountDb;
    dir += kVaultDirSuffix;
    return dir;
}

std::shared_ptr<const bazarish::i2p::TorrentStore> vaultStore(
    std::shared_ptr<const FileVault> vault, const fs::path& file)
{
    return std::make_shared<const bazarish::i2p::TorrentStore>(bazarish::i2p::TorrentStore{
        [vault, file](const std::uint64_t offset, const ByteBuffer data) { return vault->read(file, offset, data); },
        [vault, file](const std::uint64_t offset, const ByteView data) { return vault->write(file, offset, data); }});
}

}  // namespace bazarish::client
