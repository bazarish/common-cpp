// Bazarish project (c) 2026
#include "AccountKey.hpp"
#include "KeyedDatabase.hpp"
#include "bazarish/PathText.hpp"

#include <bazarish/Argon2.hpp>
#include <bazarish/Crypto.hpp>
#include <bazarish/PrivateFile.hpp>
#include <bazarish/SecretBytes.hpp>

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <system_error>

namespace bazarish::client::accountkey {

namespace {

namespace fs = std::filesystem;

constexpr char kMagic[4] = {'B', 'Z', 'K', '1'};
constexpr std::size_t kKeyBytes = bazarish::kAeadKeyBytes;
constexpr std::size_t kSaltBytes = 16;
constexpr std::size_t kNonceBytes = bazarish::kAeadNonceBytes;
constexpr std::size_t kTagBytes = bazarish::kAeadTagBytes;

constexpr std::uint32_t kMemoryKiB = 64 * 1024;
constexpr std::uint32_t kPasses = 3;
constexpr std::uint32_t kOpenMemoryKiB = 8 * 1024;
constexpr std::uint32_t kOpenPasses = 1;
constexpr std::uint32_t kLanes = 1;

constexpr std::size_t kSidecarBytes = sizeof kMagic + 2 * sizeof(std::uint32_t) + kSaltBytes
    + kNonceBytes + kKeyBytes + kTagBytes;

#if defined(__ANDROID__)
constexpr std::uint32_t kMaxMemoryKiB = 256 * 1024;
#else
constexpr std::uint32_t kMaxMemoryKiB = 1024 * 1024;
#endif
constexpr std::uint32_t kMaxPasses = 16;

constexpr char kBackupMagic[4] = {'B', 'Z', 'E', '1'};
constexpr std::size_t kBackupHeaderBytes
    = sizeof kBackupMagic + 2 * sizeof(std::uint32_t) + kSaltBytes + kNonceBytes;

constexpr char kVerifierLabel[] = "bazarish-account-key";

constexpr const char* kPendingSuffix = "-rekey";
constexpr const char* kJournalSuffix = "-journal";

struct Sidecar {
    std::uint32_t memoryKiB = kMemoryKiB;
    std::uint32_t passes = kPasses;
    std::array<unsigned char, kSaltBytes> salt{};
    std::array<unsigned char, kNonceBytes> nonce{};
    std::array<unsigned char, kKeyBytes> sealed{};
    std::array<unsigned char, kTagBytes> tag{};
};

struct Cached {
    SecretBytes verifier;
    SecretBytes key;
};
std::mutex g_cacheMutex;
std::map<fs::path, Cached> g_cache;
// One per database, held from looking for its key to making it: two first opens make one key.
std::map<fs::path, std::weak_ptr<std::mutex>> g_pathLocks;

std::shared_ptr<std::mutex> pathLock(const fs::path& databaseFile)
{
    const std::lock_guard<std::mutex> lock(g_cacheMutex);
    std::erase_if(g_pathLocks, [](const auto& entry) { return entry.second.expired(); });
    std::weak_ptr<std::mutex>& held = g_pathLocks[databaseFile];
    std::shared_ptr<std::mutex> mutex = held.lock();
    if (!mutex) {
        mutex = std::make_shared<std::mutex>();
        held = mutex;
    }
    return mutex;
}

SecretBytes secretBytesOf(const std::string& text)
{
    SecretBytes bytes;
    bytes.append(viewOf(text));
    return bytes;
}

SecretBytes verifierOf(const std::string& passphrase)
{
    Sha256 digest;
    digest.update(viewOf(std::string_view(kVerifierLabel, sizeof kVerifierLabel)));
    digest.update(viewOf(passphrase));
    return SecretBytes(digest.digest());
}

SecretBytes secretOf(const std::string& passphrase)
{
    return passphrase.empty() ? secretBytesOf(kOpenSecret) : secretBytesOf(passphrase);
}

void fill(const ByteBuffer out)
{
    if (RAND_bytes(out.data(), static_cast<int>(out.size())) != 1) {
        throw std::runtime_error("account key: no randomness available");
    }
}

void requireBearableCost(const std::uint32_t memoryKiB, const std::uint32_t passes,
    const std::string& what)
{
    if (memoryKiB > kMaxMemoryKiB || passes > kMaxPasses) {
        throw std::runtime_error(what + " asks for a derivation cost this build refuses: "
            + std::to_string(memoryKiB) + " KiB over " + std::to_string(passes) + " passes");
    }
}

Bytes wrappingKey(const std::string& passphrase, const Sidecar& sidecar)
{
    return argon2id(secretOf(passphrase).bytes(),
        Bytes(sidecar.salt.begin(), sidecar.salt.end()), {sidecar.memoryKiB, sidecar.passes, kLanes},
        kKeyBytes);
}

void appendWord(Bytes& out, const std::uint32_t value)
{
    for (std::size_t i = 0; i < sizeof value; ++i) {
        out.push_back(static_cast<unsigned char>((value >> (8 * i)) & 0xFF));
    }
}

std::uint32_t wordAt(const Bytes& in, const std::size_t at)
{
    std::uint32_t value = 0;
    for (std::size_t i = 0; i < sizeof value; ++i) {
        value |= static_cast<std::uint32_t>(in.at(at + i)) << (8 * i);
    }
    return value;
}

void seal(const Bytes& wrapping, Sidecar& sidecar, const Bytes& key)
{
    const Bytes sealed
        = aeadSeal(wrapping, Bytes(sidecar.nonce.begin(), sidecar.nonce.end()), key);
    if (sealed.size() != kKeyBytes + kTagBytes) {
        throw std::runtime_error("account key: the key is not the size it should be");
    }
    const auto tagAt = sealed.begin() + static_cast<std::ptrdiff_t>(kKeyBytes);
    std::copy(sealed.begin(), tagAt, sidecar.sealed.begin());
    std::copy(tagAt, sealed.end(), sidecar.tag.begin());
}

bool unseal(const Bytes& wrapping, const Sidecar& sidecar, SecretBytes& key)
{
    Bytes sealed(sidecar.sealed.size() + sidecar.tag.size());
    const auto tagAt = std::copy(sidecar.sealed.begin(), sidecar.sealed.end(), sealed.begin());
    std::copy(sidecar.tag.begin(), sidecar.tag.end(), tagAt);
    std::optional<SecretBytes> opened
        = aeadOpen(wrapping, Bytes(sidecar.nonce.begin(), sidecar.nonce.end()), sealed);
    if (!opened.has_value()) {
        key.clear();
        return false;
    }
    key = std::move(*opened);
    return true;
}

void write(const fs::path& file, const Sidecar& sidecar)
{
    std::string out(kMagic, sizeof kMagic);
    for (const std::uint32_t value : {sidecar.memoryKiB, sidecar.passes}) {
        for (std::size_t i = 0; i < sizeof value; ++i) {
            out.push_back(static_cast<char>((value >> (8 * i)) & 0xFF));
        }
    }
    const auto append = [&out](const auto& part) {
        out.append(reinterpret_cast<const char*>(part.data()), part.size());
    };
    append(sidecar.salt);
    append(sidecar.nonce);
    append(sidecar.sealed);
    append(sidecar.tag);
    writePrivateFile(file, out);
}

Sidecar read(const fs::path& file)
{
    std::error_code failed;
    const std::uintmax_t size = fs::file_size(file, failed);
    if (failed) {
        throw std::runtime_error(
            "account key: could not read " + utf8OfPath(file) + ": " + failed.message());
    }
    if (size != kSidecarBytes) {
        throw std::runtime_error("account key: " + utf8OfPath(file) + " is not a key file: "
            + std::to_string(size) + " bytes, and the record is " + std::to_string(kSidecarBytes));
    }
    std::ifstream in(file, std::ios::binary);
    std::array<char, sizeof kMagic> magic{};
    in.read(magic.data(), magic.size());
    if (!in || std::memcmp(magic.data(), kMagic, sizeof kMagic) != 0) {
        throw std::runtime_error("account key: " + utf8OfPath(file) + " is not a key file");
    }
    Sidecar sidecar;
    for (std::uint32_t* const value : {&sidecar.memoryKiB, &sidecar.passes}) {
        std::array<unsigned char, 4> bytes{};
        in.read(reinterpret_cast<char*>(bytes.data()), bytes.size());
        *value = 0;
        for (std::size_t i = 0; i < bytes.size(); ++i) {
            *value |= static_cast<std::uint32_t>(bytes[i]) << (8 * i);
        }
    }
    in.read(reinterpret_cast<char*>(sidecar.salt.data()), sidecar.salt.size());
    in.read(reinterpret_cast<char*>(sidecar.nonce.data()), sidecar.nonce.size());
    in.read(reinterpret_cast<char*>(sidecar.sealed.data()), sidecar.sealed.size());
    in.read(reinterpret_cast<char*>(sidecar.tag.data()), sidecar.tag.size());
    if (!in) {
        throw std::runtime_error("account key: " + utf8OfPath(file) + " could not be read in full");
    }
    requireBearableCost(sidecar.memoryKiB, sidecar.passes, "account key: " + utf8OfPath(file));
    return sidecar;
}

Sidecar freshSidecar(const std::string& passphrase)
{
    Sidecar sidecar;
    if (passphrase.empty()) {
        sidecar.memoryKiB = kOpenMemoryKiB;
        sidecar.passes = kOpenPasses;
    }
    fill(sidecar.salt);
    fill(sidecar.nonce);
    return sidecar;
}

void requireChoosable(const std::string& passphrase)
{
    if (isReservedPassphrase(passphrase)) {
        throw ReservedPassphrase();
    }
}

SecretBytes create(const fs::path& file, const std::string& passphrase)
{
    requireChoosable(passphrase);
    Sidecar sidecar = freshSidecar(passphrase);
    SecretBytes key(kKeyBytes);
    fill(ByteBuffer(key.data(), key.size()));
    seal(SecretBytes(wrappingKey(passphrase, sidecar)).bytes(), sidecar, key.bytes());
    write(file, sidecar);
    return key;
}

SecretBytes open(const fs::path& file, const std::string& passphrase)
{
    const Sidecar sidecar = read(file);
    SecretBytes key;
    if (!unseal(SecretBytes(wrappingKey(passphrase, sidecar)).bytes(), sidecar, key)) {
        throw WrongPassphrase();
    }
    return key;
}

fs::path withSuffix(fs::path file, const char* const suffix)
{
    file += suffix;
    return file;
}

fs::path pendingDatabase(const fs::path& databaseFile)
{
    return withSuffix(databaseFile, kPendingSuffix);
}

fs::path pendingSidecar(const fs::path& databaseFile)
{
    return withSuffix(sidecarFor(databaseFile), kPendingSuffix);
}

fs::path journalOf(const fs::path& databaseFile)
{
    return withSuffix(databaseFile, kJournalSuffix);
}

fs::path directoryOf(const fs::path& file)
{
    return file.has_parent_path() ? file.parent_path() : fs::path(".");
}

// Renaming the new database is the commit: before it the new files are dropped, after it kept.
void settle(const fs::path& databaseFile)
{
    const fs::path database = pendingDatabase(databaseFile);
    const fs::path sidecar = pendingSidecar(databaseFile);
    if (fs::exists(database)) {
        fs::remove(database);
        fs::remove(journalOf(database));
        fs::remove(sidecar);
        syncDirectory(directoryOf(databaseFile));
        return;
    }
    if (fs::exists(sidecar)) {
        fs::rename(sidecar, sidecarFor(databaseFile));
        syncDirectory(directoryOf(databaseFile));
    }
}

}  // namespace

ReservedPassphrase::ReservedPassphrase()
    : std::invalid_argument("this passphrase is reserved for accounts without one")
{
}

WrongPassphrase::WrongPassphrase()
    : std::runtime_error("account key: wrong passphrase")
{
}

bool isReservedPassphrase(const std::string& passphrase)
{
    return passphrase == kOpenSecret;
}

fs::path sidecarFor(const fs::path& databaseFile)
{
    fs::path sidecar = databaseFile;
    sidecar.replace_extension(".key");
    return sidecar;
}

SecretBytes keyFor(const fs::path& databaseFile, const std::string& passphrase)
{
    const SecretBytes verifier = verifierOf(passphrase);
    const std::shared_ptr<std::mutex> forThisFile = pathLock(databaseFile);
    const std::lock_guard<std::mutex> making(*forThisFile);
    {
        const std::lock_guard<std::mutex> lock(g_cacheMutex);
        const auto found = g_cache.find(databaseFile);
        if (found != g_cache.end() && found->second.verifier.size() == verifier.size()
            && CRYPTO_memcmp(found->second.verifier.bytes().data(), verifier.bytes().data(), verifier.size())
                == 0) {
            return found->second.key;
        }
    }
    settle(databaseFile);
    const fs::path sidecar = sidecarFor(databaseFile);
    if (!fs::exists(sidecar) && fs::exists(databaseFile)) {
        throw std::runtime_error("account key: " + sidecarFor(databaseFile).string()
            + " is missing - the account cannot be opened without it");
    }
    SecretBytes key = fs::exists(sidecar) ? open(sidecar, passphrase) : create(sidecar, passphrase);
    const std::lock_guard<std::mutex> lock(g_cacheMutex);
    g_cache[databaseFile] = Cached{verifier, key};
    return key;
}

void rekey(const fs::path& databaseFile, const std::string& oldPassphrase,
    const std::string& newPassphrase)
{
    const std::shared_ptr<std::mutex> forThisFile = pathLock(databaseFile);
    const std::lock_guard<std::mutex> making(*forThisFile);
    requireChoosable(newPassphrase);
    settle(databaseFile);
    const SecretBytes oldKey = open(sidecarFor(databaseFile), oldPassphrase);
    SecretBytes newKey(kKeyBytes);
    fill(ByteBuffer(newKey.data(), newKey.size()));
    const fs::path database = pendingDatabase(databaseFile);
    reencryptKeyed(databaseFile, oldKey, database, newKey);
    Sidecar sidecar = freshSidecar(newPassphrase);
    seal(SecretBytes(wrappingKey(newPassphrase, sidecar)).bytes(), sidecar, newKey.bytes());
    write(pendingSidecar(databaseFile), sidecar);
    {
        const std::lock_guard<std::mutex> lock(g_cacheMutex);
        g_cache.erase(databaseFile);
    }
    fs::rename(database, databaseFile);
    syncDirectory(directoryOf(databaseFile));
    fs::rename(pendingSidecar(databaseFile), sidecarFor(databaseFile));
    syncDirectory(directoryOf(databaseFile));
    const std::lock_guard<std::mutex> lock(g_cacheMutex);
    g_cache[databaseFile] = Cached{verifierOf(newPassphrase), newKey};
}

void removeKeyFiles(const fs::path& databaseFile)
{
    fs::remove(sidecarFor(databaseFile));
    fs::remove(pendingSidecar(databaseFile));
    fs::remove(pendingDatabase(databaseFile));
    fs::remove(journalOf(pendingDatabase(databaseFile)));
}

Bytes sealBackup(const Bytes& plain, const std::string& passphrase)
{
    if (passphrase.empty()) {
        throw std::invalid_argument("a backup needs a password");
    }
    Bytes salt(kSaltBytes);
    fill(salt);
    Bytes nonce(kNonceBytes);
    fill(nonce);
    Bytes header(kBackupMagic, kBackupMagic + sizeof kBackupMagic);
    appendWord(header, kMemoryKiB);
    appendWord(header, kPasses);
    header.insert(header.end(), salt.begin(), salt.end());
    header.insert(header.end(), nonce.begin(), nonce.end());
    const SecretBytes key(
        argon2id(secretBytesOf(passphrase).bytes(), salt, {kMemoryKiB, kPasses, kLanes}, kKeyBytes));
    Bytes sealed = header;
    const Bytes body = aeadSeal(key.bytes(), nonce, plain, header);
    sealed.insert(sealed.end(), body.begin(), body.end());
    return sealed;
}

SecretBytes openBackup(const Bytes& sealed, const std::string& passphrase)
{
    if (sealed.size() < kBackupHeaderBytes + kTagBytes
        || !std::equal(kBackupMagic, kBackupMagic + sizeof kBackupMagic, sealed.begin())) {
        throw std::runtime_error("this is not a Bazarish backup");
    }
    const std::uint32_t memoryKiB = wordAt(sealed, sizeof kBackupMagic);
    const std::uint32_t passes = wordAt(sealed, sizeof kBackupMagic + sizeof memoryKiB);
    requireBearableCost(memoryKiB, passes, "this backup");
    const auto saltAt = sealed.begin() + static_cast<std::ptrdiff_t>(sizeof kBackupMagic
        + sizeof memoryKiB + sizeof passes);
    const auto nonceAt = saltAt + static_cast<std::ptrdiff_t>(kSaltBytes);
    const auto bodyAt = nonceAt + static_cast<std::ptrdiff_t>(kNonceBytes);
    const SecretBytes key(argon2id(secretBytesOf(passphrase).bytes(),
        Bytes(saltAt, nonceAt), {memoryKiB, passes, kLanes}, kKeyBytes));
    std::optional<SecretBytes> plain = aeadOpen(
        key.bytes(), Bytes(nonceAt, bodyAt), Bytes(bodyAt, sealed.end()), Bytes(sealed.begin(), bodyAt));
    if (!plain.has_value()) {
        throw std::runtime_error("the backup does not open: a wrong password, or a damaged file");
    }
    return std::move(*plain);
}

void forget(const fs::path& databaseFile)
{
    const std::lock_guard<std::mutex> lock(g_cacheMutex);
    g_cache.erase(databaseFile);
}

}  // namespace bazarish::client::accountkey
