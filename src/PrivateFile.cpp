// Bazarish project (c) 2026
#include "bazarish/PrivateFile.hpp"
#include "bazarish/PathText.hpp"

#include "bazarish/Bytes.hpp"

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

#include <cerrno>
#include <cstring>
#include <fstream>
#include <iterator>
#include <mutex>
#include <stdexcept>
#include <system_error>

namespace bazarish {

namespace fs = std::filesystem;

namespace {

[[noreturn]] void failedToSync(const fs::path& path, const int error)
{
    throw std::runtime_error("cannot flush " + utf8OfPath(path) + " to disk: " + std::strerror(error));
}

#ifndef _WIN32
void flushOpened(const fs::path& path, const int flags)
{
    const int fd = ::open(path.c_str(), flags | O_CLOEXEC);
    if (fd < 0) {
        failedToSync(path, errno);
    }
    const int synced = ::fsync(fd);
    const int syncError = errno;
    const int closed = ::close(fd);
    if (synced != 0) {
        failedToSync(path, syncError);
    }
    if (closed != 0) {
        failedToSync(path, errno);
    }
}
#endif

constexpr std::size_t kTemporarySuffixBytes = 8;
constexpr fs::perms kOwnerOnly = fs::perms::owner_read | fs::perms::owner_write;
constexpr fs::perms kUsual = fs::perms::owner_read | fs::perms::owner_write
    | fs::perms::group_read | fs::perms::group_write | fs::perms::others_read
    | fs::perms::others_write;

// A name of its own per write: two writers of one path never share, or delete, a temporary.
fs::path writtenTemporary(const fs::path& path, const std::string_view bytes, const fs::perms perms)
{
    fs::path temporary = path;
    temporary += ".";
    temporary += toHex(randomBytes(kTemporarySuffixBytes));
    temporary += ".tmp";
    std::error_code ec;
#ifdef _WIN32
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("failed to open " + utf8OfPath(temporary));
    }
    if (!bytes.empty()) {
        out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    }
    out.close();
    if (!out) {
        throw std::runtime_error("failed to write " + utf8OfPath(temporary));
    }
    fs::permissions(temporary, perms, fs::perm_options::replace, ec);
    if (ec) {
        fs::remove(temporary, ec);
        throw std::runtime_error(
            "cannot set permissions on " + utf8OfPath(temporary) + ": " + ec.message());
    }
    syncFile(temporary);
#else
    const int fd = ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
        static_cast<mode_t>(perms));
    if (fd < 0) {
        throw std::runtime_error("failed to open " + utf8OfPath(temporary) + ": " + std::strerror(errno));
    }
    std::size_t written = 0;
    while (written < bytes.size()) {
        const ssize_t step = ::write(fd, bytes.data() + written, bytes.size() - written);
        if (step < 0 && errno == EINTR) {
            continue;
        }
        if (step <= 0) {
            const int error = errno;
            ::close(fd);
            fs::remove(temporary, ec);
            throw std::runtime_error("failed to write " + utf8OfPath(temporary) + ": " + std::strerror(error));
        }
        written += static_cast<std::size_t>(step);
    }
    const int synced = ::fsync(fd);
    const int syncError = errno;
    const int closed = ::close(fd);
    if (synced != 0 || closed != 0) {
        fs::remove(temporary, ec);
        failedToSync(temporary, synced != 0 ? syncError : errno);
    }
#endif
    return temporary;
}

// Windows refuses to replace a file while another thread is replacing it.
std::mutex replacing;

void putInPlace(const fs::path& temporary, const fs::path& path)
{
    std::error_code ec;
    {
        const std::lock_guard<std::mutex> lock(replacing);
        fs::rename(temporary, path, ec);
    }
    if (ec) {
        fs::remove(temporary, ec);
        throw std::runtime_error("cannot put " + utf8OfPath(path) + " in place: " + ec.message());
    }
    const fs::path parent = path.parent_path();
    syncDirectory(parent.empty() ? fs::path(".") : parent);
}

}  // namespace

void syncFile(const fs::path& path)
{
#ifdef _WIN32
    const int fd = ::_wopen(path.c_str(), _O_WRONLY | _O_BINARY);
    if (fd < 0) {
        failedToSync(path, errno);
    }
    const int synced = ::_commit(fd);
    const int syncError = errno;
    const int closed = ::_close(fd);
    if (synced != 0) {
        failedToSync(path, syncError);
    }
    if (closed != 0) {
        failedToSync(path, errno);
    }
#else
    flushOpened(path, O_RDONLY);
#endif
}

void syncDirectory(const fs::path& directory)
{
#ifdef _WIN32
    // Windows has no directory fsync; NTFS journals the rename itself.
    static_cast<void>(directory);
#else
    flushOpened(directory, O_RDONLY | O_DIRECTORY);
#endif
}

std::string readFileText(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::runtime_error("failed to open " + utf8OfPath(path) + ": " + std::strerror(errno));
    }
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

Bytes readFileBytes(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::runtime_error("failed to open " + utf8OfPath(path) + ": " + std::strerror(errno));
    }
    return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

void writeFileAtomic(const fs::path& path, const std::string_view bytes)
{
    writeFileAtomic(path, bytes, kUsual);
}

void writeFileAtomic(const fs::path& path, const Bytes& bytes)
{
    writeFileAtomic(path,
        std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
}

void writeFileAtomic(const fs::path& path, const std::string_view bytes, const fs::perms perms)
{
    putInPlace(writtenTemporary(path, bytes, perms), path);
}

void writePrivateFile(const fs::path& path, const std::string& text)
{
    writeFileAtomic(path, text, kOwnerOnly);
}

void writePrivateFile(const fs::path& path, const SecretBytes& bytes)
{
    const std::string_view text(reinterpret_cast<const char*>(bytes.bytes().data()), bytes.size());
    writeFileAtomic(path, text, kOwnerOnly);
}

}  // namespace bazarish
