// Bazarish project (c) 2026
#include "FileVault.hpp"

#include "TestUtil.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/Crypto.hpp>
#include <bazarish/SecretBytes.hpp>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

using namespace bazarish;
using namespace bazarish::client;
namespace fs = std::filesystem;

namespace {

constexpr std::size_t kSecretBytes = 32;
constexpr std::size_t kFileBytes = 256 * 1024 + 7;
constexpr std::size_t kHmacPeriod = 32;
// Random bytes match at about one place in 256; a stream repeating at a period matches at every place.
constexpr std::size_t kMatchesAllowedOneIn = 64;
constexpr std::size_t kWindowBytes = 32;
constexpr std::size_t kWindowStep = 4096;
constexpr std::uint64_t kUnalignedAt = 12345;
constexpr std::size_t kSliceBytes = 4099;
constexpr std::size_t kSlices = 7;
constexpr std::size_t kNameHexChars = 32;

Bytes readAll(const fs::path& file)
{
    std::ifstream in(file, std::ios::binary);
    return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

Bytes xorOf(const Bytes& a, const Bytes& b)
{
    Bytes out(std::min(a.size(), b.size()));
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i] = a[i] ^ b[i];
    }
    return out;
}

std::size_t matches(const Bytes& a, const Bytes& b)
{
    std::size_t same = 0;
    for (std::size_t i = 0; i < std::min(a.size(), b.size()); ++i) {
        same += a[i] == b[i] ? 1 : 0;
    }
    return same;
}

bool periodic(const Bytes& stream, const std::size_t period)
{
    const Bytes shifted(stream.begin() + static_cast<std::ptrdiff_t>(period), stream.end());
    return matches(stream, shifted) > shifted.size() / kMatchesAllowedOneIn;
}

bool holdsAnyWindowOf(const Bytes& haystack, const Bytes& needle)
{
    for (std::size_t at = 0; at + kWindowBytes <= needle.size(); at += kWindowStep) {
        const auto from = needle.begin() + static_cast<std::ptrdiff_t>(at);
        if (std::search(haystack.begin(), haystack.end(), from, from + kWindowBytes) != haystack.end()) {
            return true;
        }
    }
    return false;
}

}  // namespace

int main()
try {
    const testutil::ScratchDir scratch("file-vault");
    const fs::path account = scratch.path() / "account.db";
    const SecretBytes secret(randomBytes(kSecretBytes));
    const FileVault vault(fileVaultDirOf(account), secret);

    const Bytes public1 = randomBytes(kFileBytes);
    const Bytes public2 = randomBytes(kFileBytes);
    const fs::path file1 = vault.fileFor("e2e-1");
    const fs::path file2 = vault.fileFor("e2e-2");
    CHECK(vault.write(file1, 0, public1));
    CHECK(vault.write(file2, 0, public2));
    const Bytes disk1 = readAll(file1);
    const Bytes disk2 = readAll(file2);
    CHECK(disk1.size() == public1.size() && disk1 != public1);
    CHECK(!holdsAnyWindowOf(disk1, public1));
    std::printf("TestFileVault: the bytes on disk are not the public ciphertext\n");

    const Bytes stream1 = xorOf(disk1, public1);
    for (std::size_t period = 1; period <= 2 * kHmacPeriod; ++period) {
        CHECK(!periodic(stream1, period));
    }
    std::printf("TestFileVault: disk XOR ciphertext repeats at no period up to %zu\n", 2 * kHmacPeriod);

    CHECK(matches(xorOf(disk1, disk2), xorOf(public1, public2)) < kFileBytes / kMatchesAllowedOneIn);
    std::printf("TestFileVault: two files XOR to nothing their ciphertexts XOR to\n");

    Bytes back(kSliceBytes);
    CHECK(vault.read(file1, kUnalignedAt, back));
    CHECK(std::equal(back.begin(), back.end(), public1.begin() + static_cast<std::ptrdiff_t>(kUnalignedAt)));
    CHECK(!vault.read(file1, kFileBytes - 1, back));
    const fs::path scattered = vault.fileFor("e2e-3");
    for (std::size_t slice = kSlices; slice-- > 0;) {
        const std::size_t at = slice * kSliceBytes + slice;
        CHECK(vault.write(scattered, at, ByteView(public1).subspan(at, kSliceBytes + 1)));
    }
    Bytes whole(kSlices * kSliceBytes);
    CHECK(vault.read(scattered, 0, whole));
    CHECK(std::equal(whole.begin(), whole.end(), public1.begin()));
    std::printf("TestFileVault: unaligned writes in any order read back by offset\n");

    CHECK(file1.parent_path() == fileVaultDirOf(account));
    CHECK(file1.filename().string().size() == kNameHexChars);
    CHECK(file1.filename().string().find("e2e-1") == std::string::npos);
    const FileVault stranger(vault.dir(), SecretBytes(randomBytes(kSecretBytes)));
    CHECK(stranger.fileFor("e2e-1") != file1);
    CHECK(FileVault(vault.dir(), secret).fileFor("e2e-1") == file1);
    const Bytes unkeyed = sha256(Bytes{'e', '2', 'e', '-', '1'});
    CHECK(file1.filename().string() != toHex(Bytes(unkeyed.begin(), unkeyed.begin() + kNameHexChars / 2)));
    Bytes foreign(kSliceBytes);
    CHECK(stranger.read(file1, 0, foreign));
    CHECK(!std::equal(foreign.begin(), foreign.end(), public1.begin()));
    std::printf("TestFileVault: a name and its bytes take the account's secret\n");

    const fs::path note = fs::path(file1).concat(".at");
    const std::string saved = "/home/someone/Downloads/song.mp3";
    vault.putNote(note, viewOf(saved));
    const Bytes first = readAll(note);
    vault.putNote(note, viewOf(saved));
    const Bytes second = readAll(note);
    CHECK(first != second);
    const std::optional<Bytes> read = vault.note(note);
    CHECK(read.has_value() && std::string(read->begin(), read->end()) == saved);
    CHECK(std::search(first.begin(), first.end(), saved.begin(), saved.end()) == first.end());
    CHECK(!vault.note(fs::path(file2).concat(".at")).has_value());
    std::printf("TestFileVault: a note rewritten whole never repeats its stream\n");

    CHECK_THROWS(FileVault(vault.dir(), SecretBytes()));
    CHECK_THROWS(vault.write(scratch.path() / "elsewhere", 0, public1));
    std::printf("TestFileVault passed\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
