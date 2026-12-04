// Bazarish project (c) 2026
#include "AccountManager.hpp"
#include "bazarish/PathText.hpp"

#include "AccountDb.hpp"
#include "AccountKey.hpp"
#include "MediaStore.hpp"
#include "TorrentShelf.hpp"

#include <bazarish/Limits.hpp>
#include <bazarish/PrivateFile.hpp>

#include <memory>

#include <bazarish/Log.hpp>
#include <bazarish/JsonRead.hpp>

#include <nlohmann/json.hpp>

#ifdef _WIN32
#include <windows.h>
#endif

#include <cstdlib>
#include <stdexcept>

namespace bazarish::client {

namespace {

namespace fs = std::filesystem;

constexpr const char* kFileSuffix = ".db";
// Names list() never takes for an account.
constexpr const char* kImportPrefix = ".import-";
constexpr const char* kImportSuffix = ".part";
constexpr std::size_t kImportNameBytes = 8;

void movePair(const fs::path& from, const fs::path& to)
{
    fs::rename(from, to);
    fs::rename(accountkey::sidecarFor(from), accountkey::sidecarFor(to));
}

void removePair(const fs::path& file)
{
    accountkey::forget(file);
    fs::remove(file);
    accountkey::removeKeyFiles(file);
}

constexpr std::size_t kAccountIdBytes = 8;

std::string newAccountId()
{
    return toHex(randomBytes(kAccountIdBytes));
}

AccountInfo readInfo(const std::string& id, const fs::path& file, const std::string& passphrase = {})
{
    AccountInfo info;
    info.id = id;
    info.file = file;
    std::unique_ptr<AccountDb> db;
    try {
        db = std::make_unique<AccountDb>(file, passphrase);
    } catch (const accountkey::WrongPassphrase&) {
        info.encrypted = true;
        return info;
    } catch (const std::exception& error) {
        bazarish::log::info("account {} did not open: {}", id, error.what());
        info.encrypted = true;
        return info;
    }
    const nlohmann::json meta = parseJson(db->text("meta"));
    info.name = meta.value("name", std::string{});
    if (info.name.find_first_not_of(" \t\r\n") == std::string::npos) {
        info.name.clear();
    }
    info.fingerprint = meta.value("fingerprint", std::string{});
    info.encrypted = !passphrase.empty();
    const DeviceCertificate own = DeviceCertificate::verify(db->get("device-cert").value());
    info.primary = own.role == DeviceRole::ePrimary;
    const DeviceBook book = DeviceBook::fromJson(parseJson(db->text("own-devices")).at("book"));
    for (const DeviceCertificate& cert : book.activeDevices()) {
        info.otherPrimaries = info.otherPrimaries
            || (cert.device != own.device && cert.role == DeviceRole::ePrimary);
    }
    return info;
}

}  // namespace

fs::path AccountManager::globalRoot()
{
#ifdef _WIN32
    if (const wchar_t* const appData = ::_wgetenv(L"APPDATA");
        appData != nullptr && appData[0] != L'\0') {
        return fs::path(appData) / "Bazarish";
    }
    return fs::current_path() / "Bazarish";
#else
    const char* const home = std::getenv("HOME");
    const fs::path base = home != nullptr ? fs::path(home) : fs::current_path();
    return base / ".local" / "share" / "bazarish";
#endif
}

namespace {

fs::path executableDir()
{
#ifdef _WIN32
    std::wstring path(MAX_PATH, L'\0');
    const DWORD written = ::GetModuleFileNameW(nullptr, path.data(),
        static_cast<DWORD>(path.size()));
    if (written == 0 || written >= path.size()) {
        return fs::current_path();
    }
    path.resize(written);
    return fs::path(path).parent_path();
#else
    if (const char* const bundle = std::getenv("APPIMAGE");
        bundle != nullptr && bundle[0] != '\0') {
        return fs::path(bundle).parent_path();
    }
    std::error_code error;
    const fs::path self = fs::read_symlink("/proc/self/exe", error);
    return error ? fs::current_path() : self.parent_path();
#endif
}

}  // namespace

fs::path AccountManager::portableMarker()
{
    return executableDir() / ".bazarish.portable";
}

fs::path AccountManager::portableRoot()
{
    return executableDir() / "bazarish_data";
}

bool AccountManager::portable()
{
    std::error_code ignored;
    return fs::exists(portableMarker(), ignored);
}

fs::path AccountManager::dataRoot()
{
    return portable() ? portableRoot() : globalRoot();
}

fs::path AccountManager::defaultRoot()
{
    return dataRoot() / "accounts";
}

AccountManager::AccountManager(fs::path root)
    : root_(std::move(root))
{
    fs::create_directories(root_);
}

void AccountManager::discardInterruptedImports()
{
    for (const fs::directory_entry& entry : fs::directory_iterator(root_)) {
        if (utf8OfPath(entry.path().filename()).starts_with(kImportPrefix)) {
            fs::remove(entry.path());
        }
    }
}

fs::path AccountManager::fileFor(const std::string& id) const
{
    return root_ / (id + kFileSuffix);
}

bool AccountManager::exists(const std::string& id) const
{
    return fs::exists(fileFor(id));
}

std::vector<fs::path> AccountManager::files() const
{
    std::vector<fs::path> files;
    if (!fs::exists(root_)) {
        return files;
    }
    for (const fs::directory_entry& entry : fs::directory_iterator(root_)) {
        if (entry.is_regular_file() && entry.path().extension() == kFileSuffix) {
            files.push_back(entry.path());
        }
    }
    return files;
}

std::size_t AccountManager::count() const
{
    return files().size();
}

std::vector<AccountInfo> AccountManager::list() const
{
    std::vector<AccountInfo> accounts;
    for (const fs::path& file : files()) {
        const std::string id = utf8OfPath(file.stem());
        try {
            accounts.push_back(readInfo(id, file));
        } catch (const std::exception& error) {
            bazarish::log::warn("account {} is not listed: it does not read: {}", id, error.what());
        }
    }
    return accounts;
}

AccountInfo AccountManager::create(
    const std::string& name, const AccountKind kind, const std::string& passphrase)
{
    if (name.find_first_not_of(" \t\r\n") == std::string::npos) {
        throw std::runtime_error("an account needs a name");
    }
    if (name.size() > kMaxAccountNameBytes) {
        throw std::runtime_error("an account name may be at most "
            + std::to_string(kMaxAccountNameBytes) + " bytes");
    }
    std::string id = newAccountId();
    while (exists(id)) {
        id = newAccountId();
    }
    Session::create(fileFor(id), kind, passphrase, name);
    return readInfo(id, fileFor(id), passphrase);
}

std::unique_ptr<Session> AccountManager::open(const std::string& id, const std::string& passphrase) const
{
    return Session::open(fileFor(id), passphrase);
}

AccountInfo AccountManager::import(const std::string& name, const Bytes& bundle,
    const std::string& password, const std::string& atRestPassphrase)
{
    return importWith(name, atRestPassphrase, [&](const fs::path& into) {
        Session::importAccountBytes(bundle, into, password, atRestPassphrase);
    });
}

AccountInfo AccountManager::importBundle(
    const std::string& name, const Bytes& plain, const std::string& atRestPassphrase)
{
    return importWith(name, atRestPassphrase, [&](const fs::path& into) {
        Session::importAccountBundle(plain, into, atRestPassphrase);
    });
}

AccountInfo AccountManager::importWith(const std::string& name,
    const std::string& atRestPassphrase, const std::function<void(const fs::path&)>& write)
{
    const fs::path tmp
        = root_ / (kImportPrefix + toHex(randomBytes(kImportNameBytes)) + kImportSuffix);
    const std::lock_guard<std::mutex> lock(importMutex_);
    std::string id;
    try {
        write(tmp);
        const std::string restoredName = readInfo(std::string{}, tmp, atRestPassphrase).name;
        if ((name.empty() ? restoredName : name).find_first_not_of(" \t\r\n")
            == std::string::npos) {
            throw std::runtime_error("an account needs a name");
        }
        id = newAccountId();
        while (exists(id)) {
            id = newAccountId();
        }
    } catch (...) {
        removePair(tmp);
        throw;
    }
    movePair(tmp, fileFor(id));
    return readInfo(id, fileFor(id), atRestPassphrase);
}

AccountInfo AccountManager::import(const std::string& name, const fs::path& bundleFile,
    const std::string& password, const std::string& atRestPassphrase)
{
    const std::string sealed = readFileText(bundleFile);
    return import(name, Bytes(sealed.begin(), sealed.end()), password, atRestPassphrase);
}

void AccountManager::remove(const std::string& id)
{
    const fs::path file = fileFor(id);
    removePair(file);
    fs::remove_all(torrentStateDirOf(file));
    fs::remove_all(mediaDirOf(file));
}

}  // namespace bazarish::client
