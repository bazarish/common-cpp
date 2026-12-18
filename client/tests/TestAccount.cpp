// Bazarish project (c) 2026
#include "AccountDb.hpp"
#include "AccountManager.hpp"
#include "MediaStore.hpp"
#include "Session.hpp"
#include "TorrentShelf.hpp"

#include <bazarish/Bytes.hpp>
#include "AccountKey.hpp"
#include <bazarish/KeyedSeal.hpp>
#include <bazarish/PathText.hpp>

#include "TestUtil.hpp"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <thread>

#include <nlohmann/json.hpp>

using namespace bazarish;
using namespace bazarish::client;

namespace {

constexpr std::uint64_t kKeptUsedBytes = 4096;
constexpr std::uint64_t kKeptQuotaBytes = 65536;
constexpr std::int64_t kKeptExpires = 1900000000;

}  // namespace

int main()
try {
    namespace fs = std::filesystem;
    const testutil::ScratchDir rootScratch("accounts");
    const fs::path& root = rootScratch.path();

    AccountManager manager(root);
    CHECK(manager.list().empty());

    const AccountInfo a = manager.create("Acetone", AccountKind::eUser, "secret");
    CHECK(a.id != "Acetone");
    CHECK(!a.id.empty());
    CHECK(a.name == "Acetone");
    CHECK(a.encrypted);
    CHECK(a.fingerprint.size() == kFingerprintTextLength);

    const AccountInfo b = manager.create("Work Alias", AccountKind::eUser);
    CHECK(b.id != a.id);
    CHECK(b.name == "Work Alias");
    CHECK(!b.encrypted);

    const AccountInfo twin = manager.create("Work Alias", AccountKind::eUser);
    CHECK(twin.id != b.id);
    CHECK(twin.name == "Work Alias");

    const AccountInfo cyrillic = manager.create("клирнет", AccountKind::eUser);
    CHECK(cyrillic.name == "клирнет");
    const AccountInfo slashed = manager.create("home/work: notes", AccountKind::eUser);
    CHECK(slashed.name == "home/work: notes");

    CHECK(manager.list().size() == 5);
    for (const AccountInfo& listed : manager.list()) {
        if (listed.id == a.id) {
            CHECK(listed.encrypted);
            CHECK(listed.fingerprint.empty());
            CHECK(listed.name.empty());
        }
        if (listed.id == b.id) {
            CHECK(!listed.encrypted);
            CHECK(!listed.fingerprint.empty());
            CHECK(listed.name == "Work Alias");
        }
    }
    for (const std::filesystem::directory_entry& entry :
        std::filesystem::directory_iterator(root)) {
        const std::string stem = entry.path().stem().string();
        CHECK(stem.find("Acetone") == std::string::npos);
        CHECK(stem.find("Work") == std::string::npos);
        CHECK(stem.find("клирнет") == std::string::npos);
    }

    CHECK_THROWS(manager.open(a.id));
    {
        const std::unique_ptr<Session> sa = manager.open(a.id, "secret");
        CHECK(sa->fingerprint() == a.fingerprint);
        CHECK(sa->displayName() == "Acetone");
        CHECK(!sa->isConnected());

        ServerEndpoint endpoint;
        endpoint.serverFingerprint = "dlkbeyqjykssca6o7qlbwgq4fr2hry7kw2ursn2sh3lt3acox6gq";
        endpoint.facades = {Facade{"127.0.0.1", 18000}};
        sa->connectServer(endpoint);
        CHECK(sa->isConnected());
        CHECK(sa->endpoint().facades.at(0).port == 18000);

        bool foundLocked = false;
        for (const AccountInfo& info : manager.list()) {
            if (info.id == a.id) {
                CHECK(info.encrypted);
                CHECK(info.fingerprint.empty());
                foundLocked = true;
            }
        }
        CHECK(foundLocked);

        CHECK(sa->acceptCalls());
        CHECK(sa->sendReceipts());
        sa->setSendReceipts(false);
        sa->setAcceptCalls(false);

        const std::unique_ptr<Session> reopened = manager.open(a.id, "secret");
        CHECK(reopened->isConnected());
        CHECK(reopened->endpoint().serverFingerprint == "dlkbeyqjykssca6o7qlbwgq4fr2hry7kw2ursn2sh3lt3acox6gq");
        CHECK(!reopened->sendReceipts());
        CHECK(!reopened->acceptCalls());

        {
            AccountDb db(a.file, "secret");
            nlohmann::json meta = nlohmann::json::parse(db.text("meta"));
            meta["endpoint"]["facades"] = {"http://abc.b32.i2p/s/9f3c"};
            db.putText("meta", meta.dump());
        }
        {
            const std::unique_ptr<Session> unusable = manager.open(a.id, "secret");
            CHECK(!unusable->isConnected());
            CHECK(unusable->endpoint().serverFingerprint == "dlkbeyqjykssca6o7qlbwgq4fr2hry7kw2ursn2sh3lt3acox6gq");
            CHECK(!unusable->sendReceipts());
            unusable->connectServer(endpoint);
            CHECK(unusable->isConnected());
        }
        CHECK(manager.open(a.id, "secret")->endpoint().facades.at(0).port == 18000);

        const auto onlyTheDatabase = [](const fs::path& file) {
            CHECK(fs::is_regular_file(file));
            CHECK(fs::is_regular_file(fs::path(file).replace_extension(".key")));
            for (const fs::directory_entry& entry : fs::directory_iterator(file.parent_path())) {
                const std::string extension = entry.path().extension().string();
                CHECK(extension == ".db" || extension == ".key" || extension == ".bundle");
            }
        };

        const testutil::ScratchDir exportScratch("export");
        const fs::path& scratch = exportScratch.path();
        const fs::path bundle = scratch / "acetone.bundle";
        const Bytes face = {'P', 'N', 'G', 0x01, 0x02, 0x03};
        sa->setAvatar(face, "image/png");
        sa->exportAccount(bundle, "bundle-pw");

        {
            Session::importAccount(bundle, scratch / "imported-enc.db", "bundle-pw", "atrest-pw");
            onlyTheDatabase(scratch / "imported-enc.db");
            const std::unique_ptr<Session> importedEnc = Session::open(scratch / "imported-enc.db", "atrest-pw");
            CHECK(importedEnc->fingerprint() == a.fingerprint);
            CHECK(importedEnc->avatarMime() == "image/png");
            CHECK(importedEnc->avatar() == face);
            CHECK_THROWS(Session::open(scratch / "imported-enc.db"));

            Session::importAccount(bundle, scratch / "imported-plain.db", "bundle-pw");
            onlyTheDatabase(scratch / "imported-plain.db");
            const std::unique_ptr<Session> importedPlain = Session::open(scratch / "imported-plain.db");
            CHECK(importedPlain->fingerprint() == a.fingerprint);

            const testutil::ScratchDir root2Scratch("accounts");
            const fs::path& root2 = root2Scratch.path();
            AccountManager manager2(root2);
            const AccountInfo imp1 = manager2.import("", bundle, "bundle-pw");
            CHECK(imp1.id != "Acetone");
            CHECK(imp1.name == "Acetone");
            CHECK(imp1.fingerprint == a.fingerprint);
            const AccountInfo imp2 = manager2.import("Other Name", bundle, "bundle-pw");
            CHECK(imp2.id != imp1.id);
            CHECK(imp2.name == "Acetone");
            CHECK(manager2.list().size() == 2);
            {
                AccountInfo racedA;
                AccountInfo racedB;
                std::thread first([&]() { racedA = manager2.import("", bundle, "bundle-pw"); });
                std::thread second([&]() { racedB = manager2.import("", bundle, "bundle-pw"); });
                first.join();
                second.join();
                CHECK(racedA.id != racedB.id);
                CHECK(manager2.open(racedA.id)->fingerprint() == a.fingerprint);
                CHECK(manager2.open(racedB.id)->fingerprint() == a.fingerprint);
            }
            CHECK(manager2.list().size() == 4);
            std::ofstream(root2 / ".import-cut.part") << "left by a stop mid-import";
            CHECK(manager2.list().size() == 4);
            const auto noImportLeft = [&root2]() {
                for (const fs::directory_entry& entry : fs::directory_iterator(root2)) {
                    CHECK(!entry.path().filename().string().starts_with(".import-"));
                }
            };
            manager2.discardInterruptedImports();
            noImportLeft();

            sa->ensureI2pDestination();
            const AddressKeys addressKeys = sa->addressKeys();
            const Bytes sealed = sa->exportAccountBytes("bundle-pw");
            CHECK(!sealed.empty());
            Session::importAccountBytes(sealed, scratch / "imported-mem.db", "bundle-pw",
                "atrest-pw");
            onlyTheDatabase(scratch / "imported-mem.db");
            const std::unique_ptr<Session> importedMem = Session::open(scratch / "imported-mem.db", "atrest-pw");
            CHECK(importedMem->fingerprint() == a.fingerprint);
            CHECK(importedMem->i2pAddress() == sa->i2pAddress());
            CHECK(importedMem->addressKeys().sealingPem == addressKeys.sealingPem);
            const auto cardKeyOf = [](const fs::path& file, const std::string& passphrase) {
                return nlohmann::json::parse(AccountDb(file, passphrase).text("meta")).at("cardKey").get<std::string>();
            };
            CHECK(linkKeyFromText(cardKeyOf(scratch / "imported-mem.db", "atrest-pw")).size() == kLinkKeyBytes);
            CHECK(cardKeyOf(scratch / "imported-mem.db", "atrest-pw") == cardKeyOf(a.file, "secret"));
            CHECK(importedMem->avatarMime() == "image/png");
            CHECK(importedMem->avatar() == face);

            const Bytes walletState = {'w', 'a', 'l', 'l', 'e', 't'};
            AccountDb(a.file, "secret").put("registry-wallet", walletState);
            Session::importAccountBytes(
                sa->exportAccountBytes("bundle-pw"), scratch / "imported-wallet.db", "bundle-pw", "atrest-pw");
            {
                const AccountDb carried(scratch / "imported-wallet.db", "atrest-pw");
                CHECK(carried.get("registry-wallet") == std::optional<Bytes>(walletState));
                CHECK(carried.has("registry-wallet-carried"));
            }
            Session::importAccountBytes(sa->exportAccountBytes("bundle-pw", DeviceRole::eSecondary),
                scratch / "imported-secondary.db", "bundle-pw", "atrest-pw");
            CHECK(!AccountDb(scratch / "imported-secondary.db", "atrest-pw").has("registry-wallet"));
            AccountDb(a.file, "secret").erase("registry-wallet");
            CHECK_THROWS(
                Session::importAccountBytes(sealed, scratch / "refused.db", "wrong-pw"));
            CHECK(!fs::exists(scratch / "refused.db"));

            const AccountInfo imp3 = manager2.import("", sealed, "bundle-pw");
            CHECK(imp3.name == "Acetone");
            CHECK(imp3.fingerprint == a.fingerprint);
            CHECK(manager2.list().size() == 5);
            noImportLeft();

            const std::string headerOnly = R"({"v":1})";
            const Bytes sealedHeaderOnly = accountkey::sealBackup(
                Bytes(headerOnly.begin(), headerOnly.end()), "bundle-pw");
            CHECK_THROWS(manager2.import("", sealedHeaderOnly, "bundle-pw"));
            CHECK(manager2.list().size() == 5);
            noImportLeft();

            const auto copyOfPlainAccount = [&scratch](const std::string& name) {
                const fs::path database = scratch / (name + ".db");
                fs::copy_file(scratch / "imported-plain.db", database);
                fs::copy_file(scratch / "imported-plain.key", fs::path(database).replace_extension(".key"));
                return database;
            };

            const fs::path padded = copyOfPlainAccount("padded");
            {
                std::ofstream out(
                    fs::path(padded).replace_extension(".key"), std::ios::binary | std::ios::app);
                out << 'x';
            }
            CHECK_THROWS(Session::open(padded));

            const fs::path costly = copyOfPlainAccount("costly");
            {
                constexpr std::streamoff kMemoryCostOffset = 4;
                std::fstream out(fs::path(costly).replace_extension(".key"),
                    std::ios::binary | std::ios::in | std::ios::out);
                out.seekp(kMemoryCostOffset);
                const char every[] = {'\xFF', '\xFF', '\xFF', '\xFF'};
                out.write(every, sizeof every);
            }
            bool costRefused = false;
            try {
                (void)Session::open(costly);
            } catch (const std::exception& error) {
                costRefused = std::string(error.what()).find("derivation cost") != std::string::npos;
            }
            CHECK(costRefused);
        }

        const fs::path bFile = manager.fileFor(b.id);
        fs::create_directories(fileVaultDirOf(bFile));
        std::ofstream(fileVaultDirOf(bFile) / "kept", std::ios::binary) << "media";
        manager.remove(b.id);
        CHECK(!manager.exists(b.id));
        CHECK(!fs::exists(fileVaultDirOf(bFile)));
        CHECK(manager.list().size() == 4);
    }

    {
        const fs::path named = root / pathFromUtf8("Профиль.db");
        {
            AccountDb db(named, "secret");
            db.putText("probe", "value");
        }
        CHECK(fs::exists(named));
        CHECK(AccountDb(named, "secret").text("probe") == "value");
    }

    {
        const fs::path file = root / "overview.db";
        const std::unique_ptr<Session> fresh = Session::create(file, AccountKind::eUser);
        CHECK(!fresh->keptOverview().has_value());
        fresh->keepMailboxUsage({kKeptUsedBytes, kKeptQuotaBytes});
        CHECK(fresh->keptOverview()->usage.usedBytes == kKeptUsedBytes);
        CHECK(fresh->keptOverview()->state.empty());
        AccountOverview overview;
        overview.version = "v1";
        overview.state = "active";
        overview.transientExpires = kKeptExpires;
        overview.usage = {kKeptUsedBytes, kKeptQuotaBytes};
        overview.devices = {{"phone", true, 0}, {"laptop", false, 2}};
        fresh->keepOverview(overview);
        fresh->keepMailboxUsage({kKeptQuotaBytes, kKeptQuotaBytes});
        overview.usage.usedBytes = kKeptQuotaBytes;
        CHECK(Session::open(file)->keptOverview() == overview);
    }

    {
        const fs::path kinds = root / "kinds";
        fs::create_directories(kinds);

        const std::unique_ptr<Session> user = Session::create(kinds / "user.db", AccountKind::eUser);
        CHECK(user->kind() == AccountKind::eUser);
        CHECK(user->presenceSeed().bytes().size() == kPresenceSeedBytes);
        const Bytes userSeed = user->presenceSeed().bytes();
        CHECK(Session::open(kinds / "user.db")->presenceSeed().bytes() == userSeed);
        const Bytes userBundle = user->exportAccountBytes("pw");
        CHECK(Session::bundleKind(userBundle, "pw") == AccountKind::eUser);
        Session::importAccountBytes(userBundle, kinds / "user-copy.db", "pw");
        const std::unique_ptr<Session> userCopy = Session::open(kinds / "user-copy.db");
        CHECK(userCopy->kind() == AccountKind::eUser);
        CHECK(userCopy->presenceSeed().bytes() == userSeed);

        const std::unique_ptr<Session> bot = Session::create(kinds / "bot.db", AccountKind::eBot);
        CHECK(bot->kind() == AccountKind::eBot);
        CHECK_THROWS(bot->presenceSeed());
        const Bytes botBundle = bot->exportAccountBytes("pw");
        CHECK(Session::bundleKind(botBundle, "pw") == AccountKind::eBot);
        Session::importAccountBytes(botBundle, kinds / "bot-copy.db", "pw");
        CHECK(Session::open(kinds / "bot-copy.db")->kind() == AccountKind::eBot);

        const auto dropKind = [](const fs::path& file) {
            AccountDb db(file, std::string{});
            nlohmann::json meta = nlohmann::json::parse(db.text("meta"));
            meta.erase("kind");
            db.putText("meta", meta.dump());
        };
        CHECK(Session::storedKind(kinds / "bot-copy.db", std::string{}) == AccountKind::eBot);
        dropKind(kinds / "user-copy.db");
        CHECK_THROWS(Session::open(kinds / "user-copy.db"));
        CHECK_THROWS(Session::storedKind(kinds / "user-copy.db", std::string{}));

        {
            AccountDb db(kinds / "user.db", std::string{});
            db.erase("presence-seed");
        }
        CHECK_THROWS(Session::open(kinds / "user.db"));
    }

#ifndef _WIN32
    if (const char* const home = std::getenv("HOME"); home != nullptr && home[0] != '\0') {
        CHECK(::setenv("XDG_DATA_HOME", "/tmp/bazarish-not-this-one", 1) == 0);
        CHECK(AccountManager::globalRoot()
            == fs::path(home) / ".local" / "share" / "bazarish");
    }
#endif

    std::fprintf(stderr, "TestAccount passed\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
