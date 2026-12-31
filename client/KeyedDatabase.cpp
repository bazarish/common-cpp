// Bazarish project (c) 2026
#include "KeyedDatabase.hpp"

#include <bazarish/PathText.hpp>

#include <openssl/crypto.h>
#include <sqlcipher/sqlite3.h>

#include <condition_variable>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace bazarish::client {

class WriteLine {
public:
    // False when the connection is at the head already.
    bool enter(const sqlite3* const db)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        if (writing_ == db) {
            return false;
        }
        const std::uint64_t place = last_++;
        moved_.wait(lock, [this, place] { return first_ == place; });
        writing_ = db;
        return true;
    }

    void leave()
    {
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            writing_ = nullptr;
            ++first_;
        }
        moved_.notify_all();
    }

private:
    std::mutex mutex_;
    std::condition_variable moved_;
    std::uint64_t first_ = 0;
    std::uint64_t last_ = 0;
    const sqlite3* writing_ = nullptr;
};

namespace {

constexpr int kBusyTimeoutMs = 5000;
// sqlite3_backup_step's page count that means every page at once.
constexpr int kAllPages = -1;
// sqlite3_prepare_v2 reads the statement up to its terminating zero.
constexpr int kWholeStatement = -1;
constexpr const char* kSoleJournalMode = "delete";
constexpr const char* kJournalSuffix = "-journal";
constexpr std::int64_t kNoPages = 0;

struct BackupFinish {
    void operator()(sqlite3_backup* const backup) const
    {
        static_cast<void>(sqlite3_backup_finish(backup));
    }
};

std::optional<std::int64_t> pageCount(sqlite3* const db)
{
    sqlite3_stmt* prepared = nullptr;
    const int status
        = sqlite3_prepare_v2(db, "PRAGMA page_count", kWholeStatement, &prepared, nullptr);
    const StatementHandle statement(prepared);
    if (status != SQLITE_OK || sqlite3_step(statement.get()) != SQLITE_ROW) {
        return std::nullopt;
    }
    return sqlite3_column_int64(statement.get(), 0);
}

std::shared_ptr<WriteLine> lineOf(sqlite3* const db)
{
    static std::mutex mutex;
    static std::map<std::string, std::weak_ptr<WriteLine>> lines;
    const std::lock_guard<std::mutex> lock(mutex);
    std::weak_ptr<WriteLine>& known = lines[sqlite3_db_filename(db, "main")];
    std::shared_ptr<WriteLine> line = known.lock();
    if (line == nullptr) {
        line = std::make_shared<WriteLine>();
        known = line;
    }
    return line;
}

}  // namespace

WriteTurn::WriteTurn(sqlite3* const db)
{
    wait(db);
}

WriteTurn::WriteTurn(sqlite3_stmt* const statement)
{
    if (sqlite3_stmt_readonly(statement) == 0) {
        wait(sqlite3_db_handle(statement));
    }
}

WriteTurn::~WriteTurn()
{
    if (line_ != nullptr) {
        line_->leave();
    }
}

void WriteTurn::wait(sqlite3* const db)
{
    // An open transaction holds the file itself: waiting here for whoever waits for it would lock both.
    if (sqlite3_get_autocommit(db) == 0) {
        return;
    }
    std::shared_ptr<WriteLine> line = lineOf(db);
    if (line->enter(db)) {
        line_ = std::move(line);
    }
}

void SqliteClose::operator()(sqlite3* const db) const
{
    static_cast<void>(sqlite3_close(db));
}

void SqliteFinalize::operator()(sqlite3_stmt* const statement) const
{
    static_cast<void>(sqlite3_finalize(statement));
}

SqliteHandle openKeyed(const std::filesystem::path& file, const SecretBytes& key)
{
    sqlite3* opened = nullptr;
    // SQLite takes a UTF-8 file name, and hands back a handle to close even when it fails.
    const int status = sqlite3_open(utf8OfPath(file).c_str(), &opened);
    SqliteHandle db(opened);
    if (status != SQLITE_OK) {
        return nullptr;
    }
    static_cast<void>(
        sqlite3_exec(db.get(), "PRAGMA cipher_log_level = NONE", nullptr, nullptr, nullptr));
    const std::string_view head = "PRAGMA key = \"x'";
    SecretBytes pragma(Bytes(head.begin(), head.end()));
    pragma.append(secretHexLine(key, std::string("'\"") + '\0').bytes());
    const int keyed
        = sqlite3_exec(db.get(), reinterpret_cast<const char*>(pragma.bytes().data()), nullptr, nullptr, nullptr);
    if (keyed != SQLITE_OK) {
        return nullptr;
    }
    if (sqlite3_busy_timeout(db.get(), kBusyTimeoutMs) != SQLITE_OK) {
        return nullptr;
    }
    if (sqlite3_exec(db.get(), "SELECT count(*) FROM sqlite_master", nullptr, nullptr, nullptr)
        != SQLITE_OK) {
        return nullptr;
    }
    // SQLite takes the vacuum mode only while the file has no page yet.
    const std::optional<std::int64_t> pages = pageCount(db.get());
    if (!pages.has_value()) {
        return nullptr;
    }
    if (*pages == kNoPages
        && sqlite3_exec(db.get(), "PRAGMA auto_vacuum = INCREMENTAL", nullptr, nullptr, nullptr)
            != SQLITE_OK) {
        return nullptr;
    }
    return db;
}

void copyKeyedDatabase(const std::filesystem::path& from, const std::filesystem::path& to,
    const SecretBytes& key)
{
    const SqliteHandle source = openKeyed(from, key);
    if (source == nullptr) {
        throw std::runtime_error("database copy: " + utf8OfPath(from) + " does not open");
    }
    std::error_code absent;
    std::filesystem::remove(to, absent);
    const SqliteHandle target = openKeyed(to, key);
    if (target == nullptr) {
        throw std::runtime_error("database copy: " + utf8OfPath(to) + " does not open");
    }
    std::unique_ptr<sqlite3_backup, BackupFinish> backup(
        sqlite3_backup_init(target.get(), "main", source.get(), "main"));
    if (backup == nullptr) {
        throw std::runtime_error(std::string("database copy: ") + sqlite3_errmsg(target.get()));
    }
    const int stepped = sqlite3_backup_step(backup.get(), kAllPages);
    const int finished = sqlite3_backup_finish(backup.release());
    if (stepped != SQLITE_DONE || finished != SQLITE_OK) {
        throw std::runtime_error(std::string("database copy: ") + sqlite3_errmsg(target.get()));
    }
}

void reencryptKeyed(
    const std::filesystem::path& from, const SecretBytes& fromKey,
    const std::filesystem::path& to, const SecretBytes& toKey)
{
    const Database source(openKeyed(from, fromKey), "re-encryption of " + utf8OfPath(from));
    {
        // SQLite leaves the log mode alone while another connection holds the file.
        Statement journal(source, "PRAGMA journal_mode = DELETE");
        if (!journal.step() || journal.text(0) != kSoleJournalMode) {
            throw std::runtime_error(
                "re-encryption: " + utf8OfPath(from) + " is still open elsewhere");
        }
    }
    std::filesystem::path journal = to;
    journal += kJournalSuffix;
    std::filesystem::remove(to);
    std::filesystem::remove(journal);
    {
        Statement attach(source, "ATTACH DATABASE ? AS rekeyed KEY ?");
        attach.bind(1, utf8OfPath(to));
        const std::string_view head = "x'";
        SecretBytes keySpec(Bytes(head.begin(), head.end()));
        keySpec.append(secretHexLine(toKey, "'").bytes());
        attach.bindSecret(2, keySpec);
        static_cast<void>(attach.step());
    }
    source.run("PRAGMA rekeyed.auto_vacuum = INCREMENTAL");
    source.run("SELECT sqlcipher_export('rekeyed')");
    source.run("DETACH DATABASE rekeyed");
}

Database::Database(SqliteHandle db, std::string label)
    : label_(std::move(label))
    , db_(std::move(db))
{
    if (db_ == nullptr) {
        throw std::invalid_argument(label_ + ": no database to work on");
    }
}

void Database::run(const std::string& sql) const
{
    const WriteTurn turn(db_.get());
    char* message = nullptr;
    const int status = sqlite3_exec(db_.get(), sql.c_str(), nullptr, nullptr, &message);
    const std::unique_ptr<char, decltype(&sqlite3_free)> held(message, &sqlite3_free);
    if (status != SQLITE_OK) {
        throw StorageError(label_ + ": " + (held == nullptr ? "unknown" : held.get()));
    }
}

std::int64_t Database::lastInsertId() const
{
    return sqlite3_last_insert_rowid(db_.get());
}

void Database::truncateLog() const
{
    const WriteTurn turn(db_.get());
    if (sqlite3_wal_checkpoint_v2(db_.get(), nullptr, SQLITE_CHECKPOINT_TRUNCATE, nullptr, nullptr)
        != SQLITE_OK) {
        throw StorageError(label_ + ": the write-ahead log was not emptied: "
            + sqlite3_errmsg(db_.get()));
    }
}

int Database::changes() const
{
    return sqlite3_changes(db_.get());
}

Statement::Statement(const Database& database, const std::string& sql)
    : label_(database.label())
{
    sqlite3_stmt* prepared = nullptr;
    const int status
        = sqlite3_prepare_v2(database.db_.get(), sql.c_str(), kWholeStatement, &prepared, nullptr);
    statement_.reset(prepared);
    if (status != SQLITE_OK) {
        throw StorageError(
            label_ + ": cannot prepare a statement: " + sqlite3_errmsg(database.db_.get()));
    }
}

void Statement::bind(const int index, const std::string& text)
{
    if (sqlite3_bind_text(statement_.get(), index, text.data(), static_cast<int>(text.size()),
            SQLITE_TRANSIENT)
        != SQLITE_OK) {
        throw StorageError(label_ + ": cannot bind a value");
    }
}

void Statement::bindSecret(const int index, const SecretBytes& text)
{
    if (sqlite3_bind_text(statement_.get(), index, reinterpret_cast<const char*>(text.bytes().data()),
            static_cast<int>(text.size()), SQLITE_STATIC)
        != SQLITE_OK) {
        throw StorageError(label_ + ": cannot bind a value");
    }
}

void Statement::bind(const int index, const std::int64_t value)
{
    if (sqlite3_bind_int64(statement_.get(), index, value) != SQLITE_OK) {
        throw StorageError(label_ + ": cannot bind a value");
    }
}

void Statement::bind(const int index, const Bytes& blob)
{
    // A null pointer would bind NULL; an empty value is an empty blob.
    const int status = blob.empty()
        ? sqlite3_bind_zeroblob(statement_.get(), index, 0)
        : sqlite3_bind_blob64(statement_.get(), index, blob.data(), blob.size(), SQLITE_TRANSIENT);
    if (status != SQLITE_OK) {
        throw StorageError(label_ + ": cannot bind a value");
    }
}

bool Statement::step()
{
    const WriteTurn turn(statement_.get());
    const int outcome = sqlite3_step(statement_.get());
    if (outcome == SQLITE_ROW) {
        return true;
    }
    if (outcome != SQLITE_DONE) {
        throw StorageError(label_ + ": " + sqlite3_errmsg(sqlite3_db_handle(statement_.get())));
    }
    return false;
}

std::string Statement::text(const int index) const
{
    const unsigned char* const value = sqlite3_column_text(statement_.get(), index);
    return value == nullptr ? std::string() : reinterpret_cast<const char*>(value);
}

std::int64_t Statement::number(const int index) const
{
    return sqlite3_column_int64(statement_.get(), index);
}

Bytes Statement::blob(const int index) const
{
    const auto* const data
        = static_cast<const unsigned char*>(sqlite3_column_blob(statement_.get(), index));
    const int size = sqlite3_column_bytes(statement_.get(), index);
    return data == nullptr ? Bytes() : Bytes(data, data + size);
}

}  // namespace bazarish::client
