// Bazarish project (c) 2026
#include "AccountDb.hpp"

#include "AccountKey.hpp"
#include "KeyedDatabase.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/JsonRead.hpp>
#include <bazarish/PathText.hpp>

#include <stdexcept>

namespace bazarish::client {

namespace {

namespace fs = std::filesystem;

SqliteHandle opened(const fs::path& file, const std::string& passphrase)
{
    if (file.has_parent_path()) {
        fs::create_directories(file.parent_path());
    }
    SqliteHandle db = openKeyed(file, accountkey::keyFor(file, passphrase));
    if (db == nullptr) {
        throw std::runtime_error("account database: " + utf8OfPath(file) + " is unreadable");
    }
    return db;
}

}  // namespace

AccountDb::AccountDb(const fs::path& file, const std::string& passphrase)
    : db_(opened(file, passphrase), "account database")
{
    db_.run("PRAGMA secure_delete = ON");
    db_.run("CREATE TABLE IF NOT EXISTS state (name TEXT PRIMARY KEY, value BLOB)");
    db_.run("CREATE TABLE IF NOT EXISTS letters (account TEXT, device TEXT, id TEXT, at INTEGER,"
            " PRIMARY KEY (account, device, id))");
}

std::optional<Bytes> AccountDb::get(const std::string& name) const
{
    Statement statement(db_, "SELECT value FROM state WHERE name = ?");
    statement.bind(1, name);
    if (!statement.step()) {
        return std::nullopt;
    }
    return statement.blob(0);
}

std::string AccountDb::text(const std::string& name) const
{
    const std::optional<Bytes> value = get(name);
    return value.has_value() ? std::string(value->begin(), value->end()) : std::string();
}

void AccountDb::put(const std::string& name, const Bytes& value)
{
    Statement statement(db_, "INSERT OR REPLACE INTO state (name, value) VALUES (?, ?)");
    statement.bind(1, name);
    statement.bind(2, value);
    static_cast<void>(statement.step());
}

void AccountDb::putText(const std::string& name, const std::string& value)
{
    put(name, Bytes(value.begin(), value.end()));
}

void AccountDb::erase(const std::string& name)
{
    Statement statement(db_, "DELETE FROM state WHERE name = ?");
    statement.bind(1, name);
    static_cast<void>(statement.step());
}

nlohmann::json AccountDb::document(const std::string& name) const
{
    const std::optional<Bytes> value = get(name);
    return value.has_value() ? parseJson(*value) : nlohmann::json::object();
}

void AccountDb::putDocument(const std::string& name, const nlohmann::json& value)
{
    putText(name, value.dump());
}

void AccountDb::dropOverwritten()
{
    db_.truncateLog();
}

bool AccountDb::has(const std::string& name) const
{
    return get(name).has_value();
}

std::vector<std::string> AccountDb::namesFrom(const std::string& prefix) const
{
    Statement statement(db_, "SELECT name FROM state WHERE substr(name, 1, ?) = ?");
    statement.bind(1, static_cast<std::int64_t>(prefix.size()));
    statement.bind(2, prefix);
    std::vector<std::string> names;
    while (statement.step()) {
        names.push_back(statement.text(0));
    }
    return names;
}

bool AccountDb::letterTaken(const LetterKey& letter) const
{
    Statement statement(db_, "SELECT 1 FROM letters WHERE account = ? AND device = ? AND id = ?");
    statement.bind(1, std::get<0>(letter));
    statement.bind(2, std::get<1>(letter));
    statement.bind(3, std::get<2>(letter));
    return statement.step();
}

void AccountDb::keepLetters(const std::set<LetterKey>& letters, const std::int64_t atMs)
{
    for (const LetterKey& letter : letters) {
        Statement statement(db_, "INSERT OR IGNORE INTO letters (account, device, id, at) VALUES (?, ?, ?, ?)");
        statement.bind(1, std::get<0>(letter));
        statement.bind(2, std::get<1>(letter));
        statement.bind(3, std::get<2>(letter));
        statement.bind(4, atMs);
        static_cast<void>(statement.step());
    }
}

void AccountDb::forgetLettersBefore(const std::int64_t atMs)
{
    Statement statement(db_, "DELETE FROM letters WHERE at < ?");
    statement.bind(1, atMs);
    static_cast<void>(statement.step());
}

}  // namespace bazarish::client
