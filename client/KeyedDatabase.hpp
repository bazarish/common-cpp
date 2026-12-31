// Bazarish project (c) 2026
#pragma once

#include <bazarish/Bytes.hpp>
#include <bazarish/SecretBytes.hpp>

#include <cstdint>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>

struct sqlite3;
struct sqlite3_stmt;

namespace bazarish::client {

struct SqliteClose {
    void operator()(sqlite3* db) const;
};
struct SqliteFinalize {
    void operator()(sqlite3_stmt* statement) const;
};
using SqliteHandle = std::unique_ptr<sqlite3, SqliteClose>;
using StatementHandle = std::unique_ptr<sqlite3_stmt, SqliteFinalize>;

class WriteLine;

// SQLite lets waiting writers in at random, so a steady one starves the rest: here they go in turn.
class WriteTurn {
public:
    explicit WriteTurn(sqlite3* db);
    explicit WriteTurn(sqlite3_stmt* statement);
    ~WriteTurn();
    WriteTurn(const WriteTurn&) = delete;
    WriteTurn& operator=(const WriteTurn&) = delete;

private:
    void wait(sqlite3* db);

    std::shared_ptr<WriteLine> line_;
};

// Null when the file cannot be opened or the key does not read it.
SqliteHandle openKeyed(const std::filesystem::path& file, const SecretBytes& key);

// Safe while other connections keep writing to the source.
void copyKeyedDatabase(
    const std::filesystem::path& from, const std::filesystem::path& to, const SecretBytes& key);

// Streams every row into a new file under the new key; nothing else may have the source open.
void reencryptKeyed(const std::filesystem::path& from, const SecretBytes& fromKey,
    const std::filesystem::path& to, const SecretBytes& toKey);

class StorageError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// Whatever goes wrong is thrown as a StorageError with the label in front.
class Database {
public:
    Database(SqliteHandle db, std::string label);

    const std::string& label() const { return label_; }
    void run(const std::string& sql) const;
    std::int64_t lastInsertId() const;
    int changes() const;
    void truncateLog() const;

private:
    friend class Statement;

    std::string label_;
    SqliteHandle db_;
};

class Statement {
public:
    Statement(const Database& database, const std::string& sql);

    void bind(int index, const std::string& text);
    void bind(int index, std::int64_t value);
    // The text must outlive the statement's next step: SQLite keeps no copy of it.
    void bindSecret(int index, const SecretBytes& text);
    void bind(int index, const Bytes& blob);
    bool step();
    std::string text(int index) const;
    std::int64_t number(int index) const;
    Bytes blob(int index) const;

private:
    std::string label_;
    StatementHandle statement_;
};

}  // namespace bazarish::client
