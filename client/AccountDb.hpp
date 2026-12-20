// Bazarish project (c) 2026
#pragma once

#include "KeyedDatabase.hpp"

#include <bazarish/Bytes.hpp>

#include <nlohmann/json.hpp>

#include <cstdint>
#include <filesystem>
#include <optional>
#include <set>
#include <string>
#include <tuple>

namespace bazarish::client {

// A signed letter as its author named it: account, device, id.
using LetterKey = std::tuple<std::string, std::string, std::string>;

class AccountDb {
public:
    AccountDb(const std::filesystem::path& file, const std::string& passphrase);

    std::optional<Bytes> get(const std::string& name) const;
    std::string text(const std::string& name) const;
    void put(const std::string& name, const Bytes& value);
    void putText(const std::string& name, const std::string& value);
    // An empty object while nothing is kept under the name.
    nlohmann::json document(const std::string& name) const;
    void putDocument(const std::string& name, const nlohmann::json& value);
    void erase(const std::string& name);
    bool has(const std::string& name) const;
    // Old versions of overwritten rows wait in the write-ahead log until it is emptied.
    void dropOverwritten();

    bool letterTaken(const LetterKey& letter) const;
    void keepLetters(const std::set<LetterKey>& letters, std::int64_t atMs);
    void forgetLettersBefore(std::int64_t atMs);

private:
    Database db_;
};

}  // namespace bazarish::client
