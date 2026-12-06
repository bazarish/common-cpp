// Bazarish project (c) 2026
#pragma once

#include "FileTransfer.hpp"

#include <bazarish/PathText.hpp>

#include <chrono>
#include <filesystem>
#include <istream>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace testutil {

// Lends a folder on this device as a tree at kTreePrefix + its path, the way a phone lends a document tree.
class LocalTree : public bazarish::client::FileSource {
public:
    static constexpr std::string_view kTreePrefix = "tree:";

    static std::string at(const std::filesystem::path& folder)
    {
        return std::string(kTreePrefix) + bazarish::utf8OfPath(folder);
    }

    bool exists(const std::string& location) const override
    {
        return isTree(location) ? std::filesystem::is_directory(folderOf(location)) : local_->exists(location);
    }

    std::string name(const std::string& location) const override
    {
        return isTree(location) ? bazarish::utf8OfPath(folderOf(location).filename()) : local_->name(location);
    }

    std::unique_ptr<bazarish::client::FileInput> open(const std::string& location) const override
    {
        return local_->open(location);
    }

    std::unique_ptr<std::istream> stream(const std::string& location) const override
    {
        return local_->stream(location);
    }

    bool isTree(const std::string& location) const override
    {
        return location.starts_with(kTreePrefix);
    }

    std::optional<std::vector<bazarish::client::TreeFile>> treeFiles(const std::string& location, const std::size_t limit) const override
    {
        const std::filesystem::path folder = folderOf(location);
        if (!std::filesystem::is_directory(folder)) {
            return std::nullopt;
        }
        std::vector<bazarish::client::TreeFile> files;
        for (const auto& entry : std::filesystem::recursive_directory_iterator(folder)) {
            if (!entry.is_regular_file() || entry.file_size() == 0) {
                continue;
            }
            const auto written = std::chrono::file_clock::to_sys(entry.last_write_time()).time_since_epoch();
            files.push_back(bazarish::client::TreeFile{entry.path().lexically_relative(folder).generic_string(), entry.file_size(),
                std::chrono::duration_cast<std::chrono::milliseconds>(written).count(), bazarish::utf8OfPath(entry.path())});
            if (files.size() > limit) {
                break;
            }
        }
        return files;
    }

private:
    static std::filesystem::path folderOf(const std::string& location)
    {
        return bazarish::pathFromUtf8(location.substr(kTreePrefix.size()));
    }

    std::shared_ptr<const bazarish::client::FileSource> local_ = bazarish::client::localFiles();
};

}  // namespace testutil
