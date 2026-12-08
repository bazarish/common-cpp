// Bazarish project (c) 2026
#pragma once

#include <bazarish/Bytes.hpp>

#include <cstdint>
#include <filesystem>
#include <istream>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace bazarish::client {

class FileInput {
public:
    virtual ~FileInput() = default;
    // Fills up to the whole buffer and answers 0 only at the end.
    virtual std::size_t read(ByteBuffer buffer) = 0;
};

struct TreeFile {
    // Under the tree, '/'-separated UTF-8.
    std::string path;
    std::uint64_t size = 0;
    std::int64_t modifiedMs = 0;
    std::string location;
};

// A location is a path on this device, or one only the platform opens (an Android document).
class FileSource {
public:
    virtual ~FileSource() = default;
    virtual bool exists(const std::string& location) const = 0;
    virtual std::string name(const std::string& location) const = 0;
    virtual std::unique_ptr<FileInput> open(const std::string& location) const = 0;
    // Binary and seekable, for a file read in more than one pass.
    virtual std::unique_ptr<std::istream> stream(const std::string& location) const = 0;
    // A folder the platform lends at a location that is no path (an Android document tree).
    virtual bool isTree(const std::string& location) const;
    // Its non-empty files, at most limit + 1 of them; nothing once the tree no longer answers.
    virtual std::optional<std::vector<TreeFile>> treeFiles(const std::string& location, std::size_t limit) const;
};

std::shared_ptr<const FileSource> localFiles();

// Leaves the stream at its start.
std::uint64_t streamLength(std::istream& in);

// The copy sits alone in a directory of its own; both go once the stream closes.
std::shared_ptr<std::istream> readThenRemove(std::unique_ptr<std::istream> stream, const std::filesystem::path& copy);

class FileOutput {
public:
    virtual ~FileOutput() = default;
    virtual void write(ByteView data) = 0;
    virtual void finish() = 0;
    // Takes away what was written, open or finished: it must not be left as the file.
    virtual void discard() noexcept = 0;
};

std::unique_ptr<FileOutput> openLocalOutput(const std::filesystem::path& dest);

}  // namespace bazarish::client
