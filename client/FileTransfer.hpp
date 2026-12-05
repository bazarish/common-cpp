// Bazarish project (c) 2026
#pragma once

#include <bazarish/Bytes.hpp>

#include <cstdint>
#include <filesystem>
#include <istream>
#include <memory>
#include <string>

namespace bazarish::client {

class FileInput {
public:
    virtual ~FileInput() = default;
    // Fills up to the whole buffer and answers 0 only at the end.
    virtual std::size_t read(ByteBuffer buffer) = 0;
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
};

std::shared_ptr<const FileSource> localFiles();

// Leaves the stream at its start.
std::uint64_t streamLength(std::istream& in);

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
