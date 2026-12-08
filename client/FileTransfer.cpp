// Bazarish project (c) 2026
#include "FileTransfer.hpp"

#include <bazarish/Log.hpp>
#include <bazarish/PathText.hpp>

#include <fstream>
#include <stdexcept>

namespace bazarish::client {

namespace {

namespace fs = std::filesystem;

class LocalFileOutput : public FileOutput {
public:
    explicit LocalFileOutput(fs::path path)
        : path_(std::move(path))
        , out_(path_, std::ios::binary | std::ios::trunc)
    {
        if (!out_) {
            throw std::runtime_error("failed to open " + utf8OfPath(path_));
        }
    }

    void write(const ByteView data) override
    {
        out_.write(
            reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
        if (!out_) {
            throw std::runtime_error("failed to write " + utf8OfPath(path_));
        }
    }

    void finish() override
    {
        out_.close();
        if (!out_) {
            throw std::runtime_error("failed to close " + utf8OfPath(path_));
        }
    }

    void discard() noexcept override
    {
        out_.close();
        std::error_code ec;
        if (!fs::remove(path_, ec) && ec) {
            log::warn("a broken download stays at {}: {}", utf8OfPath(path_), ec.message());
        }
    }

private:
    fs::path path_;
    std::ofstream out_;
};

class LocalFileInput : public FileInput {
public:
    explicit LocalFileInput(fs::path path)
        : path_(std::move(path))
        , in_(path_, std::ios::binary)
    {
        if (!in_) {
            throw std::runtime_error("failed to open " + utf8OfPath(path_));
        }
    }

    std::size_t read(const ByteBuffer buffer) override
    {
        in_.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()));
        if (in_.bad()) {
            throw std::runtime_error("failed to read " + utf8OfPath(path_));
        }
        return static_cast<std::size_t>(in_.gcount());
    }

private:
    fs::path path_;
    std::ifstream in_;
};

class LocalFiles : public FileSource {
public:
    bool exists(const std::string& location) const override
    {
        return fs::exists(pathFromUtf8(location));
    }

    std::string name(const std::string& location) const override
    {
        return utf8OfPath(pathFromUtf8(location).filename());
    }

    std::unique_ptr<FileInput> open(const std::string& location) const override
    {
        return std::make_unique<LocalFileInput>(pathFromUtf8(location));
    }

    std::unique_ptr<std::istream> stream(const std::string& location) const override
    {
        auto in = std::make_unique<std::ifstream>(pathFromUtf8(location), std::ios::binary);
        if (!*in) {
            throw std::runtime_error("failed to open " + location);
        }
        return in;
    }
};

struct HeldCopy {
    explicit HeldCopy(fs::path at)
        : path(std::move(at))
    {
    }
    ~HeldCopy()
    {
        stream.reset();
        std::error_code failed;
        fs::remove(path, failed);
        if (!failed) {
            fs::remove(path.parent_path(), failed);
        }
        if (failed) {
            bazarish::log::warn("a converted copy was not removed: {}", failed.message());
        }
    }
    HeldCopy(const HeldCopy&) = delete;
    HeldCopy& operator=(const HeldCopy&) = delete;

    fs::path path;
    std::unique_ptr<std::istream> stream;
};

}  // namespace

bool FileSource::isTree(const std::string&) const
{
    return false;
}

std::optional<std::vector<TreeFile>> FileSource::treeFiles(const std::string&, std::size_t) const
{
    throw std::logic_error("only a platform that lends folders as trees lists them");
}

std::uint64_t streamLength(std::istream& in)
{
    in.seekg(0, std::ios::end);
    const std::streamoff length = in.tellg();
    in.seekg(0);
    if (!in || length < 0) {
        throw std::runtime_error("the file's length cannot be read");
    }
    return static_cast<std::uint64_t>(length);
}

std::shared_ptr<const FileSource> localFiles()
{
    return std::make_shared<const LocalFiles>();
}

std::unique_ptr<FileOutput> openLocalOutput(const fs::path& dest)
{
    return std::make_unique<LocalFileOutput>(dest);
}

std::shared_ptr<std::istream> readThenRemove(std::unique_ptr<std::istream> stream, const std::filesystem::path& copy)
{
    auto held = std::make_shared<HeldCopy>(copy);
    held->stream = std::move(stream);
    return std::shared_ptr<std::istream>(held, held->stream.get());
}

}  // namespace bazarish::client
