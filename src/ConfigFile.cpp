// Bazarish project (c) 2026
#include "bazarish/ConfigFile.hpp"
#include "bazarish/JsonRead.hpp"

#include "bazarish/PrivateFile.hpp"

#include <cctype>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace bazarish {

namespace {

namespace fs = std::filesystem;

constexpr std::size_t kIndentWidth = 2;

std::size_t skipGaps(const std::string& text, std::size_t at)
{
    while (at < text.size()) {
        if (std::isspace(static_cast<unsigned char>(text[at])) != 0) {
            ++at;
        } else if (text.compare(at, 2, "//") == 0) {
            at = text.find('\n', at);
            if (at == std::string::npos) {
                return text.size();
            }
        } else if (text.compare(at, 2, "/*") == 0) {
            const std::size_t end = text.find("*/", at + 2);
            if (end == std::string::npos) {
                return text.size();
            }
            at = end + 2;
        } else {
            return at;
        }
    }
    return at;
}

std::size_t endOfString(const std::string& text, std::size_t at)
{
    for (++at; at < text.size(); ++at) {
        if (text[at] == '\\') {
            ++at;
            continue;
        }
        if (text[at] == '"') {
            return at + 1;
        }
    }
    throw std::runtime_error("config ends inside a string");
}

std::size_t endOfValue(const std::string& text, std::size_t at)
{
    at = skipGaps(text, at);
    if (at >= text.size()) {
        throw std::runtime_error("config ends where a value was expected");
    }
    if (text[at] == '"') {
        return endOfString(text, at);
    }
    if (text[at] == '{' || text[at] == '[') {
        const char open = text[at];
        const char close = open == '{' ? '}' : ']';
        int depth = 0;
        for (; at < text.size(); ++at) {
            if (text[at] == '"') {
                at = endOfString(text, at) - 1;
                continue;
            }
            if (text.compare(at, 2, "//") == 0 || text.compare(at, 2, "/*") == 0) {
                at = skipGaps(text, at) - 1;
                continue;
            }
            if (text[at] == open) {
                ++depth;
            } else if (text[at] == close) {
                --depth;
                if (depth == 0) {
                    return at + 1;
                }
            }
        }
        throw std::runtime_error("config ends inside a value");
    }
    while (at < text.size() && text[at] != ',' && text[at] != '}' && text[at] != ']'
        && std::isspace(static_cast<unsigned char>(text[at])) == 0) {
        ++at;
    }
    return at;
}

struct Span {
    std::size_t from = 0;
    std::size_t to = 0;
};

std::optional<Span> valueOfKey(
    const std::string& text, const std::size_t object, const std::string& key)
{
    std::size_t at = skipGaps(text, object + 1);
    while (at < text.size() && text[at] != '}') {
        if (text[at] != '"') {
            throw std::runtime_error("config has something other than a key in an object");
        }
        const std::size_t nameEnd = endOfString(text, at);
        const std::string name = parseJson(text.substr(at, nameEnd - at))
                                     .get<std::string>();
        std::size_t colon = skipGaps(text, nameEnd);
        if (colon >= text.size() || text[colon] != ':') {
            throw std::runtime_error("config has a key without a value");
        }
        const std::size_t valueStart = skipGaps(text, colon + 1);
        const std::size_t valueEnd = endOfValue(text, valueStart);
        if (name == key) {
            return Span{valueStart, valueEnd};
        }
        at = skipGaps(text, valueEnd);
        if (at < text.size() && text[at] == ',') {
            at = skipGaps(text, at + 1);
        }
    }
    return std::nullopt;
}

std::string indentOf(const std::string& text, const std::size_t object)
{
    const std::size_t first = skipGaps(text, object + 1);
    if (first >= text.size() || text[first] == '}') {
        const std::size_t lineStart = text.rfind('\n', object);
        std::string parent;
        for (std::size_t at = lineStart == std::string::npos ? 0 : lineStart + 1;
            at < text.size() && (text[at] == ' ' || text[at] == '\t'); ++at) {
            parent.push_back(text[at]);
        }
        return parent + std::string(kIndentWidth, ' ');
    }
    const std::size_t lineStart = text.rfind('\n', first);
    if (lineStart == std::string::npos) {
        return std::string(kIndentWidth, ' ');
    }
    std::string indent;
    for (std::size_t at = lineStart + 1; at < first && (text[at] == ' ' || text[at] == '\t');
        ++at) {
        indent.push_back(text[at]);
    }
    return indent;
}

std::string withNewKey(const std::string& text, const std::size_t object, const std::string& key,
    const nlohmann::json& value)
{
    const std::string indent = indentOf(text, object);
    const std::size_t first = skipGaps(text, object + 1);
    const bool empty = first >= text.size() || text[first] == '}';
    std::string entry = "\n" + indent + nlohmann::json(key).dump() + ": " + value.dump();
    if (!empty) {
        entry += ",";
    }
    return text.substr(0, object + 1) + entry + text.substr(object + 1);
}

std::size_t rootObject(const std::string& text)
{
    const std::size_t at = skipGaps(text, 0);
    if (at >= text.size() || text[at] != '{') {
        throw std::runtime_error("config is not a JSON object");
    }
    return at;
}

constexpr std::size_t kMaxHostChars = 253;
constexpr std::size_t kMaxLabelChars = 63;
constexpr std::string_view kLabelChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-";
constexpr std::string_view kIpv6Chars = "0123456789abcdefABCDEF:.";

bool isDnsName(const std::string_view host)
{
    std::size_t from = 0;
    for (;;) {
        const std::size_t dot = host.find('.', from);
        const std::string_view label = host.substr(from, dot == std::string_view::npos ? std::string_view::npos : dot - from);
        if (label.empty() || label.size() > kMaxLabelChars || label.front() == '-' || label.back() == '-'
            || label.find_first_not_of(kLabelChars) != std::string_view::npos) {
            return false;
        }
        if (dot == std::string_view::npos) {
            return true;
        }
        from = dot + 1;
    }
}

bool isHost(const std::string& host)
{
    if (host.empty() || host.size() > kMaxHostChars) {
        return false;
    }
    if (host.find(':') != std::string::npos) {
        return host.find_first_not_of(kIpv6Chars) == std::string::npos;
    }
    return isDnsName(host);
}

}  // namespace

std::string configWithValue(
    const std::string& text, const std::vector<std::string>& keys, const nlohmann::json& value)
{
    if (keys.empty()) {
        throw std::runtime_error("no setting named");
    }
    std::string patched = text;
    std::size_t object = rootObject(patched);
    for (std::size_t level = 0; level + 1 < keys.size(); ++level) {
        std::optional<Span> span = valueOfKey(patched, object, keys[level]);
        if (!span.has_value()) {
            patched = withNewKey(patched, object, keys[level], nlohmann::json::object());
            object = rootObject(patched);
            for (std::size_t again = 0; again <= level; ++again) {
                const std::optional<Span> found = valueOfKey(patched, object, keys[again]);
                if (!found.has_value()) {
                    throw std::runtime_error("config lost a key that was just written");
                }
                object = found->from;
            }
            continue;
        }
        if (patched[span->from] != '{') {
            throw std::runtime_error("config setting " + keys[level] + " is not an object");
        }
        object = span->from;
    }

    const std::optional<Span> span = valueOfKey(patched, object, keys.back());
    if (!span.has_value()) {
        return withNewKey(patched, object, keys.back(), value);
    }
    return patched.substr(0, span->from) + value.dump() + patched.substr(span->to);
}

ConfigView::ConfigView(nlohmann::json document)
    : document_(std::move(document))
{
    if (!document_.is_object()) {
        throw std::runtime_error("config is not a JSON object");
    }
}

const nlohmann::json* ConfigView::find(const std::string& path) const
{
    const nlohmann::json* at = &document_;
    std::size_t from = 0;
    while (from <= path.size()) {
        const std::size_t dot = path.find('.', from);
        const std::string key
            = path.substr(from, dot == std::string::npos ? std::string::npos : dot - from);
        if (!at->is_object() || !at->contains(key)) {
            return nullptr;
        }
        at = &at->at(key);
        if (dot == std::string::npos) {
            return at;
        }
        from = dot + 1;
    }
    return nullptr;
}

bool ConfigView::has(const std::string& path) const
{
    return find(path) != nullptr;
}

std::string ConfigView::text(const std::string& path, const std::string& fallback) const
{
    const nlohmann::json* const value = find(path);
    if (value == nullptr) {
        return fallback;
    }
    if (!value->is_string()) {
        throw std::runtime_error("config: " + path + " is not a string");
    }
    return value->get<std::string>();
}

std::int64_t ConfigView::number(const std::string& path, const std::int64_t fallback) const
{
    const nlohmann::json* const value = find(path);
    if (value == nullptr) {
        return fallback;
    }
    if (!value->is_number_integer()) {
        throw std::runtime_error("config: " + path + " is not a whole number");
    }
    return value->get<std::int64_t>();
}

bool ConfigView::flag(const std::string& path, const bool fallback) const
{
    const nlohmann::json* const value = find(path);
    if (value == nullptr) {
        return fallback;
    }
    if (!value->is_boolean()) {
        throw std::runtime_error("config: " + path + " is not true or false");
    }
    return value->get<bool>();
}

std::vector<std::string> ConfigView::list(const std::string& path) const
{
    const nlohmann::json* const value = find(path);
    if (value == nullptr) {
        return {};
    }
    if (!value->is_array()) {
        throw std::runtime_error("config: " + path + " is not a list");
    }
    std::vector<std::string> entries;
    for (const nlohmann::json& entry : *value) {
        if (!entry.is_string()) {
            throw std::runtime_error("config: " + path + " holds something other than text");
        }
        entries.push_back(entry.get<std::string>());
    }
    return entries;
}

std::optional<ConfigView::Endpoint> ConfigView::endpoint(const std::string& path) const
{
    const nlohmann::json* const value = find(path);
    if (value == nullptr || value->is_null()) {
        return std::nullopt;
    }
    Endpoint endpoint;
    endpoint.host = text(path + ".host");
    endpoint.port = static_cast<int>(number(path + ".port", 0));
    if (endpoint.host.empty() || endpoint.port == 0) {
        throw std::runtime_error("config: " + path + " needs a host and a port");
    }
    return endpoint;
}

ConfigFile::ConfigFile(fs::path path)
    : path_(std::move(path))
{
}

nlohmann::json ConfigFile::read() const
{
    const std::string text = readFileText(path_);
    return parseJsonWithComments(text);
}

void ConfigFile::set(const std::vector<std::string>& keys, const nlohmann::json& value)
{
    writeFileAtomic(
        path_, configWithValue(readFileText(path_), keys, value), fs::status(path_).permissions());
}

nlohmann::json readJsonFile(const std::filesystem::path& path)
{
    return parseJson(readFileText(path));
}

void readEndpointInto(
    const nlohmann::json& body, const std::string& key, std::string& host, int& port)
{
    if (!body.contains(key)) {
        return;
    }
    const nlohmann::json& endpoint = body.at(key);
    const std::string wantedHost = endpoint.value("host", host);
    const int wantedPort = endpoint.value("port", port);
    if (!isHost(wantedHost)) {
        throw std::invalid_argument("a " + key + " address needs a host name or an IP address");
    }
    if (wantedPort < kMinPort || wantedPort > kMaxPort) {
        throw std::invalid_argument("a port is between " + std::to_string(kMinPort) + " and "
            + std::to_string(kMaxPort));
    }
    host = wantedHost;
    port = wantedPort;
}

}  // namespace bazarish
