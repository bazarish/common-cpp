// Bazarish project (c) 2026
#include "bazarish/JsonRead.hpp"

#include "bazarish/PlainText.hpp"

#include <openssl/crypto.h>

#include <iterator>
#include <limits>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace bazarish {

namespace {

// nlohmann's own id for a syntax error, so callers that catch parse_error see one kind.
constexpr int kParseErrorId = 101;

using Sax = nlohmann::json_sax<nlohmann::json>;

bool isUtf8(std::string_view text)
{
    while (!text.empty()) {
        const std::optional<Utf8CodePoint> codePoint = nextUtf8CodePoint(text);
        if (!codePoint.has_value()) {
            return false;
        }
        text.remove_prefix(codePoint->length);
    }
    return true;
}

class ShapeGauge final : public Sax {
public:
    explicit ShapeGauge(const std::size_t maxValues)
        : maxValues_(maxValues)
    {
    }

    bool null() override { return counted(); }
    bool boolean(bool) override { return counted(); }
    bool number_integer(number_integer_t) override { return counted(); }
    bool number_unsigned(number_unsigned_t) override { return counted(); }
    bool number_float(number_float_t, const string_t&) override { return counted(); }
    bool string(string_t& text) override { return counted() && legible(text); }
    bool binary(binary_t&) override { return counted(); }
    bool key(string_t& name) override
    {
        if (!legible(name)) {
            return false;
        }
        if (!keys_.back().has_value() || keys_.back()->insert(name).second) {
            return true;
        }
        refusal_ = "an object names the key \"" + name + "\" twice";
        return false;
    }
    bool start_object(std::size_t) override { return enter(std::set<std::string>{}); }
    bool end_object() override { return leave(); }
    bool start_array(std::size_t) override { return enter(std::nullopt); }
    bool end_array() override { return leave(); }
    bool parse_error(std::size_t, const std::string&, const nlohmann::json::exception&) override
    {
        return false;
    }

    const std::optional<std::string>& refusal() const { return refusal_; }

private:
    bool counted()
    {
        if (++values_ > maxValues_) {
            refusal_ = "more than " + std::to_string(maxValues_) + " values";
            return false;
        }
        return true;
    }

    // RFC 8949 3.1: a text string holds valid UTF-8; nlohmann's CBOR reader does not check it.
    bool legible(const std::string& text)
    {
        if (!isUtf8(text)) {
            refusal_ = "a text string that is not UTF-8";
            return false;
        }
        return true;
    }

    bool enter(std::optional<std::set<std::string>> keys)
    {
        if (!counted()) {
            return false;
        }
        if (keys_.size() >= kMaxJsonDepth) {
            refusal_ = "nesting deeper than " + std::to_string(kMaxJsonDepth) + " levels";
            return false;
        }
        keys_.push_back(std::move(keys));
        return true;
    }

    bool leave()
    {
        keys_.pop_back();
        return true;
    }

    const std::size_t maxValues_;
    std::size_t values_ = 0;
    std::vector<std::optional<std::set<std::string>>> keys_;
    std::optional<std::string> refusal_;
};

[[noreturn]] void refuse(const std::string& why)
{
    throw nlohmann::json::parse_error::create(kParseErrorId, 0, why, nullptr);
}

template<typename Input>
std::optional<std::string> jsonRefusal(Input&& input, const bool comments)
{
    ShapeGauge gauge(std::numeric_limits<std::size_t>::max());
    nlohmann::json::sax_parse(
        std::forward<Input>(input), &gauge, nlohmann::json::input_format_t::json, true, comments);
    return gauge.refusal();
}

template<typename Input>
std::optional<std::string> cborRefusal(Input&& input, const std::size_t maxValues)
{
    ShapeGauge gauge(maxValues);
    nlohmann::json::sax_parse(
        std::forward<Input>(input), &gauge, nlohmann::json::input_format_t::cbor, true);
    return gauge.refusal();
}

}  // namespace

nlohmann::json parseJson(const std::string_view text)
{
    if (const std::optional<std::string> why = jsonRefusal(text, false)) {
        refuse(*why);
    }
    return nlohmann::json::parse(text);
}

nlohmann::json parseJson(std::istream& in)
{
    const std::string text{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    return parseJson(std::string_view(text));
}

nlohmann::json parseJson(const Bytes& bytes)
{
    if (const std::optional<std::string> why = jsonRefusal(bytes, false)) {
        refuse(*why);
    }
    return nlohmann::json::parse(bytes);
}

nlohmann::json parseJsonWithComments(const std::string_view text)
{
    if (const std::optional<std::string> why = jsonRefusal(text, true)) {
        refuse(*why);
    }
    return nlohmann::json::parse(text, nullptr, true, true);
}

nlohmann::json parseJsonOrDiscarded(const std::string_view text)
{
    if (jsonRefusal(text, false).has_value()) {
        return nlohmann::json(nlohmann::json::value_t::discarded);
    }
    return nlohmann::json::parse(text, nullptr, false);
}

nlohmann::json parseJsonOrDiscarded(const Bytes& bytes)
{
    if (jsonRefusal(bytes, false).has_value()) {
        return nlohmann::json(nlohmann::json::value_t::discarded);
    }
    return nlohmann::json::parse(bytes, nullptr, false);
}

nlohmann::json parseCbor(const Bytes& bytes, const std::size_t maxValues)
{
    if (const std::optional<std::string> why = cborRefusal(bytes, maxValues)) {
        refuse(*why);
    }
    return nlohmann::json::from_cbor(bytes);
}

nlohmann::json parseCbor(const std::string_view bytes)
{
    if (const std::optional<std::string> why = cborRefusal(bytes, kMaxCborValues)) {
        refuse(*why);
    }
    return nlohmann::json::from_cbor(bytes);
}

nlohmann::json parseCborOrDiscarded(const Bytes& bytes)
{
    if (cborRefusal(bytes, kMaxCborValues).has_value()) {
        return nlohmann::json(nlohmann::json::value_t::discarded);
    }
    return nlohmann::json::from_cbor(bytes, true, false);
}

void wipeJson(nlohmann::json& value)
{
    if (value.is_string()) {
        std::string& text = value.get_ref<std::string&>();
        OPENSSL_cleanse(text.data(), text.size());
    } else if (value.is_binary()) {
        nlohmann::json::binary_t& bytes = value.get_binary();
        OPENSSL_cleanse(bytes.data(), bytes.size());
    } else if (value.is_object() || value.is_array()) {
        for (nlohmann::json& item : value) {
            wipeJson(item);
        }
    }
}

SecretJson::SecretJson(nlohmann::json held)
    : value(std::move(held))
{
}

SecretJson::~SecretJson()
{
    wipeJson(value);
}

JsonWipe::JsonWipe(std::vector<nlohmann::json>& held)
    : held_(held)
{
}

JsonWipe::~JsonWipe()
{
    for (nlohmann::json& document : held_) {
        wipeJson(document);
    }
}

}  // namespace bazarish
