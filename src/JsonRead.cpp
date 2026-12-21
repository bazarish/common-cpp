// Bazarish project (c) 2026
#include "bazarish/JsonRead.hpp"

#include <openssl/crypto.h>

#include <iterator>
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

class ShapeGauge final : public Sax {
public:
    bool null() override { return true; }
    bool boolean(bool) override { return true; }
    bool number_integer(number_integer_t) override { return true; }
    bool number_unsigned(number_unsigned_t) override { return true; }
    bool number_float(number_float_t, const string_t&) override { return true; }
    bool string(string_t&) override { return true; }
    bool binary(binary_t&) override { return true; }
    bool key(string_t& name) override
    {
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
    bool enter(std::optional<std::set<std::string>> keys)
    {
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
    ShapeGauge gauge;
    nlohmann::json::sax_parse(
        std::forward<Input>(input), &gauge, nlohmann::json::input_format_t::json, true, comments);
    return gauge.refusal();
}

template<typename Input>
std::optional<std::string> cborRefusal(Input&& input)
{
    ShapeGauge gauge;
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

nlohmann::json parseCbor(const Bytes& bytes)
{
    if (const std::optional<std::string> why = cborRefusal(bytes)) {
        refuse(*why);
    }
    return nlohmann::json::from_cbor(bytes);
}

nlohmann::json parseCbor(const std::string_view bytes)
{
    if (const std::optional<std::string> why = cborRefusal(bytes)) {
        refuse(*why);
    }
    return nlohmann::json::from_cbor(bytes);
}

nlohmann::json parseCborOrDiscarded(const Bytes& bytes)
{
    if (cborRefusal(bytes).has_value()) {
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
