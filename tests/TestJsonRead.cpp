// Bazarish project (c) 2026
#include "bazarish/JsonRead.hpp"

#include "TestUtil.hpp"

#include <string>
#include <vector>

using namespace bazarish;

namespace {

constexpr std::size_t kHostileDepth = 1 << 20;
constexpr unsigned char kCborArrayOfOne = 0x81;
constexpr unsigned char kCborZero = 0x00;
constexpr unsigned char kCborTextOfOne = 0x61;
constexpr unsigned char kCborMapOfOne = 0xa1;
constexpr std::size_t kFewValues = 100;

Bytes nestedCbor(const std::size_t depth)
{
    Bytes bytes(depth, kCborArrayOfOne);
    bytes.push_back(kCborZero);
    return bytes;
}

std::string nestedJson(const std::size_t depth)
{
    return std::string(depth, '[') + std::string(depth, ']');
}

bool refusedAsParseError(const auto& parse)
{
    try {
        (void)parse();
    } catch (const nlohmann::json::parse_error&) {
        return true;
    }
    return false;
}

}  // namespace

int main()
try {
    const nlohmann::json sample = {{"type", "text"}, {"items", {1, 2, {{"k", "v"}}}}};
    const std::string text = sample.dump();
    CHECK(parseJson(text) == sample);
    CHECK(parseJson(Bytes(text.begin(), text.end())) == sample);
    CHECK(parseCbor(nlohmann::json::to_cbor(sample)) == sample);
    CHECK(parseJsonWithComments("{\"a\": 1 // note\n}") == nlohmann::json({{"a", 1}}));

    nlohmann::json button = nlohmann::json::object();
    button["text"] = "Yes";
    button["data"] = "y";
    nlohmann::json message = nlohmann::json::object();
    message["type"] = "text";
    message["keyboard"] = nlohmann::json::array({nlohmann::json::array({button})});
    nlohmann::json wrapper = nlohmann::json::object();
    wrapper["type"] = "device.message";
    wrapper["message"] = message;
    const nlohmann::json echo = nlohmann::json::array({wrapper});
    CHECK(parseCbor(nlohmann::json::to_cbor(echo)) == echo);
    nlohmann::json deeper = echo;
    deeper[0]["message"]["keyboard"][0][0]["extra"] = nlohmann::json::array({nlohmann::json::array()});
    CHECK(refusedAsParseError([&deeper] { return parseCbor(nlohmann::json::to_cbor(deeper)); }));

    const Bytes emptyMaps = nlohmann::json::to_cbor(nlohmann::json(std::vector<nlohmann::json>(kFewValues, nlohmann::json::object())));
    CHECK(parseCbor(emptyMaps, kFewValues + 1).size() == kFewValues);
    CHECK(refusedAsParseError([&emptyMaps] { return parseCbor(emptyMaps, kFewValues); }));

    for (const Bytes& illegible : {Bytes{kCborTextOfOne, 0xff}, Bytes{kCborMapOfOne, kCborTextOfOne, 0xff, kCborZero},
             Bytes{kCborArrayOfOne, kCborTextOfOne, 0xc3}}) {
        CHECK(refusedAsParseError([&illegible] { return parseCbor(illegible); }));
        CHECK(parseCborOrDiscarded(illegible).is_discarded());
    }
    const nlohmann::json legible = {{"имя", "حرف"}};
    CHECK(parseCbor(nlohmann::json::to_cbor(legible)) == legible);

    CHECK(parseJson(nestedJson(kMaxJsonDepth)).is_array());
    CHECK(parseCbor(nestedCbor(kMaxJsonDepth)).is_array());
    CHECK(refusedAsParseError([] { return parseJson(nestedJson(kMaxJsonDepth + 1)); }));
    CHECK(refusedAsParseError([] { return parseCbor(nestedCbor(kMaxJsonDepth + 1)); }));

    CHECK(refusedAsParseError([] { return parseCbor(nestedCbor(kHostileDepth)); }));
    CHECK(refusedAsParseError([] { return parseJson(nestedJson(kHostileDepth)); }));
    CHECK(parseCborOrDiscarded(nestedCbor(kHostileDepth)).is_discarded());
    CHECK(parseJsonOrDiscarded(nestedJson(kHostileDepth)).is_discarded());

    CHECK(refusedAsParseError([] { return parseJson("{\"a\":"); }));
    CHECK(refusedAsParseError([] { return parseCbor(Bytes{kCborArrayOfOne}); }));
    CHECK(parseJsonOrDiscarded("{\"a\":").is_discarded());
    CHECK(refusedAsParseError([] { return parseJson("{\"a\":1,\"a\":2}"); }));
    CHECK(refusedAsParseError([] { return parseJson("[{\"b\":{\"a\":1,\"a\":1}}]"); }));
    CHECK(parseJsonOrDiscarded("{\"a\":1,\"a\":2}").is_discarded());
    CHECK(parseJson("[{\"a\":1},{\"a\":2}]").size() == 2);
    CHECK(parseJson("{\"a\":{\"a\":1}}").at("a").at("a") == 1);
    CHECK(parseCborOrDiscarded(Bytes{kCborArrayOfOne}).is_discarded());
    {
        nlohmann::json held = {{"pem", "secret text"}, {"key", nlohmann::json::binary(Bytes{1, 2, 3})},
            {"list", {"inner", 7}}};
        wipeJson(held);
        CHECK(held.at("pem").get<std::string>() == std::string(std::string("secret text").size(), '\0'));
        CHECK(held.at("key").get_binary() == nlohmann::json::binary_t(Bytes{0, 0, 0}));
        CHECK(held.at("list").at(0).get<std::string>() == std::string(std::string("inner").size(), '\0'));
        CHECK(held.at("list").at(1) == 7);
        std::vector<nlohmann::json> documents{{{"k", "abc"}}};
        {
            const JsonWipe wiped(documents);
        }
        CHECK(documents.front().at("k").get<std::string>() == std::string(3, '\0'));
    }

    return 0;
} catch (...) {
    return testutil::failed();
}
