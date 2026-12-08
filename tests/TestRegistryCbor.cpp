// Bazarish project (c) 2026
#include "bazarish/RegistryCbor.hpp"

#include "TestUtil.hpp"

using namespace bazarish;
using namespace bazarish::registry;

namespace {

void checkCanonicalOrder()
{
    const nlohmann::json value = {{"bb", 1}, {"a", -1}, {"c", nlohmann::json::binary(Bytes{1, 2})},
        {"aa", nlohmann::json::array({true, false, nullptr})}};
    // RFC 8949 4.2.1: shorter keys first, then bytewise.
    CHECK(toHex(canonicalCbor(value)) == "a4616120616342010262616183f5f4f662626201");
    CHECK(parseCanonicalCbor(canonicalCbor(value)) == value);
}

void checkShortestIntegers()
{
    CHECK(toHex(canonicalCbor(23)) == "17");
    CHECK(toHex(canonicalCbor(24)) == "1818");
    CHECK(toHex(canonicalCbor(256)) == "190100");
    CHECK(toHex(canonicalCbor(65536)) == "1a00010000");
    CHECK(toHex(canonicalCbor(4294967296ULL)) == "1b0000000100000000");
    CHECK(toHex(canonicalCbor(-24)) == "37");
    CHECK(toHex(canonicalCbor(-25)) == "3818");
}

void checkRefusals()
{
    CHECK_THROWS(canonicalCbor(1.5));
    CHECK_THROWS(canonicalCbor(nlohmann::json::binary(Bytes{1}, 4)));
    CHECK_THROWS(parseCanonicalCbor(fromHex("1817")));
    CHECK_THROWS(parseCanonicalCbor(fromHex("190017")));
    CHECK_THROWS(parseCanonicalCbor(fromHex("a2616201616101")));
    CHECK_THROWS(parseCanonicalCbor(fromHex("a2616101616102")));
    CHECK_THROWS(parseCanonicalCbor(fromHex("9f01ff")));
    CHECK_THROWS(parseCanonicalCbor(fromHex("5f4101ff")));
    CHECK_THROWS(parseCanonicalCbor(fromHex("f93c00")));
    CHECK_THROWS(parseCanonicalCbor(fromHex("c24101")));
    CHECK_THROWS(parseCanonicalCbor(fromHex("0101")));
    CHECK_THROWS(parseCanonicalCbor(fromHex("81818181818181818101")));
    CHECK(parseCanonicalCbor(fromHex("a2616101616202")) == nlohmann::json({{"a", 1}, {"b", 2}}));
}

}  // namespace

int main()
try {
    checkCanonicalOrder();
    checkShortestIntegers();
    checkRefusals();
    return 0;
} catch (...) {
    return testutil::failed();
}
