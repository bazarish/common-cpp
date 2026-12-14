// Bazarish project (c) 2026
#include "bazarish/KeyedSeal.hpp"
#include "bazarish/PairLink.hpp"

#include "TestUtil.hpp"

#include <cstdio>
#include <stdexcept>
#include <string>

using namespace bazarish;

int main()
try {
    const std::string b33
        = "kkhioqbaxoc5zj6itqgc6pokwtphydax6utj7l6vm5ihklun56lqabcd.b32.i2p";
    const std::string seedA = "https://seed.example.org:8443/s/9f3c";
    const std::string seedB = "https://other.example/";

    const Bytes key = newLinkKey();
    const std::string keyText = "&key=" + linkKeyText(key);

    const std::string bare = encodePairLink(PairLink{b33, {}, SecretBytes(key)});
    CHECK(bare == "https://bazari.sh/#pair?v=1&dest=" + b33 + keyText);
    CHECK(parsePairLink(bare).dest == b33);
    CHECK(parsePairLink(bare).key.bytes() == key);
    CHECK(parsePairLink("bazarish://pair?v=1&dest=" + b33 + keyText).dest == b33);
    CHECK_THROWS(parsePairLink("https://bazari.sh/pair?v=1&dest=" + b33 + keyText));
    CHECK_THROWS(parsePairLink("https://bazari.example/#pair?v=1&dest=" + b33 + keyText));
    CHECK_THROWS(parsePairLink("bazarish://#pair?v=1&dest=" + b33 + keyText));
    CHECK(parsePairLink(bare).reseeds.empty());

    const std::string two = encodePairLink(PairLink{b33, {seedA, seedB}, SecretBytes(key)});
    const PairLink back = parsePairLink(two);
    CHECK(back.dest == b33);
    CHECK(back.reseeds.size() == 2);
    CHECK(back.reseeds[0] == seedA);
    CHECK(back.reseeds[1] == seedB);
    CHECK(back.key.bytes() == key);

    CHECK_THROWS(parsePairLink("bazarish://pair?v=1&dest=" + b33));
    CHECK_THROWS(parsePairLink("bazarish://pair?v=1&dest=" + b33 + "&key=short"));
    CHECK_THROWS(encodePairLink(PairLink{b33, {}, {}}));
    CHECK_THROWS(parsePairLink("bazarish://pair?v=2&dest=" + b33 + keyText));
    CHECK_THROWS(parsePairLink("bazarish://pair?dest=" + b33 + keyText));
    CHECK_THROWS(parsePairLink("bazarish://pair?v=1" + keyText));
    CHECK_THROWS(parsePairLink("bazarish://pair?v=1&dest=nothost" + keyText));
    CHECK_THROWS(parsePairLink(
        "bazarish://pair?v=1&dest=" + b33 + "&reseed=http://seed.example/" + keyText));
    CHECK_THROWS(
        parsePairLink("bazarish://pair?v=1&dest=" + b33 + "&reseed=seed.b32.i2p" + keyText));
    CHECK_THROWS(parsePairLink("bazarish://invite?v=1&dest=" + b33 + keyText));
    CHECK_THROWS(parsePairLink("bazarish://pairsv=1&dest=" + b33 + keyText));
    CHECK_THROWS(parsePairLink("bazarish://pair?v=1&dest=" + b33 + "&broken" + keyText));
    CHECK_THROWS(parsePairLink("bazarish://pair?"));

    const std::string queriedSeed = "https://seed.example.org/s?a=1&dest=" + b33;
    const PairLink queried = parsePairLink(encodePairLink(PairLink{b33, {queriedSeed}, SecretBytes(key)}));
    CHECK(queried.dest == b33);
    CHECK(queried.reseeds.size() == 1);
    CHECK(queried.reseeds[0] == queriedSeed);

    CHECK_THROWS(parsePairLink("bazarish://pair?v=1&dest=" + b33 + "&dest=" + b33 + keyText));
    CHECK_THROWS(parsePairLink("bazarish://pair?v=1&v=1&dest=" + b33 + keyText));
    CHECK_THROWS(parsePairLink("bazarish://pair?v=1&dest=" + b33 + keyText + keyText));

    const PairLink ignored = parsePairLink("bazarish://pair?v=1&dest=" + b33 + "&x=y" + keyText);
    CHECK(ignored.dest == b33);
    CHECK(ignored.reseeds.empty());

    const PairLink emptySeed
        = parsePairLink("bazarish://pair?v=1&dest=" + b33 + "&reseed=" + keyText);
    CHECK(emptySeed.reseeds.empty());

    std::puts("TestPairLink passed");
    return 0;
} catch (...) {
    return testutil::failed();
}
