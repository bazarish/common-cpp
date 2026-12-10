// Bazarish project (c) 2026
#include "bazarish/Resolve.hpp"

#include "bazarish/KeyedSeal.hpp"
#include "bazarish/Certificates.hpp"

#include "TestUtil.hpp"

#include <cstdio>
#include <cstdlib>
#include <exception>
#include <string>

using namespace bazarish;

int main()
try {
    const Descriptor descriptor{
        "dlkbeyqjykssca6o7qlbwgq4fr2hry7kw2ursn2sh3lt3acox6gq",
        "elkbeyqjykssca6o7qlbwgq4fr2hry7kw2ursn2sh3lt3acox6gq.b32.i2p",
        newLinkKey(),
    };

    const Descriptor d2 = descriptorFromJson(descriptorToJson(descriptor));
    CHECK(d2.fingerprint == descriptor.fingerprint);
    CHECK(d2.dest == descriptor.dest);
    CHECK(d2.cardKey == descriptor.cardKey);

    const CardFetchQuery query{"dlkbeyqjykssca6o7qlbwgq4fr2hry7kw2ursn2sh3lt3acox6gq"};
    const CardFetchQuery q2 = cardFetchQueryFromJson(toJson(query));
    CHECK(q2.fingerprint == query.fingerprint);

    return 0;
} catch (...) {
    return testutil::failed();
}
