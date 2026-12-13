// Bazarish project (c) 2026
#include "bazarish/Links.hpp"

#include "TestUtil.hpp"

#include <cstdio>
#include <string>

using namespace bazarish;

int main()
try {
    const std::string query = "fp=ab&dest=cd";
    CHECK(linkQuery("https://bazari.sh/#invite?" + query, kInviteKind) == query);
    CHECK(linkQuery("bazarish://invite?" + query, kInviteKind) == query);
    CHECK(linkQuery("bazari.sh/#invite?" + query, kInviteKind) == query);
    CHECK(linkQuery("bazarish://invite/?" + query, kInviteKind) == query);
    CHECK(linkQuery("https://bazari.sh/#invite/?" + query, kInviteKind) == query);
    CHECK(linkQuery("bazarish://invite?fp=a/b&dest=cd", kInviteKind) == "fp=a/b&dest=cd");
    CHECK(linkQuery("bazarish://server/?" + query, kInviteKind).empty());
    CHECK(linkTail("http://bazari.sh/#invite?" + query).empty());
    CHECK(linkTail("bazari.sh/invite?" + query).empty());
    CHECK(canonicalLink("bazari.sh/#invite?" + query) == "bazarish://invite?" + query);
    std::puts("TestLinks passed");
    return 0;
} catch (...) {
    return testutil::failed();
}
