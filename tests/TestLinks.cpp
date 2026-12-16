// Bazarish project (c) 2026
#include "bazarish/Links.hpp"
#include "bazarish/ManageLink.hpp"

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
    const std::string fp(52, 'a');
    const std::string made = manageLink(kBotHostKind, "abc.b32.i2p", fp, "f00d");
    CHECK(made == "https://bazari.sh/#bots?v=1&dest=abc.b32.i2p&key=" + fp + "&invite=f00d");
    const std::optional<ManageLink> parsed = parseManageLink(made);
    CHECK(parsed.has_value() && parsed->kind == kBotHostKind && parsed->dest == "abc.b32.i2p" && parsed->key == fp
        && parsed->invite == "f00d");
    const std::optional<ManageLink> device = parseManageLink(manageLink(kServerAdminKind, "abc.b32.i2p", fp, ""));
    CHECK(device.has_value() && device->kind == kServerAdminKind && device->invite.empty());
    CHECK(manageLink(kGatewayAdminKind, "abc.b32.i2p", fp, "")
        == "https://bazari.sh/#gatewayadmin?v=1&dest=abc.b32.i2p&key=" + fp);
    CHECK(!parseManageLink("bazarish://bots?v=1&dest=abc.b32.i2p&invite=f00d").has_value());
    CHECK(!parseManageLink("bazarish://bots?v=1&dest=abc.b32.i2p&key=short").has_value());
    CHECK(!parseManageLink("bazarish://bots?dest=abc.b32.i2p&key=" + fp).has_value());
    CHECK(!parseManageLink("bazarish://bots?v=2&dest=abc.b32.i2p&key=" + fp).has_value());
    CHECK(!parseManageLink("bazarish://bots?v=1&key=" + fp).has_value());
    CHECK(!parseManageLink("bazarish://bots?v=1&v=1&dest=abc.b32.i2p&key=" + fp).has_value());
    CHECK(!parseManageLink("bazarish://bots?v=1&dest=a&dest=b&key=" + fp).has_value());
    CHECK(!parseManageLink("bazarish://invite?v=1&dest=abc.b32.i2p&key=" + fp).has_value());
    std::puts("TestLinks passed");
    return 0;
} catch (...) {
    return testutil::failed();
}
