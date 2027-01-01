// Bazarish project (c) 2026
#include <bazarish/ConfigFile.hpp>

#include "TestUtil.hpp"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>

using namespace bazarish;

namespace {

const char* const kConfig = R"({
  // how much every account gets
  "freeStorageBytes": 52428800,
  "portal": {
    "message": "Bazarish test stand.",   /* shown by the client */
    "facades": ["http://one.example", "http://two.example"]
  },
  "registration": {
    "requireApproval": false,
    "ttlDays": 7
  }
}
)";

void testPatchKeepsEverythingElse()
{
    const std::string patched
        = configWithValue(kConfig, {"registration", "requireApproval"}, true);
    CHECK(patched.find("\"requireApproval\": true") != std::string::npos);
    CHECK(patched.find("// how much every account gets") != std::string::npos);
    CHECK(patched.find("/* shown by the client */") != std::string::npos);
    CHECK(patched.find("\"ttlDays\": 7") != std::string::npos);
    CHECK(patched.find("\"http://two.example\"") != std::string::npos);
    CHECK(patched.find("\"freeStorageBytes\": 52428800") != std::string::npos);
    const std::size_t at = kConfig ? std::string(kConfig).find("\"requireApproval\"") : 0;
    CHECK(patched.compare(0, at, kConfig, at) == 0);
}

void testPatchesAtTheTopLevel()
{
    const std::string patched = configWithValue(kConfig, {"freeStorageBytes"}, 20971520);
    CHECK(patched.find("\"freeStorageBytes\": 20971520") != std::string::npos);
    CHECK(patched.find("\"requireApproval\": false") != std::string::npos);
}

void testStringsAreEscaped()
{
    const std::string patched = configWithValue(
        kConfig, {"registration", "message"}, "He said \"no\", then left\n");
    CHECK(patched.find("\"message\": \"He said \\\"no\\\", then left\\n\"") != std::string::npos);
    CHECK(patched.find("\"message\": \"Bazarish test stand.\"") != std::string::npos);
}

void testWritesKeysTheFileDoesNotHave()
{
    const std::string added = configWithValue(kConfig, {"registration", "message"}, "Ping me");
    CHECK(added.find("\"message\": \"Ping me\"") != std::string::npos);
    CHECK(added.find("\"requireApproval\": false") != std::string::npos);
    CHECK(nlohmann::json::parse(added, nullptr, true, true)
              .at("registration")
              .at("message")
              .get<std::string>()
        == "Ping me");

    const std::string branch = configWithValue(kConfig, {"limits", "maxDevices"}, 4);
    const nlohmann::json parsed = nlohmann::json::parse(branch, nullptr, true, true);
    CHECK(parsed.at("limits").at("maxDevices").get<int>() == 4);
    CHECK(parsed.at("freeStorageBytes").get<std::uint64_t>() == 52428800);

    const std::string empty = configWithValue("{\n  \"registration\": {}\n}\n",
        {"registration", "ttlDays"}, 3);
    CHECK(nlohmann::json::parse(empty).at("registration").at("ttlDays").get<int>() == 3);
}

void testRefusesWhatItCannotPatch()
{
    bool threw = false;
    try {
        (void)configWithValue(kConfig, {"freeStorageBytes", "inner"}, 1);
    } catch (const std::exception&) {
        threw = true;
    }
    CHECK(threw);

    bool notAnObject = false;
    try {
        (void)configWithValue("[1, 2]", {"a"}, 1);
    } catch (const std::exception&) {
        notAnObject = true;
    }
    CHECK(notAnObject);
}

void testReadingSettings()
{
    const ConfigView view(nlohmann::json::parse(kConfig, nullptr, true, true));
    CHECK(view.number("freeStorageBytes", 0) == 52428800);
    CHECK(view.text("portal.message") == "Bazarish test stand.");
    CHECK(!view.flag("registration.requireApproval", true));
    CHECK(view.list("portal.facades").size() == 2);
    CHECK(view.has("registration.ttlDays"));
    CHECK(!view.has("registration.message"));

    CHECK(view.text("portal.nothing", "fallback") == "fallback");
    CHECK(view.number("nothing.at.all", 7) == 7);
    CHECK(view.list("nothing").empty());
    CHECK(!view.endpoint("listen").has_value());
    CHECK(!ConfigView(nlohmann::json{{"listen", nullptr}}).endpoint("listen").has_value());

    const ConfigView listening(nlohmann::json::parse(
        R"({"listen": {"host": "127.0.0.1", "port": 8420}, "half": {"host": "x"}})"));
    const std::optional<ConfigView::Endpoint> endpoint = listening.endpoint("listen");
    CHECK(endpoint.has_value());
    CHECK(endpoint->host == "127.0.0.1");
    CHECK(endpoint->port == 8420);

    bool wrongShape = false;
    try {
        (void)view.number("portal.message", 0);
    } catch (const std::exception&) {
        wrongShape = true;
    }
    CHECK(wrongShape);

    bool halfAnEndpoint = false;
    try {
        (void)listening.endpoint("half");
    } catch (const std::exception&) {
        halfAnEndpoint = true;
    }
    CHECK(halfAnEndpoint);
}

void testSettingKeepsTheFileMode()
{
    const testutil::ScratchDir scratch("config-mode");
    const std::filesystem::path& dir = scratch.path();
    const std::filesystem::path path = dir / "config.json";
    for (const std::filesystem::perms mode :
        {std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
            std::filesystem::perms::owner_read | std::filesystem::perms::owner_write
                | std::filesystem::perms::group_read}) {
        { std::ofstream(path) << kConfig; }
        std::filesystem::permissions(path, mode, std::filesystem::perm_options::replace);
        const std::filesystem::perms recorded = std::filesystem::status(path).permissions();
        ConfigFile(path).set({"registration", "requireApproval"}, true);
        CHECK(std::filesystem::status(path).permissions() == recorded);
        CHECK(ConfigFile(path).read().at("registration").at("requireApproval") == true);
    }
}

}  // namespace

int main()
try {
    testPatchKeepsEverythingElse();
    testPatchesAtTheTopLevel();
    testStringsAreEscaped();
    testWritesKeysTheFileDoesNotHave();
    testRefusesWhatItCannotPatch();
    testReadingSettings();
    testSettingKeepsTheFileMode();
    std::printf("TestConfigFile: all checks passed\n");
    {
        const auto endpoint = [](const nlohmann::json& host) {
            std::string kept = "127.0.0.1";
            int port = 1;
            readEndpointInto(nlohmann::json{{"listen", {{"host", host}, {"port", 80}}}}, "listen", kept, port);
            return kept;
        };
        CHECK(endpoint("relay.example") == "relay.example");
        CHECK(endpoint("10.0.0.1") == "10.0.0.1");
        CHECK(endpoint("::1") == "::1");
        CHECK(endpoint("localhost") == "localhost");
        CHECK_THROWS(endpoint(""));
        CHECK_THROWS(endpoint("a; include /etc/x"));
        CHECK_THROWS(endpoint("-bad.example"));
        CHECK_THROWS(endpoint("a..b"));
        CHECK_THROWS(endpoint("[::1]"));
    }

    return 0;
} catch (...) {
    return testutil::failed();
}
