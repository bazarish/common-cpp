// Bazarish project (c) 2026
#include "Authorship.hpp"
#include "DeviceTestKit.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/Crypto.hpp>

#include "TestUtil.hpp"

#include <nlohmann/json.hpp>

#include <cstdio>
#include <cstdlib>
#include <exception>
#include <string>

using namespace bazarish;
using namespace bazarish::client;

namespace {

constexpr std::size_t kAuthorshipBytes = 5120;
constexpr std::size_t kAuthorshipWithCertBytes = 16384;
const std::string kRecipient = "recipient-account";
const std::string kOtherRecipient = "other-account";

nlohmann::json message(const std::string& from, const std::string& text,
    const std::string& type = "text")
{
    return nlohmann::json{
        {"v", 1},
        {"type", type},
        {"id", "abc123"},
        {"from", from},
        {"sentAt", 1788000000},
        {"text", text},
    };
}

using devicetest::Account;

void testSignedContentNamesItsAuthor()
{
    const Account author;
    nlohmann::json content = message(author.fingerprint(), "hello");
    signAuthorship(content, author.device, /*withCert=*/false, kRecipient);
    CHECK(content.contains(kAuthorshipField));
    CHECK(authorDevice(content) == author.keys.id());
    const Author signedBy = authorOf(content, author.book(), kRecipient);
    CHECK(signedBy.account == author.fingerprint());
    CHECK(signedBy.device == author.keys.id());
}

void testTamperedContentIsRefused()
{
    const Account author;
    nlohmann::json content = message(author.fingerprint(), "pay me 5");
    signAuthorship(content, author.device, /*withCert=*/false, kRecipient);

    nlohmann::json edited = content;
    edited["text"] = "pay me 500";
    CHECK_THROWS(authorOf(edited, author.book(), kRecipient));

    nlohmann::json relabelled = content;
    relabelled["from"] = Identity::generate().fingerprint();
    CHECK_THROWS(authorOf(relabelled, author.book(), kRecipient));

    nlohmann::json extended = content;
    extended["bootstrap"] = {{"dest", "somewhere.b32.i2p"}};
    CHECK_THROWS(authorOf(extended, author.book(), kRecipient));
}

void testLetterForAnotherAccountIsRefused()
{
    const Account author;
    nlohmann::json content = message(author.fingerprint(), "clear our chat", "chat.clear");
    signAuthorship(content, author.device, /*withCert=*/false, kRecipient);
    CHECK_THROWS(authorOf(content, author.book(), kOtherRecipient));

    nlohmann::json readdressed = content;
    readdressed["to"] = kOtherRecipient;
    CHECK_THROWS(authorOf(readdressed, author.book(), kOtherRecipient));

    nlohmann::json unaddressed = content;
    unaddressed.erase("to");
    CHECK_THROWS(authorOf(unaddressed, author.book(), kRecipient));
}

void testAnotherAuthorsBlockIsRefused()
{
    const Account author;
    const Account stranger;
    nlohmann::json mine = message(author.fingerprint(), "mine", "contact.request");
    signAuthorship(mine, author.device, /*withCert=*/true, kRecipient);
    nlohmann::json theirs = message(stranger.fingerprint(), "theirs", "contact.request");
    signAuthorship(theirs, stranger.device, /*withCert=*/true, kRecipient);

    nlohmann::json stolen = mine;
    stolen[kAuthorshipField] = theirs.at(kAuthorshipField);
    CHECK_THROWS(authorOf(stolen, author.book(), kRecipient));

    CHECK(authorOf(theirs, DeviceBook{}, kRecipient).account == stranger.fingerprint());
    CHECK_THROWS(authorOf(theirs, author.book(), kRecipient));

    nlohmann::json unlisted = message(author.fingerprint(), "unlisted");
    signAuthorship(unlisted, stranger.device, /*withCert=*/false, kRecipient);
    CHECK_THROWS(authorOf(unlisted, author.book(), kRecipient));
}

void testMissingOrBrokenBlockIsRefused()
{
    const Account author;
    CHECK_THROWS(authorOf(message(author.fingerprint(), "unsigned"), author.book(), kRecipient));

    nlohmann::json content = message(author.fingerprint(), "signed");
    signAuthorship(content, author.device, /*withCert=*/false, kRecipient);
    nlohmann::json halved = content;
    halved[kAuthorshipField].erase("p");
    CHECK_THROWS(authorOf(halved, author.book(), kRecipient));
    nlohmann::json classicalOnly = content;
    classicalOnly[kAuthorshipField]["p"] = content.at(kAuthorshipField).at("c");
    CHECK_THROWS(authorOf(classicalOnly, author.book(), kRecipient));
    nlohmann::json renamed = content;
    renamed[kAuthorshipField]["d"] = "aaaaaaaaaa";
    CHECK_THROWS(authorOf(renamed, author.book(), kRecipient));
}

void testCertTravelsOnlyWhenAskedFor()
{
    const Account author;
    nlohmann::json introduction = message(author.fingerprint(), "hello");
    signAuthorship(introduction, author.device, /*withCert=*/true, kRecipient);
    CHECK(carriedCert(introduction) == author.certDer);
    CHECK(authorOf(introduction, DeviceBook{}, kRecipient).account == author.fingerprint());

    nlohmann::json later = message(author.fingerprint(), "hello again");
    signAuthorship(later, author.device, /*withCert=*/false, kRecipient);
    CHECK(carriedCert(later).empty());
    CHECK_THROWS(authorOf(later, DeviceBook{}, kRecipient));
    DeviceBook learned;
    learned.take({carriedCert(introduction)});
    CHECK(authorOf(later, learned, kRecipient).account == author.fingerprint());
}

void testAnyLetterMayCarryTheCert()
{
    const Account author;
    for (const char* const type : {"contact.request", "text", "reaction", "contact.knows"}) {
        nlohmann::json carrying = message(author.fingerprint(), "hello", type);
        signAuthorship(carrying, author.device, /*withCert=*/true, kRecipient);
        CHECK(authorOf(carrying, DeviceBook{}, kRecipient).account == author.fingerprint());
        CHECK(authorOf(carrying, author.book(), kRecipient).account == author.fingerprint());
    }
    const Account stranger;
    nlohmann::json foreign = message(author.fingerprint(), "hello");
    signAuthorship(foreign, stranger.device, /*withCert=*/true, kRecipient);
    CHECK_THROWS(authorOf(foreign, author.book(), kRecipient));
}

void testRevokedDeviceIsRefused()
{
    const Account author;
    DeviceBook book = author.book();
    nlohmann::json content = message(author.fingerprint(), "hello");
    signAuthorship(content, author.device, /*withCert=*/true, kRecipient);
    CHECK(authorOf(content, book, kRecipient).account == author.fingerprint());
    book.take({}, Revocation::of(1, {author.keys.id()}));
    CHECK_THROWS(authorOf(content, book, kRecipient));
}

void testWhatTheBlockCosts()
{
    const Account author;
    nlohmann::json bareContent = message(author.fingerprint(), "hello");
    const std::size_t bare = nlohmann::json::to_cbor(bareContent).size();

    nlohmann::json signedOnly = bareContent;
    signAuthorship(signedOnly, author.device, /*withCert=*/false, kRecipient);
    const std::size_t withoutCert = nlohmann::json::to_cbor(signedOnly).size() - bare;

    nlohmann::json introduced = bareContent;
    signAuthorship(introduced, author.device, /*withCert=*/true, kRecipient);
    const std::size_t withCert = nlohmann::json::to_cbor(introduced).size() - bare;

    std::printf("TestAuthorship: signatures %zu bytes, with the certificate %zu bytes\n",
        withoutCert, withCert);
    CHECK(withoutCert < kAuthorshipBytes);
    CHECK(withCert < kAuthorshipWithCertBytes);
}

}  // namespace

int main()
try {
    testSignedContentNamesItsAuthor();
    testTamperedContentIsRefused();
    testLetterForAnotherAccountIsRefused();
    testAnotherAuthorsBlockIsRefused();
    testMissingOrBrokenBlockIsRefused();
    testCertTravelsOnlyWhenAskedFor();
    testAnyLetterMayCarryTheCert();
    testRevokedDeviceIsRefused();
    testWhatTheBlockCosts();
    std::printf("TestAuthorship: all checks passed\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
