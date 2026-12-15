// Bazarish project (c) 2026
#include "bazarish/Crypto.hpp"
#include "bazarish/MerkleLog.hpp"

#include "TestUtil.hpp"

#include <string>
#include <vector>

using namespace bazarish;
using namespace bazarish::registry;

namespace {

constexpr std::uint64_t kVectorEntries = 33;

Bytes entry(const std::uint64_t i)
{
    const std::string text = "entry-" + std::to_string(i);
    return Bytes(text.begin(), text.end());
}

MerkleLog logOf(const std::uint64_t count)
{
    MerkleLog log;
    for (std::uint64_t i = 0; i < count; ++i) {
        log.append(entry(i));
    }
    return log;
}

// The leaves of the Certificate Transparency reference tests, hashed with keyDigest.
void checkKnownRoots()
{
    const std::vector<std::string> leaves = {"", "00", "10", "2021", "3031", "40414243",
        "5051525354555657", "606162636465666768696a6b6c6d6e6f"};
    const std::vector<std::string> roots = {
        "33674d03df4d8e6076106f6ebf36d445bfea7757153010161ad50559e29e47cd",
        "baff4793a4505e85bc2e15023cfbcd9b98e4584b7278a2830429dcf85646b438",
        "970d58a3fa13eedde4edea8ce4b9f16bde8dd79c6802f46518eb38a02ecc5db2",
        "2608d74ff988931e3c1f2c7708c296a5326fa3b09affc5236f3fc5786f4e75f3",
        "d75433b86af163355269a47a1923c2bc8ada7ea5049d58909ceee71c52b94895",
        "81730e32ceac462065edbe3b3663728e3a77c87370829000e7e49cb2822dd252",
        "de9da38ed56c3a7f70739296714240998f44eef7b771470a724256076a160560",
        "066894219bd66adaebe7a65fac0f641593afa5dfef2c7832f6012113fade5fec",
    };
    MerkleLog log;
    for (std::size_t i = 0; i < leaves.size(); ++i) {
        log.append(fromHex(leaves[i]));
        CHECK(toHex(log.root(i + 1)) == roots[i]);
    }
    CHECK(toHex(log.root(0)) == toHex(keyDigest({})));
}

// Every root and proof of sizes 1..33 against an independent implementation of RFC 9162.
void checkProofDigest()
{
    const MerkleLog log = logOf(kVectorEntries);
    Sha256 digest;
    for (std::uint64_t n = 1; n <= kVectorEntries; ++n) {
        digest.update(log.root(n));
        for (std::uint64_t m = 0; m < n; ++m) {
            for (const Bytes& p : log.inclusionProof(m, n)) {
                digest.update(p);
            }
        }
        for (std::uint64_t m = 0; m <= n; ++m) {
            for (const Bytes& p : log.consistencyProof(m, n)) {
                digest.update(p);
            }
        }
    }
    CHECK(toHex(digest.digest()) == "59787ffda1086d645efd116a0d259d40a023ac5aa3174483ec86c7de1c7d2f82");
}

void checkVerification()
{
    const MerkleLog log = logOf(kVectorEntries);
    for (std::uint64_t n = 1; n <= kVectorEntries; ++n) {
        const Bytes root = log.root(n);
        for (std::uint64_t m = 0; m < n; ++m) {
            const std::vector<Bytes> proof = log.inclusionProof(m, n);
            CHECK(verifyInclusion(m, n, log.leafHash(m), proof, root));
            CHECK(!verifyInclusion(m, n, log.leafHash((m + 1) % n), proof, root) || n == 1);
            if (!proof.empty()) {
                std::vector<Bytes> bad = proof;
                bad.back()[0] ^= 1;
                CHECK(!verifyInclusion(m, n, log.leafHash(m), bad, root));
                bad = proof;
                bad.pop_back();
                CHECK(!verifyInclusion(m, n, log.leafHash(m), bad, root));
            }
        }
        for (std::uint64_t m = 0; m <= n; ++m) {
            const std::vector<Bytes> proof = log.consistencyProof(m, n);
            CHECK(verifyConsistency(m, n, log.root(m), root, proof));
            if (m > 0 && m < n) {
                Bytes forged = log.root(m);
                forged[0] ^= 1;
                CHECK(!verifyConsistency(m, n, forged, root, proof));
                std::vector<Bytes> bad = proof;
                bad.front()[0] ^= 1;
                CHECK(!verifyConsistency(m, n, log.root(m), root, bad));
                CHECK(!verifyConsistency(m, n, log.root(m), root, {}));
            }
        }
    }
    CHECK(!verifyConsistency(2, 1, log.root(2), log.root(1), {}));
    CHECK(!verifyInclusion(0, 0, log.leafHash(0), {}, log.root(1)));
    CHECK_THROWS(log.inclusionProof(kVectorEntries, kVectorEntries));
    CHECK_THROWS(log.root(kVectorEntries + 1));
}

void checkRewrittenHistory()
{
    const MerkleLog honest = logOf(kVectorEntries);
    MerkleLog forked;
    for (std::uint64_t i = 0; i < kVectorEntries; ++i) {
        forked.append(i == 5 ? Bytes{0} : entry(i));
    }
    const std::uint64_t first = 8;
    CHECK(!verifyConsistency(first, kVectorEntries, honest.root(first), forked.root(kVectorEntries),
        forked.consistencyProof(first, kVectorEntries)));
}

void checkTruncate()
{
    MerkleLog log = logOf(kVectorEntries);
    const std::uint64_t kept = 13;
    log.truncate(kept);
    CHECK(log.size() == kept);
    CHECK(log.root(kept) == logOf(kept).root(kept));
    for (std::uint64_t i = kept; i < kVectorEntries; ++i) {
        log.append(entry(i));
    }
    CHECK(log.root(kVectorEntries) == logOf(kVectorEntries).root(kVectorEntries));
    CHECK(log.consistencyProof(kept, kVectorEntries) == logOf(kVectorEntries).consistencyProof(kept, kVectorEntries));
    CHECK_THROWS(log.truncate(kVectorEntries + 1));
}

}  // namespace

int main()
try {
    checkKnownRoots();
    checkProofDigest();
    checkVerification();
    checkRewrittenHistory();
    checkTruncate();
    return 0;
} catch (...) {
    return testutil::failed();
}
