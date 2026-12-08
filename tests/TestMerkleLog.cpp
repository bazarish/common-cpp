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

// The tree of the Certificate Transparency reference tests.
void checkKnownRoots()
{
    const std::vector<std::string> leaves = {"", "00", "10", "2021", "3031", "40414243",
        "5051525354555657", "606162636465666768696a6b6c6d6e6f"};
    const std::vector<std::string> roots = {
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
        "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
        "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
        "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
        "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
        "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
        "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
    };
    MerkleLog log;
    for (std::size_t i = 0; i < leaves.size(); ++i) {
        log.append(fromHex(leaves[i]));
        CHECK(toHex(log.root(i + 1)) == roots[i]);
    }
    CHECK(toHex(log.root(0)) == toHex(sha256({})));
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
    CHECK(toHex(digest.digest()) == "ee3e9334e1f1265cd749d39b6f66a070acd31ac4333b10bb01c404ae00e4138a");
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
