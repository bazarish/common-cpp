// Bazarish project (c) 2026
#include "bazarish/Crypto.hpp"
#include "bazarish/SparseMerkle.hpp"

#include "TestUtil.hpp"

#include <string>
#include <string_view>
#include <vector>

using namespace bazarish;
using namespace bazarish::registry;

namespace {

constexpr std::size_t kNamedKeys = 6;
constexpr std::size_t kRandomKeys = 300;

Bytes textHash(const std::string& text)
{
    return sha256(Bytes(text.begin(), text.end()));
}

std::vector<Bytes> vectorKeys()
{
    std::vector<Bytes> keys;
    for (std::size_t i = 0; i < kNamedKeys; ++i) {
        keys.push_back(textHash("key-" + std::to_string(i)));
    }
    keys.push_back(Bytes(kSparseKeyBytes, 0));
    keys.push_back(Bytes(kSparseKeyBytes, 0xff));
    Bytes one(kSparseKeyBytes, 0);
    one.back() = 1;
    keys.push_back(one);
    return keys;
}

constexpr std::size_t kLeafKeyBytes = 2;

Bytes leafOf(const Bytes& key)
{
    const std::string_view label = "leaf-";
    Bytes leaf;
    leaf.reserve(label.size() + kLeafKeyBytes);
    for (const char c : label) {
        leaf.push_back(static_cast<std::uint8_t>(c));
    }
    for (std::size_t i = 0; i < kLeafKeyBytes; ++i) {
        leaf.push_back(key[i]);
    }
    return leaf;
}

SparseTree vectorTree()
{
    SparseTree tree;
    for (const Bytes& key : vectorKeys()) {
        tree.set(key, sparseLeafHash(key, leafOf(key)));
    }
    return tree;
}

// Root and proofs against an independent implementation of the definition.
void checkVectors()
{
    CHECK(toHex(SparseTree().root()) == "9b97517f25140762b9e187bae23a31ab78a4230354dece720bbbefcfce8de5a0");
    const SparseTree tree = vectorTree();
    CHECK(toHex(tree.root()) == "744a4425ebc0ff3b796e4a6443e7c0fe2c360940f510d962176a2d26d47c1c54");
    const std::vector<Bytes> keys = vectorKeys();
    std::vector<Bytes> proved(keys.begin(), keys.begin() + 3);
    proved.push_back(textHash("absent"));
    Sha256 digest;
    for (const Bytes& key : proved) {
        const SparseProof proof = tree.prove(key);
        digest.update(proof.empty);
        for (const Bytes& sibling : proof.siblings) {
            digest.update(sibling);
        }
    }
    CHECK(toHex(digest.digest()) == "ffb2f8320dd9e1d6584997475545aa0fa65f1778afa0d3f58dc24bc3093bbbd2");
}

void checkProofs()
{
    const SparseTree tree = vectorTree();
    const Bytes root = tree.root();
    for (const Bytes& key : vectorKeys()) {
        const SparseProof proof = tree.prove(key);
        CHECK(sparseRootOf(key, tree.leafHash(key), proof) == root);
        CHECK(sparseRootOf(key, std::nullopt, proof) != root);
        CHECK(sparseRootOf(key, sparseLeafHash(key, Bytes{1}), proof) != root);
    }
    const Bytes absent = textHash("absent");
    const SparseProof absence = tree.prove(absent);
    CHECK(sparseRootOf(absent, std::nullopt, absence) == root);
    CHECK(sparseRootOf(absent, sparseLeafHash(absent, Bytes{1}), absence) != root);

    SparseProof cut = absence;
    cut.siblings.pop_back();
    CHECK_THROWS(sparseRootOf(absent, std::nullopt, cut));
    SparseProof flipped = tree.prove(vectorKeys()[0]);
    flipped.siblings[0][0] ^= 1;
    CHECK(sparseRootOf(vectorKeys()[0], tree.leafHash(vectorKeys()[0]), flipped) != root);
}

void checkCacheAgainstRebuild()
{
    SparseTree tree;
    std::vector<Bytes> keys;
    for (std::size_t i = 0; i < kRandomKeys; ++i) {
        const Bytes key = randomBytes(kSparseKeyBytes);
        keys.push_back(key);
        tree.set(key, sparseLeafHash(key, Bytes{static_cast<unsigned char>(i)}));
        (void)tree.root();
    }
    for (std::size_t i = 0; i < kRandomKeys; i += 3) {
        tree.set(keys[i], sparseLeafHash(keys[i], Bytes{0xee}));
        (void)tree.prove(keys[i]);
    }
    for (std::size_t i = 1; i < kRandomKeys; i += 5) {
        tree.erase(keys[i]);
    }
    SparseTree rebuilt;
    for (std::size_t i = 0; i < kRandomKeys; ++i) {
        if (const std::optional<Bytes> leaf = tree.leafHash(keys[i]); leaf.has_value()) {
            rebuilt.set(keys[i], *leaf);
        }
    }
    CHECK(tree.root() == rebuilt.root());
    CHECK(tree.size() == rebuilt.size());
    for (std::size_t i = 0; i < kRandomKeys; ++i) {
        CHECK(sparseRootOf(keys[i], tree.leafHash(keys[i]), tree.prove(keys[i])) == tree.root());
    }
}

void checkKeySize()
{
    SparseTree tree;
    CHECK_THROWS(tree.set(Bytes(kSparseKeyBytes - 1, 0), Bytes(kSparseKeyBytes, 0)));
    CHECK_THROWS(tree.prove(Bytes(kSparseKeyBytes + 1, 0)));
}

}  // namespace

int main()
try {
    checkVectors();
    checkProofs();
    checkCacheAgainstRebuild();
    checkKeySize();
    return 0;
} catch (...) {
    return testutil::failed();
}
