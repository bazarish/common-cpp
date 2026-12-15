// Bazarish project (c) 2026
#pragma once

#include "bazarish/Bytes.hpp"

#include <cstddef>
#include <map>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace bazarish::registry {

inline constexpr std::size_t kSparseDepth = 256;
inline constexpr std::size_t kSparseKeyBytes = kSparseDepth / 8;

// keyDigest(0x00 || key || leaf).
Bytes sparseLeafHash(const Bytes& key, const Bytes& leaf);
const Bytes& sparseEmptyHash(std::size_t height);

// Siblings root first; bit i of `empty`, most significant first, marks depth i empty and unlisted.
struct SparseProof {
    Bytes empty;
    std::vector<Bytes> siblings;
};

class SparseTree {
public:
    void set(const Bytes& key, const Bytes& leafHash);
    void erase(const Bytes& key);
    std::optional<Bytes> leafHash(const Bytes& key) const;
    std::size_t size() const;
    Bytes root() const;
    SparseProof prove(const Bytes& key) const;

private:
    // std::string keys: GCC 14 flags std::less<Bytes> in a map with a false -Wstringop-overread.
    using Leaves = std::map<std::string, Bytes>;
    using Iterator = Leaves::const_iterator;

    Bytes node(std::size_t depth, Iterator begin, Iterator end) const;
    void forget(const Bytes& key);

    Leaves leaves_;
    // Only nodes over two or more leaves, keyed by depth and prefix.
    mutable std::unordered_map<std::string, Bytes> cache_;
};

Bytes sparseRootOf(const Bytes& key, const std::optional<Bytes>& leafHash, const SparseProof& proof);

}  // namespace bazarish::registry
