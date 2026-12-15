// Bazarish project (c) 2026
#pragma once

#include "bazarish/Bytes.hpp"

#include <cstdint>
#include <vector>

namespace bazarish::registry {

// RFC 9162 2.1 Merkle tree over keyDigest (SHA-256 XOR SHA3-256).
Bytes logLeafHash(const Bytes& entry);

class MerkleLog {
public:
    void append(const Bytes& entry);
    void truncate(std::uint64_t size);
    std::uint64_t size() const;
    const Bytes& leafHash(std::uint64_t index) const;
    Bytes root(std::uint64_t size) const;
    std::vector<Bytes> inclusionProof(std::uint64_t index, std::uint64_t size) const;
    std::vector<Bytes> consistencyProof(std::uint64_t first, std::uint64_t second) const;

private:
    Bytes rangeHash(std::uint64_t begin, std::uint64_t end) const;
    void path(std::uint64_t index, std::uint64_t begin, std::uint64_t end, std::vector<Bytes>& out) const;
    void subproof(std::uint64_t first, std::uint64_t begin, std::uint64_t end, bool whole,
        std::vector<Bytes>& out) const;

    // levels_[h][i] covers entries [i * 2^h, (i + 1) * 2^h).
    std::vector<std::vector<Bytes>> levels_;
};

bool verifyInclusion(std::uint64_t index, std::uint64_t size, const Bytes& leafHash,
    const std::vector<Bytes>& proof, const Bytes& root);
bool verifyConsistency(std::uint64_t first, std::uint64_t second, const Bytes& firstRoot,
    const Bytes& secondRoot, const std::vector<Bytes>& proof);

}  // namespace bazarish::registry
