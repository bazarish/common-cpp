// Bazarish project (c) 2026
#include "bazarish/MerkleLog.hpp"
#include "bazarish/Crypto.hpp"

#include <algorithm>
#include <bit>
#include <stdexcept>

namespace {

using bazarish::Bytes;

// RFC 9162 2.1.1 domain separation.
constexpr unsigned char kLeafPrefix = 0x00;
constexpr unsigned char kNodePrefix = 0x01;

Bytes nodeHash(const Bytes& left, const Bytes& right)
{
    Bytes input(1 + left.size() + right.size());
    input[0] = kNodePrefix;
    std::copy(left.begin(), left.end(), input.begin() + 1);
    std::copy(right.begin(), right.end(), input.begin() + 1 + static_cast<std::ptrdiff_t>(left.size()));
    return bazarish::keyDigest(input);
}

std::uint64_t split(const std::uint64_t n)
{
    return std::bit_floor(n - 1);
}

bool lowBit(const std::uint64_t value)
{
    return (value & 1U) != 0;
}

}  // namespace

namespace bazarish::registry {

Bytes logLeafHash(const Bytes& entry)
{
    Bytes input(1 + entry.size());
    input[0] = kLeafPrefix;
    std::copy(entry.begin(), entry.end(), input.begin() + 1);
    return keyDigest(input);
}

void MerkleLog::append(const Bytes& entry)
{
    if (levels_.empty()) {
        levels_.emplace_back();
    }
    levels_[0].push_back(logLeafHash(entry));
    for (std::size_t height = 0; levels_[height].size() % 2 == 0; ++height) {
        if (levels_.size() == height + 1) {
            levels_.emplace_back();
        }
        const std::vector<Bytes>& level = levels_[height];
        levels_[height + 1].push_back(nodeHash(level[level.size() - 2], level.back()));
    }
}

void MerkleLog::truncate(const std::uint64_t newSize)
{
    if (newSize > size()) {
        throw std::out_of_range("the log is shorter than that");
    }
    for (std::size_t height = 0; height < levels_.size(); ++height) {
        levels_[height].resize(newSize >> height);
    }
}

std::uint64_t MerkleLog::size() const
{
    return levels_.empty() ? 0 : levels_[0].size();
}

const Bytes& MerkleLog::leafHash(const std::uint64_t index) const
{
    if (index >= size()) {
        throw std::out_of_range("no such log entry");
    }
    return levels_[0][index];
}

Bytes MerkleLog::rangeHash(const std::uint64_t begin, const std::uint64_t end) const
{
    const std::uint64_t count = end - begin;
    if (std::has_single_bit(count) && begin % count == 0) {
        return levels_[std::countr_zero(count)][begin / count];
    }
    const std::uint64_t k = split(count);
    return nodeHash(rangeHash(begin, begin + k), rangeHash(begin + k, end));
}

Bytes MerkleLog::root(const std::uint64_t treeSize) const
{
    if (treeSize > size()) {
        throw std::out_of_range("the log is shorter than that");
    }
    if (treeSize == 0) {
        return keyDigest({});
    }
    return rangeHash(0, treeSize);
}

void MerkleLog::path(const std::uint64_t index, const std::uint64_t begin, const std::uint64_t end,
    std::vector<Bytes>& out) const
{
    if (end - begin == 1) {
        return;
    }
    const std::uint64_t k = split(end - begin);
    if (index < begin + k) {
        path(index, begin, begin + k, out);
        out.push_back(rangeHash(begin + k, end));
    } else {
        path(index, begin + k, end, out);
        out.push_back(rangeHash(begin, begin + k));
    }
}

std::vector<Bytes> MerkleLog::inclusionProof(const std::uint64_t index, const std::uint64_t treeSize) const
{
    if (index >= treeSize || treeSize > size()) {
        throw std::out_of_range("no such entry in a tree of that size");
    }
    std::vector<Bytes> out;
    path(index, 0, treeSize, out);
    return out;
}

void MerkleLog::subproof(const std::uint64_t first, const std::uint64_t begin, const std::uint64_t end,
    const bool whole, std::vector<Bytes>& out) const
{
    const std::uint64_t count = end - begin;
    if (first == count) {
        if (!whole) {
            out.push_back(rangeHash(begin, end));
        }
        return;
    }
    const std::uint64_t k = split(count);
    if (first <= k) {
        subproof(first, begin, begin + k, whole, out);
        out.push_back(rangeHash(begin + k, end));
    } else {
        subproof(first - k, begin + k, end, false, out);
        out.push_back(rangeHash(begin, begin + k));
    }
}

std::vector<Bytes> MerkleLog::consistencyProof(const std::uint64_t first, const std::uint64_t second) const
{
    if (first > second || second > size()) {
        throw std::out_of_range("no consistency proof between those sizes");
    }
    std::vector<Bytes> out;
    if (first == 0) {
        return out;
    }
    subproof(first, 0, second, true, out);
    return out;
}

// RFC 9162 2.1.3.2.
bool verifyInclusion(const std::uint64_t index, const std::uint64_t treeSize, const Bytes& leafHash,
    const std::vector<Bytes>& proof, const Bytes& root)
{
    if (index >= treeSize) {
        return false;
    }
    std::uint64_t fn = index;
    std::uint64_t sn = treeSize - 1;
    Bytes r = leafHash;
    for (const Bytes& p : proof) {
        if (sn == 0) {
            return false;
        }
        if (lowBit(fn) || fn == sn) {
            r = nodeHash(p, r);
            while (!lowBit(fn) && fn != 0) {
                fn >>= 1U;
                sn >>= 1U;
            }
        } else {
            r = nodeHash(r, p);
        }
        fn >>= 1U;
        sn >>= 1U;
    }
    return sn == 0 && r == root;
}

// RFC 9162 2.1.4.2; an empty tree is a prefix of every tree, and a tree of itself.
bool verifyConsistency(const std::uint64_t first, const std::uint64_t second, const Bytes& firstRoot,
    const Bytes& secondRoot, const std::vector<Bytes>& proof)
{
    if (first > second) {
        return false;
    }
    if (first == 0) {
        return proof.empty();
    }
    if (first == second) {
        return proof.empty() && firstRoot == secondRoot;
    }
    if (proof.empty()) {
        return false;
    }
    std::vector<Bytes> path = proof;
    if (std::has_single_bit(first)) {
        path.insert(path.begin(), firstRoot);
    }
    std::uint64_t fn = first - 1;
    std::uint64_t sn = second - 1;
    while (lowBit(fn)) {
        fn >>= 1U;
        sn >>= 1U;
    }
    Bytes fr = path.front();
    Bytes sr = path.front();
    for (std::size_t i = 1; i < path.size(); ++i) {
        const Bytes& c = path[i];
        if (sn == 0) {
            return false;
        }
        if (lowBit(fn) || fn == sn) {
            fr = nodeHash(c, fr);
            sr = nodeHash(c, sr);
            while (!lowBit(fn) && fn != 0) {
                fn >>= 1U;
                sn >>= 1U;
            }
        } else {
            sr = nodeHash(sr, c);
        }
        fn >>= 1U;
        sn >>= 1U;
    }
    return fr == firstRoot && sr == secondRoot && sn == 0;
}

}  // namespace bazarish::registry
