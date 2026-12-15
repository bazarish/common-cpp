// Bazarish project (c) 2026
#include "bazarish/SparseMerkle.hpp"
#include "bazarish/Crypto.hpp"

#include <algorithm>
#include <array>
#include <iterator>
#include <stdexcept>

namespace {

using bazarish::Bytes;
using bazarish::registry::kSparseDepth;
using bazarish::registry::kSparseKeyBytes;

constexpr unsigned char kLeafPrefix = 0x00;
constexpr unsigned char kNodePrefix = 0x01;
constexpr unsigned char kEmptyPrefix = 0x02;
constexpr std::size_t kBitsPerByte = 8;
constexpr unsigned kTopBit = 0x80;

Bytes nodeHash(const Bytes& left, const Bytes& right)
{
    Bytes input(1 + left.size() + right.size());
    input[0] = kNodePrefix;
    std::copy(left.begin(), left.end(), input.begin() + 1);
    std::copy(right.begin(), right.end(), input.begin() + 1 + static_cast<std::ptrdiff_t>(left.size()));
    return bazarish::keyDigest(input);
}

bool bitAt(const Bytes& bits, const std::size_t index)
{
    return (bits[index / kBitsPerByte] & (kTopBit >> (index % kBitsPerByte))) != 0;
}

void setBit(Bytes& bits, const std::size_t index, const bool value)
{
    const unsigned char mask = static_cast<unsigned char>(kTopBit >> (index % kBitsPerByte));
    if (value) {
        bits[index / kBitsPerByte] |= mask;
    } else {
        bits[index / kBitsPerByte] &= static_cast<unsigned char>(~mask);
    }
}

void requireKey(const Bytes& key)
{
    if (key.size() != kSparseKeyBytes) {
        throw std::invalid_argument("a state key is " + std::to_string(kSparseKeyBytes) + " bytes");
    }
}

Bytes bound(const Bytes& key, const std::size_t depth, const bool fill)
{
    Bytes out = key;
    for (std::size_t i = depth; i < kSparseDepth; ++i) {
        setBit(out, i, fill);
    }
    return out;
}

std::string cacheKey(const std::size_t depth, const Bytes& key)
{
    const Bytes prefix = bound(key, depth, false);
    std::string out(1, static_cast<char>(depth / kBitsPerByte));
    out.push_back(static_cast<char>(depth % kBitsPerByte));
    out.append(prefix.begin(), prefix.begin() + static_cast<std::ptrdiff_t>((depth + kBitsPerByte - 1) / kBitsPerByte));
    return out;
}

std::string asKey(const Bytes& key)
{
    return std::string(key.begin(), key.end());
}

Bytes asBytes(const std::string& key)
{
    return Bytes(key.begin(), key.end());
}

Bytes foldUp(const Bytes& key, const Bytes& leafHash, const std::size_t depth)
{
    Bytes hash = leafHash;
    for (std::size_t level = kSparseDepth; level > depth; --level) {
        const Bytes& empty = bazarish::registry::sparseEmptyHash(kSparseDepth - level);
        hash = bitAt(key, level - 1) ? nodeHash(empty, hash) : nodeHash(hash, empty);
    }
    return hash;
}

std::array<Bytes, kSparseDepth + 1> emptyHashes()
{
    std::array<Bytes, kSparseDepth + 1> out;
    out[0] = bazarish::keyDigest(Bytes{kEmptyPrefix});
    for (std::size_t height = 1; height <= kSparseDepth; ++height) {
        out[height] = nodeHash(out[height - 1], out[height - 1]);
    }
    return out;
}

}  // namespace

namespace bazarish::registry {

Bytes sparseLeafHash(const Bytes& key, const Bytes& leaf)
{
    requireKey(key);
    Bytes input(1 + key.size() + leaf.size());
    input[0] = kLeafPrefix;
    std::copy(key.begin(), key.end(), input.begin() + 1);
    std::copy(leaf.begin(), leaf.end(), input.begin() + 1 + static_cast<std::ptrdiff_t>(key.size()));
    return keyDigest(input);
}

const Bytes& sparseEmptyHash(const std::size_t height)
{
    static const std::array<Bytes, kSparseDepth + 1> hashes = emptyHashes();
    return hashes.at(height);
}

void SparseTree::forget(const Bytes& key)
{
    for (std::size_t depth = 0; depth < kSparseDepth; ++depth) {
        cache_.erase(cacheKey(depth, key));
    }
}

void SparseTree::set(const Bytes& key, const Bytes& leafHash)
{
    requireKey(key);
    forget(key);
    leaves_[asKey(key)] = leafHash;
}

void SparseTree::erase(const Bytes& key)
{
    requireKey(key);
    forget(key);
    leaves_.erase(asKey(key));
}

std::optional<Bytes> SparseTree::leafHash(const Bytes& key) const
{
    requireKey(key);
    const auto found = leaves_.find(asKey(key));
    if (found == leaves_.end()) {
        return std::nullopt;
    }
    return found->second;
}

std::size_t SparseTree::size() const
{
    return leaves_.size();
}

Bytes SparseTree::node(const std::size_t depth, const Iterator begin, const Iterator end) const
{
    if (begin == end) {
        return sparseEmptyHash(kSparseDepth - depth);
    }
    if (std::next(begin) == end) {
        return foldUp(asBytes(begin->first), begin->second, depth);
    }
    const Bytes first = asBytes(begin->first);
    const std::string id = cacheKey(depth, first);
    if (const auto cached = cache_.find(id); cached != cache_.end()) {
        return cached->second;
    }
    Bytes rightStart = bound(first, depth, false);
    setBit(rightStart, depth, true);
    const Iterator middle = leaves_.lower_bound(asKey(rightStart));
    Bytes hash = nodeHash(node(depth + 1, begin, middle), node(depth + 1, middle, end));
    cache_.emplace(id, hash);
    return hash;
}

Bytes SparseTree::root() const
{
    return node(0, leaves_.begin(), leaves_.end());
}

SparseProof SparseTree::prove(const Bytes& key) const
{
    requireKey(key);
    SparseProof proof{Bytes(kSparseKeyBytes, 0), {}};
    for (std::size_t depth = 0; depth < kSparseDepth; ++depth) {
        Bytes sibling = bound(key, depth + 1, false);
        setBit(sibling, depth, !bitAt(key, depth));
        const Iterator begin = leaves_.lower_bound(asKey(sibling));
        const Iterator end = leaves_.upper_bound(asKey(bound(sibling, depth + 1, true)));
        if (begin == end) {
            setBit(proof.empty, depth, true);
        } else {
            proof.siblings.push_back(node(depth + 1, begin, end));
        }
    }
    return proof;
}

Bytes sparseRootOf(const Bytes& key, const std::optional<Bytes>& leafHash, const SparseProof& proof)
{
    requireKey(key);
    if (proof.empty.size() != kSparseKeyBytes) {
        throw std::invalid_argument("a state proof names every level");
    }
    std::size_t present = 0;
    for (std::size_t depth = 0; depth < kSparseDepth; ++depth) {
        if (!bitAt(proof.empty, depth)) {
            ++present;
        }
    }
    if (present != proof.siblings.size()) {
        throw std::invalid_argument("a state proof's siblings do not match its map");
    }
    Bytes hash = leafHash.value_or(sparseEmptyHash(0));
    std::size_t next = proof.siblings.size();
    for (std::size_t level = kSparseDepth; level > 0; --level) {
        const std::size_t depth = level - 1;
        const Bytes& sibling = bitAt(proof.empty, depth) ? sparseEmptyHash(kSparseDepth - level)
                                                         : proof.siblings[--next];
        hash = bitAt(key, depth) ? nodeHash(sibling, hash) : nodeHash(hash, sibling);
    }
    return hash;
}

}  // namespace bazarish::registry
