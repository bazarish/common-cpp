// Bazarish project (c) 2026
#pragma once

#include "bazarish/Catalog.hpp"
#include "bazarish/CatalogWire.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

struct sqlite3;

namespace bazarish::catalog {

inline constexpr std::size_t kMaxPeers = 256;

// The UTS #39 skeleton of a name after NFKC case folding.
std::string nameSkeleton(const std::string& name);

struct Peer {
    std::string address;
    std::optional<i2p::DhtNode> dht;
};

class CatalogStore {
public:
    CatalogStore(const std::filesystem::path& file, registry::OwnerKey registryRoot,
        std::size_t capacity = kCatalogMaxRecords);
    ~CatalogStore();
    CatalogStore(const CatalogStore&) = delete;
    CatalogStore& operator=(const CatalogStore&) = delete;

    PublishAnswer take(const Bytes& wire, std::uint64_t now);
    bool wants(const Item& item) const;

    Summary summary() const;
    // Past now and the clock skew, so a peer never gets a listing its own clock already calls expired.
    std::vector<Item> items(const std::vector<std::size_t>& buckets, std::uint64_t now) const;
    std::vector<Bytes> listings(const std::vector<Bytes>& accounts, std::uint64_t now) const;
    std::vector<Found> search(const std::vector<std::string>& terms, std::size_t limit, std::uint64_t now) const;
    std::size_t sweep(std::uint64_t now);
    std::size_t count() const;

    void notePeer(const Peer& peer, std::uint64_t now);
    void peerAnswered(const std::string& address, std::uint64_t now);
    void peerFailed(const std::string& address);
    void peerServedBad(const std::string& address, std::uint64_t now);
    std::vector<Peer> peers(std::size_t most, std::uint64_t now) const;

private:
    struct Database;

    std::optional<Floor> floorLocked() const;
    void toggleBucket(const Bytes& account, const Bytes& hash);
    void dropLocked(std::int64_t id, const Bytes& account, const Bytes& hash);
    void insertLocked(const CheckedListing& listing, std::uint64_t firstSeen);

    const registry::OwnerKey registryRoot_;
    const std::size_t capacity_;
    mutable std::mutex mutex_;
    std::unique_ptr<Database> db_;
    std::array<Bytes, kBuckets> buckets_;
    std::size_t count_ = 0;
};

}  // namespace bazarish::catalog
