// Bazarish project (c) 2026
#pragma once

#include <bazarish/Catalog.hpp>
#include <bazarish/CatalogWire.hpp>
#include <bazarish/I2p.hpp>

#include <nlohmann/json.hpp>

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

namespace bazarish::client {

inline constexpr char kCatalogNodesState[] = "catalogNodes";

struct KnownNode {
    std::string address;
    std::size_t failures = 0;
};

nlohmann::json knownNodesJson(const std::vector<KnownNode>& nodes);
std::vector<KnownNode> knownNodesFrom(const nlohmann::json& value);

struct CatalogHit {
    catalog::CheckedListing listing;
    std::uint64_t age = 0;
};

// Every listing checked, removals and older listings of one account dropped, in shown order with the median age.
std::vector<CatalogHit> rankHits(const std::vector<catalog::SearchAnswer>& answers,
    const registry::OwnerKey& registryRoot, std::uint64_t now);

// Heard addresses join at the end; a node that failed kNodeFailures times in a row leaves.
std::vector<KnownNode> keepKnown(std::vector<KnownNode> known, const std::vector<std::string>& heard);

struct CatalogSearch {
    std::vector<CatalogHit> hits;
    std::size_t asked = 0;
    std::size_t answered = 0;
    std::vector<KnownNode> known;
};

CatalogSearch searchCatalogOverI2p(i2p::Router& router, i2p::Privacy privacy, const std::string& accountLabel,
    const std::string& query, std::vector<KnownNode> known, const std::atomic<bool>& cancelled);

}  // namespace bazarish::client
