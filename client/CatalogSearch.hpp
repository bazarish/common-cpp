// Bazarish project (c) 2026
#pragma once

#include <bazarish/Catalog.hpp>
#include <bazarish/CatalogWire.hpp>
#include <bazarish/I2p.hpp>

#include <nlohmann/json.hpp>

#include <cstdint>
#include <functional>
#include <stop_token>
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

// The words of a text, case and diacritics folded away as the nodes' index does.
using WordsOf = std::function<std::vector<std::string>(const std::string& text)>;

// Every listing checked, those that do not answer the query, removals and older listings of one account dropped, in
// shown order with the median age.
std::vector<CatalogHit> rankHits(const std::vector<catalog::SearchAnswer>& answers,
    const std::vector<std::string>& queryTerms, const WordsOf& wordsOf, const registry::OwnerKey& registryRoot,
    std::uint64_t now);

enum class NodeOutcome {
    eAnswered,
    eFailed,
    eCut,
};

// A node cut short by the end of the search failed only if another one answered: that one shows our side works.
void noteOutcome(KnownNode& node, NodeOutcome outcome, bool anyAnswered);

// Heard addresses join at the end; a node that failed kNodeFailures times in a row leaves.
std::vector<KnownNode> keepKnown(std::vector<KnownNode> known, const std::vector<std::string>& heard);

struct CatalogSearch {
    std::vector<CatalogHit> hits;
    std::size_t asked = 0;
    std::size_t answered = 0;
    std::vector<KnownNode> known;
};

// Both are called from the search's own threads.
struct CatalogWatch {
    catalog::AskWatch step;
    std::function<void(const std::vector<CatalogHit>& hits)> found;
};

CatalogSearch searchCatalogOverI2p(i2p::Router& router, i2p::Privacy privacy, const std::string& accountLabel,
    const std::string& query, const WordsOf& wordsOf, std::vector<KnownNode> known, const CatalogWatch& watch,
    const std::stop_token& stop);

}  // namespace bazarish::client
