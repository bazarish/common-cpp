// Bazarish project (c) 2026
#pragma once

#include "bazarish/Address.hpp"
#include "bazarish/Bytes.hpp"
#include "bazarish/Crypto.hpp"
#include "bazarish/Limits.hpp"
#include "bazarish/RegistryKeys.hpp"

#include <nlohmann/json.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace bazarish::catalog {

inline constexpr std::uint64_t kListingVersion = 1;
inline constexpr char kListingDomain[] = "bazarish catalog listing v1";
inline constexpr char kPowDomain[] = "bazarish catalog pow v1";

inline constexpr std::uint64_t kDaySeconds = 24 * 60 * 60;
inline constexpr std::size_t kListingMaxBytes = 64 * 1024;
inline constexpr std::size_t kNameMaxChars = 64;
inline constexpr std::size_t kAboutMaxChars = kStatusMaxChars;
inline constexpr std::size_t kAboutMaxBytes = kStatusMaxBytes;
inline constexpr std::size_t kMaxAliases = 5;
inline constexpr std::size_t kPowMinZeroBytes = 3;
inline constexpr std::uint64_t kListingLifetimeSeconds = 3 * kDaySeconds;
inline constexpr std::uint64_t kRemovalKeepSeconds = 7 * kDaySeconds;
inline constexpr std::uint64_t kMinReissueSeconds = 60 * 60;
inline constexpr std::uint64_t kClockSkewSeconds = 5 * 60;
inline constexpr std::uint64_t kAliasProofMaxAgeSeconds = 2 * kDaySeconds;
inline constexpr std::size_t kCatalogMaxRecords = 210'000;

class BadListing : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class EarlyListing : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

enum class Kind { eBot, eGroup };

std::string kindName(Kind kind);

struct ListingBody {
    Kind kind = Kind::eBot;
    std::string name;
    std::string about;
    std::string invite;
    std::vector<AliasQuery> aliases;
    std::uint64_t seq = 0;
    std::uint64_t issuedAt = 0;
    bool removed = false;
};

struct AliasProof {
    std::size_t head = 0;
    nlohmann::json proof;
    std::optional<Bytes> leaf;
};

struct ListingParts {
    ListingBody body;
    std::uint64_t nonce = 0;
    std::vector<Bytes> heads;
    std::vector<AliasProof> proofs;
};

Bytes powDigest(const Bytes& fingerprintRaw, std::uint64_t nonce);
std::size_t leadingZeroBytes(const Bytes& digest);
std::optional<std::uint64_t> minePow(const Bytes& fingerprintRaw, std::size_t zeroBytes, const std::function<bool()>& stop);

Bytes issueListing(const Identity& root, const ListingParts& parts);

struct CheckedListing {
    Bytes wire;
    Bytes hash;
    std::string fingerprint;
    Bytes fingerprintRaw;
    ListingBody body;
    Bytes pow;
    std::uint64_t aliasWeight = 0;
};

// The heads and proofs of parts.body.aliases from a registry's slot answers, one per alias in that order.
void attachAliasProofs(ListingParts& parts, const std::vector<Bytes>& slotAnswers);

CheckedListing checkListing(const Bytes& wire, const registry::OwnerKey& registryRoot, std::uint64_t now);

std::uint64_t expiresAt(const ListingBody& body);
std::uint64_t aliasWeightOf(const std::vector<AliasQuery>& aliases);

struct KeptKey {
    std::uint64_t aliasWeight = 0;
    Bytes pow;
    Bytes account;
};

KeptKey keptKeyOf(const CheckedListing& listing);
// Whether a stays when a full catalog has room for only one of the two.
bool keptBefore(const KeptKey& a, const KeptKey& b);

struct Held {
    std::uint64_t seq = 0;
    Bytes hash;
    std::uint64_t issuedAt = 0;
};

enum class Arrival { eNewer, eSame, eOlder, eTooSoon };

Arrival compareArrival(const Held& held, const CheckedListing& arrived);

}  // namespace bazarish::catalog
