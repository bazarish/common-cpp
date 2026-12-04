// Bazarish project (c) 2026
#pragma once

#include "Client.hpp"
#include "ResolverConfig.hpp"

#include <bazarish/Bytes.hpp>

#include <cstdint>
#include <string>

namespace bazarish::client {

inline constexpr char kChannelOp[] = "channel";
inline constexpr char kSealedOp[] = "sealed";

// One request through the resolver's sealed channel. The checked channel key is held per resolver
// while its delegation lasts and the resolver knows it; past either it is fetched anew.
FetchOutcome askResolver(const ResolverCoordinate& resolver, const FetchTransport& transport,
    const std::string& op, const Bytes& body, std::int64_t now);

}  // namespace bazarish::client
