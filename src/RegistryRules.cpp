// Bazarish project (c) 2026
#include "bazarish/RegistryRules.hpp"

#include <algorithm>
#include <stdexcept>

namespace bazarish::registry {

std::uint64_t priceOf(const PriceTable& prices, const std::uint8_t length)
{
    if (length == 0 || length > prices.size()) {
        throw std::invalid_argument("no name has that length");
    }
    return prices[length - 1];
}

bool isDenomination(const std::uint64_t valueUsd)
{
    return std::find(kDenominationsUsd.begin(), kDenominationsUsd.end(), valueUsd) != kDenominationsUsd.end();
}

}  // namespace bazarish::registry
