// Bazarish project (c) 2026
#pragma once

#include "bazarish/Address.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

namespace bazarish::registry {

inline constexpr std::uint64_t kDaySeconds = 24 * 60 * 60;
inline constexpr std::uint64_t kYearSeconds = 365 * kDaySeconds;
inline constexpr std::uint64_t kClockSkewSeconds = 5 * 60;
inline constexpr std::uint64_t kFreezeSeconds = 30 * kDaySeconds;
inline constexpr std::uint64_t kMaxPrepaidYears = 2;
inline constexpr std::uint64_t kOfferMaxSeconds = 7 * kDaySeconds;
inline constexpr std::uint64_t kKeyIssueSeconds = kYearSeconds;
inline constexpr std::uint64_t kKeyAcceptSeconds = 3 * kYearSeconds;
inline constexpr std::uint64_t kKeyNoticeSeconds = 30 * kDaySeconds;
inline constexpr std::uint64_t kTokenRefreshLeadSeconds = 2 * kYearSeconds + 90 * kDaySeconds;
inline constexpr std::uint64_t kCellIdleSeconds = kKeyIssueSeconds + kKeyAcceptSeconds;
inline constexpr std::uint64_t kCellFeeUsd = 10;
inline constexpr std::array<std::uint64_t, 10> kDenominationsUsd = {1, 2, 5, 10, 20, 50, 100, 200, 500, 1000};

inline constexpr std::uint64_t kFirstRulesVersion = 1;
inline constexpr std::uint64_t kKnownRulesVersion = 1;
inline constexpr std::size_t kNameLengths = kAliasMaxLength;
using PriceTable = std::array<std::uint64_t, kNameLengths>;
// USD per year by name length, 1 to 16.
inline constexpr PriceTable kFirstPrices = {1500, 1000, 500, 100, 25, 10, 5, 5, 5, 5, 5, 5, 5, 5, 5, 1};

constexpr bool prepaidWithin(const std::uint64_t expiresAt, const std::uint64_t now)
{
    return expiresAt <= now + kMaxPrepaidYears * kYearSeconds;
}

std::uint64_t priceOf(const PriceTable& prices, std::uint8_t length);
bool isDenomination(std::uint64_t valueUsd);

}  // namespace bazarish::registry
