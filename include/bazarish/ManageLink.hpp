// Bazarish project (c) 2026
#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace bazarish {

inline constexpr char kManageLinkVersion[] = "1";

struct ManageLink {
    std::string kind;
    std::string dest;
    // The host node key fingerprint: requests are sealed to that key.
    std::string key;
    std::string invite;
};

// kind is one of kBotHostKind, kServerAdminKind, kGatewayAdminKind; an empty invite is left out.
std::string manageLink(std::string_view kind, std::string_view dest, std::string_view key, std::string_view invite);
std::optional<ManageLink> parseManageLink(const std::string& link);

}  // namespace bazarish
