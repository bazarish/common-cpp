// Bazarish project (c) 2026
#include "bazarish/ManageLink.hpp"

#include "bazarish/Address.hpp"
#include "bazarish/Links.hpp"
#include "bazarish/Percent.hpp"

namespace bazarish {

std::string manageLink(
    const std::string_view kind, const std::string_view dest, const std::string_view key, const std::string_view invite)
{
    std::string query = std::string(kind) + "v=" + kManageLinkVersion + "&dest=" + percentEncode(std::string(dest))
        + "&key=" + percentEncode(std::string(key));
    if (!invite.empty()) {
        query += "&invite=" + percentEncode(std::string(invite));
    }
    return webLink(query);
}

std::optional<ManageLink> parseManageLink(const std::string& link)
{
    for (const char* const kind : {kBotHostKind, kServerAdminKind, kGatewayAdminKind}) {
        const std::string query = linkQuery(link, kind);
        if (query.empty()) {
            continue;
        }
        const std::optional<std::vector<QueryField>> fields = queryFields(query);
        if (!fields.has_value()) {
            return std::nullopt;
        }
        ManageLink parsed{kind, {}, {}, {}};
        std::optional<std::string> version;
        std::optional<std::string> dest;
        std::optional<std::string> nodeKey;
        std::optional<std::string> invite;
        for (const auto& [name, written] : *fields) {
            if (name != "v" && name != "dest" && name != "key" && name != "invite") {
                continue;
            }
            std::optional<std::string>& field
                = name == "v" ? version : name == "dest" ? dest : name == "key" ? nodeKey : invite;
            if (field.has_value()) {
                return std::nullopt;
            }
            field = percentDecode(written);
        }
        parsed.dest = dest.value_or(std::string());
        parsed.key = nodeKey.value_or(std::string());
        parsed.invite = invite.value_or(std::string());
        if (version != kManageLinkVersion || parsed.dest.empty() || !isFingerprint(parsed.key)) {
            return std::nullopt;
        }
        return parsed;
    }
    return std::nullopt;
}

}  // namespace bazarish
