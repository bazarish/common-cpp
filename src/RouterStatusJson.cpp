// Bazarish project (c) 2026
#include "bazarish/RouterStatusJson.hpp"

namespace bazarish::i2p {

namespace {

nlohmann::json networkJson(const std::optional<NetworkState>& state)
{
    if (!state) {
        return nullptr;
    }
    return {{"status", state->status}, {"testing", state->testing}, {"error", state->error}};
}

}  // namespace

nlohmann::json routerStatusJson(const RouterStatus& status)
{
    nlohmann::json addresses = nlohmann::json::array();
    for (const RouterAddress& address : status.addresses) {
        addresses.push_back({{"transport", address.transport}, {"host", address.host}, {"port", address.port},
            {"v6", address.v6}, {"published", address.published}});
    }
    nlohmann::json services = nlohmann::json::array();
    for (const ClientService& service : status.services) {
        nlohmann::json sessions = nlohmann::json::array();
        for (const ServiceSession& session : service.sessions) {
            sessions.push_back({{"id", session.id}, {"host", session.host}});
        }
        services.push_back({{"name", service.name}, {"address", service.address}, {"port", service.port},
            {"sessions", std::move(sessions)}});
    }
    return {
        {"ident", status.ident},
        {"caps", status.caps},
        {"version", status.version},
        {"uptimeSeconds", status.uptimeSeconds},
        {"v4", networkJson(status.v4)},
        {"v6", networkJson(status.v6)},
        {"floodfill", status.floodfill},
        {"acceptsTransit", status.acceptsTransit},
        {"addresses", std::move(addresses)},
        {"traffic",
            {{"receivedBytes", status.receivedBytes}, {"sentBytes", status.sentBytes},
                {"transitBytes", status.transitBytes}, {"receivedRate", status.receivedRate},
                {"sentRate", status.sentRate}, {"transitRate", status.transitRate}}},
        {"tunnelSuccessPercent", status.tunnelSuccessPercent},
        {"netDb", {{"routers", status.knownRouters}, {"floodfills", status.floodfills}, {"leaseSets", status.leaseSets}}},
        {"tunnels",
            {{"inbound", status.inboundTunnels}, {"outbound", status.outboundTunnels},
                {"transit", status.transitTunnels}}},
        {"sessions", {{"ntcp2", status.ntcp2Sessions}, {"ssu2", status.ssu2Sessions}}},
        {"services", std::move(services)},
    };
}

}  // namespace bazarish::i2p
