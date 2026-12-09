// Bazarish project (c) 2026
#include "bazarish/RegistryAnchors.hpp"

namespace bazarish::registry {

OwnerKey builtInRoot()
{
    return ownerKeyFromJson({{"c", nlohmann::json::binary(fromHex(kRootClassicalHex))},
        {"q", nlohmann::json::binary(fromHex(kRootPqHex))}});
}

std::vector<std::string> builtInHosts()
{
    std::vector<std::string> hosts{kMasterAddress};
    hosts.insert(hosts.end(), std::begin(kRelayAddresses), std::end(kRelayAddresses));
    return hosts;
}

}  // namespace bazarish::registry
