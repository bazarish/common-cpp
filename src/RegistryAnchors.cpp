// Bazarish project (c) 2026
#include "bazarish/RegistryAnchors.hpp"
#include "bazarish/SealedPeer.hpp"

namespace bazarish::registry {

using peer::kAddressSeparator;

OwnerKey builtInRoot()
{
    return ownerKeyFromJson({{"c", nlohmann::json::binary(fromHex(kRootClassicalHex))},
        {"q", nlohmann::json::binary(fromHex(kRootPqHex))}});
}

std::string masterPeerAddress()
{
    return std::string(kMasterAddress) + kAddressSeparator + kMasterFingerprint;
}

std::vector<std::string> builtInHosts()
{
    std::vector<std::string> hosts{masterPeerAddress()};
    hosts.insert(hosts.end(), std::begin(kRelayAddresses), std::end(kRelayAddresses));
    return hosts;
}

}  // namespace bazarish::registry
