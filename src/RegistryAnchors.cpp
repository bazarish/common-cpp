// Bazarish project (c) 2026
#include "bazarish/RegistryAnchors.hpp"

namespace bazarish::registry {

OwnerKey builtInRoot()
{
    return ownerKeyFromJson({{"c", nlohmann::json::binary(fromHex(kRootClassicalHex))},
        {"q", nlohmann::json::binary(fromHex(kRootPqHex))}});
}

}  // namespace bazarish::registry
