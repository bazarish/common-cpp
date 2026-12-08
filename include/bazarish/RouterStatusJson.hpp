// Bazarish project (c) 2026
#pragma once

#include "bazarish/I2p.hpp"

#include <nlohmann/json.hpp>

namespace bazarish::i2p {

nlohmann::json routerStatusJson(const RouterStatus& status);

}  // namespace bazarish::i2p
