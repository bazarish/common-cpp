// Bazarish project (c) 2026
#pragma once

#include <string>
#include <tuple>

namespace bazarish::client {

// A signed letter as its author named it: account, device, id.
using LetterKey = std::tuple<std::string, std::string, std::string>;

}  // namespace bazarish::client
