// Bazarish project (c) 2026
#pragma once

#include <array>
#include <string_view>

namespace bazarish {

// Announce URLs by b32: the embedded router keeps no address book. Torrents and the catalog share them.
inline constexpr std::array<std::string_view, 2> kTrackers{
    "http://dp5ni74gdfxoqdbtppbbzcz4dmmpf3mzhfnxhrzp2pk5cefn3owa.b32.i2p/a",  // bazarish
    "http://punzipidirfqspstvzpj6gb4tkuykqp6quurj6e23bgxcxhdoe7q.b32.i2p/a",  // opentracker.r4sas.i2p
};

}  // namespace bazarish
