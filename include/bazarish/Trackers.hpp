// Bazarish project (c) 2026
#pragma once

#include <array>
#include <string_view>

namespace bazarish {

// Announce URLs by b32: the embedded router keeps no address book. Torrents and the catalog share them.
inline constexpr std::array<std::string_view, 5> kTrackers{
    "http://dp5ni74gdfxoqdbtppbbzcz4dmmpf3mzhfnxhrzp2pk5cefn3owa.b32.i2p/a",  // bazarish
    "http://w7tpbzncbcocrqtwwm3nezhnnsw4ozadvi2hmvzdhrqzfxfum7wa.b32.i2p/a",  // opentracker.dg2.i2p
    "http://punzipidirfqspstvzpj6gb4tkuykqp6quurj6e23bgxcxhdoe7q.b32.i2p/a",  // opentracker.r4sas.i2p
    "http://by7luzwhx733fhc5ug2o75dcaunblq2ztlshzd7qvptaoa73nqua.b32.i2p/a",  // opentracker.skank.i2p
    "http://2rv2kch37xsn2fqdz6huyevq76njop4inumscnspklh3ufo7mkwa.b32.i2p/a",  // tracker.insulaocculta.i2p
};

}  // namespace bazarish
