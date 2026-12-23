// Bazarish project (c) 2026
#include <bazarish/Bytes.hpp>
#include <bazarish/I2p.hpp>

#include "TestUtil.hpp"

#include <Destination.h>
#include <I2PEndian.h>
#include <Identity.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>

namespace i2pd = ::i2p;
using namespace bazarish;

namespace {

constexpr std::uint32_t kSecondsPerDay = 24 * 60 * 60;
constexpr char kEncryptedLeaseSet[] = "5";

class Destination : public i2pd::client::ClientDestination {
public:
    using ClientDestination::ClientDestination;
    using LeaseSetDestination::CreateNewLeaseSet;
};

// The last day's key of a delegation starts with the end of that day.
Bytes movedToTomorrow(Bytes blob, const std::size_t perDay)
{
    std::uint8_t* const expires = blob.data() + blob.size() - perDay;
    htobe32buf(expires, bufbe32toh(expires) + kSecondsPerDay);
    return blob;
}

bool makesLeaseSet(const Bytes& blob)
{
    i2pd::data::PrivateKeys keys;
    CHECK(keys.FromBuffer(blob.data(), blob.size()) > 0);
    i2pd::util::Mapping params;
    params.Insert(i2pd::client::I2CP_PARAM_LEASESET_TYPE, kEncryptedLeaseSet);
    boost::asio::io_context service;
    const auto destination = std::make_shared<Destination>(service, keys, true, &params);
    destination->CreateNewLeaseSet({});
    return destination->GetLeaseSet() != nullptr;
}

}  // namespace

int main()
try {
    const bazarish::i2p::Keys master = bazarish::i2p::Keys::generate();
    const Bytes today = master.issueTransient(1).blob();
    const std::size_t perDay = master.issueTransient(2).blob().size() - today.size();
    CHECK(makesLeaseSet(today));
    CHECK(!makesLeaseSet(movedToTomorrow(today, perDay)));
    std::printf("TestLeaseSetUnsigned passed\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
