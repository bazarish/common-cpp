// Bazarish project (c) 2026
#include "bazarish/GatewayProtocol.hpp"

#include "TestUtil.hpp"

#include <set>
#include <string>
#include <thread>
#include <vector>

using namespace bazarish;
using namespace bazarish::gateway;

namespace {

const std::vector<FrameType> kAllTypes = {FrameType::eHello, FrameType::eReady, FrameType::eOk,
    FrameType::eError, FrameType::eResume, FrameType::eAttach, FrameType::eEndpointCreate,
    FrameType::eEndpointStop, FrameType::eEndpointStatus, FrameType::eEndpointLost,
    FrameType::eEndpointRenew, FrameType::eEndpointDelegate, FrameType::eLeaseSetRefresh,
    FrameType::eStreamOpen,
    FrameType::eStreamOpened, FrameType::eStreamInbound, FrameType::eStreamData,
    FrameType::eStreamCredit, FrameType::eStreamClose, FrameType::eStreamReset,
    FrameType::eRawSend, FrameType::eRawRecv, FrameType::eTorrentsOpen, FrameType::eTorrentsStop,
    FrameType::eTorrentAdd, FrameType::eTorrentConnect, FrameType::eTorrentFindPeers, FrameType::eTorrentDhtPeer,
    FrameType::eTorrentRemove, FrameType::eTorrentStates, FrameType::eStorageRead, FrameType::eStorageData,
    FrameType::eStorageWrite, FrameType::eStorageDone};

const std::vector<Fault> kAllFaults = {Fault::eVersion, Fault::eBadFrame, Fault::eUnknownId,
    Fault::eNoEndpoint, Fault::eUnsupported, Fault::eRefused, Fault::eUnreachable, Fault::eTimeout,
    Fault::eClosed, Fault::eWrongLane, Fault::eInternal};

Frame roundTrip(const Bytes& wire)
{
    return decode(wire);
}

}  // namespace

int main()
try {
    std::set<std::string> names;
    for (const FrameType type : kAllTypes) {
        const std::string name(frameTypeName(type));
        CHECK(!name.empty());
        CHECK(name != "unknown");
        CHECK(names.insert(name).second);
        const std::optional<FrameType> back
            = frameTypeFromByte(static_cast<std::uint8_t>(type));
        CHECK(back.has_value());
        CHECK(back.value() == type);
    }
    CHECK(!frameTypeFromByte(0x00).has_value());
    CHECK(!frameTypeFromByte(0x17).has_value());
    CHECK(!frameTypeFromByte(0x4C).has_value());

    {
        StorageWrite write;
        write.host = 6;
        write.infoHash.fill(0xAB);
        write.offset = 0x0102030405060708ULL;
        write.data = Bytes(kStorageChunkBytes, 'w');
        const Bytes wire = encodeStorageWrite(9, write);
        CHECK(wire.size() == kMaxFrameBytes);
        const StorageWrite back = decodeStorageWrite(roundTrip(wire));
        CHECK(back.host == write.host && back.infoHash == write.infoHash && back.offset == write.offset
            && back.data == write.data);
        write.data.push_back('x');
        CHECK_THROWS(encodeStorageWrite(9, write));
    }
    {
        i2p::TorrentState state;
        state.infoHash.fill(0x5C);
        state.name = "report.bin";
        state.length = 1000;
        state.left = 250;
        state.prefix = 500;
        state.uploaded = 7;
        state.downloaded = 750;
        state.downloadRate = 3;
        state.uploadRate = 4;
        state.connections = 2;
        state.peers = {{"seed.b32.i2p", 7, 7}, {"leech.b32.i2p", 2, 7}};
        state.swarmSeeders = 5;
        state.swarmLeechers = 9;
        state.phase = i2p::TorrentPhase::eDownloading;
        state.error = "none";
        const i2p::TorrentState back = torrentStateFromJson(torrentStateJson(state));
        CHECK(back.infoHash == state.infoHash && back.name == state.name && back.length == state.length
            && back.left == state.left && back.prefix == state.prefix && back.uploaded == state.uploaded
            && back.downloaded == state.downloaded && back.downloadRate == state.downloadRate
            && back.uploadRate == state.uploadRate && back.connections == state.connections
            && back.peers == state.peers && back.swarmSeeders == state.swarmSeeders
            && back.swarmLeechers == state.swarmLeechers && back.phase == state.phase && back.error == state.error);
        nlohmann::json odd = torrentStateJson(state);
        odd["phase"] = "dancing";
        CHECK_THROWS(torrentStateFromJson(odd));
        state.name = "Dok\xE4ment\xC3";
        const std::vector<Bytes> sent = encodeJsonParts(FrameType::eTorrentStates, 3, torrentStateJson(state));
        CHECK(torrentStateFromJson(bodyJson(decode(sent.back()))).name == "Dok\xEF\xBF\xBDment\xEF\xBF\xBD");
    }
    {
        const nlohmann::json small = {{"infohash", "ab"}};
        CHECK(encodeJsonParts(FrameType::eTorrentAdd, 6, small).size() == 1);
        const nlohmann::json big = {{"torrent", std::string(2 * kMaxFrameBytes + 1, 'x')}};
        const std::vector<Bytes> frames = encodeJsonParts(FrameType::eTorrentAdd, 6, big);
        CHECK(frames.size() == 3);
        FrameJoin join;
        for (std::size_t i = 0; i + 1 < frames.size(); ++i) {
            CHECK(frames[i].size() <= kMaxFrameBytes && decode(frames[i]).type == FrameType::ePart);
            CHECK(!join.take(decode(frames[i])).has_value());
        }
        const std::optional<Frame> whole = join.take(decode(frames.back()));
        CHECK(whole.has_value() && whole->type == FrameType::eTorrentAdd && whole->ref == 6 && bodyJson(*whole) == big);
        const std::optional<Frame> next = join.take(decode(encodeJson(FrameType::eOk, 6, small)));
        CHECK(next.has_value() && bodyJson(*next) == small);
        FrameJoin full;
        const Bytes part = encode(FrameType::ePart, 8, Bytes(kMaxBodyBytes, 'x'));
        for (std::size_t held = 0; held + kMaxBodyBytes <= kMaxJoinedBytes; held += kMaxBodyBytes) {
            CHECK(!full.take(decode(part)).has_value());
        }
        CHECK_THROWS(full.take(decode(part)));
        full.clear();
        CHECK(!full.take(decode(part)).has_value());
        const std::optional<Frame> fresh = full.take(decode(encodeJson(FrameType::eOk, 6, small)));
        CHECK(fresh.has_value() && bodyJson(*fresh) == small);
        FrameJoin raw;
        CHECK(!raw.take(decode(encode(FrameType::ePart, 10, Bytes(kMaxBodyBytes, 'x')))).has_value());
        CHECK_THROWS(raw.take(decode(encodeRawSend(10, "peer.b32.i2p", Bytes{1, 2}))));
    }
    CHECK(!frameTypeFromByte(0xFF).has_value());

    std::set<std::string> faultNames;
    for (const Fault fault : kAllFaults) {
        const std::string name(faultName(fault));
        CHECK(!name.empty());
        CHECK(faultNames.insert(name).second);
    }

    const Bytes empty = encode(FrameType::eHello, 0x01020304);
    CHECK(empty.size() == kFrameHeaderBytes);
    CHECK(empty[0] == static_cast<unsigned char>(FrameType::eHello));
    CHECK(empty[1] == 0x01);
    CHECK(empty[2] == 0x02);
    CHECK(empty[3] == 0x03);
    CHECK(empty[4] == 0x04);
    const Frame decodedEmpty = roundTrip(empty);
    CHECK(decodedEmpty.type == FrameType::eHello);
    CHECK(decodedEmpty.ref == 0x01020304);
    CHECK(decodedEmpty.body.empty());

    const Bytes payload(kMaxBodyBytes, 0xA5);
    const Bytes full = encode(FrameType::eStreamData, 8, payload);
    CHECK(full.size() == kMaxFrameBytes);
    const Frame decodedFull = roundTrip(full);
    CHECK(decodedFull.body == payload);

    const Bytes tooLong(kMaxBodyBytes + 1, 0);
    CHECK_THROWS(encode(FrameType::eStreamData, 8, tooLong));
    Bytes oversized = full;
    oversized.push_back(0);
    CHECK_THROWS(decode(oversized));

    CHECK_THROWS(decode(ByteView(empty).first(kFrameHeaderBytes - 1)));
    Bytes unknownType = empty;
    unknownType[0] = 0x7F;
    CHECK_THROWS(decode(unknownType));

    const nlohmann::json body = {{"version", kProtocolVersion}, {"resumed", true}};
    const Frame ready = roundTrip(encodeJson(FrameType::eReady, 3, body));
    CHECK(bodyJson(ready) == body);
    const std::string notADocument = "[1,2,3]";
    const Frame array = roundTrip(
        encode(FrameType::eReady, 3, viewOf(notADocument)));
    CHECK_THROWS(bodyJson(array));
    const std::string broken = "{\"a\":";
    const Frame malformed
        = roundTrip(encode(FrameType::eReady, 3, viewOf(broken)));
    CHECK_THROWS(bodyJson(malformed));
    CHECK_THROWS(bodyJson(decodedFull));

    const Frame credit = roundTrip(encodeCredit(6, kStreamWindowBytes));
    CHECK(credit.type == FrameType::eStreamCredit);
    CHECK(credit.ref == 6);
    CHECK(decodeCredit(credit) == kStreamWindowBytes);
    Frame shortCredit = credit;
    shortCredit.body.pop_back();
    CHECK_THROWS(decodeCredit(shortCredit));
    CHECK_THROWS(decodeCredit(ready));

    const std::string host = "ukeu3k5oycgaauneqgtnvselmt4yemvoilkln7jpvamvfx7dnkdq.b32.i2p";
    const Bytes media = {0xDE, 0xAD, 0xBE, 0xEF};
    const Frame raw = roundTrip(encodeRawSend(4, host, media));
    CHECK(raw.type == FrameType::eRawSend);
    CHECK(raw.ref == 4);
    const RawSend sent = decodeRawSend(raw);
    CHECK(sent.host == host);
    CHECK(sent.payload == media);

    const Frame bare = roundTrip(encodeRawSend(4, host, {}));
    CHECK(decodeRawSend(bare).host == host);
    CHECK(decodeRawSend(bare).payload.empty());
    CHECK_THROWS(encodeRawSend(4, std::string(), media));
    Frame truncated = raw;
    truncated.body.resize(3);
    CHECK_THROWS(decodeRawSend(truncated));
    CHECK_THROWS(decodeRawSend(ready));

    Ids client(false);
    Ids gateway(true);
    std::set<std::uint32_t> issued;
    for (int i = 0; i < 100; ++i) {
        const std::uint32_t mine = client.next();
        const std::uint32_t theirs = gateway.next();
        CHECK(mine % 2 == 0);
        CHECK(theirs % 2 == 1);
        CHECK(mine != 0);
        CHECK(issued.insert(mine).second);
        CHECK(issued.insert(theirs).second);
    }

    {
        constexpr int kCallers = 8;
        constexpr int kPerCaller = 10000;
        Ids shared(false);
        std::vector<std::vector<std::uint32_t>> drawn(kCallers);
        std::vector<std::thread> callers;
        for (int caller = 0; caller < kCallers; ++caller) {
            callers.emplace_back([&shared, &mine = drawn[caller]]() {
                for (int i = 0; i < kPerCaller; ++i) {
                    mine.push_back(shared.next());
                }
            });
        }
        for (std::thread& caller : callers) {
            caller.join();
        }
        std::set<std::uint32_t> distinct;
        for (const std::vector<std::uint32_t>& mine : drawn) {
            distinct.insert(mine.begin(), mine.end());
        }
        CHECK(distinct.size() == static_cast<std::size_t>(kCallers) * kPerCaller);
    }

    std::printf("TestGatewayProtocol ok\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
