// Bazarish project (c) 2026
#include "TestUtil.hpp"

#include <Torrents.h>

#include <cstdint>
#include <cstdio>
#include <string>

namespace {

constexpr std::size_t kPieceBytes = 262144;
constexpr std::size_t kPieces = 3;
constexpr std::size_t kSha1Bytes = 20;
constexpr std::uint64_t kMuchLater = 1000;

std::string metaInfo()
{
    const std::string pieces(kPieces * kSha1Bytes, '\x5a');
    return "d4:infod6:lengthi" + std::to_string(kPieces * kPieceBytes) + "e4:name4:clip12:piece lengthi"
        + std::to_string(kPieceBytes) + "e6:pieces" + std::to_string(pieces.size()) + ":" + pieces + "ee";
}

}  // namespace

int main()
try {
    const std::string info = metaInfo();
    i2p::torrents::Torrent torrent(info);
    CHECK(torrent.GetNumPieces() == kPieces);
    i2p::torrents::Piece& head = torrent.GetPiece(0);
    CHECK(head.GetNextBlockToRequest().second > 0);
    const std::uint64_t asked = head.GetLastActivityTimestamp();
    CHECK(head.IsRequested());

    CHECK(!torrent.ReleaseStalledHead(asked + i2p::torrents::SEQUENTIAL_HEAD_STALL_TIMEOUT + 1));
    CHECK(head.IsRequested());
    std::fprintf(stderr, "TestSequentialHead: a torrent fetched out of order keeps its head piece's requests\n");

    torrent.SetSequential(true);
    CHECK(!torrent.ReleaseStalledHead(asked + i2p::torrents::SEQUENTIAL_HEAD_STALL_TIMEOUT));
    CHECK(head.IsRequested());
    CHECK(torrent.ReleaseStalledHead(asked + i2p::torrents::SEQUENTIAL_HEAD_STALL_TIMEOUT + 1));
    CHECK(!head.IsRequested());
    CHECK(!torrent.ReleaseStalledHead(asked + i2p::torrents::SEQUENTIAL_HEAD_STALL_TIMEOUT + 1));
    std::fprintf(stderr, "TestSequentialHead: a silent head piece is freed for any peer after the stall time\n");

    CHECK(torrent.GetPiece(1).GetNextBlockToRequest().second > 0);
    CHECK(!torrent.ReleaseStalledHead(kMuchLater + asked));
    CHECK(torrent.GetPiece(1).IsRequested());
    std::fprintf(stderr, "TestSequentialHead: only the first missing piece is freed\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
