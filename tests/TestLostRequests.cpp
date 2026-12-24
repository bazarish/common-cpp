// Bazarish project (c) 2026
#include "TestUtil.hpp"

#include <Crypto.h>
#include <Identity.h>
#include <TorrentsNetwork.h>
#include <TorrentsTunnel.h>

#include <openssl/sha.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_set>
#include <utility>
#include <vector>

namespace {

namespace torrents = i2p::torrents;
using Handler = torrents::TorrentsStream::Handler;
using SendBufferPtr = std::shared_ptr<i2p::stream::SendBuffer>;

constexpr std::size_t kPieceBytes = 262144;
constexpr std::size_t kPieces = 12;
constexpr std::size_t kFileBytes = kPieces * kPieceBytes;
constexpr std::size_t kByteStep = 131;
constexpr std::chrono::milliseconds kSendEvery{4};
// Any wait for a request to be asked again is at least the stall timeout.
constexpr std::chrono::seconds kNoStall{torrents::SEQUENTIAL_HEAD_STALL_TIMEOUT - 1};
// A lost request is noticed at the first status update past the stall timeout.
constexpr std::chrono::seconds kAskedAgain{torrents::SEQUENTIAL_HEAD_STALL_TIMEOUT
    + torrents::TORRENTS_STATUS_UPDATE_INTERVAL + torrents::TORRENTS_STATUS_UPDATE_INTERVAL_VARIANCE
    + 2 * torrents::TORRENTS_STATUS_UPDATE_CHECK_INTERVAL};
// BEP 3: the length, the message id, then the index of the piece.
constexpr std::size_t kIdAt = 4;
constexpr std::size_t kIndexAt = 5;
constexpr std::size_t kIndexBytes = 4;
constexpr std::uint8_t kPieceId = 7;
constexpr std::uint8_t kLostPiece = 3;

class MemoryStream final : public torrents::TorrentsStream, public std::enable_shared_from_this<MemoryStream> {
public:
    MemoryStream(boost::asio::io_context& service, const i2p::data::IdentHash& remote, const bool incoming)
        : service_(service)
        , timer_(service)
        , remote_(remote)
        , incoming_(incoming)
    {
    }

    void join(const std::shared_ptr<MemoryStream>& peer) { peer_ = peer; }
    void losePiece(const std::uint8_t piece) { lost_ = piece; }

    boost::asio::io_context& GetService() override { return service_; }
    std::optional<i2p::data::IdentHash> GetRemoteIdentHash() const override { return remote_; }
    i2p::stream::StreamStatus GetStatus() const override { return status_; }
    bool IsIncoming() const override { return incoming_; }

    void AsyncReceive(boost::asio::mutable_buffer buffer, Handler handler, int, const std::size_t minSize) override
    {
        boost::asio::post(service_, [self = shared_from_this(), buffer, handler = std::move(handler), minSize]() mutable {
            self->into_ = buffer;
            self->wanted_ = std::max<std::size_t>(1, minSize);
            self->receiver_ = std::move(handler);
            self->hand();
        });
    }

    std::size_t ReadSome(std::uint8_t* const buf, const std::size_t len) override
    {
        const std::size_t taken = std::min(len, inbox_.size());
        std::copy_n(inbox_.begin(), taken, buf);
        inbox_.erase(0, taken);
        return taken;
    }

    void AsyncSend(const std::uint8_t* const buf, const std::size_t len, Handler handler) override
    {
        Send(std::make_shared<i2p::stream::SendBuffer>(buf, len, i2p::stream::SendHandler(std::move(handler))));
    }

    void Send(SendBufferPtr buffer) override
    {
        boost::asio::post(service_, [self = shared_from_this(), buffer = std::move(buffer)]() mutable {
            self->sending_.push_back(std::move(buffer));
            if (self->sending_.size() == 1) {
                self->sendFront();
            }
        });
    }

    void Close() override
    {
        boost::asio::post(service_, [self = shared_from_this()]() {
            self->status_ = i2p::stream::eStreamStatusClosed;
            self->timer_.cancel();
            self->hand();
            if (const std::shared_ptr<MemoryStream> peer = self->peer_.lock()) {
                peer->status_ = i2p::stream::eStreamStatusClosed;
                peer->hand();
            }
        });
    }

    void AsyncClose() override { Close(); }

private:
    void hand()
    {
        if (!receiver_) {
            return;
        }
        if (inbox_.size() >= wanted_) {
            const Handler receiver = std::exchange(receiver_, nullptr);
            receiver({}, ReadSome(static_cast<std::uint8_t*>(into_.data()), into_.size()));
        } else if (status_ != i2p::stream::eStreamStatusOpen) {
            const Handler receiver = std::exchange(receiver_, nullptr);
            receiver(boost::asio::error::eof, 0);
        }
    }

    bool loses(const std::uint8_t* const message, const std::size_t length)
    {
        if (!lost_.has_value() || length <= kIndexAt + kIndexBytes || message[kIdAt] != kPieceId
            || message[kIndexAt + kIndexBytes - 1] != *lost_) {
            return false;
        }
        lost_.reset();
        return true;
    }

    void sendFront()
    {
        timer_.expires_after(kSendEvery);
        timer_.async_wait([self = shared_from_this()](const boost::system::error_code& ec) {
            if (ec) {
                self->sending_.clear();
                return;
            }
            const SendBufferPtr front = std::move(self->sending_.front());
            self->sending_.pop_front();
            const std::uint8_t* const message = front->GetRemaningBuffer();
            const std::size_t length = front->GetRemainingSize();
            const std::shared_ptr<MemoryStream> peer = self->peer_.lock();
            if (peer != nullptr && !self->loses(message, length)) {
                peer->inbox_.append(reinterpret_cast<const char*>(message), length);
                peer->hand();
            }
            if (!self->sending_.empty()) {
                self->sendFront();
            }
        });
    }

    boost::asio::io_context& service_;
    boost::asio::steady_timer timer_;
    const i2p::data::IdentHash remote_;
    const bool incoming_;
    std::weak_ptr<MemoryStream> peer_;
    std::optional<std::uint8_t> lost_;
    std::string inbox_;
    boost::asio::mutable_buffer into_;
    std::size_t wanted_ = 1;
    Handler receiver_;
    std::deque<SendBufferPtr> sending_;
    i2p::stream::StreamStatus status_ = i2p::stream::eStreamStatusOpen;
};

class MemoryNetwork final : public torrents::TorrentsNetwork {
public:
    MemoryNetwork(boost::asio::io_context& service, std::map<i2p::data::IdentHash, MemoryNetwork*>& all,
        const std::optional<std::uint8_t> lost)
        : service_(service)
        , all_(all)
        , lost_(lost)
        , identity_(i2p::data::PrivateKeys::CreateRandomKeys().GetPublic())
    {
        all_.emplace(GetIdentHash(), this);
    }

    boost::asio::io_context& GetService() override { return service_; }
    std::shared_ptr<const i2p::data::IdentityEx> GetIdentity() const override { return identity_; }

    void CreateStream(StreamHandler complete, std::shared_ptr<const i2p::client::Address> address, std::uint16_t) override
    {
        MemoryNetwork& other = *all_.at(address->identHash);
        const auto near = std::make_shared<MemoryStream>(service_, other.GetIdentHash(), false);
        const auto far = std::make_shared<MemoryStream>(service_, GetIdentHash(), true);
        near->join(far);
        far->join(near);
        if (lost_.has_value()) {
            far->losePiece(*lost_);
        }
        streams_.push_back(near);
        streams_.push_back(far);
        boost::asio::post(service_, [complete = std::move(complete), near, far, &other]() {
            other.acceptor_(far);
            complete(near);
        });
    }

    void AcceptStreams(StreamHandler acceptor) override { acceptor_ = std::move(acceptor); }
    void StopAcceptingStreams() override { acceptor_ = nullptr; }

private:
    boost::asio::io_context& service_;
    std::map<i2p::data::IdentHash, MemoryNetwork*>& all_;
    const std::optional<std::uint8_t> lost_;
    const std::shared_ptr<const i2p::data::IdentityEx> identity_;
    std::vector<std::shared_ptr<MemoryStream>> streams_;
    StreamHandler acceptor_;
};

class Held {
public:
    explicit Held(std::vector<std::uint8_t> bytes)
        : bytes_(std::move(bytes))
    {
    }

    std::shared_ptr<const torrents::TorrentStorage> storage()
    {
        return std::make_shared<const torrents::TorrentStorage>(torrents::TorrentStorage{
            [this](const std::uint64_t offset, std::uint8_t* const data, const std::size_t size) {
                const std::lock_guard<std::mutex> lock(mutex_);
                std::memcpy(data, bytes_.data() + offset, size);
                return true;
            },
            [this](const std::uint64_t offset, const std::uint8_t* const data, const std::size_t size) {
                const std::lock_guard<std::mutex> lock(mutex_);
                std::memcpy(bytes_.data() + offset, data, size);
                return true;
            }});
    }

    std::vector<std::uint8_t> bytes() const
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        return bytes_;
    }

private:
    mutable std::mutex mutex_;
    std::vector<std::uint8_t> bytes_;
};

std::string metaInfo(const std::vector<std::uint8_t>& file)
{
    std::string pieces;
    for (std::size_t at = 0; at < file.size(); at += kPieceBytes) {
        unsigned char digest[SHA_DIGEST_LENGTH];
        SHA1(file.data() + at, kPieceBytes, digest);
        pieces.append(reinterpret_cast<const char*>(digest), sizeof(digest));
    }
    return "d4:infod6:lengthi" + std::to_string(file.size()) + "e4:name4:clip12:piece lengthi"
        + std::to_string(kPieceBytes) + "e6:pieces" + std::to_string(pieces.size()) + ":" + pieces + "ee";
}

std::shared_ptr<torrents::TorrentsTunnel> tunnelOver(const std::shared_ptr<MemoryNetwork>& network)
{
    const auto tunnel = std::make_shared<torrents::TorrentsTunnel>("test", network, "", "", false, "", false);
    tunnel->Start();
    return tunnel;
}

// How long the file took to arrive, or nothing past the limit.
std::optional<std::chrono::milliseconds> fetched(const std::optional<std::uint8_t> lost, const std::chrono::seconds limit)
{
    std::vector<std::uint8_t> file(kFileBytes);
    for (std::size_t at = 0; at < file.size(); ++at) {
        file[at] = static_cast<std::uint8_t>(at / kByteStep);
    }
    Held whole(file);
    Held coming{std::vector<std::uint8_t>(kFileBytes)};
    boost::asio::io_context service;
    std::map<i2p::data::IdentHash, MemoryNetwork*> all;
    const auto seedNetwork = std::make_shared<MemoryNetwork>(service, all, std::nullopt);
    const auto fetchNetwork = std::make_shared<MemoryNetwork>(service, all, lost);
    const std::shared_ptr<torrents::TorrentsTunnel> seed = tunnelOver(seedNetwork);
    const std::shared_ptr<torrents::TorrentsTunnel> fetch = tunnelOver(fetchNetwork);
    const std::string info = metaInfo(file);
    const auto held = std::make_shared<torrents::Torrent>(info);
    held->SetStorage(whole.storage(), true);
    const auto wanted = std::make_shared<torrents::Torrent>(info);
    wanted->SetStorage(coming.storage(), false);
    wanted->SetSequential(true);
    const auto work = boost::asio::make_work_guard(service);
    std::thread runner([&service]() { service.run(); });
    const auto onService = [&service](const std::function<bool()>& ask) {
        std::promise<bool> answer;
        boost::asio::post(service, [&]() { answer.set_value(ask()); });
        return answer.get_future().get();
    };
    onService([&]() {
        seed->AddTorrent(held);
        fetch->AddTorrent(wanted);
        return true;
    });
    const bool seeding = testutil::waitFor([&]() { return onService([&]() { return held->IsComplete(); }); });
    const auto started = std::chrono::steady_clock::now();
    onService([&]() {
        std::unordered_set<i2p::data::IdentHash> peers{seedNetwork->GetIdentHash()};
        fetch->ConnectToNewPeers(wanted, peers, torrents::ePeerConnectionOriginTracker);
        return true;
    });
    std::optional<std::chrono::milliseconds> took;
    while (seeding && !took.has_value() && std::chrono::steady_clock::now() - started < limit) {
        if (onService([&]() { return wanted->GetCompletePrefix() == kFileBytes; })) {
            took = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started);
        }
        std::this_thread::sleep_for(kSendEvery);
    }
    onService([&]() {
        fetch->Stop();
        seed->Stop();
        return true;
    });
    service.stop();
    runner.join();
    CHECK(seeding);
    CHECK(!took.has_value() || coming.bytes() == file);
    return took;
}

}  // namespace

int main()
try {
    i2p::crypto::InitCrypto(false);
    const std::optional<std::chrono::milliseconds> cold = fetched(std::nullopt, kNoStall);
    CHECK(cold.has_value());
    std::fprintf(stderr, "TestLostRequests: a seed reading its pieces from disk loses no request (%lld ms)\n",
        static_cast<long long>(cold->count()));
    const std::optional<std::chrono::milliseconds> asked = fetched(kLostPiece, kAskedAgain);
    CHECK(asked.has_value());
    std::fprintf(stderr, "TestLostRequests: a request a seed never answers is asked again (%lld ms)\n",
        static_cast<long long>(asked->count()));
    return 0;
} catch (...) {
    return testutil::failed();
}
