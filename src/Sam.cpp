// Bazarish project (c) 2026
#include "bazarish/Sam.hpp"

#include "bazarish/Bytes.hpp"
#include "bazarish/I2pAddress.hpp"
#include "bazarish/Log.hpp"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <condition_variable>
#include <cstring>
#include <map>
#include <mutex>
#include <sstream>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>

namespace bazarish::sam {

namespace {

constexpr int kEd25519SignatureType = 7;

// The NETDB_STORE_TYPE value for i2cp.leaseSetType.
constexpr int kEncryptedLeaseSetType = 5;
constexpr int kStandardLeaseSetType = 3;
// I2P proposal 123: lease-set client authorisation by X25519.
constexpr int kLeaseSetAuthTypeDh = 1;

constexpr std::size_t kMaxReplyLineBytes = 8192;

constexpr char kHelloCommand[] = "HELLO VERSION MIN=3.1 MAX=3.3\n";
constexpr char kHelloReply[] = "HELLO REPLY";

constexpr int kControlIoTimeoutSeconds = 240;
constexpr int kProbeIoTimeoutSeconds = 20;

constexpr std::string_view kPing = "PING";
constexpr std::string_view kPong = "PONG";

// i2pd drops anything larger rather than fragmenting it.
constexpr std::size_t kMaxDatagramBytes = 32768;

constexpr int kMillisecondsPerSecond = 1000;

constexpr const char* kDatagramHeaderVersion = "3.0";

constexpr const char* kTransientDestination = "TRANSIENT";

constexpr std::uint32_t kLoopbackFirstOctet = 127;

#ifdef _WIN32

void ensureSockets()
{
    struct Winsock {
        Winsock()
        {
            WSADATA data{};
            if (WSAStartup(MAKEWORD(2, 2), &data) != 0) {
                throw Error(Result::eI2pError, "SAM: no socket library");
            }
        }
        ~Winsock() { WSACleanup(); }
    };
    static const Winsock started;
}

constexpr Socket kInvalidSocket = static_cast<Socket>(INVALID_SOCKET);

using NativeSocket = SOCKET;

constexpr int kNoSignal = 0;

void quietenSignals(Socket) { }

void setBlocking(const Socket socket, const bool blocking)
{
    u_long nonBlocking = blocking ? 0 : 1;
    if (::ioctlsocket(static_cast<SOCKET>(socket), FIONBIO, &nonBlocking) != 0) {
        throw Error(Result::eI2pError, "SAM: could not set the socket's blocking mode");
    }
}

void closeSocket(const Socket socket) { ::closesocket(static_cast<SOCKET>(socket)); }

void interruptSocket(const Socket socket) { ::shutdown(static_cast<SOCKET>(socket), SD_BOTH); }

bool resetByPeer()
{
    const int error = ::WSAGetLastError();
    return error == WSAECONNRESET || error == WSAECONNABORTED;
}

std::ptrdiff_t socketRead(const Socket socket, void* const buffer, const std::size_t size)
{
    return ::recv(static_cast<SOCKET>(socket), static_cast<char*>(buffer),
        static_cast<int>(size), 0);
}

std::ptrdiff_t socketWrite(const Socket socket, const void* const data, const std::size_t size)
{
    return ::send(static_cast<SOCKET>(socket), static_cast<const char*>(data),
        static_cast<int>(size), kNoSignal);
}

void setTimeoutOption(const Socket socket, const int option, const int seconds)
{
    const DWORD milliseconds = static_cast<DWORD>(seconds * kMillisecondsPerSecond);
    if (::setsockopt(static_cast<SOCKET>(socket), SOL_SOCKET, option,
            reinterpret_cast<const char*>(&milliseconds), sizeof milliseconds)
        != 0) {
        throw Error(Result::eI2pError, "SAM: could not set socket timeouts");
    }
}

bool socketReadable(const Socket socket, const int timeoutMs)
{
    WSAPOLLFD watched{};
    watched.fd = static_cast<SOCKET>(socket);
    watched.events = POLLRDNORM;
    return ::WSAPoll(&watched, 1, timeoutMs) > 0;
}

std::size_t socketSendQueue(Socket)
{
    return 0;
}

#else

void ensureSockets() {}

constexpr Socket kInvalidSocket = -1;

using NativeSocket = int;

void closeSocket(const Socket socket) { ::close(static_cast<int>(socket)); }

void interruptSocket(const Socket socket) { ::shutdown(static_cast<int>(socket), SHUT_RDWR); }

bool resetByPeer()
{
    return errno == ECONNRESET;
}

// A gone peer must not raise SIGPIPE: Linux carries the flag on the call, the BSDs on the socket.
#ifdef MSG_NOSIGNAL
constexpr int kNoSignal = MSG_NOSIGNAL;
#else
constexpr int kNoSignal = 0;
#endif

void quietenSignals([[maybe_unused]] const Socket socket)
{
#ifdef SO_NOSIGPIPE
    const int wanted = 1;
    if (::setsockopt(static_cast<int>(socket), SOL_SOCKET, SO_NOSIGPIPE, &wanted, sizeof(wanted))
        != 0) {
        throw Error(Result::eI2pError, "SAM: socket would still signal on a closed peer");
    }
#endif
}

void setBlocking(const Socket socket, const bool blocking)
{
    const int flags = ::fcntl(static_cast<int>(socket), F_GETFL, 0);
    if (flags < 0
        || ::fcntl(static_cast<int>(socket), F_SETFL,
               blocking ? (flags & ~O_NONBLOCK) : (flags | O_NONBLOCK))
            != 0) {
        throw Error(Result::eI2pError, "SAM: could not set the socket's blocking mode");
    }
}

std::ptrdiff_t socketRead(const Socket socket, void* const buffer, const std::size_t size)
{
    return ::recv(static_cast<int>(socket), buffer, size, 0);
}

std::ptrdiff_t socketWrite(const Socket socket, const void* const data, const std::size_t size)
{
    return ::send(static_cast<int>(socket), data, size, kNoSignal);
}

void setTimeoutOption(const Socket socket, const int option, const int seconds)
{
    timeval timeout{};
    timeout.tv_sec = seconds;
    if (::setsockopt(static_cast<int>(socket), SOL_SOCKET, option, &timeout, sizeof(timeout))
        != 0) {
        throw Error(Result::eI2pError, "SAM: could not set socket timeouts");
    }
}

bool socketReadable(const Socket socket, const int timeoutMs)
{
    pollfd watched{};
    watched.fd = static_cast<int>(socket);
    watched.events = POLLIN;
    return ::poll(&watched, 1, timeoutMs) > 0;
}

std::size_t socketSendQueue(const Socket socket)
{
    int queued = 0;
    if (::ioctl(static_cast<int>(socket), TIOCOUTQ, &queued) != 0 || queued < 0) {
        return 0;
    }
    return static_cast<std::size_t>(queued);
}

#endif

NativeSocket native(const Socket socket)
{
    return static_cast<NativeSocket>(socket);
}

class Held {
public:
    explicit Held(const Socket socket = kInvalidSocket)
        : socket_(socket)
    {
    }
    ~Held() { reset(); }
    Held(const Held&) = delete;
    Held& operator=(const Held&) = delete;

    Socket get() const { return socket_; }
    bool valid() const { return socket_ != kInvalidSocket; }
    Socket release()
    {
        const Socket socket = socket_;
        socket_ = kInvalidSocket;
        return socket;
    }
    void reset(const Socket socket = kInvalidSocket)
    {
        if (socket_ != kInvalidSocket) {
            closeSocket(socket_);
        }
        socket_ = socket;
    }

private:
    Socket socket_;
};

class Interruption {
public:
    Interruption(const std::stop_token& stop, const Socket socket)
        : interrupt_(stop, Interrupt{socket})
    {
    }

private:
    struct Interrupt {
        Socket socket;
        void operator()() const { interruptSocket(socket); }
    };

    const std::stop_callback<Interrupt> interrupt_;
};

void setSocketTimeouts(const Socket socket, const int seconds)
{
    setTimeoutOption(socket, SO_RCVTIMEO, seconds);
    setTimeoutOption(socket, SO_SNDTIMEO, seconds);
}

sockaddr_in loopbackAddress(const std::string& host, const std::uint16_t port)
{
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
        throw Error(Result::eI2pError, "SAM: " + host + " is not an IPv4 address");
    }
    if ((ntohl(addr.sin_addr.s_addr) >> 24) != kLoopbackFirstOctet) {
        throw Error(Result::eI2pError, "SAM: " + host + " is not a loopback address");
    }
    return addr;
}

Socket openControlSocket(const std::string& host, const std::uint16_t port)
{
    const sockaddr_in addr = loopbackAddress(host, port);
    ensureSockets();
    Held fd(::socket(AF_INET, SOCK_STREAM, 0));
    if (!fd.valid()) {
        throw Error(Result::eI2pError, "SAM: no socket");
    }
    quietenSignals(fd.get());
    if (::connect(native(fd.get()), reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
        throw Error(Result::eNoRouter,
            "SAM: no router at " + host + ":" + std::to_string(port));
    }
    setSocketTimeouts(fd.get(), kControlIoTimeoutSeconds);
    return fd.release();
}

// Connected to the bridge's datagram port, so the kernel drops what any other local sender sends.
Socket openLocalUdpSocket(std::uint16_t& boundPort, const sockaddr_in& bridge)
{
    ensureSockets();
    Held fd(::socket(AF_INET, SOCK_DGRAM, 0));
    if (!fd.valid()) {
        throw Error(Result::eI2pError, "SAM: no datagram socket");
    }
    quietenSignals(fd.get());
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::bind(native(fd.get()), reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
        throw Error(Result::eI2pError, "SAM: could not bind a datagram socket");
    }
    sockaddr_in bound{};
    socklen_t length = sizeof(bound);
    if (::getsockname(native(fd.get()), reinterpret_cast<sockaddr*>(&bound), &length) != 0) {
        throw Error(Result::eI2pError, "SAM: could not read the datagram port");
    }
    boundPort = ntohs(bound.sin_port);
    if (::connect(native(fd.get()), reinterpret_cast<const sockaddr*>(&bridge), sizeof(bridge))
        != 0) {
        throw Error(Result::eI2pError, "SAM: could not tie the datagram socket to the router");
    }
    // Several threads may wait on one session: whoever loses the race must not block in recv.
    setBlocking(fd.get(), false);
    return fd.release();
}

void writeAllSocket(const Socket socket, const ByteView data)
{
    std::size_t sent = 0;
    while (sent < data.size()) {
        const ByteView rest = data.subspan(sent);
        const std::ptrdiff_t written = socketWrite(socket, rest.data(), rest.size());
        if (written <= 0) {
            throw Error(Result::eI2pError, "SAM: the connection went away while writing");
        }
        sent += static_cast<std::size_t>(written);
    }
}

class ReplyTooLong : public Error {
public:
    using Error::Error;
};

std::string readLineSocket(const Socket socket)
{
    std::string line;
    while (true) {
        char c = 0;
        const std::ptrdiff_t got = socketRead(socket, &c, 1);
        if (got <= 0) {
            throw Error(Result::eConnectionLost, "SAM: the connection went away while reading");
        }
        if (c == '\n') {
            break;
        }
        if (c != '\r') {
            line.push_back(c);
        }
        if (line.size() > kMaxReplyLineBytes) {
            throw ReplyTooLong(Result::eI2pError, "SAM: reply line over "
                    + std::to_string(kMaxReplyLineBytes) + " bytes");
        }
    }
    return line;
}

Result resultFromString(const std::string& text)
{
    if (text == "OK") {
        return Result::eOk;
    }
    if (text == "INVALID_ID") {
        return Result::eInvalidId;
    }
    if (text == "DUPLICATED_ID") {
        return Result::eDuplicatedId;
    }
    if (text == "DUPLICATED_DEST") {
        return Result::eDuplicatedDest;
    }
    if (text == "INVALID_KEY") {
        return Result::eInvalidKey;
    }
    if (text == "CANT_REACH_PEER") {
        return Result::eCantReachPeer;
    }
    if (text == "I2P_ERROR") {
        return Result::eI2pError;
    }
    return Result::eUnknown;
}

std::map<std::string, std::string> parseReply(const std::string& line)
{
    std::map<std::string, std::string> values;
    std::size_t pos = 0;
    int word = 0;
    while (pos < line.size()) {
        while (pos < line.size() && line[pos] == ' ') {
            ++pos;
        }
        if (pos >= line.size()) {
            break;
        }
        if (word >= 2) {
            const std::size_t equals = line.find('=', pos);
            if (equals == std::string::npos) {
                break;
            }
            const std::string key = line.substr(pos, equals - pos);
            std::string value;
            std::size_t cursor = equals + 1;
            if (cursor < line.size() && line[cursor] == '"') {
                ++cursor;
                while (cursor < line.size() && line[cursor] != '"') {
                    value.push_back(line[cursor]);
                    ++cursor;
                }
                ++cursor;
            } else {
                while (cursor < line.size() && line[cursor] != ' ') {
                    value.push_back(line[cursor]);
                    ++cursor;
                }
            }
            values[key] = value;
            pos = cursor;
            continue;
        }
        while (pos < line.size() && line[pos] != ' ') {
            ++pos;
        }
        ++word;
    }
    return values;
}

bool hasReplyPrefix(const std::string& line, const std::string& prefix)
{
    return line.size() >= prefix.size() && line.compare(0, prefix.size(), prefix) == 0;
}

std::map<std::string, std::string> checkedReply(const std::string& reply, const std::string& expectedPrefix)
{
    if (!hasReplyPrefix(reply, expectedPrefix)) {
        throw Error(Result::eUnknown, "SAM: unexpected reply: " + reply);
    }
    std::map<std::string, std::string> values = parseReply(reply);
    const auto result = values.find("RESULT");
    if (result != values.end()) {
        const Result code = resultFromString(result->second);
        if (code != Result::eOk) {
            const auto message = values.find("MESSAGE");
            throw Error(code,
                "SAM: " + expectedPrefix + " " + result->second
                    + (message != values.end() ? ": " + message->second : std::string()));
        }
    }
    return values;
}

std::map<std::string, std::string> commandSocket(
    const Socket socket, const std::string& line, const std::string& expectedPrefix)
{
    writeAllSocket(socket, viewOf(line));
    return checkedReply(readLineSocket(socket), expectedPrefix);
}

std::string handshake(const Socket socket)
{
    const std::map<std::string, std::string> reply
        = commandSocket(socket, kHelloCommand, kHelloReply);
    const auto version = reply.find("VERSION");
    if (version == reply.end()) {
        throw Error(Result::eUnknown, "SAM: the handshake named no version");
    }
    return version->second;
}

std::string styleName(const Style style)
{
    switch (style) {
        case Style::eStream:
            return "STREAM";
        case Style::eRaw:
            return "RAW";
    }
    throw Error(Result::eI2pError, "SAM: unknown session style");
}

std::string privacyOptions(const i2p::Privacy privacy)
{
    const i2p::TunnelLength tunnel = i2p::tunnelLengthFor(privacy);
    const int length = tunnel.hops;
    const int variance = tunnel.variance;
    std::ostringstream options;
    options << "inbound.length=" << length << " outbound.length=" << length
            << " inbound.lengthVariance=" << variance
            << " outbound.lengthVariance=" << variance;
    return options.str();
}

std::string tunnelQuantityOptions(int quantity)
{
    quantity = std::max(1, std::min(quantity, i2p::kMaxTunnelQuantity));
    const std::string count = std::to_string(quantity);
    return "inbound.quantity=" + count + " outbound.quantity=" + count;
}

std::string sessionCreateLine(const std::string& id, const SessionConfig& config,
    const std::uint16_t forwardUdpPort)
{
    std::ostringstream line;
    line << "SESSION CREATE STYLE=" << styleName(config.style) << " ID=" << id
         << " DESTINATION="
         << (config.privateKeys.empty() ? kTransientDestination : config.privateKeys)
         << " SIGNATURE_TYPE=" << kEd25519SignatureType
         << " CRYPTO_TYPE=" << i2p::kEciesX25519CryptoType
         << " i2cp.leaseSetType="
         << (config.blinded ? kEncryptedLeaseSetType : kStandardLeaseSetType)
         << " i2cp.leaseSetEncType=" << i2p::kLeaseSetEncTypes;
    if (!config.published) {
        line << " i2cp.dontPublishLeaseSet=true";
    }
    if (!config.leaseSetReaders.empty()) {
        line << " i2cp.leaseSetAuthType=" << kLeaseSetAuthTypeDh;
        for (std::size_t index = 0; index < config.leaseSetReaders.size(); ++index) {
            line << " i2cp.leaseSetClient.dh.r" << index << "=r" << index << ":"
                 << config.leaseSetReaders[index];
        }
    }
    if (!config.leaseSetReaderKey.empty()) {
        line << " i2cp.leaseSetPrivKey=" << config.leaseSetReaderKey;
    }
    line << " " << privacyOptions(config.privacy) << " "
         << tunnelQuantityOptions(config.tunnelQuantity);
    if (forwardUdpPort != 0) {
        line << " HOST=" << kDefaultHost << " PORT=" << forwardUdpPort;
    }
    line << "\n";
    return line.str();
}

bool waitReadable(const Socket socket, const int timeoutMs)
{
    return socketReadable(socket, timeoutMs);
}

}  // namespace

std::uint16_t RouterAddress::resolvedDatagramPort() const
{
    return datagramPort != 0 ? datagramPort
                             : static_cast<std::uint16_t>(controlPort - kDatagramPortBelowControl);
}

Error::Error(const Result result, const std::string& message)
    : std::runtime_error(message)
    , result_(result)
{
}

Result Error::result() const
{
    return result_;
}

ProbeFailed::ProbeFailed(const ProbeFailure failure, const std::string& message)
    : std::runtime_error(message)
    , failure_(failure)
{
}

ProbeFailure ProbeFailed::failure() const
{
    return failure_;
}

std::string probe(const RouterAddress& router, const std::stop_token& stop)
{
    try {
        (void)loopbackAddress(router.host, router.controlPort);
    } catch (const Error& error) {
        throw ProbeFailed(ProbeFailure::eBadAddress, error.what());
    }
    Held control;
    try {
        control.reset(openControlSocket(router.host, router.controlPort));
    } catch (const Error& error) {
        throw ProbeFailed(ProbeFailure::eNoRouter, error.what());
    }
    const Interruption cut(stop, control.get());
    std::string reply;
    try {
        setSocketTimeouts(control.get(), kProbeIoTimeoutSeconds);
        writeAllSocket(control.get(), viewOf(kHelloCommand));
        reply = readLineSocket(control.get());
    } catch (const ReplyTooLong& error) {
        throw ProbeFailed(ProbeFailure::eMalformed, error.what());
    } catch (const Error& error) {
        throw ProbeFailed(ProbeFailure::eNoRouter, error.what());
    }
    std::string said = "SAM: ";
    said += reply;
    if (!hasReplyPrefix(reply, kHelloReply)) {
        throw ProbeFailed(ProbeFailure::eMalformed, said);
    }
    const std::map<std::string, std::string> values = parseReply(reply);
    const auto result = values.find("RESULT");
    if (result != values.end() && resultFromString(result->second) != Result::eOk) {
        throw ProbeFailed(ProbeFailure::eRefused, said);
    }
    const auto version = values.find("VERSION");
    if (version == values.end()) {
        throw ProbeFailed(ProbeFailure::eMalformed, said);
    }
    return version->second;
}

std::string helloLine()
{
    return kHelloCommand;
}

std::string streamConnectLine(const std::string& sessionId, const std::string& destination)
{
    return "STREAM CONNECT ID=" + sessionId + " DESTINATION=" + destination + " SILENT=false\n";
}

void checkReply(const std::string& line, const std::string& expectedPrefix)
{
    (void)checkedReply(line, expectedPrefix);
}

Stream::Stream(const Socket socket)
    : socket_(socket)
{
}

Stream::~Stream()
{
    close();
}

void Stream::setReadTimeout(const int seconds)
{
    readTimeoutSeconds_ = seconds;
}

std::size_t Stream::readSome(const ByteBuffer buffer)
{
    if (socket_ == kInvalidSocket) {
        return 0;
    }
    if (readTimeoutSeconds_ > 0
        && !socketReadable(socket_, readTimeoutSeconds_ * kMillisecondsPerSecond)) {
        throw Error(Result::eI2pError,
            "SAM: nothing read within " + std::to_string(readTimeoutSeconds_) + "s");
    }
    const std::ptrdiff_t got = socketRead(socket_, buffer.data(), buffer.size());
    if (got < 0 && resetByPeer()) {
        return 0;
    }
    if (got < 0) {
        throw Error(Result::eI2pError, "SAM: stream read failed");
    }
    return static_cast<std::size_t>(got);
}

void Stream::writeAll(const ByteView data)
{
    if (socket_ == kInvalidSocket) {
        throw Error(Result::eI2pError, "SAM: write to a closed stream");
    }
    writeAllSocket(socket_, data);
}

std::size_t Stream::pendingBytes() const
{
    if (socket_ == kInvalidSocket) {
        return 0;
    }
    return socketSendQueue(socket_);
}

void Stream::close()
{
    const std::lock_guard<std::mutex> lock(socketMutex_);
    if (socket_ != kInvalidSocket) {
        closeSocket(socket_);
        socket_ = kInvalidSocket;
    }
}

Socket Stream::release()
{
    const std::lock_guard<std::mutex> lock(socketMutex_);
    const Socket released = socket_;
    socket_ = kInvalidSocket;
    return released;
}

void Stream::interrupt()
{
    const std::lock_guard<std::mutex> lock(socketMutex_);
    if (socket_ != kInvalidSocket) {
        interruptSocket(socket_);
    }
}

struct Session::Impl {
    RouterAddress router;
    SessionConfig config;
    std::chrono::seconds readyTimeout{0};
    std::stop_token stop;
    std::string id;
    std::string publicDestination;
    std::string privateKeys;

    mutable std::mutex mutex;
    Held control;
    Held datagrams;
    std::uint16_t datagramPort = 0;
    std::atomic<bool> alive{false};

    // One acceptor at a time: i2pd closes queued ones that wait past a few seconds.
    std::mutex acceptMutex;
    std::condition_variable acceptTurn;
    Held acceptor;
    bool acceptTaken = false;
    bool acceptStopped = false;

    std::atomic<bool> stopping{false};
    std::function<void()> dropped;
    std::thread watch;

    void create()
    {
        Held control(openControlSocket(router.host, router.controlPort));
        const Interruption cut(stop, control.get());
        (void)handshake(control.get());
        setSocketTimeouts(control.get(), static_cast<int>(readyTimeout.count()));
        const std::map<std::string, std::string> created = commandSocket(control.get(),
            sessionCreateLine(id, config, datagramPort), "SESSION STATUS");
        setSocketTimeouts(control.get(), kControlIoTimeoutSeconds);
        const auto keys = created.find("DESTINATION");
        if (keys == created.end()) {
            throw Error(Result::eUnknown, "SAM: SESSION STATUS carried no destination");
        }
        const std::map<std::string, std::string> naming
            = commandSocket(control.get(), "NAMING LOOKUP NAME=ME\n", "NAMING REPLY");
        const auto value = naming.find("VALUE");
        if (value == naming.end()) {
            throw Error(Result::eUnknown, "SAM: NAMING REPLY carried no destination");
        }
        setSocketTimeouts(control.get(), 0);
        const std::lock_guard<std::mutex> lock(mutex);
        privateKeys = keys->second;
        publicDestination = value->second;
        this->control.reset(control.release());
        alive = true;
    }

    Socket armAcceptor() const
    {
        Held armed(openControlSocket(router.host, router.controlPort));
        const Interruption cut(stop, armed.get());
        (void)handshake(armed.get());
        (void)commandSocket(armed.get(), "STREAM ACCEPT ID=" + id + " SILENT=false\n", "STREAM STATUS");
        return armed.release();
    }

    void releaseTurn()
    {
        {
            const std::lock_guard<std::mutex> lock(acceptMutex);
            acceptTaken = false;
        }
        acceptTurn.notify_one();
    }

    void dropAcceptor()
    {
        const std::lock_guard<std::mutex> lock(acceptMutex);
        acceptor.reset();
    }

    bool acceptIsStopped()
    {
        const std::lock_guard<std::mutex> lock(acceptMutex);
        return acceptStopped;
    }

    void watchLoop()
    {
        try {
            while (true) {
                const std::string line = readLineSocket(control.get());
                if (line.starts_with(kPing)) {
                    const std::string answer = std::string(kPong) + line.substr(kPing.size()) + "\n";
                    writeAllSocket(control.get(), viewOf(answer));
                }
            }
        } catch (const Error& error) {
            if (stopping) {
                return;
            }
            alive = false;
            bazarish::log::warn("i2p: the router dropped SAM session {}: {}", id, error.what());
            if (dropped) {
                dropped();
            }
        }
    }
};

Session::Session(RouterAddress router, SessionConfig config,
    const std::chrono::seconds readyTimeout, std::function<void()> dropped, std::stop_token stop)
    : impl_(std::make_unique<Impl>())
{
    impl_->router = std::move(router);
    impl_->config = std::move(config);
    impl_->readyTimeout = readyTimeout;
    impl_->dropped = std::move(dropped);
    impl_->stop = std::move(stop);
    impl_->id = "bazarish-" + toHex(randomBytes(8));
    if (impl_->config.style != Style::eStream) {
        impl_->datagrams.reset(openLocalUdpSocket(impl_->datagramPort,
            loopbackAddress(impl_->router.host, impl_->router.resolvedDatagramPort())));
    }
    impl_->create();
    impl_->watch = std::thread([&impl = *impl_]() { impl.watchLoop(); });
}

Session::~Session()
{
    impl_->stopping = true;
    interruptSocket(impl_->control.get());
    if (impl_->watch.joinable()) {
        impl_->watch.join();
    }
}

std::string Session::publicDestination() const
{
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->publicDestination;
}

std::string Session::privateKeys() const
{
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->privateKeys;
}

std::string Session::routingHost() const
{
    return i2p::routingHost(publicDestination(), impl_->config.blinded);
}

bool Session::alive() const
{
    return impl_->alive;
}

std::string Session::id() const
{
    return impl_->id;
}

std::unique_ptr<Stream> Session::connect(
    const std::string& destination, const std::chrono::seconds timeout)
{
    if (!impl_->alive) {
        throw Error(Result::eInvalidId, "SAM: the session is down");
    }
    Held stream(openControlSocket(impl_->router.host, impl_->router.controlPort));
    const Interruption cut(impl_->stop, stream.get());
    (void)handshake(stream.get());
    setSocketTimeouts(stream.get(), static_cast<int>(timeout.count()));
    (void)commandSocket(stream.get(), streamConnectLine(impl_->id, destination), "STREAM STATUS");
    setSocketTimeouts(stream.get(), 0);
    return std::make_unique<Stream>(stream.release());
}

void Session::stopAccepting()
{
    {
        const std::lock_guard<std::mutex> lock(impl_->acceptMutex);
        impl_->acceptStopped = true;
        if (impl_->acceptor.valid()) {
            interruptSocket(impl_->acceptor.get());
        }
    }
    impl_->acceptTurn.notify_all();
}

std::unique_ptr<Stream> Session::accept(
    std::string& peerDestination, const std::chrono::milliseconds timeout)
{
    if (!impl_->alive) {
        throw Error(Result::eInvalidId, "SAM: the session is down");
    }
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    {
        std::unique_lock<std::mutex> lock(impl_->acceptMutex);
        const bool turn = impl_->acceptTurn.wait_until(lock, deadline,
            [this]() { return !impl_->acceptTaken || impl_->acceptStopped; });
        if (!turn || impl_->acceptStopped) {
            return nullptr;
        }
        impl_->acceptTaken = true;
    }
    struct Turn {
        Impl& impl;
        ~Turn() { impl.releaseTurn(); }
    } const turn{*impl_};

    Socket waiting = kInvalidSocket;
    {
        const std::lock_guard<std::mutex> lock(impl_->acceptMutex);
        waiting = impl_->acceptor.get();
    }
    if (waiting == kInvalidSocket) {
        Held armed(impl_->armAcceptor());
        const std::lock_guard<std::mutex> lock(impl_->acceptMutex);
        if (impl_->acceptStopped) {
            return nullptr;
        }
        impl_->acceptor.reset(armed.release());
        waiting = impl_->acceptor.get();
    }
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
        deadline - std::chrono::steady_clock::now());
    if (!waitReadable(waiting, static_cast<int>(std::max<std::int64_t>(left.count(), 0)))
        || impl_->acceptIsStopped()) {
        return nullptr;
    }
    std::string peerLine;
    try {
        peerLine = readLineSocket(waiting);
    } catch (const Error&) {
        impl_->dropAcceptor();
        if (impl_->acceptIsStopped()) {
            return nullptr;
        }
        throw;
    }
    Held taken;
    {
        const std::lock_guard<std::mutex> lock(impl_->acceptMutex);
        taken.reset(impl_->acceptor.release());
    }
    peerDestination = peerLine.substr(0, peerLine.find(' '));
    if (peerDestination.empty()) {
        throw Error(Result::eI2pError, "SAM: an accepted stream named no peer");
    }
    setSocketTimeouts(taken.get(), 0);
    return std::make_unique<Stream>(taken.release());
}

void Session::sendDatagram(const std::string& destination, const ByteView data)
{
    if (impl_->config.style == Style::eStream) {
        throw Error(Result::eI2pError, "SAM: datagram on a stream session");
    }
    if (data.size() > kMaxDatagramBytes) {
        throw Error(Result::eI2pError, "SAM: datagram over "
                + std::to_string(kMaxDatagramBytes) + " bytes");
    }
    const std::string header = std::string(kDatagramHeaderVersion) + " " + impl_->id + " "
        + destination + "\n";
    std::vector<unsigned char> packet;
    packet.reserve(header.size() + data.size());
    packet.insert(packet.end(), header.begin(), header.end());
    packet.insert(packet.end(), data.begin(), data.end());

    const std::ptrdiff_t sent = socketWrite(impl_->datagrams.get(), packet.data(), packet.size());
    if (sent < 0) {
        throw Error(Result::eI2pError, "SAM: could not hand the datagram to the router");
    }
}

std::vector<std::uint8_t> Session::receiveDatagram(const std::chrono::milliseconds timeout)
{
    if (impl_->config.style == Style::eStream) {
        throw Error(Result::eI2pError, "SAM: datagram on a stream session");
    }
    if (!waitReadable(impl_->datagrams.get(), static_cast<int>(timeout.count()))) {
        return {};
    }
    std::vector<std::uint8_t> buffer(kMaxDatagramBytes);
    const std::ptrdiff_t got
        = socketRead(impl_->datagrams.get(), buffer.data(), buffer.size());
    if (got <= 0) {
        return {};
    }
    buffer.resize(static_cast<std::size_t>(got));
    return buffer;
}

}  // namespace bazarish::sam
