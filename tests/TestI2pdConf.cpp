// Bazarish project (c) 2026
#include <bazarish/I2p.hpp>
#include <bazarish/RouterStatusJson.hpp>

#include "TestRouter.hpp"
#include "TestUtil.hpp"

#include <ClientContext.h>
#include <RouterContext.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>

namespace fs = std::filesystem;

namespace {

constexpr char kConfName[] = "i2pd.conf";
constexpr char kSamHello[] = "HELLO VERSION MIN=3.1 MAX=3.1\n";
constexpr char kSamReply[] = "HELLO REPLY RESULT=OK";
constexpr std::size_t kReplyBytes = 128;

std::string readFile(const fs::path& path)
{
    std::ifstream in(path);
    std::stringstream text;
    text << in.rdbuf();
    return text.str();
}

void writeFile(const fs::path& path, const std::string& text)
{
    std::ofstream(path, std::ios::trunc) << text;
}

class Listener {
public:
    Listener()
        : fd_(::socket(AF_INET, SOCK_STREAM, 0))
    {
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(fd_ >= 0);
        CHECK(::bind(fd_, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0);
        CHECK(::listen(fd_, 1) == 0);
        socklen_t length = sizeof(address);
        CHECK(::getsockname(fd_, reinterpret_cast<sockaddr*>(&address), &length) == 0);
        port_ = ntohs(address.sin_port);
    }

    ~Listener()
    {
        ::close(fd_);
    }

    Listener(const Listener&) = delete;
    Listener& operator=(const Listener&) = delete;

    std::uint16_t port() const
    {
        return port_;
    }

private:
    int fd_;
    std::uint16_t port_ = 0;
};

std::uint16_t freePort()
{
    const Listener taken;
    return taken.port();
}

std::string samGreeting(const std::uint16_t port)
{
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);
    std::string reply(kReplyBytes, '\0');
    const bool connected = ::connect(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0;
    const std::string hello = kSamHello;
    const bool sent = connected && ::send(fd, hello.data(), hello.size(), 0) == static_cast<ssize_t>(hello.size());
    const ssize_t got = sent ? ::recv(fd, reply.data(), reply.size(), 0) : -1;
    ::close(fd);
    CHECK(got > 0);
    reply.resize(static_cast<std::size_t>(got));
    return reply;
}

void refused(const fs::path& dir, const std::string& conf)
{
    writeFile(dir / kConfName, conf);
    CHECK_THROWS(bazarish::i2p::Router(bazarish::i2p::offlineRouter(dir)));
}

}  // namespace

int main()
try {
    const testutil::ScratchDir scratch("i2pd-conf");
    const fs::path client = scratch.path() / "client";
    const fs::path server = scratch.path() / "server";
    const fs::path bad = scratch.path() / "bad";
    for (const fs::path& dir : {client, server, bad}) {
        fs::create_directories(dir);
    }

    {
        const bazarish::i2p::Router router(bazarish::i2p::offlineRouter(client));
        CHECK(readFile(client / kConfName) == "notransit = true\nfloodfill = false\n");
        CHECK(!::i2p::context.AcceptsTunnels());
        CHECK(!::i2p::context.IsFloodfill());
        CHECK(::i2p::client::context.GetSAMBridge() == nullptr);
    }
    {
        bazarish::i2p::RouterConfig config = bazarish::i2p::offlineRouter(server);
        config.role = bazarish::i2p::Role::eServer;
        const bazarish::i2p::Router router(config);
        CHECK(readFile(server / kConfName) == "notransit = false\nfloodfill = false\nbandwidth = X\nshare = 100\n");
        CHECK(::i2p::context.AcceptsTunnels());
    }
    std::fprintf(stderr, "TestI2pdConf: a missing i2pd.conf is written with the role's settings\n");

    {
        const std::uint16_t samPort = freePort();
        writeFile(client / kConfName, "notransit = false\nfloodfill = true\nsam.enabled = true\nsam.address = 127.0.0.1\n"
            "sam.port = " + std::to_string(samPort) + "\nsam.portudp = 0\n");
        const bazarish::i2p::Router router(bazarish::i2p::offlineRouter(client));
        CHECK(::i2p::context.AcceptsTunnels());
        CHECK(::i2p::context.IsFloodfill());
        CHECK(::i2p::client::context.GetSAMBridge() != nullptr);
        CHECK(samGreeting(samPort).starts_with(kSamReply));
        const bazarish::i2p::RouterStatus status = router.status();
        CHECK(!status.ident.empty() && !status.version.empty());
        CHECK(status.floodfill && status.acceptsTransit);
        CHECK(status.services.size() == 1 && status.services[0].name == "sam");
        CHECK(status.services[0].port == samPort && status.services[0].address == "127.0.0.1");
        const nlohmann::json shown = bazarish::i2p::routerStatusJson(status);
        CHECK(shown.at("services").at(0).at("port") == samPort);
        CHECK(shown.at("ident") == status.ident);
    }
    std::fprintf(stderr, "TestI2pdConf: transit, floodfill and SAM from the file work\n");

    {
        using bazarish::i2p::Role;
        const fs::path edited = scratch.path() / "edited";
        CHECK(bazarish::i2p::confOption(edited, Role::eServer, "notransit") == "false");
        bazarish::i2p::setConfOption(edited, Role::eServer, "notransit", "true");
        CHECK(bazarish::i2p::confOption(edited, Role::eServer, "notransit") == "true");
        writeFile(edited / kConfName, "# kept\nnotransit = true # off\n\n[sam]\nenabled = false\n");
        bazarish::i2p::setConfOption(edited, Role::eServer, "notransit", "false");
        bazarish::i2p::setConfOption(edited, Role::eServer, "bandwidth", "P");
        CHECK(readFile(edited / kConfName)
            == "# kept\nnotransit = false\n\nbandwidth = P\n[sam]\nenabled = false\n");
        CHECK(!bazarish::i2p::confOption(edited, Role::eServer, "enabled").has_value());
        const bazarish::i2p::Router router(bazarish::i2p::offlineRouter(edited));
        CHECK(::i2p::context.AcceptsTunnels());
    }
    std::fprintf(stderr, "TestI2pdConf: an option is read and set where i2pd reads it\n");

    refused(bad, "http.enabled = false\n");
    refused(bad, "[upnp]\nenabled = true\n");
    refused(bad, "loglevel = debug\n");
    refused(bad, "nosuchoption = 1\n");
    refused(bad, "bandwidth = 12zz\n");
    refused(bad, "bandwidth = 99999999999999gb\n");
    refused(bad, "trust.enabled = true\n");
    {
        const Listener busy;
        refused(bad, "sam.enabled = true\nsam.address = 127.0.0.1\nsam.port = " + std::to_string(busy.port()) + "\n");
    }
    writeFile(bad / kConfName, "notransit = true\n");
    writeFile(bad / "tunnels.conf", "");
    CHECK_THROWS(bazarish::i2p::Router(bazarish::i2p::offlineRouter(bad)));
    fs::remove(bad / "tunnels.conf");
    {
        const bazarish::i2p::Router router(bazarish::i2p::offlineRouter(bad));
        CHECK(router.running());
    }
    std::fprintf(stderr, "TestI2pdConf: daemon options, typos and config tunnels refuse the router\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
