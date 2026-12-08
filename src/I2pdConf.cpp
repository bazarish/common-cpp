// Bazarish project (c) 2026
#include "I2pdConf.hpp"

#include "bazarish/Log.hpp"

#include "ClientContext.h"
#include "Config.h"
#include "Crypto.h"
#include "FS.h"
#include "Identity.h"
#include "NetDb.hpp"
#include "RouterContext.h"
#include "Timestamp.h"
#include "Transports.h"
#include "Tunnel.h"

#include <algorithm>
#include <array>
#include <fstream>
#include <charconv>
#include <cstdint>
#include <limits>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <system_error>

namespace bazarish::i2p::engine {

namespace i2pd = ::i2p;

namespace {

constexpr char kAppName[] = "bazarish-i2p";
constexpr char kTunnelsFileName[] = "tunnels.conf";
constexpr char kTunnelsDirName[] = "tunnels.d";
constexpr int kServerShareRatio = 100;
constexpr std::uint32_t kMinTransitTunnels = 2;
constexpr std::uint32_t kFloodfillTransitFactor = 2;
constexpr std::uint64_t kBytesPerKilobyte = 1000;
constexpr char kLowestBandwidthClass = 'K';
constexpr char kHighestBandwidthClass = 'P';
constexpr char kUnlimitedBandwidthClass = 'X';

// Read by the embedding itself, or by i2pd's daemon, which an embedding never runs.
constexpr std::array<std::string_view, 19> kRefusedOptions = {"conf", "tunconf", "tunnelsdir",
    "certsdir", "pidfile", "log", "logfile", "loglevel", "logclftime", "datadir", "daemon", "service",
    "svcctl", "insomnia", "limits.coresize", "limits.openfiles", "persist.profiles", "help", "version"};
constexpr std::array<std::string_view, 4> kRefusedSections = {"http.", "i2pcontrol.", "upnp.", "websockets."};
constexpr std::array<const char*, 5> kClientServices
    = {"sam.enabled", "httpproxy.enabled", "socksproxy.enabled", "bob.enabled", "i2cp.enabled"};

void refuseForeign(const std::vector<std::string>& names)
{
    for (const std::string& name : names) {
        const bool owned = std::find(kRefusedOptions.begin(), kRefusedOptions.end(), name) != kRefusedOptions.end();
        const bool daemon = std::any_of(kRefusedSections.begin(), kRefusedSections.end(),
            [&](const std::string_view section) { return name.starts_with(section); });
        if (owned || daemon) {
            throw std::runtime_error(
                std::string(kConfFileName) + ": " + name + " is not supported by the embedded router");
        }
    }
}

void refuseConfigTunnels(const std::filesystem::path& dataDir)
{
    for (const char* name : {kTunnelsFileName, kTunnelsDirName}) {
        std::error_code failed;
        if (std::filesystem::exists(dataDir / name, failed) || failed) {
            throw std::runtime_error(std::string(name) + ": tunnels from config are not supported by the embedded router");
        }
    }
}

std::uint64_t parsedNumber(const std::string_view digits, const std::string& text)
{
    std::uint64_t value = 0;
    const auto [end, failed] = std::from_chars(digits.data(), digits.data() + digits.size(), value);
    if (failed != std::errc() || end != digits.data() + digits.size() || digits.empty()) {
        throw std::runtime_error(std::string(kConfFileName) + ": bandwidth " + text + " is not a number of KBps or a class");
    }
    return value;
}

// i2pd's forms: a class letter, a number of KBps, or a number with b, kb, mb or gb per second.
void applyBandwidth(const std::string& text)
{
    if (text.size() == 1
        && ((text[0] >= kLowestBandwidthClass && text[0] <= kHighestBandwidthClass) || text[0] == kUnlimitedBandwidthClass)) {
        i2pd::context.SetBandwidth(text[0]);
        return;
    }
    const std::size_t unitAt = text.find_first_not_of("0123456789");
    const std::uint64_t number = parsedNumber(std::string_view(text).substr(0, unitAt), text);
    const std::string unit = unitAt == std::string::npos ? "kb" : text.substr(unitAt);
    std::uint64_t kilobytes = 0;
    constexpr std::uint64_t kLimit = std::numeric_limits<int>::max();
    if (unit == "b") {
        kilobytes = number / kBytesPerKilobyte;
    } else if (unit == "kb") {
        kilobytes = number;
    } else if (unit == "mb") {
        kilobytes = number > kLimit ? kLimit + 1 : number * kBytesPerKilobyte;
    } else if (unit == "gb") {
        kilobytes = number > kLimit ? kLimit + 1 : number * kBytesPerKilobyte * kBytesPerKilobyte;
    } else {
        throw std::runtime_error(std::string(kConfFileName) + ": bandwidth " + text + " has an unknown unit");
    }
    if (kilobytes == 0 || kilobytes > kLimit) {
        throw std::runtime_error(std::string(kConfFileName) + ": bandwidth " + text + " is out of range");
    }
    i2pd::context.SetBandwidth(static_cast<int>(kilobytes));
}

void applyTrust()
{
    bool trust = false;
    i2pd::config::GetOption("trust.enabled", trust);
    if (!trust) {
        return;
    }
    std::string families;
    i2pd::config::GetOption("trust.family", families);
    std::string routers;
    i2pd::config::GetOption("trust.routers", routers);
    bool restricted = false;
    if (!families.empty()) {
        std::vector<std::string_view> names;
        std::string_view rest(families);
        for (std::size_t comma = rest.find(','); ; comma = rest.find(',')) {
            names.push_back(rest.substr(0, comma));
            if (comma == std::string_view::npos) {
                break;
            }
            rest.remove_prefix(comma + 1);
        }
        i2pd::transport::transports.RestrictRoutesToFamilies(names);
        restricted = true;
    }
    if (!routers.empty()) {
        const std::vector<i2pd::data::IdentHash> idents = i2pd::data::ExtractIdentHashes(routers);
        i2pd::transport::transports.RestrictRoutesToRouters(idents);
        restricted = restricted || !idents.empty();
    }
    if (!restricted) {
        throw std::runtime_error(std::string(kConfFileName) + ": trust.enabled names no trusted family or router");
    }
    bool hidden = false;
    i2pd::config::GetOption("trust.hidden", hidden);
    i2pd::context.SetHidden(hidden);
}

bool clientServicesWanted()
{
    return std::any_of(kClientServices.begin(), kClientServices.end(), [](const char* name) {
        bool on = false;
        i2pd::config::GetOption(name, on);
        return on;
    });
}

// The application's own settings, which the file then holds for the user to change.
std::string defaultConf(const Role role)
{
    const bool server = role == Role::eServer;
    std::string text = std::string("notransit = ") + (server ? "false" : "true") + "\nfloodfill = false\n";
    if (server) {
        text += std::string("bandwidth = ") + kUnlimitedBandwidthClass + "\nshare = "
            + std::to_string(kServerShareRatio) + "\n";
    }
    return text;
}

void writeWhole(const std::filesystem::path& path, const std::string& text)
{
    const std::filesystem::path written = path.string() + ".new";
    {
        std::ofstream out(written, std::ios::binary | std::ios::trunc);
        out << text;
        out.close();
        if (!out) {
            throw std::runtime_error("i2p: " + written.string() + " could not be written");
        }
    }
    std::filesystem::rename(written, path);
}

void writeMissingConf(const std::filesystem::path& path, const Role role)
{
    std::error_code failed;
    if (std::filesystem::exists(path, failed) || failed) {
        return;
    }
    std::filesystem::create_directories(path.parent_path());
    writeWhole(path, defaultConf(role));
    bazarish::log::info("i2p: {} written with the application's settings", path.string());
}

std::string trimmed(const std::string_view text)
{
    const std::size_t first = text.find_first_not_of(" \t\r");
    if (first == std::string_view::npos) {
        return {};
    }
    return std::string(text.substr(first, text.find_last_not_of(" \t\r") - first + 1));
}

struct ConfLines {
    std::vector<std::string> lines;
    std::size_t topEnd = 0;
    std::optional<std::size_t> found;
};

ConfLines confLines(const std::filesystem::path& path, const std::string& name)
{
    std::ifstream in(path);
    if (!in) {
        throw std::runtime_error("i2p: " + path.string() + " could not be read");
    }
    ConfLines conf;
    bool top = true;
    for (std::string line; std::getline(in, line);) {
        const std::string bare = trimmed(std::string_view(line).substr(0, line.find('#')));
        top = top && !bare.starts_with('[');
        if (top) {
            const std::size_t equals = bare.find('=');
            if (equals != std::string::npos && trimmed(std::string_view(bare).substr(0, equals)) == name) {
                conf.found = conf.lines.size();
            }
            conf.topEnd = conf.lines.size() + 1;
        }
        conf.lines.push_back(std::move(line));
    }
    return conf;
}

}  // namespace

void initEngine(const std::filesystem::path& dataDir, std::vector<std::string> args, const Role role)
{
    std::vector<char*> argv;
    argv.reserve(args.size());
    for (std::string& arg : args) {
        argv.push_back(arg.data());
    }
    i2pd::config::Init();
    i2pd::config::ParseCmdline(static_cast<int>(argv.size()), argv.data(), true);
    i2pd::fs::SetAppName(kAppName);
    i2pd::fs::DetectDataDir(dataDir.string(), false);
    i2pd::fs::Init();

    const std::filesystem::path confPath = dataDir / kConfFileName;
    writeMissingConf(confPath, role);
    refuseForeign(i2pd::config::ParseConfigFile(confPath.string()));
    refuseConfigTunnels(dataDir);
    i2pd::config::Finalize();
    for (const char* service : kClientServices) {
        if (i2pd::config::IsDefault(service)) {
            i2pd::config::SetOption(service, false);
        }
    }

    bool precomputation = false;
    i2pd::config::GetOption("precomputation.elgamal", precomputation);
    i2pd::crypto::InitCrypto(precomputation);
    i2pd::transport::InitAddressFromIface();
    int netId = 0;
    i2pd::config::GetOption("netid", netId);
    i2pd::context.SetNetID(netId);
    bool checkReserved = false;
    i2pd::config::GetOption("reservedrange", checkReserved);
    i2pd::transport::transports.SetCheckReserved(checkReserved);
    i2pd::context.Init();
}

void applyRouterOptions()
{
    bool floodfill = false;
    i2pd::config::GetOption("floodfill", floodfill);
    i2pd::context.SetFloodfill(floodfill);

    bool noTransit = false;
    i2pd::config::GetOption("notransit", noTransit);
    i2pd::context.SetAcceptsTunnels(!noTransit);
    std::uint32_t transit = 0;
    i2pd::config::GetOption("limits.transittunnels", transit);
    transit = std::max(transit, kMinTransitTunnels);
    if (floodfill && i2pd::config::IsDefault("limits.transittunnels")) {
        transit *= kFloodfillTransitFactor;
    }
    i2pd::tunnel::tunnels.SetMaxNumTransitTunnels(transit);

    std::string bandwidth;
    i2pd::config::GetOption("bandwidth", bandwidth);
    if (!bandwidth.empty()) {
        applyBandwidth(bandwidth);
    } else if (floodfill) {
        i2pd::context.SetBandwidth(i2pd::data::CAPS_FLAG_EXTRA_BANDWIDTH2);
    }
    int share = 0;
    i2pd::config::GetOption("share", share);
    i2pd::context.SetShareRatio(share);
    std::string family;
    i2pd::config::GetOption("family", family);
    i2pd::context.SetFamily(family);
    applyTrust();
}

struct EngineRun::Parts {
    std::optional<i2pd::util::NTPTimeSync> timeSync;
    bool transports = false;
    bool router = false;
    bool clients = false;
};

EngineRun::EngineRun(::i2p::log::LogSink sink)
    : parts_(std::make_unique<Parts>())
{
    i2pd::log::Logger().SendTo(std::move(sink));
    i2pd::log::Logger().Start();
    try {
        i2pd::transport::InitTransports();
        i2pd::data::netdb.Start();
        bool timeSync = false;
        i2pd::config::GetOption("nettime.enabled", timeSync);
        if (timeSync) {
            parts_->timeSync.emplace();
            parts_->timeSync->Start();
        }
        bool ntcp2 = false;
        i2pd::config::GetOption("ntcp2.enabled", ntcp2);
        bool ssu2 = false;
        i2pd::config::GetOption("ssu2.enabled", ssu2);
        i2pd::transport::transports.Start(ntcp2, ssu2);
        parts_->transports = true;
        if (!i2pd::transport::transports.IsBoundNTCP2() && !i2pd::transport::transports.IsBoundSSU2()) {
            throw std::runtime_error("i2p: no transport could bind its port");
        }
        i2pd::tunnel::tunnels.Start();
        i2pd::context.Start();
        parts_->router = true;
        if (clientServicesWanted()) {
            startClientServices();
        }
    } catch (...) {
        stop();
        throw;
    }
}

void EngineRun::startClientServices()
{
    // i2pd reports a client service that failed to start only through its fatal hook.
    std::mutex fatalMutex;
    std::string fatal;
    i2pd::log::SetThrowFunction([&](const std::string& text) {
        const std::lock_guard<std::mutex> lock(fatalMutex);
        fatal += (fatal.empty() ? "" : "; ") + text;
    });
    parts_->clients = true;
    try {
        i2pd::client::context.Start();
    } catch (...) {
        i2pd::log::SetThrowFunction(nullptr);
        throw;
    }
    i2pd::log::SetThrowFunction(nullptr);
    if (!fatal.empty()) {
        throw std::runtime_error("i2p: " + fatal);
    }
    bazarish::log::info("i2p: client services from {} started", kConfFileName);
}

EngineRun::~EngineRun()
{
    stop();
}

void EngineRun::stop()
{
    if (parts_->clients) {
        i2pd::client::context.Stop();
        parts_->clients = false;
    }
    if (parts_->router) {
        i2pd::context.Stop();
        i2pd::tunnel::tunnels.Stop();
        parts_->router = false;
    }
    if (parts_->transports) {
        i2pd::transport::transports.Stop();
        parts_->transports = false;
    }
    i2pd::data::netdb.Stop();
    parts_->timeSync.reset();
    i2pd::log::Logger().Stop();
}

}  // namespace bazarish::i2p::engine

namespace bazarish::i2p {

std::optional<std::string> confOption(const std::filesystem::path& dataDir, const Role role, const std::string& name)
{
    const std::filesystem::path path = dataDir / engine::kConfFileName;
    engine::writeMissingConf(path, role);
    const engine::ConfLines conf = engine::confLines(path, name);
    if (!conf.found) {
        return std::nullopt;
    }
    const std::string& line = conf.lines[*conf.found];
    const std::string bare = line.substr(0, line.find('#'));
    return engine::trimmed(std::string_view(bare).substr(bare.find('=') + 1));
}

void setConfOption(const std::filesystem::path& dataDir, const Role role, const std::string& name, const std::string& value)
{
    const std::filesystem::path path = dataDir / engine::kConfFileName;
    engine::writeMissingConf(path, role);
    engine::ConfLines conf = engine::confLines(path, name);
    const std::string line = name + " = " + value;
    if (conf.found) {
        conf.lines[*conf.found] = line;
    } else {
        conf.lines.insert(conf.lines.begin() + static_cast<std::ptrdiff_t>(conf.topEnd), line);
    }
    std::string text;
    for (const std::string& kept : conf.lines) {
        text += kept + "\n";
    }
    engine::writeWhole(path, text);
}

}  // namespace bazarish::i2p
