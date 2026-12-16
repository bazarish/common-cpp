// Bazarish project (c) 2026

#include "FederationFetch.hpp"

#include <bazarish/Address.hpp>
#include <bazarish/Bytes.hpp>
#include <bazarish/I2p.hpp>
#include <bazarish/RegistryAnchors.hpp>
#include <bazarish/RegistryReader.hpp>
#include <bazarish/RegistryWallet.hpp>
#include <bazarish/SecretBytes.hpp>

#include <chrono>
#include <cstdio>
#include <exception>
#include <filesystem>
#include <optional>
#include <string>

using namespace bazarish;

namespace {

constexpr int kRouterWaitSeconds = 300;
constexpr std::size_t kSeedBytes = 32;

const char* stateText(const registry::NameState state)
{
    switch (state) {
    case registry::NameState::eFree:
        return "free";
    case registry::NameState::eNowhere:
        return "points nowhere";
    case registry::NameState::eDescriptor:
        return "points at a descriptor";
    }
    return "?";
}

}  // namespace

int main(const int argc, const char** argv)
{
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    const std::string name = argc > 1 ? argv[1] : "nobodyhasthis";
    const std::string dataDir
        = argc > 2 ? argv[2] : (std::filesystem::temp_directory_path() / "baz-registry-smoke").string();
    std::printf("[registry] master=%s\n", registry::kMasterAddress);

    i2p::RouterConfig routerConfig;
    routerConfig.dataDir = dataDir;
    routerConfig.role = i2p::Role::eClient;
    i2p::Router router(routerConfig);
    std::printf("[registry] waiting for the router in %s...\n", dataDir.c_str());
    if (!router.waitReady(std::chrono::seconds(kRouterWaitSeconds))) {
        std::printf("[registry] the router never became ready\n");
        return 1;
    }
    const registry::RegistryLink link = client::registryLinkOverI2p(router, i2p::Privacy::eMinimal, "registry-smoke",
        std::make_shared<registry::HeadFloor>(0, 0, [](std::uint64_t, std::uint64_t) {}));
    int failures = 0;

    try {
        const registry::NameAnswer answer
            = registry::resolveName(parseAliasQuery(name), link.readHosts, link.get, link.root, link.clock(), *link.floor);
        std::printf("[registry] READ ok: %s %s, head %llu checked against the built-in root\n", name.c_str(),
            stateText(answer.state), static_cast<unsigned long long>(answer.head.head.seq));
    } catch (const std::exception& error) {
        std::printf("[registry] READ FAILED: %s\n", error.what());
        ++failures;
    }

    for (const std::string& host : link.readHosts) {
        try {
            const registry::NameAnswer answer
                = registry::resolveName(parseAliasQuery(name), {host}, link.get, link.root, link.clock(), *link.floor);
            std::printf("[registry] NODE ok: %s at head %llu\n", host.c_str(),
                static_cast<unsigned long long>(answer.head.head.seq));
        } catch (const std::exception& error) {
            std::printf("[registry] NODE FAILED: %s: %s\n", host.c_str(), error.what());
            ++failures;
        }
    }

    try {
        std::optional<Bytes> kept;
        registry::WalletStore store{[&kept]() { return kept; }, [&kept](const Bytes& bytes) { kept = bytes; }};
        registry::RegistryWallet wallet(SecretBytes(randomBytes(kSeedBytes)), link, store);
        const registry::DepositView deposit = wallet.openDeposit();
        std::printf("[registry] WRITE ok: deposit %s opened, address %s\n", toHex(deposit.depositId).c_str(),
            deposit.address.c_str());
        const registry::DepositView state = wallet.depositState(deposit.depositId);
        std::printf("[registry] DEPOSIT STATE ok: credited %llu micro-USD\n",
            static_cast<unsigned long long>(state.creditedMicroUsd));
    } catch (const std::exception& error) {
        std::printf("[registry] WRITE FAILED: %s\n", error.what());
        ++failures;
    }

    router.stop();
    std::printf("[registry] RESULT %s\n", failures == 0 ? "OK" : "FAILED");
    return failures == 0 ? 0 : 1;
}
