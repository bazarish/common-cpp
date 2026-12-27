// Bazarish project (c) 2026
#pragma once

#include "bazarish/CatalogStore.hpp"
#include "bazarish/CatalogWire.hpp"
#include "bazarish/Bytes.hpp"
#include "bazarish/HttpServer.hpp"
#include "bazarish/I2p.hpp"
#include "bazarish/I2pFront.hpp"
#include "bazarish/SealedPeer.hpp"

#include <atomic>
#include <condition_variable>
#include <deque>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace bazarish::catalog {

using Clock = std::function<std::uint64_t()>;

class CatalogApi {
public:
    struct Self {
        std::function<void(const std::string& host)> heard;
    };

    CatalogApi(CatalogStore& store, Clock now, Self self);
    void mount(http::Server& inner);

private:
    CatalogStore& store_;
    const Clock now_;
    const Self self_;
    std::atomic<std::size_t> publishChecks_{0};
    std::atomic<std::size_t> searches_{0};
};

using Ask = std::function<std::optional<Bytes>(const std::string& path, const Bytes& body)>;

enum class ReconcileEnd { eDone, eFailed, eServedBad };

struct Reconciled {
    ReconcileEnd end = ReconcileEnd::eDone;
    std::size_t differ = 0;
    std::size_t taken = 0;
    std::string reason;
};

// One round against a node whose requests ask makes; ask gives none for anything but an answer of 200.
Reconciled reconcileWith(CatalogStore& store, const Ask& ask, const Clock& now);

struct NodeConfig {
    std::shared_ptr<const peer::NodeKey> key;
    i2p::Keys destination;
    std::vector<Tracker> trackers;
};

// The node key and the node's I2P keys in one private file, made when missing.
NodeConfig loadOrMakeNodeKeys(const std::filesystem::path& file);

class CatalogNode {
public:
    CatalogNode(i2p::Router& router, CatalogStore& store, NodeConfig config, Clock now);
    ~CatalogNode();
    CatalogNode(const CatalogNode&) = delete;
    CatalogNode& operator=(const CatalogNode&) = delete;

    std::string address() const;
    bool ready() const;
    // The store failed: the node takes and asks nothing any more.
    bool failed() const;
    void stop();

private:
    void heard(const std::string& host);
    void run(const std::stop_token& stop);
    void announce(bool first);
    void probe(const std::string& host);
    void reconcile();
    std::optional<tunnel::Response> ask(const std::string& address, const std::string& path, const Bytes& body);

    CatalogStore& store_;
    const NodeConfig config_;
    const Clock now_;
    const std::shared_ptr<i2p::Endpoint> endpoint_;
    const std::string address_;
    peer::Client client_{peer::Padding::eNone};
    const peer::RawAsk raw_;
    const Bytes peerId_ = randomBytes(kInfoHashBytes);
    CatalogApi api_;
    http::Server inner_;
    http::Server face_;
    std::optional<I2pFront> front_;
    std::atomic<bool> failed_{false};

    std::mutex mutex_;
    std::condition_variable_any wake_;
    std::deque<std::string> pending_;
    std::set<std::string> queued_;
    std::jthread worker_;
};

}  // namespace bazarish::catalog
