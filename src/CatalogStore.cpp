// Bazarish project (c) 2026
#include "bazarish/CatalogStore.hpp"

#include "bazarish/Crypto.hpp"
#include "bazarish/PathText.hpp"

#include <sqlcipher/sqlite3.h>
#include <unicode/normalizer2.h>
#include <unicode/unistr.h>
#include <unicode/uspoof.h>

#include <algorithm>
#include <stdexcept>
#include <tuple>
#include <utility>
#include <vector>

namespace bazarish::catalog {

namespace {

constexpr int kBusyTimeoutMs = 5000;
// sqlite3_prepare_v2 reads the statement up to its terminating zero.
constexpr int kWholeStatement = -1;

constexpr char kSchema[] = R"(
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
CREATE TABLE IF NOT EXISTS listings (
    id INTEGER PRIMARY KEY,
    account BLOB NOT NULL UNIQUE,
    bucket INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    hash BLOB NOT NULL,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    removed INTEGER NOT NULL,
    weight INTEGER NOT NULL,
    pow BLOB NOT NULL,
    skeleton TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    wire BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS listings_bucket ON listings (bucket);
CREATE INDEX IF NOT EXISTS listings_expiry ON listings (expires_at);
CREATE INDEX IF NOT EXISTS listings_kept ON listings (weight, pow DESC, account DESC);
CREATE VIRTUAL TABLE IF NOT EXISTS words USING fts5 (name, about, tokenize = 'unicode61 remove_diacritics 2');
CREATE TABLE IF NOT EXISTS peers (
    address TEXT PRIMARY KEY,
    noted_at INTEGER NOT NULL,
    answered_at INTEGER NOT NULL DEFAULT 0,
    failures INTEGER NOT NULL DEFAULT 0,
    bad_until INTEGER NOT NULL DEFAULT 0
);
)";

struct SqliteClose {
    void operator()(sqlite3* const db) const { static_cast<void>(sqlite3_close(db)); }
};

struct SqliteFinalize {
    void operator()(sqlite3_stmt* const statement) const { static_cast<void>(sqlite3_finalize(statement)); }
};

struct SpoofCloser {
    void operator()(USpoofChecker* const checker) const { uspoof_close(checker); }
};

void checkIcu(const UErrorCode status)
{
    if (U_FAILURE(status)) {
        throw std::runtime_error(std::string("catalog: ") + u_errorName(status));
    }
}

class Statement {
public:
    Statement(sqlite3* const db, const char* const sql) : db_(db)
    {
        sqlite3_stmt* prepared = nullptr;
        const int status = sqlite3_prepare_v2(db, sql, kWholeStatement, &prepared, nullptr);
        statement_.reset(prepared);
        if (status != SQLITE_OK) {
            throw std::runtime_error(std::string("catalog store: ") + sqlite3_errmsg(db));
        }
    }

    Statement& bind(const Bytes& value)
    {
        return check(sqlite3_bind_blob64(statement_.get(), ++index_, value.data(), value.size(), SQLITE_TRANSIENT));
    }

    Statement& bind(const std::string& value)
    {
        return check(sqlite3_bind_text64(
            statement_.get(), ++index_, value.data(), value.size(), SQLITE_TRANSIENT, SQLITE_UTF8));
    }

    Statement& bind(const std::uint64_t value)
    {
        return check(sqlite3_bind_int64(statement_.get(), ++index_, static_cast<sqlite3_int64>(value)));
    }

    Statement& bindNull() { return check(sqlite3_bind_null(statement_.get(), ++index_)); }

    bool row()
    {
        const int status = sqlite3_step(statement_.get());
        if (status == SQLITE_ROW) {
            return true;
        }
        if (status != SQLITE_DONE) {
            throw std::runtime_error(std::string("catalog store: ") + sqlite3_errmsg(db_));
        }
        return false;
    }

    void run()
    {
        if (row()) {
            throw std::logic_error("catalog store: a statement returned rows");
        }
    }

    Bytes bytes(const int column) const
    {
        const auto* const data = static_cast<const unsigned char*>(sqlite3_column_blob(statement_.get(), column));
        return Bytes(data, data + sqlite3_column_bytes(statement_.get(), column));
    }

    std::string text(const int column) const
    {
        const auto* const data = sqlite3_column_text(statement_.get(), column);
        if (data == nullptr) {
            return std::string();
        }
        return std::string(reinterpret_cast<const char*>(data), sqlite3_column_bytes(statement_.get(), column));
    }

    std::uint64_t number(const int column) const
    {
        return static_cast<std::uint64_t>(sqlite3_column_int64(statement_.get(), column));
    }

    std::int64_t id(const int column) const { return sqlite3_column_int64(statement_.get(), column); }

    bool isNull(const int column) const { return sqlite3_column_type(statement_.get(), column) == SQLITE_NULL; }

private:
    Statement& check(const int status)
    {
        if (status != SQLITE_OK) {
            throw std::runtime_error(std::string("catalog store: ") + sqlite3_errmsg(db_));
        }
        return *this;
    }

    sqlite3* const db_;
    std::unique_ptr<sqlite3_stmt, SqliteFinalize> statement_;
    int index_ = 0;
};

void exec(sqlite3* const db, const char* const sql)
{
    if (sqlite3_exec(db, sql, nullptr, nullptr, nullptr) != SQLITE_OK) {
        throw std::runtime_error(std::string("catalog store: ") + sqlite3_errmsg(db));
    }
}

// TEMP until 2026-12-25: listings stored before the protocol hash moved to keyDigest.
void rehashListings(sqlite3* const db)
{
    std::vector<std::pair<std::int64_t, Bytes>> stale;
    Statement all(db, "SELECT id, hash, wire FROM listings");
    while (all.row()) {
        Bytes hash = bazarish::keyDigest(all.bytes(2));
        if (hash != all.bytes(1)) {
            stale.emplace_back(all.id(0), std::move(hash));
        }
    }
    for (const auto& [id, hash] : stale) {
        Statement(db, "UPDATE listings SET hash = ? WHERE id = ?").bind(hash).bind(static_cast<std::uint64_t>(id)).run();
    }
}

std::size_t bucketOf(const Bytes& account)
{
    if (account.empty()) {
        throw std::invalid_argument("catalog store: an empty account");
    }
    return account.front();
}

std::string ftsPhrase(const std::string& term)
{
    std::string phrase = "\"";
    for (const char c : term) {
        if (c == '"') {
            phrase += '"';
        }
        phrase += c;
    }
    return phrase + "\"*";
}

}  // namespace

std::string nameSkeleton(const std::string& name)
{
    UErrorCode status = U_ZERO_ERROR;
    const icu::Normalizer2* const folding = icu::Normalizer2::getNFKCCasefoldInstance(status);
    checkIcu(status);
    const icu::UnicodeString folded = folding->normalize(icu::UnicodeString::fromUTF8(name), status);
    checkIcu(status);
    const std::unique_ptr<USpoofChecker, SpoofCloser> checker(uspoof_open(&status));
    checkIcu(status);
    icu::UnicodeString skeleton;
    uspoof_getSkeletonUnicodeString(checker.get(), 0, folded, skeleton, &status);
    checkIcu(status);
    std::string text;
    skeleton.toUTF8String(text);
    return text;
}

struct CatalogStore::Database {
    std::unique_ptr<sqlite3, SqliteClose> handle;
};

CatalogStore::CatalogStore(const std::filesystem::path& file, registry::OwnerKey registryRoot, const std::size_t capacity)
    : registryRoot_(std::move(registryRoot)), capacity_(capacity), db_(std::make_unique<Database>())
{
    sqlite3* opened = nullptr;
    const int status = sqlite3_open(utf8OfPath(file).c_str(), &opened);
    db_->handle.reset(opened);
    if (status != SQLITE_OK) {
        throw std::runtime_error("catalog store: " + utf8OfPath(file) + " does not open");
    }
    if (sqlite3_busy_timeout(opened, kBusyTimeoutMs) != SQLITE_OK) {
        throw std::runtime_error(std::string("catalog store: ") + sqlite3_errmsg(opened));
    }
    exec(opened, kSchema);
    rehashListings(opened);
    for (Bytes& bucket : buckets_) {
        bucket.assign(kBucketBytes, 0);
    }
    Statement all(opened, "SELECT account, hash FROM listings");
    while (all.row()) {
        toggleBucket(all.bytes(0), all.bytes(1));
        ++count_;
    }
}

CatalogStore::~CatalogStore() = default;

void CatalogStore::toggleBucket(const Bytes& account, const Bytes& hash)
{
    Bytes& bucket = buckets_[bucketOf(account)];
    if (hash.size() != kBucketBytes) {
        throw std::logic_error("catalog store: a listing hash is 32 bytes");
    }
    for (std::size_t i = 0; i < kBucketBytes; ++i) {
        bucket[i] ^= hash[i];
    }
}

std::optional<Floor> CatalogStore::floorLocked() const
{
    if (count_ < capacity_) {
        return std::nullopt;
    }
    Statement last(db_->handle.get(), "SELECT weight, pow FROM listings ORDER BY weight, pow DESC, account DESC LIMIT 1");
    if (!last.row()) {
        return std::nullopt;
    }
    return Floor{last.number(0), last.bytes(1)};
}

void CatalogStore::dropLocked(const std::int64_t id, const Bytes& account, const Bytes& hash)
{
    sqlite3* const db = db_->handle.get();
    Statement(db, "DELETE FROM words WHERE rowid = ?").bind(static_cast<std::uint64_t>(id)).run();
    Statement(db, "DELETE FROM listings WHERE id = ?").bind(static_cast<std::uint64_t>(id)).run();
    toggleBucket(account, hash);
    --count_;
}

void CatalogStore::insertLocked(const CheckedListing& listing, const std::uint64_t firstSeen)
{
    sqlite3* const db = db_->handle.get();
    const ListingBody& body = listing.body;
    const std::string skeleton = body.removed ? std::string() : nameSkeleton(body.name);
    Statement(db,
        "INSERT INTO listings (account, bucket, seq, hash, issued_at, expires_at, removed, weight, pow, skeleton,"
        " first_seen, wire) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(listing.fingerprintRaw)
        .bind(static_cast<std::uint64_t>(bucketOf(listing.fingerprintRaw)))
        .bind(body.seq)
        .bind(listing.hash)
        .bind(body.issuedAt)
        .bind(expiresAt(body))
        .bind(static_cast<std::uint64_t>(body.removed ? 1 : 0))
        .bind(listing.aliasWeight)
        .bind(listing.pow)
        .bind(skeleton)
        .bind(firstSeen)
        .bind(listing.wire)
        .run();
    if (!body.removed) {
        Statement(db, "INSERT INTO words (rowid, name, about) VALUES (?, ?, ?)")
            .bind(static_cast<std::uint64_t>(sqlite3_last_insert_rowid(db)))
            .bind(body.name)
            .bind(body.about)
            .run();
    }
    toggleBucket(listing.fingerprintRaw, listing.hash);
    ++count_;
}

PublishAnswer CatalogStore::take(const Bytes& wire, const std::uint64_t now)
{
    std::optional<CheckedListing> checked;
    try {
        checked = checkListing(wire, registryRoot_, now);
    } catch (const BadListing& error) {
        return PublishAnswer{false, kRefusedBad, error.what(), std::nullopt};
    }

    const std::lock_guard<std::mutex> lock(mutex_);
    sqlite3* const db = db_->handle.get();
    exec(db, "BEGIN IMMEDIATE");
    try {
        PublishAnswer answer{true, {}, {}, std::nullopt};
        Statement held(db, "SELECT id, seq, hash, issued_at, skeleton, first_seen FROM listings WHERE account = ?");
        held.bind(checked->fingerprintRaw);
        if (held.row()) {
            const Held old{held.number(1), held.bytes(2), held.number(3)};
            switch (compareArrival(old, *checked)) {
            case Arrival::eOlder:
                answer = PublishAnswer{false, kRefusedStale, "a newer listing of the account is held", std::nullopt};
                break;
            case Arrival::eTooSoon:
                answer = PublishAnswer{false, kRefusedSoon, "the account's listing is too recent", std::nullopt};
                break;
            case Arrival::eSame:
                break;
            case Arrival::eNewer: {
                const bool sameName
                    = !checked->body.removed && held.text(4) == nameSkeleton(checked->body.name);
                const std::uint64_t firstSeen = sameName ? held.number(5) : now;
                dropLocked(held.id(0), checked->fingerprintRaw, old.hash);
                insertLocked(*checked, firstSeen);
                break;
            }
            }
        } else if (count_ < capacity_) {
            insertLocked(*checked, now);
        } else {
            Statement last(db,
                "SELECT id, account, hash, weight, pow FROM listings ORDER BY weight, pow DESC, account DESC LIMIT 1");
            if (!last.row()) {
                throw std::logic_error("catalog store: full with no listing");
            }
            const KeptKey lastKey{last.number(3), last.bytes(4), last.bytes(1)};
            if (keptBefore(keptKeyOf(*checked), lastKey)) {
                dropLocked(last.id(0), lastKey.account, last.bytes(2));
                insertLocked(*checked, now);
            } else {
                answer = PublishAnswer{
                    false, kRefusedFull, "the catalog is full", Floor{lastKey.aliasWeight, lastKey.pow}};
            }
        }
        exec(db, "COMMIT");
        return answer;
    } catch (...) {
        static_cast<void>(sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr));
        throw;
    }
}

bool CatalogStore::wants(const Item& item) const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    Statement held(db_->handle.get(), "SELECT seq, hash FROM listings WHERE account = ?");
    held.bind(item.account);
    if (!held.row()) {
        return true;
    }
    const std::uint64_t seq = held.number(0);
    return item.seq > seq || (item.seq == seq && item.hash < held.bytes(1));
}

Summary CatalogStore::summary() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    Summary summary;
    summary.count = count_;
    summary.buckets = buckets_;
    summary.floor = floorLocked();
    return summary;
}

std::vector<Item> CatalogStore::items(const std::vector<std::size_t>& buckets, const std::uint64_t now) const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    std::vector<Item> items;
    for (const std::size_t bucket : buckets) {
        Statement inBucket(
            db_->handle.get(), "SELECT account, seq, hash FROM listings WHERE bucket = ? AND expires_at > ?");
        inBucket.bind(static_cast<std::uint64_t>(bucket)).bind(now + kClockSkewSeconds);
        while (inBucket.row()) {
            items.push_back(Item{inBucket.bytes(0), inBucket.number(1), inBucket.bytes(2)});
        }
    }
    return items;
}

std::vector<Bytes> CatalogStore::listings(const std::vector<Bytes>& accounts, const std::uint64_t now) const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    std::vector<Bytes> listings;
    for (const Bytes& account : accounts) {
        Statement wire(db_->handle.get(), "SELECT wire FROM listings WHERE account = ? AND expires_at > ?");
        wire.bind(account).bind(now + kClockSkewSeconds);
        if (wire.row()) {
            listings.push_back(wire.bytes(0));
        }
    }
    return listings;
}

std::vector<Found> CatalogStore::search(
    const std::vector<std::string>& terms, const std::size_t limit, const std::uint64_t now) const
{
    std::string match;
    for (const std::string& term : terms) {
        if (!match.empty()) {
            match += ' ';
        }
        match += ftsPhrase(term);
    }
    const std::lock_guard<std::mutex> lock(mutex_);
    Statement found(db_->handle.get(),
        "SELECT listings.wire, listings.first_seen FROM words JOIN listings ON listings.id = words.rowid"
        " WHERE words MATCH ? AND listings.expires_at > ?"
        " ORDER BY listings.weight DESC, listings.first_seen, listings.pow, random() LIMIT ?");
    found.bind(match).bind(now).bind(static_cast<std::uint64_t>(std::min(limit, kSearchResults)));
    std::vector<Found> results;
    while (found.row()) {
        results.push_back(Found{found.bytes(0), found.number(1)});
    }
    return results;
}

std::size_t CatalogStore::sweep(const std::uint64_t now)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    sqlite3* const db = db_->handle.get();
    exec(db, "BEGIN IMMEDIATE");
    try {
        Statement expired(db, "SELECT id, account, hash FROM listings WHERE expires_at <= ?");
        expired.bind(now);
        std::vector<std::tuple<std::int64_t, Bytes, Bytes>> gone;
        while (expired.row()) {
            gone.emplace_back(expired.id(0), expired.bytes(1), expired.bytes(2));
        }
        for (const auto& [id, account, hash] : gone) {
            dropLocked(id, account, hash);
        }
        exec(db, "COMMIT");
        return gone.size();
    } catch (...) {
        static_cast<void>(sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr));
        throw;
    }
}

std::size_t CatalogStore::count() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return count_;
}

void CatalogStore::notePeer(const Peer& peer, const std::uint64_t now)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    sqlite3* const db = db_->handle.get();
    Statement upsert(db,
        "INSERT INTO peers (address, noted_at) VALUES (?, ?) ON CONFLICT (address) DO NOTHING");
    upsert.bind(peer.address).bind(now).run();
    Statement(db,
        "DELETE FROM peers WHERE address NOT IN (SELECT address FROM peers ORDER BY failures, answered_at DESC,"
        " noted_at DESC LIMIT ?)")
        .bind(static_cast<std::uint64_t>(kMaxPeers))
        .run();
}

void CatalogStore::peerAnswered(const std::string& address, const std::uint64_t now)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    Statement(db_->handle.get(), "UPDATE peers SET failures = 0, answered_at = ? WHERE address = ?")
        .bind(now)
        .bind(address)
        .run();
}

void CatalogStore::peerFailed(const std::string& address)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    sqlite3* const db = db_->handle.get();
    Statement(db, "UPDATE peers SET failures = failures + 1 WHERE address = ?").bind(address).run();
    Statement(db, "DELETE FROM peers WHERE address = ? AND failures >= ?")
        .bind(address)
        .bind(static_cast<std::uint64_t>(kNodeFailures))
        .run();
}

void CatalogStore::peerServedBad(const std::string& address, const std::uint64_t now)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    Statement(db_->handle.get(), "UPDATE peers SET bad_until = ? WHERE address = ?")
        .bind(now + kBadNodeSeconds)
        .bind(address)
        .run();
}

std::vector<Peer> CatalogStore::peers(const std::size_t most, const std::uint64_t now) const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    Statement chosen(db_->handle.get(),
        "SELECT address FROM peers WHERE bad_until <= ? ORDER BY random() LIMIT ?");
    chosen.bind(now).bind(static_cast<std::uint64_t>(most));
    std::vector<Peer> peers;
    while (chosen.row()) {
        peers.push_back(Peer{chosen.text(0)});
    }
    return peers;
}

}  // namespace bazarish::catalog
