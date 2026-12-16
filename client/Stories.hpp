// Bazarish project (c) 2026
#pragma once

#include <nlohmann/json.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace bazarish::client {

// docs-main Stories.md, Limits.
inline constexpr std::size_t kMaxActiveStories = 24;
inline constexpr std::size_t kMaxStoriesPerDay = 24;
inline constexpr std::uint64_t kMaxStoryVideoBytes = 20 * 1024 * 1024;
inline constexpr std::int64_t kMaxStoryVideoSeconds = 60;
inline constexpr int kMinStoryLifeDays = 1;
inline constexpr int kMaxStoryLifeDays = 3;
inline constexpr std::int64_t kStoryDayMs = std::chrono::milliseconds(std::chrono::hours(24)).count();

inline constexpr char kTypeStory[] = "story";
inline constexpr char kTypeStorySeen[] = "story.seen";
inline constexpr char kTypeStoryReaction[] = "story.reaction";
inline constexpr char kTypeDeviceStory[] = "device.story";
inline constexpr char kTypeDeviceStorySeen[] = "device.story-seen";

enum class StoryAudienceMode { eExcept, eOnly };

struct StoryAudience {
    StoryAudienceMode mode = StoryAudienceMode::eExcept;
    std::set<std::string> contacts;

    bool takes(const std::string& fingerprint) const;

    friend bool operator==(const StoryAudience&, const StoryAudience&) = default;
};

nlohmann::json storyAudienceToJson(const StoryAudience& audience);
StoryAudience storyAudienceFromJson(const nlohmann::json& value);

enum class StoryKind { eImage, eVideo };

struct Story {
    std::string id;
    std::string author;
    std::int64_t sentAt = 0;
    std::int64_t expiresAt = 0;
    std::string text;
    StoryKind kind = StoryKind::eImage;
    // A photo's type; its bytes are kept apart.
    std::string mime;
    // The `video` file body as it travels; null for a photo.
    nlohmann::json video;
    bool seen = false;
    std::set<std::string> seenBy;
    // Who reacted and with what; on another's story, this account's own reaction.
    std::map<std::string, std::string> reactions;
    std::optional<StoryAudience> audience;
};

std::int64_t storyEnd(std::int64_t publishedAt, int lifeDays);

// Reads a `story` body; the picture of a photo is taken apart by the caller.
Story storyFromBody(const nlohmann::json& body, const std::string& id, const std::string& author,
    std::int64_t sentAt);

nlohmann::json storyBody(const Story& story);

nlohmann::json storyToJson(const Story& story);
Story storyFromJson(const nlohmann::json& stored);

class StoryBook {
public:
    explicit StoryBook(std::string ownFingerprint);

    struct Taken {
        bool taken = false;
        std::vector<std::string> evicted;
    };

    Taken take(Story story, std::int64_t nowMs);

    void addOwn(Story story);

    bool canPublish(std::int64_t nowMs) const;

    std::vector<std::string> sweep(std::int64_t nowMs);

    bool remove(const std::string& author, const std::string& id);

    bool markSeen(const std::string& author, const std::string& id);

    bool addViewer(const std::string& id, const std::string& viewer);

    bool setReaction(const std::string& author, const std::string& id, const std::string& reactor,
        const std::string& emoji);

    std::optional<Story> find(const std::string& author, const std::string& id) const;

    std::vector<Story> of(const std::string& author) const;

    std::vector<Story> all() const;

    std::optional<StoryAudience> lastAudience() const { return lastAudience_; }
    void setLastAudience(const StoryAudience& audience) { lastAudience_ = audience; }

    nlohmann::json toJson() const;
    static StoryBook fromJson(std::string ownFingerprint, const nlohmann::json& stored);

private:
    std::size_t activeOf(const std::string& author, std::int64_t nowMs) const;

    std::string own_;
    std::vector<Story> stories_;
    std::map<std::string, std::vector<std::int64_t>> arrivals_;
    std::optional<StoryAudience> lastAudience_;
};

}  // namespace bazarish::client
