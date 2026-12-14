// Bazarish project (c) 2026
#include "Stories.hpp"

#include <algorithm>
#include <iterator>
#include <limits>
#include <stdexcept>
#include <utility>

namespace bazarish::client {

namespace {

constexpr char kModeExcept[] = "except";
constexpr char kModeOnly[] = "only";
constexpr char kKindImage[] = "image";
constexpr char kKindVideo[] = "video";
constexpr std::int64_t kMaxStoryLifeMs = kMaxStoryLifeDays * kStoryDayMs;

std::string kindName(const StoryKind kind)
{
    return kind == StoryKind::eVideo ? kKindVideo : kKindImage;
}

StoryKind kindFrom(const std::string& name)
{
    if (name == kKindImage) {
        return StoryKind::eImage;
    }
    if (name == kKindVideo) {
        return StoryKind::eVideo;
    }
    throw std::invalid_argument("a story is a photo or a video");
}

std::uint64_t videoSize(const Story& story)
{
    return story.video.at("size").get<std::uint64_t>();
}

}  // namespace

nlohmann::json storyToJson(const Story& story)
{
    nlohmann::json out{
        {"id", story.id},
        {"author", story.author},
        {"sentAt", story.sentAt},
        {"expiresAt", story.expiresAt},
        {"text", story.text},
        {"kind", kindName(story.kind)},
        {"mime", story.mime},
        {"seen", story.seen},
        {"seenBy", story.seenBy},
        {"reactions", story.reactions},
    };
    if (story.kind == StoryKind::eVideo) {
        out["video"] = story.video;
    }
    if (story.audience.has_value()) {
        out["audience"] = storyAudienceToJson(*story.audience);
    }
    return out;
}

Story storyFromJson(const nlohmann::json& stored)
{
    Story story;
    story.id = stored.at("id").get<std::string>();
    story.author = stored.at("author").get<std::string>();
    story.sentAt = stored.at("sentAt").get<std::int64_t>();
    story.expiresAt = stored.at("expiresAt").get<std::int64_t>();
    story.text = stored.at("text").get<std::string>();
    story.kind = kindFrom(stored.at("kind").get<std::string>());
    story.mime = stored.value("mime", std::string());
    story.seen = stored.value("seen", false);
    story.seenBy = stored.value("seenBy", std::set<std::string>());
    story.reactions = stored.value("reactions", std::map<std::string, std::string>());
    if (story.kind == StoryKind::eVideo) {
        story.video = stored.at("video");
    }
    if (stored.contains("audience")) {
        story.audience = storyAudienceFromJson(stored.at("audience"));
    }
    return story;
}

bool StoryAudience::takes(const std::string& fingerprint) const
{
    const bool named = contacts.contains(fingerprint);
    return mode == StoryAudienceMode::eOnly ? named : !named;
}

nlohmann::json storyAudienceToJson(const StoryAudience& audience)
{
    return {
        {"mode", audience.mode == StoryAudienceMode::eOnly ? kModeOnly : kModeExcept},
        {"contacts", audience.contacts},
    };
}

StoryAudience storyAudienceFromJson(const nlohmann::json& value)
{
    StoryAudience audience;
    const std::string mode = value.at("mode").get<std::string>();
    if (mode == kModeOnly) {
        audience.mode = StoryAudienceMode::eOnly;
    } else if (mode == kModeExcept) {
        audience.mode = StoryAudienceMode::eExcept;
    } else {
        throw std::invalid_argument("a story audience is \"except\" or \"only\"");
    }
    audience.contacts = value.at("contacts").get<std::set<std::string>>();
    return audience;
}

std::int64_t storyEnd(const std::int64_t publishedAt, const int lifeDays)
{
    if (lifeDays < kMinStoryLifeDays || lifeDays > kMaxStoryLifeDays) {
        throw std::invalid_argument("a story lives 1, 2 or 3 days");
    }
    return publishedAt + lifeDays * kStoryDayMs;
}

Story storyFromBody(const nlohmann::json& body, const std::string& id, const std::string& author,
    const std::int64_t sentAt)
{
    const bool image = body.contains(kKindImage);
    const bool video = body.contains(kKindVideo);
    if (image == video) {
        throw std::invalid_argument("a story carries one photo or one video");
    }
    Story story;
    story.id = id;
    story.author = author;
    story.sentAt = sentAt;
    story.expiresAt = body.at("expiresAt").get<std::int64_t>();
    story.text = body.value("text", std::string());
    story.kind = video ? StoryKind::eVideo : StoryKind::eImage;
    if (image) {
        story.mime = body.at(kKindImage).value("mime", std::string());
    }
    if (video) {
        story.video = body.at(kKindVideo);
        if (!story.video.at("torrent").is_object()) {
            throw std::invalid_argument("a video story travels as a torrent");
        }
        static_cast<void>(videoSize(story));
    }
    return story;
}

nlohmann::json storyBody(const Story& story)
{
    nlohmann::json body{{"expiresAt", story.expiresAt}, {"text", story.text}};
    if (story.kind == StoryKind::eVideo) {
        body[kKindVideo] = story.video;
    }
    return body;
}

StoryBook::StoryBook(std::string ownFingerprint) : own_(std::move(ownFingerprint)) {}

StoryBook::Taken StoryBook::take(Story story, const std::int64_t nowMs)
{
    Taken result;
    if (story.author == own_ || find(story.author, story.id).has_value()) {
        return result;
    }
    if (story.sentAt < 0 || story.sentAt > std::numeric_limits<std::int64_t>::max() - kMaxStoryLifeMs) {
        return result;
    }
    story.expiresAt = std::min(story.expiresAt, story.sentAt + kMaxStoryLifeMs);
    if (story.expiresAt <= nowMs) {
        return result;
    }
    if (story.kind == StoryKind::eVideo && videoSize(story) > kMaxStoryVideoBytes) {
        return result;
    }
    std::vector<std::int64_t>& arrived = arrivals_[story.author];
    std::erase_if(arrived, [nowMs](const std::int64_t at) { return at <= nowMs - kStoryDayMs; });
    if (arrived.size() >= kMaxStoriesPerDay) {
        return result;
    }
    arrived.push_back(nowMs);
    while (activeOf(story.author, nowMs) >= kMaxActiveStories) {
        const auto oldest = std::min_element(stories_.begin(), stories_.end(),
            [&](const Story& left, const Story& right) {
                const bool leftHis = left.author == story.author;
                const bool rightHis = right.author == story.author;
                if (leftHis != rightHis) {
                    return leftHis;
                }
                return left.sentAt < right.sentAt;
            });
        result.evicted.push_back(oldest->id);
        stories_.erase(oldest);
    }
    stories_.push_back(std::move(story));
    result.taken = true;
    return result;
}

void StoryBook::addOwn(Story story)
{
    if (story.author != own_ || !story.audience.has_value()) {
        throw std::logic_error("an own story carries this account and its audience");
    }
    lastAudience_ = story.audience;
    if (!find(story.author, story.id).has_value()) {
        stories_.push_back(std::move(story));
    }
}

bool StoryBook::canPublish(const std::int64_t nowMs) const
{
    return activeOf(own_, nowMs) < kMaxActiveStories;
}

std::vector<std::string> StoryBook::sweep(const std::int64_t nowMs)
{
    std::vector<std::string> ended;
    std::erase_if(stories_, [&](const Story& story) {
        if (story.expiresAt > nowMs) {
            return false;
        }
        ended.push_back(story.id);
        return true;
    });
    for (auto at = arrivals_.begin(); at != arrivals_.end();) {
        std::erase_if(at->second, [nowMs](const std::int64_t arrived) { return arrived <= nowMs - kStoryDayMs; });
        at = at->second.empty() ? arrivals_.erase(at) : std::next(at);
    }
    return ended;
}

bool StoryBook::remove(const std::string& author, const std::string& id)
{
    return std::erase_if(stories_, [&](const Story& story) { return story.author == author && story.id == id; })
        > 0;
}

bool StoryBook::markSeen(const std::string& author, const std::string& id)
{
    for (Story& story : stories_) {
        if (story.author == author && story.id == id && !story.seen) {
            story.seen = true;
            return true;
        }
    }
    return false;
}

bool StoryBook::addViewer(const std::string& id, const std::string& viewer)
{
    for (Story& story : stories_) {
        if (story.author == own_ && story.id == id) {
            return story.seenBy.insert(viewer).second;
        }
    }
    return false;
}

bool StoryBook::setReaction(const std::string& author, const std::string& id, const std::string& reactor,
    const std::string& emoji)
{
    for (Story& story : stories_) {
        if (story.author != author || story.id != id) {
            continue;
        }
        if (emoji.empty()) {
            return story.reactions.erase(reactor) > 0;
        }
        const auto [at, added] = story.reactions.try_emplace(reactor, emoji);
        if (!added && at->second == emoji) {
            return false;
        }
        at->second = emoji;
        return true;
    }
    return false;
}

std::optional<Story> StoryBook::find(const std::string& author, const std::string& id) const
{
    const auto found = std::find_if(stories_.begin(), stories_.end(),
        [&](const Story& story) { return story.author == author && story.id == id; });
    if (found == stories_.end()) {
        return std::nullopt;
    }
    return *found;
}

std::vector<Story> StoryBook::of(const std::string& author) const
{
    std::vector<Story> found;
    std::copy_if(stories_.begin(), stories_.end(), std::back_inserter(found),
        [&](const Story& story) { return story.author == author; });
    std::sort(found.begin(), found.end(), [](const Story& left, const Story& right) {
        return left.sentAt < right.sentAt;
    });
    return found;
}

std::vector<Story> StoryBook::all() const
{
    return stories_;
}

std::size_t StoryBook::activeOf(const std::string& author, const std::int64_t nowMs) const
{
    return static_cast<std::size_t>(std::count_if(stories_.begin(), stories_.end(),
        [&](const Story& story) { return story.author == author && story.expiresAt > nowMs; }));
}

nlohmann::json StoryBook::toJson() const
{
    nlohmann::json stories = nlohmann::json::array();
    for (const Story& story : stories_) {
        stories.push_back(storyToJson(story));
    }
    nlohmann::json out{{"stories", stories}, {"arrivals", arrivals_}};
    if (lastAudience_.has_value()) {
        out["lastAudience"] = storyAudienceToJson(*lastAudience_);
    }
    return out;
}

StoryBook StoryBook::fromJson(std::string ownFingerprint, const nlohmann::json& stored)
{
    StoryBook book(std::move(ownFingerprint));
    for (const nlohmann::json& story : stored.at("stories")) {
        book.stories_.push_back(storyFromJson(story));
    }
    book.arrivals_ = stored.at("arrivals").get<std::map<std::string, std::vector<std::int64_t>>>();
    if (stored.contains("lastAudience")) {
        book.lastAudience_ = storyAudienceFromJson(stored.at("lastAudience"));
    }
    return book;
}

}  // namespace bazarish::client
