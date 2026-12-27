// Bazarish project (c) 2026
#include "Stories.hpp"

#include "TestUtil.hpp"

#include <bazarish/JsonRead.hpp>
#include <nlohmann/json.hpp>

#include <cstdint>
#include <cstdio>
#include <limits>
#include <map>
#include <string>

using namespace bazarish::client;

namespace {

constexpr char kOwn[] = "own";
constexpr char kAnna[] = "anna";
constexpr char kBob[] = "bob";
constexpr std::int64_t kStart = 1'000'000'000'000;
constexpr std::int64_t kMinuteMs = 60'000;

Story photo(const std::string& author, const std::string& id, const std::int64_t sentAt, const int days = 1)
{
    Story story;
    story.id = id;
    story.author = author;
    story.sentAt = sentAt;
    story.expiresAt = storyEnd(sentAt, days);
    return story;
}

Story video(const std::string& author, const std::string& id, const std::int64_t sentAt, const std::uint64_t size)
{
    Story story = photo(author, id, sentAt);
    story.kind = StoryKind::eVideo;
    story.video = {{"size", size}, {"torrent", nlohmann::json::object()}};
    return story;
}

void testLife()
{
    CHECK(storyEnd(kStart, kMaxStoryLifeDays) == kStart + 3 * kStoryDayMs);
    CHECK_THROWS(storyEnd(kStart, 0));
    CHECK_THROWS(storyEnd(kStart, kMaxStoryLifeDays + 1));

    StoryBook book(kOwn);
    Story longer = photo(kAnna, "a", kStart);
    longer.expiresAt = kStart + 10 * kStoryDayMs;
    CHECK(book.take(longer, kStart).taken);
    CHECK(book.find(kAnna, "a")->expiresAt == kStart + kMaxStoryLifeDays * kStoryDayMs);
    CHECK(!book.take(photo(kAnna, "old", kStart - 2 * kStoryDayMs), kStart).taken);
    CHECK(book.sweep(kStart + kMaxStoryLifeDays * kStoryDayMs) == std::vector<std::string>{"a"});
    CHECK(book.all().empty());
}

void testRefusals()
{
    StoryBook book(kOwn);
    CHECK(!book.take(photo(kOwn, "mine", kStart), kStart).taken);
    CHECK(book.take(video(kAnna, "fits", kStart, kMaxStoryVideoBytes), kStart).taken);
    CHECK(!book.take(video(kAnna, "big", kStart, kMaxStoryVideoBytes + 1), kStart).taken);
    CHECK(!book.take(photo(kAnna, "fits", kStart), kStart).taken);
    Story farAhead = photo(kAnna, "far", kStart);
    farAhead.sentAt = std::numeric_limits<std::int64_t>::max();
    farAhead.expiresAt = std::numeric_limits<std::int64_t>::max();
    CHECK(!book.take(farAhead, kStart).taken);
    Story beforeEpoch = photo(kAnna, "before", kStart);
    beforeEpoch.sentAt = -1;
    CHECK(!book.take(beforeEpoch, 0).taken);
    CHECK(!book.find(kAnna, "far").has_value() && !book.find(kAnna, "before").has_value());
}

std::string numbered(const std::string& prefix, const std::size_t i)
{
    return prefix + std::to_string(i);
}

void testActiveCapEvictsOldest()
{
    StoryBook book(kOwn);
    CHECK(book.take(photo(kBob, "b", kStart), kStart).taken);
    for (std::size_t i = 0; i < kMaxActiveStories; ++i) {
        const std::int64_t at = kStart + static_cast<std::int64_t>(i) * kMinuteMs;
        CHECK(book.take(photo(kAnna, numbered("a", i), at, kMaxStoryLifeDays), at).taken);
    }
    const std::int64_t nextDay = kStart + kStoryDayMs + kMinuteMs;
    const StoryBook::Taken taken = book.take(photo(kAnna, "new", nextDay, kMaxStoryLifeDays), nextDay);
    CHECK(taken.taken);
    CHECK(taken.evicted == std::vector<std::string>{"a0"});
    CHECK(book.of(kAnna).size() == kMaxActiveStories);
    CHECK(book.find(kBob, "b").has_value());
}

void testDailyCap()
{
    StoryBook book(kOwn);
    for (std::size_t i = 0; i < kMaxStoriesPerDay; ++i) {
        CHECK(book.take(photo(kAnna, numbered("a", i), kStart), kStart).taken);
        CHECK(book.remove(kAnna, numbered("a", i)));
    }
    CHECK(!book.take(photo(kAnna, "over", kStart), kStart).taken);
    CHECK(book.take(photo(kBob, "other", kStart), kStart).taken);
    const std::int64_t later = kStart + kStoryDayMs + 1;
    CHECK(book.take(photo(kAnna, "later", later), later).taken);
}

void testOwnAndAudience()
{
    StoryAudience except;
    except.contacts = {kBob};
    CHECK(except.takes(kAnna) && !except.takes(kBob));
    StoryAudience only{StoryAudienceMode::eOnly, {kBob}};
    CHECK(!only.takes(kAnna) && only.takes(kBob));

    StoryBook book(kOwn);
    Story mine = photo(kOwn, "m", kStart);
    CHECK_THROWS(book.addOwn(mine));
    mine.audience = only;
    book.addOwn(mine);
    CHECK(book.lastAudience() == only);
    CHECK(book.addViewer("m", kBob));
    CHECK(!book.addViewer("m", kBob));
    for (std::size_t i = 1; i < kMaxActiveStories; ++i) {
        Story more = photo(kOwn, numbered("m", i), kStart);
        more.audience = only;
        book.addOwn(more);
    }
    CHECK(!book.canPublish(kStart));
    CHECK(book.canPublish(storyEnd(kStart, 1)));

    CHECK(book.setReaction(kOwn, "m", kBob, "+"));
    CHECK(!book.setReaction(kOwn, "m", kBob, "+"));
    CHECK(book.setReaction(kOwn, "m", kAnna, "-"));
    CHECK(book.setReaction(kOwn, "m", kAnna, ""));
    CHECK(!book.setReaction(kOwn, "missing", kBob, "+"));

    const StoryBook back = StoryBook::fromJson(kOwn, nlohmann::json::parse(book.toJson().dump()));
    CHECK((back.find(kOwn, "m")->reactions == std::map<std::string, std::string>{{kBob, "+"}}));
    CHECK(back.toJson() == book.toJson());
    CHECK(back.find(kOwn, "m")->seenBy == std::set<std::string>{kBob});
}

void testBody()
{
    const nlohmann::json body{{"expiresAt", kStart}, {"text", "hi"},
        {"video", {{"size", 5}, {"torrent", nlohmann::json::object()}}}};
    const Story story = storyFromBody(body, "id", kAnna, kStart);
    CHECK(story.kind == StoryKind::eVideo && story.text == "hi");
    CHECK(storyBody(story) == body);
    CHECK(storyFromBody({{"expiresAt", kStart}, {"image", nlohmann::json::object()}}, "i", kAnna, kStart).kind
        == StoryKind::eImage);
    Story filmed = video(kAnna, "filmed", kStart, kMaxStoryVideoBytes);
    filmed.video["torrent"]["peers"] = nlohmann::json::array({"somewhere.b32.i2p"});
    StoryBook watched(kOwn);
    CHECK(watched.take(filmed, kStart).taken);
    const nlohmann::json row{{"book", watched.toJson()}};
    CHECK(StoryBook::fromJson(kOwn, bazarish::parseJson(row.dump()).at("book")).toJson() == watched.toJson());

    CHECK_THROWS(storyFromBody({{"expiresAt", kStart}}, "x", kAnna, kStart));
    CHECK_THROWS(storyFromBody(
        {{"expiresAt", kStart}, {"image", nlohmann::json::object()}, {"video", body.at("video")}}, "x", kAnna, kStart));
    CHECK_THROWS(storyFromBody({{"expiresAt", kStart}, {"video", {{"size", 5}}}}, "x", kAnna, kStart));
}

}  // namespace

int main()
try {
    testLife();
    testRefusals();
    testActiveCapEvictsOldest();
    testDailyCap();
    testOwnAndAudience();
    testBody();
    std::fprintf(stderr, "TestStories passed\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
