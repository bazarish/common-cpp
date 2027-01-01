// Bazarish project (c) 2027
#include "Errands.hpp"

#include "TestUtil.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace bazarish;
using bazarish::client::Errands;

namespace {

class Hold {
public:
    void wait(const std::stop_token& stop)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        began_ = true;
        changed_.notify_all();
        changed_.wait(lock, stop, [this]() { return released_; });
    }
    void waitBegun()
    {
        std::unique_lock<std::mutex> lock(mutex_);
        changed_.wait(lock, [this]() { return began_; });
    }
    void release()
    {
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            released_ = true;
        }
        changed_.notify_all();
    }

private:
    std::mutex mutex_;
    std::condition_variable_any changed_;
    bool began_ = false;
    bool released_ = false;
};

const auto ignored = [](const std::exception&) {};

void outcomesComeInOrderOnTheOwnersThread()
{
    std::atomic<int> news{0};
    Errands errands([&news]() { ++news; });
    std::vector<std::string> told;
    const std::thread::id owner = std::this_thread::get_id();
    std::atomic<bool> apart{true};
    errands.run(
        [&apart, owner](const std::stop_token&) {
            apart = apart && std::this_thread::get_id() != owner;
            return 1;
        },
        [&told](const int answer) { told.push_back("done " + std::to_string(answer)); }, ignored);
    errands.run([](const std::stop_token&) -> int { throw std::runtime_error("refused"); },
        [&told](int) { told.emplace_back("wrong"); },
        [&told](const std::exception& error) { told.emplace_back(error.what()); });
    CHECK(testutil::waitFor([&news]() { return news.load() == 2; }));
    CHECK(told.empty());
    CHECK(errands.settleDue() && errands.underWay());
    errands.settle();
    CHECK(apart);
    CHECK((told == std::vector<std::string>{"done 1", "refused"}));
    CHECK(!errands.settleDue() && !errands.underWay());
}

void anOutcomeThatThrowsLeavesTheRest()
{
    std::atomic<int> news{0};
    Errands errands([&news]() { ++news; });
    int settled = 0;
    errands.run([](const std::stop_token&) { return true; },
        [](bool) { throw std::runtime_error("the disk is full"); }, ignored);
    errands.run([](const std::stop_token&) { return true; }, [&settled](bool) { ++settled; }, ignored);
    CHECK(testutil::waitFor([&news]() { return news.load() == 2; }));
    CHECK_THROWS(errands.settle());
    CHECK(settled == 0 && errands.settleDue());
    errands.settle();
    CHECK(settled == 1);
}

void aStopCutsWhatIsUnderWayAndDropsTheRest()
{
    Errands errands([]() {});
    Hold hold;
    bool cut = false;
    int settled = 0;
    const auto count = [&settled](bool) { ++settled; };
    const auto countFailed = [&settled](const std::exception&) { ++settled; };
    errands.run(
        [&hold](const std::stop_token& stop) {
            hold.wait(stop);
            return true;
        },
        count, countFailed);
    errands.run([](const std::stop_token&) { return true; }, count, countFailed);
    hold.waitBegun();
    errands.stop([&cut]() { cut = true; });
    errands.settle();
    CHECK(cut && settled == 0 && !errands.underWay());
    CHECK_THROWS(errands.run([](const std::stop_token&) { return true; }, count, countFailed));
}

}  // namespace

int main()
try {
    outcomesComeInOrderOnTheOwnersThread();
    anOutcomeThatThrowsLeavesTheRest();
    aStopCutsWhatIsUnderWayAndDropsTheRest();
    std::printf("TestErrands ok\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
