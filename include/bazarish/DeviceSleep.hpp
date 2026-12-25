// Bazarish project (c) 2026
#pragma once

#include <chrono>
#include <cstdint>
#include <functional>

namespace bazarish::device {

// Goes on counting while the device sleeps, where the system offers such a clock.
struct SleepProofClock {
    using duration = std::chrono::nanoseconds;
    using rep = duration::rep;
    using period = duration::period;
    using time_point = std::chrono::time_point<SleepProofClock>;
    static constexpr bool is_steady = true;

    static time_point now() noexcept;
};

struct SleepHooks {
    std::function<void()> stirred;
    std::function<void(SleepProofClock::time_point)> wakeAt;
};

void setSleepHooks(SleepHooks hooks);
bool maySleep();

void stirred();
// One wake-up stands at a time, the earliest asked: a waiter that needs a later one asks again after woke().
void wakeBy(SleepProofClock::time_point at);
void woke();

// Calls its listener, on the thread that calls woke(), for as long as it lives.
class WakeWatch {
public:
    explicit WakeWatch(std::function<void()> listener);
    ~WakeWatch();
    WakeWatch(const WakeWatch&) = delete;
    WakeWatch& operator=(const WakeWatch&) = delete;

private:
    const std::uint64_t id_;
};

}  // namespace bazarish::device
