// Bazarish project (c) 2026
#include "bazarish/DeviceSleep.hpp"

#include <ctime>

namespace bazarish::device {

SleepProofClock::time_point SleepProofClock::now() noexcept
{
#ifdef __linux__
    std::timespec at{};
    (void)clock_gettime(CLOCK_BOOTTIME, &at);
    return time_point(std::chrono::seconds(at.tv_sec) + std::chrono::nanoseconds(at.tv_nsec));
#else
    return time_point(std::chrono::duration_cast<duration>(
        std::chrono::steady_clock::now().time_since_epoch()));
#endif
}

}  // namespace bazarish::device
