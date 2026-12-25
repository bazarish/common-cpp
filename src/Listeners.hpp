// Bazarish project (c) 2026
#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <utility>
#include <vector>

namespace bazarish {

template <typename... Args>
class Listeners {
public:
    std::uint64_t add(std::function<void(const Args&...)> listener)
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const std::uint64_t id = ++next_;
        listeners_.emplace(id, std::move(listener));
        return id;
    }

    // Waits out a call already under way, so the listener's owner may go once this returns.
    void remove(const std::uint64_t id)
    {
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            listeners_.erase(id);
        }
        const std::lock_guard<std::mutex> waited(calling_);
    }

    void call(const Args&... args)
    {
        const std::lock_guard<std::mutex> calling(calling_);
        std::vector<std::function<void(const Args&...)>> listeners;
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            for (const auto& [id, listener] : listeners_) {
                listeners.push_back(listener);
            }
        }
        for (const std::function<void(const Args&...)>& listener : listeners) {
            listener(args...);
        }
    }

private:
    std::mutex mutex_;
    std::mutex calling_;
    std::map<std::uint64_t, std::function<void(const Args&...)>> listeners_;
    std::uint64_t next_ = 0;
};

}  // namespace bazarish
