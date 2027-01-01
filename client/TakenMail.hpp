// Bazarish project (c) 2027
#pragma once

#include <mutex>
#include <set>
#include <string>
#include <vector>

namespace bazarish::client {

// Mailbox items taken in whose acknowledgement the server has not confirmed; read by the mail waiter.
class TakenMail {
public:
    void take(const std::string& id)
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        ids_.insert(id);
    }

    void acknowledged(const std::vector<std::string>& ids)
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const std::string& id : ids) {
            ids_.erase(id);
        }
    }

    void clear()
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        ids_.clear();
    }

    std::set<std::string> ids() const
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        return ids_;
    }

private:
    mutable std::mutex mutex_;
    std::set<std::string> ids_;
};

}  // namespace bazarish::client
