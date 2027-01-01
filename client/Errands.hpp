// Bazarish project (c) 2027
#pragma once

#include <condition_variable>
#include <cstddef>
#include <deque>
#include <exception>
#include <functional>
#include <memory>
#include <mutex>
#include <stop_token>
#include <thread>
#include <utility>

namespace bazarish::client {

class Errands {
public:
    explicit Errands(std::function<void()> news);
    ~Errands();
    Errands(const Errands&) = delete;
    Errands& operator=(const Errands&) = delete;

    template <class Work, class Done, class Failed>
    void run(Work work, Done done, Failed failed)
    {
        push([work = std::move(work), done = std::move(done), failed = std::move(failed)](
                 const std::stop_token& stop) -> Outcome {
            try {
                auto result = std::make_shared<decltype(work(stop))>(work(stop));
                return [done, result]() { done(std::move(*result)); };
            } catch (const std::exception&) {
                return [failed, error = std::current_exception()]() {
                    try {
                        std::rethrow_exception(error);
                    } catch (const std::exception& told) {
                        failed(told);
                    }
                };
            }
        });
    }

    void settle();
    bool settleDue() const;
    bool underWay() const;
    void stop(const std::function<void()>& cut = {});

private:
    using Outcome = std::function<void()>;
    using Job = std::function<Outcome(const std::stop_token&)>;

    void push(Job job);
    void loop(const std::stop_token& stop);

    const std::function<void()> news_;
    mutable std::mutex mutex_;
    std::condition_variable_any wake_;
    std::deque<Job> jobs_;
    std::deque<Outcome> outcomes_;
    bool busy_ = false;
    std::jthread thread_;
};

}  // namespace bazarish::client
