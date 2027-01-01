// Bazarish project (c) 2027
#include "Errands.hpp"

#include <stdexcept>

namespace bazarish::client {

Errands::Errands(std::function<void()> news)
    : news_(std::move(news))
{
    thread_ = std::jthread([this](const std::stop_token& stop) { loop(stop); });
}

Errands::~Errands()
{
    stop();
}

void Errands::push(Job job)
{
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (thread_.get_stop_token().stop_requested()) {
            throw std::logic_error("an errand was given to errands already stopped");
        }
        jobs_.push_back(std::move(job));
    }
    wake_.notify_all();
}

void Errands::loop(const std::stop_token& stop)
{
    while (true) {
        Job job;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            if (!wake_.wait(lock, stop, [this]() { return !jobs_.empty(); }) || stop.stop_requested()) {
                return;
            }
            job = std::move(jobs_.front());
            jobs_.pop_front();
            busy_ = true;
        }
        Outcome outcome = job(stop);
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            busy_ = false;
            if (stop.stop_requested()) {
                return;
            }
            outcomes_.push_back(std::move(outcome));
        }
        news_();
    }
}

void Errands::settle()
{
    while (true) {
        Outcome outcome;
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            if (outcomes_.empty()) {
                return;
            }
            outcome = std::move(outcomes_.front());
            outcomes_.pop_front();
        }
        outcome();
    }
}

bool Errands::settleDue() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return !outcomes_.empty();
}

bool Errands::underWay() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return busy_ || !jobs_.empty() || !outcomes_.empty();
}

void Errands::stop(const std::function<void()>& cut)
{
    thread_.request_stop();
    if (cut) {
        cut();
    }
    if (thread_.joinable()) {
        thread_.join();
    }
    const std::lock_guard<std::mutex> lock(mutex_);
    jobs_.clear();
    outcomes_.clear();
}

}  // namespace bazarish::client
