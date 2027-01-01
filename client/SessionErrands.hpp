// Bazarish project (c) 2027
#pragma once

#include "Session.hpp"

#include <chrono>
#include <coroutine>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <stdexcept>
#include <type_traits>
#include <utility>

namespace bazarish::client {

inline constexpr std::chrono::milliseconds kServerRetryPause{10000};

inline std::int64_t utcMillisNow()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch())
        .count();
}

template <class Work, class Done, class Failed>
void Session::askServer(Work work, Done done, Failed failed, const Line line)
{
    ServerErrands& own = errandsOn(line);
    own.errands.run(
        [client = own.client, pause = serverPause_, work = std::move(work)](const std::stop_token&) {
            try {
                auto answer = work(*client);
                pause->untilMs.store(0);
                return answer;
            } catch (const std::exception&) {
                pause->untilMs.store(utcMillisNow() + kServerRetryPause.count());
                throw;
            }
        },
        std::move(done), std::move(failed));
}

// The work is a named one: GCC 12 destroys a temporary lambda of a co_await twice.
template <class Work>
auto Session::onServer(const Work& work, const Line line)
{
    using Answer = std::invoke_result_t<const Work&, Client&>;
    struct Asked {
        bool await_ready() const noexcept { return false; }
        void await_suspend(const std::coroutine_handle<> waits)
        {
            session.askServer(std::move(work),
                [this, waits](Answer given) {
                    answer.emplace(std::move(given));
                    waits.resume();
                },
                [this, waits](const std::exception&) {
                    failure = std::current_exception();
                    waits.resume();
                },
                line);
        }
        Answer await_resume()
        {
            if (failure) {
                std::rethrow_exception(failure);
            }
            return std::move(answer.value());
        }

        Session& session;
        Work work;
        Line line;
        std::optional<Answer> answer;
        std::exception_ptr failure;
    };
    return Asked{*this, work, line, std::nullopt, nullptr};
}

}  // namespace bazarish::client
