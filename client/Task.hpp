// Bazarish project (c) 2027
#pragma once

#include <coroutine>
#include <exception>
#include <optional>
#include <stdexcept>
#include <utility>

namespace bazarish::client {

class TaskDropped : public std::runtime_error {
public:
    TaskDropped()
        : std::runtime_error("the account was switched off or moved before the server answered")
    {
    }
};

template <class T>
class Task;

namespace detail {

struct TaskPromiseBase {
    struct Final {
        bool await_ready() const noexcept { return false; }
        template <class Promise>
        std::coroutine_handle<> await_suspend(const std::coroutine_handle<Promise> ended) const noexcept
        {
            const std::coroutine_handle<> waits = ended.promise().waits;
            return waits ? waits : std::noop_coroutine();
        }
        void await_resume() const noexcept {}
    };

    std::suspend_always initial_suspend() const noexcept { return {}; }
    Final final_suspend() const noexcept { return {}; }
    void unhandled_exception() { failure = std::current_exception(); }

    std::coroutine_handle<> waits;
    std::exception_ptr failure;
};

template <class T>
struct TaskPromise : TaskPromiseBase {
    Task<T> get_return_object();
    void return_value(T given) { value.emplace(std::move(given)); }
    T take()
    {
        if (failure) {
            std::rethrow_exception(failure);
        }
        return std::move(value.value());
    }

    std::optional<T> value;
};

template <>
struct TaskPromise<void> : TaskPromiseBase {
    Task<void> get_return_object();
    void return_void() {}
    void take() const
    {
        if (failure) {
            std::rethrow_exception(failure);
        }
    }
};

}  // namespace detail

template <class T = void>
class [[nodiscard]] Task {
public:
    using promise_type = detail::TaskPromise<T>;
    using Handle = std::coroutine_handle<promise_type>;

    explicit Task(const Handle handle)
        : handle_(handle)
    {
    }
    Task(Task&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr))
    {
    }
    Task& operator=(Task&& other) noexcept
    {
        std::swap(handle_, other.handle_);
        return *this;
    }
    Task(const Task&) = delete;
    Task& operator=(const Task&) = delete;
    ~Task()
    {
        if (handle_) {
            handle_.destroy();
        }
    }

    bool await_ready() const noexcept { return false; }
    std::coroutine_handle<> await_suspend(const std::coroutine_handle<> waits) noexcept
    {
        handle_.promise().waits = waits;
        return handle_;
    }
    T await_resume() { return handle_.promise().take(); }

    void start() { handle_.resume(); }
    bool done() const { return handle_.done(); }
    T take() { return handle_.promise().take(); }

private:
    Handle handle_;
};

namespace detail {

template <class T>
Task<T> TaskPromise<T>::get_return_object()
{
    return Task<T>(Task<T>::Handle::from_promise(*this));
}

inline Task<void> TaskPromise<void>::get_return_object()
{
    return Task<void>(Task<void>::Handle::from_promise(*this));
}

}  // namespace detail

}  // namespace bazarish::client
