// Bazarish project (c) 2026
#include "bazarish/DeviceSleep.hpp"

#include "Listeners.hpp"

#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <utility>

namespace bazarish::device {

namespace {

std::mutex g_hooksMutex;
std::shared_ptr<const SleepHooks> g_hooks;
std::optional<SleepProofClock::time_point> g_wakeDue;
Listeners<> g_wakeListeners;

std::shared_ptr<const SleepHooks> hooks()
{
    const std::lock_guard<std::mutex> lock(g_hooksMutex);
    return g_hooks;
}

}  // namespace

void setSleepHooks(SleepHooks hooks)
{
    if (!hooks.stirred || !hooks.wakeAt) {
        throw std::logic_error("device: a sleeping device needs both of its hooks");
    }
    const std::lock_guard<std::mutex> lock(g_hooksMutex);
    g_hooks = std::make_shared<const SleepHooks>(std::move(hooks));
    g_wakeDue.reset();
}

bool maySleep()
{
    return hooks() != nullptr;
}

void stirred()
{
    if (const std::shared_ptr<const SleepHooks> held = hooks()) {
        held->stirred();
    }
}

void wakeBy(const SleepProofClock::time_point at)
{
    const std::lock_guard<std::mutex> lock(g_hooksMutex);
    if (g_hooks == nullptr || at <= SleepProofClock::now() || (g_wakeDue.has_value() && *g_wakeDue <= at)) {
        return;
    }
    g_wakeDue = at;
    g_hooks->wakeAt(at);
}

void woke()
{
    {
        const std::lock_guard<std::mutex> lock(g_hooksMutex);
        if (g_wakeDue.has_value() && *g_wakeDue <= SleepProofClock::now()) {
            g_wakeDue.reset();
        }
    }
    g_wakeListeners.call();
}

WakeWatch::WakeWatch(std::function<void()> listener)
    : id_(g_wakeListeners.add(std::move(listener)))
{
}

WakeWatch::~WakeWatch()
{
    g_wakeListeners.remove(id_);
}

}  // namespace bazarish::device
