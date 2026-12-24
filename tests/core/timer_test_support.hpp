// Copyright (c) 2025 Joegen Baclor
// SPDX-License-Identifier: MPL-2.0
//
// Shared by the TimerService and TimingWheel tests.

#pragma once

#include <catch2/catch.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <vector>

namespace iora::test
{

/// \brief Milliseconds as a number: Catch2 prints a chrono value as {?}.
inline double toMs(std::chrono::duration<double, std::milli> duration)
{
  return duration.count();
}

/// \brief The middle value; a few outliers do not change it.
template <typename T>
T medianOf(std::vector<T> values)
{
  REQUIRE_FALSE(values.empty());
  std::sort(values.begin(), values.end());
  return values[values.size() / 2];
}

/// \brief How often a time is measured. The runs come one after the other, so one
/// stall of the host changes one value only.
constexpr int MEASURED_RUNS = 11;

/// \brief Limit of a wait that ends as soon as the expected thing happens. It turns
/// a hang into a failure; it says nothing about speed.
constexpr std::chrono::milliseconds HANG_LIMIT = std::chrono::seconds(10);

/// \brief Blocks a timer callback until release() or the end of the hold.
/// Declare it after the service or wheel: then no destructor waits for a blocked callback.
class CallbackHold
{
public:
  CallbackHold() : _released(_release.get_future().share()) {}

  /// \brief The call that blocks. After the release it returns at once.
  std::function<void()> blocker() const
  {
    return [entered = _entered, released = _released]()
    {
      entered->store(true);
      released.wait();
    };
  }

  bool entered() const { return _entered->load(); }
  void release() { _release.set_value(); }

private:
  std::shared_ptr<std::atomic<bool>> _entered{std::make_shared<std::atomic<bool>>(false)};
  std::promise<void> _release; // its destruction releases the callback too
  std::shared_future<void> _released;
};

/// \brief Times written on a timer thread and read on the test thread.
class FireTimes
{
public:
  using Clock = std::chrono::steady_clock;

  void record()
  {
    std::lock_guard<std::mutex> lock(_mutex);
    _times.push_back(Clock::now());
  }

  std::size_t count() const
  {
    std::lock_guard<std::mutex> lock(_mutex);
    return _times.size();
  }

  std::vector<Clock::time_point> all() const
  {
    std::lock_guard<std::mutex> lock(_mutex);
    return _times;
  }

private:
  mutable std::mutex _mutex;
  std::vector<Clock::time_point> _times;
};

/// \brief Checks that timers fire in the order of their deadlines.
/// The deadline of a timer is known only as a range: a stall of the test thread
/// between two schedule calls moves it. The order is wrong when a timer fired
/// before another one although its earliest possible deadline is after the
/// latest possible deadline of the other. Without a stall the ranges are a few
/// microseconds wide.
class FiringOrder
{
public:
  using Clock = std::chrono::steady_clock;

  /// \brief Calls scheduleFn(delay, callback) for one timer.
  template <typename ScheduleFn>
  void schedule(std::chrono::milliseconds delay, ScheduleFn &&scheduleFn)
  {
    const auto index = _deadlines.size();
    const auto before = Clock::now();
    scheduleFn(delay,
               std::function<void()>(
                 [this, index]()
                 {
                   std::lock_guard<std::mutex> lock(_mutex);
                   _fired.push_back(index);
                 }));
    _deadlines.push_back({before + delay, Clock::now() + delay});
  }

  bool allFired() const
  {
    std::lock_guard<std::mutex> lock(_mutex);
    return _fired.size() >= _deadlines.size();
  }

  void check() const
  {
    std::lock_guard<std::mutex> lock(_mutex);
    REQUIRE(_fired.size() == _deadlines.size());
    for (std::size_t i = 0; i < _fired.size(); ++i)
    {
      for (std::size_t j = i + 1; j < _fired.size(); ++j)
      {
        INFO("timer " << _fired[i] << " fired before timer " << _fired[j]);
        REQUIRE(_fired[i] != _fired[j]);
        CHECK(toMs(_deadlines[_fired[i]].earliest - _deadlines[_fired[j]].latest) <= 0.0);
      }
    }
  }

private:
  struct DeadlineRange
  {
    Clock::time_point earliest;
    Clock::time_point latest;
  };

  std::vector<DeadlineRange> _deadlines;
  mutable std::mutex _mutex;
  std::vector<std::size_t> _fired;
};

} // namespace iora::test
