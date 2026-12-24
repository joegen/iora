// Copyright (c) 2025 Joegen Baclor
// SPDX-License-Identifier: MPL-2.0
//
// Tests for TimingWheel

#define CATCH_CONFIG_MAIN
#include <catch2/catch.hpp>

#include "test_helpers.hpp"
#include "timer_test_support.hpp"
#include <iora/core/timing_wheel.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <deque>
#include <functional>
#include <future>
#include <memory>
#include <thread>
#include <vector>

using namespace iora::core;
using namespace std::chrono_literals;
using iora::test::FireTimes;
using iora::test::MEASURED_RUNS;
using iora::test::medianOf;
using iora::test::toMs;
using iora::test::waitFor;

namespace
{
using SteadyClock = std::chrono::steady_clock;

// How many passes of the tick thread may note a time between the deadline of a
// timer and its firing. The bucket of a timer is due at most one tick after the
// deadline, and two passes are at least one tick apart. So when one pass comes
// after the deadline and does not fire the timer, the next pass fires it. This
// holds for a stall of any length at any place.
constexpr long LATE_PASSES = 2;

// Enough passes for a median that a few stalls of the host do not change.
constexpr std::size_t MIN_PASSES = 11;

// One timer under measurement. Declared before the wheel that fires it.
struct TimerCell
{
  std::chrono::milliseconds delay{0};
  SteadyClock::time_point before{}; // read before the schedule call
  SteadyClock::time_point after{};  // read after it
  FireTimes fires;

  SteadyClock::time_point firedAt() const { return fires.all().at(0); }
};

// A deque never moves its elements, so the cell each callback holds stays valid
// while cells are added.
using TimerCells = std::deque<TimerCell>;

// Notes the time of every pass of the tick thread: its timer schedules itself
// again with a zero delay. Declared before the wheel.
struct PassLog
{
  FireTimes times;
  std::function<void()> note;

  void start(TimingWheel &tw)
  {
    note = [this, &tw]()
    {
      times.record();
      tw.schedule(0ms, note);
    };
    REQUIRE(tw.schedule(0ms, note) != InvalidTimerId);
  }
};

// Scheduler is a TimingWheel or a TimingWheelAdapter.
template <typename Scheduler>
TimerId scheduleCell(Scheduler &scheduler, TimerCells &cells, std::chrono::milliseconds delay)
{
  auto &cell = cells.emplace_back();
  cell.delay = delay;
  cell.before = SteadyClock::now();
  const auto id = scheduler.schedule(delay, [&cell]() { cell.fires.record(); });
  cell.after = SteadyClock::now();
  REQUIRE(id != InvalidTimerId);
  return id;
}

template <typename Scheduler>
void rescheduleCell(Scheduler &scheduler, TimerCell &cell, TimerId id,
                    std::chrono::milliseconds delay)
{
  cell.delay = delay;
  cell.before = SteadyClock::now();
  REQUIRE(scheduler.reschedule(id, delay));
  cell.after = SteadyClock::now();
}

// For FiringOrder::schedule
auto scheduleOn(TimingWheel &tw)
{
  return [&tw](std::chrono::milliseconds delay, std::function<void()> callback)
  { REQUIRE(tw.schedule(delay, std::move(callback)) != InvalidTimerId); };
}

bool waitAllFired(const TimerCells &cells)
{
  return waitFor(
    [&]()
    {
      return std::all_of(cells.begin(), cells.end(),
                         [](const TimerCell &c) { return c.fires.count() >= 1; });
    },
    10s);
}

// Each timer fired once, and not more than one tick before its deadline.
void checkFiredOnceNotEarly(const TimerCells &cells, std::chrono::milliseconds tick)
{
  for (std::size_t i = 0; i < cells.size(); ++i)
  {
    const auto &cell = cells[i];
    INFO("cell " << i << ": delay " << cell.delay.count() << " ms");
    REQUIRE(cell.fires.count() == 1);
    CHECK(toMs(cell.firedAt() - cell.before) >= toMs(cell.delay - tick));
  }
}

// No timer fired late. Lateness is counted in passes of the tick thread and not
// in milliseconds: a stall of the host stops the passes too. The pass log uses
// the wheel itself, so the median time between two passes is checked as well.
void checkNotLate(const TimerCells &cells, const PassLog &passes, std::chrono::milliseconds tick)
{
  const auto times = passes.times.all();
  std::vector<double> gapsMs;
  for (std::size_t i = 1; i < times.size(); ++i)
  {
    gapsMs.push_back(toMs(times[i] - times[i - 1]));
  }
  CHECK(medianOf(gapsMs) <= toMs(2 * tick));

  for (std::size_t i = 0; i < cells.size(); ++i)
  {
    const auto &cell = cells[i];
    const auto deadline = cell.after + cell.delay;
    const auto fired = cell.firedAt();
    const auto latePasses =
      std::count_if(times.begin(), times.end(), [&](SteadyClock::time_point t)
                    { return t > deadline && t <= fired; });
    INFO("cell " << i << ": delay " << cell.delay.count() << " ms");
    CHECK(latePasses <= LATE_PASSES);
  }
}

// Waits for all timers, stops the wheel and checks that each one fired once, not
// early and not late.
void finishAndCheckTimes(TimingWheel &tw, const TimerCells &cells, const PassLog &passes)
{
  REQUIRE(waitAllFired(cells));
  REQUIRE(waitFor([&]() { return passes.times.count() >= MIN_PASSES; }));
  tw.stop();
  checkFiredOnceNotEarly(cells, tw.tickDuration());
  checkNotLate(cells, passes, tw.tickDuration());
}

// Fastest time in ms from start() to the firing of one timer that is scheduled
// directly after start(), over several new wheels. The bucket of the timer is due
// a fixed number of ticks after start(), so load and stalls only add time. The
// fastest run shows the delay of the wheel itself. The wheel is otherwise idle:
// a pass log would give every pass work and hide a slow idle wheel.
double fastestFireMs(std::chrono::milliseconds delay, std::chrono::milliseconds tick,
                     std::size_t ticksPerWheel, std::size_t numWheels)
{
  std::vector<double> fireMs;
  for (int run = 0; run < MEASURED_RUNS; ++run)
  {
    INFO("run " << run);
    TimerCells cells;
    TimingWheel tw(tick, ticksPerWheel, numWheels);
    const auto start = SteadyClock::now();
    tw.start();
    scheduleCell(tw, cells, delay);
    REQUIRE(waitAllFired(cells));
    tw.stop();
    checkFiredOnceNotEarly(cells, tick);
    fireMs.push_back(toMs(cells.front().firedAt() - start));
  }
  return *std::min_element(fireMs.begin(), fireMs.end());
}

// Waits until the wheel has fired a new timer with this delay. A live timer
// whose deadline is two ticks earlier has fired by then.
void runWitness(TimingWheel &tw, std::chrono::milliseconds delay)
{
  auto ran = std::make_shared<std::atomic<bool>>(false);
  REQUIRE(tw.schedule(delay, [ran]() { ran->store(true); }) != InvalidTimerId);
  REQUIRE(waitFor([&]() { return ran->load(); }));
}

// Holds the tick thread inside a callback until destruction.
// Declare it after the wheel.
class TickThreadHold
{
public:
  explicit TickThreadHold(TimingWheel &tw)
  {
    auto held = std::make_shared<std::atomic<bool>>(false);
    auto released = _release.get_future().share();
    REQUIRE(tw.schedule(0ms,
                        [held, released]()
                        {
                          held->store(true);
                          released.wait();
                        }) != InvalidTimerId);
    REQUIRE(waitFor([&]() { return held->load(); }));
  }

private:
  std::promise<void> _release; // its destruction releases the thread
};
} // namespace

// ══════════════════════════════════════════════════════════════════════════════
// Schedule + Advance
// ══════════════════════════════════════════════════════════════════════════════

TEST_CASE("TW: schedule and advance fires callback", "[timing_wheel]")
{
  TimerCells cells;
  PassLog passes;
  TimingWheel tw(10ms, 16, 2);
  tw.start();
  passes.start(tw);

  scheduleCell(tw, cells, 15ms);

  finishAndCheckTimes(tw, cells, passes);
}

TEST_CASE("TW: cancel prevents callback", "[timing_wheel]")
{
  std::atomic<bool> fired{false};
  TimingWheel tw(10ms, 16, 2);
  tw.start();

  auto id = tw.schedule(500ms, [&]() { fired.store(true); });
  REQUIRE(tw.cancel(id));

  runWitness(tw, 530ms);
  tw.stop();
  REQUIRE_FALSE(fired.load());
}

TEST_CASE("TW: cancel returns false for unknown id", "[timing_wheel]")
{
  TimingWheel tw(10ms, 16, 2);
  tw.start();
  REQUIRE_FALSE(tw.cancel(999));
  tw.stop();
}

TEST_CASE("TW: reschedule changes delay", "[timing_wheel]")
{
  TimerCells cells;
  PassLog passes;
  TimingWheel tw(10ms, 16, 2);
  tw.start();
  passes.start(tw);

  auto id = scheduleCell(tw, cells, 2000ms);

  // Reschedule to fire sooner
  rescheduleCell(tw, cells.front(), id, 15ms);

  finishAndCheckTimes(tw, cells, passes); // at the new deadline, not at 2000 ms
}

TEST_CASE("TW: reschedule returns false for already-fired timer", "[timing_wheel]")
{
  std::atomic<bool> fired{false};
  TimingWheel tw(10ms, 16, 2);
  tw.start();

  auto id = tw.schedule(15ms, [&]() { fired.store(true); });

  // Wait for it to fire
  REQUIRE(waitFor([&]() { return fired.load(); }));

  REQUIRE_FALSE(tw.reschedule(id, 100ms));
  tw.stop();
}

// ══════════════════════════════════════════════════════════════════════════════
// Pending Count
// ══════════════════════════════════════════════════════════════════════════════

TEST_CASE("TW: pendingCount tracks scheduled/cancelled/fired", "[timing_wheel]")
{
  TimingWheel tw(10ms, 16, 2);
  tw.start();

  REQUIRE(tw.pendingCount() == 0);

  auto id1 = tw.schedule(2000ms, []() {});
  tw.schedule(2000ms, []() {});
  REQUIRE(tw.pendingCount() == 2);

  tw.cancel(id1);
  REQUIRE(tw.pendingCount() == 1);

  tw.stop();
}

// ══════════════════════════════════════════════════════════════════════════════
// Lifecycle
// ══════════════════════════════════════════════════════════════════════════════

TEST_CASE("TW: lifecycle states", "[timing_wheel][lifecycle]")
{
  TimingWheel tw(10ms, 16, 2);
  REQUIRE(tw.getState() == TimingWheelState::CREATED);

  tw.start();
  REQUIRE(tw.getState() == TimingWheelState::RUNNING);

  tw.stop();
  REQUIRE(tw.getState() == TimingWheelState::STOPPED);

  tw.reset();
  REQUIRE(tw.getState() == TimingWheelState::RESET);

  tw.start();
  REQUIRE(tw.getState() == TimingWheelState::RUNNING);
  tw.stop();
}

TEST_CASE("TW: schedule returns InvalidTimerId before start", "[timing_wheel][lifecycle]")
{
  TimingWheel tw(10ms, 16, 2);
  auto id = tw.schedule(10ms, []() {});
  REQUIRE(id == InvalidTimerId);
}

TEST_CASE("TW: schedule returns InvalidTimerId after stop", "[timing_wheel][lifecycle]")
{
  TimingWheel tw(10ms, 16, 2);
  tw.start();
  tw.stop();
  auto id = tw.schedule(10ms, []() {});
  REQUIRE(id == InvalidTimerId);
}

TEST_CASE("TW: drain fires expired pending timers", "[timing_wheel][lifecycle]")
{
  // Use 2000ms tick so tick thread won't fire the 5ms timers before drain
  TimingWheel tw(2000ms, 16, 2);
  tw.start();

  int count = 0;
  tw.schedule(5ms, [&]() { ++count; });
  tw.schedule(5ms, [&]() { ++count; });

  // Sleep past the 5ms deadlines so drain sees them as expired
  std::this_thread::sleep_for(10ms);

  auto stats = tw.drain(5000ms);
  REQUIRE(tw.pendingCount() == 0);
  REQUIRE(count == 2);
  REQUIRE(stats.fired == 2);
  REQUIRE(stats.cancelled == 0);
}

TEST_CASE("TW: shutdown convenience", "[timing_wheel][lifecycle]")
{
  TimingWheel tw(10ms, 16, 2);
  tw.start();
  tw.schedule(5ms, []() {});
  tw.shutdown(5000ms);
  REQUIRE(tw.getState() == TimingWheelState::STOPPED);
}

// ══════════════════════════════════════════════════════════════════════════════
// Exception Handling
// ══════════════════════════════════════════════════════════════════════════════

TEST_CASE("TW: exception in callback does not kill tick thread", "[timing_wheel][exception]")
{
  std::atomic<bool> thrown{false};
  std::atomic<bool> secondFired{false};
  TimingWheel tw(10ms, 16, 2);
  tw.start();

  // The second timer is scheduled after the throw, so it needs a live tick thread.
  tw.schedule(10ms,
              [&]()
              {
                thrown.store(true);
                throw std::runtime_error("boom");
              });
  REQUIRE(waitFor([&]() { return thrown.load(); }));
  tw.schedule(20ms, [&]() { secondFired.store(true); });

  REQUIRE(waitFor([&]() { return secondFired.load(); }));
  tw.stop();
}

TEST_CASE("TW: error callback receives exception", "[timing_wheel][exception]")
{
  std::atomic<bool> handlerCalled{false};
  TimingWheel tw(10ms, 16, 2);

  tw.setErrorCallback([&](TimerId, std::exception_ptr)
  {
    handlerCalled.store(true);
  });

  tw.start();
  tw.schedule(10ms, []() { throw std::runtime_error("boom"); });

  REQUIRE(waitFor([&]() { return handlerCalled.load(); }));
  tw.stop();
}

// ══════════════════════════════════════════════════════════════════════════════
// ITimerService Adapter
// ══════════════════════════════════════════════════════════════════════════════

TEST_CASE("TW: TimingWheelAdapter delegates correctly", "[timing_wheel][adapter]")
{
  TimerCells cells;
  PassLog passes;
  TimingWheel tw(10ms, 16, 2);
  tw.start();
  passes.start(tw);
  TimingWheelAdapter adapter(tw);

  scheduleCell(adapter, cells, 15ms);

  finishAndCheckTimes(tw, cells, passes);
}

TEST_CASE("TW: TimingWheelAdapter cancel", "[timing_wheel][adapter]")
{
  std::atomic<bool> fired{false};
  TimingWheel tw(10ms, 16, 2);
  tw.start();

  TimingWheelAdapter adapter(tw);
  auto id = adapter.schedule(500ms, [&]() { fired.store(true); });
  REQUIRE(adapter.cancel(id));

  runWitness(tw, 530ms);
  tw.stop();
  REQUIRE_FALSE(fired.load());
}

TEST_CASE("TW: tickDuration exposes the configured tick (task-4.7c)",
          "[timing_wheel][adapter]")
{
  TimingWheel tw(10ms, 16, 2);
  CHECK(tw.tickDuration() == 10ms); // const-after-construction: valid pre-start.
  tw.start();
  CHECK(tw.tickDuration() == 10ms); // unchanged by lifecycle.
  tw.stop();

  TimingWheel tw4(4ms, 32, 3);
  CHECK(tw4.tickDuration() == 4ms); // reflects the ctor value, not a constant.

  TimingWheelAdapter adapter(tw);
  CHECK(adapter.tickDuration() == tw.tickDuration()); // forwards the wheel getter.
}

TEST_CASE("TW: ITimerService::tickDuration defaults to a 0 sentinel for a "
          "non-overriding implementer (task-4.7c standoff resolution)",
          "[timing_wheel][adapter]")
{
  // A minimal ITimerService overriding ONLY the pure virtuals — proving the new
  // tickDuration() is NON-pure with a safe 0 ("granularity unknown") default, so
  // the 30+ existing implementers keep compiling without any change.
  struct BareTimer : ITimerService
  {
    TimerId schedule(std::chrono::milliseconds, std::function<void()>) override
    {
      return InvalidTimerId;
    }
    bool cancel(TimerId) override { return false; }
    bool reschedule(TimerId, std::chrono::milliseconds) override { return false; }
  };
  BareTimer t;
  CHECK(t.tickDuration() == 0ms);
}

// ══════════════════════════════════════════════════════════════════════════════
// Multiple Timers
// ══════════════════════════════════════════════════════════════════════════════

TEST_CASE("TW: multiple timers fire in order", "[timing_wheel]")
{
  // Each limit is far below the 25 ms between two deadlines, so timers that keep
  // the limits also fire in order.
  TimerCells cells;
  PassLog passes;
  TimingWheel tw(5ms, 16, 2);
  tw.start();
  passes.start(tw);

  scheduleCell(tw, cells, 70ms);
  scheduleCell(tw, cells, 20ms);
  scheduleCell(tw, cells, 45ms);

  finishAndCheckTimes(tw, cells, passes);
}

// ══════════════════════════════════════════════════════════════════════════════
// Concurrent Stress
// ══════════════════════════════════════════════════════════════════════════════

TEST_CASE("TW: timer with zero delay fires on next advance", "[timing_wheel]")
{
  TimerCells cells;
  PassLog passes;
  TimingWheel tw(10ms, 16, 2);
  tw.start();
  passes.start(tw);

  scheduleCell(tw, cells, 0ms);

  finishAndCheckTimes(tw, cells, passes);
}

TEST_CASE("TW: timer inserted during advance still fires", "[timing_wheel]")
{
  // Simulate heavy load: schedule timers with very short delays
  // while advance is running. All should eventually fire.
  TimingWheel tw(5ms, 16, 2);
  tw.start();

  constexpr int N = 50;
  std::atomic<int> fireCount{0};

  for (int i = 0; i < N; ++i)
  {
    tw.schedule(std::chrono::milliseconds(1 + (i % 10)),
      [&]() { fireCount.fetch_add(1); });
  }

  CHECK(waitFor([&]() { return fireCount.load() >= N; }));
  tw.stop();

  REQUIRE(fireCount.load() == N);
}

TEST_CASE("TW: DrainStats returned from drain", "[timing_wheel][drain]")
{
  // Use 2000ms tick so tick thread won't fire the 5ms timers before drain
  TimingWheel tw(2000ms, 16, 2);
  tw.start();

  tw.schedule(5ms, []() { std::this_thread::sleep_for(20ms); });
  tw.schedule(5ms, []() {});
  tw.schedule(5ms, []() {});

  // Sleep past the 5ms deadlines so drain sees them as expired
  std::this_thread::sleep_for(10ms);

  auto stats = tw.drain(5000ms);
  REQUIRE(stats.fired == 3);
  REQUIRE(stats.remaining == 0);
  REQUIRE(stats.cancelled == 0);
  REQUIRE(stats.elapsed >= 20ms); // the drain ran the callback that takes 20 ms
}

TEST_CASE("TW: drain cancels future timers without firing", "[timing_wheel][drain]")
{
  std::atomic<int> fired{0};
  TimingWheel tw(10ms, 16, 2);
  tw.start();

  tw.schedule(60000ms, [&]() { fired.fetch_add(1); });
  tw.schedule(60000ms, [&]() { fired.fetch_add(1); });
  tw.schedule(60000ms, [&]() { fired.fetch_add(1); });

  auto stats = tw.drain(5000ms);
  REQUIRE(stats.fired == 0);
  REQUIRE(stats.cancelled == 3);
  REQUIRE(stats.remaining == 0);
  REQUIRE(fired.load() == 0);
}

TEST_CASE("TW: drain timeout cancels remaining", "[timing_wheel][drain]")
{
  // The tick is longer than the sleep below plus a stall, so the tick thread does
  // not fire the 5ms timers. It is shorter than the drain timeout, because drain()
  // can wait one tick for the tick thread.
  TimingWheel tw(400ms, 16, 2);
  tw.start();

  // The third callback uses up the whole timeout of the drain
  constexpr auto drainTimeout = 500ms;
  std::atomic<int> fired{0};
  for (int i = 0; i < 100; ++i)
  {
    tw.schedule(5ms, [&]()
    {
      if (fired.fetch_add(1) + 1 == 3)
      {
        std::this_thread::sleep_for(drainTimeout);
      }
    });
  }

  // Sleep past the 5ms deadlines so drain sees them as expired
  std::this_thread::sleep_for(10ms);

  auto stats = tw.drain(drainTimeout);
  // Verify drain completed and returned stats
  REQUIRE(tw.getState() == TimingWheelState::STOPPED);
  REQUIRE(tw.pendingCount() == 0); // all cleaned up
  REQUIRE(stats.cancelled == 0); // all were expired (slept past deadline)
  REQUIRE(stats.fired == 3);      // the ones before the timeout
  REQUIRE(stats.remaining == 97); // the timeout left the others unfired
  REQUIRE(fired.load() == 3);
}

TEST_CASE("TW: drain fires expired timers in deadline order", "[timing_wheel][drain]")
{
  // Use 2000ms tick so tick thread won't fire the timers before drain
  iora::test::FiringOrder order;
  TimingWheel tw(2000ms, 16, 2);
  tw.start();

  // Schedule in non-deadline order
  order.schedule(30ms, scheduleOn(tw));
  order.schedule(10ms, scheduleOn(tw));
  order.schedule(20ms, scheduleOn(tw));

  // Sleep past all deadlines so drain sees them as expired
  std::this_thread::sleep_for(40ms);

  // Drain should fire in deadline order (earliest first)
  auto stats = tw.drain(5000ms);

  order.check();
  REQUIRE(stats.cancelled == 0);
}

TEST_CASE("TW: cascade from level 1 to level 0", "[timing_wheel][cascade]")
{
  // 10ms tick, 4 slots per wheel, 2 levels
  // Level 0 covers 4 * 10ms = 40ms
  // A timer with 50ms delay overflows level 0 → placed in level 1
  TimerCells cells;
  PassLog passes;
  TimingWheel tw(10ms, 4, 2);
  tw.start();
  passes.start(tw);

  scheduleCell(tw, cells, 50ms);

  finishAndCheckTimes(tw, cells, passes);
}

TEST_CASE("TW: dispatcher receives callbacks", "[timing_wheel][dispatch]")
{
  std::atomic<int> dispatchCount{0};
  auto dispatcher = [&](TimingWheel::Callback cb)
  {
    dispatchCount.fetch_add(1);
    cb(); // execute immediately but count the dispatch
  };

  TimerCells cells;
  PassLog passes;
  TimingWheel tw(5ms, 16, 2, dispatcher);
  tw.start();
  passes.start(tw);

  scheduleCell(tw, cells, 10ms);
  scheduleCell(tw, cells, 10ms);

  finishAndCheckTimes(tw, cells, passes);
  REQUIRE(dispatchCount.load() == 2 + static_cast<int>(passes.times.count()));
}

TEST_CASE("TW: adapter reschedule", "[timing_wheel][adapter]")
{
  TimerCells cells;
  PassLog passes;
  TimingWheel tw(10ms, 16, 2);
  tw.start();
  passes.start(tw);

  // Over-range and far away: it fires in this test only when it is rescheduled
  TimingWheelAdapter adapter(tw);
  auto id = scheduleCell(adapter, cells, 60000ms);
  rescheduleCell(adapter, cells.front(), id, 15ms);

  finishAndCheckTimes(tw, cells, passes);
}

TEST_CASE("TW: concurrent schedule + cancel stress", "[timing_wheel][stress]")
{
  TimingWheel tw(5ms, 64, 2);
  tw.start();

  constexpr int numThreads = 4;
  constexpr int opsPerThread = 1000;
  std::atomic<int> fireCount{0};
  std::atomic<int> cancelCount{0};

  std::vector<std::thread> threads;
  for (int t = 0; t < numThreads; ++t)
  {
    threads.emplace_back([&]()
    {
      for (int i = 0; i < opsPerThread; ++i)
      {
        auto id = tw.schedule(std::chrono::milliseconds(5 + (i % 50)),
          [&]() { fireCount.fetch_add(1); });
        if (i % 3 == 0 && id != InvalidTimerId && tw.cancel(id))
        {
          cancelCount.fetch_add(1);
        }
      }
    });
  }

  for (auto& t : threads) t.join();

  // No timer is lost: each one fired or was cancelled
  CHECK(waitFor([&]() { return tw.pendingCount() == 0; }));
  tw.stop();
  REQUIRE(fireCount.load() + cancelCount.load() == numThreads * opsPerThread);
}

// ══════════════════════════════════════════════════════════════════════════════
// Over-range (over-max-delay) handling — tracker 2026-09-10-1
//
// A delay exceeding the wheel's representable span (ticksPerWheel^numWheels
// ticks) must NOT fire early (numWheels==1) nor hang (numWheels>=2): insertEntry
// clamps it to the furthest bucket while preserving the real deadline, and the
// collectFromBucket/cascadeDown deadline gate re-defers it (via advance()'s
// scratch list) until it is in range. These tests fire on real steady_clock
// time. The time of the FIRST firing is checked, so a misfire within the span
// shows even when the timer fires again at its deadline.
// ══════════════════════════════════════════════════════════════════════════════

TEST_CASE("TW: over-range delay does not fire early (numWheels==1)",
          "[timing_wheel][overrange]")
{
  // span = 4 * 5ms = 20ms; 60ms is 3x over-range. Without the fix the masked
  // bucket fires within the first span (~5-20ms).
  TimerCells cells;
  PassLog passes;
  TimingWheel tw(5ms, 4, 1);
  tw.start();
  passes.start(tw);

  scheduleCell(tw, cells, 60ms);

  finishAndCheckTimes(tw, cells, passes);
}

TEST_CASE("TW: over-range delay does not fire early (numWheels>=2)",
          "[timing_wheel][overrange]")
{
  // span = 4^2 * 5ms = 80ms; 240ms is 3x over-range.
  TimerCells cells;
  PassLog passes;
  TimingWheel tw(5ms, 4, 2);
  tw.start();
  passes.start(tw);

  // Two timers, so that the top-level bucket defers more than one
  scheduleCell(tw, cells, 240ms);
  scheduleCell(tw, cells, 240ms);

  finishAndCheckTimes(tw, cells, passes);
}

TEST_CASE("TW: over-range entries do not hang or double-fire (ping-pong guard)",
          "[timing_wheel][overrange]")
{
  // Bounded-time hang probe: >=2 over-range entries in the same top-level bucket
  // are the ping-pong/hang scenario. Run on a worker thread; FAIL on timeout
  // (never raise the bound to mask a real hang). The shared flags are heap-owned
  // (shared_ptr captured BY VALUE) so that on the failure path — where we detach
  // a still-hung worker rather than join it — the worker never dereferences a
  // destroyed TEST_CASE stack frame.
  auto done = std::make_shared<std::atomic<bool>>(false);
  auto fireCount = std::make_shared<std::atomic<int>>(0);
  auto witnessRan = std::make_shared<std::atomic<bool>>(false);
  std::thread worker([done, fireCount, witnessRan]()
  {
    TimingWheel tw(2ms, 4, 2); // span = 4^2 * 2ms = 32ms
    tw.start();
    tw.schedule(200ms, [fireCount]() { fireCount->fetch_add(1); });
    tw.schedule(200ms, [fireCount]() { fireCount->fetch_add(1); });
    waitFor([&]() { return fireCount->load() >= 2; }, 2s);
    // Two spans more: a second firing of either timer would show
    tw.schedule(64ms, [witnessRan]() { witnessRan->store(true); });
    waitFor([&]() { return witnessRan->load(); }, 2s);
    tw.stop();
    done->store(true);
  });

  const bool completed = waitFor([&]() { return done->load(); }, 5s);
  if (completed) { worker.join(); }
  else { worker.detach(); } // hung: do not join (would hang the harness)

  REQUIRE(completed);              // timeout => hang => fail
  CHECK(witnessRan->load());
  CHECK(fireCount->load() == 2);   // both fired exactly once (no double-fire)
}

TEST_CASE("TW: last in-range delay is not clamped (boundary)",
          "[timing_wheel][overrange]")
{
  // span = 4 * 10ms = 40ms; 35ms (raw ticks 3 < 4) is the last-in-range region
  // and must fire at its true deadline, not be deferred/clamped.
  const auto fireMs = fastestFireMs(35ms, 10ms, 4, 1);
  CHECK(fireMs >= 30.0);
  CHECK(fireMs <= 65.0);
}

TEST_CASE("TW: multi-span over-range fires at true deadline (repeated re-clamp)",
          "[timing_wheel][overrange]")
{
  // span = 4 * 5ms = 20ms; 150ms is ~7.5x -> the entry re-clamps several times.
  TimerCells cells;
  PassLog passes;
  TimingWheel tw(5ms, 4, 1);
  tw.start();
  passes.start(tw);

  scheduleCell(tw, cells, 150ms);

  finishAndCheckTimes(tw, cells, passes);
}

TEST_CASE("TW: reschedule to an over-range delay honors the new deadline",
          "[timing_wheel][overrange]")
{
  // reschedule() routes through insertEntry, so the over-range guard covers it.
  TimerCells cells;
  PassLog passes;
  TimingWheel tw(5ms, 4, 1); // span = 20ms
  tw.start();
  passes.start(tw);

  {
    // The 10 ms timer cannot fire before it is rescheduled
    TickThreadHold hold(tw);
    auto id = scheduleCell(tw, cells, 10ms);
    rescheduleCell(tw, cells.front(), id, 80ms); // over-range
  }

  finishAndCheckTimes(tw, cells, passes); // near 80 ms, not at the original 10 ms
}

TEST_CASE("TW: over-range schedule + cancel leaves no pending (no leak)",
          "[timing_wheel][overrange]")
{
  TimingWheel tw(5ms, 4, 2); // span = 80ms
  tw.start();

  auto id = tw.schedule(60000ms, []() {}); // over-range (clamped, in _entryMap)
  REQUIRE(id != InvalidTimerId);
  REQUIRE(tw.pendingCount() == 1);
  REQUIRE(tw.cancel(id)); // must resolve via _entryMap despite the clamp
  REQUIRE(tw.pendingCount() == 0);

  tw.stop();
}

TEST_CASE("TW: in-range timer is not delayed by the deadline gate (R7)",
          "[timing_wheel][overrange]")
{
  // The collectFromBucket deadline gate must not add latency to normal timers:
  // a near-boundary in-range timer still fires within ~one tick of its deadline.
  const auto fireMs = fastestFireMs(50ms, 10ms, 16, 2);
  CHECK(fireMs >= 45.0);
  CHECK(fireMs <= 65.0);
}

TEST_CASE("TW: in-range multi-level cascade fires on time under drift",
          "[timing_wheel][overrange][cascade]")
{
  // Guards the stage-then-drain refactor of the NORMAL cascade path. A slow
  // callback stalls the tick thread so the next advance() catches up multiple
  // ticks in one call; the in-range 60ms timer (L1 -> L0 cascade) must still
  // fire near its deadline (neither dropped, nor early, nor a full cycle late).
  TimerCells cells;
  PassLog passes;
  TimingWheel tw(5ms, 4, 2);
  tw.start();
  passes.start(tw);

  tw.schedule(5ms, []() { std::this_thread::sleep_for(40ms); }); // induce drift
  scheduleCell(tw, cells, 60ms);

  finishAndCheckTimes(tw, cells, passes);
}

TEST_CASE("TW: exact over-range boundary (ticks == ticksPerWheel) defers, not early",
          "[timing_wheel][overrange]")
{
  // span = 4 * 10ms = 40ms; delay 40ms => exactly 4 ticks == ticksPerWheel, the
  // FIRST over-range value. This pins CORRECT firing at the exact clamp boundary.
  // (Note: it does not discriminate a '>' vs '>=' off-by-one in the over-range
  // detection — the collectFromBucket deadline gate re-defers a boundary entry
  // regardless of which branch insertEntry took, making that off-by-one
  // behavior-invisible and, with the gate, behavior-equivalent.)
  const auto fireMs = fastestFireMs(40ms, 10ms, 4, 1);
  CHECK(fireMs >= 35.0);
  CHECK(fireMs <= 75.0);
}

TEST_CASE("TW: minimum geometry (ticksPerWheel==2) schedules and fires",
          "[timing_wheel]")
{
  // Documents the tightened precondition ticksPerWheel>=2: a 1-slot wheel is
  // rejected by the constructor assert. Catch2 v2.13.10 has no death-test to
  // assert the abort, so this pins that the MINIMUM valid geometry works
  // end-to-end (across all 3 levels). Span = 2^3 * 5ms = 40ms.
  TimerCells cells;
  PassLog passes;
  TimingWheel tw(5ms, 2, 3);
  tw.start();
  passes.start(tw);

  scheduleCell(tw, cells, 15ms);

  finishAndCheckTimes(tw, cells, passes);
}

TEST_CASE("TW: numWheels==3 cascade depth fires in-range and over-range on time",
          "[timing_wheel][overrange][cascade][sip]")
{
  // Wall-clock-reachable 3-level geometry matching the SIP wheel's DEPTH:
  // tick=3ms, 2 slots, 3 wheels -> L0=6ms, L1=12ms, L2=24ms (span 24ms). The
  // production tw(10ms,64,3) cannot fire in a unit-test window; this exercises
  // the same 3-level cascade recursion. In-range 20ms forces a full L2->L1->L0
  // descent; over-range 60ms forces the L2 furthest-bucket clamp + repeated
  // re-defer through the 3-level cascade.
  TimerCells cells;
  PassLog passes;
  TimingWheel tw(3ms, 2, 3);
  tw.start();
  passes.start(tw);

  scheduleCell(tw, cells, 20ms);
  scheduleCell(tw, cells, 60ms);

  finishAndCheckTimes(tw, cells, passes);
}

TEST_CASE("TW: many over-range timers keep advance() bounded (no hang)",
          "[timing_wheel][overrange]")
{
  // Bounded critical section: with hundreds of over-range timers, advance() must
  // stay responsive. If the fix ping-ponged/hung under _wheelMutex, the
  // pendingCount() below (which takes _wheelMutex) would block -> ctest timeout.
  std::atomic<int> fired{0};
  TimingWheel tw(2ms, 8, 2); // span = 8^2 * 2ms = 128ms
  tw.start();

  constexpr int N = 500;
  for (int i = 0; i < N; ++i)
  {
    tw.schedule(std::chrono::milliseconds(60000 + i), // all over-range (>> 128ms)
      [&]() { fired.fetch_add(1); });
  }
  REQUIRE(tw.pendingCount() == N);

  runWitness(tw, 120ms); // the wheel keeps ticking
  CHECK(fired.load() == 0);       // none misfired early
  CHECK(tw.pendingCount() == N);  // all still pending (clamped), consistent
  tw.stop();
}

TEST_CASE("TW: over-range entries survive tick-drift catch-up",
          "[timing_wheel][overrange]")
{
  // A slow callback stalls the tick thread so the next advance() catches up
  // multiple ticks in one call WITH an over-range entry present (the worst case
  // for the scratch-list scope + critical-section length).
  TimerCells cells;
  PassLog passes;
  TimingWheel tw(5ms, 4, 2);
  tw.start();
  passes.start(tw);

  tw.schedule(5ms, []() { std::this_thread::sleep_for(50ms); }); // induce drift
  scheduleCell(tw, cells, 200ms);

  finishAndCheckTimes(tw, cells, passes);
}

TEST_CASE("TW: SIP production geometry over-range does not misfire early or hang",
          "[timing_wheel][overrange][sip]")
{
  // Real iora_sip transaction backend geometry: tick=10ms, 64 slots, 3 wheels
  // -> span = 64^3 * 10ms = 2621.44s. Server binding-expiration (3,600,000 ms)
  // and client refresh (~3,231,000 ms) both over-range at this default config.
  // Their true deadlines (and even the masked misfire bucket, ~900s+ out) are not
  // wall-clock reachable in a unit test; the deadline-HONORING behavior is covered
  // by the small-geometry tests above (identical code path). Here we pin, ON THE
  // REAL GEOMETRY, that an over-range registration timer is accepted, does NOT
  // misfire in a short window, does not hang, stays live in _entryMap, and remains
  // cancellable despite the furthest-bucket clamp.
  std::atomic<int> overRangeFired{0};
  TimingWheel tw(10ms, 64, 3);
  tw.start();

  auto idServer = tw.schedule(3600000ms, [&]() { overRangeFired.fetch_add(1); }); // 3600s
  auto idClient = tw.schedule(3231000ms, [&]() { overRangeFired.fetch_add(1); }); // ~3231s
  REQUIRE(idServer != InvalidTimerId);
  REQUIRE(idClient != InvalidTimerId);
  REQUIRE(tw.pendingCount() == 2);

  runWitness(tw, 200ms); // background ticks run; must not misfire/hang
  CHECK(overRangeFired.load() == 0);  // over-range did NOT misfire early
  CHECK(tw.pendingCount() == 2);      // the two over-range still pending (clamped)

  REQUIRE(tw.cancel(idServer));
  REQUIRE(tw.cancel(idClient));
  REQUIRE(tw.pendingCount() == 0); // cancellable despite the clamp
  tw.stop();
}

TEST_CASE("TW: SIP production geometry in-range timers are on time beside over-range ones",
          "[timing_wheel][overrange][sip]")
{
  // IN-RANGE transaction-scale timers must be unperturbed by the two over-range
  // clamps sharing the wheel. Its own wheel, because the pass log changes
  // pendingCount().
  std::atomic<int> overRangeFired{0};
  TimerCells cells;
  PassLog passes;
  TimingWheel tw(10ms, 64, 3);
  tw.start();
  passes.start(tw);

  REQUIRE(tw.schedule(3600000ms, [&]() { overRangeFired.fetch_add(1); }) != InvalidTimerId);
  REQUIRE(tw.schedule(3231000ms, [&]() { overRangeFired.fetch_add(1); }) != InvalidTimerId);
  scheduleCell(tw, cells, 50ms);
  scheduleCell(tw, cells, 200ms);

  finishAndCheckTimes(tw, cells, passes);
  CHECK(overRangeFired.load() == 0);
}

TEST_CASE("TW: concurrent over-range schedule/cancel/reschedule stress",
          "[timing_wheel][overrange][stress]")
{
  // Forces cascade + scratch-list under contention; run under TSan/ASan to
  // confirm the deferred-drain bookkeeping introduces no race and no leak.
  TimingWheel tw(2ms, 8, 2); // span = 8^2 * 2ms = 128ms
  tw.start();

  constexpr int numThreads = 4;
  constexpr int opsPerThread = 500;
  std::atomic<int> fireCount{0};
  std::atomic<int> cancelCount{0};

  std::vector<std::thread> threads;
  for (int t = 0; t < numThreads; ++t)
  {
    threads.emplace_back([&]()
    {
      for (int i = 0; i < opsPerThread; ++i)
      {
        auto id = tw.schedule(std::chrono::milliseconds(200 + (i % 50)), // all over-range
          [&]() { fireCount.fetch_add(1); });
        if (id == InvalidTimerId) { continue; }
        if (i % 3 == 0)
        {
          if (tw.cancel(id)) { cancelCount.fetch_add(1); }
        }
        else if (i % 3 == 1) { tw.reschedule(id, std::chrono::milliseconds(150)); }
      }
    });
  }
  for (auto& t : threads) t.join();

  // No timer is lost: each one fired or was cancelled
  CHECK(waitFor([&]() { return tw.pendingCount() == 0; }));
  tw.stop();
  REQUIRE(fireCount.load() + cancelCount.load() == numThreads * opsPerThread);
}

// ══════════════════════════════════════════════════════════════════════════════
// Lateness: upper-level placement and the carried tick time base
//
// An upper-level timer goes to the last bucket drained at or before its
// deadline, and advance() carries the part of a tick left over by each pass, so
// a timer fires within a tick or two of its deadline whatever its level and
// whatever the level-0 position when it was scheduled. Real steady_clock time.
// ══════════════════════════════════════════════════════════════════════════════

TEST_CASE("TW: level-1 timers fire on time at every level-0 position (SIP geometry)",
          "[timing_wheel][lateness]")
{
  // 10 ms x 64 x 3: level 1 holds 640 ms .. 40.96 s. Scheduled right after
  // start(), 3200 ms and 640 ms (the offset-0 pending bucket) were ~640 ms late
  // with the old placement; the sweep moves the level-0 position across the
  // level-1 slot.
  TimerCells cells;
  PassLog passes;
  TimingWheel tw(10ms, 64, 3);
  tw.start();
  const auto start = SteadyClock::now();
  passes.start(tw);

  scheduleCell(tw, cells, 3200ms);
  scheduleCell(tw, cells, 640ms);
  scheduleCell(tw, cells, 1000ms);
  for (int k = 1; k <= 7; ++k)
  {
    std::this_thread::sleep_until(start + std::chrono::milliseconds(80 * k));
    scheduleCell(tw, cells, 3200ms);
    scheduleCell(tw, cells, 1000ms);
  }

  finishAndCheckTimes(tw, cells, passes);
}

TEST_CASE("TW: level-2 timers fire on time at every level-0 position", "[timing_wheel][lateness]")
{
  // 5 ms x 16 x 3: level 1 holds 80 ms .. 1.28 s, level 2 from 1.28 s.
  // 1280 ms is the level-2 offset-0 pending bucket (old placement: ~1280 ms
  // late); 1500 ms re-inserts level 2 -> level 1 -> level 0 (old: ~1060 ms
  // late).
  TimerCells cells;
  PassLog passes;
  TimingWheel tw(5ms, 16, 3);
  tw.start();
  const auto start = SteadyClock::now();
  passes.start(tw);

  scheduleCell(tw, cells, 1280ms);
  scheduleCell(tw, cells, 1500ms);
  for (int k = 1; k <= 7; ++k)
  {
    std::this_thread::sleep_until(start + std::chrono::milliseconds(160 * k));
    scheduleCell(tw, cells, 1280ms);
    scheduleCell(tw, cells, 1500ms);
  }

  finishAndCheckTimes(tw, cells, passes);
}

TEST_CASE("TW: a slow callback on every pass does not make later timers late",
          "[timing_wheel][lateness]")
{
  // The thief re-schedules itself at 0 ms and sleeps 4 ms, so every pass takes
  // ~14 ms of a 10 ms tick. Dropping the part of a tick left over each pass
  // made a 2000 ms timer fire near 2800 ms.
  std::function<void()> thief;
  TimerCells cells;
  PassLog passes;
  TimingWheel tw(10ms, 1024, 1);
  thief = [&]()
  {
    std::this_thread::sleep_for(4ms);
    tw.schedule(0ms, thief);
  };
  tw.start();
  passes.start(tw);
  REQUIRE(tw.schedule(0ms, thief) != InvalidTimerId);
  std::this_thread::sleep_for(50ms);

  scheduleCell(tw, cells, 2000ms);
  finishAndCheckTimes(tw, cells, passes);
}
