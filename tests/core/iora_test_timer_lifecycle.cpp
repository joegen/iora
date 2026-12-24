// Copyright (c) 2025 Joegen Baclor
// SPDX-License-Identifier: MPL-2.0
//
// Tests for TimerService ILifecycleManaged interface implementation

#define CATCH_CONFIG_MAIN
#include "test_helpers.hpp"
#include "timer_test_support.hpp"
#include <catch2/catch.hpp>
#include <iora/common/i_lifecycle_managed.hpp>
#include <iora/core/timer.hpp>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <future>
#include <memory>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace iora::core;
using namespace iora::common;
using iora::test::CallbackHold;
using iora::test::HANG_LIMIT;
using iora::test::MEASURED_RUNS;
using iora::test::medianOf;
using iora::test::toMs;
using iora::test::waitFor;

namespace
{
/// Runs timer.drain(timeoutMs) on a worker thread joined with a bounded wait.
/// Under the UNFIXED code drain(0) hangs forever with an active periodic; the
/// bounded wait turns that into a test FAILURE rather than a suite hang. On a
/// detected hang the worker is left detached (still blocked inside drain), so a
/// hang-sensitive caller MUST leak its TimerService (never destroy it while the
/// worker is inside drain) — see requireDrainedOrLeak.
struct BoundedDrain
{
  bool completed{false};
  LifecycleResult result;
};

BoundedDrain runBoundedDrain(TimerService &timer, std::uint32_t timeoutMs)
{
  auto prom = std::make_shared<std::promise<LifecycleResult>>();
  auto fut = prom->get_future();
  std::thread worker([&timer, timeoutMs, prom]() { prom->set_value(timer.drain(timeoutMs)); });

  BoundedDrain out;
  if (fut.wait_for(HANG_LIMIT) == std::future_status::ready)
  {
    out.completed = true;
    out.result = fut.get();
    worker.join();
  }
  else
  {
    out.completed = false;
    worker.detach(); // caller must leak `timer`
  }
  return out;
}

/// If the drain hung, leak the heap TimerService (its worker is still blocked
/// inside drain, so it must never be destroyed) and FAIL. Otherwise a no-op.
void requireDrainedOrLeak(BoundedDrain &bd, std::unique_ptr<TimerService> &timer, const char *what)
{
  if (!bd.completed)
  {
    timer.release(); // worker still inside drain(0) — leak, do not destroy
    FAIL(what);
  }
}

/// Runs drain() on a worker, stores the result and then sets `returned` (release).
/// For the cases in which the test thread has something to do while drain() runs:
/// see that it has not returned yet, release a callback, or call stop().
/// runBoundedDrain can only wait. The result/flag live in a heap State owned by a
/// shared_ptr captured BY VALUE into the worker lambda (never `this`), so a
/// detached worker after a non-permanent hang writes only to still-live memory.
struct DrainWorker
{
  struct State
  {
    std::atomic<bool> returned{false};
    LifecycleResult result;
  };
  std::shared_ptr<State> state{std::make_shared<State>()};
  std::thread worker;

  void start(TimerService &timer, std::uint32_t timeoutMs)
  {
    auto st = state; // shared_ptr copy — keeps State alive for a detached worker
    worker = std::thread(
      [st, &timer, timeoutMs]()
      {
        LifecycleResult r = timer.drain(timeoutMs);
        st->result = r;
        st->returned.store(true, std::memory_order_release);
      });
  }

  bool returnedNow() const { return state->returned.load(std::memory_order_acquire); }
  const LifecycleResult &result() const { return state->result; }

  bool waitReturned(std::chrono::milliseconds bound) const
  {
    return waitFor([this]() { return returnedNow(); }, bound);
  }
};

/// RAII safety net for a DrainWorker driving a heap TimerService: on scope exit
/// (including an assertion-failure unwind) it joins the worker if drain has
/// returned, otherwise it detaches the worker and LEAKS the TimerService so the
/// still-blocked worker never touches freed memory. This prevents std::terminate
/// (a joinable thread destroyed during unwind) and a TimerService UAF. The
/// worker's DrainWorker::State is heap-owned via shared_ptr, so it too survives
/// a detach. A callback of a leaked service can still run, so the state that
/// callbacks use is a shared_ptr, captured by value. A CallbackHold is declared
/// after the guard: it releases its callback before the guard waits.
struct DrainWorkerGuard
{
  DrainWorker &dw;
  std::unique_ptr<TimerService> &timer;
  ~DrainWorkerGuard()
  {
    if (!dw.worker.joinable())
    {
      return; // never started
    }
    if (dw.waitReturned(std::chrono::seconds(3)))
    {
      dw.worker.join();
    }
    else
    {
      dw.worker.detach();
      timer.release(); // leak: worker still inside drain
    }
  }
};

/// Blocks the run loop. Timers scheduled after this call stay pending until the release.
void holdRunLoop(TimerService &timer, const CallbackHold &hold)
{
  REQUIRE(timer.scheduleAfter(std::chrono::milliseconds(0), hold.blocker()) != 0);
  REQUIRE(waitFor([&]() { return hold.entered(); }, HANG_LIMIT));
}

/// Runs drain() while `hold` blocks the run loop, so that every timer is pending when
/// drain() counts. At least one timer must be one that drain() cancels: it counts and
/// cancels in one step under one lock, so a smaller in-flight number shows that both
/// are done. The state Draining comes earlier and does not show it.
void drainPending(TimerService &timer, CallbackHold &hold, DrainWorker &dw, std::uint32_t timeoutMs)
{
  const auto pending = timer.getInFlightCount();
  dw.start(timer, timeoutMs);
  REQUIRE(waitFor([&]() { return timer.getInFlightCount() < pending; }, HANG_LIMIT));
  hold.release();
  REQUIRE(dw.waitReturned(HANG_LIMIT));
}

/// drain(timeoutMs) must not return while a one-shot callback is executing.
void checkDrainWaitsForCallback(std::uint32_t timeoutMs)
{
  auto handlerDone = std::make_shared<std::atomic<bool>>(false);
  auto timer = std::make_unique<TimerService>();
  DrainWorker dw;
  DrainWorkerGuard guard{dw, timer};
  CallbackHold hold;
  REQUIRE(timer->scheduleAfter(std::chrono::milliseconds(10),
                               [handlerDone, block = hold.blocker()]()
                               {
                                 block();
                                 handlerDone->store(true);
                               }) != 0);
  REQUIRE(waitFor([&]() { return hold.entered(); }, HANG_LIMIT));

  dw.start(*timer, timeoutMs);
  REQUIRE(waitFor([&]() { return timer->getState() == LifecycleState::Draining; }, HANG_LIMIT));

  // Must NOT return while the callback is blocked.
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  REQUIRE(dw.returnedNow() == false);
  REQUIRE(handlerDone->load() == false);

  hold.release();
  REQUIRE(dw.waitReturned(HANG_LIMIT));
  REQUIRE(dw.result().success == true);
  REQUIRE(dw.result().newState == LifecycleState::Draining);
  REQUIRE(handlerDone->load() == true);
  REQUIRE(dw.result().drainStats.has_value());
  REQUIRE(dw.result().drainStats->remaining == 0);
}

/// Sees the warning that stop() logs when its own drain has timed out.
struct StopDrainFailedLogger : TimerLogger
{
  std::atomic<bool> seen{false};

  void log(Level, const std::string &message, TimerError, int) override
  {
    if (message.find("Drain failed during stop") != std::string::npos)
    {
      seen.store(true);
    }
  }
};
} // namespace

// ══════════════════════════════════════════════════════════════════════════
// Test: Basic State Transitions
// ══════════════════════════════════════════════════════════════════════════

TEST_CASE("TimerService lifecycle: Initial state is Running", "[timer][lifecycle][state]")
{
  TimerService timer;

  // TimerService starts in Running state (initialized in constructor)
  REQUIRE(timer.getState() == LifecycleState::Running);
}

TEST_CASE("TimerService lifecycle: start() from Running state", "[timer][lifecycle][start]")
{
  TimerService timer;

  // Already in Running state
  auto result = timer.start();

  REQUIRE(result.success == true);
  REQUIRE(result.newState == LifecycleState::Running);
  REQUIRE(timer.getState() == LifecycleState::Running);
}

// ══════════════════════════════════════════════════════════════════════════
// Test: Drain Functionality
// ══════════════════════════════════════════════════════════════════════════

TEST_CASE("TimerService lifecycle: drain() stops accepting new timers", "[timer][lifecycle][drain]")
{
  std::atomic<int> counter{0};
  TimerService timer;

  // Schedule a timer before drain
  auto id1 = timer.scheduleAfter(std::chrono::milliseconds(50), [&counter]() { counter.fetch_add(1); });
  REQUIRE(id1 != 0);

  REQUIRE(waitFor([&]() { return counter.load() == 1; }, HANG_LIMIT));

  // Drain the timer service
  auto result = timer.drain(5000);

  REQUIRE(result.success == true);
  REQUIRE(result.newState == LifecycleState::Draining);
  REQUIRE(timer.getState() == LifecycleState::Draining);

  // Try to schedule after drain - should return 0 (failed)
  auto id2 = timer.scheduleAfter(std::chrono::milliseconds(50), [&counter]() { counter.fetch_add(1); });
  REQUIRE(id2 == 0);

  // Counter should still be 1
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  REQUIRE(counter.load() == 1);
}

TEST_CASE("TimerService lifecycle: drain() waits for in-flight timers", "[timer][lifecycle][drain][inflight]")
{
  checkDrainWaitsForCallback(10000);
}

TEST_CASE("TimerService lifecycle: drain() cancels far-future timers", "[timer][lifecycle][drain][timeout]")
{
  std::atomic<int> timerCount{0};
  TimerService timer;

  // Schedule multiple timers with delays far beyond the drain timeout
  for (int i = 0; i < 5; ++i)
  {
    REQUIRE(timer.scheduleAfter(std::chrono::seconds(60 + i),
                                [&timerCount]() { timerCount.fetch_add(1); }) != 0);
  }

  // Drain with short timeout — timers are beyond the drain deadline,
  // so they are cancelled (not waited for). Drain succeeds immediately.
  auto result = timer.drain(500);

  REQUIRE(result.success == true);
  REQUIRE(result.newState == LifecycleState::Draining);
  REQUIRE(timer.getState() == LifecycleState::Draining);

  // Verify drain statistics show cancelled timers
  REQUIRE(result.drainStats.has_value());
  REQUIRE(result.drainStats->remaining == 0);
  REQUIRE(result.drainStats->cancelled == 5);

  // Timers should not have executed (they were cancelled, not fired)
  REQUIRE(timerCount.load() == 0);
}

TEST_CASE("TimerService lifecycle: drain() with no in-flight timers", "[timer][lifecycle][drain][empty]")
{
  TimerService timer;

  // Ensure timer service is idle
  std::this_thread::sleep_for(std::chrono::milliseconds(100));

  auto result = timer.drain(5000);

  REQUIRE(result.success == true);
  REQUIRE(result.newState == LifecycleState::Draining);
  REQUIRE(timer.getState() == LifecycleState::Draining);

  // Verify drain statistics
  REQUIRE(result.drainStats.has_value());
  REQUIRE(result.drainStats->inFlightAtStart == 0);
  REQUIRE(result.drainStats->remaining == 0);
  REQUIRE(result.drainStats->completed == 0);
}

TEST_CASE("TimerService lifecycle: getInFlightCount() accuracy", "[timer][lifecycle][inflight]")
{
  std::atomic<int> ran{0};
  TimerService timer;
  CallbackHold hold;

  // Initially should be 0
  REQUIRE(timer.getInFlightCount() == 0);

  holdRunLoop(timer, hold);
  for (int i = 0; i < 3; ++i)
  {
    REQUIRE(timer.scheduleAfter(std::chrono::milliseconds(50 + i * 10),
                                [&ran]() { ran.fetch_add(1); }) != 0);
  }

  // The three pending timers. The callback that blocks the run loop is executing
  // and does not count.
  REQUIRE(timer.getInFlightCount() == 3);

  hold.release();
  REQUIRE(waitFor([&]() { return ran.load() == 3; }, HANG_LIMIT));

  // In-flight count should be 0 now
  REQUIRE(timer.getInFlightCount() == 0);
}

// ══════════════════════════════════════════════════════════════════════════
// Test: Stop Functionality
// ══════════════════════════════════════════════════════════════════════════

TEST_CASE("TimerService lifecycle: stop() from Running state auto-drains", "[timer][lifecycle][stop]")
{
  std::atomic<int> counter{0};
  TimerService timer;
  REQUIRE(timer.scheduleAfter(std::chrono::milliseconds(50),
                              [&counter]()
                              {
                                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                                counter.fetch_add(1);
                              }) != 0);
  REQUIRE(timer.scheduleAfter(std::chrono::seconds(60), []() {}) != 0);

  // Stop from Running - should drain first
  auto result = timer.stop();

  REQUIRE(result.success == true);
  REQUIRE(result.newState == LifecycleState::Stopped);
  REQUIRE(timer.getState() == LifecycleState::Stopped);
  // Only the drain cancels the 60 s timer. Before the counter: without the drain
  // the counter can be wrong too.
  REQUIRE(timer.getInFlightCount() == 0);
  REQUIRE(counter.load() == 1); // Timer should have completed
}

TEST_CASE("TimerService lifecycle: stop() from Draining state", "[timer][lifecycle][stop][draining]")
{
  TimerService timer;

  // Drain first
  auto drainResult = timer.drain(5000);
  REQUIRE(drainResult.success == true);
  REQUIRE(timer.getState() == LifecycleState::Draining);

  // Now stop
  auto stopResult = timer.stop();

  REQUIRE(stopResult.success == true);
  REQUIRE(stopResult.newState == LifecycleState::Stopped);
  REQUIRE(timer.getState() == LifecycleState::Stopped);
}

TEST_CASE("TimerService lifecycle: stop() cannot be called from Stopped state", "[timer][lifecycle][stop][invalid]")
{
  TimerService timer;

  // Stop once
  auto result1 = timer.stop();
  REQUIRE(result1.success == true);
  REQUIRE(timer.getState() == LifecycleState::Stopped);

  // Try to stop again
  auto result2 = timer.stop();
  REQUIRE(result2.success == false); // Can't stop from Stopped state
}

// ══════════════════════════════════════════════════════════════════════════
// Test: Reset Functionality
// ══════════════════════════════════════════════════════════════════════════

TEST_CASE("TimerService lifecycle: reset() from Stopped state", "[timer][lifecycle][reset]")
{
  TimerService timer;

  // Stop first
  auto stopResult = timer.stop();
  REQUIRE(stopResult.success == true);
  REQUIRE(timer.getState() == LifecycleState::Stopped);

  // Now reset
  auto resetResult = timer.reset();

  REQUIRE(resetResult.success == true);
  REQUIRE(resetResult.newState == LifecycleState::Reset);
  REQUIRE(timer.getState() == LifecycleState::Reset);
  REQUIRE(timer.getInFlightCount() == 0);
}

TEST_CASE("TimerService lifecycle: reset() cannot be called from Running state", "[timer][lifecycle][reset][invalid]")
{
  TimerService timer;

  // Try to reset from Running state
  auto result = timer.reset();

  REQUIRE(result.success == false);
  REQUIRE(timer.getState() == LifecycleState::Running); // State unchanged
}

TEST_CASE("TimerService lifecycle: reset() clears timer state", "[timer][lifecycle][reset][clear]")
{
  // Each callback owns one of the two objects, so the objects show whether the
  // service still holds the callbacks.
  auto oneShot = std::make_shared<int>(0);
  auto periodic = std::make_shared<int>(0);
  std::weak_ptr<int> oneShotRef = oneShot;
  std::weak_ptr<int> periodicRef = periodic;

  TimerService timer;
  REQUIRE(timer.scheduleAfter(std::chrono::seconds(60), [p = std::move(oneShot)]() {}) != 0);
  REQUIRE(timer.schedulePeriodic(std::chrono::seconds(60), [p = std::move(periodic)]() {}) != 0);

  // stop() cancels the timers but keeps their records
  REQUIRE(timer.stop().success == true);
  REQUIRE_FALSE(oneShotRef.expired());
  REQUIRE_FALSE(periodicRef.expired());

  REQUIRE(timer.reset().success == true);
  REQUIRE(oneShotRef.expired());
  REQUIRE(periodicRef.expired());
  REQUIRE(timer.getInFlightCount() == 0);
}

// ══════════════════════════════════════════════════════════════════════════
// Test: Full Lifecycle Cycle
// ══════════════════════════════════════════════════════════════════════════

TEST_CASE("TimerService lifecycle: Full cycle - Running → Draining → Stopped → Reset → Running", "[timer][lifecycle][full-cycle]")
{
  std::atomic<int> counter{0};
  TimerService timer;

  // 1. Initial state: Running
  REQUIRE(timer.getState() == LifecycleState::Running);

  REQUIRE(timer.scheduleAfter(std::chrono::milliseconds(50),
                              [&counter]() { counter.fetch_add(1); }) != 0);
  REQUIRE(waitFor([&]() { return counter.load() == 1; }, HANG_LIMIT));
  std::this_thread::sleep_for(std::chrono::milliseconds(50)); // a second firing would show
  REQUIRE(counter.load() == 1);

  // 2. Drain
  auto drainResult = timer.drain(5000);
  REQUIRE(drainResult.success == true);
  REQUIRE(timer.getState() == LifecycleState::Draining);

  // 3. Stop
  auto stopResult = timer.stop();
  REQUIRE(stopResult.success == true);
  REQUIRE(timer.getState() == LifecycleState::Stopped);

  // 4. Reset
  auto resetResult = timer.reset();
  REQUIRE(resetResult.success == true);
  REQUIRE(timer.getState() == LifecycleState::Reset);

  // 5. Start again
  auto startResult = timer.start();
  REQUIRE(startResult.success == true);
  REQUIRE(timer.getState() == LifecycleState::Running);

  // 6. Verify it works after restart
  REQUIRE(timer.scheduleAfter(std::chrono::milliseconds(50),
                              [&counter]() { counter.fetch_add(1); }) != 0);
  REQUIRE(waitFor([&]() { return counter.load() == 2; }, HANG_LIMIT));
  std::this_thread::sleep_for(std::chrono::milliseconds(50)); // a second firing would show
  REQUIRE(counter.load() == 2);
}

// ══════════════════════════════════════════════════════════════════════════
// Test: Edge Cases and Error Conditions
// ══════════════════════════════════════════════════════════════════════════

TEST_CASE("TimerService lifecycle: drain() from non-Running state fails", "[timer][lifecycle][drain][invalid]")
{
  TimerService timer;

  // Stop the timer service
  auto stopResult = timer.stop();
  REQUIRE(stopResult.success == true);
  REQUIRE(timer.getState() == LifecycleState::Stopped);

  // Try to drain from Stopped state
  auto drainResult = timer.drain(5000);
  REQUIRE(drainResult.success == false);
  REQUIRE(timer.getState() == LifecycleState::Stopped); // State unchanged
}

TEST_CASE("TimerService lifecycle: Multiple timers drain correctly", "[timer][lifecycle][drain][multiple]")
{
  std::atomic<int> completed{0};
  TimerService timer;

  // Schedule 10 timers with quick callbacks
  for (int i = 0; i < 10; ++i)
  {
    timer.scheduleAfter(std::chrono::milliseconds(50 + i * 20),
                        [&completed]()
                        {
                          completed.fetch_add(1);
                        });
  }

  // The last timer is due after 50 + 9*20 = 230 ms. The timeout is a limit against
  // a hang: drain() returns when the last callback has run.
  auto result = timer.drain(10000);

  REQUIRE(result.success == true);
  REQUIRE(completed.load() == 10);

  // Verify drain statistics
  REQUIRE(result.drainStats.has_value());
  REQUIRE(result.drainStats->remaining == 0);
}

TEST_CASE("TimerService lifecycle: Drain statistics accuracy", "[timer][lifecycle][drain][stats]")
{
  auto fired = std::make_shared<std::atomic<int>>(0);
  auto timer = std::make_unique<TimerService>();
  DrainWorker dw;
  DrainWorkerGuard guard{dw, timer};
  CallbackHold hold;
  holdRunLoop(*timer, hold);

  // Four timers within the drain window and one far beyond it
  for (int i = 0; i < 4; ++i)
  {
    REQUIRE(timer->scheduleAfter(std::chrono::milliseconds(50 + i * 10),
                                 [fired]() { fired->fetch_add(1); }) != 0);
  }
  REQUIRE(timer->scheduleAfter(std::chrono::seconds(60), [fired]() { fired->fetch_add(1); }) != 0);
  REQUIRE(timer->getInFlightCount() == 5);

  drainPending(*timer, hold, dw, 10000);

  REQUIRE(dw.result().success == true);
  REQUIRE(dw.result().drainStats.has_value());
  const auto &stats = dw.result().drainStats.value();
  REQUIRE(stats.inFlightAtStart == 5);
  REQUIRE(stats.cancelled == 1);
  REQUIRE(stats.completed == 4);
  REQUIRE(stats.remaining == 0);
  REQUIRE(fired->load() == 4);
}

TEST_CASE("TimerService lifecycle: Cancel scheduled timer before drain", "[timer][lifecycle][cancel]")
{
  std::atomic<int> counter{0};
  TimerService timer;
  CallbackHold hold;

  // The run loop is blocked, so the timer is still pending when it is cancelled.
  // Its delay stays far below the drain timeout: a timer that cancel() missed
  // would fire during the drain.
  holdRunLoop(timer, hold);
  auto id = timer.scheduleAfter(std::chrono::milliseconds(100), [&counter]() { counter.fetch_add(1); });
  REQUIRE(id != 0);

  // Cancel it
  REQUIRE(timer.cancel(id) == true);
  hold.release();

  // Drain
  auto result = timer.drain(5000);
  REQUIRE(result.success == true);

  // Timer should not have executed
  REQUIRE(counter.load() == 0);
}

// ══════════════════════════════════════════════════════════════════════════
// Regression: drain(0) vs periodic timers (TM3 hang) + drain(0) vs concurrent
// stop() (H-1 shutdown-escape).
//   Tracker: tasks/iora/ongoing/2026-09-10-2_timer-drain-zero-hangs-with-periodic_P0
//
// drain(0) ("wait indefinitely") must terminate when a periodic timer is
// active (periodics re-arm on every fire and would otherwise keep drainDone
// unsatisfiable forever), must still wait for in-flight (executing) callbacks,
// must let pending one-shot timers fire naturally, and must not hang if a
// concurrent stop() truncates the run loop while it waits.
// ══════════════════════════════════════════════════════════════════════════

// (1) DISCRIMINATING: a long-interval periodic must not delay drain(0). A fix
// that only stops re-arming (leaving the live record uncancelled) would block
// up to one interval — the bound of 10 s would trip and FAIL. The median over
// several runs shows that drain(0) returns at once.
TEST_CASE("TimerService drain(0): terminates promptly with a long-interval periodic",
          "[timer][lifecycle][drain][periodic][zero]")
{
  auto fires = std::make_shared<std::atomic<int>>(0);
  std::vector<double> drainMs;
  for (int run = 0; run < MEASURED_RUNS; ++run)
  {
    INFO("run " << run);
    auto timer = std::make_unique<TimerService>();
    auto id = timer->schedulePeriodic(std::chrono::seconds(30), [fires]() { fires->fetch_add(1); });
    REQUIRE(id != 0);
    std::this_thread::sleep_for(std::chrono::milliseconds(20));

    auto t0 = std::chrono::steady_clock::now();
    auto bd = runBoundedDrain(*timer, 0);
    drainMs.push_back(toMs(std::chrono::steady_clock::now() - t0));

    requireDrainedOrLeak(bd, timer,
                         "drain(0) hung with an active long-interval periodic (unfixed TM3)");
    REQUIRE(bd.result.success == true);
    REQUIRE(bd.result.drainStats.has_value());
    REQUIRE(bd.result.drainStats->remaining == 0);
    REQUIRE(fires->load() == 0); // never fired
  }
  CHECK(medianOf(drainMs) < 500.0); // << 30s interval
}

// (2) NON-VACUOUS requirement (b), ONE-SHOT: drain(0) must not return while a
// one-shot callback is executing.
TEST_CASE("TimerService drain(0): waits for an in-flight one-shot callback",
          "[timer][lifecycle][drain][inflight][zero]")
{
  checkDrainWaitsForCallback(0);
}

// (2b) NON-VACUOUS requirement (b), PERIODIC mid-execution: drain(0) must wait
// for an executing periodic callback AND, after returning, the re-armed record
// must have been cancelled (no further fires).
TEST_CASE("TimerService drain(0): waits for an in-flight periodic and stops further fires",
          "[timer][lifecycle][drain][inflight][periodic][zero]")
{
  auto fires = std::make_shared<std::atomic<int>>(0);
  auto timer = std::make_unique<TimerService>();
  DrainWorker dw;
  DrainWorkerGuard guard{dw, timer};
  CallbackHold hold;
  auto id = timer->schedulePeriodic(std::chrono::milliseconds(20),
                                    [fires, block = hold.blocker()]()
                                    {
                                      fires->fetch_add(1);
                                      block();
                                    });
  REQUIRE(id != 0);
  REQUIRE(waitFor([&]() { return hold.entered(); }, HANG_LIMIT)); // the first fire is executing

  dw.start(*timer, 0);
  REQUIRE(waitFor([&]() { return timer->getState() == LifecycleState::Draining; }, HANG_LIMIT));

  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  REQUIRE(dw.returnedNow() == false);

  hold.release();
  REQUIRE(dw.waitReturned(HANG_LIMIT));
  REQUIRE(dw.result().success == true);

  int firesAtReturn = fires->load();
  std::this_thread::sleep_for(std::chrono::milliseconds(100)); // > several intervals
  REQUIRE(fires->load() == firesAtReturn);                     // no fire after drain
}

// (3) Pending one-shot fires naturally under drain(0) and is NOT cancelled.
TEST_CASE("TimerService drain(0): pending one-shot fires naturally, not cancelled",
          "[timer][lifecycle][drain][oneshot][zero]")
{
  auto fired = std::make_shared<std::atomic<bool>>(false);
  auto timer = std::make_unique<TimerService>();
  auto id = timer->scheduleAfter(std::chrono::milliseconds(200),
                                 [fired]() { fired->store(true, std::memory_order_release); });
  REQUIRE(id != 0);

  auto bd = runBoundedDrain(*timer, 0);
  requireDrainedOrLeak(bd, timer, "drain(0) hung with a pending one-shot");
  REQUIRE(bd.result.success == true);
  REQUIRE(fired->load() == true); // fired naturally
  REQUIRE(bd.result.drainStats.has_value());
  REQUIRE(bd.result.drainStats->cancelled == 0); // nothing cancelled
}

// (4) RACE: drain(0) concurrent with a rapidly-firing periodic (cancel sweep
// vs re-arm). Primarily a TSan target; bounded so a hang FAILS here too.
TEST_CASE("TimerService drain(0): concurrent with a firing periodic (race)",
          "[timer][lifecycle][drain][periodic][race][zero]")
{
  auto fires = std::make_shared<std::atomic<int>>(0);
  auto timer = std::make_unique<TimerService>();
  auto id = timer->schedulePeriodic(std::chrono::milliseconds(5),
                                    [fires]() { fires->fetch_add(1); });
  REQUIRE(id != 0);
  std::this_thread::sleep_for(std::chrono::milliseconds(30)); // fire a few times first

  auto bd = runBoundedDrain(*timer, 0);
  requireDrainedOrLeak(bd, timer, "drain(0) hung racing a firing periodic");
  REQUIRE(bd.result.success == true);
  REQUIRE(bd.result.drainStats.has_value());
  REQUIRE(bd.result.drainStats->remaining == 0);
}

// (5) MIXED + fire-count discriminator: a predicate-only "drainable" fix would
// return fast but leave the periodic FIRING; assert that the periodic never fires
// (proves real cancellation), the one-shot still fired, and the
// naturally-completing one-shot is counted in `completed`. Both timers are
// pending when drain(0) counts, so all numbers are exact.
TEST_CASE("TimerService drain(0): mixed periodic + one-shot, periodic truly stops",
          "[timer][lifecycle][drain][mixed][zero]")
{
  auto pfires = std::make_shared<std::atomic<int>>(0);
  auto oneShotFired = std::make_shared<std::atomic<bool>>(false);
  auto timer = std::make_unique<TimerService>();
  DrainWorker dw;
  DrainWorkerGuard guard{dw, timer};
  CallbackHold hold;
  holdRunLoop(*timer, hold);
  auto pid = timer->schedulePeriodic(std::chrono::milliseconds(20),
                                     [pfires]() { pfires->fetch_add(1); });
  auto oid = timer->scheduleAfter(std::chrono::milliseconds(50),
                                  [oneShotFired]() { oneShotFired->store(true); });
  REQUIRE(pid != 0);
  REQUIRE(oid != 0);

  drainPending(*timer, hold, dw, 0);

  REQUIRE(dw.result().success == true);
  REQUIRE(dw.result().drainStats.has_value());
  const auto &stats = dw.result().drainStats.value();
  REQUIRE(stats.inFlightAtStart == 2);
  REQUIRE(stats.cancelled == 1); // the periodic
  REQUIRE(stats.completed == 1); // the naturally-fired one-shot
  REQUIRE(stats.remaining == 0);
  REQUIRE(oneShotFired->load() == true); // one-shot fired naturally
  REQUIRE(pfires->load() == 0);

  std::this_thread::sleep_for(std::chrono::milliseconds(200)); // several intervals
  REQUIRE(pfires->load() == 0);                                // periodic really stopped
}

// (6) stop() REGRESSION: stop() auto-drains with a 5000ms budget (timeoutMs>0
// path). Confirm the fix did not disturb it — periodic cancelled, clean stop.
TEST_CASE("TimerService stop(): cancels an active periodic (timeoutMs>0 path regression)",
          "[timer][lifecycle][stop][periodic]")
{
  std::atomic<int> fires{0};
  TimerService timer;
  auto id = timer.schedulePeriodic(std::chrono::milliseconds(20), [&fires]() { fires.fetch_add(1); });
  REQUIRE(id != 0);
  std::this_thread::sleep_for(std::chrono::milliseconds(30));

  auto result = timer.stop();
  REQUIRE(result.success == true);
  REQUIRE(result.newState == LifecycleState::Stopped);

  int atStop = fires.load();
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  REQUIRE(fires.load() == atStop); // no further fires
}

// (7) DrainStats accuracy for a cancelled periodic: remaining 0, cancelled 1,
// completed 0 (non-negative), and timersCanceled increments exactly once.
TEST_CASE("TimerService drain(0): DrainStats accounting for a cancelled periodic",
          "[timer][lifecycle][drain][stats][periodic][zero]")
{
  auto timer = std::make_unique<TimerService>();
  auto canceledBefore = timer->getStats().timersCanceled.load();
  auto id = timer->schedulePeriodic(std::chrono::seconds(30), []() {});
  REQUIRE(id != 0);
  std::this_thread::sleep_for(std::chrono::milliseconds(20));

  auto bd = runBoundedDrain(*timer, 0);
  requireDrainedOrLeak(bd, timer, "drain(0) hung (stats case)");
  REQUIRE(bd.result.success == true);
  REQUIRE(bd.result.drainStats.has_value());
  auto &s = bd.result.drainStats.value();
  REQUIRE(s.remaining == 0);
  REQUIRE(s.cancelled == 1);
  REQUIRE(s.completed == 0);
  REQUIRE(timer->getStats().timersCanceled.load() == canceledBefore + 1);
}

// (8) drain(0) then stop() from the resulting Draining state terminates cleanly
// (stop()'s Running-only auto-drain is skipped from Draining).
TEST_CASE("TimerService drain(0) then stop() from Draining terminates cleanly",
          "[timer][lifecycle][drain][stop][zero]")
{
  auto timer = std::make_unique<TimerService>();
  auto id = timer->schedulePeriodic(std::chrono::seconds(30), []() {});
  REQUIRE(id != 0);
  std::this_thread::sleep_for(std::chrono::milliseconds(20));

  auto bd = runBoundedDrain(*timer, 0);
  requireDrainedOrLeak(bd, timer, "drain(0) hung (drain-then-stop case)");
  REQUIRE(bd.result.success == true);
  REQUIRE(bd.result.newState == LifecycleState::Draining);

  auto sres = timer->stop();
  REQUIRE(sres.success == true);
  REQUIRE(sres.newState == LifecycleState::Stopped);
}

// (9) H-1 regression: a concurrent stop() while drain(0) is BLOCKED on a
// pending (not-yet-due) one-shot must not hang the drain(0) caller. Under the
// unfixed drainDone (no escape when the run loop has exited) drain(0) waits
// forever because the run-loop shutdown fires only DUE timers, so `remaining`
// never reaches 0.
TEST_CASE("TimerService drain(0): concurrent stop() unblocks a drain waiting on a pending one-shot",
          "[timer][lifecycle][drain][stop][shutdown][zero]")
{
  auto fired = std::make_shared<std::atomic<bool>>(false);
  auto timer = std::make_unique<TimerService>();
  DrainWorker dw;
  DrainWorkerGuard guard{dw, timer};
  auto id = timer->scheduleAfter(std::chrono::seconds(60), [fired]() { fired->store(true); });
  REQUIRE(id != 0);

  dw.start(*timer, 0); // blocks on the pending one-shot (remaining == 1)
  REQUIRE(waitFor([&]() { return timer->getState() == LifecycleState::Draining; }, HANG_LIMIT));

  std::this_thread::sleep_for(std::chrono::milliseconds(50)); // let drain(0) park in the wait
  REQUIRE(dw.returnedNow() == false);

  auto sres = timer->stop(); // concurrent stop() must wake the blocked drain(0)

  // FAILS (hangs -> bounded wait trips) under the unfixed code.
  REQUIRE(dw.waitReturned(HANG_LIMIT));
  REQUIRE(sres.success == true);
  // drain(0) was truncated by shutdown, not completed -> success == false.
  REQUIRE(dw.result().success == false);
  REQUIRE(dw.result().drainStats.has_value());
  REQUIRE(dw.result().drainStats->inFlightAtStart == 1);
  REQUIRE(dw.result().drainStats->remaining == 1);
  REQUIRE(fired->load() == false);

  // M-1 guard: the service must be genuinely Stopped and refuse new timers.
  // Before this fix, a drain-timeout restore left _accepting==true,
  // so a Stopped service still accepted schedules onto a dead run loop.
  REQUIRE(timer->getState() == LifecycleState::Stopped);
  REQUIRE(timer->schedulePeriodic(std::chrono::seconds(1), []() {}) == 0);
  REQUIRE(timer->scheduleAfter(std::chrono::milliseconds(10), []() {}) == 0);
}

// (10) F-1 regression: timeoutMs>0 drain now cancels an active periodic
// SYMMETRICALLY with drain(0) — the near-term periodic must NOT fire one last
// time during the drain window, and it is counted as `cancelled`, not
// `completed`. (Human-approved relaxation of the original "must not alter the
// timeoutMs>0 path" requirement — see tracker decision_record.round2.F1.)
TEST_CASE("TimerService drain(N): cancels an active periodic without a final fire",
          "[timer][lifecycle][drain][periodic][timeout]")
{
  std::atomic<int> fires{0};
  TimerService timer;
  auto id = timer.schedulePeriodic(std::chrono::milliseconds(20), [&fires]() { fires.fetch_add(1); });
  REQUIRE(id != 0);
  // Let it arm but not necessarily fire; its next fire is within the drain
  // window (20 ms << 10 s), i.e. the near-term case the old code let fire. The
  // timeout is a limit against a hang: drain() also waits for a running callback.
  std::this_thread::sleep_for(std::chrono::milliseconds(5));

  auto result = timer.drain(10000);
  REQUIRE(result.success == true);
  REQUIRE(result.drainStats.has_value());
  REQUIRE(result.drainStats->remaining == 0);
  REQUIRE(result.drainStats->cancelled == 1); // counted cancelled, not completed
  REQUIRE(result.drainStats->completed == 0);

  int atReturn = fires.load();
  std::this_thread::sleep_for(std::chrono::milliseconds(150)); // several intervals
  REQUIRE(fires.load() == atReturn); // no fire after drain (cancelled, not fired)
}

// (11) M-1 (genuine-timeout variant) regression: when stop()'s internal
// drain(5000) TIMES OUT on a handler slower than its budget, drain's
// timeout-restore re-opens _accepting; stop() must still finalize Stopped with
// _accepting==false, so a Stopped service refuses new timers. Before the fix
// (stop() forcing _accepting=false at the terminal transition) this left
// Stopped + _accepting==true, silently accepting timers onto a dead run loop.
// NOTE: intentionally slow (~5s) — the restore path is only reachable when
// stop()'s hardcoded 5000ms drain budget is exceeded by an in-flight handler. The
// handler waits for the warning that stop() logs after the timeout.
TEST_CASE("TimerService stop(): Stopped implies not-accepting even when the stop-drain times out",
          "[timer][lifecycle][stop][slow]")
{
  auto logger = std::make_shared<StopDrainFailedLogger>();
  std::atomic<bool> started{false};
  std::atomic<bool> sawTimeout{false};
  TimerService timer(TimerServiceConfig{}, logger);
  auto id = timer.scheduleAfter(std::chrono::milliseconds(10),
                                [&]()
                                {
                                  started.store(true);
                                  sawTimeout.store(
                                    waitFor([&]() { return logger->seen.load(); }, 3 * HANG_LIMIT));
                                });
  REQUIRE(id != 0);
  REQUIRE(waitFor([&]() { return started.load(); }, HANG_LIMIT));

  auto result = timer.stop(); // internal drain(5000) times out on the blocked handler
  REQUIRE(sawTimeout.load() == true); // the drain timed out, and stop() joined the run loop
  REQUIRE(result.success == true);
  REQUIRE(result.newState == LifecycleState::Stopped);

  // The terminal invariant: Stopped => not accepting. A regression that leaves
  // _accepting==true would let these schedules succeed onto a dead run loop.
  REQUIRE(timer.getState() == LifecycleState::Stopped);
  REQUIRE(timer.scheduleAfter(std::chrono::milliseconds(10), []() {}) == 0);
  REQUIRE(timer.schedulePeriodic(std::chrono::seconds(1), []() {}) == 0);
}

// ═══════════════════════════════════════════════════════════════════════════
// Null-logger safety (tracker 2026-09-10-5): the 2-arg TimerService ctor,
// TimerService::setLogger, and the 3-arg TimerServicePool ctor must not crash
// when handed a null shared_ptr<TimerLogger>; every downstream logger use
// (loggerSnapshot() readers, handleError()'s direct copy, the pool's direct
// _logger->, and the run-loop-thread lambda) must be null-safe by construction
// via the substituted silent ConsoleTimerLogger. Under the UNFIXED code every
// case below is a null-deref / crash.
// ═══════════════════════════════════════════════════════════════════════════
namespace
{
/// Capture everything written to stdout (where ConsoleTimerLogger prints via
/// std::printf + fflush) while `fn` runs, by redirecting fd 1 to a temp file.
/// Used to prove — non-vacuously, with a positive control — that the null
/// substitute is a *silent* (disabled) logger.
///
/// The restore/close/unlink runs from an RAII guard so that if `fn()` throws
/// (e.g. a REQUIRE inside the redirected region fails) the stack can unwind
/// without leaking fds or leaving fd 1 pointed at the deleted temp file — which
/// would otherwise silently swallow all later test output, including the Catch2
/// failure message itself.
template <typename Fn> std::string captureStdout(Fn &&fn)
{
  std::fflush(stdout);
  int saved = ::dup(::fileno(stdout));
  char tmpl[] = "/tmp/timer_null_logger_cap_XXXXXX";
  int fd = ::mkstemp(tmpl);
  REQUIRE(saved >= 0);
  REQUIRE(fd >= 0);

  struct Guard
  {
    int saved;
    int fd;
    const char *path;
    bool done{false};
    void cleanup()
    {
      if (done)
      {
        return;
      }
      done = true;
      std::fflush(stdout);
      ::dup2(saved, ::fileno(stdout)); // restore fd 1 first, always
      ::close(saved);
      ::close(fd);
      ::unlink(path);
    }
    ~Guard() { cleanup(); }
  } guard{saved, fd, tmpl};

  ::dup2(fd, ::fileno(stdout));
  std::forward<Fn>(fn)();

  // Read back the captured bytes while fd is still open, then restore + clean.
  std::fflush(stdout);
  ::lseek(fd, 0, SEEK_SET);
  std::string out;
  char buf[4096];
  ssize_t n;
  while ((n = ::read(fd, buf, sizeof(buf))) > 0)
  {
    out.append(buf, static_cast<std::size_t>(n));
  }
  guard.cleanup();
  return out;
}
} // namespace

// (a) 2-arg TimerService ctor with a null logger: construct, fire a one-shot,
// stop, destruct — no crash.
TEST_CASE("TimerService null logger: 2-arg ctor survives construct/fire/stop",
          "[timer][lifecycle][logger][null]")
{
  std::atomic<bool> fired{false};
  TimerService timer(TimerServiceConfig{}, std::shared_ptr<TimerLogger>{});
  auto id = timer.scheduleAfter(std::chrono::milliseconds(20),
                                [&fired]() { fired.store(true, std::memory_order_release); });
  REQUIRE(id != 0);
  REQUIRE(waitFor([&]() { return fired.load(std::memory_order_acquire); }, HANG_LIMIT));
  auto r = timer.stop();
  REQUIRE(r.success == true);
}

// (b) setLogger(nullptr) is a CROSS-THREAD regression: it must not re-break the
// never-null invariant relied on by the run-loop thread. The cross-thread
// property comes EXCLUSIVELY from the run-loop thread's "Timer service loop
// finished" loggerSnapshot()->info() read during stop() (timer.hpp) — that read
// happens strictly after setLogger(nullptr), so under the unfixed code the
// run-loop thread would deref null. (enableDetailedLogging only adds extra
// _logger reads on the CALLER thread at schedule/cancel, not on the run-loop
// thread; do not rely on it for the cross-thread property — keep the stop().)
// Run on the TSan target to prove the cross-thread path, not single-thread.
TEST_CASE("TimerService null logger: setLogger(nullptr) is cross-thread safe",
          "[timer][lifecycle][logger][null][setlogger]")
{
  std::atomic<bool> fired{false};
  TimerServiceConfig cfg;
  cfg.enableDetailedLogging = true; // extra (caller-thread) _logger reads; not the cross-thread edge
  TimerService timer(cfg);          // starts with a valid default logger
  timer.setLogger(std::shared_ptr<TimerLogger>{}); // install null -> normalized to substitute

  auto id = timer.scheduleAfter(std::chrono::milliseconds(20),
                                [&fired]() { fired.store(true, std::memory_order_release); });
  REQUIRE(id != 0);
  REQUIRE(waitFor([&]() { return fired.load(std::memory_order_acquire); }, HANG_LIMIT));
  // stop() forces the run-loop thread's "loop finished" loggerSnapshot()->info()
  // read strictly after setLogger(nullptr).
  auto r = timer.stop();
  REQUIRE(r.success == true);
}

// (c) handleError() reads _logger DIRECTLY (not via loggerSnapshot); force it
// under a null logger via ServiceStopped (schedule after stop) and
// InvalidTimeout (schedule beyond maxTimeout) — both must be null-safe.
TEST_CASE("TimerService null logger: handleError paths are null-safe",
          "[timer][lifecycle][logger][null][error]")
{
  TimerService timer(TimerServiceConfig{}, std::shared_ptr<TimerLogger>{});

  // InvalidTimeout -> handleError -> logger->error(...)
  auto tooFar = TimerService::Clock::now() + std::chrono::hours(48); // > 24h maxTimeout
  REQUIRE(timer.scheduleAt(tooFar, []() {}) == 0);

  // ServiceStopped -> handleError -> logger->error(...)
  auto r = timer.stop();
  REQUIRE(r.success == true);
  REQUIRE(timer.scheduleAfter(std::chrono::milliseconds(10), []() {}) == 0);
}

// (d) periodic fire under a null logger, then cancel and stop — no crash.
TEST_CASE("TimerService null logger: periodic fire/cancel/stop is null-safe",
          "[timer][lifecycle][logger][null][periodic]")
{
  std::atomic<int> fires{0};
  TimerService timer(TimerServiceConfig{}, std::shared_ptr<TimerLogger>{});
  auto id = timer.schedulePeriodic(std::chrono::milliseconds(20),
                                   [&fires]() { fires.fetch_add(1, std::memory_order_release); });
  REQUIRE(id != 0);
  REQUIRE(waitFor([&]() { return fires.load(std::memory_order_acquire) >= 1; }, HANG_LIMIT));
  REQUIRE(timer.cancel(id) == true);
  auto r = timer.stop();
  REQUIRE(r.success == true);
}

// (e)/(f) direct drain()/stop() and resetStats() under a null logger — these
// exercise the many loggerSnapshot()->info() sites in drain()/stop()/resetStats.
TEST_CASE("TimerService null logger: drain/stop/resetStats are null-safe",
          "[timer][lifecycle][logger][null][drain]")
{
  TimerService timer(TimerServiceConfig{}, std::shared_ptr<TimerLogger>{});
  timer.resetStats(); // loggerSnapshot()->info("Timer statistics reset")
  auto d = timer.drain(200);
  REQUIRE(d.success == true);
  auto r = timer.stop();
  REQUIRE(r.success == true);
}

// (g) 3-arg TimerServicePool ctor with a null logger: the substitute must reach
// each CHILD TimerService (not just the pool's own _logger). Schedule on a child
// and fire it; then stop + destruct.
TEST_CASE("TimerServicePool null logger: children get a non-null substitute",
          "[timer][lifecycle][logger][null][pool]")
{
  std::atomic<bool> fired{false};
  TimerServicePool pool(2, TimerServiceConfig{}, std::shared_ptr<TimerLogger>{});
  REQUIRE(pool.size() == 2);
  auto &svc = pool.getService();
  auto id = svc.scheduleAfter(std::chrono::milliseconds(20),
                              [&fired]() { fired.store(true, std::memory_order_release); });
  REQUIRE(id != 0);
  REQUIRE(waitFor([&]() { return fired.load(std::memory_order_acquire); }, HANG_LIMIT));
  pool.stop(); // _logger->info(...) at both ends — null-safe via substitute
}

// (h) POSITIVE-CONTROL + silence pairing: prove the substitute is a *silent*
// (disabled) logger, non-vacuously. First an explicitly ENABLED ConsoleTimerLogger
// must produce captured output (proves the stdout-capture harness works); then
// the null-substitute variant must produce NONE.
TEST_CASE("TimerService null logger: substitute is silent (with positive control)",
          "[timer][lifecycle][logger][null][silent]")
{
  // Positive control: an enabled logger DOES emit (validates the capture harness).
  std::string enabledOut = captureStdout(
    []()
    {
      auto enabled = std::make_shared<ConsoleTimerLogger>(TimerLogger::Level::Info, true);
      TimerService timer(TimerServiceConfig{}, enabled); // logs "started successfully"
      auto r = timer.stop();
      REQUIRE(r.success == true);
    });
  REQUIRE(enabledOut.find("Timer service started successfully") != std::string::npos);

  // Null substitute: MUST be silent (default ConsoleTimerLogger is disabled).
  std::string nullOut = captureStdout(
    []()
    {
      std::atomic<bool> fired{false};
      TimerService timer(TimerServiceConfig{}, std::shared_ptr<TimerLogger>{});
      timer.scheduleAfter(std::chrono::milliseconds(10),
                          [&fired]() { fired.store(true, std::memory_order_release); });
      (void)waitFor([&]() { return fired.load(std::memory_order_acquire); }, HANG_LIMIT);
      auto r = timer.stop();
      REQUIRE(r.success == true);
    });
  REQUIRE(nullOut.empty());
}
