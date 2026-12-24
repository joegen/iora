#define CATCH_CONFIG_MAIN
#include "iora/core/timer.hpp"
#include "test_helpers.hpp"
#include "timer_test_support.hpp"
#include <catch2/catch.hpp>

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

/// Waits until the timer thread has run a new timer that is due after `delay`.
/// The service fires timers in the order of their deadlines on one thread, so
/// every live timer with an earlier deadline has fired by then.
void runWitness(TimerService &service, std::chrono::milliseconds delay)
{
  auto ran = std::make_shared<std::atomic<bool>>(false);
  REQUIRE(service.scheduleAfter(delay, [ran]() { ran->store(true); }) != 0);
  REQUIRE(waitFor([&]() { return ran->load(); }));
}

/// The n-th fire of a periodic timer (n from 1) is never before start + n * interval.
void checkNotEarly(const FireTimes &fires, SteadyClock::time_point start,
                   std::chrono::milliseconds interval)
{
  auto due = start;
  for (const auto &at : fires.all())
  {
    due += interval;
    CHECK(toMs(at - due) >= 0.0);
  }
}

/// Median time in ms from the due time of a timer to its firing.
/// `fire(service, fires)` schedules one timer that records into `fires`, waits
/// until it has fired and returns its due time.
template <typename Fire>
double medianLatenessMs(Fire fire)
{
  std::vector<double> lateness;
  for (int i = 0; i < MEASURED_RUNS; ++i)
  {
    FireTimes fires;
    TimerService service;
    const SteadyClock::time_point due = fire(service, fires);
    lateness.push_back(toMs(fires.all().at(0) - due));
  }
  return medianOf(lateness);
}

/// Median time in ms that drain() needs after its start, or after the time that
/// `prepare(service, fires)` returns when that is later. `prepare` schedules the
/// timers and returns the due time of the last timer that drain() must wait for,
/// or the current time when there is none.
template <typename Prepare>
double medianDrainLatencyMs(Prepare prepare)
{
  std::vector<double> latencies;
  for (int i = 0; i < MEASURED_RUNS; ++i)
  {
    auto config = TimerConfigBuilder().enableStatistics(true).build();
    FireTimes fires;
    TimerService service(config);
    const SteadyClock::time_point due = prepare(service, fires);

    const auto start = SteadyClock::now();
    const auto result = service.drain(5000);
    const auto end = SteadyClock::now();

    REQUIRE(result.success);
    REQUIRE(service.getInFlightCount() == 0);
    REQUIRE(fires.count() >= 1);
    latencies.push_back(toMs(end - std::max(start, due)));
  }
  return medianOf(latencies);
}
} // namespace

// Custom test logger for testing
class TestTimerLogger : public TimerLogger
{
public:
  struct LogEntry
  {
    Level level;
    std::string message;
    TimerError error;
    int errno_val;
  };

  void log(Level level, const std::string &message, TimerError error = TimerError::None,
           int errno_val = 0) override
  {
    std::lock_guard<std::mutex> lock(_mtx);
    _entries.push_back({level, message, error, errno_val});
  }

  size_t countOf(const std::string &msg) const
  {
    std::lock_guard<std::mutex> lock(_mtx);
    return std::count_if(_entries.begin(), _entries.end(), [&](const LogEntry &entry)
                         { return entry.message.find(msg) != std::string::npos; });
  }

private:
  mutable std::mutex _mtx;
  std::vector<LogEntry> _entries;
};

TEST_CASE("TimerService basic functionality", "[enhanced_timer][basic]")
{
  SECTION("Service initialization and shutdown")
  {
    auto config = TimerConfigBuilder().enableStatistics(true).threadName("TestTimer").build();

    TimerService service(config);

    // Service should start successfully
    REQUIRE_NOTHROW(service.scheduleAfter(1ms, []() {}));

    const auto &stats = service.getStats();
    REQUIRE(waitFor([&]() { return stats.timersExecuted.load() == 1; }));
    REQUIRE(stats.timersScheduled.load() == 1);
  }

  SECTION("Basic timer execution")
  {
    FireTimes fires;
    TimerService service;

    const auto start = SteadyClock::now();
    service.scheduleAfter(50ms, [&fires]() { fires.record(); });

    REQUIRE(waitFor([&]() { return fires.count() >= 1; }));
    checkNotEarly(fires, start, 50ms);
  }

  SECTION("Multiple timers execution order")
  {
    iora::test::FiringOrder order;
    TimerService service;
    const auto schedule = [&](std::chrono::milliseconds delay, std::function<void()> callback)
    { REQUIRE(service.scheduleAfter(delay, std::move(callback)) != 0); };

    // Schedule timers in reverse order of execution
    order.schedule(100ms, schedule);
    order.schedule(50ms, schedule);
    order.schedule(25ms, schedule);

    REQUIRE(waitFor([&]() { return order.allFired(); }));
    order.check();
  }
}

TEST_CASE("Timers fire on time", "[enhanced_timer][lateness]")
{
  SECTION("TimerService")
  {
    const auto lateness = medianLatenessMs(
      [](TimerService &service, FireTimes &fires)
      {
        // The measured timer is armed after a callback has run
        REQUIRE(service.scheduleAfter(10ms, []() {}) != 0);
        REQUIRE(service.scheduleAfter(25ms, [&fires]() { fires.record(); }) != 0);
        const auto due = SteadyClock::now() + 25ms;
        REQUIRE(waitFor([&]() { return fires.count() >= 1; }));
        return due;
      });
    CHECK(lateness <= 10.0);
  }

  SECTION("SteadyTimer")
  {
    const auto lateness = medianLatenessMs(
      [](TimerService &service, FireTimes &fires)
      {
        SteadyTimer timer(service);
        timer.expiresAfter(25ms);
        const auto due = SteadyClock::now() + 25ms;
        timer.asyncWait([&fires]() { fires.record(); });
        REQUIRE(waitFor([&]() { return fires.count() >= 1; }));
        return due;
      });
    CHECK(lateness <= 10.0);
  }
}

TEST_CASE("TimerService statistics", "[enhanced_timer][stats]")
{
  SECTION("Basic statistics tracking")
  {
    auto config = TimerConfigBuilder().enableStatistics(true).build();

    TimerService service(config);

    // Schedule some timers
    service.scheduleAfter(10ms, []() {});
    service.scheduleAfter(20ms, []() {});
    service.scheduleAfter(30ms, []() {});

    const auto &stats = service.getStats();
    REQUIRE(waitFor([&]() { return stats.timersExecuted.load() >= 3; }));
    REQUIRE(stats.timersScheduled.load() == 3);
    REQUIRE(stats.timersExecuted.load() == 3);
    REQUIRE(stats.timersCanceled.load() == 0);
  }

  SECTION("Cancellation statistics")
  {
    auto config = TimerConfigBuilder().enableStatistics(true).build();

    TimerService service(config);

    // Schedule and cancel a timer
    std::atomic<bool> fired{false};
    auto id = service.scheduleAfter(500ms, [&fired]() { fired = true; });
    bool canceled = service.cancel(id);

    REQUIRE(canceled == true);

    const auto &stats = service.getStats();
    REQUIRE(stats.timersScheduled.load() == 1);
    REQUIRE(stats.timersCanceled.load() == 1);

    runWitness(service, 510ms);
    REQUIRE_FALSE(fired.load());
    REQUIRE(waitFor([&]() { return stats.timersExecuted.load() >= 1; }));
    REQUIRE(stats.timersExecuted.load() == 1); // the witness only
    REQUIRE(stats.timersCanceled.load() == 1);
  }
}

TEST_CASE("TimerService error handling", "[enhanced_timer][errors]")
{
  SECTION("Exception handling in timer callbacks")
  {
    auto config = TimerConfigBuilder().enableStatistics(true).throwOnSystemError(false).build();

    auto logger = std::make_shared<TestTimerLogger>();
    TimerService service(config, logger);

    // Schedule timer that throws
    service.scheduleAfter(10ms, []() { throw std::runtime_error("Test exception"); });

    REQUIRE(waitFor([&]() { return logger->countOf("Timer handler threw exception") >= 1; }));
    REQUIRE(logger->countOf("Timer handler threw exception") == 1);
    REQUIRE(service.getStats().exceptionsSwallowed.load() == 1);
  }

  SECTION("Custom error handler")
  {
    std::string last_error;
    TimerError last_error_code = TimerError::None;
    std::atomic<bool> handled{false};
    TimerService service;

    service.setErrorHandler(
      [&](TimerError error, const std::string &message, int errno_val)
      {
        last_error = message;
        last_error_code = error;
        handled = true;
      });

    // Schedule timer that throws
    service.scheduleAfter(10ms, []() { throw std::logic_error("Logic error test"); });

    REQUIRE(waitFor([&]() { return handled.load(); }));
    REQUIRE(last_error_code == TimerError::HandlerException);
    REQUIRE(last_error.find("Timer handler threw exception") != std::string::npos);
  }
}

TEST_CASE("TimerService periodic timers", "[enhanced_timer][periodic]")
{
  SECTION("Basic periodic timer")
  {
    auto config = TimerConfigBuilder().enableStatistics(true).build();

    FireTimes ticks;
    TimerService service(config);

    const auto start = SteadyClock::now();
    auto id = service.schedulePeriodic(20ms, [&ticks]() { ticks.record(); });

    REQUIRE(waitFor([&]() { return ticks.count() >= 1; }));

    // Cancel the periodic timer. The first witness lets a tick that is already
    // in work end.
    REQUIRE(service.cancel(id));
    runWitness(service, 0ms);
    const auto final_count = ticks.count();
    checkNotEarly(ticks, start, 20ms);

    // It does not tick again
    runWitness(service, 50ms);
    REQUIRE(ticks.count() == final_count);
  }
}

TEST_CASE("TimerService periodic timer unified ID", "[enhanced_timer][periodic]")
{
  SECTION("cancel(id) cancels periodic timer and updates stats")
  {
    auto config = TimerConfigBuilder().enableStatistics(true).build();
    std::atomic<int> fired{0};
    TimerService service(config);

    auto id = service.schedulePeriodic(500ms, [&fired]() { fired++; });
    REQUIRE(id != 0);

    // Immediately cancel — the timer should not fire
    bool cancelled = service.cancel(id);
    REQUIRE(cancelled);

    // Verify stats
    REQUIRE(service.getStats().periodicTimersActive.load() == 0);
    REQUIRE(service.getStats().timersCanceled.load() == 1);

    // Past the scheduled interval
    runWitness(service, 510ms);
    REQUIRE(fired.load() == 0);

    // Double cancel should return false and not corrupt stats
    REQUIRE_FALSE(service.cancel(id));
    REQUIRE(service.getStats().periodicTimersActive.load() == 0);
  }

  SECTION("getInFlightCount does not double-count periodic timer")
  {
    auto config = TimerConfigBuilder().enableStatistics(true).build();
    TimerService service(config);

    auto id = service.schedulePeriodic(500ms, []() {});
    REQUIRE(id != 0);

    // A single schedulePeriodic should contribute exactly 1 to in-flight count
    auto count = service.getInFlightCount();
    REQUIRE(count == 1);

    service.cancel(id);
    count = service.getInFlightCount();
    REQUIRE(count == 0);
  }

  SECTION("getInFlightCount after periodic fire reflects rescheduling")
  {
    auto config = TimerConfigBuilder().enableStatistics(true).build();
    std::atomic<bool> fired{false};
    TimerService service(config);

    auto id = service.schedulePeriodic(200ms, [&fired]() { fired = true; });
    REQUIRE(id != 0);
    REQUIRE(service.getInFlightCount() == 1);

    // Wait for the first fire
    REQUIRE(waitFor([&]() { return fired.load(); }));

    // After firing, the periodic timer is rescheduled — still in-flight
    REQUIRE(service.getInFlightCount() == 1);
    REQUIRE(service.getStats().periodicTimersActive.load() == 1);

    // After cancel, counts should drop to 0
    service.cancel(id);
    REQUIRE(service.getInFlightCount() == 0);
    REQUIRE(service.getStats().periodicTimersActive.load() == 0);
  }
}

TEST_CASE("TimerService periodic rescheduling", "[enhanced_timer][periodic]")
{
  SECTION("Periodic timer fires multiple times")
  {
    auto config = TimerConfigBuilder().enableStatistics(true).build();
    FireTimes fires;
    std::atomic<std::size_t> firesAtReference{0};
    std::atomic<bool> referenceRan{false};
    TimerService service(config);

    const auto start = SteadyClock::now();
    auto id = service.schedulePeriodic(20ms, [&fires]() { fires.record(); });

    // Timers fire in the order of their deadlines, also after a stall of the
    // host. So the fires at 20, 40, 60, 80 and 100 ms come before a one-shot
    // timer that was scheduled later for 100 ms.
    service.scheduleAfter(100ms,
                          [&]()
                          {
                            firesAtReference = fires.count();
                            referenceRan = true;
                          });
    REQUIRE(waitFor([&]() { return referenceRan.load(); }));
    REQUIRE(service.cancel(id));
    runWitness(service, 0ms);

    CHECK(firesAtReference.load() >= 5);
    checkNotEarly(fires, start, 20ms);

    // Each fire schedules the next one; the reference and the witness are two
    // timers more.
    const auto count = fires.count();
    const auto &stats = service.getStats();
    REQUIRE(stats.timersScheduled.load() == count + 1 + 2);
    REQUIRE(stats.timersExpired.load() == count + 2);
  }

  SECTION("Cancel periodic timer after first fire")
  {
    auto config = TimerConfigBuilder().enableStatistics(true).build();
    std::atomic<int> fireCount{0};
    TimerService service(config);

    auto id = service.schedulePeriodic(100ms, [&fireCount]() { fireCount++; });

    REQUIRE(waitFor([&]() { return fireCount.load() >= 1; }));

    // Cancel, let a fire that is already in work end, then verify no further fires
    REQUIRE(service.cancel(id));
    runWitness(service, 0ms);
    int countAtCancel = fireCount.load();

    runWitness(service, 200ms);
    REQUIRE(fireCount.load() == countAtCancel);
  }

  SECTION("Drain stops periodic timer rescheduling")
  {
    auto config = TimerConfigBuilder().enableStatistics(true).build();
    std::atomic<int> fireCount{0};
    TimerService service(config);

    service.schedulePeriodic(20ms, [&fireCount]() { fireCount++; });

    // Wait for at least one fire
    REQUIRE(waitFor([&]() { return fireCount.load() >= 1; }));

    // Drain the service
    auto result = service.drain(5000);
    REQUIRE(result.success);

    int countAtDrain = fireCount.load();

    // Quiet time: a drained service takes no witness timer
    std::this_thread::sleep_for(100ms);
    REQUIRE(fireCount.load() == countAtDrain);

    REQUIRE(service.getInFlightCount() == 0);
    REQUIRE(service.getStats().periodicTimersActive.load() == 0);
    REQUIRE(service.getStats().timersCanceled.load() == 1);
  }
}

TEST_CASE("TimerService perfect forwarding", "[enhanced_timer][forwarding]")
{
  SECTION("Move-only handler types")
  {
    class MoveOnlyHandler
    {
    public:
      MoveOnlyHandler(std::string msg) : _message(std::move(msg)) {}
      MoveOnlyHandler(const MoveOnlyHandler &) = delete;
      MoveOnlyHandler &operator=(const MoveOnlyHandler &) = delete;
      MoveOnlyHandler(MoveOnlyHandler &&) = default;
      MoveOnlyHandler &operator=(MoveOnlyHandler &&) = default;

      void operator()() const
      {
        executed = true;
        message_copy = _message;
      }

      mutable bool executed = false;
      mutable std::string message_copy;

    private:
      std::string _message;
    };

    std::atomic<bool> ran{false};
    TimerService service;

    MoveOnlyHandler handler("test message");
    service.scheduleAfter(10ms,
      [h = std::move(handler), &ran]() mutable
      {
        h();
        ran.store(true, std::memory_order_release);
      });

    REQUIRE(waitFor([&]() { return ran.load(std::memory_order_acquire); }));
  }

  SECTION("Lambda with move capture")
  {
    std::atomic<bool> executed{false};
    std::atomic<bool> capturedIntact{false};
    TimerService service;

    std::string captured = "captured string";
    service.scheduleAfter(10ms,
                          [captured = std::move(captured), &executed, &capturedIntact]()
                          {
                            capturedIntact = captured == "captured string";
                            executed = true;
                          });

    REQUIRE(waitFor([&]() { return executed.load(); }));
    REQUIRE(capturedIntact.load());
  }
}

TEST_CASE("TimerServicePool functionality", "[enhanced_timer][pool]")
{
  SECTION("Load distribution across pool")
  {
    auto config = TimerConfigBuilder().enableStatistics(true).build();

    std::atomic<int> total_executed{0};
    TimerServicePool pool(3, config);

    // Schedule timers across the pool
    for (int i = 0; i < 9; ++i)
    {
      auto &service = pool.getService();
      service.scheduleAfter(10ms, [&total_executed]() { total_executed++; });
    }

    // Check aggregated statistics
    TimerStats aggregated;
    REQUIRE(waitFor(
      [&]()
      {
        pool.getAggregatedStats(aggregated);
        return aggregated.timersExecuted.load() >= 9 && total_executed.load() >= 9;
      }));
    REQUIRE(total_executed.load() == 9);
    REQUIRE(aggregated.timersScheduled.load() == 9);
    REQUIRE(aggregated.timersExecuted.load() == 9);
  }
}

TEST_CASE("SteadyTimer compatibility", "[enhanced_timer][steady]")
{
  SECTION("Basic steady timer functionality")
  {
    FireTimes fires;
    TimerService service;
    SteadyTimer timer(service);

    const auto start = SteadyClock::now();
    timer.expiresAfter(25ms);
    timer.asyncWait([&fires]() { fires.record(); });

    REQUIRE(waitFor([&]() { return fires.count() >= 1; }));
    checkNotEarly(fires, start, 25ms);
  }

  SECTION("Timer cancellation")
  {
    std::atomic<bool> executed{false};
    TimerService service;
    SteadyTimer timer(service);

    timer.expiresAfter(500ms);
    timer.asyncWait([&executed]() { executed = true; });

    // Cancel before execution
    std::this_thread::sleep_for(10ms);
    bool canceled = timer.cancel();
    REQUIRE(canceled == true);

    // Past the original expiry time
    runWitness(service, 500ms);
    REQUIRE(executed.load() == false);
  }
}

TEST_CASE("Timer configuration options", "[enhanced_timer][config]")
{
  SECTION("Configuration builder pattern")
  {
    auto config = TimerConfigBuilder()
                    .enableStatistics(true)
                    .enableDetailedLogging(true)
                    .maxConcurrentTimers(500)
                    .threadName("CustomTimer")
                    .throwOnSystemError(false)
                    .build();

    REQUIRE(config.enableStatistics == true);
    REQUIRE(config.enableDetailedLogging == true);
    REQUIRE(config.limits.maxConcurrentTimers == 500);
    REQUIRE(config.threadName == "CustomTimer");
    REQUIRE(config.throwOnSystemError == false);
  }

  SECTION("Service with custom configuration")
  {
    auto config = TimerConfigBuilder().enableStatistics(true).maxConcurrentTimers(100).build();

    auto logger = std::make_shared<TestTimerLogger>();

    bool ran = false;
    REQUIRE_NOTHROW(
      [&]()
      {
        TimerService service(config, logger);
        service.scheduleAfter(1ms, []() {});
        ran = waitFor([&]() { return service.getStats().timersExecuted.load() >= 1; });
      }());
    REQUIRE(ran);
  }
}

TEST_CASE("TimerService thread safety: F4a scheduleAt TOCTOU", "[enhanced_timer][thread_safety]")
{
  SECTION("No timer inserted after drain begins")
  {
    auto config = TimerConfigBuilder().enableStatistics(true).build();
    std::atomic<bool> drainStarted{false};
    TimerService service(config);

    // Schedule some timers so drain has work to do
    for (int i = 0; i < 10; ++i)
    {
      service.scheduleAfter(500ms, []() {});
    }

    // Thread A: drain the service
    std::thread drainer(
      [&]()
      {
        drainStarted.store(true, std::memory_order_release);
        service.drain(5000);
      });

    // Thread B: try to schedule after drain starts
    while (!drainStarted.load(std::memory_order_acquire))
    {
      std::this_thread::yield();
    }

    // Attempt many scheduleAt calls — some may race and succeed before
    // drain sets _accepting=false, but drain will cancel them
    for (int i = 0; i < 100; ++i)
    {
      service.scheduleAfter(1ms, []() {});
    }

    drainer.join();

    // After drain completes, no timers should be in-flight
    REQUIRE(service.getInFlightCount() == 0);

    // After drain has fully completed, _accepting is false — all new
    // scheduleAt calls must be rejected (return 0)
    auto postDrainId = service.scheduleAfter(1ms, []() {});
    REQUIRE(postDrainId == 0);
  }
}

TEST_CASE("TimerService thread safety: F3 inFlightAtStart accuracy", "[enhanced_timer][thread_safety]")
{
  SECTION("drain inFlightAtStart matches actual count")
  {
    auto config = TimerConfigBuilder().enableStatistics(true).build();
    TimerService service(config);

    // Schedule known number of far-future timers
    const int numTimers = 5;
    for (int i = 0; i < numTimers; ++i)
    {
      service.scheduleAfter(10s, []() {});
    }

    REQUIRE(service.getInFlightCount() == numTimers);

    // Drain — all far-future timers should be cancelled
    auto result = service.drain(1000);
    REQUIRE(result.success);
    REQUIRE(service.getInFlightCount() == 0);
  }
}

TEST_CASE("TimerService thread safety: F2 poke outside lock", "[enhanced_timer][thread_safety]")
{
  SECTION("Concurrent scheduling does not deadlock")
  {
    auto config = TimerConfigBuilder().enableStatistics(true).build();
    std::atomic<int> scheduled{0};
    TimerService service(config);
    const int numThreads = 4;
    const int timersPerThread = 50;

    std::vector<std::thread> threads;
    for (int t = 0; t < numThreads; ++t)
    {
      threads.emplace_back(
        [&]()
        {
          for (int i = 0; i < timersPerThread; ++i)
          {
            auto id = service.scheduleAfter(10ms, []() {});
            if (id != 0)
            {
              scheduled.fetch_add(1, std::memory_order_relaxed);
            }
          }
        });
    }

    for (auto &t : threads)
    {
      t.join();
    }

    REQUIRE(scheduled.load() == numThreads * timersPerThread);

    // Wait for all to fire
    const auto expected = static_cast<std::uint64_t>(numThreads * timersPerThread);
    REQUIRE(waitFor([&]() { return service.getStats().timersExecuted.load() >= expected; }));
    REQUIRE(service.getStats().timersExecuted.load() == expected);
  }
}

TEST_CASE("TimerService thread safety: F1+F6 concurrent setErrorHandler/setLogger", "[enhanced_timer][thread_safety]")
{
  SECTION("Concurrent setErrorHandler with timer callbacks")
  {
    auto config = TimerConfigBuilder().enableStatistics(true).throwOnSystemError(false).build();
    std::atomic<bool> done{false};
    TimerService service(config);

    // Schedule timers that throw — triggers handleError from safeRun
    for (int i = 0; i < 20; ++i)
    {
      service.scheduleAfter(std::chrono::milliseconds(5 * i + 5),
        []() { throw std::runtime_error("test"); });
    }

    // Concurrently swap error handler many times
    std::thread swapper(
      [&]()
      {
        while (!done.load(std::memory_order_acquire))
        {
          service.setErrorHandler(
            [](TimerError, const std::string&, int) {});
          service.setErrorHandler(nullptr);
        }
      });

    const bool allCaught =
      waitFor([&]() { return service.getStats().exceptionsSwallowed.load() >= 20; });
    done.store(true, std::memory_order_release);
    swapper.join();

    // No crash, and every exception was caught.
    REQUIRE(allCaught);
    REQUIRE(service.getStats().exceptionsSwallowed.load() == 20);
  }

  SECTION("Concurrent setLogger with timer callbacks")
  {
    auto config = TimerConfigBuilder().enableStatistics(true).throwOnSystemError(false).build();
    auto logger1 = std::make_shared<TestTimerLogger>();
    auto logger2 = std::make_shared<TestTimerLogger>();
    std::atomic<bool> done{false};
    TimerService service(config, logger1);

    // Schedule timers that throw — triggers logger from handleError
    for (int i = 0; i < 20; ++i)
    {
      service.scheduleAfter(std::chrono::milliseconds(5 * i + 5),
        []() { throw std::runtime_error("test"); });
    }

    // Concurrently swap logger
    std::thread swapper(
      [&]()
      {
        while (!done.load(std::memory_order_acquire))
        {
          service.setLogger(logger2);
          service.setLogger(logger1);
        }
      });

    const auto logged = [&]()
    {
      return logger1->countOf("Timer handler threw exception") +
             logger2->countOf("Timer handler threw exception");
    };
    const bool allLogged = waitFor([&]() { return logged() >= 20; });
    done.store(true, std::memory_order_release);
    swapper.join();

    // No crash, and every message went to exactly one of the two loggers.
    REQUIRE(allLogged);
    REQUIRE(logged() == 20);
  }
}

TEST_CASE("TimerService thread safety: concurrent drain CAS", "[enhanced_timer][thread_safety]")
{
  SECTION("Only one concurrent drain succeeds")
  {
    auto config = TimerConfigBuilder().enableStatistics(true).build();
    TimerService service(config);

    // Schedule far-future timers so drain has work
    for (int i = 0; i < 5; ++i)
    {
      service.scheduleAfter(10s, []() {});
    }
    REQUIRE(service.getInFlightCount() == 5);

    std::atomic<int> successes{0};
    std::atomic<int> failures{0};

    auto drainFn = [&]()
    {
      auto result = service.drain(5000);
      if (result.success)
      {
        successes.fetch_add(1, std::memory_order_relaxed);
      }
      else
      {
        failures.fetch_add(1, std::memory_order_relaxed);
      }
    };

    std::thread t1(drainFn);
    std::thread t2(drainFn);

    t1.join();
    t2.join();

    // Exactly one should succeed, one should fail
    REQUIRE(successes.load() == 1);
    REQUIRE(failures.load() == 1);
    REQUIRE(service.getInFlightCount() == 0);
  }
}

TEST_CASE("TimerService thread safety: F5 drain promptness", "[enhanced_timer][thread_safety]")
{
  SECTION("drain completes promptly after last callback")
  {
    const auto latency = medianDrainLatencyMs(
      [](TimerService &service, FireTimes &fires)
      {
        REQUIRE(service.scheduleAfter(10ms, [&fires]() { fires.record(); }) != 0);
        return SteadyClock::now() + 10ms;
      });
    CHECK(latency < 10.0);
  }

  SECTION("drain with periodic timer completes promptly")
  {
    const auto latency = medianDrainLatencyMs(
      [](TimerService &service, FireTimes &fires)
      {
        REQUIRE(service.schedulePeriodic(20ms, [&fires]() { fires.record(); }) != 0);
        REQUIRE(waitFor([&]() { return fires.count() >= 1; }));
        return SteadyClock::now();
      });
    CHECK(latency < 10.0);
  }
}
