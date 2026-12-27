// Copyright (c) 2025 Joegen Baclor
// SPDX-License-Identifier: MPL-2.0
//
// This file is part of Iora, which is licensed under the Mozilla Public License 2.0.
// See the LICENSE file or <https://www.mozilla.org/MPL/2.0/> for details.

#pragma once
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <queue>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

#include <errno.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/timerfd.h>
#include <unistd.h>

#include <iora/common/i_lifecycle_managed.hpp>
#include <iora/core/atomic_thread_id.hpp>
#include <iora/core/errno_utils.hpp>

namespace iora
{
namespace core
{

// Forward declarations
class TimerService;
class TimerServicePool;

/// \brief Timer error codes for enhanced error handling.
enum class TimerError
{
  None,
  SystemError,
  InvalidTimeout,
  ServiceStopped,
  HandlerException,
  ResourceExhausted,
  ConfigurationError
};

/// \brief Timer exception with error codes.
class TimerException : public std::exception
{
public:
  TimerException(TimerError code, const std::string &msg, int errno_val = 0)
      : _code(code), _message(msg), _errno(errno_val)
  {
    if (errno_val != 0)
    {
      _message +=
        " (errno: " + std::to_string(errno_val) + " - " + errnoMessage(errno_val) + ")";
    }
  }

  TimerError code() const { return _code; }
  int getErrno() const { return _errno; }
  const char *what() const noexcept override { return _message.c_str(); }

private:
  TimerError _code;
  std::string _message;
  int _errno;
};

/// \brief Statistics for timer service monitoring and debugging.
struct TimerStats
{
  std::atomic<std::uint64_t> timersScheduled{0};
  std::atomic<std::uint64_t> timersCanceled{0};
  std::atomic<std::uint64_t> timersExecuted{0};
  std::atomic<std::uint64_t> timersExpired{0};
  std::atomic<std::uint64_t> periodicTimersActive{0};
  std::atomic<std::uint64_t> exceptionsSwallowed{0};
  std::atomic<std::uint64_t> systemErrors{0};
  std::atomic<std::uint64_t> heapOperations{0};
  std::atomic<std::uint64_t> epollWaits{0};
  std::atomic<std::uint64_t> eventfdWakeups{0};
  std::atomic<std::uint64_t> timerfdTriggers{0};

  // Performance metrics
  std::atomic<std::uint64_t> totalHandlerExecutionTimeNs{0};
  std::atomic<std::uint64_t> maxHandlerExecutionTimeNs{0};
  std::atomic<std::uint64_t> avgHandlerExecutionTimeNs{0};

  std::chrono::steady_clock::time_point startTime{std::chrono::steady_clock::now()};

  void reset()
  {
    timersScheduled.store(0);
    timersCanceled.store(0);
    timersExecuted.store(0);
    timersExpired.store(0);
    periodicTimersActive.store(0);
    exceptionsSwallowed.store(0);
    systemErrors.store(0);
    heapOperations.store(0);
    epollWaits.store(0);
    eventfdWakeups.store(0);
    timerfdTriggers.store(0);
    totalHandlerExecutionTimeNs.store(0);
    maxHandlerExecutionTimeNs.store(0);
    avgHandlerExecutionTimeNs.store(0);
    startTime = std::chrono::steady_clock::now();
  }

  double getUptimeSeconds() const
  {
    auto now = std::chrono::steady_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(now - startTime);
    return duration.count() / 1000.0;
  }
};

/// \brief Resource limits to prevent exhaustion.
struct TimerLimits
{
  std::size_t maxConcurrentTimers{10000};
  std::chrono::milliseconds maxTimeout{std::chrono::hours(24)};
  std::chrono::milliseconds maxHandlerExecutionTime{std::chrono::seconds(30)};
  std::size_t maxHeapSize{50000};
  std::size_t maxPeriodicTimers{1000};
};

/// \brief Configuration for enhanced timer service.
struct TimerServiceConfig
{
  int maxEpollEvents{16};                     ///< Maximum events per epoll_wait
  bool throwOnSystemError{false};             ///< Throw vs. log system errors
  std::chrono::milliseconds epollTimeout{-1}; ///< epoll_wait timeout (-1 = infinite)
  std::size_t initialHeapCapacity{256};       ///< Pre-allocate heap capacity
  bool enableStatistics{true};                ///< Enable performance statistics
  bool enableDetailedLogging{false};          ///< Enable verbose logging
  TimerLimits limits;                         ///< Resource limits

  // Thread configuration
  bool setThreadPriority{false};          ///< Set real-time thread priority
  int threadPriority{0};                  ///< Thread priority (if enabled)
  std::string threadName{"TimerService"}; ///< Thread name for debugging
};

/// \brief Enhanced error and event logging interface.
class TimerLogger
{
public:
  enum class Level
  {
    Debug = 0,
    Info = 1,
    Warning = 2,
    Error = 3,
    Critical = 4
  };

  virtual ~TimerLogger() = default;
  virtual void log(Level level, const std::string &message, TimerError error = TimerError::None,
                   int errno_val = 0) = 0;

  // Convenience methods
  void debug(const std::string &msg) { log(Level::Debug, msg); }
  void info(const std::string &msg) { log(Level::Info, msg); }
  void warning(const std::string &msg) { log(Level::Warning, msg); }
  void error(const std::string &msg, TimerError err = TimerError::None, int errno_val = 0)
  {
    log(Level::Error, msg, err, errno_val);
  }
  void critical(const std::string &msg, TimerError err = TimerError::None, int errno_val = 0)
  {
    log(Level::Critical, msg, err, errno_val);
  }
};

/// \brief Default console logger implementation.
class ConsoleTimerLogger : public TimerLogger
{
public:
  explicit ConsoleTimerLogger(Level minLevel = Level::Info, bool enabled = false)
      : _minLevel(minLevel), _enabled(enabled) {}

  /// \brief Enable or disable console logging
  /// \param enable Whether to enable logging
  void setEnabled(bool enable) { _enabled.store(enable, std::memory_order_release); }

  /// \brief Check if console logging is enabled
  /// \return True if logging is enabled
  bool isEnabled() const { return _enabled.load(std::memory_order_acquire); }

  void log(Level level, const std::string &message, TimerError error = TimerError::None,
           int errno_val = 0) override
  {
    if (!_enabled.load(std::memory_order_relaxed) || level < _minLevel)
      return;

    const char *levelStr = "";
    switch (level)
    {
    case Level::Debug:
      levelStr = "DEBUG";
      break;
    case Level::Info:
      levelStr = "INFO";
      break;
    case Level::Warning:
      levelStr = "WARN";
      break;
    case Level::Error:
      levelStr = "ERROR";
      break;
    case Level::Critical:
      levelStr = "CRITICAL";
      break;
    }

    auto now = std::chrono::system_clock::now();
    auto time_t_val = std::chrono::system_clock::to_time_t(now);
    struct tm tm{};
    localtime_r(&time_t_val, &tm);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
      now.time_since_epoch()) % 1000;

    std::lock_guard<std::mutex> lock(_logMutex);

    std::printf("[%04d-%02d-%02d %02d:%02d:%02d.%03d] [%s] %s", tm.tm_year + 1900, tm.tm_mon + 1,
                tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, static_cast<int>(ms.count()),
                levelStr, message.c_str());

    if (error != TimerError::None)
    {
      std::printf(" (error: %d)", static_cast<int>(error));
    }

    if (errno_val != 0)
    {
      std::printf(" (errno: %d - %s)", errno_val, errnoMessage(errno_val).c_str());
    }

    std::printf("\n");
    std::fflush(stdout);
  }

private:
  Level _minLevel;
  std::atomic<bool> _enabled;
  std::mutex _logMutex;
};

namespace detail
{
/// \brief Return the supplied logger, or a silent default ConsoleTimerLogger
/// (disabled) when it is null.
///
/// Establishes the never-null logger invariant at every _logger assignment
/// site (both TimerService constructors, TimerService::setLogger, and both
/// TimerServicePool constructors) so that every downstream reader —
/// loggerSnapshot(), handleError()'s direct copy, and TimerServicePool's
/// direct _logger-> use — is null-safe by construction. A free function so all
/// sites, including TimerServicePool, can share it. Pure function of its
/// argument (no shared state).
inline std::shared_ptr<TimerLogger> orDefaultLogger(std::shared_ptr<TimerLogger> logger)
{
  return logger ? std::move(logger) : std::make_shared<ConsoleTimerLogger>();
}
} // namespace detail

/// \brief Linux epoll-based timer service.
class TimerService : public iora::common::ILifecycleManaged
{
public:
  using Clock = std::chrono::steady_clock;
  using TimePoint = Clock::time_point;
  using Duration = Clock::duration;
  /// \brief Type-erased handler that supports move-only types.
  class Handler
  {
  public:
    template <typename F>
    Handler(F &&f) : _impl(std::make_unique<Model<std::decay_t<F>>>(std::forward<F>(f)))
    {
    }

    Handler(const Handler &) = delete;
    Handler &operator=(const Handler &) = delete;

    Handler(Handler &&) = default;
    Handler &operator=(Handler &&) = default;

    void operator()() const
    {
      if (_impl)
        _impl->call();
    }

    explicit operator bool() const { return static_cast<bool>(_impl); }

  private:
    struct Concept
    {
      virtual ~Concept() = default;
      virtual void call() = 0;
    };

    template <typename F> struct Model : Concept
    {
      F _f;
      explicit Model(F f) : _f(std::move(f)) {}
      void call() override { _f(); }
    };

    std::unique_ptr<Concept> _impl;
  };

  /// \brief Enhanced error handler with context.
  using ErrorHandler =
    std::function<void(TimerError error, const std::string &message, int errno_val)>;

  /// \brief Start the service with configuration.
  /// Delegates to the custom-logger ctor with no logger; orDefaultLogger(nullptr)
  /// yields the same silent ConsoleTimerLogger default, keeping the reserve +
  /// initialize()/run-loop-spawn sequence defined in exactly one place.
  explicit TimerService(const TimerServiceConfig &config = {})
      : TimerService(config, nullptr)
  {
  }

  /// \brief Start the service with custom logger.
  ///
  /// A null logger is normalized to a silent default in the member-init list
  /// (via detail::orDefaultLogger), before initialize() spawns the run-loop
  /// thread — this ordering is the happens-before edge that publishes _logger
  /// to that thread, so the substitution must stay in the member-init list.
  TimerService(const TimerServiceConfig &config, std::shared_ptr<TimerLogger> logger)
      : _config(config), _logger(detail::orDefaultLogger(std::move(logger)))
  {
    _heap.reserve(_config.initialHeapCapacity);
    initialize();
  }

  /// \brief Stop the service and join the thread.
  ~TimerService() { stop(); }

  TimerService(const TimerService &) = delete;
  TimerService &operator=(const TimerService &) = delete;

  /// \brief Race-free "am I on the timer service's run-loop thread?" check.
  ///
  /// Reads an atomic thread-id stamped at run-loop entry and cleared at loop exit
  /// (see runLoop()). Safe to call from ANY thread concurrently with start()/stop()
  /// (reading the raw std::thread would be a data race). Mirrors
  /// detail::EngineBase::isOnIoThread(); relaxed ordering suffices — the atomic is
  /// only ever equality-compared to this_thread::get_id() and publishes no
  /// companion data. Used by DnsTransport's teardown-latch exemption (tracker
  /// 2026-09-13-11): a stop() re-entered from a fired timer callback (on this
  /// thread) must not park on the state CV waiting for a join of itself.
  bool isOnTimerThread() const noexcept { return _timerThreadId.isCurrentThread(); }

  /// \brief Schedule handler at absolute time with perfect forwarding.
  template <typename Handler> std::uint64_t scheduleAt(TimePoint tp, Handler &&handler)
  {
    static_assert(std::is_invocable_v<Handler>, "Handler must be callable with no arguments");

    // Check if service is accepting new timers
    if (!_accepting.load(std::memory_order_acquire))
    {
      handleError(TimerError::ServiceStopped, "Timer service is draining and not accepting new timers", 0);
      return 0;
    }

    if (!isValidTimeout(tp))
    {
      handleError(TimerError::InvalidTimeout, "Timeout exceeds maximum allowed", 0);
      return 0;
    }

    TimerError pendingError = TimerError::None;
    std::string pendingMsg;
    std::uint64_t id = 0;
    {
      std::lock_guard<std::mutex> lock(_mutex);

      // Re-check under lock: drain() may have set _accepting=false between
      // the lock-free check above and this point.
      if (!_accepting.load(std::memory_order_relaxed))
      {
        pendingError = TimerError::ServiceStopped;
        pendingMsg = "Timer service is draining and not accepting new timers";
      }
      else if (_records.size() >= _config.limits.maxConcurrentTimers)
      {
        pendingError = TimerError::ResourceExhausted;
        pendingMsg = "Maximum concurrent timers exceeded";
      }
      else
      {
        id = ++_nextId;
        _records.emplace(id, Record{tp, std::forward<Handler>(handler), false});
        _heap.emplace_back(HeapItem{tp, id});
        siftUp(_heap.size() - 1);

        if (_config.enableStatistics)
        {
          _stats.timersScheduled.fetch_add(1, std::memory_order_relaxed);
          _stats.heapOperations.fetch_add(1, std::memory_order_relaxed);
        }
      }
    }

    if (pendingError != TimerError::None)
    {
      handleError(pendingError, pendingMsg, 0);
      return 0;
    }

    poke();

    if (_config.enableDetailedLogging)
    {
      loggerSnapshot()->debug("Timer " + std::to_string(id) + " scheduled");
    }

    return id;
  }

  /// \brief Schedule handler after duration with perfect forwarding.
  template <typename Handler> std::uint64_t scheduleAfter(Duration d, Handler &&handler)
  {
    return scheduleAt(Clock::now() + d, std::forward<Handler>(handler));
  }

  /// \brief Schedule periodic timer that fires repeatedly at the given interval.
  /// \note The callable F must be CopyConstructible. Periodic timers copy the
  /// handler into a std::function<void()> for reuse across fires. Move-only
  /// callables (e.g., lambdas capturing unique_ptr) are not supported and
  /// will produce a compile error.
  template <typename F> std::uint64_t schedulePeriodic(Duration interval, F &&handler)
  {
    // Check if service is accepting new timers
    if (!_accepting.load(std::memory_order_acquire))
    {
      handleError(TimerError::ServiceStopped, "Timer service is draining and not accepting new timers", 0);
      return 0;
    }

    auto deadline = Clock::now() + interval;

    if (!isValidTimeout(deadline))
    {
      handleError(TimerError::InvalidTimeout, "Timeout exceeds maximum allowed", 0);
      return 0;
    }

    TimerError pendingError = TimerError::None;
    std::string pendingMsg;
    std::uint64_t id = 0;
    {
      std::lock_guard<std::mutex> lock(_mutex);

      // Re-check under lock: drain() may have set _accepting=false between
      // the lock-free check above and this point.
      if (!_accepting.load(std::memory_order_relaxed))
      {
        pendingError = TimerError::ServiceStopped;
        pendingMsg = "Timer service is draining and not accepting new timers";
      }
      else if (_periodicTimers.size() >= _config.limits.maxPeriodicTimers)
      {
        pendingError = TimerError::ResourceExhausted;
        pendingMsg = "Maximum periodic timers exceeded";
      }
      else if (_records.size() >= _config.limits.maxConcurrentTimers)
      {
        pendingError = TimerError::ResourceExhausted;
        pendingMsg = "Maximum concurrent timers exceeded";
      }
      else
      {
        // Use a single ID for both _periodicTimers and _records so that
        // cancel(id) cancels both and getInFlightCount() doesn't double-count.
        id = ++_nextId;

        // Copy handler into std::function BEFORE forwarding into Record.
        // std::forward<F> may move from handler, so the copy must happen first.
        std::function<void()> storedFn(handler);
        _periodicTimers.emplace(id, PeriodicTimer{id, interval, deadline, false, std::move(storedFn)});
        _records.emplace(id, Record{deadline, Handler{std::forward<F>(handler)}, false});
        _heap.emplace_back(HeapItem{deadline, id});
        siftUp(_heap.size() - 1);

        if (_config.enableStatistics)
        {
          _stats.periodicTimersActive.fetch_add(1, std::memory_order_relaxed);
          _stats.timersScheduled.fetch_add(1, std::memory_order_relaxed);
          _stats.heapOperations.fetch_add(1, std::memory_order_relaxed);
        }
      }
    }

    if (pendingError != TimerError::None)
    {
      handleError(pendingError, pendingMsg, 0);
      return 0;
    }

    poke();
    return id;
  }

  /// \brief Cancel a scheduled timer; returns true if existed.
  bool cancel(std::uint64_t id)
  {
    bool found = false;
    bool needsPoke = false;
    {
      std::lock_guard<std::mutex> lock(_mutex);

      // Cancel in _records (one-shot or periodic's underlying record)
      auto it = _records.find(id);
      if (it != _records.end() && !it->second.canceled)
      {
        it->second.canceled = true;
        needsPoke = true;

        if (_config.enableStatistics)
        {
          _stats.timersCanceled.fetch_add(1, std::memory_order_relaxed);
        }

        found = true;
      }

      // Also cancel in _periodicTimers (same ID is used for both stores)
      auto periodicIt = _periodicTimers.find(id);
      if (periodicIt != _periodicTimers.end())
      {
        if (!periodicIt->second.canceled)
        {
          periodicIt->second.canceled = true;

          if (_config.enableStatistics)
          {
            _stats.periodicTimersActive.fetch_sub(1, std::memory_order_relaxed);
            if (!found)
            {
              // Record was already fired and erased — count this cancellation
              _stats.timersCanceled.fetch_add(1, std::memory_order_relaxed);
            }
          }
        }

        // Erase the entry to prevent unbounded accumulation
        _periodicTimers.erase(periodicIt);

        found = true;
      }
    }

    if (needsPoke)
    {
      poke();
    }

    if (found && _config.enableDetailedLogging)
    {
      loggerSnapshot()->debug("Timer " + std::to_string(id) + " canceled");
    }

    return found;
  }

  /// \brief Get current statistics.
  const TimerStats &getStats() const { return _stats; }

  /// \brief Reset statistics.
  void resetStats()
  {
    _stats.reset();
    loggerSnapshot()->info("Timer statistics reset");
  }

  /// \brief Get current configuration.
  const TimerServiceConfig &getConfig() const { return _config; }

  /// \brief Set error handler.
  void setErrorHandler(ErrorHandler handler)
  {
    std::lock_guard<std::mutex> lock(_handlerMutex);
    _errorHandler = std::move(handler);
  }

  /// \brief Set logger. A null logger is normalized to a silent default so it
  /// cannot re-break the never-null invariant relied on by the run-loop thread's
  /// loggerSnapshot() reads. The substitute is built before taking the lock to
  /// keep the critical section minimal (no allocation under _handlerMutex).
  void setLogger(std::shared_ptr<TimerLogger> logger)
  {
    auto next = detail::orDefaultLogger(std::move(logger));
    std::lock_guard<std::mutex> lock(_handlerMutex);
    _logger = std::move(next);
  }

  // ═══════════════════════════════════════════════════════════════════
  // ILifecycleManaged Interface Implementation
  // ═══════════════════════════════════════════════════════════════════

  /// Start the timer service (Created/Reset → Running)
  /// @return Result indicating success and new state
  iora::common::LifecycleResult start() override
  {
    using iora::common::LifecycleState;
    using iora::common::LifecycleResult;

    auto currentState = _lifecycleState.load(std::memory_order_acquire);

    // If already running, it's a no-op (idempotent)
    if (currentState == LifecycleState::Running)
    {
      return LifecycleResult(true, LifecycleState::Running, "Already running");
    }

    // Can only start from Created or Reset state
    if (currentState != LifecycleState::Created && currentState != LifecycleState::Reset)
    {
      return LifecycleResult(false, currentState,
                             "Can only start from Created or Reset state");
    }

    // If in Created state, already started in constructor
    if (currentState == LifecycleState::Created)
    {
      return LifecycleResult(true, LifecycleState::Running, "Already running");
    }

    // Reset → Running: restart the service
    try
    {
      initialize();
      return LifecycleResult(true, LifecycleState::Running, "Timer service started");
    }
    catch (const std::exception &e)
    {
      if (_thread.joinable())
      {
        throw; // The thread runs, so this is not a failed start.
      }
      return LifecycleResult(false, currentState, std::string("Start failed: ") + e.what());
    }
  }

  /// Begin graceful drain (Running → Draining)
  /// Fires already-expired timers, cancels future timers, waits for in-flight
  /// callbacks to complete. Uniform semantics with TimingWheel::drain().
  /// @param timeoutMs Maximum time to wait for in-flight callbacks.
  ///   0 = wait indefinitely: pending one-shot timers are left to fire
  ///   naturally (finite work), while periodic timers — which re-arm on every
  ///   fire and would otherwise keep drain() blocked forever — are cancelled
  ///   up front. In-flight (executing) callbacks are always awaited.
  /// @return Result with drain statistics
  iora::common::LifecycleResult drain(std::uint32_t timeoutMs = 30000) override
  {
    using iora::common::LifecycleState;
    using iora::common::LifecycleResult;
    using iora::common::DrainStats;

    // Atomically transition Running → Draining and stop accepting new timers.
    // Both under _mutex so the pair (state, accepting) is consistent with
    // the timeout recovery path which also stores both under _mutex.
    {
      std::lock_guard<std::mutex> lock(_mutex);
      auto expected = LifecycleState::Running;
      if (!_lifecycleState.compare_exchange_strong(
            expected, LifecycleState::Draining,
            std::memory_order_acq_rel, std::memory_order_acquire))
      {
        return LifecycleResult(false, expected,
                               "Can only drain from Running state");
      }
      _accepting.store(false, std::memory_order_release);
    }
    auto drainStart = Clock::now();

    loggerSnapshot()->info("Draining timer service");

    // Cancel timers that can't possibly complete within the drain timeout.
    // The run loop is still running and will fire timers naturally, so
    // timers within the timeout window are left to fire. Only far-future
    // timers (deadline beyond drain deadline) are cancelled — their callback
    // targets may be destroyed by the time they would expire. (This applies to
    // the timeoutMs > 0 path; at timeoutMs == 0 there is no deadline, so
    // one-shots always fire and only periodics are cancelled — see below.)
    std::uint32_t inFlightAtStart = 0;
    std::uint32_t cancelledCount = 0;
    {
      std::lock_guard<std::mutex> lock(_mutex);

      // Count under the existing lock to avoid a stale count (F3 fix).
      inFlightAtStart = countActiveRecordsLocked();
      // At timeoutMs > 0 the records-deadline loop cancels one-shots (and
      // periodic records) whose deadline is beyond the drain window; at
      // timeoutMs == 0 ("wait indefinitely") pending one-shots are left to fire
      // naturally, so that loop is skipped. In BOTH modes every active periodic
      // must be cancelled (the unconditional loop after this if): a periodic
      // re-arms itself on every fire (collectDueLocked), so leaving it live
      // would keep a _records entry forever and drainDone (remaining == 0) could
      // never be satisfied, hanging the drain permanently.
      if (timeoutMs > 0)
      {
        auto drainDeadline = Clock::now() + std::chrono::milliseconds(timeoutMs);
        for (auto& [id, rec] : _records)
        {
          if (!rec.canceled && rec.tp > drainDeadline)
          {
            rec.canceled = true;
            ++cancelledCount;
            if (_config.enableStatistics)
            {
              _stats.timersCanceled.fetch_add(1, std::memory_order_relaxed);
            }
          }
        }
      }

      // Cancel every active periodic (both timeout modes). Dual-mark BOTH the
      // descriptor and its live _records entry (mirroring cancel(id) at
      // ~498/~515) so drainDone stops counting the record immediately and
      // collectDueLocked does not re-arm it. Mark only — do NOT erase
      // _periodicTimers here (unlike cancel(id)): erasing during this range-for
      // would invalidate the iterator (UB); collectDueLocked's else-branch
      // reclaims the descriptor and record lazily. A far-future periodic record
      // (timeoutMs > 0, tp > drainDeadline) was already cancelled AND counted by
      // the records loop above, so the `!recIt->second.canceled` guard marks and
      // counts only a still-live record here — no double count, no alreadyCounted
      // flag. (Every active periodic has a live _records entry — both stores
      // mutate together under _mutex — so recIt==end() never occurs.)
      for (auto& [id, pt] : _periodicTimers)
      {
        if (!pt.canceled)
        {
          pt.canceled = true;
          if (_config.enableStatistics)
          {
            _stats.periodicTimersActive.fetch_sub(1, std::memory_order_relaxed);
          }

          auto recIt = _records.find(id);
          if (recIt != _records.end() && !recIt->second.canceled)
          {
            recIt->second.canceled = true;
            ++cancelledCount;
            if (_config.enableStatistics)
            {
              _stats.timersCanceled.fetch_add(1, std::memory_order_relaxed);
            }
          }
        }
      }
    }
    // Wake the run loop so it re-evaluates with the cancellations
    poke();

    loggerSnapshot()->info("In-flight timers at drain start: " + std::to_string(inFlightAtStart));

    if (cancelledCount > 0)
    {
      loggerSnapshot()->info("Cancelled " + std::to_string(cancelledCount) + " future timers during drain");
    }

    // Wait for all in-flight timers and executing callbacks to complete.
    // Uses _drainCV instead of polling to avoid lock contention with run loop.
    std::uint32_t remaining = 0;
    bool timedOut = false;
    bool shutdownTruncated = false;

    auto drainDone = [this, &remaining]()
    {
      remaining = countActiveRecordsLocked();
      // Run-loop-liveness escape: if the run loop has EXITED (a concurrent
      // stop()/~TimerService(), or a system-error exit) while we wait, pending
      // timers can no longer fire, so `remaining` would never reach 0 and this
      // predicate would block forever — the run loop's exit notify (see runLoop)
      // is our only remaining wakeup. Stop waiting once nothing is still
      // executing. Keyed on _runLoopExited, NOT !_running: an error-exit
      // terminates the loop with _running still true, and that must escape too.
      // Requirement (b) is preserved: an in-flight callback finishing decrements
      // _executingCallbacks and re-notifies, so we still await executing work.
      if (_runLoopExited.load(std::memory_order_acquire))
      {
        return _executingCallbacks.load(std::memory_order_acquire) == 0;
      }
      return remaining == 0 && _executingCallbacks.load(std::memory_order_acquire) == 0;
    };

    {
      std::unique_lock<std::mutex> lock(_mutex);
      if (timeoutMs == 0)
      {
        _drainCV.wait(lock, drainDone);
      }
      else
      {
        // Adjust budget for time already spent in cancellation sweep
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - drainStart);
        auto budget = std::chrono::milliseconds(timeoutMs) - elapsed;
        if (budget <= std::chrono::milliseconds::zero())
        {
          timedOut = !drainDone();
        }
        else
        {
          timedOut = !_drainCV.wait_for(lock, budget, drainDone);
        }
      }
      // A wait released by the run-loop-liveness escape (see drainDone) leaves
      // `remaining` > 0 — the pending timers can no longer fire. That is not a
      // successful drain; report it as truncated. (A genuine timeoutMs>0 budget
      // timeout already set timedOut and is not a shutdown, so it is not
      // reclassified here.)
      if (!timedOut && remaining != 0)
      {
        timedOut = true;
        shutdownTruncated = true;
      }
    }

    std::uint32_t accounted = remaining + cancelledCount;
    std::uint32_t completed = (inFlightAtStart >= accounted) ? (inFlightAtStart - accounted) : 0;

    DrainStats stats(inFlightAtStart, remaining, cancelledCount, completed);

    std::string message;
    if (timedOut)
    {
      // Restore to Running so drain can be retried — but ONLY on a genuine
      // budget timeout with the run loop still alive. If the run loop has
      // exited (shutdown/error → shutdownTruncated), do NOT restore: the
      // service is terminating, and re-enabling _accepting would race stop()'s
      // Stopped store and leave a Stopped service accepting timers onto a dead
      // run loop. Use CAS (Draining→Running) so a concurrent stop() that
      // already moved past Draining is not overwritten.
      if (!_runLoopExited.load(std::memory_order_acquire))
      {
        std::lock_guard<std::mutex> lock(_mutex);
        auto drainExpected = LifecycleState::Draining;
        if (_lifecycleState.compare_exchange_strong(
              drainExpected, LifecycleState::Running,
              std::memory_order_acq_rel, std::memory_order_acquire))
        {
          _accepting.store(true, std::memory_order_release);
        }
        // If CAS failed, stop() already moved past Draining — don't restore
      }
      message = shutdownTruncated
                  ? "Drain truncated by run-loop shutdown with " + std::to_string(remaining) +
                      " timers remaining"
                  : "Drain timed out with " + std::to_string(remaining) + " timers remaining";
    }
    else
    {
      message = "Drain completed successfully";
    }

    loggerSnapshot()->info(message);

    auto resultState = _lifecycleState.load(std::memory_order_acquire);
    return LifecycleResult(!timedOut, resultState, message, stats);
  }

  /// Stop the timer service (Running/Draining → Stopped)
  /// @return Result indicating success and new state
  iora::common::LifecycleResult stop() override
  {
    using iora::common::LifecycleState;
    using iora::common::LifecycleResult;

    auto currentState = _lifecycleState.load(std::memory_order_acquire);

    // Can't stop from Stopped or Reset state
    if (currentState == LifecycleState::Stopped || currentState == LifecycleState::Reset)
    {
      return LifecycleResult(false, currentState,
                             "Cannot stop from Stopped or Reset state");
    }

    // If in Running state, drain first
    if (currentState == LifecycleState::Running)
    {
      auto drainResult = drain(5000); // 5 second drain timeout
      if (!drainResult.success)
      {
        loggerSnapshot()->warning("Drain failed during stop, forcing shutdown");
      }
    }

    // Now transition to Stopped
    bool expected = true;
    if (_running.compare_exchange_strong(expected, false, std::memory_order_acq_rel))
    {
      loggerSnapshot()->info("Stopping timer service");
      poke();

      if (_thread.joinable())
      {
        _thread.join();
      }

      cleanup();
      finalizeStoppedLocked();
      loggerSnapshot()->info("Timer service stopped");

      return LifecycleResult(true, LifecycleState::Stopped, "Timer service stopped");
    }

    // Already stopped
    finalizeStoppedLocked();
    return LifecycleResult(true, LifecycleState::Stopped, "Already stopped");
  }

  /// Reset to clean state (Stopped → Reset)
  /// @return Result indicating success and new state
  iora::common::LifecycleResult reset() override
  {
    using iora::common::LifecycleState;
    using iora::common::LifecycleResult;

    auto currentState = _lifecycleState.load(std::memory_order_acquire);

    // Can only reset from Stopped state
    if (currentState != LifecycleState::Stopped)
    {
      return LifecycleResult(false, currentState,
                             "Can only reset from Stopped state");
    }

    // Clear all state
    {
      std::lock_guard<std::mutex> lock(_mutex);
      _records.clear();
      _periodicTimers.clear();
      _heap.clear();
      _nextId = 0;
    }

    // Reset statistics
    _stats.reset();

    _lifecycleState.store(LifecycleState::Reset, std::memory_order_release);
    loggerSnapshot()->info("Timer service reset to clean state");

    return LifecycleResult(true, LifecycleState::Reset, "Timer service reset");
  }

  /// Get current lifecycle state
  /// @return Current lifecycle state
  iora::common::LifecycleState getState() const override
  {
    return _lifecycleState.load(std::memory_order_acquire);
  }

  /// Get in-flight timer count (scheduled + periodic timers)
  /// @return Number of in-flight timers
  std::uint32_t getInFlightCount() const override
  {
    std::lock_guard<std::mutex> lock(_mutex);
    return countActiveRecordsLocked();
  }

private:
  /// Count non-cancelled entries in _records. With unified IDs every active
  /// periodic timer has a corresponding _records entry, so this alone is the
  /// in-flight (scheduled) count. Caller MUST hold _mutex.
  std::uint32_t countActiveRecordsLocked() const
  {
    std::uint32_t n = 0;
    for (const auto &pair : _records)
    {
      if (!pair.second.canceled)
      {
        ++n;
      }
    }
    return n;
  }

  /// Establish the terminal invariant `Stopped ⟹ !_accepting`. drain()'s
  /// timeout-restore path can legitimately re-open _accepting (Draining →
  /// Running retry); if that drain was our own internal drain(5000) timing out
  /// (a handler slower than the budget), or a concurrent drain(N) whose restore
  /// raced this stop(), the service would otherwise finalize Stopped with
  /// _accepting == true and silently accept later timers onto a dead run loop
  /// loop. Force _accepting false in the SAME _mutex critical section as the
  /// terminal state store, so a racing restore is either overwritten
  /// (restore-first) or its Draining→Running CAS fails (Stopped-first). Acquires
  /// _mutex (unlike the *Locked helpers that require it held).
  void finalizeStoppedLocked()
  {
    std::lock_guard<std::mutex> lock(_mutex);
    _accepting.store(false, std::memory_order_release);
    _lifecycleState.store(iora::common::LifecycleState::Stopped, std::memory_order_release);
  }

  struct Record
  {
    TimePoint tp;
    Handler handler;
    bool canceled{false};
  };

  struct HeapItem
  {
    TimePoint tp;
    std::uint64_t id;
  };

  struct PeriodicTimer
  {
    std::uint64_t id;
    Duration interval;
    TimePoint nextExecution;
    bool canceled{false};
    std::function<void()> handler; ///< Copyable handler for rescheduling
  };

  static bool less(const HeapItem &a, const HeapItem &b)
  {
    return a.tp < b.tp || (a.tp == b.tp && a.id < b.id);
  }

  void initialize()
  {
    try
    {
      _epollFd = ::epoll_create1(EPOLL_CLOEXEC);
      if (_epollFd < 0)
      {
        throw TimerException(TimerError::SystemError, "epoll_create1 failed", errno);
      }

      _timerFd = ::timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
      if (_timerFd < 0)
      {
        throw TimerException(TimerError::SystemError, "timerfd_create failed", errno);
      }

      _eventFd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
      if (_eventFd < 0)
      {
        throw TimerException(TimerError::SystemError, "eventfd create failed", errno);
      }

      addEpollFd(_timerFd, EPOLLIN);
      addEpollFd(_eventFd, EPOLLIN);

      _runLoopExited.store(false, std::memory_order_release);
      _running.store(true, std::memory_order_release);
      _thread = std::thread(
        [this]()
        {
          // A throw escaping the thread function would std::terminate the
          // process. runLoop()'s ExitGuard has already published _runLoopExited
          // + notified drain() during unwind, so contain the exception here and
          // exit the thread gracefully (the service is left non-running; a
          // parked drain() returns via its shutdown escape).
          try
          {
            this->runLoop();
          }
          catch (const std::exception &e)
          {
            loggerSnapshot()->critical(std::string("Timer run loop terminated by exception: ") +
                                       e.what());
          }
          catch (...)
          {
            loggerSnapshot()->critical("Timer run loop terminated by unknown exception");
          }
        });
    }
    // The try block ends here: the running thread uses the descriptors, so no catch may
    // close them after this point.
    catch (const TimerException &e)
    {
      cleanup();
      handleError(e.code(), e.what(), e.getErrno());
      // Always rethrow from initialize() — a partially initialized
      // TimerService is non-functional (zombie state). throwOnSystemError
      // only applies to runtime errors, not construction failures.
      throw;
    }
    catch (const std::exception &e)
    {
      // std::thread throws std::system_error when no thread is free.
      _running.store(false, std::memory_order_release);
      cleanup();
      handleError(TimerError::SystemError, std::string("timer start failed: ") + e.what(), 0);
      throw;
    }

    // Set thread name and priority if configured
    configureThread();

    // Set lifecycle state to Running
    _accepting.store(true, std::memory_order_release);
    _lifecycleState.store(iora::common::LifecycleState::Running, std::memory_order_release);

    loggerSnapshot()->info("Timer service started successfully");
  }

  void configureThread()
  {
#ifdef __linux__
    if (_config.setThreadPriority)
    {
      struct sched_param param;
      param.sched_priority = _config.threadPriority;
      if (pthread_setschedparam(_thread.native_handle(), SCHED_FIFO, &param) != 0)
      {
        loggerSnapshot()->warning("Failed to set thread priority");
      }
    }

    if (!_config.threadName.empty())
    {
      pthread_setname_np(_thread.native_handle(), _config.threadName.c_str());
    }
#endif
  }

  void cleanup()
  {
    if (_eventFd >= 0)
    {
      ::close(_eventFd);
      _eventFd = -1;
    }
    if (_timerFd >= 0)
    {
      ::close(_timerFd);
      _timerFd = -1;
    }
    if (_epollFd >= 0)
    {
      ::close(_epollFd);
      _epollFd = -1;
    }
  }

  bool isValidTimeout(TimePoint tp) const
  {
    auto now = Clock::now();
    auto duration = tp - now;
    return duration <= _config.limits.maxTimeout;
  }

  std::shared_ptr<TimerLogger> loggerSnapshot() const
  {
    std::lock_guard<std::mutex> lock(_handlerMutex);
    return _logger;
  }

  void handleError(TimerError error, const std::string &message, int errno_val)
  {
    if (_config.enableStatistics && error == TimerError::SystemError)
    {
      _stats.systemErrors.fetch_add(1, std::memory_order_relaxed);
    }

    // Copy _logger and _errorHandler under _handlerMutex, then invoke outside.
    // Safe to call from both locked (_mutex held) and unlocked contexts because
    // _handlerMutex is always the inner lock (never held while acquiring _mutex).
    std::shared_ptr<TimerLogger> logger;
    ErrorHandler handler;
    {
      std::lock_guard<std::mutex> lock(_handlerMutex);
      logger = _logger;
      handler = _errorHandler;
    }

    logger->error(message, error, errno_val);

    if (handler)
    {
      try
      {
        handler(error, message, errno_val);
      }
      catch (...)
      {
        logger->critical("Error handler threw exception");
      }
    }
  }

  void siftUp(std::size_t idx)
  {
    while (idx > 0)
    {
      std::size_t parent = (idx - 1) / 2;
      if (!less(_heap[idx], _heap[parent]))
      {
        break;
      }
      std::swap(_heap[idx], _heap[parent]);
      idx = parent;
    }
  }

  void siftDown(std::size_t idx)
  {
    for (;;)
    {
      std::size_t left = idx * 2 + 1;
      std::size_t right = left + 1;
      std::size_t smallest = idx;
      if (left < _heap.size() && less(_heap[left], _heap[smallest]))
      {
        smallest = left;
      }
      if (right < _heap.size() && less(_heap[right], _heap[smallest]))
      {
        smallest = right;
      }
      if (smallest == idx)
      {
        break;
      }
      std::swap(_heap[idx], _heap[smallest]);
      idx = smallest;
    }
  }

  std::optional<HeapItem> heapTop() const
  {
    if (_heap.empty())
    {
      return std::nullopt;
    }
    return _heap.front();
  }

  void heapPop()
  {
    if (_heap.empty())
    {
      return;
    }
    std::swap(_heap.front(), _heap.back());
    _heap.pop_back();
    if (!_heap.empty())
    {
      siftDown(0);
    }

    if (_config.enableStatistics)
    {
      _stats.heapOperations.fetch_add(1, std::memory_order_relaxed);
    }
  }

  /// Programs timerfd. Returns 0 on success, or the errno value on failure.
  /// Caller must handle errors outside _mutex.
  int programTimerfd(std::optional<TimePoint> nextDue)
  {
    itimerspec its{};
    if (nextDue.has_value())
    {
      TimePoint now = Clock::now();
      auto delta = (nextDue.value() > now) ? (nextDue.value() - now) : Duration::zero();
      auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(delta).count();

      its.it_value.tv_sec = static_cast<time_t>(ns / 1000000000LL);
      its.it_value.tv_nsec = static_cast<long>(ns % 1000000000LL);

      if (its.it_value.tv_sec == 0 && its.it_value.tv_nsec == 0)
      {
        its.it_value.tv_nsec = 1;
      }
    }

    if (::timerfd_settime(_timerFd, 0, &its, nullptr) != 0)
    {
      return errno;
    }
    return 0;
  }

  void poke()
  {
    int fd = _eventFd.load(std::memory_order_acquire);
    if (fd < 0)
    {
      return; // fd closed (cleanup already ran)
    }
    std::uint64_t one = 1;
    ssize_t n = ::write(fd, &one, sizeof(one));
    if (n < 0 && errno != EAGAIN)
    {
      handleError(TimerError::SystemError, "eventfd write failed", errno);
    }
  }

  void drainEventfd()
  {
    int fd = _eventFd.load(std::memory_order_acquire);
    if (fd < 0)
    {
      return;
    }
    std::uint64_t val = 0;
    while (true)
    {
      ssize_t n = ::read(fd, &val, sizeof(val));
      if (n < 0)
      {
        // EAGAIN (counter drained) or any other error: stop reading.
        break;
      }
      if (n < static_cast<ssize_t>(sizeof(val)))
      {
        break;
      }
    }

    if (_config.enableStatistics)
    {
      _stats.eventfdWakeups.fetch_add(1, std::memory_order_relaxed);
    }
  }

  void drainTimerfd()
  {
    if (_timerFd < 0)
    {
      return;
    }
    std::uint64_t expirations = 0;
    (void)::read(_timerFd, &expirations, sizeof(expirations));

    if (_config.enableStatistics)
    {
      _stats.timerfdTriggers.fetch_add(1, std::memory_order_relaxed);
    }
  }

  void addEpollFd(int fd, std::uint32_t events)
  {
    epoll_event ev{};
    ev.events = events;
    ev.data.fd = fd;
    if (::epoll_ctl(_epollFd, EPOLL_CTL_ADD, fd, &ev) != 0)
    {
      throw TimerException(TimerError::SystemError, "epoll_ctl(ADD) failed", errno);
    }
  }

  void collectDueLocked(TimePoint now, std::vector<Handler> &out)
  {
    while (!_heap.empty())
    {
      const HeapItem &top = _heap.front();
      if (top.tp > now)
      {
        break;
      }

      auto it = _records.find(top.id);
      heapPop();

      if (it == _records.end())
      {
        continue;
      }

      auto firedId = it->first;
      Record rec = std::move(it->second);
      _records.erase(it);

      if (!rec.canceled)
      {
        out.push_back(std::move(rec.handler));

        if (_config.enableStatistics)
        {
          _stats.timersExpired.fetch_add(1, std::memory_order_relaxed);
        }
      }

      // Handle periodic timer rescheduling (replaces old erase-always block)
      auto periodicIt = _periodicTimers.find(firedId);
      if (periodicIt != _periodicTimers.end())
      {
        if (!periodicIt->second.canceled && !rec.canceled)
        {
          // Still active — reschedule for next interval
          auto &pt = periodicIt->second;
          pt.nextExecution += pt.interval;
          _records.emplace(firedId, Record{pt.nextExecution, Handler{pt.handler}, false});
          _heap.emplace_back(HeapItem{pt.nextExecution, firedId});
          siftUp(_heap.size() - 1);

          if (_config.enableStatistics)
          {
            _stats.timersScheduled.fetch_add(1, std::memory_order_relaxed);
            _stats.heapOperations.fetch_add(1, std::memory_order_relaxed);
          }
        }
        else
        {
          // Canceled by drain() (marks canceled=true) — clean up.
          // Do NOT decrement periodicTimersActive: drain() already did when
          // it marked pt.canceled = true.
          _periodicTimers.erase(periodicIt);
        }
      }
      // If periodicIt == end(): entry was erased by cancel() — no reschedule needed
    }
  }

  void safeRun(const Handler &h)
  {
    // Always decrement _executingCallbacks (pre-incremented by runLoop).
    // Use RAII guard so the decrement happens even on early return or exception.
    struct CountGuard
    {
      std::atomic<std::uint32_t>& counter;
      std::mutex& mx;
      std::condition_variable& cv;
      ~CountGuard()
      {
        if (counter.fetch_sub(1, std::memory_order_acq_rel) == 1)
        {
          // Lock/unlock _mutex to ensure the state change is visible to
          // drain()'s predicate before signaling the CV. Without this,
          // the notify can be lost if drain() hasn't entered wait yet.
          { std::lock_guard<std::mutex> g(mx); }
          cv.notify_all();
        }
      }
    } guard{_executingCallbacks, _mutex, _drainCV};

    if (!static_cast<bool>(h))
      return;

    auto start = std::chrono::steady_clock::now();

    try
    {
      h();

      if (_config.enableStatistics)
      {
        _stats.timersExecuted.fetch_add(1, std::memory_order_relaxed);

        auto end = std::chrono::steady_clock::now();
        auto duration = static_cast<std::uint64_t>(
          std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count());

        _stats.totalHandlerExecutionTimeNs.fetch_add(duration, std::memory_order_relaxed);

        // Update max execution time
        auto currentMax = _stats.maxHandlerExecutionTimeNs.load(std::memory_order_relaxed);
        while (duration > currentMax && !_stats.maxHandlerExecutionTimeNs.compare_exchange_weak(
                                          currentMax, duration, std::memory_order_relaxed))
        {
        }

        // Update average — approximate under concurrent execution since
        // totalExecuted and totalTime are loaded independently (lock-free).
        auto totalExecuted = _stats.timersExecuted.load(std::memory_order_relaxed);
        auto totalTime = _stats.totalHandlerExecutionTimeNs.load(std::memory_order_relaxed);
        if (totalExecuted > 0)
        {
          _stats.avgHandlerExecutionTimeNs.store(totalTime / totalExecuted,
                                                 std::memory_order_relaxed);
        }
      }
    }
    catch (...)
    {
      if (_config.enableStatistics)
      {
        _stats.exceptionsSwallowed.fetch_add(1, std::memory_order_relaxed);
      }
      handleError(TimerError::HandlerException, "Timer handler threw exception", 0);
    }
  }

  void runLoop()
  {
    // Publish run-loop-exited liveness on EVERY exit from this function — a
    // normal break OR an exception unwind — so a drain() parked on _drainCV is
    // always released (its _runLoopExited escape fires) and a stray throw
    // cannot leave waiters hung. Set under _mutex (barrier before notify, so a
    // parked drain cannot miss it), then notify. This is the single point that
    // covers all exit paths; the caller lambda additionally catches to avoid
    // std::terminate. Declared FIRST — before the opening log below — so even a
    // throw from that log is covered (the dtor takes only _mutex + notify_all,
    // both non-throwing).
    struct ExitGuard
    {
      TimerService *self;
      ~ExitGuard()
      {
        // Clear the run-loop-thread stamp FIRST (before publishing _runLoopExited),
        // so isOnTimerThread() reports false as soon as the loop is exiting and never
        // yields a recycled-thread-id false positive after the thread ends.
        self->_timerThreadId.clear();
        {
          std::lock_guard<std::mutex> lock(self->_mutex);
          self->_runLoopExited.store(true, std::memory_order_release);
        }
        self->_drainCV.notify_all();
      }
    } exitGuard{this};

    // Stamp this thread as the run-loop thread FIRST, so isOnTimerThread() is valid for
    // the whole loop lifetime (before any callback can re-enter a caller that queries it).
    _timerThreadId.stamp();

    loggerSnapshot()->info("Timer service loop started");

    std::vector<epoll_event> events(_config.maxEpollEvents);

    for (;;)
    {
      std::optional<TimePoint> nextDue;
      std::vector<Handler> ready;
      bool shouldExit = false;
      int timerfdErr = 0;

      {
        std::lock_guard<std::mutex> lock(_mutex);

        if (!_running.load(std::memory_order_acquire))
        {
          TimePoint now = Clock::now();
          collectDueLocked(now, ready);
          timerfdErr = programTimerfd(std::nullopt);
          shouldExit = true;
        }
        else
        {
          if (auto top = heapTop())
          {
            nextDue = top->tp;
          }
          timerfdErr = programTimerfd(nextDue);
        }

        // Pre-announce executing count while lock is held, so drain()
        // cannot observe _records empty + _executingCallbacks == 0
        // between collectDueLocked and the safeRun loop.
        if (!ready.empty())
        {
          _executingCallbacks.fetch_add(
            static_cast<std::uint32_t>(ready.size()), std::memory_order_release);
        }
      }

      // Fire callbacks OUTSIDE the lock — always runs before any break
      // so CountGuard can decrement _executingCallbacks correctly
      for (auto &h : ready)
      {
        safeRun(h);
      }

      // Handle programTimerfd error outside the lock, after callbacks
      if (timerfdErr != 0)
      {
        handleError(TimerError::SystemError, "timerfd_settime failed", timerfdErr);
      }

      if (shouldExit || (timerfdErr != 0 && _config.throwOnSystemError))
      {
        // ExitGuard publishes _runLoopExited + notifies drain() on the way out.
        break;
      }

      ready.clear();

      int timeout =
        _config.epollTimeout.count() >= 0 ? static_cast<int>(_config.epollTimeout.count()) : -1;
      int rc = ::epoll_wait(_epollFd, events.data(), _config.maxEpollEvents, timeout);

      if (_config.enableStatistics)
      {
        _stats.epollWaits.fetch_add(1, std::memory_order_relaxed);
      }

      if (rc < 0)
      {
        if (errno == EINTR)
        {
          continue;
        }
        handleError(TimerError::SystemError, "epoll_wait failed", errno);
        if (_config.throwOnSystemError)
        {
          break;
        }
        continue;
      }

      bool timerTriggered = false;
      bool woke = false;
      int timerFdSnap = _timerFd;
      int eventFdSnap = _eventFd.load(std::memory_order_acquire);

      for (int i = 0; i < rc; ++i)
      {
        int fd = events[i].data.fd;
        std::uint32_t ev = events[i].events;

        if ((ev & (EPOLLERR | EPOLLHUP)) != 0)
        {
          loggerSnapshot()->warning("epoll error on fd " + std::to_string(fd));
        }

        if (fd == timerFdSnap && (ev & EPOLLIN))
        {
          timerTriggered = true;
        }
        else if (fd == eventFdSnap && (ev & EPOLLIN))
        {
          woke = true;
        }
      }

      if (woke)
      {
        drainEventfd();
      }
      if (timerTriggered)
      {
        drainTimerfd();
      }

      {
        std::lock_guard<std::mutex> lock(_mutex);
        TimePoint now = Clock::now();
        collectDueLocked(now, ready);

        if (!ready.empty())
        {
          _executingCallbacks.fetch_add(
            static_cast<std::uint32_t>(ready.size()), std::memory_order_release);
        }
        else if (!_accepting.load(std::memory_order_relaxed))
        {
          // Draining and nothing collected — notify drain CV in case
          // all timers have been canceled or already fired
          _drainCV.notify_all();
        }
      }

      for (auto &h : ready)
      {
        safeRun(h);
      }
    }

    // ExitGuard (declared at the top) publishes _runLoopExited + notifies
    // drain() as this function returns — covering the normal break here and any
    // exception unwind uniformly.
    loggerSnapshot()->info("Timer service loop finished");
  }

private:
  // Configuration and logging
  TimerServiceConfig _config;
  std::shared_ptr<TimerLogger> _logger;   // guarded by _handlerMutex
  ErrorHandler _errorHandler;             // guarded by _handlerMutex
  // Lock ordering: _mutex (outer) then _handlerMutex (inner); never held
  // together in practice (loggerSnapshot/handleError take _handlerMutex alone,
  // never inside a _mutex-guarded block). Never acquire _mutex while holding
  // _handlerMutex.
  mutable std::mutex _handlerMutex;       // protects _logger and _errorHandler

  // Statistics
  mutable TimerStats _stats;

  // Timer bookkeeping — see the lock-ordering note at _handlerMutex above.
  mutable std::mutex _mutex;
  std::unordered_map<std::uint64_t, Record> _records;
  std::unordered_map<std::uint64_t, PeriodicTimer> _periodicTimers;
  std::vector<HeapItem> _heap;
  std::uint64_t _nextId{0};

  // Threading and fds
  std::atomic<bool> _running{false};
  // Set true (with a _drainCV notify) at EVERY run-loop exit — the authoritative
  // run-loop-liveness signal drainDone escapes on. Distinct from _running:
  // _running is the STOP request, while _runLoopExited is the run loop having
  // actually terminated (which also happens on a system-error exit with
  // _running still true). Reset to false when the run-loop thread is (re)started.
  std::atomic<bool> _runLoopExited{false};
  std::thread _thread;
  // Published run-loop-thread identity for isOnTimerThread() (tracker 2026-09-13-11).
  // iora::core::AtomicThreadId is the shared home of this stamp/clear/compare idiom
  // (also used by EngineBase::_ioThreadId and DnsTransport's cleanup-thread id).
  // Default (== no run-loop thread) until stamped at runLoop() entry; cleared at exit.
  AtomicThreadId _timerThreadId;
  int _epollFd{-1};              // only accessed from init/runLoop/cleanup (single thread)
  int _timerFd{-1};              // only accessed from init/runLoop/cleanup (single thread)
  std::atomic<int> _eventFd{-1}; // accessed cross-thread by poke()

  // Lifecycle management
  std::atomic<iora::common::LifecycleState> _lifecycleState{iora::common::LifecycleState::Created};
  std::atomic<bool> _accepting{false};
  std::atomic<std::uint32_t> _executingCallbacks{0}; // Callbacks in safeRun(), not in _records
  std::condition_variable _drainCV;                   // notified when drain may complete
};

/// \brief Enhanced ASIO-like timer bound to TimerService.
class SteadyTimer
{
public:
  using Clock = TimerService::Clock;
  using TimePoint = TimerService::TimePoint;
  using Duration = TimerService::Duration;
  using Handler = TimerService::Handler;

  explicit SteadyTimer(TimerService &svc) : _svc(svc) {}

  ~SteadyTimer()
  {
    cancel();
    _shared.reset();
  }

  void expiresAt(TimePoint tp) { _expiry = tp; }

  void expiresAfter(Duration d) { _expiry = Clock::now() + d; }

  /// \brief Arm the timer with perfect forwarding.
  template <typename Handler> void asyncWait(Handler &&handler)
  {
    cancel();
    _shared = std::make_shared<Shared>();
    TimePoint tp = _expiry.value_or(Clock::now());
    std::weak_ptr<Shared> w = _shared;

    _token = _svc.scheduleAt(tp,
                             [w, h = std::forward<Handler>(handler)]() mutable
                             {
                               if (auto s = w.lock())
                               {
                                 if (!s->canceled.load(std::memory_order_acquire))
                                 {
                                   try
                                   {
                                     h();
                                   }
                                   catch (...)
                                   {
                                     // Exception handling is done in the service
                                   }
                                 }
                               }
                             });
  }

  bool cancel()
  {
    if (_shared)
    {
      _shared->canceled.store(true, std::memory_order_release);
    }
    if (_token)
    {
      bool ok = _svc.cancel(*_token);
      _token.reset();
      return ok;
    }
    return false;
  }

  /// \brief Get the underlying service.
  TimerService &getService() { return _svc; }
  const TimerService &getService() const { return _svc; }

private:
  struct Shared
  {
    std::atomic<bool> canceled{false};
  };

  TimerService &_svc;
  std::optional<TimePoint> _expiry;
  std::optional<std::uint64_t> _token;
  std::shared_ptr<Shared> _shared;
};

/// \brief Timer service pool for high-load scenarios.
class TimerServicePool
{
public:
  /// \brief Create pool with specified number of services.
  explicit TimerServicePool(std::size_t numServices = std::thread::hardware_concurrency(),
                            const TimerServiceConfig &config = {})
      : _config(config), _logger(std::make_shared<ConsoleTimerLogger>())
  {
    if (numServices == 0)
    {
      numServices = 1;
    }

    _services.reserve(numServices);
    for (std::size_t i = 0; i < numServices; ++i)
    {
      auto serviceConfig = _config;
      serviceConfig.threadName = _config.threadName + "_" + std::to_string(i);
      _services.emplace_back(std::make_unique<TimerService>(serviceConfig));
    }

    _logger->info("Timer service pool created with " + std::to_string(numServices) + " services");
  }

  /// \brief Create pool with custom logger.
  ///
  /// A null logger is normalized to a silent default in the member-init list
  /// (via detail::orDefaultLogger), before the child-construction loop below
  /// passes _logger into each child TimerService — a null there would crash
  /// every child in its own initialize().
  TimerServicePool(std::size_t numServices, const TimerServiceConfig &config,
                   std::shared_ptr<TimerLogger> logger)
      : _config(config), _logger(detail::orDefaultLogger(std::move(logger)))
  {
    if (numServices == 0)
    {
      numServices = 1;
    }

    _services.reserve(numServices);
    for (std::size_t i = 0; i < numServices; ++i)
    {
      auto serviceConfig = _config;
      serviceConfig.threadName = _config.threadName + "_" + std::to_string(i);
      _services.emplace_back(std::make_unique<TimerService>(serviceConfig, _logger));
    }

    _logger->info("Timer service pool created with " + std::to_string(numServices) + " services");
  }

  ~TimerServicePool() { stop(); }

  /// \brief Get next service using round-robin selection.
  TimerService &getService()
  {
    std::size_t index = _nextIndex.fetch_add(1, std::memory_order_relaxed) % _services.size();
    return *_services[index];
  }

  /// \brief Get service with least load (based on active timers).
  TimerService &getLeastLoadedService()
  {
    if (_services.empty())
    {
      throw TimerException(TimerError::ConfigurationError, "No services available in pool", 0);
    }

    auto *bestService = _services[0].get();
    std::uint64_t minLoad = bestService->getStats().timersScheduled.load() -
                            bestService->getStats().timersExecuted.load();

    for (std::size_t i = 1; i < _services.size(); ++i)
    {
      auto *service = _services[i].get();
      std::uint64_t load =
        service->getStats().timersScheduled.load() - service->getStats().timersExecuted.load();
      if (load < minLoad)
      {
        minLoad = load;
        bestService = service;
      }
    }

    return *bestService;
  }

  /// \brief Get number of services in pool.
  std::size_t size() const { return _services.size(); }

  /// \brief Stop all services.
  void stop()
  {
    _logger->info("Stopping timer service pool");
    for (auto &service : _services)
    {
      service->stop();
    }
    _logger->info("Timer service pool stopped");
  }

  /// \brief Get aggregated statistics from all services.
  void getAggregatedStats(TimerStats &aggregated) const
  {
    aggregated.reset();

    for (const auto &service : _services)
    {
      const auto &stats = service->getStats();
      aggregated.timersScheduled.store(aggregated.timersScheduled.load() +
                                         stats.timersScheduled.load(),
                                       std::memory_order_relaxed);
      aggregated.timersCanceled.store(
        aggregated.timersCanceled.load() + stats.timersCanceled.load(), std::memory_order_relaxed);
      aggregated.timersExecuted.store(
        aggregated.timersExecuted.load() + stats.timersExecuted.load(), std::memory_order_relaxed);
      aggregated.timersExpired.store(aggregated.timersExpired.load() + stats.timersExpired.load(),
                                     std::memory_order_relaxed);
      aggregated.periodicTimersActive.store(aggregated.periodicTimersActive.load() +
                                              stats.periodicTimersActive.load(),
                                            std::memory_order_relaxed);
      aggregated.exceptionsSwallowed.store(aggregated.exceptionsSwallowed.load() +
                                             stats.exceptionsSwallowed.load(),
                                           std::memory_order_relaxed);
      aggregated.systemErrors.store(aggregated.systemErrors.load() + stats.systemErrors.load(),
                                    std::memory_order_relaxed);
      aggregated.heapOperations.store(
        aggregated.heapOperations.load() + stats.heapOperations.load(), std::memory_order_relaxed);
      aggregated.epollWaits.store(aggregated.epollWaits.load() + stats.epollWaits.load(),
                                  std::memory_order_relaxed);
      aggregated.eventfdWakeups.store(
        aggregated.eventfdWakeups.load() + stats.eventfdWakeups.load(), std::memory_order_relaxed);
      aggregated.timerfdTriggers.store(aggregated.timerfdTriggers.load() +
                                         stats.timerfdTriggers.load(),
                                       std::memory_order_relaxed);
    }
  }

  /// \brief Reset statistics for all services.
  void resetStats()
  {
    for (auto &service : _services)
    {
      service->resetStats();
    }
  }

private:
  TimerServiceConfig _config;
  // Write-once in the constructor, immutable thereafter (the pool exposes no
  // logger setter). const makes the compiler enforce that invariant, so any
  // future setter must consciously add synchronization; normalized non-null by
  // both ctors, so stop() reads it lock-free and safely.
  const std::shared_ptr<TimerLogger> _logger;
  std::vector<std::unique_ptr<TimerService>> _services;
  std::atomic<std::size_t> _nextIndex{0};
};

/// \brief Convenience builder for timer configuration.
class TimerConfigBuilder
{
public:
  TimerConfigBuilder &maxEpollEvents(int events)
  {
    _config.maxEpollEvents = events;
    return *this;
  }
  TimerConfigBuilder &throwOnSystemError(bool enable)
  {
    _config.throwOnSystemError = enable;
    return *this;
  }
  TimerConfigBuilder &epollTimeout(std::chrono::milliseconds timeout)
  {
    _config.epollTimeout = timeout;
    return *this;
  }
  TimerConfigBuilder &initialHeapCapacity(std::size_t capacity)
  {
    _config.initialHeapCapacity = capacity;
    return *this;
  }
  TimerConfigBuilder &enableStatistics(bool enable)
  {
    _config.enableStatistics = enable;
    return *this;
  }
  TimerConfigBuilder &enableDetailedLogging(bool enable)
  {
    _config.enableDetailedLogging = enable;
    return *this;
  }
  TimerConfigBuilder &maxConcurrentTimers(std::size_t max)
  {
    _config.limits.maxConcurrentTimers = max;
    return *this;
  }
  TimerConfigBuilder &maxTimeout(std::chrono::milliseconds timeout)
  {
    _config.limits.maxTimeout = timeout;
    return *this;
  }
  TimerConfigBuilder &threadPriority(bool enable, int priority = 0)
  {
    _config.setThreadPriority = enable;
    _config.threadPriority = priority;
    return *this;
  }
  TimerConfigBuilder &threadName(const std::string &name)
  {
    _config.threadName = name;
    return *this;
  }

  TimerServiceConfig build() const { return _config; }

private:
  TimerServiceConfig _config;
};

} // namespace core
} // namespace iora