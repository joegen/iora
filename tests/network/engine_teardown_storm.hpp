// Copyright (c) 2025 Joegen Baclor
// SPDX-License-Identifier: MPL-2.0
//
/// \file engine_teardown_storm.hpp
/// \brief The teardown races that TcpEngine and UdpEngine share. In the storms each worker goes on
///   until it has seen the result change, so every iteration has calls before, during and after the
///   teardown. The two moments that are too short for a storm are forced with an AllocationStop.
///
/// Include it in one source file per program only: it replaces the global operator new.
///
/// No Catch2 macro runs on a worker thread: workers record into atomics, and the calling thread
/// asserts after the join.

#pragma once

#include <catch2/catch.hpp>

#include "iora/network/detail/engine_base.hpp"
#include "test_helpers.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <future>
#include <new>
#include <thread>
#include <vector>

namespace engine_storm
{

using iora::test::yieldUntil;

/// \brief Stops a thread at its next allocation, until release() is called (at most 10 s).
///   addListener() allocates for the first time right after it has read that the engine runs, and
///   before it queues its command.
class AllocationStop
{
public:
  /// The calling thread stops at its next allocation.
  void arm() { _next = this; }
  bool stopped() const { return _stopped.load(); }
  void release() { _released.store(true); }

  /// For operator new only.
  static void onAllocation()
  {
    if (_next == nullptr)
    {
      return;
    }
    AllocationStop &self = *_next;
    _next = nullptr;
    self._stopped.store(true);
    yieldUntil([&self] { return self._released.load(); });
  }

private:
  static inline thread_local AllocationStop *_next = nullptr;
  std::atomic<bool> _stopped{false};
  std::atomic<bool> _released{false};
};

/// \brief Join \p t, whose last act makes \p finished ready. If it never does, the program ends
///   here: the thread can not be joined, and the engine can not be destroyed under it.
inline void joinOrExit(std::thread &t, const std::future<void> &finished)
{
  if (finished.wait_for(std::chrono::seconds(20)) != std::future_status::ready)
  {
    std::fprintf(stderr, "FAILED: addListener() did not return after stop()\n");
    std::_Exit(1);
  }
  t.join();
}

/// \brief Run \p teardown while \p workers threads repeat \p accepted. Each worker goes on until a
///   call returns false (at most 10 s), and then makes 50 calls more. Requires for every worker
///   that the first call was accepted, a later one was refused, and all calls after that were
///   refused.
template <class Call, class Teardown>
void teardownDuringStorm(int workers, Call accepted, Teardown teardown)
{
  constexpr int CALLS_AFTER_REFUSAL = 50;

  // Relaxed: an ordering between the threads could hide a race from ThreadSanitizer.
  std::atomic<int> callsDone{0}; // counts the first two calls of each worker
  std::atomic<int> sawBoth{0};
  const auto worker = [&]
  {
    const bool first = accepted();
    callsDone.fetch_add(1, std::memory_order_relaxed);
    // No storm before every worker has made its first call: the storm itself can end what that
    // call needs (a full write queue closes the session).
    yieldUntil([&] { return callsDone.load(std::memory_order_relaxed) >= workers; });
    bool refused = !accepted();
    callsDone.fetch_add(1, std::memory_order_relaxed);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (!refused && std::chrono::steady_clock::now() < deadline)
    {
      refused = !accepted();
    }
    bool staysRefused = refused;
    for (int i = 0; i < CALLS_AFTER_REFUSAL; ++i)
    {
      if (accepted())
      {
        staysRefused = false;
      }
    }
    if (first && staysRefused)
    {
      sawBoth.fetch_add(1, std::memory_order_relaxed);
    }
  };

  std::vector<std::thread> threads;
  threads.reserve(static_cast<std::size_t>(workers));
  for (int w = 0; w < workers; ++w)
  {
    threads.emplace_back(worker);
  }
  const bool inStorm =
    yieldUntil([&] { return callsDone.load(std::memory_order_relaxed) == 2 * workers; });
  teardown(); // every worker goes on until it is refused
  for (auto &t : threads)
  {
    t.join();
  }

  REQUIRE(inStorm);
  REQUIRE(sawBoth.load() == workers); // accepted before the teardown, refused from then on
}

/// \brief stop() while other threads enqueue. close() reaches the command queue for every session
///   id; send() to an unknown id returns before the queue, so only close() shows the queue state.
template <class Engine> void stopDuringEnqueueStorm()
{
  constexpr int ITERATIONS = 40;
  constexpr int WORKERS = 4;
  constexpr iora::network::SessionId UNKNOWN_SID = 1000;

  for (int iter = 0; iter < ITERATIONS; ++iter)
  {
    Engine tx{iora::network::TransportConfig{}};
    REQUIRE(tx.start().isOk());

    teardownDuringStorm(
      WORKERS,
      [&]
      {
        (void)tx.send(UNKNOWN_SID, "ping", 4);
        return tx.close(UNKNOWN_SID);
      },
      [&] { tx.stop(); });
    REQUIRE_FALSE(tx.close(UNKNOWN_SID));
  }
}

/// \brief stop() while another thread is inside addListener(). The calls after the first one use a
///   port that is taken, so they leave no listener open: Bind means the I/O thread ran the command,
///   ShuttingDown means the teardown refused it or failed its promise.
template <class Engine> void stopDuringAddListener()
{
  using iora::network::TlsMode;
  using iora::network::TransportError;
  constexpr int ITERATIONS = 40;

  for (int iter = 0; iter < ITERATIONS; ++iter)
  {
    Engine tx{iora::network::TransportConfig{}};
    REQUIRE(tx.start().isOk());
    const auto first = tx.addListener("127.0.0.1", 0, TlsMode::None);
    REQUIRE(first.isOk());
    const std::uint16_t taken = tx.getListenerAddress(first.value()).port;
    REQUIRE(taken != 0);

    std::atomic<bool> ranBeforeStop{false};
    std::atomic<bool> refusedByTeardown{false};
    std::atomic<bool> otherError{false};
    std::promise<void> finished;
    auto finishedFuture = finished.get_future();
    std::thread adder(
      [&]
      {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (!refusedByTeardown.load() && std::chrono::steady_clock::now() < deadline)
        {
          const auto r = tx.addListener("127.0.0.1", taken, TlsMode::None);
          if (r.isOk())
          {
            // stop() has begun, and the queue is still open: there is no bind result to wait for.
            // The pause keeps this thread from filling the queue that the teardown must empty.
            std::this_thread::sleep_for(std::chrono::microseconds(100));
            continue;
          }
          if (r.error().code == TransportError::Bind)
          {
            ranBeforeStop.store(true);
          }
          else if (r.error().code == TransportError::ShuttingDown)
          {
            refusedByTeardown.store(true);
          }
          else
          {
            otherError.store(true);
          }
        }
        finished.set_value();
      });

    const bool started = yieldUntil([&] { return ranBeforeStop.load(); });
    tx.stop(); // the adder is inside addListener() or between two calls

    joinOrExit(adder, finishedFuture);

    REQUIRE(started);
    REQUIRE(refusedByTeardown.load());
    REQUIRE_FALSE(otherError.load());
  }
}

/// \brief addListener() has read that the engine runs, and queues its command (a) after the
///   teardown closed the queue, or (b) in the teardown, between its last look at the queue and the
///   moment it closes it. In both it must return ShuttingDown.
template <class Engine> void addListenerQueuesDuringTeardown(bool beforeQueueCloses)
{
  using iora::network::TlsMode;
  AllocationStop allocation;
  std::atomic<bool> connected{false};
  std::atomic<bool> queued{false};
  std::atomic<bool> handled{false};
  std::atomic<std::uint64_t> commandsBeforeStop{0};
  Engine tx{iora::network::TransportConfig{}};

  iora::network::detail::EngineBase::Callbacks cbs{};
  cbs.onConnect = [&](iora::network::SessionId, const iora::network::TransportAddress &)
  { connected.store(true); };
  cbs.onClose = [&](iora::network::SessionId, const iora::network::TransportErrorInfo &)
  {
    // The teardown closes the sessions after its last look at the queue.
    if (beforeQueueCloses && !handled.exchange(true))
    {
      allocation.release();
      // stop() queues one command, Shutdown. The second one can only be that of addListener().
      const std::uint64_t expected = commandsBeforeStop.load() + 2;
      queued.store(yieldUntil([&] { return tx.getStats().commands >= expected; }));
    }
  };
  tx.setCallbacks(std::move(cbs));
  REQUIRE(tx.start().isOk());
  const auto listener = tx.addListener("127.0.0.1", 0, TlsMode::None);
  REQUIRE(listener.isOk());
  const auto port = tx.getListenerAddress(listener.value()).port;
  REQUIRE(tx.connect("127.0.0.1", port, TlsMode::None).isOk());
  REQUIRE(yieldUntil([&] { return connected.load(); }));

  std::atomic<bool> shuttingDown{false};
  std::promise<void> finished;
  auto finishedFuture = finished.get_future();
  std::thread adder(
    [&]
    {
      allocation.arm();
      const auto r = tx.addListener("127.0.0.1", 0, TlsMode::None);
      shuttingDown.store(r.isErr() &&
                         r.error().code == iora::network::TransportError::ShuttingDown);
      finished.set_value();
    });
  const bool stopped = yieldUntil([&] { return allocation.stopped(); });
  commandsBeforeStop.store(tx.getStats().commands);
  tx.stop();
  allocation.release();
  joinOrExit(adder, finishedFuture);

  REQUIRE(stopped);
  REQUIRE(queued.load() == beforeQueueCloses);
  REQUIRE(shuttingDown.load());
}

/// \brief close() of the live session \p sid while other threads send on it. The caller connects
///   the session and counts its onClose calls.
template <class Engine> void closeDuringSendStorm(Engine &tx, iora::network::SessionId sid)
{
  constexpr int SENDERS = 3;

  // send() reads Session::closed on the sender; closeNow() writes it on the I/O thread.
  bool closeAccepted = false;
  teardownDuringStorm(
    SENDERS, [&] { return tx.send(sid, "ping", 4); }, [&] { closeAccepted = tx.close(sid); });
  REQUIRE(closeAccepted);
}

} // namespace engine_storm

void *operator new(std::size_t size)
{
  engine_storm::AllocationStop::onAllocation();
  if (void *p = std::malloc(size == 0 ? 1 : size))
  {
    return p;
  }
  throw std::bad_alloc();
}
// Without this pair, memory from the library's nothrow new would reach the std::free() below.
void *operator new(std::size_t size, const std::nothrow_t &) noexcept
{
  engine_storm::AllocationStop::onAllocation();
  return std::malloc(size == 0 ? 1 : size);
}
// noinline: GCC 14 inlines a replaced delete, sees std::free() on memory from operator new, and
// reports -Wmismatched-new-delete. The pair is right: the replaced operator new uses std::malloc().
[[gnu::noinline]] void operator delete(void *p, const std::nothrow_t &) noexcept { std::free(p); }
[[gnu::noinline]] void operator delete(void *p) noexcept { std::free(p); }
[[gnu::noinline]] void operator delete(void *p, std::size_t) noexcept { std::free(p); }
