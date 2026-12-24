// Copyright (c) 2025 Joegen Baclor
// SPDX-License-Identifier: MPL-2.0
//
// This file is part of Iora, which is licensed under the Mozilla Public License 2.0.
// See the LICENSE file or <https://www.mozilla.org/MPL/2.0/> for details.

#define CATCH_CONFIG_MAIN
#include <catch2/catch.hpp>
#include "iora/network/event_batch_processor.hpp"
#include "iora_test_net_utils.hpp"
#include "test_helpers.hpp"

#include <algorithm>

using namespace std::chrono_literals;
using namespace iora::network;

TEST_CASE("EventBatchProcessor basic functionality", "[batch][basic]")
{
  BatchProcessingConfig config;
  config.maxBatchSize = 8;
  config.maxBatchDelay = 10ms;
  config.enableAdaptiveSizing = false;

  EventBatchProcessor processor(config);

  SECTION("Configuration is set correctly")
  {
    auto storedConfig = processor.getConfig();
    REQUIRE(storedConfig.maxBatchSize == 8);
    REQUIRE(storedConfig.maxBatchDelay == 10ms);
    REQUIRE_FALSE(storedConfig.enableAdaptiveSizing);
  }

  SECTION("Statistics start at zero")
  {
    auto stats = processor.getStats();
    REQUIRE(stats.totalBatches == 0);
    REQUIRE(stats.totalEvents == 0);
    REQUIRE(stats.maxBatchSize == 0);
    REQUIRE(stats.minBatchSize == 0);
  }
}

TEST_CASE("EventBatchProcessor with real epoll", "[batch][epoll]")
{
  EpollHelper epoll;
  EventFdHelper eventFd1, eventFd2;

  // Add event fds to epoll
  epoll.addFd(eventFd1.fd());
  epoll.addFd(eventFd2.fd());

  BatchProcessingConfig config;
  config.maxBatchSize = 4;
  config.maxBatchDelay = 100ms; // Long timeout for testing
  config.enableAdaptiveSizing = false;

  EventBatchProcessor processor(config);

  SECTION("Processes single event correctly")
  {
    std::vector<std::pair<int, uint32_t>> receivedEvents;

    auto generalHandler = [&receivedEvents](int fd, uint32_t events)
    { receivedEvents.emplace_back(fd, events); };

    auto specialHandler = [](int /*fd*/, uint32_t /*events*/) { return false; };

    // Signal one event fd
    eventFd1.signal();

    processor.processBatch(epoll.fd(), generalHandler, specialHandler);

    REQUIRE(receivedEvents.size() == 1);
    REQUIRE(receivedEvents[0].first == eventFd1.fd());
    REQUIRE((receivedEvents[0].second & EPOLLIN) != 0);
  }

  SECTION("Processes multiple events in batch")
  {
    std::vector<int> receivedFds;
    std::size_t batchSize = 0;

    auto generalHandler = [&receivedFds](int fd, uint32_t /*events*/)
    { receivedFds.push_back(fd); };

    auto specialHandler = [](int /*fd*/, uint32_t /*events*/) { return false; };

    auto batchCompleteHandler = [&batchSize](std::size_t size, std::chrono::microseconds /*time*/)
    { batchSize = size; };

    // Signal both event fds
    eventFd1.signal();
    eventFd2.signal();

    processor.processBatch(epoll.fd(), generalHandler, specialHandler, batchCompleteHandler);

    // Both events were pending, so one batch holds both
    REQUIRE(batchSize == 2);
    std::sort(receivedFds.begin(), receivedFds.end());
    std::vector<int> expectedFds{eventFd1.fd(), eventFd2.fd()};
    std::sort(expectedFds.begin(), expectedFds.end());
    REQUIRE(receivedFds == expectedFds);
  }
}

TEST_CASE("EventBatchProcessor special FD handling", "[batch][special]")
{
  EpollHelper epoll;
  EventFdHelper eventFd, timerFd, normalFd;

  epoll.addFd(eventFd.fd());
  epoll.addFd(timerFd.fd());
  epoll.addFd(normalFd.fd());

  BatchProcessingConfig config;
  config.maxBatchSize = 4;
  config.maxBatchDelay = 50ms;
  config.enableAdaptiveSizing = false;

  EventBatchProcessor processor(config);

  SECTION("Special FDs are handled separately")
  {
    bool eventFdTriggered = false;
    bool timerFdTriggered = false;
    std::vector<int> normalFds;

    auto onEventFd = [&eventFdTriggered]() { eventFdTriggered = true; };
    auto onTimerFd = [&timerFdTriggered]() { timerFdTriggered = true; };
    auto generalHandler = [&normalFds](int fd, uint32_t /*events*/) { normalFds.push_back(fd); };

    // Signal all fds
    eventFd.signal();
    timerFd.signal();
    normalFd.signal();

    processor.processBatchWithSpecialFDs(epoll.fd(), eventFd.fd(), timerFd.fd(),
                                         generalHandler, onEventFd, onTimerFd);

    // All three were pending, so one batch holds all: each goes to its own handler only
    REQUIRE(eventFdTriggered);
    REQUIRE(timerFdTriggered);
    REQUIRE(normalFds == std::vector<int>{normalFd.fd()});
  }
}

TEST_CASE("EventBatchProcessor adaptive sizing", "[batch][adaptive]")
{
  BatchProcessingConfig config;
  config.maxBatchSize = 16;
  config.maxBatchDelay = 100ms;
  config.enableAdaptiveSizing = true;
  config.loadFactor = 0.7;

  EventBatchProcessor processor(config);

  SECTION("Adaptive sizing starts with reasonable default")
  {
    // Can't directly test internal batch size, but can verify config
    auto storedConfig = processor.getConfig();
    REQUIRE(storedConfig.enableAdaptiveSizing);
    REQUIRE(storedConfig.loadFactor == 0.7);
  }

  SECTION("Fixed batch size disables adaptive sizing")
  {
    processor.setFixedBatchSize(8);
    auto storedConfig = processor.getConfig();
    REQUIRE_FALSE(storedConfig.enableAdaptiveSizing);
  }
}

TEST_CASE("EventBatchProcessor statistics tracking", "[batch][stats]")
{
  EpollHelper epoll;
  EventFdHelper eventFd;
  epoll.addFd(eventFd.fd());

  BatchProcessingConfig config;
  config.maxBatchSize = 4;
  config.maxBatchDelay = 20ms; // Short timeout
  config.enableAdaptiveSizing = false;

  EventBatchProcessor processor(config);

  SECTION("Statistics are updated after processing")
  {
    auto generalHandler = [](int /*fd*/, uint32_t /*events*/) {};
    auto specialHandler = [](int /*fd*/, uint32_t /*events*/) { return false; };

    // Signal event
    eventFd.signal();

    auto initialStats = processor.getStats();

    processor.processBatch(epoll.fd(), generalHandler, specialHandler);

    auto finalStats = processor.getStats();

    REQUIRE(initialStats.totalBatches == 0);
    REQUIRE(finalStats.totalBatches == 1);
    REQUIRE(finalStats.totalEvents == 1);
    REQUIRE(finalStats.maxBatchSize == 1);
    REQUIRE(finalStats.minBatchSize == 1);
  }

  SECTION("Statistics reset works correctly")
  {
    // Process some events first
    eventFd.signal();

    processor.processBatch(
      epoll.fd(), [](int, uint32_t) {}, [](int, uint32_t) { return false; });

    REQUIRE(processor.getStats().totalEvents == 1); // there is something to reset

    processor.resetStats();
    auto stats = processor.getStats();

    REQUIRE(stats.totalBatches == 0);
    REQUIRE(stats.totalEvents == 0);
    REQUIRE(stats.totalBatchTime == 0us);
  }
}

TEST_CASE("EventBatchProcessor helper functions", "[batch][helpers]")
{
  SECTION("Optimized processor has reasonable defaults")
  {
    auto processor = createOptimizedProcessor(64);
    auto config = processor->getConfig();

    REQUIRE(config.maxBatchSize >= 64);
    REQUIRE(config.enableAdaptiveSizing);
    REQUIRE(config.maxBatchDelay <= 100us); // Should be low latency
  }

  SECTION("High throughput processor favors batching")
  {
    auto processor = createHighThroughputProcessor();
    auto config = processor->getConfig();

    REQUIRE(config.maxBatchSize >= 64); // Large batches
    REQUIRE(config.enableAdaptiveSizing);
    REQUIRE(config.loadFactor >= 0.7); // Higher utilization acceptable
  }

  SECTION("Low latency processor minimizes delay")
  {
    auto processor = createLowLatencyProcessor();
    auto config = processor->getConfig();

    REQUIRE(config.maxBatchSize <= 32);    // Small batches
    REQUIRE(config.maxBatchDelay <= 50us); // Very low delay
    REQUIRE(config.loadFactor <= 0.6);     // Favor latency over utilization
  }
}

TEST_CASE("EventBatchProcessor error conditions", "[batch][error]")
{
  SECTION("Invalid epoll fd is handled gracefully")
  {
    EventBatchProcessor processor;

    auto generalHandler = [](int, uint32_t) {};
    auto specialHandler = [](int, uint32_t) { return false; };

    // Using invalid fd should throw
    REQUIRE_THROWS_AS(processor.processBatch(-1, generalHandler, specialHandler),
                      std::system_error);
  }

  SECTION("Configuration updates work correctly")
  {
    EventBatchProcessor processor;

    BatchProcessingConfig newConfig;
    newConfig.maxBatchSize = 32;
    newConfig.maxBatchDelay = 200us;
    newConfig.enableAdaptiveSizing = false;

    processor.updateConfig(newConfig);
    auto storedConfig = processor.getConfig();

    REQUIRE(storedConfig.maxBatchSize == 32);
    REQUIRE(storedConfig.maxBatchDelay == 200us);
    REQUIRE_FALSE(storedConfig.enableAdaptiveSizing);
  }
}

TEST_CASE("EventBatchProcessor performance characteristics", "[batch][performance]")
{
  EpollHelper epoll;
  std::vector<std::unique_ptr<EventFdHelper>> eventFds;

  // Create multiple event fds
  constexpr int numFds = 10;
  for (int i = 0; i < numFds; ++i)
  {
    auto eventFd = std::make_unique<EventFdHelper>();
    epoll.addFd(eventFd->fd());
    eventFds.push_back(std::move(eventFd));
  }

  BatchProcessingConfig config;
  config.maxBatchSize = numFds;
  config.maxBatchDelay = 50ms;
  config.enableAdaptiveSizing = false;

  EventBatchProcessor processor(config);

  SECTION("Batch processing is efficient")
  {
    int eventsProcessed = 0;
    int batchesProcessed = 0;

    auto generalHandler = [&eventsProcessed](int /*fd*/, uint32_t /*events*/)
    {
      ++eventsProcessed;
      // Simulate some work
      std::this_thread::sleep_for(1us);
    };

    auto specialHandler = [](int /*fd*/, uint32_t /*events*/) { return false; };

    auto batchCompleteHandler =
      [&batchesProcessed](std::size_t /*size*/, std::chrono::microseconds /*time*/)
    { ++batchesProcessed; };

    // Signal all event fds
    for (auto &eventFd : eventFds)
    {
      eventFd->signal();
    }

    processor.processBatch(epoll.fd(), generalHandler, specialHandler, batchCompleteHandler);

    auto stats = processor.getStats();

    // All events were pending and fit into one batch
    REQUIRE(stats.totalEvents == static_cast<std::uint64_t>(numFds));
    REQUIRE(stats.totalBatches == 1);
    REQUIRE(eventsProcessed == numFds);
    REQUIRE(batchesProcessed == 1);
  }
}

TEST_CASE("EventBatchProcessor concurrency stress test", "[batch][stress][concurrent]")
{
  // This test verifies that the batch processor can handle high event rates
  EpollHelper epoll;

  std::vector<std::unique_ptr<EventFdHelper>> eventFds;

  constexpr int numFds = 20;
  constexpr int signalsPerFd = 10;

  for (int i = 0; i < numFds; ++i)
  {
    auto eventFd = std::make_unique<EventFdHelper>();
    epoll.addFd(eventFd->fd());
    eventFds.push_back(std::move(eventFd));
  }

  BatchProcessingConfig config;
  config.maxBatchSize = 32;
  config.maxBatchDelay = 10ms; // Shorter delay for stress test
  config.enableAdaptiveSizing = true;

  EventBatchProcessor processor(config);

  SECTION("Handles high event rate")
  {
    std::atomic<int> totalProcessed{0};
    std::atomic<bool> stopProcessing{false};
    std::atomic<int> failedBatches{0};

    auto generalHandler = [&totalProcessed](int /*fd*/, uint32_t /*events*/)
    { totalProcessed.fetch_add(1, std::memory_order_relaxed); };

    auto specialHandler = [](int /*fd*/, uint32_t /*events*/) { return false; };

    // Start processor thread
    std::thread processor_thread(
      [&]()
      {
        while (!stopProcessing.load(std::memory_order_relaxed))
        {
          try
          {
            processor.processBatch(epoll.fd(), generalHandler, specialHandler);
          }
          catch (...)
          {
            failedBatches.fetch_add(1, std::memory_order_relaxed);
          }
        }
      });

    // Start signaling threads
    std::vector<std::thread> signalers;
    for (int i = 0; i < numFds; ++i)
    {
      signalers.emplace_back(
        [&eventFds, i, signalsPerFd]()
        {
          for (int j = 0; j < signalsPerFd; ++j)
          {
            eventFds[i]->signal();
            std::this_thread::sleep_for(1ms); // Spread out signals
          }
        });
    }

    // Wait for signalers to complete
    for (auto &thread : signalers)
    {
      thread.join();
    }

    // Nobody reads the eventfds, so all of them stay ready and every batch is full: at the
    // first adjustment, 100 ms after the start, the batch size must change.
    const bool adjusted = iora::test::waitFor(
      [&processor]() { return processor.getStats().adaptiveAdjustments > 0; });

    stopProcessing.store(true, std::memory_order_relaxed);
    processor_thread.join();

    auto stats = processor.getStats();

    INFO("Total batches: " << stats.totalBatches << ", Total events: " << stats.totalEvents);
    REQUIRE(adjusted);
    REQUIRE(failedBatches.load() == 0);
    REQUIRE(stats.totalEvents > 0);
    REQUIRE(static_cast<std::uint64_t>(totalProcessed.load()) == stats.totalEvents);
  }
}

TEST_CASE("EventBatchProcessor setFixedBatchSize caps the epoll batch", "[batch][fixed]")
{
  // Regression for the setFixedBatchSize dead-effect: getCurrentBatchSize() must
  // honor the pinned size so it reaches epoll_wait. Pre-fix, getCurrentBatchSize()
  // returned config_.maxBatchSize whenever adaptive sizing was off, so the pin was
  // inert and a single drain returned all 4 ready fds instead of the pinned 2.
  EpollHelper epoll;
  std::vector<std::unique_ptr<EventFdHelper>> fds;
  constexpr int numFds = 4;
  for (int i = 0; i < numFds; ++i)
  {
    auto fd = std::make_unique<EventFdHelper>();
    epoll.addFd(fd->fd());
    fds.push_back(std::move(fd));
  }

  BatchProcessingConfig config;
  config.maxBatchSize = 8;      // buffer sized for 8
  config.maxBatchDelay = 50ms;
  EventBatchProcessor processor(config);
  processor.setFixedBatchSize(2); // pin BELOW both maxBatchSize and the ready count

  // Signal all 4 eventfds (level-triggered → all ready at once).
  for (auto &fd : fds)
  {
    fd->signal();
  }

  std::vector<int> received;
  auto generalHandler = [&received](int fd, uint32_t) { received.push_back(fd); };
  auto specialHandler = [](int, uint32_t) { return false; };

  // Single drain: with the pin honored, epoll_wait returns AT MOST the fixed 2,
  // even though 4 fds are ready and maxBatchSize is 8.
  processor.processBatch(epoll.fd(), generalHandler, specialHandler);

  INFO("received " << received.size() << " events (fixed batch size = 2, 4 fds ready)");
  REQUIRE_FALSE(received.empty()); // fds are ready — not a timeout
  REQUIRE(received.size() <= 2);   // the pin is honored (pre-fix: 4)
}

TEST_CASE("EventBatchProcessor getStats is race-free under concurrent processBatch",
          "[batch][concurrent][stats]")
{
  // Regression for the getStats() data race: the transport engines' public
  // getStats() overrides forward to EventBatchProcessor::getStats() from arbitrary
  // threads while the I/O thread mutates stats_ in processBatch. statsMutex_ makes
  // that read/write race-free. This test drives the same access pattern (owner
  // thread runs processBatch; a reader thread hammers getStats) so TSAN flags the
  // race pre-fix and passes post-fix; without TSAN it asserts forward progress and
  // no crash.
  EpollHelper epoll;
  EventFdHelper eventFd;
  epoll.addFd(eventFd.fd());

  BatchProcessingConfig config;
  config.maxBatchSize = 8;
  config.maxBatchDelay = 5ms;
  config.enableAdaptiveSizing = true; // exercises adjustBatchSize's stats_ writes too
  EventBatchProcessor processor(config);

  std::atomic<bool> stop{false};
  auto generalHandler = [](int, uint32_t) {};
  auto specialHandler = [](int, uint32_t) { return false; };

  std::thread owner(
    [&]()
    {
      while (!stop.load(std::memory_order_relaxed))
      {
        eventFd.signal();
        try
        {
          processor.processBatch(epoll.fd(), generalHandler, specialHandler);
        }
        catch (...)
        {
        }
      }
    });

  std::atomic<std::uint64_t> reads{0};
  std::thread reader(
    [&]()
    {
      while (!stop.load(std::memory_order_relaxed))
      {
        auto s = processor.getStats();
        (void)s.totalBatches;
        (void)s.throughputEventsPerSec;
        reads.fetch_add(1, std::memory_order_relaxed);
      }
    });

  std::this_thread::sleep_for(200ms);
  stop.store(true, std::memory_order_relaxed);
  owner.join();
  reader.join();

  REQUIRE(reads.load() > 0);                    // reader made progress
  REQUIRE(processor.getStats().totalBatches > 0); // owner made progress
}

TEST_CASE("EventBatchProcessor degenerate batch sizes are safe", "[batch][degenerate]")
{
  // Regressions for the getCurrentBatchSize() simplification:
  //  - maxBatchSize==0 sizes events_ to 0 but currentBatchSize_ is force-bumped to
  //    1; without the maxEvents clamp, epoll_wait would write past the empty buffer
  //    (OOB / heap overflow — caught by ASAN pre-fix).
  //  - updateConfig() to a tiny maxBatchSize must not leave currentBatchSize_ at 0
  //    (which would wedge the drain to a permanent no-op).
  EpollHelper epoll;
  EventFdHelper eventFd;
  epoll.addFd(eventFd.fd());
  auto generalHandler = [](int, uint32_t) {};
  auto specialHandler = [](int, uint32_t) { return false; };

  SECTION("maxBatchSize == 0 does not overflow the empty event buffer")
  {
    BatchProcessingConfig config;
    config.maxBatchSize = 0; // events_ sized to 0; currentBatchSize_ bumped to 1
    config.maxBatchDelay = 5ms;
    config.enableAdaptiveSizing = false;
    EventBatchProcessor processor(config);
    eventFd.signal();
    // Must be a safe no-op (early return on empty buffer), never an OOB epoll_wait
    // write and never an EINVAL throw.
    REQUIRE_NOTHROW(processor.processBatch(epoll.fd(), generalHandler, specialHandler));
  }

  SECTION("updateConfig to maxBatchSize == 1 still drains (no wedge)")
  {
    BatchProcessingConfig config;
    config.maxBatchSize = 8;
    config.enableAdaptiveSizing = true;
    EventBatchProcessor processor(config);

    BatchProcessingConfig tiny;
    tiny.maxBatchSize = 1;       // adaptive on → maxBatchSize/2 == 0 without the floor
    tiny.maxBatchDelay = 50ms;
    tiny.enableAdaptiveSizing = true;
    processor.updateConfig(tiny);

    std::vector<int> received;
    auto rec = [&received](int fd, uint32_t) { received.push_back(fd); };
    eventFd.signal();
    processor.processBatch(epoll.fd(), rec, specialHandler);
    REQUIRE(received.size() == 1); // drains one; 0 (wedged) without the ==0->1 floor
  }

  SECTION("setFixedBatchSize(0) is floored to 1, not wedged")
  {
    BatchProcessingConfig config;
    config.maxBatchSize = 8;
    config.maxBatchDelay = 50ms;
    EventBatchProcessor processor(config);
    processor.setFixedBatchSize(0); // floored to 1

    std::vector<int> received;
    auto rec = [&received](int fd, uint32_t) { received.push_back(fd); };
    eventFd.signal();
    processor.processBatch(epoll.fd(), rec, specialHandler);
    REQUIRE(received.size() == 1); // drains one; 0 (wedged) without the floor
  }
}