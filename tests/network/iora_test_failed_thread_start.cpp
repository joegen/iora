// Copyright (c) 2025 Joegen Baclor
// SPDX-License-Identifier: MPL-2.0
//
// A start that fails leaves nothing behind (architecture/iora/failed_thread_start_descriptors.json,
// rows FT-T1 to FT-T4): TimerService and UdpEngine close their descriptors when a start
// fails, and the same object can be started again.
// T-SF-4 (f): a ServiceHeartbeat whose thread cannot be made can be started again too.
//
// How a call fails: a helper thread sets a seccomp filter for itself, so the chosen system calls
// return an error in this thread only. A filter cannot be removed, so each blocked call gets its
// own helper thread. The helper uses no Catch2 macro; the main thread checks after join().

#define CATCH_CONFIG_MAIN
#include <catch2/catch.hpp>

#include "iora/core/service_heartbeat.hpp"
#include "iora/core/timer.hpp"
#include "iora/network/detail/udp_engine.hpp"
#include "iora_test_net_utils.hpp"
#include "network/tcp_connect_test_fixtures.hpp"
#include "test_helpers.hpp"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <memory>
#include <stdexcept>
#include <string>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <system_error>
#include <thread>
#include <vector>

using namespace std::chrono_literals;
using iora::common::LifecycleState;
using iora::core::TimerError;
using iora::core::TimerException;
using iora::core::TimerLogger;
using iora::core::TimerService;
using iora::core::TimerServiceConfig;
using iora::network::SessionId;
using iora::network::TlsMode;
using iora::network::TransportConfig;
using iora::network::TransportError;
using iora::network::UdpEngine;
using tcptest::countOpenFds;
using tcptest::waitFor;

namespace
{
constexpr int kTries = 5;

/// System calls that fail, their errno, and the text that the failure must give.
struct Failure
{
  std::vector<long> calls;
  int error;
  const char *text;
};

/// Let \p calls fail with \p error in the calling thread, for the rest of its life.
bool blockCalls(const std::vector<long> &calls, int error)
{
  std::vector<sock_filter> filter;
  filter.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)));
  for (long nr : calls)
  {
    filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<unsigned>(nr), 0, 1));
    filter.push_back(
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | static_cast<unsigned>(error)));
  }
  filter.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
  sock_fprog program{static_cast<unsigned short>(filter.size()), filter.data()};
  return ::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 &&
         ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) == 0;
}

/// What left one try in the helper thread.
struct Outcome
{
  bool systemError{false};
  bool timerException{false};
  bool failedResult{false};
  std::string text;
};

/// Run \p attempt kTries times in a helper thread in which \p calls fail. \p attempt returns
/// true if it got a failed result, and sets the text.
std::vector<Outcome> tryWithBlocked(const std::vector<long> &calls, int error,
                                    const std::function<bool(std::string &)> &attempt)
{
  std::vector<Outcome> outcomes;
  bool filtered = false;
  std::thread helper(
    [&]
    {
      filtered = blockCalls(calls, error);
      for (int i = 0; filtered && i < kTries; ++i)
      {
        Outcome o;
        try
        {
          o.failedResult = attempt(o.text);
        }
        catch (const std::system_error &e)
        {
          o.systemError = true;
          o.text = e.what();
        }
        catch (const TimerException &e)
        {
          o.timerException = true;
          o.text = e.what();
        }
        catch (const std::exception &e)
        {
          o.text = e.what();
        }
        outcomes.push_back(o);
      }
    });
  helper.join();
  REQUIRE(filtered);
  REQUIRE(outcomes.size() == static_cast<std::size_t>(kTries));
  return outcomes;
}

std::vector<Outcome> tryWithoutThreads(const std::function<bool(std::string &)> &attempt)
{
  return tryWithBlocked({__NR_clone, __NR_clone3}, EAGAIN, attempt);
}

bool timerFires(TimerService &timer)
{
  auto fired = std::make_shared<std::atomic<bool>>(false);
  return timer.scheduleAfter(5ms, [fired] { *fired = true; }) != 0 &&
         waitFor([&] { return fired->load(); }, 3000ms);
}

/// Counts the Error lines. When armed, throws once at the log line that ends a good start.
struct TestLogger : TimerLogger
{
  std::atomic<bool> armed{false};
  std::atomic<int> errors{0};

  void log(Level level, const std::string &message, TimerError, int) override
  {
    if (level == Level::Error)
    {
      errors++;
    }
    if (message == "Timer service started successfully" && armed.exchange(false))
    {
      throw std::runtime_error("logger");
    }
  }
};
} // namespace

TEST_CASE("FT-T1 a timer whose thread cannot start leaves no descriptor open",
          "[timer][failed_start][ft_t1]")
{
  const std::size_t before = countOpenFds();
  const auto outcomes = tryWithoutThreads(
    [](std::string &)
    {
      TimerService timer;
      return false;
    });
  CHECK(countOpenFds() == before);
  for (const auto &o : outcomes)
  {
    CHECK(o.systemError);
  }

  TimerService timer;
  CHECK(timerFires(timer));
}

TEST_CASE("FT-T2 a timer restart that fails gives a failed result",
          "[timer][failed_start][ft_t2]")
{
  SECTION("and the same object starts later")
  {
    const Failure f =
      GENERATE(Failure{{__NR_clone, __NR_clone3}, EAGAIN, "timer start failed: "},
               Failure{{__NR_epoll_ctl}, ENOMEM, "epoll_ctl(ADD) failed"});
    CAPTURE(f.text);

    std::vector<std::string> messages; // written by the helper thread, read after its join()
    bool onlySystemErrors = true;
    auto logger = std::make_shared<TestLogger>();
    TimerService timer(TimerServiceConfig{}, logger);
    timer.setErrorHandler(
      [&](TimerError error, const std::string &message, int)
      {
        messages.push_back(message);
        onlySystemErrors = onlySystemErrors && error == TimerError::SystemError;
      });
    REQUIRE(timer.stop().success);
    REQUIRE(timer.reset().success);

    const std::size_t before = countOpenFds();
    const auto outcomes = tryWithBlocked(
      f.calls, f.error,
      [&](std::string &text)
      {
        const auto r = timer.start();
        text = r.message;
        return !r.success && r.newState == LifecycleState::Reset;
      });
    CHECK(countOpenFds() == before);
    for (const auto &o : outcomes)
    {
      CHECK(o.failedResult);
      CHECK(o.text.find("Start failed: ") == 0);
    }
    CHECK(timer.getState() == LifecycleState::Reset);
    CHECK(messages.size() == static_cast<std::size_t>(kTries));
    for (const auto &m : messages)
    {
      CHECK(m.find(f.text) == 0);
      CHECK(m.size() > std::string(f.text).size());
    }
    CHECK(onlySystemErrors);
    CHECK(logger->errors.load() == kTries);
    CHECK(timer.getStats().systemErrors.load() == static_cast<std::uint64_t>(kTries));

    REQUIRE(timer.start().success);
    CHECK(timerFires(timer));
  }

  SECTION("and the object can be destroyed directly")
  {
    const std::size_t before = countOpenFds();
    {
      TimerService timer;
      REQUIRE(timer.stop().success);
      REQUIRE(timer.reset().success);
      const auto outcomes =
        tryWithoutThreads([&](std::string &) { return !timer.start().success; });
      for (const auto &o : outcomes)
      {
        CHECK(o.failedResult);
      }
    }
    CHECK(countOpenFds() == before);
  }

  SECTION("but an exception after the thread has started leaves start()")
  {
    const std::size_t before = countOpenFds();
    {
      auto logger = std::make_shared<TestLogger>();
      TimerService timer(TimerServiceConfig{}, logger);
      REQUIRE(timer.stop().success);
      REQUIRE(timer.reset().success);
      logger->armed = true;
      CHECK_THROWS_AS(timer.start(), std::runtime_error);
      CHECK(timer.getState() == LifecycleState::Running);
    }
    CHECK(countOpenFds() == before);
  }
}

TEST_CASE("FT-T3 a timer whose system call fails leaves no descriptor open",
          "[timer][failed_start][ft_t3]")
{
  const Failure f = GENERATE(Failure{{__NR_timerfd_create}, EMFILE, "timerfd_create failed"},
                             Failure{{__NR_eventfd2}, EMFILE, "eventfd create failed"},
                             Failure{{__NR_epoll_ctl}, ENOMEM, "epoll_ctl(ADD) failed"});
  CAPTURE(f.text);

  const std::size_t before = countOpenFds();
  const auto outcomes = tryWithBlocked(f.calls, f.error,
                                       [](std::string &)
                                       {
                                         TimerService timer;
                                         return false;
                                       });
  CHECK(countOpenFds() == before);
  for (const auto &o : outcomes)
  {
    CHECK(o.timerException);
    CHECK(o.text.find(f.text) != std::string::npos);
  }
}

TEST_CASE("FT-T4 a UDP engine whose start fails can be started again",
          "[udp][failed_start][ft_t4]")
{
  const Failure f =
    GENERATE(Failure{{__NR_clone, __NR_clone3}, EAGAIN, "thread start: "},
             Failure{{__NR_epoll_create1}, EMFILE, "epoll_create1: "},
             Failure{{__NR_eventfd2}, EMFILE, "eventfd: "},
             Failure{{__NR_timerfd_create}, EMFILE, "timerfd_create: "});
  CAPTURE(f.text);

  std::atomic<int> errors{0};
  std::atomic<int> runningInError{0};
  std::atomic<bool> received{false};
  UdpEngine engine{TransportConfig{}};
  iora::network::detail::EngineBase::Callbacks cbs{};
  cbs.onError = [&](TransportError, const std::string &)
  {
    errors++;
    if (engine.isRunning())
    {
      runningInError++;
    }
  };
  cbs.onData = [&](SessionId, iora::core::BufferView, std::chrono::steady_clock::time_point)
  { received = true; };
  engine.setCallbacks(cbs);

  // Open until the end, so the listener port cannot be the port of the sender.
  std::uint16_t senderPort = 0;
  const testnet::ScopedFd sender = testnet::bindLoopbackV4Ephemeral(SOCK_DGRAM, senderPort);

  // Added before start(): start() alone must bind it.
  const std::uint16_t port = testnet::getFreePortUDP();
  REQUIRE(engine.addListener("127.0.0.1", port, TlsMode::None).isOk());

  const std::size_t before = countOpenFds();
  const auto outcomes = tryWithBlocked(
    f.calls, f.error,
    [&](std::string &text)
    {
      const auto r = engine.start();
      if (r.isOk())
      {
        return false;
      }
      text = r.error().message;
      return true;
    });
  CHECK(countOpenFds() == before);
  for (const auto &o : outcomes)
  {
    CHECK(o.failedResult);
    CHECK(o.text.find(f.text) == 0);
  }
  CHECK(errors.load() == kTries);
  CHECK(runningInError.load() == 0);
  CHECK_FALSE(engine.isRunning());

  REQUIRE(engine.start().isOk());
  sockaddr_in to{};
  to.sin_family = AF_INET;
  to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  to.sin_port = htons(port);
  CHECK(waitFor(
    [&]
    {
      ::sendto(sender.get(), "x", 1, 0, reinterpret_cast<const sockaddr *>(&to), sizeof(to));
      return received.load();
    },
    3000ms));
  engine.stop();
  CHECK(countOpenFds() == before);
}

TEST_CASE("T-SF-4 a heartbeat whose thread cannot start can start later",
          "[heartbeat][failed_start]")
{
  iora::test::TempDirManager folder("iora_heartbeat_");
  std::filesystem::create_directory(folder.filePath("from-service"));
  const std::string file = folder.filePath("from-service/heartbeat.json");
  iora::core::ServiceHeartbeat heartbeat({folder.path(), "test-service", "1"},
                                         []() { return iora::core::HeartbeatContent{}; });
  const auto outcomes = tryWithoutThreads(
    [&](std::string &)
    {
      heartbeat.start();
      return false;
    });
  for (const auto &o : outcomes)
  {
    CHECK(o.systemError);
  }
  heartbeat.stop();
  CHECK_FALSE(std::filesystem::exists(file));

  heartbeat.start();
  heartbeat.stop();
  CHECK(std::filesystem::exists(file));
}
