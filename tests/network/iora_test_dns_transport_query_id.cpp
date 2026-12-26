// Copyright (c) 2025 Joegen Baclor
// SPDX-License-Identifier: MPL-2.0
//
// This file is part of Iora, which is licensed under the Mozilla Public License 2.0.
// See the LICENSE file or <https://www.mozilla.org/MPL/2.0/> for details.

/// \file iora_test_dns_transport_query_id.cpp
/// \brief Two concurrent queries to one server never share a query id (tracker 2026-10-23-3).
///
/// A thread chooses a free id in one lock hold and registers the query in a second one. The
/// insert must decide: a query that is already registered is never overwritten, else its caller
/// waits in vain and its answer completes the other query.

#define CATCH_CONFIG_MAIN
#include <catch2/catch.hpp>

#include "MockDnsServer.hpp"
#include "dns_transport_test_access.hpp"
#include "iora_test_net_utils.hpp"

#include <atomic>
#include <chrono>
#include <future>
#include <memory>
#include <string>
#include <thread>
#include <vector>

using namespace iora::network;
using namespace iora::network::dns;
using Access = DnsTransportTestAccess;

namespace
{
const std::string kServer = "127.0.0.1";
constexpr std::uint32_t kAllIds = 65535;

DnsConfig udpConfig(std::uint16_t port)
{
  DnsConfig cfg;
  cfg.setServers({kServer + ":" + std::to_string(port)});
  cfg.transportMode = DnsTransportMode::UDP;
  cfg.retryCount = 0;
  cfg.timeout = std::chrono::seconds(10);
  return cfg;
}

/// Mock server with one A record per name: host<i>.id.test -> 10.0.0.<i+1>.
struct NamedServer
{
  explicit NamedServer(int names) : port(testnet::getFreePortUdpTcp())
  {
    MockDnsServer::Config c;
    c.udpPort = port;
    c.enableTcp = false;
    c.defaultDelay = std::chrono::milliseconds(0);
    server = std::make_unique<MockDnsServer>(c);
    for (int i = 0; i < names; ++i)
    {
      server->addRecord({name(i), "A", address(i), 3600});
    }
  }
  static std::string name(int i) { return "host" + std::to_string(i) + ".id.test"; }
  static std::string address(int i) { return "10.0.0." + std::to_string(i + 1); }

  std::uint16_t port;
  std::unique_ptr<MockDnsServer> server;
};

/// The end of one query. Shared with its callback, which can outlive the round that made it.
struct Outcome
{
  std::atomic<int> ends{0};
  std::string text; ///< The address, or the error. Written before `done` is set.
  std::promise<void> done;

  void end(const DnsResult &result, const std::exception_ptr &error)
  {
    if (ends.fetch_add(1) != 0)
    {
      return;
    }
    if (error)
    {
      try
      {
        std::rethrow_exception(error);
      }
      catch (const std::exception &e)
      {
        text = std::string("error: ") + e.what();
      }
    }
    else
    {
      text = result.a_records.empty() ? "no A record" : result.a_records.front().address;
    }
    done.set_value();
  }
};
} // namespace

TEST_CASE("dns query id: a registered query is never overwritten", "[dns][query-id]")
{
  auto t = std::make_shared<DnsTransport>(udpConfig(53));
  Access::setRunning(*t, true);

  DnsTransport::QueryCallback first = [](const DnsResult &, const std::exception_ptr &) {};
  DnsTransport::QueryCallback second = [](const DnsResult &, const std::exception_ptr &) {};

  const void *a = Access::registerReal(*t, 4711, kServer, 53, first);
  REQUIRE(a != nullptr);
  REQUIRE(Access::entryOf(*t, 4711, kServer, 53) == a);
  CHECK(Access::registerReal(*t, 4711, kServer, 53, second) == nullptr);
  CHECK(Access::entryOf(*t, 4711, kServer, 53) == a);

  // The callback goes to the query only together with the insert.
  CHECK_FALSE(static_cast<bool>(first));
  CHECK(Access::entryHasCallback(*t, 4711, kServer, 53));
  CHECK(static_cast<bool>(second));

  Access::setRunning(*t, false);
}

TEST_CASE("dns query id: a stopped transport leaves the callback with the caller",
          "[dns][query-id]")
{
  auto t = std::make_shared<DnsTransport>(udpConfig(53));
  Access::setRunning(*t, false);

  int calls = 0;
  DnsTransport::QueryCallback callback = [&calls](const DnsResult &, const std::exception_ptr &)
  { ++calls; };
  const DnsQuestion question("host0.id.test");
  CHECK_FALSE(Access::createAndRegister(*t, question, kServer, 53, callback));
  CHECK(Access::pendingCount(*t) == 0);
  REQUIRE(static_cast<bool>(callback));
  callback(DnsResult{}, nullptr);
  CHECK(calls == 1);
}

TEST_CASE("dns query id: a query refused at the registration ends once with an error",
          "[dns][query-id]")
{
  const std::string stopped = "error: DNS Transport Error: Transport stopped";
  auto t = std::make_shared<DnsTransport>(udpConfig(53));
  const DnsQuestion question(NamedServer::name(0));

  auto async = std::make_shared<Outcome>();
  Access::setRunning(*t, true);
  REQUIRE(Access::stopBeforeRegister(
    *t,
    [&t, &question, async]()
    {
      t->queryAsync(question, [async](const DnsResult &r, const std::exception_ptr &e)
                    { async->end(r, e); });
    }));
  CHECK(async->ends.load() == 1);
  CHECK(async->text == stopped);
  CHECK(Access::pendingCount(*t) == 0);

  auto sync = std::make_shared<Outcome>();
  Access::setRunning(*t, true);
  REQUIRE(Access::stopBeforeRegister(
    *t,
    [&t, &question, sync]()
    {
      try
      {
        sync->end(t->query(question), nullptr);
      }
      catch (...)
      {
        sync->end(DnsResult{}, std::current_exception());
      }
    }));
  CHECK(sync->ends.load() == 1);
  CHECK(sync->text == stopped);
  CHECK(Access::pendingCount(*t) == 0);
}

TEST_CASE("dns query id: threads that race for few free ids each get their own answer",
          "[dns][query-id][race]")
{
  constexpr int kThreads = 8;
  constexpr int kRounds = 200;
  constexpr std::uint32_t kFirstFree = 2001;
  constexpr std::size_t kFilled = kAllIds - kThreads;
  const auto kWait = std::chrono::seconds(5);

  NamedServer dns(kThreads);
  REQUIRE(dns.server->start());
  auto t = std::make_shared<DnsTransport>(udpConfig(dns.port));
  t->start();
  Access::fillIds(*t, kServer, dns.port, kFirstFree, kThreads);
  REQUIRE(Access::pendingCount(*t) == kFilled);

  std::vector<std::shared_ptr<Outcome>> all;
  for (int round = 0; round < kRounds; ++round)
  {
    std::vector<std::shared_ptr<Outcome>> outcomes;
    std::atomic<int> ready{0};
    std::atomic<bool> go{false};
    std::vector<std::thread> threads;
    for (int i = 0; i < kThreads; ++i)
    {
      auto outcome = std::make_shared<Outcome>();
      outcomes.push_back(outcome);
      all.push_back(outcome);
      threads.emplace_back(
        [&t, &ready, &go, outcome, i, kWait]()
        {
          const DnsQuestion question(NamedServer::name(i));
          ready.fetch_add(1);
          while (!go.load())
          {
            std::this_thread::yield();
          }
          try
          {
            if (i % 2 == 0)
            {
              outcome->end(t->query(question, "", 0, kWait), nullptr);
            }
            else
            {
              t->queryAsync(question,
                            [outcome](const DnsResult &r, const std::exception_ptr &e)
                            { outcome->end(r, e); });
            }
          }
          catch (...)
          {
            outcome->end(DnsResult{}, std::current_exception());
          }
        });
    }
    while (ready.load() < kThreads)
    {
      std::this_thread::yield();
    }
    go.store(true);
    for (auto &thread : threads)
    {
      thread.join();
    }

    INFO("round " << round);
    std::vector<std::string> got;
    std::vector<std::string> expected;
    const auto deadline = std::chrono::steady_clock::now() + kWait;
    for (int i = 0; i < kThreads; ++i)
    {
      const bool ended =
        outcomes[i]->done.get_future().wait_until(deadline) == std::future_status::ready;
      got.push_back(ended ? outcomes[i]->text : "no answer");
      expected.push_back(NamedServer::address(i));
    }
    REQUIRE(got == expected);
    REQUIRE(Access::pendingCount(*t) == kFilled);
  }

  CHECK(dns.server->getStats().udpQueries == static_cast<std::uint64_t>(kRounds * kThreads));
  t->stop();
  for (const auto &outcome : all)
  {
    REQUIRE(outcome->ends.load() == 1);
  }
}

TEST_CASE("dns query id: all ids of a server in use", "[dns][query-id]")
{
  auto t = std::make_shared<DnsTransport>(udpConfig(53));
  Access::setRunning(*t, true);
  Access::fillIds(*t, kServer, 53);
  REQUIRE(Access::pendingCount(*t) == kAllIds);

  const DnsQuestion question("host0.id.test");
  int ends = 0;
  std::exception_ptr error;
  const DnsTransport::QueryCallback callback =
    [&ends, &error](const DnsResult &, const std::exception_ptr &e)
  {
    ++ends;
    error = e;
  };

  CHECK_THROWS_AS(t->query(question), DnsNetworkException);
  CHECK_THROWS_AS(t->queryAsync(question, callback), DnsNetworkException);
  CHECK(ends == 0);
  CHECK(Access::pendingCount(*t) == kAllIds);

  Access::setRunning(*t, false);
  t->queryAsync(question, callback);
  CHECK(ends == 1);
  CHECK(error != nullptr);
}

TEST_CASE("dns query id: a buffered query that is over is not sent under the id of a new one",
          "[dns][query-id][connect]")
{
  NamedServer dns(3);
  REQUIRE(dns.server->start());
  auto t = std::make_shared<DnsTransport>(udpConfig(dns.port));
  t->start();

  // One normal query opens the session.
  const auto opened = t->query(DnsQuestion(NamedServer::name(2)));
  REQUIRE(opened.a_records.size() == 1);
  const SessionId sid = Access::serverSessionSid(*t, kServer, dns.port, false);
  REQUIRE(sid != 0);

  constexpr std::uint16_t kId = 4711;
  auto bytes = [](int i)
  { return DnsMessage::buildQuery(DnsQuestion(NamedServer::name(i)), kId); };
  auto b = std::make_shared<Outcome>();
  Access::bufferOnConnect(*t, false, sid, kId, kServer, dns.port, bytes(0), {}, false);
  Access::bufferOnConnect(*t, false, sid, kId, kServer, dns.port, bytes(1),
                          [b](const DnsResult &r, const std::exception_ptr &e) { b->end(r, e); },
                          true);
  Access::connected(*t, sid, false);

  REQUIRE(b->done.get_future().wait_for(std::chrono::seconds(5)) == std::future_status::ready);
  CHECK(b->text == NamedServer::address(1));
  t->stop();
  CHECK(b->ends.load() == 1);
  CHECK(dns.server->getStats().udpQueries == 2);
}
