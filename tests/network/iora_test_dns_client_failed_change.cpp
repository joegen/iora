// Copyright (c) 2025 Joegen Baclor
// SPDX-License-Identifier: MPL-2.0
//
// This file is part of Iora, which is licensed under the Mozilla Public License 2.0.
// See the LICENSE file or <https://www.mozilla.org/MPL/2.0/> for details.
//
// Tests for a change of the DNS configuration that fails (tracker 2026-12-27-3). The
// client must then work as before the call: same servers, same cache, still running or
// still stopped.
//
// Two rows lower the descriptor limit of this process. While the limit is active, nothing
// else in the process opens or closes a descriptor.

#define CATCH_CONFIG_MAIN
#include "test_helpers.hpp"
#include <catch2/catch.hpp>

#include "MockDnsServer.hpp"
#include "iora_test_net_utils.hpp"
#include <iora/network/dns_client.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <future>
#include <iterator>
#include <string>
#include <thread>
#include <vector>

using namespace iora::network;

namespace
{

constexpr int MAX_ALLOWED = 64;
constexpr std::chrono::milliseconds OLD_TIMEOUT{5000};
constexpr std::chrono::milliseconds NEW_TIMEOUT{6000};
const std::string HOST = "failed-change.test";
const std::string ANSWER_A = "127.0.0.1";
const std::string ANSWER_B = "127.0.0.2";
const std::string NOT_RUNNING = "Transport not running";
const std::string NO_ERROR = "no error";
const std::string RESOLVER_ERROR = "DnsResolverException";
const std::string TRANSPORT_ERROR = "DnsTransportException";
const std::string OTHER_ERROR = "another exception";

/// A DNS server on the loopback that knows HOST. Its answer shows which server was asked.
class LocalDns
{
public:
  explicit LocalDns(const std::string &answer)
    : _port(testnet::getFreePortUdpTcp()), _server(config(_port))
  {
    REQUIRE(_server.start());
    _server.addRecord({HOST, "A", answer});
  }

  std::string address() const { return "127.0.0.1:" + std::to_string(_port); }

private:
  static MockDnsServer::Config config(std::uint16_t port)
  {
    MockDnsServer::Config c;
    c.udpPort = port;
    c.tcpPort = port;
    return c;
  }

  std::uint16_t _port;
  MockDnsServer _server;
};

dns::DnsConfig dnsConfig(const std::vector<std::string> &servers, bool cache,
                         std::chrono::milliseconds timeout = OLD_TIMEOUT)
{
  dns::DnsConfig config;
  config.setServers(servers);
  config.enableCache = cache;
  config.timeout = timeout;
  return config;
}

/// The answer, or the error text.
template <typename Question> std::string answerOrError(Question question)
{
  try
  {
    const std::vector<std::string> addresses = question();
    return addresses.size() == 1 ? addresses.front()
                                 : std::to_string(addresses.size()) + " addresses";
  }
  catch (const std::exception &e)
  {
    return e.what();
  }
}

/// Goes through the resolver of the client.
std::string ask(DnsClient &client)
{
  return answerOrError([&] { return client.resolveA(HOST); });
}

/// Goes directly to the transport of the client.
std::string askTransport(DnsClient &client)
{
  return answerOrError([&] { return client.resolveAAsync(HOST).future.get(); });
}

template <typename Change> std::string errorOf(Change change)
{
  try
  {
    change();
  }
  catch (const dns::DnsResolverException &)
  {
    return RESOLVER_ERROR;
  }
  catch (const dns::DnsTransportException &)
  {
    return TRANSPORT_ERROR;
  }
  catch (const std::exception &)
  {
    return OTHER_ERROR;
  }
  return NO_ERROR;
}

std::ptrdiff_t openDescriptors()
{
  return std::distance(std::filesystem::directory_iterator("/proc/self/fd"),
                       std::filesystem::directory_iterator{});
}

/// Stands first in each row. After a good change the old transport goes on for about 10 s.
/// The destructor waits for its end, so it closes no descriptor during a limit of the next
/// row, and the sanitizers see how it ends.
class OldTransportsEnd
{
public:
  OldTransportsEnd()
  {
    LocalDns server(ANSWER_A);
    DnsClient(dnsConfig({server.address()}, true)).resolveA(HOST);
  }

  ~OldTransportsEnd()
  {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    while (openDescriptors() > _before && std::chrono::steady_clock::now() < deadline)
    {
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    CHECK(openDescriptors() <= _before);
  }

  OldTransportsEnd(const OldTransportsEnd &) = delete;
  OldTransportsEnd &operator=(const OldTransportsEnd &) = delete;

private:
  std::ptrdiff_t _before{openDescriptors()};
};

} // namespace

TEST_CASE("DC-T1 a change that fails at any step leaves the DNS client as it was",
          "[dns_client_failed_change][dc_t1]")
{
  OldTransportsEnd end;
  LocalDns a(ANSWER_A);
  LocalDns b(ANSWER_B);
  const std::vector<std::string> onlyA{a.address()};
  const dns::DnsConfig next = dnsConfig({b.address()}, true, NEW_TIMEOUT);

  int failedBeforeStart = 0;
  int failedInStart = 0;
  bool changed = false;
  for (int allowed = 0; allowed <= MAX_ALLOWED && !changed; ++allowed)
  {
    CAPTURE(allowed);
    DnsClient client(dnsConfig(onlyA, true));
    REQUIRE(ask(client) == ANSWER_A);
    REQUIRE(client.getCacheStats().current_entries == 1);

    testnet::NoFileLimitGuard limit;
    REQUIRE(limit.exhaust(allowed));
    const std::string error = errorOf([&] { client.updateConfig(next); });
    limit.restore();

    if (error == NO_ERROR)
    {
      changed = true;
      CHECK(ask(client) == ANSWER_B);
      CHECK(askTransport(client) == ANSWER_B);
      continue;
    }
    ++(error == RESOLVER_ERROR ? failedInStart : failedBeforeStart);
    CHECK(client.getDnsServers() == onlyA);
    CHECK(client.getConfig().timeout == OLD_TIMEOUT);
    CHECK(client.getCacheStats().current_entries == 1);
    client.clearCache();
    CHECK(ask(client) == ANSWER_A);
    CHECK(askTransport(client) == ANSWER_A);
  }
  CHECK(changed);
  CHECK(failedBeforeStart > 0);
  CHECK(failedInStart > 0);
}

TEST_CASE("DC-T2 a DNS server can be added or removed again after a failure",
          "[dns_client_failed_change][dc_t2]")
{
  OldTransportsEnd end;
  LocalDns a(ANSWER_A);
  LocalDns b(ANSWER_B);
  const std::vector<std::string> onlyA{a.address()};
  const std::vector<std::string> onlyB{b.address()};
  const std::vector<std::string> both{a.address(), b.address()};
  const std::vector<std::string> defaults{"8.8.8.8", "1.1.1.1"};
  DnsClient client(dnsConfig(onlyA, false));

  testnet::NoFileLimitGuard limit;
  REQUIRE(limit.exhaust());
  const std::string firstAdd = errorOf([&] { client.addDnsServer(b.address()); });
  const std::string secondAdd = errorOf([&] { client.addDnsServer(b.address()); });
  const std::string remove = errorOf([&] { client.removeDnsServer(a.address()); });
  limit.restore();
  CHECK(firstAdd != NO_ERROR);
  CHECK(secondAdd != NO_ERROR);
  CHECK(remove != NO_ERROR);
  CHECK(client.getDnsServers() == onlyA);

  client.addDnsServer(b.address());
  CHECK(client.getDnsServers() == both);
  client.removeDnsServer(a.address());
  CHECK(client.getDnsServers() == onlyB);
  CHECK(ask(client) == ANSWER_B);
  client.removeDnsServer(b.address());
  CHECK(client.getDnsServers() == defaults);
}

TEST_CASE("DC-T3 an empty list of DNS servers is refused and changes nothing",
          "[dns_client_failed_change][dc_t3]")
{
  OldTransportsEnd end;
  LocalDns a(ANSWER_A);
  LocalDns b(ANSWER_B);
  const std::vector<std::string> none;
  const std::vector<std::string> onlyA{a.address()};
  const std::vector<std::string> both{a.address(), b.address()};
  DnsClient client(dnsConfig(onlyA, false));

  CHECK(errorOf([&] { client.setDnsServers(none); }) == TRANSPORT_ERROR);
  CHECK(client.getDnsServers() == onlyA);
  CHECK(errorOf([&] { client.updateConfig(dnsConfig(none, false)); }) == TRANSPORT_ERROR);
  CHECK(client.getDnsServers() == onlyA);
  CHECK(ask(client) == ANSWER_A);

  client.stop();
  CHECK(errorOf([&] { client.setDnsServers(none); }) == TRANSPORT_ERROR);
  CHECK(ask(client).find(NOT_RUNNING) != std::string::npos);
  CHECK(client.start());
  CHECK(ask(client) == ANSWER_A);
  client.addDnsServer(b.address());
  CHECK(client.getDnsServers() == both);

  client.stop();
  client.setDnsServers({b.address()});
  CHECK(ask(client) == ANSWER_B);
}
