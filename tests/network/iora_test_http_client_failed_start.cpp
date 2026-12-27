// Copyright (c) 2025 Joegen Baclor
// SPDX-License-Identifier: MPL-2.0
//
// This file is part of Iora, which is licensed under the Mozilla Public License 2.0.
// See the LICENSE file or <https://www.mozilla.org/MPL/2.0/> for details.
//
// Tests for the first start of HttpClient when one of its parts cannot start
// (tracker 2026-10-23-2). A part that failed must not be kept: the next call builds
// it again, and no call may use a DNS client that was never built.
//
// The tests lower the descriptor limit of this process. While the limit is active,
// nothing else in the process opens or closes a descriptor, so the good client that
// runs first sends no request (a server would close its socket later).

#define CATCH_CONFIG_MAIN
#include "test_helpers.hpp"
#include <catch2/catch.hpp>

#include "iora_test_net_utils.hpp"
#include "MockDnsServer.hpp"
#include "network/http_client_test_server.hpp"
#include <iora/network/http_client.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace iora::network;

namespace
{

constexpr int MAX_ALLOWED = 64;
const std::string HOST = "failed-start.test";
const std::string TRANSPORT_ERROR = "Failed to start HTTP client transport layer";
const std::string DNS_ERROR = "Failed to start DNS transport";

/// Answers every request with 200 and closes the connection.
class OkServer
{
public:
  bool start()
  {
    _listenFd = iora::test::httpsrv::makeListener();
    if (_listenFd < 0)
    {
      return false;
    }
    _thread = std::thread([this] { run(); });
    return true;
  }

  ~OkServer()
  {
    _stop.store(true);
    if (_thread.joinable())
    {
      _thread.join();
    }
    if (_listenFd >= 0)
    {
      ::close(_listenFd);
    }
  }

  std::string url(const std::string &host) const
  {
    return "http://" + host + ":" + std::to_string(iora::test::httpsrv::listenerPort(_listenFd)) +
           "/";
  }

private:
  void run()
  {
    while (!_stop.load())
    {
      const int cs = ::accept(_listenFd, nullptr, nullptr);
      if (cs < 0)
      {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        continue;
      }
      timeval tv{};
      tv.tv_sec = 5;
      ::setsockopt(cs, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
      std::string request;
      char buf[2048];
      while (request.find("\r\n\r\n") == std::string::npos)
      {
        const ssize_t n = ::recv(cs, buf, sizeof(buf), 0);
        if (n <= 0)
        {
          break;
        }
        request.append(buf, static_cast<std::size_t>(n));
      }
      iora::test::httpsrv::writeAll(
        cs, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
      ::close(cs);
    }
  }

  int _listenFd{-1};
  std::thread _thread;
  std::atomic<bool> _stop{false};
};

/// A DNS server on the loopback that knows HOST.
class LocalDns
{
public:
  LocalDns() : _port(testnet::getFreePortUdpTcp()), _server(config(_port)) {}

  bool start()
  {
    if (!_server.start())
    {
      return false;
    }
    _server.addRecord({HOST, "A", "127.0.0.1"});
    _server.addRecord({HOST, "AAAA", "::1"});
    return true;
  }

  std::vector<std::string> servers() const { return {"127.0.0.1:" + std::to_string(_port)}; }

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

HttpClient::Config clientConfig()
{
  HttpClient::Config c;
  c.connectTimeout = std::chrono::milliseconds(1000);
  c.requestTimeout = std::chrono::milliseconds(10000);
  return c;
}

/// The error text of a request, or "" when it succeeded.
std::string requestError(HttpClient &client, const std::string &url)
{
  try
  {
    client.get(url);
  }
  catch (const std::exception &e)
  {
    return e.what();
  }
  return "";
}

/// True when the client has a started transport.
bool tlsConfigIsRefused(HttpClient &client)
{
  try
  {
    client.setTlsConfig(HttpClient::TlsConfig{});
  }
  catch (const std::logic_error &)
  {
    return true;
  }
  return false;
}

/// One-time work of the process (OpenSSL) is done after this.
std::vector<std::string> serversOfAGoodClient()
{
  HttpClient client(clientConfig());
  return client.getDnsServers();
}

} // namespace

TEST_CASE("HttpClient: a transport that cannot start is built again by the next call",
          "[http_client_failed_start][FS-T1]")
{
  OkServer server;
  REQUIRE(server.start());
  LocalDns localDns;
  REQUIRE(localDns.start());

  HttpClient client(clientConfig());
  HttpClient::TlsConfig wrong;
  wrong.caFile = "/nonexistent/iora-failed-start-ca.pem";
  REQUIRE(wrong.verifyPeer);
  client.setTlsConfig(wrong);

  REQUIRE(requestError(client, server.url("127.0.0.1")) == TRANSPORT_ERROR);
  REQUIRE(requestError(client, server.url("127.0.0.1")) == TRANSPORT_ERROR);
  REQUIRE(requestError(client, server.url(HOST)) == TRANSPORT_ERROR);

  REQUIRE_FALSE(tlsConfigIsRefused(client));
  client.setDnsServers(localDns.servers());
  CHECK(client.get(server.url(HOST)).statusCode == 200);
}

TEST_CASE("HttpClient: a DNS client that cannot start is built again, the transport is kept",
          "[http_client_failed_start][FS-T2]")
{
  OkServer server;
  REQUIRE(server.start());
  LocalDns localDns;
  REQUIRE(localDns.start());
  serversOfAGoodClient();

  std::unique_ptr<HttpClient> client;
  bool secondIsDnsError = false;
  std::string secondText;
  for (int allowed = 0; allowed <= MAX_ALLOWED && !client; ++allowed)
  {
    auto candidate = std::make_unique<HttpClient>(clientConfig());
    testnet::NoFileLimitGuard limit;
    REQUIRE(limit.exhaust(allowed));
    bool dnsFailed = false;
    try
    {
      candidate->getDnsServers();
    }
    catch (const dns::DnsResolverException &)
    {
      dnsFailed = true;
    }
    catch (const std::exception &)
    {
    }
    if (dnsFailed)
    {
      try
      {
        candidate->get(server.url("127.0.0.1"));
      }
      catch (const dns::DnsResolverException &e)
      {
        secondIsDnsError = true;
        secondText = e.what();
      }
      catch (const std::exception &e)
      {
        secondText = e.what();
      }
      limit.restore();
      client = std::move(candidate);
    }
  }
  REQUIRE(client);
  INFO("second request: " << secondText);
  REQUIRE(secondIsDnsError);
  REQUIRE(secondText.compare(0, DNS_ERROR.size(), DNS_ERROR) == 0);
  REQUIRE(tlsConfigIsRefused(*client));

  constexpr int THREADS = 4;
  std::atomic<int> ready{0};
  std::atomic<bool> go{false};
  std::atomic<int> good{0};
  std::vector<std::thread> threads;
  for (int i = 0; i < THREADS; ++i)
  {
    threads.emplace_back(
      [&]
      {
        ready.fetch_add(1);
        while (!go.load())
        {
          std::this_thread::yield();
        }
        try
        {
          if (client->get(server.url("127.0.0.1")).statusCode == 200)
          {
            good.fetch_add(1);
          }
        }
        catch (const std::exception &)
        {
        }
      });
  }
  while (ready.load() < THREADS)
  {
    std::this_thread::yield();
  }
  go.store(true);
  for (auto &t : threads)
  {
    t.join();
  }
  CHECK(good.load() == THREADS);

  client->setDnsServers(localDns.servers());
  CHECK(client->get(server.url(HOST)).statusCode == 200);
}

// Keep this test last: on code that keeps a failed part it ends the program with SIGSEGV.
TEST_CASE("HttpClient: after a failure at any step of the start, the next call works",
          "[http_client_failed_start][FS-T3]")
{
  const std::vector<std::string> expected = serversOfAGoodClient();

  bool started = false;
  int failedBeforeTransport = 0;
  int failedAfterTransport = 0;
  for (int allowed = 0; allowed <= MAX_ALLOWED && !started; ++allowed)
  {
    HttpClient client(clientConfig());
    testnet::NoFileLimitGuard limit;
    REQUIRE(limit.exhaust(allowed));
    try
    {
      client.getDnsServers();
      started = true;
    }
    catch (const std::exception &)
    {
    }
    limit.restore();
    if (started)
    {
      break;
    }
    if (tlsConfigIsRefused(client))
    {
      ++failedAfterTransport;
    }
    else
    {
      ++failedBeforeTransport;
    }
    INFO("allowed descriptors: " << allowed);
    CHECK(client.getDnsServers() == expected);
  }
  CHECK(started);
  CHECK(failedBeforeTransport > 0);
  CHECK(failedAfterTransport > 0);
  WARN("failed before the transport ran: " << failedBeforeTransport
                                           << ", after: " << failedAfterTransport);
}
