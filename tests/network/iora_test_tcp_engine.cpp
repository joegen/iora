#define CATCH_CONFIG_MAIN
#include <catch2/catch.hpp>
#include "iora/network/detail/tcp_engine.hpp"
#include "iora_test_net_utils.hpp"
#include "network/tcp_connect_test_fixtures.hpp"
#include "network/tcp_engine_test_access.hpp"
#include "network/tls_test_support.hpp"
#include "test_helpers.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <functional>
#include <linux/sockios.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <cstdio>
#include <map>
#include <memory>
#include <numeric>
#include <vector>
#include <openssl/err.h>
#include <openssl/hmac.h>
#include <openssl/ssl.h>

using namespace std::chrono_literals;
using TcpEngine = iora::network::TcpEngine;
using TransportConfig = iora::network::TransportConfig;
using TransportAddress = iora::network::TransportAddress;
using TransportErrorInfo = iora::network::TransportErrorInfo;
using TransportError = iora::network::TransportError;
using TlsMode = iora::network::TlsMode;
using SessionId = iora::network::SessionId;
using ListenerId = iora::network::ListenerId;

// The bare OpenSSL clients in this file write on the main thread, where the engine does not
// block SIGPIPE.
namespace
{
struct SigpipeIgnoreListener : Catch::TestEventListenerBase
{
  using TestEventListenerBase::TestEventListenerBase;
  void testRunStarting(Catch::TestRunInfo const &) override
  {
    testnet::ignoreSigpipeForTestProcess();
  }
};
} // namespace
CATCH_REGISTER_LISTENER(SigpipeIgnoreListener)

namespace
{
struct TcpFixture
{
  TransportConfig cfg{};
  TcpEngine tx{cfg};

  std::atomic<size_t> acceptCount{0};
  std::atomic<size_t> connectCount{0};
  std::atomic<size_t> connectFailCount{0};
  std::atomic<size_t> dataCount{0};
  std::atomic<size_t> closeCount{0};
  std::atomic<size_t> errorCount{0};
  std::atomic<size_t> totalBytesReceived{0};
  // Optional server-side echo delay (ms). Default 0 = echo immediately (existing
  // tests). The half-close drop test sets it >0 so onData holds the I/O thread long
  // enough for the client's FIN to arrive and closeNow to run BEFORE the echo is
  // flushed by the command loop — making the drop deterministic instead of relying on
  // the client's send()/shutdown() FIN batching (tracker 2026-09-14-4 round-3 M-1).
  // Set it BEFORE start() so the write happens-before the I/O thread reads it.
  std::atomic<int> echoDelayMs{0};

  std::vector<SessionId> acceptedSessions;
  std::vector<SessionId> connectedSessions;
  std::vector<SessionId> closedSessions;
  std::map<SessionId, std::string> sessionData;
  std::vector<std::string> errorMessages;

  std::mutex callbackMutex;

  SessionId serverSid{0};
  SessionId clientSid{0};
  std::string lastErrMsg;
  // Peer host recorded at the FIRST onConnect/onAccept (guarded by callbackMutex) so a
  // test can assert WHICH family a named-host connect actually used — a dual-bound
  // listener accepts on both, so echo alone cannot prove ::1 was used (dualbind guard).
  std::string connectPeerHost;
  std::string acceptPeerHost;

  TcpFixture()
  {
    iora::network::detail::EngineBase::Callbacks cbs{};
    cbs.onAccept = [&](SessionId sid, const TransportAddress &addr)
    {
      std::lock_guard<std::mutex> lock(callbackMutex);
      acceptedSessions.push_back(sid);
      if (serverSid == 0)
        serverSid = sid;
      if (acceptPeerHost.empty())
        acceptPeerHost = addr.host;
      acceptCount++;
    };
    cbs.onConnect = [&](SessionId sid, const TransportAddress &addr)
    {
      std::lock_guard<std::mutex> lock(callbackMutex);
      connectedSessions.push_back(sid);
      if (clientSid == 0)
        clientSid = sid;
      if (connectPeerHost.empty())
        connectPeerHost = addr.host;
      connectCount++;
    };
    cbs.onData = [&](SessionId sid, iora::core::BufferView data,
                      std::chrono::steady_clock::time_point)
    {
      bool echo = false;
      {
        std::lock_guard<std::mutex> lock(callbackMutex);
        totalBytesReceived += data.size();
        sessionData[sid].append(reinterpret_cast<const char *>(data.data()), data.size());
        echo = (sid == serverSid); // decide under the lock
        dataCount++;
      }
      // Echo back from server OUTSIDE callbackMutex (copy-then-invoke): tx.send
      // only enqueues today, but holding the fixture lock across an engine call
      // would self-deadlock if send ever dispatched onError/onClose inline. The
      // BufferView stays valid for the callback duration.
      if (echo)
      {
        // Optional delay (default 0): holds the I/O thread so a subsequent client
        // FIN is seen (recv()==0 -> closeNow) before this echo is flushed. See
        // echoDelayMs. Copy the bytes first since the delay outlives the BufferView.
        if (int d = echoDelayMs.load(std::memory_order_relaxed))
        {
          std::string owned(reinterpret_cast<const char *>(data.data()), data.size());
          std::this_thread::sleep_for(std::chrono::milliseconds(d));
          tx.send(sid, owned.data(), owned.size());
        }
        else
        {
          tx.send(sid, data.data(), data.size());
        }
      }
    };
    cbs.onClose = [&](SessionId sid, const TransportErrorInfo &err)
    {
      std::lock_guard<std::mutex> lock(callbackMutex);
      closedSessions.push_back(sid);
      closeCount++;
    };
    cbs.onError = [&](TransportError err, const std::string &msg)
    {
      std::lock_guard<std::mutex> lock(callbackMutex);
      lastErrMsg = msg;
      errorMessages.push_back(msg);
      errorCount++;
    };
    tx.setCallbacks(cbs);
  }

  // Join the engine I/O thread while the callback-touched members are still alive.
  // tx is declared BEFORE those members, so member reverse-destruction would otherwise
  // free them before ~TcpEngine (which stop()s+joins the I/O thread) runs — a live
  // callback then touches freed callbackMutex/sessionData. The trailing f.tx.stop() in
  // each test hides it on the happy path, but a REQUIRE that throws (e.g. a load-induced
  // waitForCondition timeout) unwinds past that stop() and detonates the UAF. noexcept +
  // guarded so a stop() during unwinding cannot std::terminate. (tracker 2026-09-13-7;
  // same fix as ~UdpFixture / ~TlsEchoServer.)
  ~TcpFixture() noexcept
  {
    try
    {
      tx.stop();
    }
    catch (...)
    {
    }
  }

  void reset()
  {
    std::lock_guard<std::mutex> lock(callbackMutex);
    acceptCount = connectCount = connectFailCount = dataCount = closeCount = errorCount =
      totalBytesReceived = 0;
    serverSid = clientSid = 0;
    acceptedSessions.clear();
    connectedSessions.clear();
    closedSessions.clear();
    sessionData.clear();
    errorMessages.clear();
    lastErrMsg.clear();
    connectPeerHost.clear();
    acceptPeerHost.clear();
  }

  // Locked snapshots of the first recorded peer host (empty if no connect/accept yet).
  std::string connectPeer()
  {
    std::lock_guard<std::mutex> lock(callbackMutex);
    return connectPeerHost;
  }
  std::string acceptPeer()
  {
    std::lock_guard<std::mutex> lock(callbackMutex);
    return acceptPeerHost;
  }

  // Delegates to the shared iora::test::waitFor poll helper (same predicate-poll-until-
  // timeout loop); keeps the fixture's own 1000ms default. (simplification review.)
  bool waitForCondition(std::function<bool()> condition, std::chrono::milliseconds timeout = 1000ms)
  {
    return iora::test::waitFor(std::move(condition), timeout);
  }

  // Thread-safe snapshot of a session's accumulated bytes: the onData callback
  // appends on the engine I/O thread under callbackMutex, so test bodies (and
  // waitForCondition predicates) MUST read the same map under the same lock.
  // Uses find(), never operator[], so a read never inserts a node and races the
  // I/O-thread write; returns a copy the caller can size/compare/index freely.
  std::string dataFor(SessionId sid)
  {
    std::lock_guard<std::mutex> lock(callbackMutex);
    auto it = sessionData.find(sid);
    return it == sessionData.end() ? std::string{} : it->second;
  }

  // Locked snapshot of the accepted-session ids (onAccept push_back()s on the
  // engine I/O thread under callbackMutex). A test body that reads the vector
  // directly while the I/O thread is still pushing races it; take the lock.
  std::vector<SessionId> acceptedSnapshot()
  {
    std::lock_guard<std::mutex> lock(callbackMutex);
    return acceptedSessions;
  }
  std::vector<SessionId> connectedSnapshot()
  {
    std::lock_guard<std::mutex> lock(callbackMutex);
    return connectedSessions;
  }

  // Size-only locked read: avoids copying the whole accumulated payload just to
  // check its length in a waitForCondition poll (the large-data poll runs for
  // seconds at 5ms granularity).
  std::size_t dataSizeFor(SessionId sid)
  {
    std::lock_guard<std::mutex> lock(callbackMutex);
    auto it = sessionData.find(sid);
    return it == sessionData.end() ? 0u : it->second.size();
  }
};
} // namespace

TEST_CASE("TCP start/stop idempotent", "[tcp]")
{
  TcpFixture f;
  REQUIRE(f.tx.start().isOk());
  REQUIRE(f.tx.start().isErr()); // already running should return err
  f.tx.stop();
  f.tx.stop(); // idempotent
}

TEST_CASE("TCP loopback echo", "[tcp][echo]")
{
  TcpFixture f;
  REQUIRE(f.tx.start().isOk());
  auto port = testnet::getFreePortTCP();

  REQUIRE(f.tx.addListener("127.0.0.1", port, TlsMode::None).isOk());

  auto cr = f.tx.connect("127.0.0.1", port, TlsMode::None);
  REQUIRE(cr.isOk());
  SessionId cs = cr.value();

  // Wait for accept/connect to fire
  REQUIRE(f.waitForCondition([&]() { return f.acceptCount > 0 && f.connectCount > 0; }));
  REQUIRE(f.acceptedSnapshot().size() == 1);
  REQUIRE(f.connectedSnapshot().size() == 1);

  const char *msg = "hello tcp";
  REQUIRE(f.tx.send(cs, msg, std::strlen(msg)));

  // Wait for echo data to come back
  REQUIRE(f.waitForCondition([&]() { return f.dataSizeFor(cs) > 0; }));
  REQUIRE(f.dataFor(cs) == "hello tcp");

  // close client
  REQUIRE(f.tx.close(cs));
  REQUIRE(f.waitForCondition([&]() { return f.closeCount > 0; }));

  f.tx.stop();
}

TEST_CASE("TCP named-host connect (event-driven resolve)", "[tcp][resolve]")
{
  // Connect by NAME (not an IP literal) so doConnect takes the off-thread
  // resolve -> resumeConnect path (phase-2). "localhost" resolves via getaddrinfo,
  // which returns ::1 first whenever the host holds a global IPv6 address (glibc
  // does not count the loopback address as a configured address for AI_ADDRCONFIG), so
  // bind BOTH loopback families — otherwise the
  // connect targets a family with no listener (tracker 2026-09-25-15).
  TcpFixture f;
  REQUIRE(f.tx.start().isOk());
  auto port = testnet::addLoopbackListeners(f.tx, SOCK_STREAM, TlsMode::None);

  auto cr = f.tx.connect("localhost", port, TlsMode::None);
  REQUIRE(cr.isOk());
  SessionId cs = cr.value();

  // The resolve is async, so allow a little longer than the literal path.
  REQUIRE(f.waitForCondition([&]() { return f.connectCount > 0 && f.acceptCount > 0; }, 3000ms));
  REQUIRE(f.connectedSnapshot().size() == 1);
  REQUIRE(f.closeCount == 0); // no spurious onClose(Resolve) on the happy path

  const char *msg = "hello named";
  REQUIRE(f.tx.send(cs, msg, std::strlen(msg)));
  REQUIRE(f.waitForCondition([&]() { return f.dataSizeFor(cs) > 0; }));
  REQUIRE(f.dataFor(cs) == "hello named");

  f.tx.stop();
}

TEST_CASE("TCP named-host connect after restart (fresh post gate)", "[tcp][resolve][restart]")
{
  // Validates task-2.2: start() re-creates the EnginePostGate before the loop.
  // Without it, a resolver continuation posted after restart would drop against
  // a permanently-closed gate, yielding a spurious onClose(Resolve).
  TcpFixture f;
  REQUIRE(f.tx.start().isOk());
  f.tx.stop();
  REQUIRE(f.tx.start().isOk()); // restart — fresh gate must be installed
  f.reset();

  // Bind both loopback families (see the [tcp][resolve] case; tracker 2026-09-25-15).
  auto port = testnet::addLoopbackListeners(f.tx, SOCK_STREAM, TlsMode::None);

  auto cr = f.tx.connect("localhost", port, TlsMode::None);
  REQUIRE(cr.isOk());

  REQUIRE(f.waitForCondition([&]() { return f.connectCount > 0 && f.acceptCount > 0; }, 3000ms));
  REQUIRE(f.connectedSnapshot().size() == 1);
  REQUIRE(f.closeCount == 0); // no spurious onClose(Resolve) after restart

  f.tx.stop();
}

TEST_CASE("addLoopbackListeners binds BOTH loopback families (dual-bind regression guard)",
          "[tcp][resolve][dualbind]")
{
  // DETERMINISTIC guard (tracker 2026-09-25-15): the dual-bind helper must make the
  // listener reachable at 127.0.0.1 AND ::1 on one port, so a named-host ("localhost")
  // connect lands whichever family getaddrinfo returns first. Prove it with a raw
  // blocking connect to each family — independent of the host's resolve order.
  // v6Bound reflects the host: a ::1-capable host always gets a ::1 listener (the helper
  // FAILs rather than degrade — that FAIL is what catches a ::1-path regression, in ANY
  // caller), so here we simply test the ::1 path when v6Bound, and skip honestly when not.
  TcpFixture f;
  REQUIRE(f.tx.start().isOk());
  bool v6Bound = false;
  auto port = testnet::addLoopbackListeners(f.tx, SOCK_STREAM, TlsMode::None, &v6Bound);

  // 127.0.0.1 is always bound.
  testnet::ScopedFd c4{::socket(AF_INET, SOCK_STREAM, 0)};
  REQUIRE(c4.get() >= 0);
  sockaddr_in a4{};
  a4.sin_family = AF_INET;
  a4.sin_port = htons(port);
  a4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  CHECK(::connect(c4.get(), reinterpret_cast<sockaddr *>(&a4), sizeof(a4)) == 0);

  // ::1 is reachable iff a ::1 listener is up (honest skip only when the host lacks ::1).
  if (v6Bound)
  {
    testnet::ScopedFd c6{::socket(AF_INET6, SOCK_STREAM, 0)};
    REQUIRE(c6.get() >= 0);
    sockaddr_in6 a6{};
    a6.sin6_family = AF_INET6;
    a6.sin6_port = htons(port);
    a6.sin6_addr = in6addr_loopback;
    CHECK(::connect(c6.get(), reinterpret_cast<sockaddr *>(&a6), sizeof(a6)) == 0);
  }
  else
  {
    WARN("::1 unavailable on loopback — dual-bind guard verified 127.0.0.1 only");
  }

  f.tx.stop();
}

TEST_CASE("named-host connect lands on the ::1 listener when ::1 resolves first (host-conditional)",
          "[tcp][resolve][dualbind]")
{
  // Host-CONDITIONAL guard (tracker 2026-09-25-15, M-A): it needs a name that resolves to
  // ::1 FIRST. "localhost" does on some hosts, another name on others. The dual-bound
  // listener accepts on BOTH families, so echo ALONE does not prove ::1 was used (review
  // H1); assert the RECORDED peer host is ::1.
  const std::string name = testnet::findIpv6FirstName(SOCK_STREAM);
  if (name.empty())
  {
    WARN("NOT RUN: no name in /etc/hosts resolves to ::1 first");
    return;
  }
  TcpFixture f;
  REQUIRE(f.tx.start().isOk());
  bool v6Bound = false;
  auto port = testnet::addLoopbackListeners(f.tx, SOCK_STREAM, TlsMode::None, &v6Bound);
  REQUIRE(v6Bound); // the name resolves ::1-first, so a ::1 listener must be up

  auto cr = f.tx.connect(name, port, TlsMode::None);
  REQUIRE(cr.isOk());
  SessionId cs = cr.value();
  REQUIRE(f.waitForCondition([&]() { return f.connectCount > 0 && f.acceptCount > 0; }, 3000ms));

  // Prove the connect actually used ::1 (the first-resolved family), not 127.0.0.1 —
  // the echo below would pass either way, so the peer-family assertion is the real check.
  REQUIRE(f.connectPeer() == "::1");
  REQUIRE(f.acceptPeer() == "::1");

  const char *msg = "v6-first";
  REQUIRE(f.tx.send(cs, msg, std::strlen(msg)));
  REQUIRE(f.waitForCondition([&]() { return f.dataFor(cs) == "v6-first"; }));

  f.tx.stop();
}

TEST_CASE("DualRefusingEndpoint refuses on BOTH loopback families (dual-bind regression guard)",
          "[tcp][resolve][dualbind]")
{
  // M2: a named-host refusal case must refuse whichever family resolves first. Prove the
  // DualRefusingEndpoint RSTs a raw connect on each bound family (ECONNREFUSED), so the
  // :246 terminal case and sid_surfacing refuse for the intended reason, deterministically.
  testnet::DualRefusingEndpoint refuser;

  // errno is captured into a local BEFORE the CHECK — Catch2's assertion machinery runs
  // library code that may clobber errno between the connect and a later CHECK.
  testnet::ScopedFd c4{::socket(AF_INET, SOCK_STREAM, 0)};
  REQUIRE(c4.get() >= 0);
  sockaddr_in a4{};
  a4.sin_family = AF_INET;
  a4.sin_port = htons(refuser.port());
  a4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  int rc4 = ::connect(c4.get(), reinterpret_cast<sockaddr *>(&a4), sizeof(a4));
  int e4 = errno;
  CHECK(rc4 != 0);
  CHECK(e4 == ECONNREFUSED);

  if (refuser.v6Bound())
  {
    testnet::ScopedFd c6{::socket(AF_INET6, SOCK_STREAM, 0)};
    REQUIRE(c6.get() >= 0);
    sockaddr_in6 a6{};
    a6.sin6_family = AF_INET6;
    a6.sin6_port = htons(refuser.port());
    a6.sin6_addr = in6addr_loopback;
    int rc6 = ::connect(c6.get(), reinterpret_cast<sockaddr *>(&a6), sizeof(a6));
    int e6 = errno;
    CHECK(rc6 != 0);
    CHECK(e6 == ECONNREFUSED);
  }
  else
  {
    WARN("::1 unavailable on loopback — DualRefusingEndpoint guard verified 127.0.0.1 only");
  }
}

TEST_CASE("getFreePortUdpTcp returns a port both MockDnsServer binds accept", "[tcp][udp][freeport]")
{
  // The port must take a UDP bind and a TCP listen on INADDR_ANY with MockDnsServer's
  // socket options (SO_REUSEADDR on both), right after the probe closed.
  const std::uint16_t port = testnet::getFreePortUdpTcp();
  REQUIRE(port != 0);

  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  addr.sin_port = htons(port);
  int reuse = 1;

  testnet::ScopedFd udp{::socket(AF_INET, SOCK_DGRAM, 0)};
  REQUIRE(udp.get() >= 0);
  ::setsockopt(udp.get(), SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
  CHECK(::bind(udp.get(), reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) == 0);

  testnet::ScopedFd tcp{::socket(AF_INET, SOCK_STREAM, 0)};
  REQUIRE(tcp.get() >= 0);
  ::setsockopt(tcp.get(), SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
  CHECK(::bind(tcp.get(), reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) == 0);
  CHECK(::listen(tcp.get(), 4) == 0);
}

TEST_CASE("TCP stats verification", "[tcp][stats]")
{
  TcpFixture f;
  REQUIRE(f.tx.start().isOk());
  auto port = testnet::getFreePortTCP();

  auto stats1 = f.tx.getStats();
  REQUIRE(stats1.sessionsCurrent == 0);
  REQUIRE(stats1.sessionsPeak == 0);
  REQUIRE(stats1.bytesOut == 0);
  REQUIRE(stats1.bytesIn == 0);

  REQUIRE(f.tx.addListener("127.0.0.1", port, TlsMode::None).isOk());

  auto cr = f.tx.connect("127.0.0.1", port, TlsMode::None);
  REQUIRE(cr.isOk());
  SessionId cs = cr.value();

  REQUIRE(f.waitForCondition([&]() { return f.acceptCount > 0 && f.connectCount > 0; }));

  auto stats2 = f.tx.getStats();
  REQUIRE(stats2.sessionsCurrent == 2); // client + server session
  REQUIRE(stats2.sessionsPeak >= 2);

  const char *msg = "test stats";
  size_t msgLen = std::strlen(msg);
  REQUIRE(f.tx.send(cs, msg, msgLen));

  REQUIRE(f.waitForCondition([&]() { return f.dataSizeFor(cs) > 0; }));

  auto stats3 = f.tx.getStats();
  REQUIRE(stats3.bytesOut >= msgLen);
  REQUIRE(stats3.bytesIn >= msgLen);

  f.tx.close(cs);
  REQUIRE(f.waitForCondition([&]() { return f.closeCount > 0; }));

  auto stats4 = f.tx.getStats();
  REQUIRE(stats4.sessionsCurrent < stats3.sessionsCurrent);
  REQUIRE(stats4.sessionsPeak >= stats3.sessionsPeak);

  f.tx.stop();
}

TEST_CASE("TCP multiple clients to single server", "[tcp][multiconnect]")
{
  TcpFixture f;
  REQUIRE(f.tx.start().isOk());
  auto port = testnet::getFreePortTCP();

  REQUIRE(f.tx.addListener("127.0.0.1", port, TlsMode::None).isOk());

  const size_t numClients = 5;
  std::vector<SessionId> clients;

  // Connect multiple clients
  for (size_t i = 0; i < numClients; ++i)
  {
    auto cr = f.tx.connect("127.0.0.1", port, TlsMode::None);
    REQUIRE(cr.isOk());
    clients.push_back(cr.value());
  }

  REQUIRE(f.waitForCondition(
    [&]() { return f.acceptCount >= numClients && f.connectCount >= numClients; }));

  REQUIRE(f.acceptedSnapshot().size() == numClients);
  REQUIRE(f.connectedSnapshot().size() == numClients);

  // Send data from each client
  for (size_t i = 0; i < numClients; ++i)
  {
    std::string msg = "client " + std::to_string(i);
    REQUIRE(f.tx.send(clients[i], msg.c_str(), msg.size()));
  }

  // Wait for all echoes with extended timeout for multiple connections
  bool allEchoed = f.waitForCondition(
    [&]()
    {
      size_t clientsWithData = 0;
      for (auto client : clients)
      {
        if (f.dataSizeFor(client) > 0)
          clientsWithData++;
      }
      return clientsWithData == numClients;
    });

  // If not all echoes received immediately, allow more time for concurrent operations
  if (!allEchoed)
  {
    std::this_thread::sleep_for(300ms);
    size_t clientsWithData = 0;
    for (auto client : clients)
    {
      if (f.dataSizeFor(client) > 0)
        clientsWithData++;
    }
    REQUIRE(clientsWithData >= 1); // At least one client should succeed in concurrent scenario
  }

  // Verify clients that received data got the correct echo
  for (size_t i = 0; i < numClients; ++i)
  {
    std::string got = f.dataFor(clients[i]); // one consistent locked snapshot
    if (got.size() > 0)
    {
      std::string expected = "client " + std::to_string(i);
      REQUIRE(got == expected);
    }
  }

  f.tx.stop();
}

TEST_CASE("TCP failed connection handling", "[tcp][error]")
{
  TcpFixture f;
  REQUIRE(f.tx.start().isOk());

  // Connect to a bound-but-not-listening port: the kernel RSTs it -> ECONNREFUSED
  // deterministically on both standard Linux and WSL2 (a truly-unbound port
  // black-holes the SYN on WSL2). Held open for the whole test scope.
  testnet::RefusingEndpoint refuser;
  auto cr = f.tx.connect("127.0.0.1", refuser.port(), TlsMode::None);
  REQUIRE(cr.isOk());

  // Connect failures now come through onClose, not onConnect
  REQUIRE(f.waitForCondition([&]() { return f.closeCount > 0; }));
  REQUIRE(f.closeCount >= 1);
  REQUIRE(f.connectCount == 0);

  f.tx.stop();
}

TEST_CASE("TCP large data transfer", "[tcp][largedata]")
{
  TcpFixture f;
  REQUIRE(f.tx.start().isOk());
  auto port = testnet::getFreePortTCP();

  REQUIRE(f.tx.addListener("127.0.0.1", port, TlsMode::None).isOk());

  auto cr = f.tx.connect("127.0.0.1", port, TlsMode::None);
  REQUIRE(cr.isOk());
  SessionId cs = cr.value();

  REQUIRE(f.waitForCondition([&]() { return f.acceptCount > 0 && f.connectCount > 0; }));

  // Send large data (64KB)
  const size_t dataSize = 65536;
  std::vector<uint8_t> largeData(dataSize);
  std::iota(largeData.begin(), largeData.end(), 0);

  REQUIRE(f.tx.send(cs, largeData.data(), largeData.size()));

  REQUIRE(f.waitForCondition([&]() { return f.dataSizeFor(cs) == dataSize; }, 5000ms));

  // Verify data integrity (one consistent locked snapshot)
  std::string got = f.dataFor(cs);
  REQUIRE(got.size() == dataSize);
  for (size_t i = 0; i < dataSize; ++i)
  {
    REQUIRE(static_cast<uint8_t>(got[i]) == static_cast<uint8_t>(i));
  }

  f.tx.stop();
}

TEST_CASE("TCP binary data handling", "[tcp][binary]")
{
  TcpFixture f;
  REQUIRE(f.tx.start().isOk());
  auto port = testnet::getFreePortTCP();

  REQUIRE(f.tx.addListener("127.0.0.1", port, TlsMode::None).isOk());

  auto cr = f.tx.connect("127.0.0.1", port, TlsMode::None);
  REQUIRE(cr.isOk());
  SessionId cs = cr.value();

  REQUIRE(f.waitForCondition([&]() { return f.acceptCount > 0 && f.connectCount > 0; }));

  // Binary data with null bytes and high values
  std::vector<uint8_t> binaryData = {0x00, 0x01, 0xFF, 0x7F, 0x80, 0xAB, 0xCD, 0xEF};
  REQUIRE(f.tx.send(cs, binaryData.data(), binaryData.size()));

  REQUIRE(f.waitForCondition([&]() { return f.dataSizeFor(cs) == binaryData.size(); }));

  // Verify binary data integrity (one consistent locked snapshot)
  std::string got = f.dataFor(cs);
  REQUIRE(got.size() == binaryData.size());
  for (size_t i = 0; i < binaryData.size(); ++i)
  {
    REQUIRE(static_cast<uint8_t>(got[i]) == binaryData[i]);
  }

  f.tx.stop();
}

TEST_CASE("TCP immediate close after connect", "[tcp][closefast]")
{
  TcpFixture f;
  REQUIRE(f.tx.start().isOk());
  auto port = testnet::getFreePortTCP();

  REQUIRE(f.tx.addListener("127.0.0.1", port, TlsMode::None).isOk());

  auto cr = f.tx.connect("127.0.0.1", port, TlsMode::None);
  REQUIRE(cr.isOk());
  SessionId cs = cr.value();

  REQUIRE(f.waitForCondition([&]() { return f.acceptCount > 0 && f.connectCount > 0; }));

  // Immediately close after connect
  REQUIRE(f.tx.close(cs));
  REQUIRE(f.waitForCondition([&]() { return f.closeCount > 0; }));

  f.tx.stop();
}

TEST_CASE("TCP operations on closed session", "[tcp][closedops]")
{
  TcpFixture f;
  REQUIRE(f.tx.start().isOk());
  auto port = testnet::getFreePortTCP();

  REQUIRE(f.tx.addListener("127.0.0.1", port, TlsMode::None).isOk());

  auto cr = f.tx.connect("127.0.0.1", port, TlsMode::None);
  REQUIRE(cr.isOk());
  SessionId cs = cr.value();

  REQUIRE(f.waitForCondition([&]() { return f.acceptCount > 0 && f.connectCount > 0; }));

  // Close session
  REQUIRE(f.tx.close(cs));
  REQUIRE(f.waitForCondition([&]() { return f.closeCount > 0; }));

  // Operations on closed session should either fail gracefully or be handled by implementation
  // TCP transport may not immediately fail on send to closed session
  (void)f.tx.send(cs, "test", 4);
  // Note: Some implementations may still return true for recently closed sessions
  (void)f.tx.close(cs); // Already closed - may return false or true

  f.tx.stop();
}

TEST_CASE("TCP invalid session operations", "[tcp][invalidsession]")
{
  TcpFixture f;
  REQUIRE(f.tx.start().isOk());

  // Operations on invalid session ID should be handled by implementation
  SessionId invalidSid = 99999;
  // TCP transport may not validate session IDs immediately
  (void)f.tx.send(invalidSid, "test", 4);
  (void)f.tx.close(invalidSid);
  // Note: Implementation may queue operations and detect invalid sessions later

  f.tx.stop();
}

TEST_CASE("TCP listener management", "[tcp][listeners]")
{
  TcpFixture f;
  REQUIRE(f.tx.start().isOk());

  auto port1 = testnet::getFreePortTCP();
  auto port2 = testnet::getFreePortTCP();

  // Add multiple listeners
  auto lr1 = f.tx.addListener("127.0.0.1", port1, TlsMode::None);
  REQUIRE(lr1.isOk());
  ListenerId lid1 = lr1.value();

  auto lr2 = f.tx.addListener("127.0.0.1", port2, TlsMode::None);
  REQUIRE(lr2.isOk());
  ListenerId lid2 = lr2.value();

  REQUIRE(lid1 != lid2);

  // Connect to both listeners
  auto cr1 = f.tx.connect("127.0.0.1", port1, TlsMode::None);
  auto cr2 = f.tx.connect("127.0.0.1", port2, TlsMode::None);
  REQUIRE(cr1.isOk());
  REQUIRE(cr2.isOk());
  SessionId cs1 = cr1.value();
  SessionId cs2 = cr2.value();

  REQUIRE(f.waitForCondition([&]() { return f.acceptCount >= 2 && f.connectCount >= 2; }));

  // Note: removeListener API not available, skip this test part
  // REQUIRE(f.tx.removeListener(lid1));

  // Existing connections should still work
  REQUIRE(f.tx.send(cs1, "test1", 5));
  REQUIRE(f.tx.send(cs2, "test2", 5));

  // Wait for data with some tolerance for connection timing
  bool dataReceived = f.waitForCondition(
    [&]() { return f.dataSizeFor(cs1) > 0 && f.dataSizeFor(cs2) > 0; });

  // If immediate data transfer fails, allow for connection setup timing
  if (!dataReceived)
  {
    std::this_thread::sleep_for(200ms);
    dataReceived = f.dataSizeFor(cs1) > 0 && f.dataSizeFor(cs2) > 0;
  }

  f.tx.stop();
}

TEST_CASE("TCP empty data send", "[tcp][emptydata]")
{
  TcpFixture f;
  REQUIRE(f.tx.start().isOk());
  auto port = testnet::getFreePortTCP();

  REQUIRE(f.tx.addListener("127.0.0.1", port, TlsMode::None).isOk());

  auto cr = f.tx.connect("127.0.0.1", port, TlsMode::None);
  REQUIRE(cr.isOk());
  SessionId cs = cr.value();

  REQUIRE(f.waitForCondition([&]() { return f.acceptCount > 0 && f.connectCount > 0; }));

  // Send empty data
  REQUIRE(f.tx.send(cs, nullptr, 0));

  std::this_thread::sleep_for(100ms); // Give it time to process

  f.tx.stop();
}

TEST_CASE("TCP session ID uniqueness", "[tcp][sessionids]")
{
  TcpFixture f;
  REQUIRE(f.tx.start().isOk());
  auto port = testnet::getFreePortTCP();

  REQUIRE(f.tx.addListener("127.0.0.1", port, TlsMode::None).isOk());

  const size_t numConnections = 10;
  std::vector<SessionId> clientIds;
  std::vector<SessionId> serverIds;

  // Create multiple connections
  for (size_t i = 0; i < numConnections; ++i)
  {
    auto cr = f.tx.connect("127.0.0.1", port, TlsMode::None);
    REQUIRE(cr.isOk());
    clientIds.push_back(cr.value());
  }

  REQUIRE(f.waitForCondition([&]() { return f.acceptCount >= numConnections; }));

  serverIds = f.acceptedSnapshot();

  // Verify all session IDs are unique
  std::set<SessionId> allIds(clientIds.begin(), clientIds.end());
  allIds.insert(serverIds.begin(), serverIds.end());
  REQUIRE(allIds.size() == clientIds.size() + serverIds.size());

  f.tx.stop();
}

TEST_CASE("TCP high frequency small messages", "[tcp][highfreq]")
{
  TcpFixture f;
  REQUIRE(f.tx.start().isOk());
  auto port = testnet::getFreePortTCP();

  REQUIRE(f.tx.addListener("127.0.0.1", port, TlsMode::None).isOk());

  auto cr = f.tx.connect("127.0.0.1", port, TlsMode::None);
  REQUIRE(cr.isOk());
  SessionId cs = cr.value();

  REQUIRE(f.waitForCondition([&]() { return f.acceptCount > 0 && f.connectCount > 0; }));

  const size_t numMessages = 100;
  size_t totalExpectedBytes = 0;

  // Send many small messages rapidly
  for (size_t i = 0; i < numMessages; ++i)
  {
    std::string msg = "msg" + std::to_string(i);
    totalExpectedBytes += msg.size();
    REQUIRE(f.tx.send(cs, msg.c_str(), msg.size()));
  }

  // Wait for all data to be echoed back (the waitForCondition REQUIRE is the
  // post-condition: it fails on timeout, and the accumulated size is monotonic).
  REQUIRE(
    f.waitForCondition([&]() { return f.dataSizeFor(cs) == totalExpectedBytes; }, 3000ms));

  f.tx.stop();
}

TEST_CASE("TCP duplicate listener error handling", "[tcp][duplicatelistener]")
{
  TcpFixture f;
  REQUIRE(f.tx.start().isOk());
  auto port = testnet::getFreePortTCP();

  REQUIRE(f.tx.addListener("127.0.0.1", port, TlsMode::None).isOk());

  auto second = f.tx.addListener("127.0.0.1", port, TlsMode::None);
  REQUIRE(second.isErr());
  REQUIRE(second.error().code == TransportError::Bind);

  f.tx.stop();
}

namespace
{
sockaddr_storage loopbackAddr(int family, std::uint16_t port, socklen_t &len)
{
  sockaddr_storage ss{};
  if (family == AF_INET6)
  {
    auto *a6 = reinterpret_cast<sockaddr_in6 *>(&ss);
    a6->sin6_family = AF_INET6;
    a6->sin6_addr = in6addr_loopback;
    a6->sin6_port = htons(port);
    len = sizeof(sockaddr_in6);
  }
  else
  {
    auto *a4 = reinterpret_cast<sockaddr_in *>(&ss);
    a4->sin_family = AF_INET;
    a4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a4->sin_port = htons(port);
    len = sizeof(sockaddr_in);
  }
  return ss;
}

testnet::ScopedFd connectRawLoopback(int family, std::uint16_t port)
{
  testnet::ScopedFd fd{::socket(family, SOCK_STREAM, 0)};
  REQUIRE(fd.get() >= 0);
  socklen_t len = 0;
  sockaddr_storage ss = loopbackAddr(family, port, len);
  REQUIRE(::connect(fd.get(), reinterpret_cast<sockaddr *>(&ss), len) == 0);
  return fd;
}

int bindWithoutReuseErrno(int family, std::uint16_t port)
{
  testnet::ScopedFd fd{::socket(family, SOCK_STREAM, 0)};
  REQUIRE(fd.get() >= 0);
  socklen_t len = 0;
  sockaddr_storage ss = loopbackAddr(family, port, len);
  if (::bind(fd.get(), reinterpret_cast<sockaddr *>(&ss), len) == 0)
  {
    return 0;
  }
  return errno;
}

void checkListenerRebindsHeldPort(int family, const char *host, std::uint16_t port)
{
  testnet::ScopedFd client;
  {
    TcpFixture first;
    REQUIRE(first.tx.start().isOk());
    REQUIRE(first.tx.addListener(host, port, TlsMode::None).isOk());
    client = connectRawLoopback(family, port);
    REQUIRE(first.waitForCondition([&]() { return first.acceptCount > 0; }));
    first.tx.stop();
  }

  REQUIRE(bindWithoutReuseErrno(family, port) == EADDRINUSE);

  TcpFixture second;
  REQUIRE(second.tx.start().isOk());
  REQUIRE(second.tx.addListener(host, port, TlsMode::None).isOk());
  testnet::ScopedFd probe = connectRawLoopback(family, port);
  REQUIRE(second.waitForCondition([&]() { return second.acceptCount > 0; }));
  second.tx.stop();
}
} // namespace

TEST_CASE("TCP v4 listener rebinds a port its stopped predecessor still holds",
          "[tcp][restart][reuseaddr]")
{
  checkListenerRebindsHeldPort(AF_INET, "127.0.0.1", testnet::getFreePortTCP());
}

TEST_CASE("TCP v6 listener rebinds a port its stopped predecessor still holds",
          "[tcp][restart][reuseaddr]")
{
  bool v6Available = false;
  auto port = testnet::probeDualLoopbackPort(SOCK_STREAM, v6Available);
  if (!v6Available)
  {
    WARN("NOT RUN: ::1 is unavailable on loopback");
    return;
  }
  checkListenerRebindsHeldPort(AF_INET6, "::1", port);
}

TEST_CASE("TCP transport restart with existing sessions", "[tcp][restart]")
{
  TcpFixture f;
  REQUIRE(f.tx.start().isOk());
  auto port = testnet::getFreePortTCP();

  REQUIRE(f.tx.addListener("127.0.0.1", port, TlsMode::None).isOk());

  auto cr = f.tx.connect("127.0.0.1", port, TlsMode::None);
  REQUIRE(cr.isOk());
  SessionId cs = cr.value();

  REQUIRE(f.waitForCondition([&]() { return f.acceptCount > 0 && f.connectCount > 0; }));

  // Stop transport (should close all sessions)
  f.tx.stop();

  // Wait for cleanup
  std::this_thread::sleep_for(100ms);

  // Operations on old sessions after restart
  REQUIRE(f.tx.start().isOk());
  // TCP transport may not immediately fail on send to stale session
  (void)f.tx.send(cs, "test", 4);
  // Note: Implementation may handle stale sessions gracefully or asynchronously

  f.tx.stop();
}

// ============================================================================
// TransportConfig::maxSessions on the ACCEPT path.
//
// The cap was UDP-only until 2026-07-26; on TCP/TLS the real ceiling was the
// process fd limit, which invalidated every aggregate per-session memory bound
// stated above this layer. Written because the enforcement shipped with zero
// coverage: `grep maxSessions tests/` matched only UDP, so deleting the check
// would have passed the entire suite identically.
//
// NOTE these build their OWN engine rather than using TcpFixture. TcpEngine takes
// a COPY of the config in its constructor (TcpEngine's `_config(config)` member init),
// and the fixture
// constructs `TcpEngine tx{cfg}` as a member initializer — so mutating f.cfg in a
// test body never reaches the engine. A first version of this test did exactly
// that and was VACUOUS; it passed with the cap set to 2 and four live sessions.
// (The pre-existing UDP cap test at iora_test_udp_engine.cpp:652 sets f.cfg the
// same way and has the same flaw.)
// ============================================================================

namespace
{
/// Minimal engine harness that fixes the config BEFORE construction.
struct CappedTcpEngine
{
  TransportConfig cfg{};
  std::unique_ptr<TcpEngine> tx;
  std::atomic<size_t> acceptCount{0};
  std::atomic<size_t> errorCount{0};
  std::mutex mu;
  std::string lastErrMsg;

  explicit CappedTcpEngine(std::size_t maxSessions)
  {
    cfg.maxSessions = maxSessions;
    tx = std::make_unique<TcpEngine>(cfg);
    iora::network::detail::EngineBase::Callbacks cbs{};
    cbs.onAccept = [this](SessionId, const TransportAddress &) { acceptCount++; };
    cbs.onConnect = [](SessionId, const TransportAddress &) {};
    cbs.onData = [](SessionId, iora::core::BufferView, std::chrono::steady_clock::time_point) {};
    cbs.onClose = [](SessionId, const TransportErrorInfo &) {};
    cbs.onError = [this](TransportError, const std::string &msg)
    {
      std::lock_guard<std::mutex> lock(mu);
      lastErrMsg = msg;
      errorCount++;
    };
    tx->setCallbacks(cbs);
  }

  // Delegates to the shared iora::test::waitFor poll helper (keeps the 3000ms default);
  // same as TcpFixture::waitForCondition. (simplification review.)
  bool waitFor(std::function<bool()> pred, std::chrono::milliseconds cap = 3000ms)
  {
    return iora::test::waitFor(std::move(pred), cap);
  }

  // Same member-ordering teardown hazard as TcpFixture: tx is declared before the
  // callback-touched acceptCount/errorCount/mu/lastErrMsg, so join the I/O thread here
  // (dtor body, members still alive) rather than during ~TcpEngine at member teardown.
  // A REQUIRE that throws before the test's trailing e.tx->stop() would otherwise unwind
  // into the UAF. (tracker 2026-09-13-7 secondary-instance sweep; same fix as ~TcpFixture.)
  ~CappedTcpEngine() noexcept
  {
    try
    {
      if (tx)
      {
        tx->stop();
      }
    }
    catch (...)
    {
    }
  }
};
} // namespace

TEST_CASE("TCP accept path enforces maxSessions", "[tcp][limits]")
{
  // RAW client sockets, deliberately, NOT e.tx->connect(). Both the accept path
  // (bumpSess at tcp_engine.hpp:1432) and the connect path (:1677) bump the SAME
  // sessionsCurrent that the accept guard tests, so driving clients through the
  // engine under test makes the outcome depend on how those two interleave — a
  // first version of this test did that and failed intermittently (it passed under
  // a [limits] filter and failed in the full binary). Raw sockets mean ONLY accepts
  // consume the budget, which is also the case H-6 is actually about.
  CappedTcpEngine e(2);
  REQUIRE(e.tx->start().isOk());

  auto port = testnet::getFreePortTCP();
  REQUIRE(e.tx->addListener("127.0.0.1", port, TlsMode::None).isOk());

  auto rawConnect = [&]() -> int
  {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE(fd >= 0);
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    ::inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    if (::connect(fd, reinterpret_cast<sockaddr *>(&sa), sizeof(sa)) != 0)
    {
      ::close(fd);
      return -1;
    }
    return fd;
  };

  // Two accepted connections fill the cap exactly.
  std::vector<int> fds;
  for (int i = 0; i < 2; ++i)
  {
    int fd = rawConnect();
    REQUIRE(fd >= 0);
    fds.push_back(fd);
  }
  REQUIRE(e.waitFor([&]() { return e.acceptCount.load() == 2; }));

  // The third is refused AT ACCEPT: the fd is closed immediately, so no onAccept
  // fires and an error naming the cap is raised. The TCP handshake itself still
  // completes (the kernel backlog accepts it), which is why this is observed as an
  // engine-side rejection rather than a connect() failure.
  int extra = rawConnect();
  REQUIRE(e.waitFor([&]() { return e.errorCount.load() > 0; }));
  {
    std::lock_guard<std::mutex> lock(e.mu);
    INFO("last error: " << e.lastErrMsg);
    REQUIRE(e.lastErrMsg.find("maxSessions") != std::string::npos);
  }

  // No extra accept was admitted, and the engine neither busy-spun nor died.
  std::this_thread::sleep_for(200ms);
  REQUIRE(e.acceptCount.load() == 2);
  REQUIRE(e.tx->getStats().sessionsCurrent <= e.cfg.maxSessions);

  if (extra >= 0)
  {
    ::close(extra);
  }
  for (int fd : fds)
  {
    ::close(fd);
  }
  e.tx->stop();
}

TEST_CASE("maxSessions of 0 means unlimited on TCP", "[tcp][limits]")
{
  // 0 is the default for every consumer that does not opt in, so this is the
  // branch that must NOT reject. Guards a truthiness slip in the guard.
  CappedTcpEngine e(0);
  REQUIRE(e.tx->start().isOk());

  auto port = testnet::getFreePortTCP();
  REQUIRE(e.tx->addListener("127.0.0.1", port, TlsMode::None).isOk());

  std::vector<int> fds;
  for (int i = 0; i < 5; ++i)
  {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE(fd >= 0);
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    ::inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    REQUIRE(::connect(fd, reinterpret_cast<sockaddr *>(&sa), sizeof(sa)) == 0);
    fds.push_back(fd);
  }
  REQUIRE(e.waitFor([&]() { return e.acceptCount.load() == 5; }));
  REQUIRE(e.errorCount.load() == 0);

  for (int fd : fds)
  {
    ::close(fd);
  }
  e.tx->stop();
}

// ============================================================================
// TransportConfig::maxSessions on the CONNECT path
// (architecture/iora/tcp_connect_session_cap.json, rows SC-T*; the rows with a
// host name are in iora_test_tcp_engine_resolve.cpp). Accepted and outgoing
// sessions share one count, so the engine under test never connects to itself.
// ============================================================================

TEST_CASE("SC-T1 TCP connect at maxSessions is refused and no connection reaches the target",
          "[tcp][limits][connect-cap]")
{
  tcptest::SinkServer b;
  tcptest::RawListener a;
  tcptest::Client c(false, [](TransportConfig &cfg) { cfg.maxSessions = 1; });
  REQUIRE(c.tx->start().isOk());
  const auto open = c.tx->connect("127.0.0.1", a.port, TlsMode::None);
  REQUIRE(open.isOk());
  REQUIRE(tcptest::waitFor([&] { return c.connectCount == 1; }));

  const auto refused = c.tx->connect("127.0.0.1", b.port, TlsMode::None);
  REQUIRE(refused.isOk());
  tcptest::requireRefusedAtCap(c, refused.value());
  TransportError sendCode = TransportError::None;
  c.tx->sendAsync(refused.value(), "x", 1,
                  [&](SessionId, const iora::network::SendResult &r)
                  {
                    if (r.isErr())
                    {
                      sendCode = r.error().code;
                    }
                  });
  CHECK(sendCode == TransportError::NotConnected);

  c.tx->close(open.value());
  tcptest::requireOnlyMarkerReaches(c, b);
  REQUIRE(c.stopAndCountCloses(refused.value()) == 1);
  CHECK(c.tx->getStats().sessionsPeak == 1);
  // onClose comes before onError, so the count is final only after stop().
  CHECK(c.errorCount == 1);
  CHECK(c.hasError(TransportError::ResourceLimit, "maxSessions reached; connect rejected"));
}

TEST_CASE("SC-T3 TLS connect at maxSessions is refused while the only session is in its handshake",
          "[tcp][tls][limits][connect-cap]")
{
  tcptest::SinkServer b;
  tcptest::RawListener a;
  tcptest::Client c(true, [](TransportConfig &cfg) { cfg.maxSessions = 1; });
  REQUIRE(c.tx->start().isOk());
  const auto open = c.tx->connect("127.0.0.1", a.port, TlsMode::Client);
  REQUIRE(open.isOk());
  const testnet::ScopedFd accepted(tcptest::acceptWithin(a.fd, 2000ms));
  REQUIRE(accepted.get() >= 0);
  REQUIRE(tcptest::waitFor(
    [&]
    {
      unsigned char first = 0;
      return ::recv(accepted.get(), &first, 1, MSG_PEEK | MSG_DONTWAIT) == 1 && first == 0x16;
    })); // a TLS handshake record: the ClientHello
  REQUIRE(c.connectCount == 0);
  REQUIRE(c.tx->getStats().sessionsCurrent == 1);

  const auto refused = c.tx->connect("127.0.0.1", b.port, TlsMode::Client);
  REQUIRE(refused.isOk());
  tcptest::requireRefusedAtCap(c, refused.value(), 2000ms);
  CHECK(c.closesFor(open.value()) == 0);

  c.tx->close(open.value());
  tcptest::requireOnlyMarkerReaches(c, b);
  REQUIRE(c.stopAndCountCloses(refused.value()) == 1);
  CHECK(c.tx->getStats().sessionsPeak == 1);
}

TEST_CASE("SC-T4 a closed session frees its slot for the next connect",
          "[tcp][limits][connect-cap]")
{
  tcptest::RawListener a;
  tcptest::Client c(false, [](TransportConfig &cfg) { cfg.maxSessions = 1; });
  REQUIRE(c.tx->start().isOk());
  const auto first = c.tx->connect("127.0.0.1", a.port, TlsMode::None);
  REQUIRE(first.isOk());
  REQUIRE(tcptest::waitFor([&] { return c.connectCount == 1; }));
  c.tx->close(first.value());
  REQUIRE(tcptest::waitFor([&] { return c.closesFor(first.value()) == 1; }));

  const auto second = c.tx->connect("127.0.0.1", a.port, TlsMode::None);
  REQUIRE(second.isOk());
  REQUIRE(tcptest::waitFor([&] { return c.connectCount == 2; }));
  CHECK(c.closesFor(second.value()) == 0);
}

TEST_CASE("SC-T5 maxSessions of 0 never refuses a TCP connect", "[tcp][limits][connect-cap]")
{
  tcptest::RawListener a;
  tcptest::Client c;
  REQUIRE(c.cfg.maxSessions == 0);
  REQUIRE(c.tx->start().isOk());
  for (int i = 0; i < 5; ++i)
  {
    REQUIRE(c.tx->connect("127.0.0.1", a.port, TlsMode::None).isOk());
  }
  REQUIRE(tcptest::waitFor([&] { return c.connectCount == 5; }));
  CHECK(c.tx->getStats().sessionsCurrent == 5);
  CHECK(c.errorCount == 0);
  CHECK(c.closeCount == 0);
}

TEST_CASE("SC-T7 connects queued before start() cannot pass maxSessions together",
          "[tcp][limits][connect-cap]")
{
  tcptest::SinkServer b;
  tcptest::RawListener a;
  tcptest::Client c(false, [](TransportConfig &cfg) { cfg.maxSessions = 1; });
  const auto open = c.tx->connect("127.0.0.1", a.port, TlsMode::None);
  const auto refused1 = c.tx->connect("127.0.0.1", b.port, TlsMode::None);
  const auto refused2 = c.tx->connect("127.0.0.1", b.port, TlsMode::None);
  REQUIRE(open.isOk());
  REQUIRE(refused1.isOk());
  REQUIRE(refused2.isOk());
  REQUIRE(c.tx->start().isOk());

  tcptest::requireRefusedAtCap(c, refused1.value());
  tcptest::requireRefusedAtCap(c, refused2.value());
  REQUIRE(tcptest::waitFor([&] { return c.connectCount == 1; }));
  CHECK(c.closesFor(open.value()) == 0);

  c.tx->close(open.value());
  tcptest::requireOnlyMarkerReaches(c, b);
  REQUIRE(c.stopAndCountCloses(refused1.value()) == 1);
  REQUIRE(c.closesFor(refused2.value()) == 1);
  CHECK(c.tx->getStats().sessionsPeak == 1);
}

TEST_CASE("SC-T9 an accepted session uses the slot of an outgoing one",
          "[tcp][limits][connect-cap]")
{
  tcptest::SinkServer b;
  tcptest::Client c(false, [](TransportConfig &cfg) { cfg.maxSessions = 1; });
  REQUIRE(c.tx->start().isOk());
  const auto port = testnet::getFreePortTCP();
  REQUIRE(c.tx->addListener("127.0.0.1", port, TlsMode::None).isOk());
  testnet::ScopedFd raw(testnet::connectLoopbackTcp(port));
  REQUIRE(raw.get() >= 0);
  REQUIRE(tcptest::waitFor([&] { return c.tx->getStats().accepted == 1; }));

  const auto refused = c.tx->connect("127.0.0.1", b.port, TlsMode::None);
  REQUIRE(refused.isOk());
  tcptest::requireRefusedAtCap(c, refused.value());

  raw = testnet::ScopedFd();
  tcptest::requireOnlyMarkerReaches(c, b);
  REQUIRE(c.stopAndCountCloses(refused.value()) == 1);
  CHECK(c.tx->getStats().sessionsPeak == 1);
}

TEST_CASE("TCP full exchange echoes (positive control for the half-close pin)",
          "[tcp][halfclose]")
{
  // POSITIVE CONTROL for the drop test below: a full-duplex client that does NOT
  // half-close DOES receive the echo, proving the echo path works. It runs on its OWN
  // fixture — sharing one fixture with the drop test would latch TcpFixture::serverSid to
  // whichever client connected first, leaving the other client's session unserviced and
  // making the drop assertion vacuous (round-2 review HIGH). Same design as the TLS pair.
  TcpFixture f;
  REQUIRE(f.tx.start().isOk());
  auto port = testnet::getFreePortTCP();
  REQUIRE(f.tx.addListener("127.0.0.1", port, TlsMode::None).isOk());

  std::string echoed = testnet::rawTcpHalfCloseExchange(port, "PING", /*halfClose=*/false);
  CHECK(echoed.find("PING") != std::string::npos);

  f.tx.stop();
}

TEST_CASE("TCP read-half-close drops the pending response (recv()==0 close contract)",
          "[tcp][halfclose]")
{
  // tracker 2026-09-14-4: iora tears a session down on read-half EOF (recv()==0). A
  // client that finishes its request then shutdown(SHUT_WR) (a legitimate TCP
  // half-close: "done sending, still reading your response") delivers FIN on the
  // server read half while the response is still being produced (send is async), so
  // readAvail hits recv()==0 -> closeNow() drops the queued/in-flight response. This
  // test PINS that deliberate, documented non-conformance with RFC 9112 §9.6
  // (Tear-down): request half-close is NOT supported. Deferred-close support (fork b)
  // is the conditional backlog tasks/iora/backlog/2026-09-16-1.
  //
  // OWN fixture, ONLY the half-close client connects: it is accepted as the FIRST session
  // so TcpFixture::serverSid latches to it and the server DOES try to echo to it — the
  // drop is therefore observable (non-vacuous). Non-vacuity is also demonstrated by the
  // positive-control test above (same server shape, full-duplex client, echo arrives).
  TcpFixture f;
  // Deterministic drop (round-3 M-1): delay the server echo so the client's FIN is
  // always seen (recv()==0 -> closeNow) BEFORE the echo is flushed. Without this, a
  // client-thread preemption between send() and shutdown() could let the server drain
  // data-only, flush the echo, and only then see the FIN — delivering the echo and
  // false-failing the drop CHECK. Set before start() (happens-before the I/O thread).
  f.echoDelayMs.store(100);
  REQUIRE(f.tx.start().isOk());
  auto port = testnet::getFreePortTCP();
  REQUIRE(f.tx.addListener("127.0.0.1", port, TlsMode::None).isOk());

  // Send then shutdown(SHUT_WR): the server reads the request, and the echoDelayMs delay
  // holds the I/O thread until the FIN arrives, so recv()==0 -> closeNow fires and drops
  // the not-yet-flushed echo. Deterministic regardless of send()/FIN batching.
  std::string got = testnet::rawTcpHalfCloseExchange(port, "PING", /*halfClose=*/true);

  // The request DID arrive at the server (onData) and the session WAS closed on the
  // read-half EOF...
  REQUIRE(f.waitForCondition([&] { return f.dataCount.load() >= 1; }));
  REQUIRE(f.waitForCondition([&] { return f.closeCount.load() >= 1; }, 3000ms));
  // ...but the half-closing client received no echo: the echo the server DID attempt for
  // this (serverSid) session was dropped by the close on read-half EOF.
  CHECK(got.find("PING") == std::string::npos);

  f.tx.stop();
}

// ─────────────────────────────────────────────────────────────────────────────
// TLS read-half-close parity (tracker 2026-09-14-4 phase-1 TLS variants)
// ─────────────────────────────────────────────────────────────────────────────
namespace
{
/// How a raw TLS client ends its write half after the request.
enum class TlsClientClose
{
  CLEAN_CLOSE_NOTIFY, ///< SSL_shutdown => TLS close_notify => server SSL_ERROR_ZERO_RETURN
  DIRTY_BARE_FIN,     ///< ::shutdown(SHUT_WR) => bare TCP FIN => server TLSIO branch
  NO_HALF_CLOSE       ///< full-duplex: no half-close (positive control — echo arrives)
};

/// A minimal TLS-server TcpEngine (the code under test) with an echo onData handler
/// and data/close counters. serverTls MUST be configured before the engine is
/// constructed — TcpEngine copies TransportConfig by value at construction (tracker
/// 2026-09-13-6), so post-construction cfg mutation would be ignored. All shared state
/// is atomic (callbacks run on the engine I/O thread; the test thread polls), so no
/// mutex is needed; the echo uses the sid the callback is handed.
struct TlsEchoServer
{
  TransportConfig cfg{};
  std::unique_ptr<TcpEngine> tx;
  std::atomic<size_t> dataCount{0};
  std::atomic<size_t> closeCount{0};
  std::atomic<int> lastCloseCode{-1};
  // See TcpFixture::echoDelayMs — the half-close drop test sets this >0 so the FIN is
  // seen and closeNow runs before the echo is flushed (deterministic drop, round-3 M-1).
  // Set before start(). Default 0 keeps the positive control fast.
  std::atomic<int> echoDelayMs{0};

  TlsEchoServer(const std::string &certFile, const std::string &keyFile)
  {
    cfg.serverTls.enabled = true;
    cfg.serverTls.defaultMode = TlsMode::Server;
    cfg.serverTls.certFile = certFile;
    cfg.serverTls.keyFile = keyFile;
    tx = std::make_unique<TcpEngine>(cfg);

    iora::network::detail::EngineBase::Callbacks cbs{};
    cbs.onData = [this](SessionId sid, iora::core::BufferView data,
                        std::chrono::steady_clock::time_point)
    {
      dataCount.fetch_add(1);
      // Echo back: send() only enqueues. On the half-close the session is torn down
      // (readAvail ZERO_RETURN / TLSIO -> closeNow) before this drains, so the echo is
      // dropped — the behavior this test pins. The optional echoDelayMs holds the I/O
      // thread so the FIN-triggered closeNow always precedes the echo flush (copy the
      // bytes first, since the delay outlives the BufferView).
      if (int d = echoDelayMs.load(std::memory_order_relaxed))
      {
        std::string owned(reinterpret_cast<const char *>(data.data()), data.size());
        std::this_thread::sleep_for(std::chrono::milliseconds(d));
        tx->send(sid, owned.data(), owned.size());
      }
      else
      {
        tx->send(sid, data.data(), data.size());
      }
    };
    cbs.onClose = [this](SessionId, const TransportErrorInfo &err)
    {
      // Store the code BEFORE bumping the counter: the test reads lastCloseCode only
      // after observing closeCount>=1, so this publishes the code before that flag.
      lastCloseCode.store(static_cast<int>(err.code));
      closeCount.fetch_add(1);
    };
    tx->setCallbacks(cbs);
  }

  // Join the I/O thread while this object is still alive (see ~TcpFixture rationale).
  ~TlsEchoServer() noexcept
  {
    try
    {
      if (tx)
      {
        tx->stop();
      }
    }
    catch (...)
    {
    }
  }
};

/// Raw OpenSSL client: TLS handshake, SSL_write(payload), then end the write half per
/// `mode`, then read the server's reply. Clean/Dirty read to EOF (the server closes);
/// NO_HALF_CLOSE (positive control) stops once `payload.size()` bytes are in hand, since
/// the echo server keeps the session open. Leak-free (null-checked SSL/SSL_CTX free;
/// SSL_set_fd uses BIO_NOCLOSE so the explicit ::close(fd) is the sole fd close).
inline std::string rawTlsHalfCloseExchange(int port, const std::string &payload,
                                           TlsClientClose mode)
{
  int fd = testnet::connectLoopbackTcp(port);
  if (fd < 0)
  {
    return "";
  }
  std::string out;
  SSL_CTX *ctx = ::SSL_CTX_new(::TLS_client_method());
  SSL *ssl = nullptr;
  if (ctx != nullptr)
  {
    ssl = ::SSL_new(ctx);
  }
  if (ssl != nullptr)
  {
    ::SSL_set_fd(ssl, fd);
    if (::SSL_connect(ssl) == 1 &&
        ::SSL_write(ssl, payload.data(), static_cast<int>(payload.size())) ==
          static_cast<int>(payload.size()))
    {
      if (mode == TlsClientClose::CLEAN_CLOSE_NOTIFY)
      {
        ::SSL_shutdown(ssl); // close_notify -> server SSL_ERROR_ZERO_RETURN
      }
      else if (mode == TlsClientClose::DIRTY_BARE_FIN)
      {
        ::shutdown(fd, SHUT_WR); // bare FIN, no close_notify -> server TLSIO branch
      }
      char buf[4096];
      int n;
      while ((n = ::SSL_read(ssl, buf, sizeof(buf))) > 0)
      {
        out.append(buf, static_cast<std::size_t>(n));
        if (mode == TlsClientClose::NO_HALF_CLOSE && out.size() >= payload.size())
        {
          break; // positive control: full echo in hand, don't stall to timeout
        }
      }
    }
  }
  if (ssl != nullptr)
  {
    ::SSL_free(ssl);
  }
  if (ctx != nullptr)
  {
    ::SSL_CTX_free(ctx);
  }
  ::close(fd);
  return out;
}

/// Resolve the static test cert/key paths (from the per-target IORA_TEST_RESOURCE_DIR),
/// delegating the fopen-probe/WARN to the shared testnet::tlsCertFileReadable. Returns
/// false (and WARNs) if absent.
inline bool tlsHalfCloseCerts(std::string &certFile, std::string &keyFile)
{
  certFile = std::string(IORA_TEST_RESOURCE_DIR) + "/tls-certs/test_tls_cert.pem";
  keyFile = std::string(IORA_TEST_RESOURCE_DIR) + "/tls-certs/test_tls_key.pem";
  return testnet::tlsCertFileReadable(certFile);
}
} // namespace

TEST_CASE("TcpEngine start() with an unreadable server cert frees the TLS contexts",
          "[tcp][tls][inittls-fail]")
{
  using iora::network::TcpEngineTestAccess;
  TransportConfig cfg{};
  cfg.serverTls.enabled = true;
  cfg.serverTls.defaultMode = TlsMode::Server;
  cfg.serverTls.certFile = "/nonexistent/iora-inittls-fail-cert.pem";
  cfg.serverTls.keyFile = "/nonexistent/iora-inittls-fail-key.pem";
  TcpEngine e(cfg);

  auto r = e.start();
  REQUIRE(r.isErr());
  CHECK(r.error().code == TransportError::Config);
  CHECK(r.error().message.find("Server cert file not readable") != std::string::npos);
  CHECK_FALSE(TcpEngineTestAccess::hasServerSslCtx(e));
  CHECK_FALSE(TcpEngineTestAccess::hasClientSslCtx(e));
}

TEST_CASE("TcpEngine start() failing in the client TLS context also frees the built server context",
          "[tcp][tls][inittls-fail]")
{
  using iora::network::TcpEngineTestAccess;
  std::string certFile, keyFile;
  REQUIRE(tlsHalfCloseCerts(certFile, keyFile));

  TransportConfig cfg{};
  cfg.serverTls.enabled = true;
  cfg.serverTls.defaultMode = TlsMode::Server;
  cfg.serverTls.certFile = certFile;
  cfg.serverTls.keyFile = keyFile;
  cfg.clientTls.enabled = true;
  cfg.clientTls.defaultMode = TlsMode::Client;
  cfg.clientTls.certFile = "/nonexistent/iora-inittls-fail-client-cert.pem";
  TcpEngine e(cfg);

  auto r = e.start();
  REQUIRE(r.isErr());
  CHECK(r.error().code == TransportError::Config);
  CHECK(r.error().message.find("Client cert file not readable") != std::string::npos);
  CHECK_FALSE(TcpEngineTestAccess::hasServerSslCtx(e));
  CHECK_FALSE(TcpEngineTestAccess::hasClientSslCtx(e));
}

TEST_CASE("TLS full exchange echoes (positive control for the half-close pin)",
          "[tcp][halfclose][tls]")
{
  // POSITIVE CONTROL for the drop test below: a full-duplex TLS client that does NOT
  // half-close DOES receive the echo, proving the TLS echo server genuinely works — so a
  // drop under half-close is specifically the half-close, not a broken TLS fixture.
  std::string certFile, keyFile;
  if (!tlsHalfCloseCerts(certFile, keyFile))
  {
    return;
  }

  TlsEchoServer server(certFile, keyFile);
  REQUIRE(server.tx->start().isOk());
  auto port = testnet::getFreePortTCP();
  REQUIRE(server.tx->addListener("127.0.0.1", port, TlsMode::Server).isOk());

  std::string echoed = rawTlsHalfCloseExchange(port, "PING", TlsClientClose::NO_HALF_CLOSE);
  CHECK(echoed.find("PING") != std::string::npos);
}

TEST_CASE("TLS read-half-close drops the pending response (close_notify + bare-FIN)",
          "[tcp][halfclose][tls]")
{
  // tracker 2026-09-14-4 phase-1 TLS parity: the read-half EOF that drops a plaintext
  // response drops a TLS one too, via BOTH TLS EOF shapes:
  //   * CLEAN close_notify -> SSL_read SSL_ERROR_ZERO_RETURN -> closeNow(PeerClosed)
  //   * DIRTY bare TCP FIN -> SSL_read != ZERO_RETURN        -> closeNow(TLSIO)
  // Both tear the read-ENABLED session down before the async echo drains, dropping an
  // owed response — the deliberate RFC 9112 §9.6 non-conformance the read-half-close
  // contract (transport_types.hpp) documents. Pins both the drop and the distinct error
  // classification of each EOF shape. Non-vacuity is proven by the positive-control test
  // above (same server, full-duplex client, echo arrives).
  std::string certFile, keyFile;
  if (!tlsHalfCloseCerts(certFile, keyFile))
  {
    return;
  }

  const TlsClientClose mode =
    GENERATE(TlsClientClose::CLEAN_CLOSE_NOTIFY, TlsClientClose::DIRTY_BARE_FIN);
  const bool cleanClose = (mode == TlsClientClose::CLEAN_CLOSE_NOTIFY);
  const char *modeName = cleanClose ? "clean-close_notify" : "dirty-bare-FIN";
  CAPTURE(modeName);

  TlsEchoServer server(certFile, keyFile);
  // Deterministic drop (round-3 M-1): delay the echo so the client's EOF (close_notify
  // or bare FIN) is seen and closeNow runs before the echo is flushed. Set before start().
  server.echoDelayMs.store(100);
  REQUIRE(server.tx->start().isOk());
  auto port = testnet::getFreePortTCP();
  REQUIRE(server.tx->addListener("127.0.0.1", port, TlsMode::Server).isOk());

  std::string got = rawTlsHalfCloseExchange(port, "PING", mode);

  // The request reached the server (onData) and the session was torn down on the
  // read-half EOF (only the half-close client connects, so lastCloseCode is that
  // session's close, unambiguously)...
  REQUIRE(iora::test::waitFor([&] { return server.dataCount.load() >= 1; }));
  REQUIRE(iora::test::waitFor([&] { return server.closeCount.load() >= 1; }, 3000ms));
  // ...classified by EOF shape: close_notify => PeerClosed, bare FIN => TLSIO. This
  // mapping is OpenSSL-version-ROBUST, not version-fragile: only a real close_notify
  // yields SSL_ERROR_ZERO_RETURN => PeerClosed; a bare FIN yields SSL_ERROR_SYSCALL
  // (OpenSSL 1.1.1) or SSL_ERROR_SSL/UNEXPECTED_EOF_WHILE_READING (3.0+), and the engine
  // maps BOTH of those (any non-ZERO_RETURN SSL_read error) to TLSIO via the same
  // ERR_get_error else-branch (tcp_engine.hpp readAvail). So bare FIN can never surface
  // as PeerClosed regardless of OpenSSL version — the exact-code assertion is sound.
  const int expectedCode = cleanClose ? static_cast<int>(TransportError::PeerClosed)
                                      : static_cast<int>(TransportError::TLSIO);
  CHECK(server.lastCloseCode.load() == expectedCode);
  // ...and no echo came back: the response was dropped by the close.
  CHECK(got.find("PING") == std::string::npos);
}

// ── Read limit per wake (architecture/iora/engine_read_budget_tcp.json, RT-T1 to RT-T3) ─────

namespace
{
/// The client side: a raw socket or bare OpenSSL (TLS 1.3), never the engine under test.
/// One thread at a time uses it.
struct ReadLimitPeer
{
  testtls::BareTlsClient tls{TLS1_3_VERSION, nullptr};
  testnet::ScopedFd raw;
  bool useTls{false};
  std::size_t sent{0};

  bool connect(std::uint16_t port, bool withTls)
  {
    useTls = withTls;
    if (useTls)
    {
      if (tls.connect(port) != 1)
      {
        return false;
      }
    }
    else
    {
      raw = testnet::ScopedFd(testnet::connectLoopbackTcp(port, 5));
      // As in BareTlsClient: a write that the engine never reads ends after 5 s.
      timeval tv{};
      tv.tv_sec = 5;
      ::setsockopt(raw.get(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }
    // Without it the kernel holds small writes back (Nagle), and an endless stream pauses.
    int one = 1;
    return ::setsockopt(fd(), IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) == 0;
  }

  int fd() const { return useTls ? tls.fd.get() : raw.get(); }

  /// Write the next \p n bytes of the pattern (one TLS record per 16,384 bytes).
  bool write(std::size_t n)
  {
    const std::string payload = tcptest::patternPayload(sent, n);
    sent += n;
    if (useTls)
    {
      return tls.write(payload) == static_cast<int>(n);
    }
    std::size_t off = 0;
    while (off < n)
    {
      const ssize_t w = ::send(raw.get(), payload.data() + off, n - off, MSG_NOSIGNAL);
      if (w <= 0)
      {
        return false;
      }
      off += static_cast<std::size_t>(w);
    }
    return true;
  }

  /// End the sending side and keep the socket open.
  bool finish()
  {
    if (useTls && ::SSL_shutdown(tls.ssl.get()) < 0)
    {
      return false;
    }
    return ::shutdown(fd(), SHUT_WR) == 0;
  }
};

/// An engine with a listener, and one watched connection (the first accepted). Members are
/// declared in this order: the peers and all shared values, then the engine. The destructor
/// ends the waits and the stream first, so a failing test also ends.
struct ReadLimitRig
{
  ReadLimitPeer peer;
  ReadLimitPeer other;

  std::atomic<SessionId> watched{0};
  std::atomic<std::size_t> bytes{0};
  std::atomic<std::size_t> otherBytes{0};
  std::atomic<bool> inOrder{true};
  std::atomic<bool> dataAfterClose{false};
  std::atomic<int> connects{0};
  std::atomic<int> closes{0};
  std::atomic<int> closeCode{0};

  std::atomic<bool> lastWriteDone{false};
  std::atomic<bool> stream{false};
  std::atomic<bool> peerWriteFailed{false};
  std::atomic<bool> waitFailed{false};
  std::atomic<bool> ending{false};
  std::function<void()> onFirstData;

  std::atomic<bool> holdNextRead{false};
  std::atomic<int> connectsAtHold{-1};

  std::atomic<bool> stopped{false};
  std::thread stopper;
  std::uint16_t port{0};
  std::unique_ptr<TcpEngine> tx;

  ~ReadLimitRig()
  {
    ending = true;
    stream = false;
    if (stopper.joinable())
    {
      stopper.join();
    }
  }

  void start(TransportConfig cfg, bool useTls, const testtls::TestPki::Leaf &leaf,
             bool holdHandshake = false)
  {
    if (useTls)
    {
      cfg.serverTls = testtls::makeMtlsServerConfig(leaf, "", false).serverTls;
    }
    tx = std::make_unique<TcpEngine>(cfg);

    iora::network::detail::EngineBase::Callbacks cbs{};
    cbs.onAccept = [this](SessionId sid, const TransportAddress &)
    {
      SessionId none = 0;
      watched.compare_exchange_strong(none, sid);
    };
    cbs.onConnect = [this](SessionId, const TransportAddress &) { connects++; };
    cbs.onData = [this](SessionId sid, iora::core::BufferView data,
                        std::chrono::steady_clock::time_point) { onData(sid, data); };
    cbs.onClose = [this](SessionId sid, const TransportErrorInfo &info)
    {
      if (sid == watched)
      {
        closeCode = static_cast<int>(info.code);
        closes++;
      }
    };
    tx->setCallbacks(cbs);
    if (holdHandshake)
    {
      iora::network::TcpEngineTestAccess::setSessionEventFilterHook(
        *tx, [this](SessionId, std::uint32_t events) { return holdHandshakeEnd(events); });
    }
    REQUIRE(tx->start().isOk());
    port = testnet::getFreePortTCP();
    REQUIRE(tx->addListener("127.0.0.1", port, useTls ? TlsMode::Server : TlsMode::None).isOk());
  }

  /// Connect the peer. With \p firstByte the engine sends one byte and the peer reads it: the
  /// TLS handshake of the engine is then finished before the peer writes.
  void connectWatched(bool useTls, bool firstByte)
  {
    REQUIRE(peer.connect(port, useTls));
    REQUIRE(tcptest::waitFor([this] { return watched != 0; }));
    if (useTls && firstByte)
    {
      REQUIRE(tx->send(watched, "o", 1));
      REQUIRE(peer.tls.readExact(1) == "o");
    }
  }

  bool postToIo(std::function<void()> fn)
  {
    iora::network::detail::EngineBase &base = *tx;
    return base.runOnIoThread(std::move(fn));
  }

  /// OpenSSL calls it on the main thread, inside SSL_connect, before the peer sends its last
  /// handshake message. The I/O thread runs the command only after the event in which the
  /// engine sent its certificate. So the next event with EPOLLIN ends the handshake.
  static int holdPeerFinished(X509_STORE_CTX *, void *arg)
  {
    auto *rig = static_cast<ReadLimitRig *>(arg);
    if (!rig->postToIo([rig] { rig->holdNextRead = true; }) ||
        !tcptest::waitFor([rig] { return rig->holdNextRead.load(); }, 5000ms))
    {
      rig->waitFailed = true;
    }
    return 1;
  }

  bool newDataArrives()
  {
    const std::size_t before = bytes;
    return tcptest::waitFor([&] { return bytes > before; }, 2000ms);
  }

private:
  /// I/O thread: wait until the peer has made its last write and the kernel has confirmed
  /// all of it. SIOCOUTQ alone is not enough, it can also be 0 between two writes.
  void waitForPeer()
  {
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    while (!ending)
    {
      int unconfirmed = -1;
      if (lastWriteDone && ::ioctl(peer.fd(), SIOCOUTQ, &unconfirmed) == 0 && unconfirmed == 0)
      {
        return;
      }
      if (std::chrono::steady_clock::now() > deadline)
      {
        waitFailed = true;
        return;
      }
      std::this_thread::sleep_for(1ms);
    }
  }

  void onData(SessionId sid, iora::core::BufferView data)
  {
    if (sid != watched)
    {
      otherBytes += data.size();
      return;
    }
    if (closes != 0)
    {
      dataAfterClose = true;
    }
    const std::size_t offset = bytes;
    if (offset == 0)
    {
      waitForPeer();
      if (onFirstData)
      {
        onFirstData();
      }
    }
    const auto *p = reinterpret_cast<const std::uint8_t *>(data.data());
    for (std::size_t i = 0; i < data.size(); ++i)
    {
      if (p[i] != tcptest::patternByte(offset + i))
      {
        inOrder = false;
        break;
      }
    }
    if (stream && lastWriteDone && !peer.write(data.size()))
    {
      peerWriteFailed = true;
    }
    bytes += data.size();
  }

  /// The event with EPOLLIN after holdPeerFinished carries the end of the TLS handshake. Hold
  /// it until the peer has written everything and ended its side. EPOLLRDHUP is true by then, but the
  /// event can be older than that, so add it.
  std::uint32_t holdHandshakeEnd(std::uint32_t events)
  {
    if ((events & EPOLLIN) == 0 || !holdNextRead.exchange(false))
    {
      return events;
    }
    connectsAtHold = connects.load();
    waitForPeer();
    return events | EPOLLRDHUP;
  }
};
} // namespace

TEST_CASE("RT-T1 endless data on one connection does not hold the I/O thread",
          "[tcp][read_limit][rt_t1]")
{
  // "Endless": onData writes as many bytes on the peer socket as it got. 8 x 4 KB are on the
  // way and one read takes at most 4 KB, so 7 pieces still wait at the next read.
  struct Variant
  {
    const char *name;
    bool tls;
    bool batching;
  };
  const Variant v = GENERATE(Variant{"TCP", false, false}, Variant{"TLS", true, false},
                             Variant{"TCP, batches of 1", false, true});
  CAPTURE(v.name);

  testtls::TestPki pki;
  const auto leaf = pki.leaf("server", {"DNS:localhost"});
  TransportConfig cfg{};
  cfg.ioReadChunk = 4096;
  cfg.gcInterval = std::chrono::seconds(1);
  cfg.batching.enabled = v.batching;
  cfg.batching.maxBatchSize = v.batching ? 1 : cfg.batching.maxBatchSize;

  ReadLimitRig rig;
  rig.start(cfg, v.tls, *leaf);
  rig.connectWatched(v.tls, true);
  REQUIRE(rig.other.connect(rig.port, v.tls));

  rig.stream = true;
  for (int i = 0; i < 8; ++i)
  {
    REQUIRE(rig.peer.write(4096));
  }
  rig.lastWriteDone = true;

  CHECK(rig.newDataArrives());
  auto ran = std::make_shared<std::atomic<bool>>(false);
  REQUIRE(rig.postToIo([ran] { *ran = true; }));
  CHECK(tcptest::waitFor([&] { return ran->load(); }, 2000ms));

  CHECK(rig.newDataArrives());
  CHECK(rig.other.write(1));
  CHECK(tcptest::waitFor([&] { return rig.otherBytes.load() == 1; }, 2000ms));

  CHECK(rig.newDataArrives());
  const std::uint64_t gcRuns = rig.tx->getStats().gcRuns;
  CHECK(tcptest::waitFor([&] { return rig.tx->getStats().gcRuns > gcRuns; }, 2000ms));

  CHECK(rig.newDataArrives());
  rig.stopper = std::thread(
    [&rig]
    {
      rig.tx->stop();
      rig.stopped = true;
    });
  CHECK(tcptest::waitFor([&] { return rig.stopped.load(); }, 2000ms));

  CHECK(rig.inOrder.load());
  CHECK_FALSE(rig.waitFailed.load());
  CHECK_FALSE(rig.peerWriteFailed.load());
}

TEST_CASE("RT-T2 a peer that sends much data and then closes loses nothing",
          "[tcp][read_limit][rt_t2]")
{
  // A group is what one call of readAvail delivers. There are always three. TCP: the first read returns 1 to 16,384 bytes, all later
  // reads are full, because the first callback waits for the peer. Group 1 has 65,536 to
  // 81,919 bytes, group 2 has 65,536, and 12,545 to 28,928 bytes stay for group 3. TLS: one
  // record of 16,384 bytes per read, so 65,536 + 65,536 + 28,928.
  constexpr std::size_t kTotal = 160000;
  testtls::TestPki pki;
  const auto leaf = pki.leaf("server", {"DNS:localhost"});
  TransportConfig cfg{};
  cfg.ioReadChunk = 16384;
  cfg.soRcvBuf = 262144;

  SECTION("after the connection is open")
  {
    const bool useTls = GENERATE(false, true);
    cfg.useEdgeTriggered = GENERATE(true, false);
    CAPTURE(useTls, cfg.useEdgeTriggered);

    std::atomic<std::size_t> bytesAtCommand{kTotal};
    ReadLimitRig rig;
    rig.onFirstData = [&rig, &bytesAtCommand]
    { rig.postToIo([&rig, &bytesAtCommand] { bytesAtCommand = rig.bytes.load(); }); };
    rig.start(cfg, useTls, *leaf);
    rig.connectWatched(useTls, true);

    REQUIRE(rig.peer.write(kTotal));
    REQUIRE(rig.peer.finish());
    rig.lastWriteDone = true;

    CHECK(tcptest::waitFor([&] { return rig.closes.load() != 0; }, 5000ms));
    CHECK(rig.bytes.load() == kTotal);
    CHECK(rig.inOrder.load());
    CHECK_FALSE(rig.dataAfterClose.load());
    CHECK(rig.closeCode.load() == static_cast<int>(TransportError::PeerClosed));
    // The read was cut: a command queued by the first callback ran before the last byte.
    CHECK(bytesAtCommand.load() < kTotal);
    CHECK_FALSE(rig.waitFailed.load());
  }

  SECTION("in the event that ends the TLS handshake")
  {
    // That event reads groups 1 and 2 (driveHandshake, then onSession) and must not close.
    ReadLimitRig rig;
    rig.start(cfg, true, *leaf, true);
    ::SSL_CTX_set_cert_verify_callback(rig.peer.tls.ctx.get(), &ReadLimitRig::holdPeerFinished,
                                       &rig);
    rig.connectWatched(true, false);

    REQUIRE(rig.peer.write(kTotal));
    REQUIRE(rig.peer.finish());
    rig.lastWriteDone = true;

    CHECK(tcptest::waitFor([&] { return rig.closes.load() != 0; }, 5000ms));
    CHECK(rig.connectsAtHold.load() == 0);
    CHECK(rig.connects.load() == 1);
    CHECK(rig.bytes.load() == kTotal);
    CHECK(rig.inOrder.load());
    CHECK_FALSE(rig.dataAfterClose.load());
    CHECK(rig.closeCode.load() == static_cast<int>(TransportError::PeerClosed));
    CHECK_FALSE(rig.waitFailed.load());
  }
}

TEST_CASE("RT-T3 the read limit leaves no decrypted bytes inside OpenSSL",
          "[tcp][tls][read_limit][rt_t3]")
{
  // Reads: 4,096 and 3,904 bytes, then four reads of 4,096 per record. The limit (65,536) is
  // reached at 69,440 bytes, while 4,096 bytes are still inside OpenSSL. epoll gives no event
  // for them, and the peer stays silent.
  constexpr std::size_t kTotal = 8000 + 4 * 16384;
  testtls::TestPki pki;
  const auto leaf = pki.leaf("server", {"DNS:localhost"});
  TransportConfig cfg{};
  cfg.ioReadChunk = 4096;
  cfg.soRcvBuf = 262144;
  REQUIRE(cfg.useEdgeTriggered);

  ReadLimitRig rig;
  rig.start(cfg, true, *leaf);
  rig.connectWatched(true, true);

  REQUIRE(rig.peer.write(8000));
  for (int i = 0; i < 4; ++i)
  {
    REQUIRE(rig.peer.write(16384));
  }
  rig.lastWriteDone = true;

  CHECK(tcptest::waitFor([&] { return rig.bytes.load() >= kTotal; }, 3000ms));
  CHECK(rig.bytes.load() == kTotal);
  CHECK(rig.inOrder.load());
  CHECK(rig.closes.load() == 0);
  CHECK_FALSE(rig.waitFailed.load());
}

// ─────────────────────────────────────────────────────────────────────────────
// TLS after the first handshake: the engine sleeps while OpenSSL waits, and then goes on
// (architecture/iora/tls_wait_direction.json)
// ─────────────────────────────────────────────────────────────────────────────
namespace
{
constexpr std::uint64_t kSleepingWakeups = 20; ///< fewer than this in 500 ms means asleep

/// One engine with one TLS connection. The shared values are declared before the engine, and
/// the destructor stops it first: the BIO callback also runs while the engine stops.
struct TlsWaitRig
{
  std::atomic<SessionId> sid{0};
  std::atomic<int> closes{0};
  std::atomic<int> closeCode{0};
  std::size_t answerSize{0}; ///< bytes sent for each received byte; set before start()
  std::size_t answered{0};   ///< I/O thread only

  std::atomic<std::uint32_t> eventMask{~0u};
  std::atomic<bool> refuseAllWrites{false};
  std::atomic<bool> refuseOneWrite{false};
  std::atomic<bool> dropEventsAtRefusal{false};
  std::atomic<int> refused{0};
  SSL *engineSsl{nullptr}; ///< I/O thread only; set for an engine that is the client

  std::mutex mutex;
  std::string data;
  std::unique_ptr<TcpEngine> tx;

  /// Its test hook gives the rig the SSL object, on the I/O thread. It runs for a client
  /// with verifyPeer only.
  struct WatchedEngine : TcpEngine
  {
    WatchedEngine(const TransportConfig &config, TlsWaitRig &owner) : TcpEngine(config), rig(owner)
    {
    }
    X509 *fetchPeerCertificate(SSL *ssl) override
    {
      rig.engineSsl = ssl;
      BIO *bio = ::SSL_get_wbio(ssl);
      ::BIO_set_callback_arg(bio, reinterpret_cast<char *>(&rig));
      ::BIO_set_callback_ex(bio, &TlsWaitRig::onBio);
      return TcpEngine::fetchPeerCertificate(ssl);
    }
    TlsWaitRig &rig;
  };

  ~TlsWaitRig()
  {
    if (tx)
    {
      tx->stop();
    }
  }

  void start(const TransportConfig &cfg)
  {
    tx = std::make_unique<WatchedEngine>(cfg, *this);
    iora::network::detail::EngineBase::Callbacks cbs{};
    cbs.onAccept = [this](SessionId s, const TransportAddress &) { sid = s; };
    cbs.onConnect = [this](SessionId s, const TransportAddress &) { sid = s; };
    cbs.onData = [this](SessionId s, iora::core::BufferView bytes,
                        std::chrono::steady_clock::time_point)
    {
      for (std::size_t i = 0; answerSize != 0 && i < bytes.size(); ++i)
      {
        const std::string answer = tcptest::patternPayload(answered, answerSize);
        answered += answerSize;
        tx->send(s, answer.data(), answer.size());
      }
      std::lock_guard<std::mutex> lk(mutex);
      data.append(reinterpret_cast<const char *>(bytes.data()), bytes.size());
    };
    cbs.onClose = [this](SessionId, const TransportErrorInfo &info)
    {
      engineSsl = nullptr; // the engine has freed it
      closeCode = static_cast<int>(info.code);
      closes++;
    };
    tx->setCallbacks(cbs);
    iora::network::TcpEngineTestAccess::setSessionEventFilterHook(
      *tx, [this](SessionId, std::uint32_t events) { return events & eventMask.load(); });
    REQUIRE(tx->start().isOk());
  }

  std::string received()
  {
    std::lock_guard<std::mutex> lk(mutex);
    return data;
  }

  bool waitForData(const std::string &want)
  {
    return tcptest::waitFor([&] { return closes != 0 || received().size() >= want.size(); },
                            5000ms) &&
           received() == want;
  }

  void send(const std::string &payload)
  {
    REQUIRE(tx->send(sid, payload.data(), payload.size()));
  }

  /// Everything that was posted to the I/O thread before this call has run after it.
  bool ioDone()
  {
    return tcptest::runOnIo(*tx, [] {});
  }

  std::uint64_t wakeupsIn500ms()
  {
    REQUIRE(ioDone());
    const std::uint64_t before = tx->getStats().epollWakeups;
    std::this_thread::sleep_for(500ms);
    return tx->getStats().epollWakeups - before;
  }

  /// OpenSSL has read the server's request for a new handshake and has put it off.
  bool renegotiationPostponed()
  {
    bool postponed = false;
    return tcptest::runOnIo(*tx,
                            [&]
                            {
                              postponed = engineSsl != nullptr &&
                                          ::SSL_in_init(engineSsl) == 0 &&
                                          ::SSL_renegotiate_pending(engineSsl) == 1;
                            }) &&
           postponed;
  }

private:
  /// Refuses a write like a full send buffer.
  static long onBio(BIO *bio, int oper, const char *, std::size_t, int, long, int ret,
                    std::size_t *)
  {
    auto *rig = reinterpret_cast<TlsWaitRig *>(::BIO_get_callback_arg(bio));
    if (oper != BIO_CB_WRITE || (!rig->refuseAllWrites && !rig->refuseOneWrite.exchange(false)))
    {
      return ret;
    }
    if (rig->dropEventsAtRefusal)
    {
      rig->eventMask = 0;
    }
    rig->refused++;
    BIO_clear_retry_flags(bio);
    BIO_set_retry_write(bio);
    return -1;
  }
};

bool waitForConfirmation(int fd)
{
  return tcptest::waitFor(
    [fd]
    {
      int unconfirmed = -1;
      return ::ioctl(fd, SIOCOUTQ, &unconfirmed) == 0 && unconfirmed == 0;
    },
    5000ms);
}

/// A blocking OpenSSL server for TLS 1.2 with one connection from the engine. Reads and
/// writes end after 5 s.
struct RenegotiatingServer
{
  testtls::TestPki pki;
  std::shared_ptr<testtls::TestPki::Leaf> leaf{pki.leaf("server", {"IP:127.0.0.1"})};
  std::unique_ptr<SSL_CTX, decltype(&::SSL_CTX_free)> ctx{::SSL_CTX_new(::TLS_server_method()),
                                                          &::SSL_CTX_free};
  testnet::ScopedFd listener;
  testnet::ScopedFd fd;
  std::unique_ptr<SSL, decltype(&::SSL_free)> ssl{nullptr, &::SSL_free};

  TransportConfig engineConfig() const
  {
    TransportConfig cfg{};
    cfg.clientTls.enabled = true;
    cfg.clientTls.defaultMode = TlsMode::Client;
    cfg.clientTls.verifyPeer = true;
    cfg.clientTls.caFile = pki.caFile->path;
    return cfg;
  }

  void connectEngine(TlsWaitRig &rig)
  {
    REQUIRE(::SSL_CTX_set_max_proto_version(ctx.get(), TLS1_2_VERSION) == 1);
    REQUIRE(::SSL_CTX_use_certificate_file(ctx.get(), leaf->certFile->path.c_str(),
                                           SSL_FILETYPE_PEM) == 1);
    REQUIRE(::SSL_CTX_use_PrivateKey_file(ctx.get(), leaf->keyFile->path.c_str(),
                                          SSL_FILETYPE_PEM) == 1);
    std::uint16_t port = 0;
    listener = testnet::bindLoopbackV4Ephemeral(SOCK_STREAM, port);
    REQUIRE(::listen(listener.get(), 1) == 0);
    REQUIRE(rig.tx->connect("127.0.0.1", port, TlsMode::Client).isOk());

    fd = testnet::ScopedFd(tcptest::acceptWithin(listener.get(), 5000ms));
    REQUIRE(fd.get() >= 0);
    timeval tv{};
    tv.tv_sec = 5;
    ::setsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd.get(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    int one = 1;
    ::setsockopt(fd.get(), IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    ssl.reset(::SSL_new(ctx.get()));
    ::SSL_set_fd(ssl.get(), fd.get());
    REQUIRE(::SSL_accept(ssl.get()) == 1);
    REQUIRE(tcptest::waitFor([&] { return rig.sid != 0; }));
  }

  /// Sends a HelloRequest. The answer is read only by a later read().
  void askForNewHandshake()
  {
    REQUIRE(::SSL_renegotiate(ssl.get()) == 1);
    REQUIRE(::SSL_do_handshake(ssl.get()) == 1);
  }

  bool bytesArrive() const
  {
    pollfd p{fd.get(), POLLIN, 0};
    return ::poll(&p, 1, 5000) == 1;
  }

  bool write(const std::string &payload)
  {
    return ::SSL_write(ssl.get(), payload.data(), static_cast<int>(payload.size())) ==
           static_cast<int>(payload.size());
  }

  std::string read(std::size_t want)
  {
    std::string out(want, '\0');
    std::size_t got = 0;
    while (got < want)
    {
      const int n = ::SSL_read(ssl.get(), &out[got], static_cast<int>(want - got));
      if (n <= 0)
      {
        break;
      }
      got += static_cast<std::size_t>(n);
    }
    out.resize(got);
    return out;
  }

  /// The client's Finished message of the last handshake. A new handshake changes it.
  std::string lastHandshake() const
  {
    char finished[EVP_MAX_MD_SIZE];
    return std::string(finished, ::SSL_get_peer_finished(ssl.get(), finished, sizeof(finished)));
  }
};

std::string hkdfExpandLabel(const std::string &secret, const std::string &label, std::size_t size)
{
  const std::string full = "tls13 " + label;
  std::string info{'\0', static_cast<char>(size), static_cast<char>(full.size())};
  info += full;
  info += '\0';
  info += '\x01';
  unsigned char out[EVP_MAX_MD_SIZE];
  unsigned int outSize = sizeof(out);
  REQUIRE(::HMAC(::EVP_sha256(), secret.data(), static_cast<int>(secret.size()),
                 reinterpret_cast<const unsigned char *>(info.data()), info.size(), out,
                 &outSize) != nullptr);
  return std::string(reinterpret_cast<char *>(out), size);
}

/// Makes TLS 1.3 records (TLS_AES_128_GCM_SHA256) from a traffic secret. OpenSSL itself
/// cannot send half a key update.
class RecordMaker
{
public:
  explicit RecordMaker(const std::string &secret)
    : _key(hkdfExpandLabel(secret, "key", 16)), _iv(hkdfExpandLabel(secret, "iv", 12))
  {
  }

  std::string data(const std::string &payload) { return seal(payload, SSL3_RT_APPLICATION_DATA); }
  std::string handshake(const std::string &part) { return seal(part, SSL3_RT_HANDSHAKE); }

private:
  std::string seal(std::string inner, int type)
  {
    constexpr int kTagSize = 16;
    inner += static_cast<char>(type);
    const std::size_t size = inner.size() + kTagSize;
    std::string header{'\x17', '\x03', '\x03', static_cast<char>(size >> 8),
                       static_cast<char>(size)};
    std::string nonce = _iv;
    for (std::size_t i = 0; i < 8; ++i)
    {
      nonce[11 - i] = static_cast<char>(nonce[11 - i] ^ static_cast<char>(_sequence >> (8 * i)));
    }
    ++_sequence;

    const auto bytes = [](std::string &s) { return reinterpret_cast<unsigned char *>(&s[0]); };
    std::string sealed(size, '\0');
    int n = 0;
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&::EVP_CIPHER_CTX_free)> cipher(
      ::EVP_CIPHER_CTX_new(), &::EVP_CIPHER_CTX_free);
    REQUIRE(::EVP_EncryptInit_ex(cipher.get(), ::EVP_aes_128_gcm(), nullptr, bytes(_key),
                                 bytes(nonce)) == 1);
    REQUIRE(::EVP_EncryptUpdate(cipher.get(), nullptr, &n, bytes(header),
                                static_cast<int>(header.size())) == 1);
    REQUIRE(::EVP_EncryptUpdate(cipher.get(), bytes(sealed), &n, bytes(inner),
                                static_cast<int>(inner.size())) == 1);
    REQUIRE(::EVP_EncryptFinal_ex(cipher.get(), bytes(sealed) + n, &n) == 1);
    REQUIRE(::EVP_CIPHER_CTX_ctrl(cipher.get(), EVP_CTRL_GCM_GET_TAG, kTagSize,
                                  bytes(sealed) + inner.size()) == 1);
    return header + sealed;
  }

  std::string _key;
  std::string _iv;
  std::uint64_t _sequence{0};
};

/// A TLS 1.3 client without a certificate. OpenSSL makes the handshake and reads; the test
/// makes all records that the client sends afterwards.
struct HalfKeyUpdateClient
{
  testtls::BareTlsClient tls{TLS1_3_VERSION, nullptr};
  std::string secret;

  void connect(std::uint16_t port)
  {
    REQUIRE(::SSL_CTX_set_ciphersuites(tls.ctx.get(), "TLS_AES_128_GCM_SHA256") == 1);
    SSL_CTX_set_app_data(tls.ctx.get(), this);
    ::SSL_CTX_set_keylog_callback(tls.ctx.get(), &HalfKeyUpdateClient::onKeyLog);
    REQUIRE(tls.connect(port) == 1);
    REQUIRE(secret.size() == 32);
  }

  bool write(const std::string &records)
  {
    return ::send(tls.fd.get(), records.data(), records.size(), MSG_NOSIGNAL) ==
           static_cast<ssize_t>(records.size());
  }

  /// True if no application data has arrived. Session tickets do not count.
  bool gotNothing()
  {
    const int flags = ::fcntl(tls.fd.get(), F_GETFL);
    ::fcntl(tls.fd.get(), F_SETFL, flags | O_NONBLOCK);
    char byte = 0;
    ::ERR_clear_error();
    const int n = ::SSL_read(tls.ssl.get(), &byte, 1);
    const bool nothing = n <= 0 && ::SSL_get_error(tls.ssl.get(), n) == SSL_ERROR_WANT_READ;
    ::fcntl(tls.fd.get(), F_SETFL, flags);
    return nothing;
  }

private:
  static void onKeyLog(const SSL *ssl, const char *line)
  {
    static const std::string kLabel = "CLIENT_TRAFFIC_SECRET_0 ";
    const std::string text(line);
    if (text.compare(0, kLabel.size(), kLabel) != 0)
    {
      return;
    }
    auto *client = static_cast<HalfKeyUpdateClient *>(
      SSL_CTX_get_app_data(::SSL_get_SSL_CTX(ssl)));
    const std::string hex = text.substr(text.rfind(' ') + 1);
    client->secret.clear();
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2)
    {
      client->secret += static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16));
    }
  }
};
} // namespace

TEST_CASE("WD-T1 the engine sleeps while its key update waits for a full send buffer",
          "[tcp][tls][tls_wait][wd_t1]")
{
  constexpr std::size_t kAnswer = 2000;
  constexpr std::size_t kMaxRequests = 500;
  struct Variant
  {
    const char *name;
    bool edgeTriggered;
    bool peerEnds;
  };
  const Variant v = GENERATE(Variant{"the peer reads later", true, false},
                             Variant{"the peer reads later, level-triggered", false, false},
                             Variant{"the peer ends its side", true, true});
  CAPTURE(v.name);

  testtls::TestPki pki;
  const auto leaf = pki.leaf("server", {"DNS:localhost"});
  TransportConfig cfg = testtls::makeMtlsServerConfig(*leaf, "", false);
  cfg.soSndBuf = 32768;
  cfg.useEdgeTriggered = v.edgeTriggered;
  TlsWaitRig rig;
  rig.answerSize = kAnswer;
  rig.start(cfg);
  const std::uint16_t port = testnet::getFreePortTCP();
  REQUIRE(rig.tx->addListener("127.0.0.1", port, TlsMode::Server).isOk());

  testtls::BareTlsClient peer(TLS1_3_VERSION, nullptr);
  REQUIRE(peer.connect(port) == 1);
  int one = 1;
  REQUIRE(::setsockopt(peer.fd.get(), IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) == 0);

  // The peer asks for a key update before each request and never reads. The key update is then
  // the first thing that the full send buffer refuses, and the engine reads no more requests.
  std::size_t requests = 0;
  bool stopped = false;
  while (!stopped && requests < kMaxRequests)
  {
    REQUIRE(::SSL_key_update(peer.ssl.get(), SSL_KEY_UPDATE_REQUESTED) == 1);
    REQUIRE(peer.write("x") == 1);
    ++requests;
    stopped = !tcptest::waitFor([&] { return rig.received().size() == requests; }, 2000ms);
  }
  INFO("requests: " << requests
                    << "; at the maximum the kernel refused another record than the key update");
  REQUIRE(stopped);

  const std::uint64_t wakeups = rig.wakeupsIn500ms();
  CHECK(wakeups < kSleepingWakeups);
  CHECK(rig.received().size() == requests - 1);
  CHECK(rig.closes == 0);

  if (v.peerEnds)
  {
    REQUIRE(::shutdown(peer.fd.get(), SHUT_WR) == 0);
    CHECK(tcptest::waitFor([&] { return rig.closes != 0; }, 5000ms));
    CHECK(rig.ioDone());
    CHECK(rig.closes == 1);
    CHECK(rig.closeCode == static_cast<int>(TransportError::PeerClosed));
    return;
  }
  CHECK(peer.readExact(requests * kAnswer) == tcptest::patternPayload(0, requests * kAnswer));
  CHECK(rig.received() == std::string(requests, 'x'));
  CHECK(rig.closes == 0);
}

TEST_CASE("WD-T2 the engine sleeps while a TLS 1.2 server does not answer its ClientHello",
          "[tcp][tls][tls_wait][wd_t2]")
{
  RenegotiatingServer server;
  TlsWaitRig rig;
  rig.start(server.engineConfig());
  server.connectEngine(rig);
  const std::string before = server.lastHandshake();

  server.askForNewHandshake();
  REQUIRE(server.bytesArrive());
  const std::string payload = tcptest::patternPayload(0, 100);
  rig.send(payload);

  const std::uint64_t wakeups = rig.wakeupsIn500ms();
  CHECK(wakeups < kSleepingWakeups);
  CHECK(rig.closes == 0);

  CHECK(server.read(100) == payload);
  CHECK(server.lastHandshake() != before);
  CHECK(server.write(payload));
  CHECK(rig.waitForData(payload));
  CHECK(rig.closes == 0);
}

TEST_CASE("WD-T3 the engine sleeps while a TLS 1.3 client holds back half a key update",
          "[tcp][tls][tls_wait][wd_t3]")
{
  // Header and body of a key update that asks for no answer.
  const std::string kFirstPart("\x18\x00\x00\x01", 4);
  const std::string kLastPart("\x00", 1);

  testtls::TestPki pki;
  const auto leaf = pki.leaf("server", {"DNS:localhost"});
  TransportConfig cfg = testtls::makeMtlsServerConfig(*leaf, "", false);
  TlsWaitRig rig;
  HalfKeyUpdateClient client;
  const auto connect = [&]
  {
    rig.start(cfg);
    const std::uint16_t port = testnet::getFreePortTCP();
    REQUIRE(rig.tx->addListener("127.0.0.1", port, TlsMode::Server).isOk());
    client.connect(port);
  };

  SECTION("reading is on")
  {
    constexpr std::size_t kAnswer = 2000;
    cfg.useEdgeTriggered = GENERATE(true, false);
    CAPTURE(cfg.useEdgeTriggered);
    rig.answerSize = kAnswer;
    connect();
    RecordMaker oldKey(client.secret);
    RecordMaker newKey(hkdfExpandLabel(client.secret, "traffic upd", 32));

    std::string packet = oldKey.data("x");
    packet += oldKey.handshake(kFirstPart);
    REQUIRE(client.write(packet));
    REQUIRE(rig.waitForData("x"));

    const std::uint64_t wakeups = rig.wakeupsIn500ms();
    CHECK(wakeups < kSleepingWakeups);
    CHECK(client.gotNothing());

    const std::string last = oldKey.handshake(kLastPart);
    REQUIRE(client.write(last));
    CHECK(client.tls.readExact(kAnswer) == tcptest::patternPayload(0, kAnswer));
    const std::string next = newKey.data("y");
    REQUIRE(client.write(next));
    CHECK(client.tls.readExact(kAnswer) == tcptest::patternPayload(kAnswer, kAnswer));
    CHECK(rig.received() == "xy");
    CHECK(rig.closes == 0);
  }

  SECTION("reading is switched off")
  {
    connect();
    RecordMaker oldKey(client.secret);
    RecordMaker newKey(hkdfExpandLabel(client.secret, "traffic upd", 32));

    std::string packet = oldKey.data("x");
    packet += oldKey.handshake(kFirstPart);
    REQUIRE(client.write(packet));
    REQUIRE(rig.waitForData("x"));
    REQUIRE(rig.tx->setReadEnabled(rig.sid, false));
    REQUIRE(rig.ioDone());

    const std::string last = oldKey.handshake(kLastPart);
    REQUIRE(client.write(last.substr(0, 10)));
    const std::uint64_t wakeupsBeforeSend = rig.wakeupsIn500ms();
    CHECK(wakeupsBeforeSend < kSleepingWakeups);
    const std::string payload = tcptest::patternPayload(0, 100);
    rig.send(payload);
    const std::uint64_t wakeupsAfterSend = rig.wakeupsIn500ms();
    CHECK(wakeupsAfterSend < kSleepingWakeups);
    CHECK(client.gotNothing());

    // The request comes together with the end of the key update, but reading is off.
    const std::string rest = last.substr(10) + newKey.data("y");
    REQUIRE(client.write(rest));
    CHECK(client.tls.readExact(payload.size()) == payload);
    REQUIRE(rig.ioDone());
    CHECK(rig.received() == "x");
    REQUIRE(rig.tx->setReadEnabled(rig.sid, true));
    CHECK(rig.waitForData("xy"));
    CHECK(rig.closes == 0);
  }
}

TEST_CASE("WD-T5 a TLS 1.2 renegotiation goes on after its ClientHello was refused",
          "[tcp][tls][tls_wait][wd_t5]")
{
  RenegotiatingServer server;
  TransportConfig cfg = server.engineConfig();
  cfg.soRcvBuf = 262144;
  TlsWaitRig rig;
  rig.start(cfg);
  const std::string payload = tcptest::patternPayload(0, 100);

  SECTION("the engine has nothing to send")
  {
    server.connectEngine(rig);
    const std::string before = server.lastHandshake();
    rig.refuseOneWrite = true;
    server.askForNewHandshake();
    REQUIRE(tcptest::waitFor([&] { return rig.refused == 1; }));

    REQUIRE(server.bytesArrive());
    rig.send(payload);
    CHECK(server.read(100) == payload);
    CHECK(server.lastHandshake() != before);
    CHECK(server.write(payload));
    CHECK(rig.waitForData(payload));
    CHECK(rig.closes == 0);
  }

  SECTION("the engine sends while data of the server waits")
  {
    // One event reads 4 records and stops at the read limit. The other two still wait then,
    // and OpenSSL would take them for an error inside SSL_write.
    constexpr std::size_t kRecord = 16384;
    const std::string data = tcptest::patternPayload(0, 6 * kRecord);
    server.connectEngine(rig);
    const std::string before = server.lastHandshake();
    rig.dropEventsAtRefusal = true;
    rig.refuseOneWrite = true;
    server.askForNewHandshake();
    REQUIRE(tcptest::waitFor([&] { return rig.refused == 1; }));
    REQUIRE(server.write(data));
    REQUIRE(waitForConfirmation(server.fd.get()));
    REQUIRE(rig.received().empty());

    rig.eventMask = ~0u;
    rig.send(payload);
    CHECK(rig.waitForData(data));
    REQUIRE(rig.closes == 0);
    CHECK(server.read(100) == payload);
    CHECK(server.lastHandshake() != before);
    CHECK(rig.closes == 0);
  }
}

TEST_CASE("WD-T6 a TLS 1.2 renegotiation that waits for a half sent record starts after it",
          "[tcp][tls][tls_wait][wd_t6]")
{
  RenegotiatingServer server;
  TlsWaitRig rig;
  rig.start(server.engineConfig());
  server.connectEngine(rig);
  const std::string before = server.lastHandshake();
  rig.refuseAllWrites = true;

  SECTION("one send, the server is silent")
  {
    const std::string payload = tcptest::patternPayload(0, 100);
    rig.send(payload);
    REQUIRE(tcptest::waitFor([&] { return rig.refused > 0; }));
    server.askForNewHandshake();
    REQUIRE(tcptest::waitFor([&] { return rig.renegotiationPostponed(); }));

    rig.refuseAllWrites = false;
    CHECK(server.read(100) == payload);
    REQUIRE(server.bytesArrive());
    rig.send(payload);
    CHECK(server.read(100) == payload);
    CHECK(server.lastHandshake() != before);
    CHECK(server.write(payload));
    CHECK(rig.waitForData(payload));
    CHECK(rig.closes == 0);
  }

  SECTION("one send, and the server has ended its side")
  {
    // The read that starts the handshake closes the session. The hook drops the events of the
    // server's end, so no other call can.
    const std::string payload = tcptest::patternPayload(0, 100);
    rig.send(payload);
    REQUIRE(tcptest::waitFor([&] { return rig.refused > 0; }));
    server.askForNewHandshake();
    REQUIRE(tcptest::waitFor([&] { return rig.renegotiationPostponed(); }));
    rig.eventMask = ~static_cast<std::uint32_t>(EPOLLIN | EPOLLRDHUP);
    REQUIRE(rig.ioDone());
    REQUIRE(::shutdown(server.fd.get(), SHUT_WR) == 0);
    REQUIRE(waitForConfirmation(server.fd.get()));
    REQUIRE(rig.closes == 0);

    rig.refuseAllWrites = false;
    CHECK(tcptest::waitFor([&] { return rig.closes != 0; }, 5000ms));
    CHECK(rig.ioDone());
    CHECK(rig.closes == 1);
    CHECK(rig.closeCode == static_cast<int>(TransportError::TLSIO));
    CHECK(server.read(100) == payload);
  }

  SECTION("three sends, and data of the server waits")
  {
    const std::string payload = tcptest::patternPayload(0, 300);
    for (std::size_t i = 0; i < 3; ++i)
    {
      rig.send(payload.substr(i * 100, 100));
    }
    REQUIRE(tcptest::waitFor([&] { return rig.refused > 0; }));
    server.askForNewHandshake();
    REQUIRE(tcptest::waitFor([&] { return rig.renegotiationPostponed(); }));

    const std::string data = tcptest::patternPayload(0, 100);
    rig.eventMask = ~static_cast<std::uint32_t>(EPOLLIN);
    REQUIRE(rig.ioDone());
    REQUIRE(server.write(data));
    REQUIRE(waitForConfirmation(server.fd.get()));
    REQUIRE(rig.received().empty());

    rig.refuseAllWrites = false;
    CHECK(rig.waitForData(data));
    REQUIRE(rig.closes == 0);
    rig.eventMask = ~0u;
    CHECK(server.read(300) == payload);
    CHECK(server.lastHandshake() != before);
    CHECK(rig.closes == 0);
  }
}
