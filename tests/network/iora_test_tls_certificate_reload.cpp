// A renewed TLS certificate is used without a restart of the engine.
//
// Tracker: coding_trackers tasks/iora/ongoing/2026-12-26-18_tls-certificate-reload-without-restart_P0
// Arch doc: architecture/iora/tls_certificate_reload.json (testPlan.iora, rows T1 to T15)

#define CATCH_CONFIG_MAIN
#include <catch2/catch.hpp>

#include "iora_test_net_utils.hpp"
#include "tls_test_support.hpp"

#include <algorithm>
#include <atomic>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include <openssl/err.h>
#include <openssl/ssl.h>

using namespace iora::network;
using namespace std::chrono_literals;
using namespace testtls;

// The test clients write on threads of the test; the engine blocks SIGPIPE only on its
// own I/O thread. Without this a peer that closes during a write ends the process.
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
constexpr long kHour = 3600;
constexpr long kDay = 24 * kHour;

TransportConfig dualRoleConfig(const TestPki &pki, const TestPki::Leaf &serverLeaf,
                               const TestPki::Leaf &clientLeaf)
{
  TransportConfig cfg = makeMtlsServerConfig(serverLeaf, pki.caFile->path, /*verifyPeer=*/true);
  cfg.clientTls.enabled = true;
  cfg.clientTls.defaultMode = TlsMode::Client;
  cfg.clientTls.certFile = clientLeaf.certFile->path;
  cfg.clientTls.keyFile = clientLeaf.keyFile->path;
  cfg.clientTls.verifyPeer = true;
  cfg.clientTls.caFile = pki.caFile->path;
  return cfg;
}

void expectStartRefused(const TransportConfig &cfg, const std::string &message)
{
  TcpEngine engine(cfg);
  const auto result = engine.start();
  REQUIRE(result.isErr());
  CHECK(result.error().code == TransportError::Config);
  CHECK(result.error().message == message);
  CHECK(engine.lastError().message == message);
}

void expectStartAccepted(const TransportConfig &cfg)
{
  TcpEngine engine(cfg);
  REQUIRE(engine.start().isOk());
  engine.stop();
}
} // namespace

TEST_CASE("T13 start: which certificates it refuses, and with which text", "[tls][reload][start]")
{
  TestPki pki;
  const auto server = pki.leaf("iora-server", {"DNS:iora-server", "IP:127.0.0.1"});
  const auto client = pki.leaf("iora-client", {"DNS:iora-client"});
  TransportConfig cfg = dualRoleConfig(pki, *server, *client);

  SECTION("a good pair on both sides is accepted")
  {
    expectStartAccepted(cfg);
  }
  SECTION("the key of the server does not fit")
  {
    cfg.serverTls.keyFile = client->keyFile->path;
    expectStartRefused(cfg, "load server cert/key failed");
  }
  SECTION("the key of the client does not fit")
  {
    cfg.clientTls.keyFile = server->keyFile->path;
    expectStartRefused(cfg, "client load key failed");
  }
  SECTION("the server certificate has ended")
  {
    const auto ended = pki.leaf("iora-server", {"DNS:iora-server"}, -2 * kDay, -kDay);
    cfg.serverTls.certFile = ended->certFile->path;
    cfg.serverTls.keyFile = ended->keyFile->path;
    expectStartRefused(cfg, "server cert expired or has an unparseable notAfter");
  }
  SECTION("the client certificate has ended")
  {
    const auto ended = pki.leaf("iora-client", {"DNS:iora-client"}, -2 * kDay, -kDay);
    cfg.clientTls.certFile = ended->certFile->path;
    cfg.clientTls.keyFile = ended->keyFile->path;
    expectStartAccepted(cfg);
  }
  SECTION("the server certificate is not valid yet")
  {
    const auto later = pki.leaf("iora-server", {"DNS:iora-server"}, kHour, kDay);
    cfg.serverTls.certFile = later->certFile->path;
    cfg.serverTls.keyFile = later->keyFile->path;
    expectStartAccepted(cfg);
  }
}

TEST_CASE("test parts: a named pipe holds the start of an engine", "[tls][reload][parts]")
{
  TestPki pki;
  const auto server = pki.leaf("iora-server", {"DNS:iora-server"});
  const std::string pem = toPemCert(server->cert.get());
  TcpEngine engine(makeMtlsServerConfig(*server, pki.caFile->path, /*verifyPeer=*/true));
  std::atomic<bool> started{false};
  std::atomic<bool> ok{false};

  SECTION("the reader gets what the test writes")
  {
    HeldFile held(server->certFile->path, "no certificate");
    held.read(
      [&]
      {
        ok = engine.start().isOk();
        started = true;
      });
    REQUIRE(held.waitForReader());
    CHECK_FALSE(started.load());
    held.finish(pem);
    CHECK(ok.load());
  }
  SECTION("nobody writes: the end of the pipe frees the reader")
  {
    {
      HeldFile held(server->certFile->path, pem);
      held.read([&] { ok = engine.start().isOk(); });
      REQUIRE(held.waitForReader());
    }
    CHECK_FALSE(ok.load());
  }
  SECTION("a reader that comes late finds the normal file or the end of the pipe")
  {
    {
      HeldFile held(server->certFile->path, pem);
      held.read(
        [&]
        {
          std::this_thread::sleep_for(100ms);
          engine.start();
          started = true;
        });
    }
    CHECK(started.load());
  }
  engine.stop();
}

namespace
{
/// The names in the form of the TLS extension: a length byte before each.
std::vector<unsigned char> alpnWire(const std::vector<std::string> &names)
{
  std::vector<unsigned char> wire;
  for (const std::string &name : names)
  {
    wire.push_back(static_cast<unsigned char>(name.size()));
    wire.insert(wire.end(), name.begin(), name.end());
  }
  return wire;
}

void offerAlpn(BareTlsClient &client, const std::vector<std::string> &names)
{
  const auto wire = alpnWire(names);
  REQUIRE(::SSL_CTX_set_alpn_protos(client.ctx.get(), wire.data(),
                                    static_cast<unsigned int>(wire.size())) == 0);
}

std::string selectedAlpn(const BareTlsClient &client)
{
  const unsigned char *name = nullptr;
  unsigned int length = 0;
  ::SSL_get0_alpn_selected(client.ssl.get(), &name, &length);
  return std::string(reinterpret_cast<const char *>(name), length);
}
} // namespace

TEST_CASE("T15 ALPN: the server selects by its own order", "[tls][reload][alpn]")
{
  TestPki pki;
  const auto server = pki.leaf("iora-server", {"DNS:iora-server"});
  TransportConfig cfg = makeMtlsServerConfig(*server, "", /*verifyPeer=*/false);
  cfg.serverTls.alpn = "h2;http/1.1";
  MtlsServer srv(cfg);
  const int version = GENERATE(TLS1_2_VERSION, TLS1_3_VERSION);
  CAPTURE(version);
  BareTlsClient client(version, nullptr);

  SECTION("an unknown name before a known one")
  {
    offerAlpn(client, {"unknown", "http/1.1"});
    REQUIRE(client.connect(srv.port) == 1);
    CHECK(selectedAlpn(client) == "http/1.1");
  }
  SECTION("two known names in the other order")
  {
    offerAlpn(client, {"http/1.1", "h2"});
    REQUIRE(client.connect(srv.port) == 1);
    CHECK(selectedAlpn(client) == "h2");
  }
  SECTION("no common name")
  {
    offerAlpn(client, {"unknown"});
    ::ERR_clear_error();
    REQUIRE(client.connect(srv.port) != 1);
    CHECK(ERR_GET_REASON(::ERR_peek_error()) == SSL_R_TLSV1_ALERT_NO_APPLICATION_PROTOCOL);
  }
  SECTION("a client without ALPN")
  {
    REQUIRE(client.connect(srv.port) == 1);
    CHECK(selectedAlpn(client).empty());
  }
  client.closeClean();
}

namespace
{
/// The files of one certificate pair that the server and the client side of an engine share.
void putPair(const TestPki::Leaf &files, const std::string &certPem, const std::string &keyPem)
{
  files.certFile->replace(certPem);
  files.keyFile->replace(keyPem);
}

/// One connection of a bare client: handshake, "ping" and its echo. Returns the certificate of
/// the server, or an empty string when any step failed. For threads: no assertion of Catch2.
std::string inboundCertOnce(::SSL_CTX *ctx, std::uint16_t port)
{
  testnet::ScopedFd fd(testnet::connectLoopbackTcp(port, 10));
  if (fd.get() < 0) { return {}; }
  std::unique_ptr<SSL, decltype(&::SSL_free)> ssl(::SSL_new(ctx), &::SSL_free);
  ::SSL_set_fd(ssl.get(), fd.get());
  char echo[4];
  if (::SSL_connect(ssl.get()) != 1 || ::SSL_write(ssl.get(), "ping", 4) != 4 ||
      ::SSL_read(ssl.get(), echo, sizeof(echo)) != 4)
  {
    return {};
  }
  const std::string cert = peerCertPem(ssl.get());
  ::SSL_shutdown(ssl.get());
  return cert;
}

/// One connection of the engine: handshake, "ping" and its echo, so that the other side has
/// finished its handshake too.
bool outboundOnce(Transport &transport, std::uint16_t port)
{
  const auto sid = transport.connectSync("127.0.0.1", port, TlsMode::Client, 10s);
  if (!sid.isOk()) { return false; }
  char echo[4];
  std::size_t length = sizeof(echo);
  const bool echoed = transport.setReadMode(sid.value(), ReadMode::Sync) &&
                      transport.sendSync(sid.value(), iora::core::BufferView(
                        reinterpret_cast<const std::uint8_t *>("ping"), 4), 10s).isOk() &&
                      transport.receiveSync(sid.value(), echo, length, 10s).isOk();
  transport.close(sid.value());
  return echoed;
}
} // namespace

TEST_CASE("T6 reloads beside connections in both directions", "[tls][reload][threads]")
{
  constexpr int kClientsPerDirection = 4;
  constexpr int kHandshakes = 200;
  constexpr int kReloads = 100;

  TestPki pki;
  const auto one = pki.leaf("iora-one", {"DNS:iora-one"});
  const auto two = pki.leaf("iora-two", {"DNS:iora-two"});
  const auto files = pki.leaf("iora-files", {"DNS:iora-files"});
  const auto other = pki.leaf("iora-other", {"DNS:iora-other", "IP:127.0.0.1"});
  const std::string certs[2] = {toPemCert(one->cert.get()), toPemCert(two->cert.get())};
  const std::string keys[2] = {toPemKey(one->key.get()), toPemKey(two->key.get())};
  putPair(*files, certs[0], keys[0]);

  RecordingTlsPeer peer(*other, pki.caFile->path);
  auto transport = Transport::tcp(dualRoleConfig(pki, *files, *files));
  Transport *raw = transport.get();
  transport->onData([raw](SessionId sid, iora::core::BufferView data,
                          std::chrono::steady_clock::time_point) { raw->send(sid, data); });
  REQUIRE(transport->start().isOk());
  const std::uint16_t port = testnet::addLoopbackListeners(*transport, SOCK_STREAM, TlsMode::Server);

  std::vector<std::unique_ptr<BareTlsClient>> clients;
  for (int i = 0; i < kClientsPerDirection; ++i)
  {
    clients.push_back(std::make_unique<BareTlsClient>(i % 2 == 0 ? TLS1_2_VERSION : TLS1_3_VERSION,
                                                      other.get()));
  }

  // The counters are relaxed and the logger is set up now, so that the test itself does not
  // put the reloads and the I/O thread in order.
  IORA_LOG_INFO("T6 starts its threads");
  std::atomic<bool> stop{false};
  std::atomic<int> handshakes{0}, reloads{0}, failedInbound{0}, failedOutbound{0}, wrongAnswers{0};
  std::atomic<int> inboundSeen[2] = {{0}, {0}};
  std::atomic<int> unknownInbound{0};
  std::vector<std::thread> threads;
  const auto add = [](std::atomic<int> &counter) { counter.fetch_add(1, std::memory_order_relaxed); };
  const auto running = [&] { return !stop.load(std::memory_order_relaxed); };

  for (const auto &client : clients)
  {
    threads.emplace_back(
      [&, ctx = client->ctx.get()]
      {
        while (running())
        {
          const std::string cert = inboundCertOnce(ctx, port);
          add(cert.empty() ? failedInbound : handshakes);
          if (cert == certs[0]) { add(inboundSeen[0]); }
          else if (cert == certs[1]) { add(inboundSeen[1]); }
          else if (!cert.empty()) { add(unknownInbound); }
        }
      });
    threads.emplace_back(
      [&]
      {
        while (running()) { add(outboundOnce(*raw, peer.port()) ? handshakes : failedOutbound); }
      });
  }
  threads.emplace_back(
    [&]
    {
      for (int next = 1; running(); next = 1 - next)
      {
        putPair(*files, certs[next], keys[1 - next]);
        if (raw->reloadTlsCertificates().isOk()) { add(wrongAnswers); }
        putPair(*files, certs[next], keys[next]);
        const auto good = raw->reloadTlsCertificates();
        if (!good.isOk() || !good.value().changed || good.value().leafPem != certs[next])
        {
          add(wrongAnswers);
        }
        reloads.fetch_add(2, std::memory_order_relaxed);
      }
    });

  const auto outboundSeen = [&](const std::string &cert)
  {
    const auto seen = peer.clientCerts();
    return std::count(seen.begin(), seen.end(), cert);
  };
  const bool enough = waitFor(
    [&]
    {
      return handshakes.load(std::memory_order_relaxed) >= kHandshakes &&
             reloads.load(std::memory_order_relaxed) >= kReloads && inboundSeen[0] > 0 &&
             inboundSeen[1] > 0 && outboundSeen(certs[0]) > 0 && outboundSeen(certs[1]) > 0;
    },
    60s);
  stop = true;
  for (std::thread &thread : threads) { thread.join(); }
  transport->stop();

  CAPTURE(handshakes.load(), reloads.load(), inboundSeen[0].load(), inboundSeen[1].load());
  CHECK(enough);
  CHECK(failedInbound.load() == 0);
  CHECK(failedOutbound.load() == 0);
  CHECK(wrongAnswers.load() == 0);
  CHECK(unknownInbound.load() == 0);
  CHECK(peer.refused() == 0);
  CHECK(outboundSeen(certs[0]) + outboundSeen(certs[1]) ==
        static_cast<long>(peer.clientCerts().size()));
  WARN("T6: " << handshakes.load() << " handshakes, " << reloads.load() << " reloads; inbound "
              << inboundSeen[0].load() << "/" << inboundSeen[1].load() << ", outbound "
              << outboundSeen(certs[0]) << "/" << outboundSeen(certs[1]));
}
