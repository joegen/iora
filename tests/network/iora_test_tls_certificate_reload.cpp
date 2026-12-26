// A renewed TLS certificate is used without a restart of the engine.
//
// Tracker: coding_trackers tasks/iora/ongoing/2026-12-26-18_tls-certificate-reload-without-restart_P0
// Arch doc: architecture/iora/tls_certificate_reload.json (testPlan.iora, rows T1 to T15)

#define CATCH_CONFIG_MAIN
#include <catch2/catch.hpp>

#include "iora_test_net_utils.hpp"
#include "tcp_engine_test_access.hpp"
#include "tls_test_support.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <ctime>
#include <future>
#include <memory>
#include <mutex>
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
  SECTION("the key of the server is of another kind")
  {
    server->keyFile->replace(toPemKey(genEcKey().get()));
    expectStartRefused(cfg, "server cert/key mismatch");
  }
  SECTION("the key of the client is of another kind")
  {
    client->keyFile->replace(toPemKey(genEcKey().get()));
    expectStartRefused(cfg, "client cert/key mismatch");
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
    held.startReader(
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
      held.startReader([&] { ok = engine.start().isOk(); });
      REQUIRE(held.waitForReader());
    }
    CHECK_FALSE(ok.load());
  }
  SECTION("a reader that comes late finds the normal file or the end of the pipe")
  {
    {
      HeldFile held(server->certFile->path, pem);
      held.startReader(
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
using Clock = std::chrono::system_clock;

/// A certificate pair as text. cert is the leaf only.
struct PemPair
{
  std::string cert;
  std::string key;
  Clock::time_point notAfter;
};

PemPair pemPair(const TestPki::Leaf &leaf)
{
  std::tm end{};
  REQUIRE(::ASN1_TIME_to_tm(::X509_get0_notAfter(leaf.cert.get()), &end) == 1);
  return PemPair{toPemCert(leaf.cert.get()), toPemKey(leaf.key.get()),
                 Clock::from_time_t(::timegm(&end))};
}

/// Writes both files of a pair. Without an assertion, for threads.
bool tryPutPair(const TestPki::Leaf &files, const std::string &certPem, const std::string &keyPem)
{
  return tryReplaceFile(files.certFile->path, certPem) &&
         tryReplaceFile(files.keyFile->path, keyPem);
}

void putPair(const TestPki::Leaf &files, const std::string &certPem, const std::string &keyPem)
{
  REQUIRE(tryPutPair(files, certPem, keyPem));
}

void putPair(const TestPki::Leaf &files, const PemPair &pair)
{
  putPair(files, pair.cert, pair.key);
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
  const PemPair pairs[2] = {pemPair(*pki.leaf("iora-one", {"DNS:iora-one"})),
                            pemPair(*pki.leaf("iora-two", {"DNS:iora-two"}))};
  const auto files = pki.leaf("iora-files", {"DNS:iora-files"});
  const auto other = pki.leaf("iora-other", {"DNS:iora-other", "IP:127.0.0.1"});
  putPair(*files, pairs[0]);

  RecordingTlsPeer peer(*other, pki.caFile->path);
  auto transport = Transport::tcp(dualRoleConfig(pki, *files, *files));
  Transport *raw = transport.get();
  transport->onData([raw](SessionId sid, iora::core::BufferView data,
                          std::chrono::steady_clock::time_point) { raw->send(sid, data); });
  REQUIRE(transport->start().isOk());
  const std::uint16_t port =
    testnet::addLoopbackListeners(*transport, SOCK_STREAM, TlsMode::Server);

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
  const auto add = [](std::atomic<int> &counter)
  { counter.fetch_add(1, std::memory_order_relaxed); };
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
          if (cert == pairs[0].cert) { add(inboundSeen[0]); }
          else if (cert == pairs[1].cert) { add(inboundSeen[1]); }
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
        const PemPair &pair = pairs[next];
        const bool badWritten = tryPutPair(*files, pair.cert, pairs[1 - next].key);
        if (!badWritten || raw->reloadTlsCertificates().isOk()) { add(wrongAnswers); }
        const bool goodWritten = tryPutPair(*files, pair.cert, pair.key);
        const auto good = raw->reloadTlsCertificates();
        if (!goodWritten || !good.isOk() || !good.value().changed ||
            good.value().leafPem != pair.cert)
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
             inboundSeen[1] > 0 && outboundSeen(pairs[0].cert) > 0 &&
             outboundSeen(pairs[1].cert) > 0;
    },
    60s);
  stop = true;
  for (std::thread &thread : threads) { thread.join(); }
  transport->stop();

  CHECK(enough);
  CHECK(failedInbound.load() == 0);
  CHECK(failedOutbound.load() == 0);
  CHECK(wrongAnswers.load() == 0);
  CHECK(unknownInbound.load() == 0);
  CHECK(peer.refused() == 0);
  CHECK(outboundSeen(pairs[0].cert) + outboundSeen(pairs[1].cert) ==
        static_cast<long>(peer.clientCerts().size()));
  WARN("T6: " << handshakes.load() << " handshakes, " << reloads.load() << " reloads; inbound "
              << inboundSeen[0].load() << "/" << inboundSeen[1].load() << ", outbound "
              << outboundSeen(pairs[0].cert) << "/" << outboundSeen(pairs[1].cert));
}

namespace
{
/// The log lines about certificates while this object lives.
class CertificateLog
{
public:
  CertificateLog()
  {
    iora::core::Logger::setExternalHandler(
      [this](iora::core::Logger::Level level, const std::string &, const std::string &text)
      {
        if (text.find("TLS certificate") == std::string::npos) { return; }
        std::lock_guard<std::mutex> lk(_mutex);
        (level == iora::core::Logger::Level::Warning ? _warnings : _infos).push_back(text);
      });
  }
  ~CertificateLog() { iora::core::Logger::clearExternalHandler(); }
  CertificateLog(const CertificateLog &) = delete;
  CertificateLog &operator=(const CertificateLog &) = delete;

  std::vector<std::string> warnings() { return copy(_warnings); }
  std::vector<std::string> infos() { return copy(_infos); }
  bool empty() { return warnings().empty() && infos().empty(); }

private:
  std::vector<std::string> copy(const std::vector<std::string> &lines)
  {
    std::lock_guard<std::mutex> lk(_mutex);
    return lines;
  }
  std::mutex _mutex;
  std::vector<std::string> _warnings;
  std::vector<std::string> _infos;
};

/// Waits until the I/O thread has done everything that was posted before.
void waitForQueue(iora::network::detail::EngineBase &engine)
{
  auto done = std::make_shared<std::promise<void>>();
  auto future = done->get_future();
  REQUIRE(engine.runOnIoThread([done] { done->set_value(); }));
  REQUIRE(future.wait_for(10s) == std::future_status::ready);
}

/// The whole log line of a reload, built without the engine.
std::string reloadedLine(const std::string &side, const std::string &path, const PemPair &now,
                         const PemPair &before)
{
  const auto date = [](Clock::time_point when) -> std::string
  {
    if (when == Clock::time_point::max()) { return "a date after 2262"; }
    const std::time_t seconds = Clock::to_time_t(when);
    std::tm parts{};
    ::gmtime_r(&seconds, &parts);
    char text[32];
    return std::string(text, std::strftime(text, sizeof(text), "%Y-%m-%d %H:%M:%S UTC", &parts));
  };
  return "TLS certificate reloaded (" + side + "): " + path + ", valid until " +
         date(now.notAfter) + " (before: " + date(before.notAfter) + ")";
}

void requireAnswer(const TlsReloadResult &result, bool changed, const PemPair &shown)
{
  REQUIRE(result.isOk());
  CHECK(result.value().changed == changed);
  CHECK(result.value().leafPem == shown.cert);
  CHECK((result.value().notAfter == shown.notAfter));
}

void requireChanged(const TlsReloadResult &result, const PemPair &shown)
{
  requireAnswer(result, true, shown);
}

void requireUnchanged(const TlsReloadResult &result, const PemPair &shown)
{
  requireAnswer(result, false, shown);
}

void requireRefused(const TlsReloadResult &result, TransportError code, const std::string &message)
{
  REQUIRE(result.isErr());
  CHECK(result.error().code == code);
  CHECK(result.error().message == message);
}

bool echoes(BareTlsClient &client)
{
  return client.write("ping") == 4 && client.readExact(4) == "ping";
}

/// The certificate that a new connection gets.
std::string newInboundCert(std::uint16_t port, int version = TLS1_3_VERSION,
                           const TestPki::Leaf *clientLeaf = nullptr)
{
  BareTlsClient client(version, clientLeaf);
  REQUIRE(client.connect(port) == 1);
  REQUIRE(echoes(client));
  const std::string cert = peerCertPem(client.ssl.get());
  client.closeClean();
  return cert;
}

TransportConfig serverConfig(const TestPki::Leaf &files)
{
  return makeMtlsServerConfig(files, "", /*verifyPeer=*/false);
}

/// Opens a connection of the engine and waits until the peer has finished or refused its
/// handshake.
SessionId openOutbound(MtlsServer &engine, RecordingTlsPeer &peer)
{
  const auto finished = [&]
  { return peer.clientCerts().size() + static_cast<std::size_t>(peer.refused()); };
  const std::size_t before = finished();
  const auto sid = engine.tx->connect("127.0.0.1", peer.port(), TlsMode::Client);
  REQUIRE(sid.isOk());
  REQUIRE(waitFor([&] { return finished() > before; }));
  return sid.value();
}

/// A certificate that an intermediate CA has signed. The peer needs both to trust it.
struct ChainPair
{
  PemPair pair;
  std::string certFile; ///< leaf and intermediate
};

ChainPair chainPair(TestPki &pki, const std::string &intermediateName)
{
  const auto ca = pki.intermediate(intermediateName);
  const PemPair pair = pemPair(*pki.leaf("iora-chain", {"DNS:iora-chain"}, -kHour, kDay,
                                         ca.cert.get(), ca.key.get()));
  return ChainPair{pair, pair.cert + toPemCert(ca.cert.get())};
}
} // namespace

TEST_CASE("T1 a new inbound connection gets the renewed certificate, an open one goes on",
          "[tls][reload][exchange]")
{
  TestPki pki;
  const auto files = pki.leaf("iora-server", {"DNS:iora-server"});
  const PemPair first = pemPair(*files);

  SECTION("the same kind of key")
  {
    const PemPair second =
      pemPair(*pki.leaf("iora-server", {"DNS:iora-server"}, -kHour, 90 * kDay));
    const int version = GENERATE(TLS1_2_VERSION, TLS1_3_VERSION);
    CAPTURE(version);
    MtlsServer srv(serverConfig(*files));
    BareTlsClient open(version, nullptr);
    REQUIRE(open.connect(srv.port) == 1);
    REQUIRE(peerCertPem(open.ssl.get()) == first.cert);
    REQUIRE(echoes(open));

    putPair(*files, second);
    {
      CertificateLog log;
      requireChanged(srv.tx->reloadTlsCertificates(), second);
      CHECK(log.infos() == std::vector<std::string>{reloadedLine("server", files->certFile->path,
                                                                 second, first)});
      CHECK(log.warnings().empty());
    }
    waitForQueue(*srv.tx);

    CHECK(newInboundCert(srv.port, version) == second.cert);
    CHECK(echoes(open));
    CHECK(srv.closes.load() <= 1); // the second connection only
    open.closeClean();
  }
  SECTION("an ECDSA key after an RSA key: the RSA pair is gone")
  {
    const auto ecKey = genEcKey();
    const PemPair second = pemPair(*pki.leaf("iora-server", {"DNS:iora-server"}, -kHour, 90 * kDay,
                                             nullptr, nullptr, "serverAuth", ecKey.get()));
    MtlsServer srv(serverConfig(*files));
    BareTlsClient rsaOnly(TLS1_2_VERSION, nullptr);
    REQUIRE(::SSL_CTX_set_cipher_list(rsaOnly.ctx.get(), "ECDHE-RSA-AES128-GCM-SHA256") == 1);
    REQUIRE(rsaOnly.connect(srv.port) == 1);
    rsaOnly.closeClean();

    putPair(*files, second);
    requireChanged(srv.tx->reloadTlsCertificates(), second);
    waitForQueue(*srv.tx);

    CHECK(newInboundCert(srv.port, TLS1_2_VERSION) == second.cert);
    CHECK(rsaOnly.connect(srv.port) != 1);
  }
  SECTION("another intermediate CA: the client trusts only the root")
  {
    const ChainPair one = chainPair(pki, "intermediate-one");
    const ChainPair two = chainPair(pki, "intermediate-two");
    putPair(*files, one.certFile, one.pair.key);
    MtlsServer srv(serverConfig(*files));
    BareTlsClient client(TLS1_3_VERSION, nullptr);
    ::SSL_CTX_set_verify(client.ctx.get(), SSL_VERIFY_PEER, nullptr);
    REQUIRE(::SSL_CTX_load_verify_locations(client.ctx.get(), pki.caFile->path.c_str(), nullptr) ==
            1);
    REQUIRE(client.connect(srv.port) == 1);
    client.closeClean();

    putPair(*files, two.certFile, two.pair.key);
    requireChanged(srv.tx->reloadTlsCertificates(), two.pair);
    waitForQueue(*srv.tx);

    REQUIRE(client.connect(srv.port) == 1);
    CHECK(peerCertPem(client.ssl.get()) == two.pair.cert);
    client.closeClean();
  }
}

TEST_CASE("T2 a new outbound connection shows the renewed certificate", "[tls][reload][exchange]")
{
  TestPki pki;
  const auto files = pki.leaf("iora-client", {"DNS:iora-client"});
  const auto other = pki.leaf("iora-other", {"DNS:iora-other", "IP:127.0.0.1"});
  const PemPair first = pemPair(*files);

  SECTION("the same kind of key")
  {
    const PemPair second =
      pemPair(*pki.leaf("iora-client", {"DNS:iora-client"}, -kHour, 90 * kDay));
    const int version = GENERATE(TLS1_2_VERSION, TLS1_3_VERSION);
    CAPTURE(version);
    RecordingTlsPeer peer(*other, pki.caFile->path, version);
    MtlsServer engine(dualRoleConfig(pki, *files, *files));
    const SessionId open = openOutbound(engine, peer);

    putPair(*files, second);
    {
      CertificateLog log;
      requireChanged(engine.tx->reloadTlsCertificates(), second);
      const std::string &path = files->certFile->path;
      CHECK(log.infos() == std::vector<std::string>{reloadedLine("server", path, second, first),
                                                    reloadedLine("client", path, second, first)});
    }
    openOutbound(engine, peer);

    CHECK(peer.clientCerts() == std::vector<std::string>{first.cert, second.cert});
    // The engine sends every echo back, so one "ping" on the open connection keeps coming.
    REQUIRE(engine.tx->send(open, "ping", 4));
    CHECK(waitFor([&] { return engine.dataBytes.load() >= 8; }));
    CHECK(engine.closes.load() == 0);
  }
  SECTION("an ECDSA key after an RSA key: the RSA pair is gone")
  {
    const auto ecKey = genEcKey();
    const PemPair second = pemPair(*pki.leaf("iora-client", {"DNS:iora-client"}, -kHour, kDay,
                                             nullptr, nullptr, "clientAuth", ecKey.get()));
    RecordingTlsPeer peer(*other, pki.caFile->path, TLS1_3_VERSION, "rsa_pss_rsae_sha256");
    MtlsServer engine(dualRoleConfig(pki, *files, *files));
    openOutbound(engine, peer);
    REQUIRE(peer.refused() == 0);

    putPair(*files, second);
    requireChanged(engine.tx->reloadTlsCertificates(), second);
    openOutbound(engine, peer);

    CHECK(peer.refused() == 1);
    CHECK(peer.clientCerts() == std::vector<std::string>{first.cert});
  }
  SECTION("another intermediate CA: the server trusts only the root")
  {
    const ChainPair one = chainPair(pki, "intermediate-one");
    const ChainPair two = chainPair(pki, "intermediate-two");
    putPair(*files, one.certFile, one.pair.key);
    RecordingTlsPeer peer(*other, pki.caFile->path);
    MtlsServer engine(dualRoleConfig(pki, *files, *files));
    openOutbound(engine, peer);

    putPair(*files, two.certFile, two.pair.key);
    requireChanged(engine.tx->reloadTlsCertificates(), two.pair);
    openOutbound(engine, peer);

    CHECK(peer.refused() == 0);
    CHECK(peer.clientCerts() == std::vector<std::string>{one.pair.cert, two.pair.cert});
  }
}

TEST_CASE("T3 a bad file changes nothing", "[tls][reload][refusal]")
{
  TestPki pki;
  const auto files = pki.leaf("iora-server", {"DNS:iora-server"});
  const auto client = pki.leaf("iora-client", {"DNS:iora-client"});
  TempPem ca(toPemCert(pki.caCert.get()), "own-ca");
  const PemPair first = pemPair(*files);
  const PemPair second = pemPair(*pki.leaf("iora-server", {"DNS:iora-server"}));
  const std::string certPath = files->certFile->path;
  const std::string keyPath = files->keyFile->path;
  const auto half = [](const std::string &text) { return text.substr(0, text.size() / 2); };

  MtlsServer srv(makeMtlsServerConfig(*files, ca.path, /*verifyPeer=*/true));
  BareTlsClient open(TLS1_3_VERSION, client.get());
  REQUIRE(open.connect(srv.port) == 1);
  REQUIRE(echoes(open));

  std::string reason;
  SECTION("certificate missing")
  {
    putPair(*files, second);
    ::unlink(certPath.c_str());
    reason = "Server cert file not readable: " + certPath;
  }
  SECTION("key missing")
  {
    putPair(*files, second);
    ::unlink(keyPath.c_str());
    reason = "Server key file not readable: " + keyPath;
  }
  SECTION("certificate cut in the middle")
  {
    putPair(*files, half(second.cert), second.key);
    reason = "load server cert/key failed";
  }
  SECTION("the second certificate of the file cut in the middle")
  {
    putPair(*files, second.cert + half(toPemCert(pki.caCert.get())), second.key);
    reason = "load server cert/key failed";
  }
  SECTION("old certificate with a new key of another kind")
  {
    putPair(*files, first.cert, toPemKey(genEcKey().get()));
    reason = "server cert/key mismatch";
  }
  SECTION("key cut in the middle")
  {
    putPair(*files, second.cert, half(second.key));
    reason = "load server cert/key failed";
  }
  SECTION("new certificate with the old key")
  {
    putPair(*files, second.cert, first.key);
    reason = "load server cert/key failed";
  }
  SECTION("old certificate with the new key")
  {
    putPair(*files, first.cert, second.key);
    reason = "load server cert/key failed";
  }
  SECTION("the new certificate has ended")
  {
    putPair(*files, pemPair(*pki.leaf("iora-server", {"DNS:iora-server"}, -2 * kDay, -kDay)));
    reason = "server certificate has ended: " + certPath;
  }
  SECTION("the new certificate is not valid yet")
  {
    putPair(*files, pemPair(*pki.leaf("iora-server", {"DNS:iora-server"}, kHour, kDay)));
    reason = "server certificate is not valid yet: " + certPath;
  }
  SECTION("CA file missing")
  {
    putPair(*files, second);
    ::unlink(ca.path.c_str());
    reason = "server load CA failed";
  }

  {
    CertificateLog log;
    requireRefused(srv.tx->reloadTlsCertificates(), TransportError::Config, reason);
    CHECK(::ERR_peek_error() == 0);
    CHECK(log.warnings() == std::vector<std::string>{
                              "TLS certificate not reloaded, the old one stays in use: " + reason});
    CHECK(log.infos().empty());
  }
  CHECK(srv.tx->lastError().message.empty());
  waitForQueue(*srv.tx);
  CHECK(newInboundCert(srv.port, TLS1_3_VERSION, client.get()) == first.cert);
  CHECK(echoes(open));

  putPair(*files, second);
  ca.replace(toPemCert(pki.caCert.get()));
  requireChanged(srv.tx->reloadTlsCertificates(), second);
  waitForQueue(*srv.tx);
  CHECK(newInboundCert(srv.port, TLS1_3_VERSION, client.get()) == second.cert);
  CHECK(echoes(open));
  open.closeClean();
}

TEST_CASE("T4 certbot switches its links one after the other", "[tls][reload][refusal]")
{
  TestPki pki;
  const PemPair pairs[2] = {pemPair(*pki.leaf("iora-server", {"DNS:iora-server"})),
                            pemPair(*pki.leaf("iora-server", {"DNS:iora-server"}))};
  // The order of certbot.
  const std::vector<std::string> names = {"cert", "privkey", "chain", "fullchain"};
  LinkFolder folder;
  for (int i = 0; i < 2; ++i)
  {
    const std::string number = std::to_string(i + 1) + ".pem";
    folder.addFile("cert" + number, pairs[i].cert);
    folder.addFile("privkey" + number, pairs[i].key);
    folder.addFile("chain" + number, toPemCert(pki.caCert.get()));
    folder.addFile("fullchain" + number, pairs[i].cert + toPemCert(pki.caCert.get()));
  }
  for (const std::string &name : names) { folder.createLink(name + ".pem", name + "1.pem"); }

  TransportConfig cfg{};
  cfg.serverTls.enabled = true;
  cfg.serverTls.defaultMode = TlsMode::Server;
  cfg.serverTls.certFile = folder.path("fullchain.pem");
  cfg.serverTls.keyFile = folder.path("privkey.pem");
  MtlsServer srv(cfg);

  for (const std::string &name : names)
  {
    CAPTURE(name);
    folder.removeLink(name + ".pem");
    const auto between = srv.tx->reloadTlsCertificates();
    CHECK((between.isErr() || !between.value().changed));
    folder.createLink(name + ".pem", name + "2.pem");
    const auto after = srv.tx->reloadTlsCertificates();
    if (name == names.back()) { requireChanged(after, pairs[1]); }
    else { CHECK((after.isErr() || !after.value().changed)); }
  }
  waitForQueue(*srv.tx);
  CHECK(newInboundCert(srv.port) == pairs[1].cert);
}

TEST_CASE("T5 a connection that waits for its handshake keeps the old certificate",
          "[tls][reload][exchange]")
{
  TestPki pki;
  const auto files = pki.leaf("iora-server", {"DNS:iora-server"});
  const PemPair first = pemPair(*files);
  const PemPair second = pemPair(*pki.leaf("iora-server", {"DNS:iora-server"}));
  MtlsServer srv(serverConfig(*files));

  BareTlsClient early(TLS1_3_VERSION, nullptr);
  early.fd = testnet::ScopedFd(testnet::connectLoopbackTcp(srv.port, 5));
  REQUIRE(early.fd.get() >= 0);
  REQUIRE(waitFor([&] { return srv.accepted.load() == 1; }));

  putPair(*files, second);
  requireChanged(srv.tx->reloadTlsCertificates(), second);
  waitForQueue(*srv.tx);

  early.ssl.reset(::SSL_new(early.ctx.get()));
  ::SSL_set_fd(early.ssl.get(), early.fd.get());
  REQUIRE(::SSL_connect(early.ssl.get()) == 1);
  CHECK(peerCertPem(early.ssl.get()) == first.cert);
  CHECK(echoes(early));
  early.closeClean();
}

namespace
{
using SessionPtr = std::unique_ptr<SSL_SESSION, decltype(&::SSL_SESSION_free)>;

/// Connects with \p saved (may be empty), checks if it was resumed, and returns the new session.
SessionPtr connectForSession(BareTlsClient &client, std::uint16_t port, SSL_SESSION *saved,
                             bool resumed)
{
  REQUIRE(client.connect(port, saved) == 1);
  CHECK(::SSL_session_reused(client.ssl.get()) == (resumed ? 1 : 0));
  REQUIRE(echoes(client));
  SessionPtr session(::SSL_get1_session(client.ssl.get()), &::SSL_SESSION_free);
  REQUIRE(session != nullptr);
  return session;
}
} // namespace

TEST_CASE("T7 a session from before the reload is not resumed", "[tls][reload][exchange]")
{
  const auto variant = GENERATE(ResumeVariant{"TLS1.2 session-ID", TLS1_2_VERSION, true},
                                ResumeVariant{"TLS1.2 ticket", TLS1_2_VERSION, false},
                                ResumeVariant{"TLS1.3 ticket", TLS1_3_VERSION, false});
  CAPTURE(variant.name);
  TestPki pki;
  const auto files = pki.leaf("iora-server", {"DNS:iora-server"});
  const auto clientLeaf = pki.leaf("iora-client", {"DNS:iora-client"});
  const PemPair second = pemPair(*pki.leaf("iora-server", {"DNS:iora-server"}));
  MtlsServer srv(makeMtlsServerConfig(*files, pki.caFile->path, /*verifyPeer=*/true));
  BareTlsClient client(variant.version, clientLeaf.get(), variant.noTicket);

  SessionPtr session = connectForSession(client, srv.port, nullptr, false);
  client.closeClean();
  session = connectForSession(client, srv.port, session.get(), true);
  client.closeClean();
  REQUIRE(::SSL_SESSION_is_resumable(session.get()) == 1);

  putPair(*files, second);
  requireChanged(srv.tx->reloadTlsCertificates(), second);
  waitForQueue(*srv.tx);
  connectForSession(client, srv.port, session.get(), false);
  CHECK(peerCertPem(client.ssl.get()) == second.cert);
  client.closeClean();
}

TEST_CASE("T8 an unchanged certificate is no work", "[tls][reload][refusal]")
{
  TestPki pki;
  const auto files = pki.leaf("iora-server", {"DNS:iora-server"});
  const PemPair first = pemPair(*files);

  SECTION("the same files")
  {
    MtlsServer srv(serverConfig(*files));
    BareTlsClient client(TLS1_3_VERSION, nullptr);
    SessionPtr session = connectForSession(client, srv.port, nullptr, false);
    client.closeClean();
    CertificateLog log;
    requireUnchanged(srv.tx->reloadTlsCertificates(), first);
    CHECK(log.empty());
    waitForQueue(*srv.tx);
    connectForSession(client, srv.port, session.get(), true);
    client.closeClean();
  }
  SECTION("one more certificate in the chain")
  {
    MtlsServer srv(serverConfig(*files));
    files->certFile->replace(first.cert + toPemCert(pki.caCert.get()));
    requireChanged(srv.tx->reloadTlsCertificates(), first);
    requireUnchanged(srv.tx->reloadTlsCertificates(), first);
  }
  SECTION("in use: a server certificate that is not valid yet")
  {
    const auto later = pki.leaf("iora-server", {"DNS:iora-server"}, kHour, kDay);
    MtlsServer srv(serverConfig(*later));
    CertificateLog log;
    requireUnchanged(srv.tx->reloadTlsCertificates(), pemPair(*later));
    CHECK(log.empty());
    // A new chain around the certificate in use is taken; only a new leaf is checked.
    later->certFile->replace(toPemCert(later->cert.get()) + toPemCert(pki.caCert.get()));
    requireChanged(srv.tx->reloadTlsCertificates(), pemPair(*later));
  }
  SECTION("in use: a client certificate that has ended")
  {
    const auto ended = pki.leaf("iora-client", {"DNS:iora-client"}, -2 * kDay, -kDay);
    TransportConfig cfg = dualRoleConfig(pki, *files, *ended);
    cfg.serverTls = {};
    TcpEngine engine(cfg);
    REQUIRE(engine.start().isOk());
    CertificateLog log;
    requireUnchanged(engine.reloadTlsCertificates(), pemPair(*ended));
    CHECK(log.empty());
  }
  SECTION("in use: a server certificate that ends while the engine runs")
  {
    const auto shortLife = pki.leaf("iora-server", {"DNS:iora-server"}, -kHour, 10);
    const PemPair pair = pemPair(*shortLife);
    MtlsServer srv(serverConfig(*shortLife));
    REQUIRE(waitFor([&] { return Clock::now() > pair.notAfter + 1s; }, 30s));
    CertificateLog log;
    requireUnchanged(srv.tx->reloadTlsCertificates(), pair);
    CHECK(log.empty());
  }
  SECTION("in use: a certificate that ends after the last date of the clock")
  {
    const auto endless = pki.leaf("iora-server", {"DNS:iora-server"}, -kHour, 7000 * 365 * kDay);
    const PemPair pair{toPemCert(endless->cert.get()), toPemKey(endless->key.get()),
                       Clock::time_point::max()};
    MtlsServer srv(serverConfig(*endless));
    CertificateLog log;
    requireUnchanged(srv.tx->reloadTlsCertificates(), pair);
    putPair(*endless, first);
    requireChanged(srv.tx->reloadTlsCertificates(), first);
    CHECK(log.infos() == std::vector<std::string>{reloadedLine(
                           "server", endless->certFile->path, first, pair)});
  }
}

TEST_CASE("T9 different files for the two sides", "[tls][reload][refusal]")
{
  TestPki pki;
  const auto server = pki.leaf("iora-server", {"DNS:iora-server"});
  const auto client = pki.leaf("iora-client", {"DNS:iora-client"});
  const auto other = pki.leaf("iora-other", {"DNS:iora-other", "IP:127.0.0.1"});
  const PemPair server1 = pemPair(*server);
  const PemPair client1 = pemPair(*client);
  const PemPair server2 = pemPair(*pki.leaf("iora-server", {"DNS:iora-server"}));
  const PemPair client2 = pemPair(*pki.leaf("iora-client", {"DNS:iora-client"}, -kHour, 90 * kDay));
  RecordingTlsPeer peer(*other, pki.caFile->path);

  SECTION("only the client file is bad: neither side changes")
  {
    MtlsServer engine(dualRoleConfig(pki, *server, *client));
    putPair(*server, server2);
    putPair(*client, client2.cert, client1.key);
    CertificateLog log;
    requireRefused(engine.tx->reloadTlsCertificates(), TransportError::Config,
                   "client load key failed");
    CHECK(log.warnings().size() == 1);
    CHECK(log.infos().empty());
    waitForQueue(*engine.tx);
    CHECK(newInboundCert(engine.port, TLS1_3_VERSION, other.get()) == server1.cert);
    openOutbound(engine, peer);
    CHECK(peer.clientCerts() == std::vector<std::string>{client1.cert});
  }
  SECTION("only the client file is new")
  {
    MtlsServer engine(dualRoleConfig(pki, *server, *client));
    putPair(*client, client2);
    CertificateLog log;
    requireChanged(engine.tx->reloadTlsCertificates(), server1);
    CHECK(log.warnings().empty());
    CHECK(log.infos() == std::vector<std::string>{reloadedLine("client", client->certFile->path,
                                                               client2, client1)});
    openOutbound(engine, peer);
    CHECK(peer.clientCerts() == std::vector<std::string>{client2.cert});
    CHECK(newInboundCert(engine.port, TLS1_3_VERSION, other.get()) == server1.cert);
  }
  SECTION("an engine with a client certificate only")
  {
    TransportConfig cfg = dualRoleConfig(pki, *server, *client);
    cfg.serverTls = {};
    TcpEngine engine(cfg);
    REQUIRE(engine.start().isOk());
    requireUnchanged(engine.reloadTlsCertificates(), client1);
    putPair(*client, client2);
    requireChanged(engine.reloadTlsCertificates(), client2);
  }
}

TEST_CASE("T10 a reload that cannot be done", "[tls][reload][refusal]")
{
  TestPki pki;
  const auto files = pki.leaf("iora-server", {"DNS:iora-server"});
  const PemPair first = pemPair(*files);
  const PemPair second = pemPair(*pki.leaf("iora-server", {"DNS:iora-server"}));
  CertificateLog log;

  SECTION("before the start and after the stop")
  {
    TcpEngine engine(serverConfig(*files));
    requireRefused(engine.reloadTlsCertificates(), TransportError::Config, "engine not running");
    REQUIRE(engine.start().isOk());
    engine.stop();
    requireRefused(engine.reloadTlsCertificates(), TransportError::Config, "engine not running");
  }
  SECTION("UDP")
  {
    auto udp = Transport::udp();
    REQUIRE(udp->start().isOk());
    requireRefused(udp->reloadTlsCertificates(), TransportError::Config, "no TLS on this engine");
    udp->stop();
  }
  SECTION("no certificate")
  {
    auto tcp = Transport::tcp();
    REQUIRE(tcp->start().isOk());
    requireRefused(tcp->reloadTlsCertificates(), TransportError::Config,
                   "no certificate on this engine");
    tcp->stop();
  }
  SECTION("a server certificate without a key file")
  {
    TransportConfig cfg = serverConfig(*files);
    cfg.serverTls.keyFile.clear();
    TcpEngine engine(cfg);
    REQUIRE(engine.start().isOk());
    requireRefused(engine.reloadTlsCertificates(), TransportError::Config,
                   "no certificate on this engine");
  }
  SECTION("the exchange cannot be queued")
  {
    MtlsServer srv(serverConfig(*files));
    putPair(*files, second);
    TcpEngineTestAccess::injectEnqueueFailure(*srv.tx, true);
    requireRefused(srv.tx->reloadTlsCertificates(), TransportError::ShuttingDown,
                   "exchange not queued");
    TcpEngineTestAccess::injectEnqueueFailure(*srv.tx, false);
    waitForQueue(*srv.tx);
    CHECK(newInboundCert(srv.port) == first.cert);
    CHECK(log.infos().empty());
    requireChanged(srv.tx->reloadTlsCertificates(), second);
  }
  CHECK(log.warnings().empty());
}

TEST_CASE("T11 a certificate with an earlier end date is taken", "[tls][reload][refusal]")
{
  TestPki pki;
  const auto files = pki.leaf("iora-server", {"DNS:iora-server"});
  const PemPair second = pemPair(*pki.leaf("iora-server", {"DNS:iora-server"}, -kHour, kDay));
  REQUIRE(second.notAfter < pemPair(*files).notAfter);
  MtlsServer srv(serverConfig(*files));
  putPair(*files, second);
  requireChanged(srv.tx->reloadTlsCertificates(), second);
  waitForQueue(*srv.tx);
  CHECK(newInboundCert(srv.port) == second.cert);
}

TEST_CASE("T12 reloads beside stop() and start()", "[tls][reload][threads]")
{
  TestPki pki;
  const auto files = pki.leaf("iora-server", {"DNS:iora-server"});
  // The same key, so that every mix of the files fits.
  const PemPair first = pemPair(*files);
  const auto sameKey = [&](long life)
  {
    return pemPair(*pki.leaf("iora-server", {"DNS:iora-server"}, -kHour, life, nullptr, nullptr,
                             "serverAuth", files->key.get()));
  };
  const PemPair second = sameKey(90 * kDay);
  MtlsServer srv(serverConfig(*files));
  TcpEngine &engine = *srv.tx;
  const auto listen = [&]
  { return testnet::addLoopbackListeners(engine, SOCK_STREAM, TlsMode::Server); };

  SECTION("a reload of the run before cannot reach the next run")
  {
    std::promise<TlsReloadResult> answer;
    std::future<bool> started; // its end waits for the thread, after the pipe has let it go
    {
      HeldFile held(files->certFile->path, first.cert);
      held.startReader([&] { answer.set_value(engine.reloadTlsCertificates()); });
      REQUIRE(held.waitForReader());
      engine.stop();
      started = std::async(std::launch::async, [&] { return engine.start().isOk(); });
      CHECK(waitFor([&] { return engine.isRunning(); }));
      held.finish(second.cert);
    }
    REQUIRE(started.get());
    requireRefused(answer.get_future().get(), TransportError::ShuttingDown, "exchange not queued");
    CHECK(newInboundCert(listen()) == first.cert);
  }
  SECTION("a start that reads its files refuses a reload")
  {
    engine.stop();
    std::atomic<bool> started{false};
    {
      HeldFile held(files->certFile->path, second.cert);
      held.startReader([&] { started = engine.start().isOk(); });
      REQUIRE(held.waitForReader());
      requireRefused(engine.reloadTlsCertificates(), TransportError::Config, "engine not running");
      CHECK_FALSE(started.load());
      held.finish(first.cert);
    }
    REQUIRE(started.load());
    requireChanged(engine.reloadTlsCertificates(), second);
    CHECK(newInboundCert(listen()) == second.cert);
  }
  SECTION("two reloads: the slow one cannot put an older certificate over the newer one")
  {
    const PemPair third = sameKey(30 * kDay);
    std::promise<TlsReloadResult> slow;
    std::future<TlsReloadResult> fast;
    {
      HeldFile held(files->certFile->path, third.cert);
      held.startReader([&] { slow.set_value(engine.reloadTlsCertificates()); });
      REQUIRE(held.waitForReader());
      fast = std::async(std::launch::async, [&] { return engine.reloadTlsCertificates(); });
      CHECK(fast.wait_for(100ms) == std::future_status::timeout);
      held.finish(second.cert);
    }
    requireChanged(slow.get_future().get(), second);
    requireChanged(fast.get(), third);
    requireUnchanged(engine.reloadTlsCertificates(), third);
    waitForQueue(engine);
    const std::string shown = newInboundCert(srv.port);
    CHECK(shown == third.cert);
  }
  SECTION("free loop")
  {
    constexpr int kRounds = 30;
    constexpr int kRestarts = 3;
    int changed = 0, unchanged = 0, notRunning = 0, shuttingDown = 0, other = 0;
    for (int round = 0; round < kRounds; ++round)
    {
      const PemPair &inFile = round % 2 == 0 ? second : first;
      files->certFile->replace(inFile.cert);
      std::atomic<bool> done{false};
      std::atomic<bool> answered{false};
      std::thread reloader(
        [&]
        {
          while (!done.load(std::memory_order_relaxed))
          {
            const auto result = engine.reloadTlsCertificates();
            if (result.isOk()) { ++(result.value().changed ? changed : unchanged); }
            else if (result.error().code == TransportError::ShuttingDown) { ++shuttingDown; }
            else if (result.error().message == "engine not running") { ++notRunning; }
            else { ++other; }
            answered.store(true, std::memory_order_relaxed);
            std::this_thread::sleep_for(1ms);
          }
        });
      // In half of the rounds one reload of the running engine comes first.
      if (round % 4 >= 2) { waitFor([&] { return answered.load(std::memory_order_relaxed); }); }
      int starts = 0;
      for (int i = 0; i < kRestarts; ++i)
      {
        engine.stop();
        starts += engine.start().isOk() ? 1 : 0;
      }
      done.store(true, std::memory_order_relaxed);
      reloader.join();
      REQUIRE(starts == kRestarts);
      const auto last = engine.reloadTlsCertificates();
      REQUIRE(last.isOk());
      CHECK(last.value().leafPem == inFile.cert);
      waitForQueue(engine);
      CHECK(newInboundCert(listen()) == inFile.cert);
    }
    CHECK(other == 0);
    WARN("T12: changed " << changed << ", unchanged " << unchanged << ", not running "
                         << notRunning << ", shutting down " << shuttingDown);
  }
}

TEST_CASE("T14 the checks of the other side still work after a reload", "[tls][reload][exchange]")
{
  TestPki pki;
  const auto files = pki.leaf("iora-server", {"DNS:iora-server"});
  const auto good = pki.leaf("good-client", {"DNS:good-client"});
  const PemPair second = pemPair(*pki.leaf("iora-server", {"DNS:iora-server"}));
  TransportConfig cfg = dualRoleConfig(pki, *files, *files);
  cfg.serverTls.verifyPeerNames = {"good-client"};
  cfg.serverTls.alpn = "sip/2";
  MtlsServer srv(cfg);
  putPair(*files, second);
  requireChanged(srv.tx->reloadTlsCertificates(), second);
  waitForQueue(*srv.tx);
  const int version = GENERATE(TLS1_2_VERSION, TLS1_3_VERSION);
  CAPTURE(version);

  SECTION("a client without a certificate") { expectServerRejects(version, srv, nullptr); }
  SECTION("a client with another name")
  {
    const auto wrong = pki.leaf("wrong-client", {"DNS:wrong-client"});
    expectServerRejects(version, srv, wrong.get());
  }
  SECTION("a good client")
  {
    BareTlsClient client(version, good.get());
    offerAlpn(client, {"unknown", "sip/2"});
    REQUIRE(client.connect(srv.port) == 1);
    REQUIRE(echoes(client));
    CHECK(selectedAlpn(client) == "sip/2");
    CHECK(peerCertPem(client.ssl.get()) == second.cert);
    client.closeClean();
  }
  SECTION("our client and a server of another CA")
  {
    TestPki otherPki;
    const auto stranger = otherPki.leaf("iora-other", {"DNS:iora-other", "IP:127.0.0.1"});
    RecordingTlsPeer peer(*stranger, pki.caFile->path, version);
    openOutbound(srv, peer);
    CHECK(peer.refused() == 1);
    CHECK(waitFor([&] { return srv.closes.load() == 1; }));
    CHECK(srv.connects.load() == 0);
  }
}
