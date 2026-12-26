// A renewed TLS certificate is used without a restart of the engine.
//
// Tracker: coding_trackers tasks/iora/ongoing/2026-12-26-18_tls-certificate-reload-without-restart_P0
// Arch doc: architecture/iora/tls_certificate_reload.json (testPlan.iora, rows T1 to T15)

#define CATCH_CONFIG_MAIN
#include <catch2/catch.hpp>

#include "iora_test_net_utils.hpp"
#include "tls_test_support.hpp"

#include <string>

using namespace iora::network;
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
