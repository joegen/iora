#pragma once

// Shared parts of the TLS tests: certificates made in the test, an iora TLS server
// with its counters, and a blocking bare-OpenSSL client.

#include <catch2/catch.hpp>

#include "iora/network/detail/tcp_engine.hpp"
#include "iora/network/transport_impl.hpp"
#include "iora_test_net_utils.hpp"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

namespace testtls {

using namespace iora::network;
using namespace std::chrono_literals;

inline bool waitFor(std::function<bool()> pred, std::chrono::milliseconds timeout = 3000ms)
{
  auto deadline = std::chrono::steady_clock::now() + timeout;
  while (!pred())
  {
    if (std::chrono::steady_clock::now() > deadline) { return false; }
    std::this_thread::sleep_for(1ms);
  }
  return true;
}

// ── Small OpenSSL RAII ────────────────────────────────────────────────────────
using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&::EVP_PKEY_free)>;
using X509Ptr = std::unique_ptr<X509, decltype(&::X509_free)>;

inline PkeyPtr genKey()
{
  EVP_PKEY *k = ::EVP_RSA_gen(2048); // OpenSSL 3.0 one-liner (non-deprecated)
  REQUIRE(k != nullptr);
  return PkeyPtr(k, &::EVP_PKEY_free);
}

inline void addExt(X509 *cert, X509V3_CTX *ctx, int nid, const std::string &value)
{
  X509_EXTENSION *ex = ::X509V3_EXT_conf_nid(nullptr, ctx, nid, value.c_str());
  REQUIRE(ex != nullptr);
  ::X509_add_ext(cert, ex, -1);
  ::X509_EXTENSION_free(ex);
}

/// Build a certificate. \p sanEntries are OpenSSL SAN tokens, e.g. "DNS:example.com",
/// "IP:127.0.0.1", "DNS:*.example.com". notBefore/notAfter are offsets in seconds
/// from now (negative notAfter => already expired). Pass issuerCert == nullptr
/// (and issuerKey == subjectKey) for a self-signed root CA; pass a non-null issuer
/// to sign an intermediate CA (isCa=true) or a leaf (isCa=false) by that issuer.
inline X509Ptr makeCert(EVP_PKEY *subjectKey, X509 *issuerCert, EVP_PKEY *issuerKey,
                        const std::string &cn, const std::vector<std::string> &sanEntries,
                        bool isCa, long notBeforeSec, long notAfterSec,
                        const std::string &extKeyUsage = "serverAuth,clientAuth")
{
  X509 *x = ::X509_new();
  REQUIRE(x != nullptr);
  ::X509_set_version(x, 2); // v3
  static long serial = 1000;
  ::ASN1_INTEGER_set(::X509_get_serialNumber(x), serial++);
  ::X509_gmtime_adj(::X509_getm_notBefore(x), notBeforeSec);
  ::X509_gmtime_adj(::X509_getm_notAfter(x), notAfterSec);
  ::X509_set_pubkey(x, subjectKey);

  X509_NAME *sn = ::X509_get_subject_name(x);
  ::X509_NAME_add_entry_by_txt(sn, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char *>(cn.c_str()), -1, -1, 0);
  ::X509_set_issuer_name(x, issuerCert ? ::X509_get_subject_name(issuerCert) : sn);

  X509V3_CTX ctx;
  X509V3_set_ctx_nodb(&ctx); // macro: (ctx)->db = NULL — no :: prefix
  ::X509V3_set_ctx(&ctx, issuerCert ? issuerCert : x, x, nullptr, nullptr, 0);
  if (isCa)
  {
    addExt(x, &ctx, NID_basic_constraints, "critical,CA:TRUE");
    addExt(x, &ctx, NID_key_usage, "critical,keyCertSign,cRLSign");
  }
  else
  {
    addExt(x, &ctx, NID_basic_constraints, "critical,CA:FALSE");
    addExt(x, &ctx, NID_key_usage, "critical,digitalSignature,keyEncipherment");
    addExt(x, &ctx, NID_ext_key_usage, extKeyUsage);
  }
  if (!sanEntries.empty())
  {
    std::string san;
    for (std::size_t i = 0; i < sanEntries.size(); ++i)
    {
      if (i) { san += ","; }
      san += sanEntries[i];
    }
    addExt(x, &ctx, NID_subject_alt_name, san);
  }
  REQUIRE(::X509_sign(x, issuerKey, ::EVP_sha256()) > 0);
  return X509Ptr(x, &::X509_free);
}

inline std::string toPemCert(X509 *x)
{
  BIO *b = ::BIO_new(::BIO_s_mem());
  ::PEM_write_bio_X509(b, x);
  char *data = nullptr;
  long n = ::BIO_get_mem_data(b, &data);
  std::string out(data, static_cast<std::size_t>(n));
  ::BIO_free(b);
  return out;
}

inline std::string toPemKey(EVP_PKEY *k)
{
  BIO *b = ::BIO_new(::BIO_s_mem());
  ::PEM_write_bio_PrivateKey(b, k, nullptr, nullptr, 0, nullptr, nullptr);
  char *data = nullptr;
  long n = ::BIO_get_mem_data(b, &data);
  std::string out(data, static_cast<std::size_t>(n));
  ::BIO_free(b);
  return out;
}

// Temp PEM file that unlinks itself.
struct TempPem
{
  std::string path;
  explicit TempPem(const std::string &contents, const char *tag)
  {
    static std::atomic<int> ctr{0};
    path = "/tmp/iora_tls_" + std::to_string(::getpid()) + "_" + std::to_string(ctr++) + "_" +
           tag + ".pem";
    std::ofstream f(path, std::ios::binary);
    f << contents;
    f.close();
  }
  ~TempPem()
  {
    if (!path.empty()) { ::unlink(path.c_str()); }
  }
  TempPem(const TempPem &) = delete;
  TempPem &operator=(const TempPem &) = delete;
};

// A CA + convenience leaf builders, materialized to temp files.
struct TestPki
{
  PkeyPtr caKey;
  X509Ptr caCert;
  std::unique_ptr<TempPem> caFile;

  explicit TestPki(const std::string &caCn = "iora-test-ca")
    : caKey(genKey()), caCert(nullptr, &::X509_free)
  {
    caCert = makeCert(caKey.get(), nullptr, caKey.get(), caCn, {}, true,
                      -3600, 3600 * 24 * 365);
    caFile = std::make_unique<TempPem>(toPemCert(caCert.get()), "ca");
  }

  // A leaf signed by this CA. Returns (cert-file, key-file) temp paths.
  struct Leaf
  {
    PkeyPtr key;
    X509Ptr cert;
    std::unique_ptr<TempPem> certFile;
    std::unique_ptr<TempPem> keyFile;
  };

  std::shared_ptr<Leaf> leaf(const std::string &cn, const std::vector<std::string> &sans,
                             long notBeforeSec = -3600, long notAfterSec = 3600 * 24 * 365,
                             X509 *signer = nullptr, EVP_PKEY *signerKey = nullptr,
                             const std::string &extKeyUsage = "serverAuth,clientAuth")
  {
    auto lf = std::make_shared<Leaf>(Leaf{genKey(), X509Ptr(nullptr, &::X509_free), nullptr, nullptr});
    lf->cert = makeCert(lf->key.get(), signer ? signer : caCert.get(),
                        signerKey ? signerKey : caKey.get(), cn, sans, false, notBeforeSec,
                        notAfterSec, extKeyUsage);
    lf->certFile = std::make_unique<TempPem>(toPemCert(lf->cert.get()), "leaf");
    lf->keyFile = std::make_unique<TempPem>(toPemKey(lf->key.get()), "key");
    return lf;
  }

  // An intermediate CA signed BY this root (not self-signed) — for chain tests.
  struct Ca
  {
    PkeyPtr key;
    X509Ptr cert;
  };
  Ca intermediate(const std::string &cn)
  {
    auto k = genKey();
    auto c = makeCert(k.get(), caCert.get(), caKey.get(), cn, {}, /*isCa=*/true, -3600,
                      3600 * 24 * 365);
    return Ca{std::move(k), std::move(c)};
  }
};

// Server-side mTLS: an iora LISTENER with serverTls.verifyPeer requires AND verifies a
// client certificate, and accepts session resumption. The iora SERVER is the unit under
// test; the client is bare OpenSSL pinned to one TLS version.
inline TransportConfig makeMtlsServerConfig(const TestPki::Leaf &serverLeaf, const std::string &caFile,
                                     bool verifyPeer,
                                     const std::vector<std::string> &names = {},
                                     unsigned flags = kHttpsHostFlags)
{
  TransportConfig cfg{};
  cfg.serverTls.enabled = true;
  cfg.serverTls.defaultMode = TlsMode::Server;
  cfg.serverTls.certFile = serverLeaf.certFile->path;
  cfg.serverTls.keyFile = serverLeaf.keyFile->path;
  cfg.serverTls.verifyPeer = verifyPeer;
  cfg.serverTls.caFile = caFile;
  cfg.serverTls.verifyPeerNames = names;
  cfg.serverTls.verifyPeerNameFlags = flags;
  return cfg;
}

struct MtlsServer
{
  std::mutex m;
  std::vector<TransportErrorInfo> closeInfos;
  std::atomic<int> accepted{0};
  std::atomic<int> connects{0};
  std::atomic<int> closes{0};
  std::atomic<std::size_t> dataBytes{0};
  std::uint16_t port{0};
  std::unique_ptr<TcpEngine> tx;

  MtlsServer(const TestPki::Leaf &serverLeaf, const std::string &caFile, bool verifyPeer,
             const std::vector<std::string> &names = {}, unsigned flags = kHttpsHostFlags)
  {
    tx = std::make_unique<TcpEngine>(
      makeMtlsServerConfig(serverLeaf, caFile, verifyPeer, names, flags));
    iora::network::detail::EngineBase::Callbacks cbs{};
    cbs.onAccept = [this](SessionId, const TransportAddress &) { accepted++; };
    cbs.onConnect = [this](SessionId, const TransportAddress &) { connects++; };
    cbs.onData = [this](SessionId sid, iora::core::BufferView data,
                        std::chrono::steady_clock::time_point)
    {
      dataBytes += data.size();
      tx->send(sid, data.data(), data.size());
    };
    cbs.onClose = [this](SessionId, const TransportErrorInfo &e)
    {
      {
        std::lock_guard<std::mutex> lk(m);
        closeInfos.push_back(e);
      }
      closes++;
    };
    tx->setCallbacks(cbs);
    REQUIRE(tx->start().isOk());
    port = testnet::addLoopbackListeners(*tx, SOCK_STREAM, TlsMode::Server);
  }

  ~MtlsServer()
  {
    if (tx)
    {
      tx->stop();
    }
  }

  std::vector<TransportErrorInfo> closeInfoList()
  {
    std::lock_guard<std::mutex> lk(m);
    return closeInfos;
  }

  std::uint64_t tlsFailures() const { return tx->getStats().tlsFailures; }
};

// Blocking bare-OpenSSL client pinned to one protocol version. The socket has 5 s
// send/receive timeouts so a hung regression fails in-test; a receive timeout is
// reported separately and never counts as "peer closed".
struct BareTlsClient
{
  std::unique_ptr<SSL_CTX, decltype(&::SSL_CTX_free)> ctx{nullptr, &::SSL_CTX_free};
  testnet::ScopedFd fd;
  std::unique_ptr<SSL, decltype(&::SSL_free)> ssl{nullptr, &::SSL_free};
  bool fatal{false};

  BareTlsClient(int version, const TestPki::Leaf *clientLeaf, bool noTicket = false)
  {
    ctx.reset(::SSL_CTX_new(::TLS_client_method()));
    REQUIRE(ctx != nullptr);
    REQUIRE(::SSL_CTX_set_min_proto_version(ctx.get(), version) == 1);
    REQUIRE(::SSL_CTX_set_max_proto_version(ctx.get(), version) == 1);
    if (noTicket)
    {
      ::SSL_CTX_set_options(ctx.get(), SSL_OP_NO_TICKET);
    }
    if (clientLeaf != nullptr)
    {
      REQUIRE(::SSL_CTX_use_certificate_file(ctx.get(), clientLeaf->certFile->path.c_str(),
                                             SSL_FILETYPE_PEM) == 1);
      REQUIRE(::SSL_CTX_use_PrivateKey_file(ctx.get(), clientLeaf->keyFile->path.c_str(),
                                            SSL_FILETYPE_PEM) == 1);
    }
  }

  int connect(std::uint16_t port, SSL_SESSION *resume = nullptr)
  {
    release();
    fatal = false;
    fd = testnet::ScopedFd(testnet::connectLoopbackTcp(port, 5));
    REQUIRE(fd.get() >= 0);
    timeval tv{};
    tv.tv_sec = 5;
    ::setsockopt(fd.get(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    ssl.reset(::SSL_new(ctx.get()));
    REQUIRE(ssl != nullptr);
    ::SSL_set_fd(ssl.get(), fd.get());
    if (resume != nullptr)
    {
      REQUIRE(::SSL_set_session(ssl.get(), resume) == 1);
    }
    int rc = ::SSL_connect(ssl.get());
    if (rc != 1)
    {
      fatal = true;
    }
    return rc;
  }

  int write(const std::string &payload)
  {
    int n = ::SSL_write(ssl.get(), payload.data(), static_cast<int>(payload.size()));
    if (n <= 0)
    {
      fatal = true;
    }
    return n;
  }

  int read(std::string &out, bool &timedOut)
  {
    char buf[4096];
    errno = 0;
    int n = ::SSL_read(ssl.get(), buf, sizeof(buf));
    int savedErrno = errno;
    timedOut = false;
    if (n > 0)
    {
      out.append(buf, static_cast<std::size_t>(n));
      return n;
    }
    int e = ::SSL_get_error(ssl.get(), n);
    timedOut = e == SSL_ERROR_WANT_READ ||
               (e == SSL_ERROR_SYSCALL && (savedErrno == EAGAIN || savedErrno == EWOULDBLOCK));
    fatal = true;
    return n;
  }

  std::string readExact(std::size_t want)
  {
    std::string out;
    while (out.size() < want)
    {
      bool timedOut = false;
      if (read(out, timedOut) <= 0)
      {
        break;
      }
    }
    return out;
  }

  void closeClean()
  {
    if (ssl != nullptr && !fatal)
    {
      ::SSL_shutdown(ssl.get());
    }
    release();
  }

  void release()
  {
    ssl.reset();
    fd = testnet::ScopedFd{};
  }
};

inline void expectServerRejects(int version, MtlsServer &srv, const TestPki::Leaf *clientLeaf)
{
  const auto failuresBefore = srv.tlsFailures();
  BareTlsClient client(version, clientLeaf);
  int rc = client.connect(srv.port);
  if (version == TLS1_2_VERSION)
  {
    REQUIRE(rc != 1);
  }
  else
  {
    REQUIRE(rc == 1);
    (void)client.write("ping");
    std::string got;
    bool timedOut = false;
    REQUIRE(client.read(got, timedOut) <= 0);
    REQUIRE_FALSE(timedOut);
  }
  REQUIRE(waitFor([&] { return srv.closes.load() == 1; }));
  REQUIRE(srv.accepted.load() == 1);
  REQUIRE(srv.connects.load() == 0);
  REQUIRE(srv.dataBytes.load() == 0);
  auto infos = srv.closeInfoList();
  REQUIRE(infos.size() == 1);
  REQUIRE(infos[0].code == TransportError::TLSHandshake);
  REQUIRE(infos[0].sysErrno == 0);
  REQUIRE(waitFor([&] { return srv.tlsFailures() - failuresBefore >= 1; }));
  REQUIRE(srv.tlsFailures() - failuresBefore == 1);
}

inline void expectServerAccepts(int version, MtlsServer &srv, const TestPki::Leaf *clientLeaf)
{
  const auto failuresBefore = srv.tlsFailures();
  BareTlsClient client(version, clientLeaf);
  REQUIRE(client.connect(srv.port) == 1);
  REQUIRE(client.write("ping") == 4);
  REQUIRE(client.readExact(4) == "ping");
  REQUIRE(waitFor([&] { return srv.connects.load() == 1; }));
  REQUIRE(srv.closes.load() == 0);
  REQUIRE(srv.tlsFailures() == failuresBefore);
  client.closeClean();
}

constexpr char kClientCertMarker[] = "(client certificate:";

std::string clientCertReason(long verifyError)
{
  return std::string(kClientCertMarker) + " " + ::X509_verify_cert_error_string(verifyError) +
         ")";
}

struct ResumeVariant
{
  const char *name;
  int version;
  bool noTicket;
};

} // namespace testtls
