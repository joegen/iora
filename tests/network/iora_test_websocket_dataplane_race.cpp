// Copyright (c) 2025 Joegen Baclor
// SPDX-License-Identifier: MPL-2.0
//
// Tracker 2026-09-12-2 (DATA-PLANE): WebSocket handshake-window data-plane
// ordering. Builds on the landed core (2026-09-11-23). These tests make the
// data-plane races deterministic via the WsUpgradePhase seam (pause the pool
// worker at a precise handshake phase) plus a RAW client socket so we control
// inbound-frame and close timing and can capture the exact egress byte order.
//
// Scope (design_proposal_v3): inbound teardown/onMessage gating vs onConnect
// (findings G + 6), outbound frame/101 ordering (finding 5), the terminalFired
// claim (C1/TS-1), the deferred teardown (H1/H2), the leftover splice (H3), the
// inbound cap (H5), and the L-1 double-onConnect guard (P18). Every case is a
// must-fail regression for a specific round-1/round-2 finding.

#define CATCH_CONFIG_MAIN
#include <catch2/catch.hpp>

#include <iora/network/websocket_server.hpp>
#include <iora/network/websocket_frame.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <future>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace iora::network;
using namespace std::chrono_literals;

// ── Timing / port helpers (mirror iora_test_websocket_upgrade_race.cpp) ─────────

static std::uint16_t nextPort()
{
  static std::atomic<std::uint16_t> base{static_cast<std::uint16_t>(
    9700 + (std::chrono::steady_clock::now().time_since_epoch().count() % 700))};
  return base.fetch_add(1);
}

template <typename Pred>
static bool waitFor(Pred pred, std::chrono::milliseconds timeout = 5000ms)
{
  auto deadline = std::chrono::steady_clock::now() + timeout;
  while (!pred())
  {
    if (std::chrono::steady_clock::now() > deadline)
    {
      return false;
    }
    std::this_thread::sleep_for(2ms);
  }
  return true;
}

static std::string upgradeRequest(const char *version = "13")
{
  return std::string("GET / HTTP/1.1\r\n"
                     "Host: 127.0.0.1\r\n"
                     "Upgrade: websocket\r\n"
                     "Connection: Upgrade\r\n"
                     "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                     "Sec-WebSocket-Version: ") +
         version + "\r\n\r\n";
}

// ── Raw client socket (control connect/close/inbound-frame timing) ──────────────

static int rawConnect(std::uint16_t port)
{
  int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0)
  {
    return -1;
  }
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
  if (::connect(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0)
  {
    ::close(fd);
    return -1;
  }
  return fd;
}

static int rawUpgradeConnect(std::uint16_t port, const char *version = "13")
{
  int fd = rawConnect(port);
  if (fd >= 0)
  {
    auto req = upgradeRequest(version);
    ::send(fd, req.data(), req.size(), 0);
  }
  return fd;
}

static std::string readAvail(int fd, std::chrono::milliseconds t = 500ms)
{
  std::string out;
  char buf[2048];
  auto deadline = std::chrono::steady_clock::now() + t;
  timeval tv{};
  tv.tv_sec = 0;
  tv.tv_usec = 50 * 1000;
  ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  while (std::chrono::steady_clock::now() < deadline)
  {
    ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
    if (n > 0)
    {
      out.append(buf, static_cast<std::size_t>(n));
    }
    else if (n == 0)
    {
      break; // peer closed
    }
    else
    {
      break; // timeout / would-block
    }
  }
  return out;
}

// ── Masked client frame builder (client->server frames MUST be masked, §5.1) ────

static std::vector<std::uint8_t> maskedFrame(WebSocketFrame f)
{
  // A fixed, non-zero mask key is fine for a test; the server unmasks with the
  // key carried in the frame regardless of its value.
  f.masked = true;
  f.maskKey[0] = 0x12;
  f.maskKey[1] = 0x34;
  f.maskKey[2] = 0x56;
  f.maskKey[3] = 0x78;
  return f.serialize(true);
}

// Offset of the first WebSocket frame byte in an egress capture: everything up
// to and including the end of the "\r\n\r\n" that terminates the 101 response.
// Returns std::string::npos if no complete 101 header block is present.
static std::size_t firstFrameOffset(const std::string &wire)
{
  auto hdrEnd = wire.find("\r\n\r\n");
  if (hdrEnd == std::string::npos)
  {
    return std::string::npos;
  }
  return hdrEnd + 4;
}

// ── Logging + fault-injection server ────────────────────────────────────────────

struct CbLog
{
  std::mutex mu;
  std::vector<std::string> events; // ordered: "connect", "msg:...", "close:CODE", "error"
  std::atomic<int> connects{0};
  std::atomic<int> messages{0};
  std::atomic<int> closes{0};
  std::atomic<int> errors{0};

  void connect()
  {
    std::lock_guard<std::mutex> lk(mu);
    events.push_back("connect");
    connects.fetch_add(1);
  }
  void message(const std::string &text)
  {
    std::lock_guard<std::mutex> lk(mu);
    events.push_back("msg:" + text);
    messages.fetch_add(1);
  }
  void close(std::uint16_t code)
  {
    std::lock_guard<std::mutex> lk(mu);
    events.push_back("close:" + std::to_string(code));
    closes.fetch_add(1);
  }
  void error(const std::string &msg)
  {
    std::lock_guard<std::mutex> lk(mu);
    events.push_back("error");
    (void)msg;
    errors.fetch_add(1);
  }
  std::vector<std::string> snapshot()
  {
    std::lock_guard<std::mutex> lk(mu);
    return events;
  }
};

class DataPlaneServer : public WebSocketServer
{
public:
  DataPlaneServer(const std::string &host, std::uint16_t port) : WebSocketServer(host, port) {}

  void armPauseAt(WsUpgradePhase phase)
  {
    _blockAt = phase;
    _armed.store(true);
  }
  bool waitReached(std::chrono::milliseconds t = 5000ms)
  {
    return _reached.get_future().wait_for(t) == std::future_status::ready;
  }
  void releaseWorker() { _release.set_value(); }
  bool waitTransportClosed(int atLeast = 1, std::chrono::milliseconds t = 5000ms)
  {
    return waitFor([&] { return _closedHookCount.load() >= atLeast; }, t);
  }
  std::size_t wsSessions() const { return wsSessionCountForTest(); }
  std::size_t upgradedSessions() const { return upgradedSessionCountForTest(); }
  void armDrainThrowOnce() { _throwDrainFrame.store(true); }
  int drainFrameCalls() const { return _drainFrameCalls.load(); }

protected:
  void onUpgradeRacePhase(SessionId, WsUpgradePhase phase) override
  {
    if (_armed.load() && phase == _blockAt && !_paused.exchange(true))
    {
      _reached.set_value();
      _release.get_future().wait();
    }
  }
  void onDrainFrameForTest(SessionId) override
  {
    _drainFrameCalls.fetch_add(1); // spin detector (CRITICAL-1): bounded per real frame
    if (_throwDrainFrame.exchange(false))
    {
      throw std::runtime_error("injected drain-frame fault");
    }
  }
  void onTransportSessionClosed(SessionId) override { _closedHookCount.fetch_add(1); }

private:
  std::atomic<bool> _armed{false};
  std::atomic<bool> _paused{false};
  WsUpgradePhase _blockAt{WsUpgradePhase::BeforeMark};
  std::promise<void> _reached;
  std::promise<void> _release;
  std::atomic<int> _closedHookCount{0};
  std::atomic<bool> _throwDrainFrame{false};
  std::atomic<int> _drainFrameCalls{0};
};

static void wireLog(DataPlaneServer &server, CbLog &log)
{
  server.setOnConnect([&](SessionId, const std::string &) { log.connect(); });
  server.setOnTextMessage([&](SessionId, const std::string &t) { log.message(t); });
  server.setOnClose([&](SessionId, std::uint16_t code, const std::string &) { log.close(code); });
  server.setOnError([&](SessionId, const std::string &m) { log.error(m); });
}

static std::uint8_t opcodeAt(const std::string &wire, std::size_t off)
{
  return static_cast<std::uint8_t>(wire[off]) & 0x0F;
}

// ── Inbound gating: onMessage / onClose / onError never precede onConnect ────────

// Finding 6: an in-window DATA frame must deliver onMessage AFTER onConnect.
TEST_CASE("WS data-plane: in-window TEXT frame -> onMessage strictly after onConnect",
          "[ws][dataplane]")
{
  auto port = nextPort();
  DataPlaneServer server("127.0.0.1", port);
  CbLog log;
  wireLog(server, log);
  server.armPauseAt(WebSocketServer::WsUpgradePhase::AfterMark);
  server.start();
  std::this_thread::sleep_for(100ms);

  int fd = rawUpgradeConnect(port);
  REQUIRE(fd >= 0);
  REQUIRE(server.waitReached()); // paused at AfterMark: marked upgraded, onConnect not fired

  auto tf = maskedFrame(WebSocketFrame::makeText("hello"));
  ::send(fd, tf.data(), tf.size(), 0);
  std::this_thread::sleep_for(80ms); // let the I/O thread buffer it (connectDelivered=false)
  REQUIRE(log.connects.load() == 0);
  REQUIRE(log.messages.load() == 0); // NOT parsed/delivered in-window (P11)
  server.releaseWorker();

  REQUIRE(waitFor([&] { return log.messages.load() >= 1; }));
  std::this_thread::sleep_for(80ms);
  auto ev = log.snapshot();
  REQUIRE(ev.size() >= 2);
  REQUIRE(ev[0] == "connect");
  REQUIRE(ev[1] == "msg:hello"); // onMessage AFTER onConnect
  ::close(fd);
  server.stop();
}

// Finding G: an in-window inbound CLOSE(1000) surfaces onClose(1000) AFTER onConnect,
// exactly once, with the graceful code (never masked to 1006).
TEST_CASE("WS data-plane: in-window CLOSE(1000) -> onClose(1000) after onConnect, once",
          "[ws][dataplane]")
{
  auto port = nextPort();
  DataPlaneServer server("127.0.0.1", port);
  CbLog log;
  wireLog(server, log);
  server.armPauseAt(WebSocketServer::WsUpgradePhase::AfterMark);
  server.start();
  std::this_thread::sleep_for(100ms);

  int fd = rawUpgradeConnect(port);
  REQUIRE(fd >= 0);
  REQUIRE(server.waitReached());
  auto cf = maskedFrame(WebSocketFrame::makeClose(1000, ""));
  ::send(fd, cf.data(), cf.size(), 0);
  std::this_thread::sleep_for(80ms);
  REQUIRE(log.connects.load() == 0);
  server.releaseWorker();

  REQUIRE(waitFor([&] { return log.closes.load() >= 1; }));
  std::this_thread::sleep_for(120ms);
  auto ev = log.snapshot();
  REQUIRE(ev.size() >= 2);
  REQUIRE(ev[0] == "connect");
  REQUIRE(ev[1] == "close:1000"); // decoded graceful code, after onConnect
  REQUIRE(log.closes.load() == 1);
  REQUIRE(log.errors.load() == 0);
  ::close(fd);
  server.stop();
}

// Finding G: an in-window protocol error (unmasked client frame) fires _onError
// (the terminal channel), AFTER onConnect, and NOT _onClose.
TEST_CASE("WS data-plane: in-window unmasked frame -> onError after onConnect, no onClose",
          "[ws][dataplane]")
{
  auto port = nextPort();
  DataPlaneServer server("127.0.0.1", port);
  CbLog log;
  wireLog(server, log);
  server.armPauseAt(WebSocketServer::WsUpgradePhase::AfterMark);
  server.start();
  std::this_thread::sleep_for(100ms);

  int fd = rawUpgradeConnect(port);
  REQUIRE(fd >= 0);
  REQUIRE(server.waitReached());
  auto bad = WebSocketFrame::makeText("x").serialize(false); // UNMASKED = §5.1 violation
  ::send(fd, bad.data(), bad.size(), 0);
  std::this_thread::sleep_for(80ms);
  server.releaseWorker();

  REQUIRE(waitFor([&] { return log.errors.load() >= 1; }));
  std::this_thread::sleep_for(120ms);
  auto ev = log.snapshot();
  REQUIRE(ev.size() >= 2);
  REQUIRE(ev[0] == "connect");
  REQUIRE(ev[1] == "error"); // _onError is the terminal channel, after onConnect
  REQUIRE(log.closes.load() == 0); // protocol error does NOT also fire _onClose
  ::close(fd);
  server.stop();
}

// C1 / H-A: an in-window graceful CLOSE(1000) followed by a transport FIN yields
// EXACTLY ONE onClose(1000) — the decoded code wins the terminalFired claim over
// the deferred transport 1006 (no double free, no code masking).
TEST_CASE("WS data-plane: in-window CLOSE(1000) + transport FIN -> one onClose(1000)",
          "[ws][dataplane]")
{
  auto port = nextPort();
  DataPlaneServer server("127.0.0.1", port);
  CbLog log;
  wireLog(server, log);
  server.armPauseAt(WebSocketServer::WsUpgradePhase::AfterMark);
  server.start();
  std::this_thread::sleep_for(100ms);

  int fd = rawUpgradeConnect(port);
  REQUIRE(fd >= 0);
  REQUIRE(server.waitReached());
  auto cf = maskedFrame(WebSocketFrame::makeClose(1000, ""));
  ::send(fd, cf.data(), cf.size(), 0);
  std::this_thread::sleep_for(40ms); // ensure the CLOSE bytes are delivered before the FIN
  ::close(fd);                       // graceful FIN -> transport close (defers, connectDelivered=false)
  REQUIRE(server.waitTransportClosed());
  server.releaseWorker();

  REQUIRE(waitFor([&] { return log.closes.load() >= 1; }));
  std::this_thread::sleep_for(150ms);
  auto ev = log.snapshot();
  REQUIRE(ev.size() >= 2);
  REQUIRE(ev[0] == "connect");
  REQUIRE(ev[1] == "close:1000"); // decoded 1000, NOT the transport 1006
  REQUIRE(log.closes.load() == 1); // exactly once (claim serialized the two fires)
  server.stop();
}

// ── Outbound ordering: no WS frame egresses before the 101 ───────────────────────

// Finding 5: an in-window PING's auto-Pong must be flushed AFTER the 101.
TEST_CASE("WS data-plane: in-window PING -> 101 precedes the Pong on the wire",
          "[ws][dataplane]")
{
  auto port = nextPort();
  DataPlaneServer server("127.0.0.1", port);
  CbLog log;
  wireLog(server, log);
  server.armPauseAt(WebSocketServer::WsUpgradePhase::AfterMark);
  server.start();
  std::this_thread::sleep_for(100ms);

  int fd = rawUpgradeConnect(port);
  REQUIRE(fd >= 0);
  REQUIRE(server.waitReached());
  auto pf = maskedFrame(WebSocketFrame::makePing({0x01, 0x02}));
  ::send(fd, pf.data(), pf.size(), 0);
  std::this_thread::sleep_for(80ms);
  server.releaseWorker();

  std::string wire = readAvail(fd, 2000ms);
  REQUIRE(wire.find("HTTP/1.1 101") == 0); // 101 is first on the wire
  auto off = firstFrameOffset(wire);
  REQUIRE(off != std::string::npos);
  REQUIRE(off < wire.size());         // a WS frame follows the 101
  REQUIRE(opcodeAt(wire, off) == 0x0A); // PONG, AFTER the 101
  ::close(fd);
  server.stop();
}

// Finding 5 / H3: an app sendText from INSIDE onConnect is queued and flushed
// AFTER the 101, never dropped, never before the handshake response.
TEST_CASE("WS data-plane: app sendText in onConnect -> flushed after the 101",
          "[ws][dataplane]")
{
  auto port = nextPort();
  DataPlaneServer server("127.0.0.1", port);
  std::atomic<int> connects{0};
  server.setOnConnect([&](SessionId sid, const std::string &)
  {
    connects.fetch_add(1);
    server.sendText(sid, "greet"); // handshakeResponseSent==false -> queued
  });
  server.start();
  std::this_thread::sleep_for(100ms);

  int fd = rawUpgradeConnect(port);
  REQUIRE(fd >= 0);
  std::string wire = readAvail(fd, 2000ms);
  REQUIRE(connects.load() == 1);
  REQUIRE(wire.find("HTTP/1.1 101") == 0);
  auto off = firstFrameOffset(wire);
  REQUIRE(off != std::string::npos);
  REQUIRE(off < wire.size());
  REQUIRE(opcodeAt(wire, off) == 0x01);          // TEXT frame, after the 101
  REQUIRE(wire.find("greet", off) != std::string::npos); // payload not dropped
  ::close(fd);
  server.stop();
}

// ── Steady-state regression (the refactor must not break the normal path) ────────

TEST_CASE("WS data-plane: steady-state TEXT echo then CLOSE(1000)", "[ws][dataplane]")
{
  auto port = nextPort();
  DataPlaneServer server("127.0.0.1", port);
  CbLog log;
  wireLog(server, log);
  server.start();
  std::this_thread::sleep_for(100ms);

  int fd = rawUpgradeConnect(port);
  REQUIRE(fd >= 0);
  std::string resp = readAvail(fd, 2000ms);
  REQUIRE(resp.find("HTTP/1.1 101") != std::string::npos);
  REQUIRE(waitFor([&] { return log.connects.load() >= 1; }));

  auto tf = maskedFrame(WebSocketFrame::makeText("hi"));
  ::send(fd, tf.data(), tf.size(), 0);
  REQUIRE(waitFor([&] { return log.messages.load() >= 1; }));

  auto cf = maskedFrame(WebSocketFrame::makeClose(1000, ""));
  ::send(fd, cf.data(), cf.size(), 0);
  REQUIRE(waitFor([&] { return log.closes.load() >= 1; }));
  std::this_thread::sleep_for(80ms);

  auto ev = log.snapshot();
  REQUIRE(ev.size() == 3);
  REQUIRE(ev[0] == "connect");
  REQUIRE(ev[1] == "msg:hi");
  REQUIRE(ev[2] == "close:1000");
  // The server echoed a CLOSE (opcode 0x88) on the wire.
  std::string tail = readAvail(fd, 800ms);
  bool sawCloseEcho = false;
  for (std::size_t i = 0; i + 1 < tail.size(); ++i)
  {
    if ((static_cast<std::uint8_t>(tail[i]) & 0x0F) == 0x08)
    {
      sawCloseEcho = true;
      break;
    }
  }
  REQUIRE(sawCloseEcho);
  ::close(fd);
  server.stop();
}

// P18 / double-upgrade regression: two pipelined upgrades on one sid still yield
// exactly one onConnect and one 101 (the marker guard must not break the winner).
TEST_CASE("WS data-plane: concurrent double-upgrade -> exactly one onConnect",
          "[ws][dataplane]")
{
  auto port = nextPort();
  DataPlaneServer server("127.0.0.1", port);
  CbLog log;
  wireLog(server, log);
  server.start();
  std::this_thread::sleep_for(100ms);

  int fd = rawConnect(port);
  REQUIRE(fd >= 0);
  std::string two = upgradeRequest() + upgradeRequest();
  ::send(fd, two.data(), two.size(), 0);

  REQUIRE(waitFor([&] { return log.connects.load() >= 1; }));
  std::this_thread::sleep_for(200ms);
  REQUIRE(log.connects.load() == 1);
  REQUIRE(server.wsSessions() == 1);

  std::string resp = readAvail(fd, 1000ms);
  REQUIRE(resp.find("HTTP/1.1 101") != std::string::npos);
  REQUIRE(resp.find("HTTP/1.1 4") == std::string::npos);
  REQUIRE(resp.find("HTTP/1.1 5") == std::string::npos);
  ::close(fd);
  server.stop();
}

// ── Round-1 steps-4-8 regression additions (fold of review findings) ─────────────

// WEB-M2/H5/D3: an in-window inbound FLOOD exceeding maxFrameSize+14 is bounded and
// closed 1009 (via _onError) AFTER onConnect — must FAIL against an uncapped P11.
TEST_CASE("WS data-plane: in-window inbound flood -> bounded, 1009 after onConnect",
          "[ws][dataplane]")
{
  auto port = nextPort();
  DataPlaneServer server("127.0.0.1", port);
  server.setMaxFrameSize(4096); // small cap so the flood is cheap
  CbLog log;
  wireLog(server, log);
  server.armPauseAt(WebSocketServer::WsUpgradePhase::AfterMark);
  server.start();
  std::this_thread::sleep_for(100ms);

  int fd = rawUpgradeConnect(port);
  REQUIRE(fd >= 0);
  REQUIRE(server.waitReached());
  // Stream > maxFrameSize+14 of unparsed bytes while onConnect is paused.
  std::vector<std::uint8_t> junk(9000, 0x00);
  ::send(fd, junk.data(), junk.size(), 0);
  std::this_thread::sleep_for(120ms);
  REQUIRE(log.connects.load() == 0);
  server.releaseWorker();

  REQUIRE(waitFor([&] { return log.errors.load() >= 1; }));
  std::this_thread::sleep_for(120ms);
  auto ev = log.snapshot();
  REQUIRE(ev.size() >= 2);
  REQUIRE(ev[0] == "connect"); // onConnect strictly precedes the overflow terminal (D3)
  REQUIRE(ev[1] == "error");
  ::close(fd);
  server.stop();
}

// web-MEDIUM-1/D7: a single LEGAL max-payload frame pipelined in-window is delivered,
// NOT falsely rejected 1009 at the maxFrameSize boundary.
TEST_CASE("WS data-plane: in-window single max-payload frame -> delivered, not 1009",
          "[ws][dataplane]")
{
  auto port = nextPort();
  DataPlaneServer server("127.0.0.1", port);
  server.setMaxFrameSize(4096);
  CbLog log;
  wireLog(server, log);
  server.armPauseAt(WebSocketServer::WsUpgradePhase::AfterMark);
  server.start();
  std::this_thread::sleep_for(100ms);

  int fd = rawUpgradeConnect(port);
  REQUIRE(fd >= 0);
  REQUIRE(server.waitReached());
  std::string maxPayload(4096, 'a'); // exactly maxFrameSize
  auto tf = maskedFrame(WebSocketFrame::makeText(maxPayload));
  ::send(fd, tf.data(), tf.size(), 0);
  std::this_thread::sleep_for(120ms);
  server.releaseWorker();

  REQUIRE(waitFor([&] { return log.messages.load() >= 1; }));
  std::this_thread::sleep_for(80ms);
  auto ev = log.snapshot();
  REQUIRE(ev.size() >= 2);
  REQUIRE(ev[0] == "connect");
  REQUIRE(ev[1] == std::string("msg:") + maxPayload); // delivered, not 1009
  REQUIRE(log.errors.load() == 0);
  ::close(fd);
  server.stop();
}

// H3/P11: a fragmented message split across the HTTP-leftover (same segment as the
// Upgrade) and the in-window buffer reassembles in stream order — must FAIL against
// drain-window-first / append-after.
TEST_CASE("WS data-plane: fragment START in leftover + CONTINUATION in window -> in order",
          "[ws][dataplane]")
{
  auto port = nextPort();
  DataPlaneServer server("127.0.0.1", port);
  CbLog log;
  wireLog(server, log);
  server.armPauseAt(WebSocketServer::WsUpgradePhase::BeforeMark);
  server.start();
  std::this_thread::sleep_for(100ms);

  // Same-segment: Upgrade request + a masked TEXT fragment START (fin=false).
  auto start = maskedFrame(WebSocketFrame::makeText("Hello ", /*fin=*/false));
  int fd = rawConnect(port);
  REQUIRE(fd >= 0);
  std::string seg = upgradeRequest();
  seg.append(reinterpret_cast<const char *>(start.data()), start.size());
  ::send(fd, seg.data(), seg.size(), 0);
  REQUIRE(server.waitReached()); // paused BeforeMark; leftover (START) sits in _sessionInfo

  // While paused, send the CONTINUATION (fin=true) — it lands in the window buffer.
  auto cont = maskedFrame(WebSocketFrame::makeContinuation(
    std::vector<std::uint8_t>{'w', 'o', 'r', 'l', 'd'}, /*fin=*/true));
  ::send(fd, cont.data(), cont.size(), 0);
  std::this_thread::sleep_for(100ms);
  server.releaseWorker();

  REQUIRE(waitFor([&] { return log.messages.load() >= 1; }));
  std::this_thread::sleep_for(80ms);
  auto ev = log.snapshot();
  REQUIRE(ev.size() >= 2);
  REQUIRE(ev[0] == "connect");
  REQUIRE(ev[1] == "msg:Hello world"); // stream order preserved across the splice
  ::close(fd);
  server.stop();
}

// M4: an upgrade REJECTION (bad WS version -> 426) must NOT invoke the WS data path
// (no onConnect); the handshake hook is only for a real 101.
TEST_CASE("WS data-plane: upgrade rejection (426) -> no onConnect, no WS session",
          "[ws][dataplane]")
{
  auto port = nextPort();
  DataPlaneServer server("127.0.0.1", port);
  CbLog log;
  wireLog(server, log);
  server.start();
  std::this_thread::sleep_for(100ms);

  int fd = rawUpgradeConnect(port, "12"); // unsupported version
  REQUIRE(fd >= 0);
  std::string resp = readAvail(fd, 1500ms);
  REQUIRE(resp.find("426") != std::string::npos);
  std::this_thread::sleep_for(120ms);
  REQUIRE(log.connects.load() == 0);
  REQUIRE(server.wsSessions() == 0);
  ::close(fd);
  server.stop();
}

// M3/§5.5.1: an app sendText issued AFTER sendClose inside onConnect is dropped
// (data-after-close), while the CLOSE is flushed after the 101.
TEST_CASE("WS data-plane: sendClose then sendText in onConnect -> text dropped after close",
          "[ws][dataplane]")
{
  auto port = nextPort();
  DataPlaneServer server("127.0.0.1", port);
  std::atomic<int> connects{0};
  server.setOnConnect([&](SessionId sid, const std::string &)
  {
    connects.fetch_add(1);
    server.sendClose(sid, 1000, "");   // queued CLOSE (sets closeSent)
    server.sendText(sid, "SHOULD_DROP"); // must be dropped (closeSent)
  });
  server.start();
  std::this_thread::sleep_for(100ms);

  int fd = rawUpgradeConnect(port);
  REQUIRE(fd >= 0);
  std::string wire = readAvail(fd, 1500ms);
  REQUIRE(connects.load() == 1);
  REQUIRE(wire.find("HTTP/1.1 101") == 0);
  auto off = firstFrameOffset(wire);
  REQUIRE(off != std::string::npos);
  REQUIRE(opcodeAt(wire, off) == 0x08);                 // first (and only) frame is CLOSE
  REQUIRE(wire.find("SHOULD_DROP", off) == std::string::npos); // text dropped
  ::close(fd);
  server.stop();
}

// §1.3/§7.4.1: an in-window protocol error puts 101 THEN a CLOSE(1002) on the wire
// (never a bare CLOSE before the 101), and the wire close code is 1002 — NOT a
// callback-only 1005/1006/1015.
TEST_CASE("WS data-plane: in-window protocol error -> wire 101 then CLOSE(1002)",
          "[ws][dataplane]")
{
  auto port = nextPort();
  DataPlaneServer server("127.0.0.1", port);
  CbLog log;
  wireLog(server, log);
  server.armPauseAt(WebSocketServer::WsUpgradePhase::AfterMark);
  server.start();
  std::this_thread::sleep_for(100ms);

  int fd = rawUpgradeConnect(port);
  REQUIRE(fd >= 0);
  REQUIRE(server.waitReached());
  auto bad = WebSocketFrame::makeText("x").serialize(false); // UNMASKED -> 1002
  ::send(fd, bad.data(), bad.size(), 0);
  std::this_thread::sleep_for(80ms);
  server.releaseWorker();

  std::string wire = readAvail(fd, 1500ms);
  REQUIRE(wire.find("HTTP/1.1 101") == 0);
  auto off = firstFrameOffset(wire);
  REQUIRE(off != std::string::npos);
  REQUIRE(off + 4 <= wire.size());
  REQUIRE(opcodeAt(wire, off) == 0x08);                            // CLOSE frame
  REQUIRE((static_cast<std::uint8_t>(wire[off + 1]) & 0x7F) == 2); // 2-byte payload = code
  std::uint16_t code = (static_cast<std::uint8_t>(wire[off + 2]) << 8) |
                       static_cast<std::uint8_t>(wire[off + 3]);
  REQUIRE(code == 1002); // never 1005/1006/1015 on the wire
  ::close(fd);
  server.stop();
}

// M3/P16: a PING buffered AFTER a CLOSE in the same in-window buffer produces NO
// Pong on the wire (the terminal drops the remainder; closeSent gates any emit).
TEST_CASE("WS data-plane: in-window PING after CLOSE -> no Pong on the wire",
          "[ws][dataplane]")
{
  auto port = nextPort();
  DataPlaneServer server("127.0.0.1", port);
  CbLog log;
  wireLog(server, log);
  server.armPauseAt(WebSocketServer::WsUpgradePhase::AfterMark);
  server.start();
  std::this_thread::sleep_for(100ms);

  int fd = rawUpgradeConnect(port);
  REQUIRE(fd >= 0);
  REQUIRE(server.waitReached());
  std::string seg;
  auto cf = maskedFrame(WebSocketFrame::makeClose(1000, ""));
  auto pf = maskedFrame(WebSocketFrame::makePing({0x09}));
  seg.append(reinterpret_cast<const char *>(cf.data()), cf.size());
  seg.append(reinterpret_cast<const char *>(pf.data()), pf.size());
  ::send(fd, seg.data(), seg.size(), 0);
  std::this_thread::sleep_for(80ms);
  server.releaseWorker();

  std::string wire = readAvail(fd, 1500ms);
  auto off = firstFrameOffset(wire);
  REQUIRE(off != std::string::npos);
  // Scan all frames after the 101: a CLOSE echo is allowed, a Pong (0x0A) is NOT.
  bool sawPong = false;
  for (std::size_t i = off; i < wire.size(); ++i)
  {
    if (opcodeAt(wire, i) == 0x0A)
    {
      sawPong = true;
      break;
    }
  }
  REQUIRE_FALSE(sawPong);
  ::close(fd);
  server.stop();
}

// Same-segment CLOSE: client sends Upgrade + a masked CLOSE(1000) in ONE segment
// (the CLOSE lands in the HTTP leftover) -> onClose(1000) AFTER onConnect.
TEST_CASE("WS data-plane: same-segment Upgrade+CLOSE -> onClose(1000) after onConnect",
          "[ws][dataplane]")
{
  auto port = nextPort();
  DataPlaneServer server("127.0.0.1", port);
  CbLog log;
  wireLog(server, log);
  server.start();
  std::this_thread::sleep_for(100ms);

  int fd = rawConnect(port);
  REQUIRE(fd >= 0);
  std::string seg = upgradeRequest();
  auto cf = maskedFrame(WebSocketFrame::makeClose(1000, ""));
  seg.append(reinterpret_cast<const char *>(cf.data()), cf.size());
  ::send(fd, seg.data(), seg.size(), 0);

  REQUIRE(waitFor([&] { return log.closes.load() >= 1; }));
  std::this_thread::sleep_for(100ms);
  auto ev = log.snapshot();
  REQUIRE(ev.size() >= 2);
  REQUIRE(ev[0] == "connect");
  REQUIRE(ev[1] == "close:1000");
  REQUIRE(log.closes.load() == 1);
  ::close(fd);
  server.stop();
}

// ── Steps-4-8 round-2 fold additions ─────────────────────────────────────────────

// cpp17-HIGH-1: a graceful CLOSE(1000) arriving AFTER the bounded snapshot drain
// (injected at the AfterSnapshot seam) plus a transport FIN must still surface
// onClose(1000) — the commit drains-before-verdict so the decoded 1000 wins over the
// deferred transport 1006. Must FAIL against a build that reads deferredClose and
// fires 1006 without draining.
TEST_CASE("WS data-plane: CLOSE(1000) after snapshot + FIN -> onClose(1000) not 1006",
          "[ws][dataplane]")
{
  auto port = nextPort();
  DataPlaneServer server("127.0.0.1", port);
  CbLog log;
  wireLog(server, log);
  server.armPauseAt(WebSocketServer::WsUpgradePhase::AfterSnapshot);
  server.start();
  std::this_thread::sleep_for(100ms);

  int fd = rawUpgradeConnect(port); // no pipelined frame -> the snapshot drains nothing
  REQUIRE(fd >= 0);
  REQUIRE(server.waitReached()); // paused AFTER the snapshot, before the commit
  auto cf = maskedFrame(WebSocketFrame::makeClose(1000, ""));
  ::send(fd, cf.data(), cf.size(), 0); // lands in the window buffer (connectDelivered=false)
  std::this_thread::sleep_for(40ms);
  ::close(fd);                          // transport FIN -> deferredClose(1006)
  REQUIRE(server.waitTransportClosed());
  server.releaseWorker();

  REQUIRE(waitFor([&] { return log.closes.load() >= 1; }));
  std::this_thread::sleep_for(120ms);
  auto ev = log.snapshot();
  REQUIRE(ev.size() >= 2);
  REQUIRE(ev[0] == "connect");
  REQUIRE(ev[1] == "close:1000"); // decoded 1000, NOT the transport 1006
  REQUIRE(log.closes.load() == 1);
  server.stop();
}

// web-F-1/H1/D8: the OUTBOUND queue cap — an app that floods sends inside onConnect
// past the frame-count cap is bounded and closed 1009 (via _onError) after onConnect.
TEST_CASE("WS data-plane: outbound queue flood in onConnect -> bounded, 1009",
          "[ws][dataplane]")
{
  auto port = nextPort();
  DataPlaneServer server("127.0.0.1", port);
  std::atomic<int> connects{0};
  std::atomic<int> errors{0};
  server.setOnConnect([&](SessionId sid, const std::string &)
  {
    connects.fetch_add(1);
    for (int i = 0; i < 8300; ++i) // > kMaxOutboundQueueFrames (8192)
    {
      server.sendText(sid, "x");
    }
  });
  server.setOnError([&](SessionId, const std::string &) { errors.fetch_add(1); });
  server.start();
  std::this_thread::sleep_for(100ms);

  int fd = rawUpgradeConnect(port);
  REQUIRE(fd >= 0);
  REQUIRE(waitFor([&] { return errors.load() >= 1; }, 5000ms));
  std::this_thread::sleep_for(80ms);
  REQUIRE(connects.load() == 1);
  REQUIRE(errors.load() == 1); // exactly one terminal, after onConnect
  ::close(fd);
  server.stop();
}

// web-F-4: a same-segment HTTP leftover that by itself exceeds the window cap
// (maxFrameSize+14) latches 1009 at the splice re-check -> onError after onConnect.
TEST_CASE("WS data-plane: oversize same-segment leftover -> 1009 after onConnect",
          "[ws][dataplane]")
{
  auto port = nextPort();
  DataPlaneServer server("127.0.0.1", port);
  server.setMaxFrameSize(64);
  CbLog log;
  wireLog(server, log);
  server.start();
  std::this_thread::sleep_for(100ms);

  int fd = rawConnect(port);
  REQUIRE(fd >= 0);
  std::string seg = upgradeRequest();
  seg.append(200, 'Z'); // 200-byte leftover > 64+14 window cap
  ::send(fd, seg.data(), seg.size(), 0);

  REQUIRE(waitFor([&] { return log.errors.load() >= 1; }, 5000ms));
  std::this_thread::sleep_for(80ms);
  auto ev = log.snapshot();
  REQUIRE(ev.size() >= 2);
  REQUIRE(ev[0] == "connect");
  REQUIRE(ev[1] == "error");
  ::close(fd);
  server.stop();
}

// cpp17-M1/H3/M2: a throw mid-drain (injected per-frame) closes exactly that session
// with a defined terminal and does NOT stall the server — a fresh connection still
// completes onConnect and delivers a message (the parsing latch was reset).
TEST_CASE("WS data-plane: throwing parse mid-drain -> session closed, no stall",
          "[ws][dataplane]")
{
  auto port = nextPort();
  DataPlaneServer server("127.0.0.1", port);
  CbLog log;
  wireLog(server, log);
  server.start();
  std::this_thread::sleep_for(100ms);

  int fd = rawUpgradeConnect(port);
  REQUIRE(fd >= 0);
  std::string resp = readAvail(fd, 2000ms);
  REQUIRE(resp.find("HTTP/1.1 101") != std::string::npos);
  REQUIRE(waitFor([&] { return log.connects.load() >= 1; }));

  server.armDrainThrowOnce();
  auto tf = maskedFrame(WebSocketFrame::makeText("boom"));
  ::send(fd, tf.data(), tf.size(), 0);
  REQUIRE(waitFor([&] { return log.errors.load() >= 1; })); // contained terminal, not a crash
  ::close(fd);

  // The server survived and did not stall: a fresh session completes normally.
  int fd2 = rawUpgradeConnect(port);
  REQUIRE(fd2 >= 0);
  std::string resp2 = readAvail(fd2, 2000ms);
  REQUIRE(resp2.find("HTTP/1.1 101") != std::string::npos);
  auto tf2 = maskedFrame(WebSocketFrame::makeText("ok"));
  ::send(fd2, tf2.data(), tf2.size(), 0);
  REQUIRE(waitFor([&] { return log.messages.load() >= 1; }));
  ::close(fd2);
  server.stop();
}

// ── Steps-4-8 round-3 fold additions ─────────────────────────────────────────────

// CRITICAL-1: a steady-state WS frame split across two ::send calls (a partial that
// stalls) must NOT spin the drainer, and must reassemble+deliver once completed. The
// spin detector: onDrainFrameForTest is called once per real parse attempt, so a
// bounded count while a partial sits proves the loop-until-empty does not busy-spin.
TEST_CASE("WS data-plane: steady-state split/partial frame -> no drain spin, reassembles",
          "[ws][dataplane]")
{
  auto port = nextPort();
  DataPlaneServer server("127.0.0.1", port);
  CbLog log;
  wireLog(server, log);
  server.start();
  std::this_thread::sleep_for(100ms);

  int fd = rawUpgradeConnect(port);
  REQUIRE(fd >= 0);
  std::string resp = readAvail(fd, 2000ms);
  REQUIRE(resp.find("HTTP/1.1 101") != std::string::npos);
  REQUIRE(waitFor([&] { return log.connects.load() >= 1; }));

  auto full = maskedFrame(WebSocketFrame::makeText("splitmessage"));
  int before = server.drainFrameCalls();
  // Send only the first 3 bytes (an incomplete frame) and stall.
  ::send(fd, full.data(), 3, 0);
  std::this_thread::sleep_for(300ms);
  // No message yet, no spurious terminal, and the drainer did NOT busy-spin on the
  // partial (a spin would be thousands+ of parse attempts in 300ms).
  REQUIRE(log.messages.load() == 0);
  REQUIRE(log.errors.load() == 0);
  REQUIRE(log.closes.load() == 0);
  REQUIRE((server.drainFrameCalls() - before) < 50);

  // Deliver the rest -> the frame reassembles and onMessage fires.
  ::send(fd, full.data() + 3, full.size() - 3, 0);
  REQUIRE(waitFor([&] { return log.messages.load() >= 1; }));
  auto ev = log.snapshot();
  REQUIRE(ev.back() == "msg:splitmessage");
  ::close(fd);
  server.stop();
}

// MEDIUM-1 (web M-1): an onConnect flood well past 2x the outbound cap ends with a
// CLOSE(1009) on the wire (never starved to a bare FIN) and NO junk TEXT frame flushed
// after the 101 — the deferredError latch drops further non-CLOSE frames.
TEST_CASE("WS data-plane: outbound flood > 2x cap -> wire ends in CLOSE(1009), no junk",
          "[ws][dataplane]")
{
  auto port = nextPort();
  DataPlaneServer server("127.0.0.1", port);
  std::atomic<int> connects{0};
  server.setOnConnect([&](SessionId sid, const std::string &)
  {
    connects.fetch_add(1);
    for (int i = 0; i < 17000; ++i) // > 2 * kMaxOutboundQueueFrames (8192)
    {
      server.sendText(sid, "x");
    }
  });
  server.start();
  std::this_thread::sleep_for(100ms);

  int fd = rawUpgradeConnect(port);
  REQUIRE(fd >= 0);
  std::string wire = readAvail(fd, 3000ms);
  REQUIRE(connects.load() == 1);
  REQUIRE(wire.find("HTTP/1.1 101") == 0);
  auto off = firstFrameOffset(wire);
  REQUIRE(off != std::string::npos);
  // No TEXT frame (0x81) after the 101 (all junk dropped); a CLOSE(0x88, 1009) present.
  bool sawText = false, sawClose1009 = false;
  for (std::size_t i = off; i + 3 < wire.size();)
  {
    std::uint8_t op = static_cast<std::uint8_t>(wire[i]) & 0x0F;
    std::uint8_t len = static_cast<std::uint8_t>(wire[i + 1]) & 0x7F;
    if (op == 0x01) { sawText = true; }
    if (op == 0x08 && len == 2)
    {
      std::uint16_t code = (static_cast<std::uint8_t>(wire[i + 2]) << 8) |
                           static_cast<std::uint8_t>(wire[i + 3]);
      if (code == 1009) { sawClose1009 = true; }
    }
    i += 2 + len; // server frames are unmasked: 2-byte header + payload (len <= 125 here)
  }
  REQUIRE_FALSE(sawText);
  REQUIRE(sawClose1009);
  ::close(fd);
  server.stop();
}

// ── Steps-4-8 round-4 fold addition ──────────────────────────────────────────────

// C4-1: a steady-state PARTIAL frame (an incomplete frame at rest) followed by an
// abrupt transport close WITHOUT completing the frame must still fire onClose(1006)
// exactly once and leak no session — the deferred close must not strand on the
// at-rest buffered partial (deferOrFireClose keys on parsing/handshake, not buffer).
TEST_CASE("WS data-plane: partial frame then abrupt close -> onClose(1006), no leak",
          "[ws][dataplane]")
{
  auto port = nextPort();
  DataPlaneServer server("127.0.0.1", port);
  CbLog log;
  wireLog(server, log);
  server.start();
  std::this_thread::sleep_for(100ms);

  int fd = rawUpgradeConnect(port);
  REQUIRE(fd >= 0);
  std::string resp = readAvail(fd, 2000ms);
  REQUIRE(resp.find("HTTP/1.1 101") != std::string::npos);
  REQUIRE(waitFor([&] { return log.connects.load() >= 1; }));

  auto full = maskedFrame(WebSocketFrame::makeText("neverfinished"));
  ::send(fd, full.data(), 3, 0); // 3-byte PARTIAL frame, never completed
  std::this_thread::sleep_for(120ms);
  REQUIRE(log.messages.load() == 0); // incomplete: not delivered
  ::close(fd);                       // abrupt transport close (FIN) with the frame still partial

  REQUIRE(waitFor([&] { return log.closes.load() >= 1; }));
  std::this_thread::sleep_for(150ms);
  auto ev = log.snapshot();
  REQUIRE(ev.size() >= 2);
  REQUIRE(ev[0] == "connect");
  REQUIRE(ev[1] == "close:1006"); // fired, not stranded
  REQUIRE(log.closes.load() == 1);
  REQUIRE(waitFor([&] { return server.wsSessions() == 0; }, 2000ms)); // no _sessions leak
  server.stop();
}
