// Deterministic teardown-race regression tests for TcpEngine.
//
// Tracker: IORA-TCPENGINE-EVENTFD-CLOSE-VS-WRITE-TEARDOWN-RACE (2026-06-14-1).
//
// Hazard A (this file): the _eventFd data race (enqueue ::write vs shutdownDrain
// ::close) and the post-teardown enqueue semantics, including the addListener
// check-then-enqueue promise TOCTOU (DD-5). In the storms every worker goes on until
// its call is refused, so the calls always meet the teardown. The two moments that are
// too short for a storm are forced with an AllocationStop (engine_teardown_storm.hpp).
//
// Hazard B (self-destruct-vs-enqueue lifetime) is exercised by the standalone
// transport_teardown_harness.cpp (Transport level, with the negative control
// IORA_DISABLE_SELFDESTRUCT_DEFERRAL), not here.
//
// Threading discipline (per sibling trackers 2026-06-14-2/-5 and Catch2's
// single-thread contract): NO Catch2 macro runs on a worker/I/O thread. Worker
// threads record into atomics; the main test thread asserts after joining.
//
// RUNNING UNDER SANITIZERS:
//   TSan:  setarch -R ./iora_test_tcp_engine_teardown_race  (TSAN_OPTIONS as usual).
//   ASan:  ASAN_OPTIONS=handle_segv=0 ./iora_test_tcp_engine_teardown_race
// On WSL2, ASan's hardware-SIGSEGV handler re-faults in its OWN reporting path
// at PROCESS EXIT after the heavy start/stop thread churn here, producing a
// recursive "AddressSanitizer:DEADLYSIGNAL" storm — an ASan-runtime artifact,
// NOT a fault in the code under test. Verified clean four ways: the test logic
// fully completes ("All tests passed"); gdb sees no signal; and ASan's MEMORY
// instrumentation (redzones/shadow — the part that finds real bugs, active
// regardless of handle_segv) reports ZERO errors with handle_segv=0. Disabling
// only the hardware-signal handler does not mask memory bugs (a real UAF/overflow
// is still reported by instrumentation — confirmed by the transport_teardown_harness
// negative control, which faults cleanly). So run ASan with handle_segv=0 here.

#define CATCH_CONFIG_MAIN
#include <catch2/catch.hpp>
#include "iora/network/detail/tcp_engine.hpp"
#include "engine_teardown_storm.hpp"
#include "iora_test_fd_reuse_probe.hpp"
#include "iora_test_net_utils.hpp"
#include "test_helpers.hpp"

#include <arpa/inet.h>
#include <atomic>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

using TcpEngine = iora::network::TcpEngine;
using TransportConfig = iora::network::TransportConfig;
using TlsMode = iora::network::TlsMode;
using SessionId = iora::network::SessionId;

// Hazard A: enqueue()'s _eventFd wakeup-write must be serialized with
// shutdownDrain()'s _eventFd close, and post-teardown enqueue must be rejected
// (not write a closed/-1 fd, not crash). Drive N enqueuers into the stop window
// across many iterations. Under TSan this catches the _eventFd data race; under
// ASan it catches any write-to-closed/recycled fd. All assertions on the main
// thread (workers only call engine methods + record into atomics).
TEST_CASE("TcpEngine stop() concurrent with enqueue storm tears down cleanly",
          "[tcp][teardown][race]")
{
  engine_storm::stopDuringEnqueueStorm<TcpEngine>();
}

// Hazard A / DD-5: addListener's synchronous branch does check-then-enqueue
// (_running.load() then enqueue a promise-bearing command then fut.get()). If
// stop() closes the queue in the window between the check and the enqueue, the
// command would never be processed and fut.get() would block FOREVER unless the
// reject path fulfills the promise. This test races addListener against stop()
// many times and asserts the call ALWAYS RETURNS (success or error), never hangs.
TEST_CASE("TcpEngine addListener racing stop never deadlocks", "[tcp][teardown][race]")
{
  engine_storm::stopDuringAddListener<TcpEngine>();
}

TEST_CASE("TcpEngine addListener returns when its command meets the teardown",
          "[tcp][teardown][race]")
{
  SECTION("the queue is closed already")
  {
    engine_storm::addListenerQueuesDuringTeardown<TcpEngine>(false);
  }
  SECTION("the teardown has looked at the queue for the last time, and closes it next")
  {
    engine_storm::addListenerQueuesDuringTeardown<TcpEngine>(true);
  }
}

// DD-5: value-returning public methods must SURFACE the closed-queue reject, not
// claim success while the command is silently dropped (lost-completion). After
// stop(), connect() must return err, send() false, and sendAsync()'s callback an
// error result. Covers cpp17 L-2 (sendAsync) and the connect() M-1 gap.
TEST_CASE("TcpEngine value-returning ops surface error after stop", "[tcp][teardown][race]")
{
  TransportConfig cfg{};
  TcpEngine tx{cfg};
  REQUIRE(tx.start().isOk());
  tx.stop();

  // connect() must report shutdown, not ok(sid) for a connection that never happens.
  REQUIRE(tx.connect("127.0.0.1", testnet::getFreePortTCP(), TlsMode::None).isErr());

  // send() returns false on the closed queue.
  const char buf[4] = {'d', 'a', 't', 'a'};
  REQUIRE_FALSE(tx.send(static_cast<SessionId>(5), buf, sizeof(buf)));

  // sendAsync()'s completion callback must report an error, not success.
  std::atomic<bool> cbFired{false};
  std::atomic<bool> cbOk{true};
  tx.sendAsync(static_cast<SessionId>(5), buf, sizeof(buf),
               [&](SessionId, const iora::network::SendResult &r)
               {
                 cbOk.store(r.isOk());
                 cbFired.store(true);
               });
  REQUIRE(cbFired.load());
  REQUIRE_FALSE(cbOk.load());
}

// Restart must reopen the command queue: shutdownDrain sets _cmdsClosed=true, and
// start() must reset it (DD-5) so a restarted engine accepts commands again.
TEST_CASE("TcpEngine restart after stop reopens the command queue", "[tcp][teardown][race]")
{
  TransportConfig cfg{};
  TcpEngine tx{cfg};

  REQUIRE(tx.start().isOk());
  // Probe the command-queue state via connect() (a command whose acceptance
  // reflects whether the queue is open), NOT send(bogus_sid): send() now rejects an
  // unknown/closed session synchronously (CF-H1), so it no longer probes queue
  // state. connect()-returns-err-after-stop is the queue-closed signal this suite's
  // DD-5 case below also relies on.
  REQUIRE(tx.connect("127.0.0.1", 19997, TlsMode::None).isOk()); // accepted while running
  tx.stop();
  REQUIRE(tx.connect("127.0.0.1", 19997, TlsMode::None).isErr()); // closed after stop

  REQUIRE(tx.start().isOk());                      // restart
  REQUIRE(tx.connect("127.0.0.1", 19997, TlsMode::None).isOk());  // queue reopened
  tx.stop();
}

// ===========================================================================
// Deterministic fd-reuse ordering tests (tracker 2026-09-15-3, WIDEN).
//
// As for UDP: the engine defers every getter-reachable teardown ::close until
// AFTER the session/listener is out of its map. Each case dup2()s a sentinel onto
// the fd at the pre-close seam and asserts the under-lock getter NEVER observes
// the sentinel. See iora_test_fd_reuse_probe.hpp for the mechanism.
// ===========================================================================

namespace
{
using Callbacks = iora::network::detail::EngineBase::Callbacks;
using TransportAddress = iora::network::TransportAddress;
using ListenerId = iora::network::ListenerId;
using iora::test::waitFor; // canonical bounded-poll helper (test_helpers.hpp)

// A bound + listening loopback TCP socket used as the connect peer, so the engine
// creates exactly ONE ClientConnected session (no engine-side listener/accept).
// The kernel completes the 3-way handshake from the listen backlog without an
// accept(), so the engine's onConnect fires. RAII; non-copyable/movable.
class RawTcpListener
{
public:
  RawTcpListener()
  {
    _fd = ::socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE(_fd >= 0);
    int reuse = 1;
    ::setsockopt(_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    REQUIRE(::bind(_fd, reinterpret_cast<sockaddr *>(&sa), sizeof(sa)) == 0);
    REQUIRE(::listen(_fd, 16) == 0);
    socklen_t len = sizeof(sa);
    REQUIRE(::getsockname(_fd, reinterpret_cast<sockaddr *>(&sa), &len) == 0);
    _port = ntohs(sa.sin_port);
  }
  ~RawTcpListener()
  {
    if (_fd >= 0)
    {
      ::close(_fd);
    }
  }
  RawTcpListener(const RawTcpListener &) = delete;
  RawTcpListener &operator=(const RawTcpListener &) = delete;
  RawTcpListener(RawTcpListener &&) = delete;
  RawTcpListener &operator=(RawTcpListener &&) = delete;

  std::uint16_t port() const { return _port; }

private:
  int _fd{-1};
  std::uint16_t _port{0};
};
} // namespace

// Session closeNow: getLocalAddress + setDscp must never resolve a session whose
// fd has just been ::close()d. TCP closeNow already erases before ::close; this
// case guards that ordering against regression. MUTATION: move the seam + ::close(fd)
// ABOVE the _sessions.erase() write lock in closeNow -> sawSentinel/dscpApplied
// become true and this FAILS.
TEST_CASE("TcpEngine closeNow defers ::close until after erase (fd-reuse)",
          "[tcp][teardown][fdreuse]")
{
  // Declare all seam/callback-captured state BEFORE the engine (destroyed first).
  fdreuse::Sentinel sentinel;
  fdreuse::Probe probe;
  RawTcpListener peer;
  std::atomic<SessionId> targetSid{0};
  std::atomic<bool> connected{false};
  std::atomic<SessionId> connSid{0};
  TcpEngine tx{TransportConfig{}};

  tx.testSetPreCloseHook(fdreuse::makeCloseHook(
    probe, sentinel, [&] { return tx.getLocalAddress(targetSid.load()); },
    [&] { return tx.setDscp(targetSid.load(), 0x28); }));

  Callbacks cbs{};
  cbs.onConnect = [&](SessionId sid, const TransportAddress &)
  {
    connSid.store(sid);
    connected.store(true);
  };
  tx.setCallbacks(std::move(cbs));

  REQUIRE(tx.start().isOk());
  auto cr = tx.connect("127.0.0.1", peer.port(), TlsMode::None);
  REQUIRE(cr.isOk());
  REQUIRE(waitFor([&] { return connected.load(); }));
  const SessionId sid = connSid.load();
  const int fd = tx.testGetSessionFd(sid);
  REQUIRE(fd >= 0);

  targetSid.store(sid);
  probe.targetFd.store(fd);
  REQUIRE(tx.close(sid));
  REQUIRE(waitFor([&] { return probe.targetFires.load() >= 1; }));
  tx.stop();

  REQUIRE(probe.targetFires.load() == 1);
  REQUIRE(probe.dup2Ok.load());
  REQUIRE_FALSE(probe.sawSentinel.load());
  REQUIRE(probe.getterEmpty.load());
  REQUIRE_FALSE(probe.dscpApplied.load());
  REQUIRE(sentinel.ipTos() == 0);
}

// Session shutdownDrain (engine stop): getLocalAddress must never resolve a
// drained session whose fd is being ::close()d. MUTATION: close the session fd
// inside the drain loop (before _sessions.clear()) -> FAILS.
TEST_CASE("TcpEngine shutdownDrain defers session ::close until after clear (fd-reuse)",
          "[tcp][teardown][fdreuse]")
{
  // Declare all seam/callback-captured state BEFORE the engine (destroyed first).
  fdreuse::Sentinel sentinel;
  fdreuse::Probe probe;
  RawTcpListener peer;
  std::atomic<SessionId> targetSid{0};
  std::atomic<bool> connected{false};
  std::atomic<SessionId> connSid{0};
  TcpEngine tx{TransportConfig{}};

  tx.testSetPreCloseHook(fdreuse::makeCloseHook(
    probe, sentinel, [&] { return tx.getLocalAddress(targetSid.load()); }));

  Callbacks cbs{};
  cbs.onConnect = [&](SessionId sid, const TransportAddress &)
  {
    connSid.store(sid);
    connected.store(true);
  };
  tx.setCallbacks(std::move(cbs));

  REQUIRE(tx.start().isOk());
  auto cr = tx.connect("127.0.0.1", peer.port(), TlsMode::None);
  REQUIRE(cr.isOk());
  REQUIRE(waitFor([&] { return connected.load(); }));
  const SessionId sid = connSid.load();
  const int fd = tx.testGetSessionFd(sid);
  REQUIRE(fd >= 0);

  targetSid.store(sid);
  probe.targetFd.store(fd);
  tx.stop();

  REQUIRE(probe.targetFires.load() == 1);
  REQUIRE(probe.dup2Ok.load());
  REQUIRE_FALSE(probe.sawSentinel.load());
  REQUIRE(probe.getterEmpty.load());
  REQUIRE(sentinel.ipTos() == 0);
}

// Listener shutdownDrain (engine stop): getListenerAddress must never resolve a
// listener whose fd is being ::close()d. Listener-only engine, so the seam fires
// exactly once. MUTATION: close the listener fd inside the listener drain loop
// (before _listeners.clear()) -> FAILS.
TEST_CASE("TcpEngine shutdownDrain defers listener ::close until after clear (fd-reuse)",
          "[tcp][teardown][fdreuse]")
{
  // Declare all seam-captured state BEFORE the engine (destroyed first).
  fdreuse::Sentinel sentinel;
  fdreuse::Probe probe;
  std::atomic<ListenerId> targetLid{0};
  TcpEngine tx{TransportConfig{}};

  tx.testSetPreCloseHook(fdreuse::makeCloseHook(
    probe, sentinel, [&] { return tx.getListenerAddress(targetLid.load()); }));

  REQUIRE(tx.start().isOk());
  const auto port = testnet::getFreePortTCP();
  auto lr = tx.addListener("127.0.0.1", port, TlsMode::None);
  REQUIRE(lr.isOk());
  targetLid.store(lr.value());

  tx.stop();

  REQUIRE(probe.fireCount.load() == 1); // only the listener fd was closed
  REQUIRE(probe.dup2Ok.load());
  REQUIRE_FALSE(probe.sawSentinel.load());
  REQUIRE(probe.getterEmpty.load());
  REQUIRE(sentinel.ipTos() == 0);
}

// PRIMARY closed race (tracker 2026-09-15-3): Session::closed is read LOCK-FREE on
// the caller thread in sessionSendable() (send()/sendAsync()) while the I/O thread
// WRITES it in closeNow() without holding _sessionRwMutex — a data race on the old
// plain bool. std::atomic<bool> makes that read/write well-defined. Drive N caller
// threads send()ing a LIVE session while the I/O thread closeNow()s it (via close()),
// across many iterations. This file is on IORA_SANITIZED_TEST_TARGETS, so under TSan
// the run exercises the closed field's cross-thread access. NEGATIVE CONTROL: with
// closed reverted to a plain bool, TSan reports the data race here (mutation-verified).
TEST_CASE("TcpEngine send() racing closeNow() on a live session (closed atomic)",
          "[tcp][teardown][race]")
{
  constexpr int kIters = 30;
  for (int iter = 0; iter < kIters; ++iter)
  {
    RawTcpListener peer;
    std::atomic<bool> connected{false};
    std::atomic<SessionId> connSid{0};
    std::atomic<int> closes{0};
    TcpEngine tx{TransportConfig{}};
    Callbacks cbs{};
    cbs.onConnect = [&](SessionId sid, const TransportAddress &)
    {
      connSid.store(sid);
      connected.store(true);
    };
    cbs.onClose = [&](SessionId sid, const iora::network::TransportErrorInfo &)
    {
      if (sid == connSid.load())
      {
        closes.fetch_add(1);
      }
    };
    tx.setCallbacks(std::move(cbs));

    REQUIRE(tx.start().isOk());
    auto cr = tx.connect("127.0.0.1", peer.port(), TlsMode::None);
    REQUIRE(cr.isOk());
    REQUIRE(waitFor([&] { return connected.load(); }));
    const SessionId sid = connSid.load();

    engine_storm::closeDuringSendStorm(tx, sid);
    tx.stop();
    REQUIRE(closes.load() == 1); // one onClose for the session, with every sender still sending
  }
}

// Regression (tracker 2026-09-15-3, round-2 cpp17 HIGH): shutdownDrain must erase a
// drained session's _fdTags entry (mirroring closeNow and the listener loop). Otherwise
// _sessions.clear() frees the Session while its Tag survives in _fdTags with a dangling
// Tag::sess; _fdTags is never bulk-cleared and start() does not reset it, so on restart a
// reused fd number keeps the stale tag (emplace does not overwrite) and handleFdEvent
// dereferences the freed Session (UAF). After a clean connect + stop, no fd->Tag entry
// may survive. MUTATION: drop the `_fdTags.erase` in the shutdownDrain session loop ->
// testFdTagCount() == 1 after stop and this FAILS.
TEST_CASE("TcpEngine shutdownDrain erases a drained session's fd-tag (no stale Tag)",
          "[tcp][teardown][race]")
{
  RawTcpListener peer;
  std::atomic<bool> connected{false};
  std::atomic<SessionId> connSid{0};
  TcpEngine tx{TransportConfig{}};

  Callbacks cbs{};
  cbs.onConnect = [&](SessionId sid, const TransportAddress &)
  {
    connSid.store(sid);
    connected.store(true);
  };
  tx.setCallbacks(std::move(cbs));

  REQUIRE(tx.start().isOk());
  auto cr = tx.connect("127.0.0.1", peer.port(), TlsMode::None);
  REQUIRE(cr.isOk());
  REQUIRE(waitFor([&] { return connected.load(); }));
  // Non-vacuity: confirm the live session exists (hence owns an fd-tag) via the
  // running-safe getter (takes the shared lock). Do NOT read testFdTagCount() while
  // running -- its contract is post-stop only (no lock).
  REQUIRE(tx.testGetSessionFd(connSid.load()) >= 0);

  tx.stop(); // shutdownDrain must erase the session's fd-tag before _sessions.clear()

  REQUIRE(tx.testFdTagCount() == 0); // no stale Tag survives the drain
}
