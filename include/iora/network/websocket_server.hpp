// Copyright (c) 2025 Joegen Baclor
// SPDX-License-Identifier: MPL-2.0
//
// This file is part of Iora, which is licensed under the Mozilla Public
// License 2.0. See the LICENSE file or <https://www.mozilla.org/MPL/2.0/> for
// details.

#pragma once

#include "iora/network/http_server.hpp"
#include "iora/network/websocket_frame.hpp"
#include "iora/core/string_utils.hpp"
#include "iora/crypto/secure_rng.hpp"
#include "iora/util/base64.hpp"

#include <functional>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace iora {
namespace network {

/// \brief WebSocket server extending HttpServer via onUpgradeRequest().
///
/// Handles RFC 6455 handshake, frame parsing, fragment reassembly,
/// Ping/Pong, close handshake. Callbacks: onConnect, onMessage, onClose, onError.
class WebSocketServer : public HttpServer
{
public:
  using MessageCallback = std::function<void(SessionId, const std::string&)>;
  using BinaryCallback = std::function<void(SessionId, const std::vector<std::uint8_t>&)>;
  using ConnectCallback = std::function<void(SessionId, const std::string& subprotocol)>;
  using CloseCallback = std::function<void(SessionId, std::uint16_t code, const std::string& reason)>;
  using ErrorCallback = std::function<void(SessionId, const std::string& message)>;
  using SubprotocolCallback = std::function<std::string(const std::vector<std::string>&)>;
  using OriginCallback = std::function<bool(SessionId, const std::string& origin)>;

  WebSocketServer(const std::string& bindAddress = "0.0.0.0", int port = DEFAULT_PORT)
    : HttpServer(bindAddress, port)
    , _maxFrameSize(16 * 1024 * 1024) // 16MB default
  {
  }

  /// \brief WS-TS1: quiesce the transport I/O thread (which drives
  /// onUpgradedData/onUpgradedClose into _sessions/_wsMutex) and drain the pool
  /// BEFORE this subclass's members are destroyed. ~HttpServer runs only after
  /// the derived members are already gone, so the base stop() alone would leave
  /// a live I/O-thread frame dispatch racing the destruction of _sessions. Must
  /// come first in this dtor. quiesceTransport() allocates (logging, engine stop)
  /// and can throw; this is the call that does the real work (the base dtor's
  /// stop() then early-outs), so it — not the base — uses quiesceTransportNoexcept
  /// to keep a THROWN exception from escaping this noexcept destructor. That wrapper
  /// does NOT prevent std::abort(): if a handler runs past drainDeadline(),
  /// quiesceTransport()'s circuit breaker aborts the process (see
  /// HttpServer::quiesceTransport).
  ~WebSocketServer() override
  {
    quiesceTransportNoexcept("~WebSocketServer");
  }

  // ── Callback Registration ──────────────────────────────────────────────
  //
  // CONTRACT: register all callbacks BEFORE start(). After start() they are read
  // (unlocked) on the transport I/O thread for every frame/close, so mutating a
  // callback concurrently with a live connection is a data race on the
  // std::function. The dispatch sites snapshot the callback before invoking it
  // (copy-then-invoke, outside any lock); they do NOT synchronize it against a
  // concurrent setter.
  //
  // A CLOSE is reported to the application on exactly one channel: a normal or
  // abrupt close fires _onClose once (see onUpgradedClose / the inbound-CLOSE
  // path); a PROTOCOL-ERROR close (unmasked/reserved/oversize/invalid-UTF-8/
  // bad-CLOSE) fires _onError and is its terminal signal — it deliberately does
  // NOT also fire _onClose. An application that frees per-session state must treat
  // _onError as a terminal close signal too, not rely on _onClose alone.

  void setOnConnect(ConnectCallback cb) { _onConnect = std::move(cb); }
  void setOnTextMessage(MessageCallback cb) { _onTextMessage = std::move(cb); }
  void setOnBinaryMessage(BinaryCallback cb) { _onBinaryMessage = std::move(cb); }
  void setOnClose(CloseCallback cb) { _onClose = std::move(cb); }
  void setOnError(ErrorCallback cb) { _onError = std::move(cb); }
  void setSubprotocolCallback(SubprotocolCallback cb) { _subprotocolCb = std::move(cb); }
  void setOriginCallback(OriginCallback cb) { _originCb = std::move(cb); }

  void setMaxFrameSize(std::size_t maxBytes) { _maxFrameSize = maxBytes; }

  /// \brief 2026-09-11-23 (CORE): fault-injection seam phases inside
  /// onUpgradeRequest, used by the race tests to serialize the pool worker
  /// against the transport I/O thread. Production builds never override the hook.
  enum class WsUpgradePhase
  {
    BeforeMark,      // pending entry created; markSessionUpgradedIfLive not yet called
    AfterMark,       // upgraded + live; _onConnect not yet fired
    BeforeCommit,    // _onConnect delivered; P3 commit not yet run
    AfterSnapshot    // 2026-09-12-2: bounded-snapshot drain done; commit not yet run
                     // (lets a race test inject a late CLOSE(1000)+FIN — HIGH-1)
  };

  // ── Session Send Methods ───────────────────────────────────────────────

  /// \brief Returns true iff the session is present AND its CLOSE frame has not
  /// been sent — a CHEAP liveness early-out for WsChannel.publish (web-M7, OQ-6).
  /// Best-effort: a true result can go stale immediately. The data-after-close
  /// GUARANTEE is the closeSent recheck inside sendText/sendBinary/sendPing.
  /// Virtual so a WsChannel test double can simulate session liveness; an
  /// override MUST preserve the closeSent-aware semantics.
  virtual bool isSessionActive(SessionId sid) const
  {
    std::lock_guard<std::mutex> lock(_wsMutex);
    auto it = _sessions.find(sid);
    return it != _sessions.end() && !it->second.closeSent;
  }

  /// \brief Send a text message to a WebSocket session. AUTHORITATIVE
  /// data-after-close prevention (web-M7, RFC 6455 §5.5.1): the closeSent recheck
  /// and the send are ATOMIC under _wsMutex w.r.t. sendClose / the inbound-CLOSE
  /// echo (which flip closeSent under _wsMutex), so a DATA frame can NEVER follow
  /// a CLOSE frame. Holds _wsMutex across sendRaw (which takes HttpServer::_mutex)
  /// — the SAME _wsMutex -> _mutex order as the inbound-CLOSE echo; no new cycle.
  /// Virtual so a WsChannel test double can capture sends; an override MUST
  /// preserve the closeSent recheck.
  virtual void sendText(SessionId sid, const std::string& text)
  {
    auto wire = WebSocketFrame::makeText(text).serialize(false); // server does NOT mask
    std::lock_guard<std::mutex> lock(_wsMutex);
    auto it = _sessions.find(sid);
    if (it == _sessions.end())
    {
      return; // drop: unknown session
    }
    // 2026-09-12-2 (P15): if the 101 handshake response has not been flushed yet
    // (an app send from inside _onConnect), QUEUE and flush-after-101 rather than
    // egress a frame before the 101. closeSent recheck preserved by emitOrQueueLocked.
    emitOrQueueLocked(it->second, sid, std::move(wire), /*isClose=*/false);
  }

  /// \brief Send a binary message to a WebSocket session (see sendText for the
  /// web-M7 send-boundary closeSent recheck contract). Virtual for testability.
  virtual void sendBinary(SessionId sid, const std::vector<std::uint8_t>& data)
  {
    auto wire = WebSocketFrame::makeBinary(data).serialize(false);
    std::lock_guard<std::mutex> lock(_wsMutex);
    auto it = _sessions.find(sid);
    if (it == _sessions.end())
    {
      return; // drop: unknown session
    }
    emitOrQueueLocked(it->second, sid, std::move(wire), /*isClose=*/false);
  }

  /// \brief Send a Ping to a WebSocket session (see sendText for the web-M7
  /// send-boundary closeSent recheck contract). Virtual for testability.
  virtual void sendPing(SessionId sid, const std::vector<std::uint8_t>& payload = {})
  {
    auto wire = WebSocketFrame::makePing(payload).serialize(false);
    std::lock_guard<std::mutex> lock(_wsMutex);
    auto it = _sessions.find(sid);
    if (it == _sessions.end())
    {
      return; // drop: unknown session
    }
    emitOrQueueLocked(it->second, sid, std::move(wire), /*isClose=*/false);
  }

  /// \brief Send a Close frame to a WebSocket session. IDEMPOTENT and
  /// session-checked: if the session is unknown OR a CLOSE has already been sent,
  /// this returns WITHOUT putting a second CLOSE on the wire. Every error-close
  /// call site therefore fires at most one Close frame — the closeSent flag is the
  /// single wire-level gate shared with the inbound-CLOSE echo.
  void sendClose(SessionId sid, std::uint16_t code = 1000,
                 const std::string& reason = "")
  {
    // 2026-09-12-2 (P15/P16): route through the outbound gate — queued before the
    // 101, flushed after; emitOrQueueLocked sets closeSent (send-at-most-once, the
    // single wire-level gate shared with the inbound-CLOSE echo) atomically under
    // _wsMutex. Preserves the _wsMutex -> HttpServer::_mutex lock order.
    auto wire = WebSocketFrame::makeClose(code, reason).serialize(false);
    std::lock_guard<std::mutex> lock(_wsMutex);
    auto it = _sessions.find(sid);
    if (it == _sessions.end())
    {
      return; // unknown session
    }
    emitOrQueueLocked(it->second, sid, std::move(wire), /*isClose=*/true);
  }

protected:
  /// \brief 2026-09-11-23 (CORE) test-only fault-injection seam. No-op in
  /// production; a test subclass overrides it to drive a transport close (and a
  /// rendezvous latch) at a precise phase of onUpgradeRequest, making the
  /// upgrade-vs-close race deterministic. Runs on the pool worker.
  virtual void onUpgradeRacePhase(SessionId /*sid*/, WsUpgradePhase /*phase*/) {}

  /// \brief 2026-09-12-2 test-only seam: called per-frame inside parseBuffer's inner
  /// try. A test overrides it to throw once, exercising the drain containment
  /// (H3/M2) — the throw must close exactly that session with a defined terminal and
  /// never escape into the I/O loop or unwind onUpgradeRequest. No-op in production.
  virtual void onDrainFrameForTest(SessionId /*sid*/) {}

  /// \brief 2026-09-11-23 (CORE) test-only: number of live WS sessions
  /// (_sessions). Used by the race tests to assert no session leak.
  std::size_t wsSessionCountForTest() const
  {
    std::lock_guard<std::mutex> lock(_wsMutex);
    return _sessions.size();
  }

  // ── HTTP Upgrade Hook ──────────────────────────────────────────────────

  bool onUpgradeRequest(SessionId sid, const Request& req, Response& res) override
  {
    // Validate required headers
    auto upgradeVal = req.get_header_value("Upgrade");
    auto connectionVal = req.get_header_value("Connection");
    auto wsKey = req.get_header_value("Sec-WebSocket-Key");
    auto wsVersion = req.get_header_value("Sec-WebSocket-Version");

    // Case-insensitive check for "websocket" in Upgrade (WS-W7: reuse the
    // foundation ASCII case-fold instead of a hand-rolled std::transform lambda).
    if (!iora::core::StringUtils::iequals(upgradeVal, "websocket"))
    {
      return false; // not a WebSocket upgrade
    }

    // Validate Connection contains "Upgrade" (case-insensitive)
    std::string connLower = iora::core::StringUtils::toLower(connectionVal);
    if (connLower.find("upgrade") == std::string::npos)
    {
      res.status = 400;
      res.set_content("Missing Connection: Upgrade", "text/plain");
      return true;
    }

    if (wsKey.empty())
    {
      res.status = 400;
      res.set_content("Missing Sec-WebSocket-Key", "text/plain");
      return true;
    }

    if (wsVersion != "13")
    {
      res.status = 426;
      res.set_header("Sec-WebSocket-Version", "13");
      res.set_content("Unsupported WebSocket version", "text/plain");
      return true;
    }

    // Origin validation (RFC 6455 Section 10.2)
    if (_originCb)
    {
      auto origin = req.get_header_value("Origin");
      if (!_originCb(sid, origin))
      {
        res.status = 403;
        res.set_content("Origin not allowed", "text/plain");
        return true;
      }
    }

    // Compute Sec-WebSocket-Accept
    static const std::string kGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    std::string concat = wsKey + kGuid;
    unsigned char sha1Out[20];
    crypto::SecureRng::sha1(concat, sha1Out);
    std::string accept = util::Base64::encode(sha1Out, 20);

    // Negotiate subprotocol
    std::string negotiatedProtocol;
    auto requestedProtocols = req.get_header_value("Sec-WebSocket-Protocol");
    if (!requestedProtocols.empty() && _subprotocolCb)
    {
      // Parse comma-separated protocol list, reusing the foundation split/trim
      // (StringUtils, already used for the case-folds above) instead of a
      // hand-rolled istringstream + find_first/last_not_of.
      std::vector<std::string> protocols;
      for (std::string_view tok : iora::core::StringUtils::split(requestedProtocols, ','))
      {
        std::string_view t = iora::core::StringUtils::trim(tok);
        if (!t.empty())
        {
          protocols.emplace_back(t);
        }
      }
      negotiatedProtocol = _subprotocolCb(protocols);
    }

    // Build 101 Switching Protocols response
    res.status = 101;
    res.set_header("Upgrade", "websocket");
    res.set_header("Connection", "Upgrade");
    res.set_header("Sec-WebSocket-Accept", accept);
    if (!negotiatedProtocol.empty())
    {
      res.set_header("Sec-WebSocket-Protocol", negotiatedProtocol);
    }

    // 2026-09-11-23 (CORE): establish the session lifecycle so it is serialized
    // against the transport I/O thread's onUpgradedClose.
    //
    // P1 + P13: create an ALWAYS-PRESENT pending entry (connectDelivered=false)
    // BEFORE marking the session upgraded, via emplace so a racing concurrent
    // upgrade for the same sid cannot clobber the winner. Because the I/O thread
    // routes close/data to a session only after _upgradedSessions contains sid
    // (set below, after this create), once the I/O thread can observe the session
    // the _sessions entry already exists — so a later "absent" in onUpgradedClose
    // means unambiguously "already destroyed".
    {
      std::lock_guard<std::mutex> lock(_wsMutex);
      // try_emplace default-constructs WsSessionState in place only when sid is
      // absent — the P13 "insert iff not already upgrading/upgraded" duplicate
      // guard, with no temporary + move.
      if (!_sessions.try_emplace(sid).second)
      {
        // P13: a concurrent/duplicate upgrade for this sid is already in progress
        // or complete. Suppress the 101 AND normal HTTP route dispatch (return
        // true so the caller does not fall through to route dispatch, which would
        // inject an HTTP response into the live WebSocket byte stream). Fire
        // nothing — the winner owns the lifecycle.
        res._suppressSend = true;
        return true;
      }
    }

    onUpgradeRacePhase(sid, WsUpgradePhase::BeforeMark);

    // P2 + P10: the ENTIRE mark->commit window is exception-safe under one guard.
    // EVERY throwing op in it — the _upgradedSessions insert inside
    // markSessionUpgradedIfLive, the allocating _onClose snapshot copy, and the
    // user _onConnect — must, if it throws before connectDelivered is committed,
    // run the abort-equivalent teardown on BOTH maps, or the always-present
    // pending _sessions entry leaks with no onClose (the exact failure class this
    // fix exists to kill). `committed` disarms the guard once the noexcept commit
    // critical section has run (the session is then either live or already erased
    // with its deferred close taken), so a throw from the post-commit user
    // _onClose invocation does not re-abort an already-handled session.
    bool committed = false;
    try
    {
      // P2: mark upgraded with a fused liveness check. If the transport already
      // closed during the handshake window (its onClose erased _sessionInfo under
      // _sessionMutex), abort: erase the pending entry and suppress the 101 (the
      // a0 window — close-before-mark). The transport is already gone here, so no
      // closeSession is owed — a plain return (not the abort guard) is enough.
      if (!markSessionUpgradedIfLive(sid))
      {
        std::lock_guard<std::mutex> lock(_wsMutex);
        _sessions.erase(sid);
        res._suppressSend = true; // P7 verdict v1: caller skips the 101 + drain
        return true;
      }

      onUpgradeRacePhase(sid, WsUpgradePhase::AfterMark);

      // P11 (2026-09-12-2): splice the HTTP-leftover (WS frames pipelined in the
      // same TCP segment as the Upgrade — the stream-earliest post-handshake bytes)
      // to the FRONT of the window buffer, in two sequential single-mutex sections
      // (takeUpgradeLeftover under _sessionMutex, then prepend under _wsMutex — the
      // two are never co-held, P6). The single window drainer then consumes it in
      // stream order ahead of any bytes the I/O thread appends later.
      {
        std::string leftover = takeUpgradeLeftover(sid);
        if (!leftover.empty())
        {
          std::lock_guard<std::mutex> lock(_wsMutex);
          auto it = _sessions.find(sid);
          if (it != _sessions.end())
          {
            std::vector<std::uint8_t> spliced(leftover.begin(), leftover.end());
            spliced.insert(spliced.end(), it->second.buffer.begin(), it->second.buffer.end());
            it->second.buffer = std::move(spliced);
            // WEB-L2: the splice bypasses the per-append H5 cap; re-check it here so
            // a large same-segment leftover (bounded by the HTTP MAX_BUFFER_SIZE)
            // combined with a small _maxFrameSize cannot exceed the window budget.
            // cpp17-L2: clear the oversized buffer even if deferredError was already
            // latched, so no bytes linger past the cap.
            if (it->second.buffer.size() > _maxFrameSize + kMaxFrameHeaderBytes)
            {
              if (!it->second.deferredError)
              {
                it->second.deferredError = true;
                it->second.deferredErrorCode = 1009;
              }
              it->second.buffer.clear();
            }
          }
        }
      }

      // P3: fire _onConnect (copy-then-invoke, OUTSIDE any lock) while
      // connectDelivered is still false. An app send from inside _onConnect is
      // QUEUED (P15, handshakeResponseSent==false) and flushed after the 101.
      if (ConnectCallback cb = _onConnect)
      {
        cb(sid, negotiatedProtocol);
      }

      onUpgradeRacePhase(sid, WsUpgradePhase::BeforeCommit);

      // D2: bounded-snapshot drain of the in-window buffered frames WHILE
      // connectDelivered is still false. A racing transport close then DEFERS
      // (deferOrFireClose), so a decoded graceful CLOSE(1000) wins the terminalFired
      // claim over any transport 1006 (H-A). Terminals fire via fireTerminalOnce
      // (teardown deferred, echo queued). Bytes that accrue during this parse are
      // drained post-101 by onHandshakeResponseSent -> drainResidual.
      drainWindowSnapshot(sid);

      onUpgradeRacePhase(sid, WsUpgradePhase::AfterSnapshot);

      // P3 commit: flip connectDelivered and read the latched flags to compute the
      // P7 verdict. One _wsMutex section, flag reads only.
      bool alive = true;
      bool terminalAlready = false;
      bool wantError = false;
      bool bufferPending = false;
      std::uint16_t errCode = 1009;
      {
        std::lock_guard<std::mutex> lock(_wsMutex);
        auto it = _sessions.find(sid);
        if (it != _sessions.end())
        {
          it->second.connectDelivered = true;
          alive = !it->second.deferredClose;
          terminalAlready = it->second.terminalFired;
          bufferPending = !it->second.buffer.empty();
          if (it->second.deferredError && !terminalAlready)
          {
            wantError = true;
            errCode = it->second.deferredErrorCode != 0 ? it->second.deferredErrorCode : 1009;
          }
        }
        else
        {
          alive = false; // erased already — nothing further owed
          terminalAlready = true;
        }
      }
      committed = true; // past the abort window

      // MEDIUM-2: contain the post-commit verdict tail. _onConnect has fired and
      // connectDelivered==true, but the caller has not sent the 101 and no terminal
      // has yet fired; an allocation throw from failWithClose / fireTerminalOnce here
      // must NOT unwind out of onUpgradeRequest (which would leave onConnect with no
      // matching terminal + a leaked pending entry). Fire a defined terminal + tear
      // down, suppress the 101, and return — never rethrow past the commit.
      try
      {
        // D3: an in-window inbound-buffer overflow (H5) fires 1009 AFTER onConnect.
        if (wantError)
        {
          failWithClose(sid, errCode, "flow control");
          terminalAlready = true;
        }

        // HIGH-1: a transport FIN latched deferredClose, but bytes that arrived AFTER
        // the bounded snapshot moved its buffer out may hold a graceful CLOSE(1000).
        // Decode them BEFORE the dead-transport verdict so the correct code wins the
        // claim (the drain holds the parsing latch, so the deferred 1006 loses).
        if (!alive && !terminalAlready && bufferPending)
        {
          drainResidual(sid);
          std::lock_guard<std::mutex> lock(_wsMutex);
          auto it = _sessions.find(sid);
          if (it == _sessions.end())
          {
            alive = false;
            terminalAlready = true;
          }
          else
          {
            alive = !it->second.deferredClose;
            terminalAlready = it->second.terminalFired;
          }
        }

        if (!alive)
        {
          // Transport dead (deferredClose) -> P7 v1: suppress the 101 (the peer is
          // gone). No flush is coming, so mark handshakeResponseSent=true ("treat as
          // flushed") — then fireTerminalOnce erases immediately (no pendingTeardown
          // strand). Fire the STORED close code/reason (TS-3: a going-away 1001
          // deferred in-window must surface 1001, not a flattened 1006) if no terminal
          // fired yet.
          bool needFire = false;
          std::uint16_t closeCode = 1006;
          std::string closeReason = "abnormal closure";
          {
            std::lock_guard<std::mutex> lock(_wsMutex);
            auto it = _sessions.find(sid);
            if (it != _sessions.end())
            {
              it->second.handshakeResponseSent = true;
              if (!it->second.terminalFired && it->second.deferredClose)
              {
                needFire = true;
                closeCode = it->second.deferredCloseCode;
                closeReason = it->second.deferredCloseReason;
              }
            }
          }
          if (needFire)
          {
            fireTerminalOnce(sid, TermChannel::Close, closeCode, closeReason);
          }
          tearDownNow(sid);
          res._suppressSend = true;
          return true;
        }
        // Alive -> P7 v2: the caller sends the 101, then onHandshakeResponseSent
        // flushes the outbound queue (any app sends + a queued CLOSE echo) and, if a
        // terminal was deferred, tears down (wire order 101 -> echo -> FIN).
      }
      catch (...)
      {
        // MEDIUM-2: post-commit containment. Fire a defined terminal (if none has),
        // treat as flushed so it erases, tear down, suppress the 101, and swallow —
        // never rethrow with onConnect delivered but no terminal owed. Best-effort
        // under OOM (the containment itself may throw; swallow that too).
        try
        {
          {
            std::lock_guard<std::mutex> lock(_wsMutex);
            auto it = _sessions.find(sid);
            if (it != _sessions.end())
            {
              it->second.handshakeResponseSent = true;
            }
          }
          fireTerminalOnce(sid, TermChannel::Error, 1011, "internal error");
          tearDownNow(sid);
        }
        catch (...)
        {
        }
        res._suppressSend = true;
        return true;
      }
    }
    catch (...)
    {
      // A throw before the commit (the mark insert, the closeCb copy, or the user
      // _onConnect) must not leak the pending session. Tear down BOTH maps + the
      // transport, then RETHROW so the exception is still logged by the pool /
      // processHttpRequest (the session is already fully torn down, so the outer
      // 500-send is dropped on the closing socket). P10.ii.
      if (!committed)
      {
        abortUpgradedSession(sid);
      }
      throw;
    }

    return true;
  }

  // ── Upgraded Data Handler ──────────────────────────────────────────────

  void onUpgradedData(SessionId sid, const std::uint8_t* data,
                      std::size_t len) override
  {
    // 2026-09-12-2 (design_proposal_v3): I/O-thread inbound entry.
    std::vector<std::uint8_t> localBuffer;
    {
      std::lock_guard<std::mutex> lock(_wsMutex);
      auto it = _sessions.find(sid);
      if (it == _sessions.end())
      {
        return;
      }
      auto &s = it->second;
      // D1: once a terminal has been signaled, drop all further inbound bytes —
      // never deliver onMessage/onClose/onError after the terminal (app UAF guard).
      // WEB-M1: an in-window overflow latches deferredError (a 1009 verdict fired
      // post-onConnect); drop all further inbound too, so a post-overflow frame
      // (e.g. a peer-supplied CLOSE(1000)) cannot be parsed and MASK the 1009.
      if (s.terminalFired || s.deferredError)
      {
        return;
      }
      s.buffer.insert(s.buffer.end(), data, data + len);
      // P11: during the handshake window (before onConnect is delivered) BUFFER
      // ONLY — no parse, so no onMessage/onClose/onError can precede onConnect. The
      // pool worker drains this buffer at the commit / after the 101.
      if (!s.connectDelivered)
      {
        // H5/D7: the deferred buffer is NOT protected by parse()'s per-frame
        // maxFrameSize gate, so cap it explicitly (largest legal frame = payload +
        // a 14-byte masked header). On overflow, latch a 1009 the pool worker fires
        // AFTER onConnect (D3) — never fire _onError from the I/O thread here (that
        // would precede onConnect).
        if (s.buffer.size() > _maxFrameSize + kMaxFrameHeaderBytes)
        {
          if (!s.deferredError)
          {
            s.deferredError = true;
            s.deferredErrorCode = 1009;
          }
          s.buffer.clear(); // we are closing 1009; stop accumulating
        }
        return;
      }
      // P12: steady state — one drainer at a time. If a drainer is active it will
      // pick up these bytes; otherwise claim the latch and drain.
      if (s.parsing)
      {
        return;
      }
      s.parsing = true;
      localBuffer = std::move(s.buffer);
      s.buffer.clear();
    }
    parseBuffer(sid, std::move(localBuffer), /*loop=*/true);
  }

  /// \brief 2026-09-12-2 (P12/D1/D9): drain a moved-out buffer. PRECONDITION: the
  /// parsing latch is held (parsing==true). Parses+dispatches frames outside the
  /// lock; on a terminal (inbound CLOSE / protocol error, via handleFrame ->
  /// fireTerminalOnce) DROPS the unconsumed remainder (D1); otherwise prepends the
  /// remainder before bytes that accrued during the parse (stream order) and, if
  /// loop, continues until the buffer drains. An RAII guard clears the parsing
  /// latch on EVERY exit (throw included) so a bad_alloc cannot strand the session.
  void parseBuffer(SessionId sid, std::vector<std::uint8_t> localBuffer, bool loop)
  {
    struct Guard
    {
      WebSocketServer *self;
      SessionId sid;
      bool active = true;
      ~Guard()
      {
        if (active)
        {
          self->clearParsing(sid);
        }
      }
    } guard{this, sid};

    bool cleanCompletion = false; // drained fully, session alive, no terminal fired
    // H3/M2 (WS-C1): the ENTIRE drain is contained. The inner per-frame try/catch
    // (below) handles parse/dispatch throws; this OUTER catch handles a throw in the
    // lock-tail (the remainder-prepend allocation) so a std::bad_alloc can NEVER
    // escape into the transport I/O loop (fatal to all sessions) nor unwind through
    // onUpgradeRequest (which would abort with onConnect fired but no terminal).
    try
    {
      while (true)
      {
        std::size_t offset = 0;
        bool terminated = false;
        while (offset < localBuffer.size())
        {
          try
          {
            onDrainFrameForTest(sid); // 2026-09-12-2 test seam: throw to exercise the
                                      // drain containment (M2/H3). No-op in production.
            core::BufferView view(localBuffer.data() + offset, localBuffer.size() - offset);
            std::size_t consumed = 0;
            WsParseError perr;
            auto frame = WebSocketFrame::parse(view, consumed, _maxFrameSize, &perr);
            if (!frame)
            {
              if (perr.isError)
              {
                // Protocol error: queue the CLOSE (gated) then fire the terminal via
                // the claim. _onError is this session's terminal channel (:72-77).
                failWithClose(sid, perr.closeCode, "protocol error: frame rejected");
                terminated = true;
              }
              break; // need more bytes, or terminated
            }
            offset += consumed;
            if (handleFrame(sid, *frame))
            {
              terminated = true;
              break;
            }
          }
          catch (...)
          {
            // WS-C1: the recovery itself allocates and can throw; wrap it so nothing
            // escapes. Fire a defined terminal (TS-5).
            try
            {
              failWithClose(sid, 1009, "internal error");
            }
            catch (...)
            {
            }
            terminated = true;
            break;
          }
        }

        std::lock_guard<std::mutex> lock(_wsMutex);
        auto it = _sessions.find(sid);
        if (it == _sessions.end())
        {
          guard.active = false; // erased by teardown; nothing to clear
          return;
        }
        if (terminated || it->second.terminalFired)
        {
          // D1: a terminal was signaled — drop the remainder, never parse past it.
          it->second.buffer.clear();
          it->second.parsing = false;
          guard.active = false;
          return;
        }
        // CRITICAL-1: the inner loop consumed every COMPLETE frame and stopped at
        // the first incomplete one, so any unconsumed remainder (offset < size) is a
        // single PARTIAL frame. Re-looping helps ONLY if new bytes accrued on the
        // I/O thread during this pass — otherwise re-parsing the same partial spins
        // at 100% CPU (a frame split across TCP reads is normal). Capture whether new
        // bytes accrued BEFORE prepending the remainder.
        bool accrued = !it->second.buffer.empty();
        // Prepend the unconsumed remainder BEFORE bytes that accrued during the
        // parse (stream order), matching the pre-v3 behavior.
        if (offset < localBuffer.size())
        {
          std::vector<std::uint8_t> remainder(localBuffer.begin() + offset, localBuffer.end());
          remainder.insert(remainder.end(), it->second.buffer.begin(), it->second.buffer.end());
          it->second.buffer = std::move(remainder);
        }
        // Loop again only if we made progress this pass (accrued new bytes). If not,
        // leave the partial buffered for the NEXT onUpgradedData (the pre-land
        // single-pass behavior) — no complete frame is ever stranded because the
        // inner loop already drained them all.
        if (!loop || !accrued)
        {
          it->second.parsing = false;
          guard.active = false;
          cleanCompletion = true;
          break; // exit and resolve any deferred terminal OUTSIDE the lock
        }
        localBuffer = std::move(it->second.buffer);
        it->second.buffer.clear();
      }
    }
    catch (...)
    {
      try
      {
        fireTerminalOnce(sid, TermChannel::Error, 1011, "internal error");
      }
      catch (...)
      {
      }
      // TS-L2: the buffer is intentionally left as-is here — terminalFired now gates
      // out any further parse/dispatch, and the entry (with its buffer) is freed by
      // the teardown fireTerminalOnce arranged. The guard (active) clears the parsing
      // latch on return.
      return;
    }

    if (cleanCompletion)
    {
      // C1/M2/H1: fire any terminal a transport close / overflow DEFERRED while this
      // drain held the parsing latch (connectDelivered==true only; the window case
      // is resolved by the onUpgradeRequest commit). This is what makes the drainer
      // the sole terminal source for the duration of a drain.
      resolvePendingTerminal(sid);
    }
  }

  /// \brief 2026-09-12-2: queue a CLOSE(code) through the outbound gate then fire
  /// the _onError terminal (claim-aware). The shared "fail this session with code N"
  /// idiom — the code is stated ONCE so the wire code and the reported code cannot
  /// diverge (SIMP-2).
  void failWithClose(SessionId sid, std::uint16_t code, const std::string &reason)
  {
    emitOrQueue(sid, WebSocketFrame::makeClose(code, "").serialize(false), true);
    fireTerminalOnce(sid, TermChannel::Error, code, reason);
  }

  /// \brief 2026-09-12-2 (C1/M2/H1): fire a terminal that was DEFERRED while a drain
  /// ran or bytes were pending. Called at drain completion and after the 101 flush,
  /// on the pool worker, with NO lock held. Only acts when the session is quiescent
  /// (connectDelivered, not parsing, buffer empty, no terminal yet) so it never
  /// races an in-progress drain; a deferredError (overflow 1009) takes precedence
  /// over a deferredClose (transport). Fires via the claim (exactly-once) OUTSIDE
  /// the lock.
  void resolvePendingTerminal(SessionId sid)
  {
    bool fireError = false;
    bool fireClose = false;
    std::uint16_t code = 0;
    std::string reason;
    {
      std::lock_guard<std::mutex> lock(_wsMutex);
      auto it = _sessions.find(sid);
      if (it == _sessions.end())
      {
        return;
      }
      auto &s = it->second;
      if (!isQuiescent(s))
      {
        return; // not the resolution point — a drain/commit will handle it
      }
      if (s.deferredError)
      {
        fireError = true;
        code = s.deferredErrorCode != 0 ? s.deferredErrorCode : 1009;
      }
      else if (s.deferredClose)
      {
        fireClose = true;
        code = s.deferredCloseCode;
        reason = s.deferredCloseReason;
      }
    }
    if (fireError)
    {
      failWithClose(sid, code, "flow control"); // 1009: inbound OR outbound overflow
    }
    else if (fireClose)
    {
      fireTerminalOnce(sid, TermChannel::Close, code, reason);
    }
  }

  /// \brief 2026-09-12-2 (D2, SIMP-1): claim the single-parser latch and drain the
  /// session's buffer via parseBuffer. Shared by the two pool-worker drains:
  ///  - drainWindowSnapshot (loop=false): a BOUNDED snapshot run AFTER _onConnect
  ///    but while connectDelivered is STILL false. A racing transport close then
  ///    DEFERS (deferOrFireClose) and a decoded graceful CLOSE(1000) wins over any
  ///    transport 1006 (H-A). Bytes arriving during the parse accrue for the residual.
  ///  - drainResidual (loop=true): run AFTER the 101 is flushed to drain bytes that
  ///    accrued during the snapshot parse and prevent a strand (WS-HIGH-1new).
  /// Both are serialized against the I/O-thread parser by the parsing latch (P12).
  void drainLatched(SessionId sid, bool loop)
  {
    std::vector<std::uint8_t> localBuffer;
    {
      std::lock_guard<std::mutex> lock(_wsMutex);
      auto it = _sessions.find(sid);
      if (it == _sessions.end() || it->second.terminalFired || it->second.parsing ||
          it->second.buffer.empty())
      {
        return;
      }
      it->second.parsing = true;
      localBuffer = std::move(it->second.buffer);
      it->second.buffer.clear();
    }
    parseBuffer(sid, std::move(localBuffer), loop);
  }
  void drainWindowSnapshot(SessionId sid) { drainLatched(sid, /*loop=*/false); }
  void drainResidual(SessionId sid) { drainLatched(sid, /*loop=*/true); }

  /// \brief Transport-close teardown (2026-09-11-16 / 2026-09-11-23 CORE). On an
  /// abrupt client disconnect (TCP RST/FIN with no WS CLOSE frame — client crash,
  /// kill -9, network drop) the protocol layer never runs its CLOSE path, so the
  /// session leaks and the app's onClose never fires. The base transport onClose
  /// routes here for upgraded sessions. This runs on the I/O thread and may race
  /// the upgrade handshake on a pool worker, so it does NOT unconditionally fire:
  /// it defers to deferOrFireClose, which fires _onClose exactly once and only
  /// after _onConnect has been delivered (connectDelivered), guaranteeing
  /// onConnect-strictly-before-onClose. Map the transport reason to an accurate
  /// application close code (RFC 6455 §7.4.1): a whole-server going-away -> 1001;
  /// any other transport close with no close handshake (peer loss, write-stall
  /// timeout, idle-GC reap) -> 1006. Both are callback-only codes, NEVER on the wire.
  void onUpgradedClose(SessionId sid, const TransportErrorInfo &reason) override
  {
    const std::uint16_t code = isServerInitiatedClose(reason.code) ? 1001 : 1006;
    const char *const why = (code == 1001) ? "going away" : "abnormal closure";
    deferOrFireClose(sid, code, why);
  }

  /// \brief True when a transport close means this endpoint is "going away" — a
  /// whole-server stop() — so the application close code is RFC 6455 §7.4.1 1001.
  /// A global stop() is detected via the shutdown flag (the engine's shutdown-drain
  /// reports TransportError::Unknown, not a distinct code, so the flag — not the
  /// code — is the reliable discriminator). Every other engine-initiated per-session
  /// close exchanges NO close frame (PeerClosed, a write-stall Timeout, an idle-GC
  /// reap), which is 1006 "abnormal closure", not 1001 — so they are NOT mapped to
  /// 1001 here. TransportError::ShuttingDown is kept as a belt-and-suspenders match
  /// for the flag.
  bool isServerInitiatedClose(TransportError code) const
  {
    return getShutdownChecker().isShuttingDown() || code == TransportError::ShuttingDown;
  }

  /// \brief 2026-09-12-2 (P15/P19/D6): the 101 has been enqueued (sent==true) or
  /// skipped (sent==false, shutdown race). Runs on the pool worker AFTER the
  /// caller's _mutex 101-send scope released (H-D). Under _wsMutex: flush the
  /// outbound queue in FIFO order (frames queued before the handshake response),
  /// then, OUTSIDE the lock, drain any residual in-window inbound bytes and perform
  /// any deferred teardown (a terminal decoded in-window -> 101 -> echo -> FIN).
  void onHandshakeResponseSent(SessionId sid, bool sent) override
  {
    bool doTeardown = false;
    bool owedClose = false; // M3: fire a 1001 for a shutdown-race session with no terminal
    {
      std::lock_guard<std::mutex> lock(_wsMutex);
      auto it = _sessions.find(sid);
      if (it == _sessions.end())
      {
        return; // a transport close already tore it down (benign; flush no-op)
      }
      if (!sent)
      {
        // M3/D6 (shutdown race): the 101 was NOT enqueued. Drop the queue and mark
        // handshakeResponseSent=true so any later transport close tears down
        // immediately (erase, not defer) — no _sessions leak. If a terminal was
        // already deferred, tear down now; if NONE was (onConnect fired, no close),
        // OWE a 1001 (going-away) so the app is never left with onConnect and no
        // matching terminal. TS-1: the owed close is LATCHED (deferredClose) and
        // resolved via resolvePendingTerminal below, NOT fired directly — so a
        // concurrent in-flight drain (parsing==true, delivering onMessage outside
        // _wsMutex) stays the sole terminal source and no onMessage can be reordered
        // after this onClose.
        it->second.outboundQueue.clear();
        it->second.outboundQueueBytes = 0;
        it->second.handshakeResponseSent = true;
        if (it->second.pendingTeardown || it->second.terminalFired)
        {
          doTeardown = true;
        }
        else
        {
          if (!it->second.deferredClose)
          {
            it->second.deferredClose = true;
            it->second.deferredCloseCode = 1001;
            it->second.deferredCloseReason = "going away";
          }
          owedClose = true;
        }
      }
      else
      {
        it->second.handshakeResponseSent = true;
        // Flush queued frames VERBATIM in FIFO order (entries were already
        // closeSent-filtered at enqueue; a per-entry recheck here would drop the
        // CLOSE echo — FOLD-6/L3). sendRaw takes _mutex under _wsMutex (the
        // documented order).
        for (auto &wire : it->second.outboundQueue)
        {
          sendRaw(sid, wire.data(), wire.size());
        }
        it->second.outboundQueue.clear();
        it->second.outboundQueueBytes = 0;
        doTeardown = it->second.pendingTeardown;
      }
    }
    if (owedClose)
    {
      // TS-1: resolve the LATCHED owed 1001 via the same defer-aware path — if an
      // in-flight drain holds the parsing latch, this early-returns and the drainer's
      // resolvePendingTerminal fires it after its onMessage dispatch; if quiescent,
      // it fires now (handshakeResponseSent is true, so fireTerminalOnce erases).
      resolvePendingTerminal(sid);
      return;
    }
    if (doTeardown)
    {
      tearDownNow(sid); // 101 (+ echo) flushed; erase + closeSession -> FIN last
      return;
    }
    if (sent)
    {
      // Drain any residual in-window bytes (arrived during the snapshot parse, or
      // between the commit and now). handshakeResponseSent==true, so any echo/Pong
      // the drain produces goes straight to the wire AFTER the 101. Also closes the
      // strand where a buffered frame would otherwise await the next inbound byte.
      drainResidual(sid);
      // Fire any terminal a transport close deferred during the pre-flush window /
      // the residual drain (C1/M2).
      resolvePendingTerminal(sid);
    }
  }

private:
  // Forward declaration: the full definition is below, but emitOrQueueLocked takes
  // a WsSessionState& in its signature (2026-09-12-2).
  struct WsSessionState;

  /// \brief 2026-09-12-2 (DATA-PLANE): terminal channel for fireTerminalOnce.
  enum class TermChannel { Close, Error };

  /// \brief 2026-09-12-2 (SIMP): the drainer has SETTLED (no active drain), so a
  /// deferred terminal may fire now. C4-1: this keys on `!parsing` (a positive signal
  /// that no drainer is running), NOT on `buffer.empty()`. Keying on the buffer would
  /// strand a deferred close forever when an INCOMPLETE frame sits at rest
  /// (parsing==false) and the transport then dies — no drainer would ever run to
  /// resolve it. At rest a non-empty buffer is a guaranteed-incomplete frame (the
  /// drain consumes every complete frame), safe to discard on transport death.
  static bool isQuiescent(const WsSessionState &s) noexcept
  {
    return s.connectDelivered && !s.terminalFired && !s.parsing;
  }

  // 2026-09-12-2 (D8/M5): bounds on the pre-101 outbound queue. The queue is fed
  // by app sends from inside _onConnect plus one auto-Pong / CLOSE echo per
  // in-window inbound frame; without a cap a peer that floods PINGs in the
  // handshake window amplifies into millions of queued frames. On overflow the
  // gate latches a deferred 1009 (never a silent drop). 8 MiB / 8192 frames is
  // ample for any legitimate onConnect burst while bounding the amplification.
  // 2026-09-12-2 (TS-L1): the largest masked frame header (2 base + 8 extended-length
  // + 4 mask key). The handshake-window buffer holds unparsed bytes, so its cap is
  // maxFrameSize (largest legal payload) + this header, admitting exactly one max frame.
  static constexpr std::size_t kMaxFrameHeaderBytes = 14u;
  static constexpr std::size_t kMaxOutboundQueueBytes = 8u * 1024u * 1024u;
  static constexpr std::size_t kMaxOutboundQueueFrames = 8192u;

  /// \brief 2026-09-12-2 (D5/P16): the OUTBOUND handshake gate, caller-holds-lock
  /// form. MUST be called with _wsMutex held. While the 101 has not been enqueued
  /// (handshakeResponseSent==false) the wire bytes are QUEUED (flushed in FIFO
  /// order after the 101 by onHandshakeResponseSent); once the 101 is out they go
  /// straight to sendRaw. Honors closeSent: a CLOSE sets it (send-at-most-once); a
  /// non-CLOSE frame after a CLOSE is dropped (RFC 6455 §5.5.1). sendRaw takes
  /// _mutex under the already-held _wsMutex — the documented _wsMutex->_mutex order.
  void emitOrQueueLocked(WsSessionState &s, SessionId sid,
                         std::vector<std::uint8_t> wire, bool isClose)
  {
    if (s.closeSent)
    {
      return; // a CLOSE was already emitted/queued: no further frame of any kind
    }
    // MEDIUM-1 (web M-1): once an outbound-overflow 1009 is latched, treat it like a
    // soft closeSent — DROP further non-CLOSE frames so in-progress producers (app
    // sends in onConnect, auto-Pongs during the window drain) cannot re-fill the
    // just-cleared queue (which would flush junk and, at refill-to-cap, drop the
    // resolving CLOSE(1009) itself -> bare FIN). The resolving CLOSE still passes.
    if (s.deferredError && !isClose)
    {
      return;
    }
    if (s.handshakeResponseSent)
    {
      // 101 already flushed: straight to the wire (transport backpressure applies).
      if (isClose)
      {
        s.closeSent = true;
      }
      sendRaw(sid, wire.data(), wire.size());
      return;
    }
    // Pre-101: QUEUE. D8/M5 — the queue is peer-influenced (a Pong per in-window
    // PING) and must be bounded, else it is a memory-amplification DoS. On overflow
    // (bytes OR count), DROP this frame and latch a deferred 1009 that fires
    // post-onConnect (commit / drain completion) via the claim — NEVER a silent
    // drop, NEVER a re-entrant callback here.
    if (s.outboundQueueBytes + wire.size() > kMaxOutboundQueueBytes ||
        s.outboundQueue.size() >= kMaxOutboundQueueFrames)
    {
      if (!s.deferredError && !s.terminalFired)
      {
        s.deferredError = true;
        s.deferredErrorCode = 1009;
        // cpp17-M5/web-F-2: DROP the already-queued (now decided-closed) frames and
        // free the byte budget, so the deferred CLOSE(1009) itself is not rejected
        // by the full queue (peer gets a proper CLOSE, not a bare FIN) and up to
        // kMaxOutboundQueueFrames junk frames are not flushed to a peer we are
        // closing.
        s.outboundQueue.clear();
        s.outboundQueueBytes = 0;
      }
      return; // dropped; the 1009 terminal (with room to queue) fires post-onConnect
    }
    if (isClose)
    {
      s.closeSent = true;
    }
    s.outboundQueueBytes += wire.size();
    s.outboundQueue.push_back(std::move(wire));
  }

  /// \brief 2026-09-12-2 (D5/P16): the OUTBOUND gate, no-lock-held wrapper (for the
  /// PING auto-reply and any site not already under _wsMutex). Takes _wsMutex.
  void emitOrQueue(SessionId sid, std::vector<std::uint8_t> wire, bool isClose)
  {
    std::lock_guard<std::mutex> lock(_wsMutex);
    auto it = _sessions.find(sid);
    if (it == _sessions.end())
    {
      return;
    }
    emitOrQueueLocked(it->second, sid, std::move(wire), isClose);
  }

  /// \brief 2026-09-12-2 (D4/P13b): fire a terminal callback (_onClose or _onError)
  /// AT MOST ONCE across the pool worker and the I/O thread. In ONE _wsMutex
  /// section: if the session is gone -> nothing; if a terminal was already claimed
  /// -> LOSE (fire nothing, take no teardown action — the winner owns teardown);
  /// else CLAIM (terminalFired=true), snapshot the callback, and decide teardown:
  /// if the 101 has been flushed (handshakeResponseSent) erase now and closeSession
  /// after firing; else DEFER (pendingTeardown=true) so the queued CLOSE echo
  /// survives to be flushed after the 101 (P19). The callback fires OUTSIDE the
  /// lock (copy-then-invoke, AP-1). Runs on the pool worker (drain/commit) or the
  /// I/O thread (steady-state parse / deferOrFireClose).
  void fireTerminalOnce(SessionId sid, TermChannel ch, std::uint16_t code,
                        const std::string &reason)
  {
    CloseCallback ccb;
    ErrorCallback ecb;
    bool fire = false;
    bool teardownNow = false;
    {
      std::lock_guard<std::mutex> lock(_wsMutex);
      auto it = _sessions.find(sid);
      if (it == _sessions.end())
      {
        return; // already destroyed
      }
      if (it->second.terminalFired)
      {
        return; // loser: exactly-once — fire nothing, winner owns teardown
      }
      it->second.terminalFired = true;
      fire = true;
      if (ch == TermChannel::Close)
      {
        ccb = _onClose;
      }
      else
      {
        ecb = _onError;
      }
      if (it->second.handshakeResponseSent)
      {
        teardownNow = true;
        _sessions.erase(it); // 101 already flushed: safe to erase now
      }
      else
      {
        it->second.pendingTeardown = true; // defer erase+close until the flush (P19)
      }
    }
    if (fire)
    {
      if (ch == TermChannel::Close)
      {
        if (ccb)
        {
          ccb(sid, code, reason);
        }
      }
      else
      {
        if (ecb)
        {
          ecb(sid, reason);
        }
      }
    }
    if (teardownNow)
    {
      closeSession(sid);
    }
  }

  /// \brief 2026-09-12-2 (D9/P12): clear the single-drainer latch. noexcept — used
  /// as the RAII release so a throwing drain never strands the session in the
  /// permanent buffer-and-return state. No-op if the session is already gone.
  void clearParsing(SessionId sid) noexcept
  {
    try
    {
      std::lock_guard<std::mutex> lock(_wsMutex);
      auto it = _sessions.find(sid);
      if (it != _sessions.end())
      {
        it->second.parsing = false;
      }
    }
    catch (...)
    {
    }
  }

  /// \brief 2026-09-11-23 (CORE P5): deliver a TRANSPORT-close _onClose callback,
  /// gated on connectDelivered so it never precedes _onConnect. Runs on the I/O
  /// thread (from onUpgradedClose). If the session's onConnect has NOT yet been
  /// delivered (the close raced the upgrade handshake), DEFER: record the code/
  /// reason on the pending entry and let the upgrade worker fire _onClose exactly
  /// once after onConnect (P3 commit). If connectDelivered, fire now
  /// (copy-then-invoke, OUTSIDE _wsMutex) and erase the entry — membership is the
  /// at-most-once guard. Absence of the entry means already-destroyed (a WS-level
  /// CLOSE / protocol-error erase, or the worker's deferred fire) -> nothing owed.
  /// Only the TRANSPORT-close path is handled here; inbound-WS-frame and outbound
  /// ordering in the window are tracker 2026-09-12-2 (design_proposal_v3).
  ///
  /// 2026-09-12-2: when connectDelivered is FALSE, DEFER (record on the entry) —
  /// unchanged from the core, and load-bearing for H-A: while the pool worker
  /// drains the window buffer (connectDelivered still false) a decoded graceful
  /// CLOSE fires first and this deferred 1006 loses the terminalFired claim at the
  /// commit. When connectDelivered is TRUE, route through fireTerminalOnce (the
  /// claim serializes this I/O-thread fire against a concurrent pool-worker drain,
  /// and the defer-vs-erase decision is keyed on handshakeResponseSent so a
  /// pre-flush transport close does not tear down the queued 101/echo — P19).
  void deferOrFireClose(SessionId sid, std::uint16_t code, const std::string &reason)
  {
    // WS-C1: this runs on the transport I/O thread, whose top-level catch treats
    // any escaped exception as fatal. Allocation here can throw std::bad_alloc, so
    // the whole body is wrapped to swallow it — losing one session's close callback
    // under OOM is strictly better than terminating the I/O loop.
    try
    {
      bool deferred = false;
      {
        std::lock_guard<std::mutex> lock(_wsMutex);
        auto it = _sessions.find(sid);
        if (it == _sessions.end())
        {
          return; // already destroyed
        }
        if (it->second.terminalFired)
        {
          return; // a terminal (inbound CLOSE / protocol error) already fired — nothing owed
        }
        // DEFER only when a resolver is GUARANTEED to run and fire this close (C4-1):
        //  - !connectDelivered  -> the upgrade commit drains + resolves;
        //  - parsing            -> an active drainer will resolve at its completion;
        //  - deferredError      -> the 1009 resolver (commit / resolvePendingTerminal)
        //    fires first (TS-2: a transport 1006 must not preempt the 1009);
        //  - (!handshakeResponseSent && buffer non-empty) -> the pre-flush
        //    onHandshakeResponseSent->drainResidual is still coming; deferring lets a
        //    buffered graceful CLOSE(1000) win over this 1006 (H-A) before the flush.
        // Otherwise (steady state, no drainer coming, possibly an INCOMPLETE frame at
        // rest) FIRE NOW — deferring on a resting non-empty buffer would strand this
        // close forever (no future drainer once the transport is gone).
        if (!it->second.connectDelivered || it->second.parsing ||
            it->second.deferredError ||
            (!it->second.handshakeResponseSent && !it->second.buffer.empty()))
        {
          if (!it->second.deferredClose)
          {
            // First-writer-wins: the base onClose erases _upgradedSessions, gating a
            // second call, so a single record suffices.
            it->second.deferredClose = true;
            it->second.deferredCloseCode = code;
            it->second.deferredCloseReason = reason;
          }
          deferred = true;
        }
      }
      if (!deferred)
      {
        // connectDelivered==true, no drain active/pending: claim-aware fire now.
        fireTerminalOnce(sid, TermChannel::Close, code, reason);
      }
    }
    catch (...)
    {
      // Never let an allocation failure escape into the transport I/O loop.
    }
  }

  /// \brief 2026-09-12-2 (P19/D6): hard teardown when no post-101 flush is coming
  /// (a v1 dead-transport verdict, or onHandshakeResponseSent with sent==false).
  /// Erase _sessions then closeSession — both idempotent, so it composes with a
  /// concurrent deferOrFireClose erase. Fires no callback (the terminal already
  /// fired via fireTerminalOnce).
  void tearDownNow(SessionId sid)
  {
    bool erased = false;
    {
      std::lock_guard<std::mutex> lock(_wsMutex);
      erased = _sessions.erase(sid) > 0;
    }
    if (erased)
    {
      closeSession(sid);
    }
  }

  /// \brief 2026-09-11-23 (CORE P10): abort-equivalent teardown for an upgraded
  /// session whose onConnect delivery did not complete (a throwing _onConnect).
  /// Erase _sessions FIRST (keeps the session routing "upgraded" so an inbound
  /// byte arriving in the gap hits onUpgradedData and safely drops on the miss,
  /// rather than being misrouted to the HTTP parser), THEN unmark the routing
  /// gate, THEN tear the transport down. Fires no callback (a thrown onConnect is
  /// not a completed connect, so no onClose is owed). The two erases are separate
  /// sequential critical sections — the two mutexes are never co-held (P6).
  void abortUpgradedSession(SessionId sid)
  {
    {
      std::lock_guard<std::mutex> lock(_wsMutex);
      _sessions.erase(sid);
    }
    unmarkSessionUpgraded(sid);
    closeSession(sid);
  }

  /// \brief Dispatch one parsed frame. Returns true iff the session was torn down
  /// and the parse loop MUST stop (no further frame may be dispatched on it).
  /// Normal data / ping / pong return false.
  bool handleFrame(SessionId sid, const WebSocketFrame& frame)
  {
    // WS-M1 (RFC 6455 §5.1): the server MUST close on ANY unmasked client frame.
    if (!frame.masked)
    {
      failWithClose(sid, 1002, "client frame not masked");
      return true;
    }

    switch (frame.opcode)
    {
    case WsOpcode::TEXT:
    case WsOpcode::BINARY:
    case WsOpcode::CONTINUATION:
    {
      return handleDataFrame(sid, frame);
    }
    case WsOpcode::PING:
    {
      // Auto-respond with Pong through the OUTBOUND gate (D5/P16): queued before the
      // 101, flushed after; dropped if a CLOSE was already emitted (closeSent). No
      // bare sendRaw (which would egress a Pong before the 101).
      emitOrQueue(sid, WebSocketFrame::makePong(frame.payload).serialize(false), false);
      return false;
    }
    case WsOpcode::PONG:
    {
      // No-op — application can track keep-alive if needed
      return false;
    }
    case WsOpcode::CLOSE:
    {
      // Validate the inbound CLOSE payload (RFC 6455 §5.5.1 / §7.4). A malformed
      // length, an invalid/reserved code, or a non-UTF-8 reason is a protocol
      // error: close with the failCode via _onError (its terminal channel).
      auto v = frame.validateClose();
      if (!v.ok)
      {
        failWithClose(sid, v.failCode, "invalid CLOSE frame");
        return true;
      }

      auto [code, reason] = frame.closePayload();
      // WS-M4 + WS-L1: echo computed from the RECEIVED close (never blindly reflect
      // the peer's code), through the gate (queued pre-101, sent after) and
      // closeSent-guarded so we echo at most once.
      emitOrQueue(sid, WebSocketFrame::makeCloseEcho(frame).serialize(false), true);
      // Claim-aware terminal: fires _onClose exactly once, defers teardown until the
      // 101 is flushed (P19) so the echo survives.
      fireTerminalOnce(sid, TermChannel::Close, code, reason);
      return true;
    }
    default:
    {
      // Unknown/reserved opcode. parse() already rejects reserved opcodes (1002),
      // so this is a safety net.
      failWithClose(sid, 1002, "Received reserved/unknown opcode");
      return true;
    }
    }
  }

  /// \brief Accumulate/deliver a data frame. Returns true iff the session was torn
  /// down (fragment / oversize / UTF-8 protocol error) and the parse loop must
  /// stop; false on a normal (possibly incomplete-message) data frame.
  bool handleDataFrame(SessionId sid, const WebSocketFrame& frame)
  {
    bool isStart = (frame.opcode == WsOpcode::TEXT || frame.opcode == WsOpcode::BINARY);
    bool isContinuation = (frame.opcode == WsOpcode::CONTINUATION);

    // Accumulate under lock, then deliver outside lock
    bool messageComplete = false;
    bool tooLarge = false;
    bool fragmentError = false; // WS-M5 fragmentation-sequence violation
    WsOpcode messageOpcode = WsOpcode::CONTINUATION;
    std::vector<std::uint8_t> messagePayload;

    {
      std::lock_guard<std::mutex> lock(_wsMutex);
      auto it = _sessions.find(sid);
      if (it == _sessions.end())
      {
        return true; // session already gone — stop the parse loop
      }
      auto& session = it->second;

      // D1: a terminal was already claimed (e.g. a concurrent transport close in
      // the post-101 residual-drain window) — drop this frame, deliver nothing.
      if (session.terminalFired)
      {
        return true;
      }

      // WS-M5: enforce the fragmentation sequence. A new data frame (TEXT/BINARY)
      // arriving mid-fragment, or a CONTINUATION with no fragment in progress, is
      // a protocol error (RFC 6455 §5.4).
      if (isStart)
      {
        if (session.fragmentInProgress)
        {
          fragmentError = true; // new data frame mid-fragment
        }
        else
        {
          session.fragmentOpcode = frame.opcode;
          session.fragmentBuffer = frame.payload;
          session.fragmentInProgress = !frame.fin;
        }
      }
      else if (isContinuation)
      {
        if (!session.fragmentInProgress)
        {
          fragmentError = true; // stray continuation
        }
        else
        {
          session.fragmentBuffer.insert(session.fragmentBuffer.end(),
                                         frame.payload.begin(), frame.payload.end());
          if (frame.fin)
          {
            session.fragmentInProgress = false;
          }
        }
      }

      if (!fragmentError)
      {
        if (session.fragmentBuffer.size() > _maxFrameSize)
        {
          tooLarge = true;
        }
        else if (frame.fin)
        {
          messageComplete = true;
          messageOpcode = session.fragmentOpcode;
          messagePayload = std::move(session.fragmentBuffer);
          session.fragmentBuffer.clear();
          session.fragmentOpcode = WsOpcode::CONTINUATION;
        }
      }
    }

    // Fire callbacks outside lock. Every error path routes through the OUTBOUND
    // gate (CLOSE queued pre-101 / sent after) + fireTerminalOnce (claim-aware
    // _onError, teardown deferred until the flush) so a torn-down session can
    // never keep accumulating data and no frame egresses before the 101.
    if (fragmentError)
    {
      failWithClose(sid, 1002, "fragmentation protocol error");
      return true;
    }

    if (tooLarge)
    {
      failWithClose(sid, 1009, "Message exceeded maxFrameSize");
      return true;
    }

    if (messageComplete)
    {
      if (messageOpcode == WsOpcode::TEXT)
      {
        if (!WebSocketFrame::isValidUtf8(messagePayload))
        {
          failWithClose(sid, 1007, "invalid UTF-8 in text message");
          return true;
        }

        // TS-4: snapshot the callback before the null-check + invoke (copy-then-
        // invoke), matching _onConnect / fireTerminalOnce and the :64-70 contract.
        if (MessageCallback cb = _onTextMessage)
        {
          std::string text(messagePayload.begin(), messagePayload.end());
          cb(sid, text);
        }
      }
      else if (messageOpcode == WsOpcode::BINARY)
      {
        if (BinaryCallback cb = _onBinaryMessage)
        {
          cb(sid, messagePayload);
        }
      }
    }
    return false;
  }

  struct WsSessionState
  {
    // Inbound accumulation buffer. Its growth is bounded: parse() rejects any
    // frame whose declared length exceeds maxFrameSize (close 1009) BEFORE the
    // payload is accumulated, so a peer cannot grow this without bound.
    std::vector<std::uint8_t> buffer;
    std::vector<std::uint8_t> fragmentBuffer;
    WsOpcode fragmentOpcode = WsOpcode::CONTINUATION;
    bool fragmentInProgress = false; // WS-M5: a fragmented message is mid-assembly
    bool closeSent = false; // prevents double close-frame echo
    // 2026-09-11-23 (CORE): serialize the upgrade handshake (pool worker) against
    // the transport I/O thread's onUpgradedClose. All flags below are plain and
    // guarded EXCLUSIVELY by _wsMutex (the mutex supplies happens-before); never
    // read or written outside _wsMutex, never made atomic.
    bool connectDelivered = false;    // _onConnect has been delivered to the app
    bool deferredClose = false;       // a transport close was observed pre-connect
    std::uint16_t deferredCloseCode = 0;
    std::string deferredCloseReason;
    // 2026-09-12-2 (DATA-PLANE, design_proposal_v3): handshake-window ordering.
    bool parsing = false;             // P12 single-drainer latch (one parser at a time)
    bool terminalFired = false;       // D4 terminal-transition claim (exactly-once terminal)
    bool pendingTeardown = false;     // P19 teardown deferred until the 101 is flushed
    bool handshakeResponseSent = false; // P15 outbound gate (queue until the 101 is enqueued)
    bool deferredError = false;       // D3 an in-window protocol/overflow error to fire post-onConnect
    std::uint16_t deferredErrorCode = 0;
    std::vector<std::vector<std::uint8_t>> outboundQueue; // P15 FIFO wire frames queued pre-101
    std::size_t outboundQueueBytes = 0; // D8/M5 running size of outboundQueue (cap enforcement)
  };

  mutable std::mutex _wsMutex; // mutable so the const isSessionActive can lock it
  std::unordered_map<SessionId, WsSessionState> _sessions;
  std::size_t _maxFrameSize;

  // Callbacks
  ConnectCallback _onConnect;
  MessageCallback _onTextMessage;
  BinaryCallback _onBinaryMessage;
  CloseCallback _onClose;
  ErrorCallback _onError;
  SubprotocolCallback _subprotocolCb;
  OriginCallback _originCb;
};

} // namespace network
} // namespace iora
