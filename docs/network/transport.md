# Iora Transport -- Architecture & Programmer's Guide

[Back to index](../../README.md)

| | |
|---|---|
| **Version** | 1.27 |
| **Date** | 2026-12-27 |
| **Status** | IMPLEMENTED |
| **Header** | `include/iora/network/transport.hpp` |
| **Namespace** | `iora::network` |
| **Dependencies** | Split-header set: `include/iora/network/transport_types.hpp` (config, stats, enums, callbacks, `TlsClientOptions`, `CancellationToken`, sync-timeout sentinels) and `include/iora/network/transport_impl.hpp` (all method definitions -- include in exactly one TU; pulls in `detail/tcp_engine.hpp`, `detail/udp_engine.hpp`, `detail/engine_base.hpp`). Shared helpers in `include/iora/network/sockaddr_utils.hpp` (`addressFromSockaddr`, `unmappedAddressFromSockaddr`, `toSockaddr`, `applyDscpToFd`). Foundation types: `iora::core::Result<T,E>` (`include/iora/core/result.hpp`), `iora::core::BufferView` (`include/iora/core/buffer_view.hpp`), `iora::network::BatchProcessingStats` (`include/iora/network/event_batch_processor.hpp`). Linux-only (epoll/eventfd/timerfd). |

---

## Revision History

| Version | Date | Changes |
|---------|------|---------|
| 1.0 | 2026-03-21 | Initial implementation (Phase 1 transport refactor). |
| 1.1 | 2026-03-23 | Engine consolidation: `TcpEngine` and `UdpEngine` implement `EngineBase` directly. Class and file renames. `sync_async_transport.hpp` deleted. |
| 1.2 | 2026-03-23 | Engine improvements: address introspection with `shared_mutex`, callback-under-lock fix (copy-then-invoke at all sites), legacy type removal (engines use `TransportConfig`/`EngineBase::Callbacks` directly), `EventBatchProcessor` wired into engine loops. |
| 1.3 | 2026-06-12 | **S-3 shared-ownership model**: `Transport` is shared-ownership-only -- private `PrivateTag` ctors, `tcp()`/`udp()` return `std::shared_ptr<Transport>`, `enable_shared_from_this` base, move+copy deleted. Closes the C-1 concurrent-teardown use-after-free structurally. |
| 1.4 | 2026-06-14 | `TcpEngine _eventFd` teardown-race fix: enqueue eventfd wakeup-`write` serialized with the `shutdownDrain` eventfd `close` under `_cmdMutex`; command-queue teardown flag added. |
| 1.5 | 2026-06-14 | `UdpEngine _eventFd` teardown-race fix (sibling of 1.4), plus the UDP `connectViaListener()` closed-queue reject. |
| 1.6 | 2026-09-11 | **Migrated to `docs/network/` and re-verified against the current source.** Restructured toward the 12-section guide template (added a dedicated Call Flow / Sequence Reference section). Corrected stale claims: removed the deleted `autoHealthMonitoring` config field; removed `setDscp()` from the public facade (it is engine-internal -- DSCP is set at construction via `config.dscpValue`); moved `maxSessions` and `listenBacklog` to their real config sections with correct defaults; added the `resolveTimeout` and `syncBufferGcThreshold` config fields, the `BufferOverflow`/`ShuttingDown` `TransportError` values, the per-connection TLS-identity overloads and the `kHttpsHostFlags` constant, and the `isOnIoThread()` accessor. |
| 1.7 | 2026-09-11 | **Re-synced to landed source.** (1) Collapsed the duplicate System-Architecture and Component-Deep-Dive headers into the clean canonical 12-section order. (2) `sendSync` now **blocks** until send completion (was fire-and-forget), is gated by the concurrent-sync-op cap, and can return the new `TransportError::TooManyPendingSyncOps`; the teardown gate now counts `activeSends` as a fourth counter. (3) Documented the `kUseConfigSyncTimeout`/`kFallbackSyncTimeout` sync-timeout sentinels and `resolveSyncTimeout()`. (4) `ReadMode::Disabled` now suppresses reads at the fd level (`engine->setReadEnabled`, EPOLLIN removed) on TCP; UDP remains drop-at-callback. (5) Send validation (CF-H1): engines reject a `send` to a session not present-and-open (`sessionSendable`); connect-then-send must await `onConnect`. (6) UDP `connectSync` now parks like TCP (short-circuit removed). (7) Documented `dscpValue` at-creation application via the shared `applyDscpToFd` helper (IPV6_TCLASS primary + best-effort IP_TOS on dual-stack). |
| 1.8 | 2026-09-14 | **`EPOLLRDHUP` peer-half-close detection + connect-error scoping.** (1) The TCP engine now arms `EPOLLRDHUP` on every session (in `updateInterest` and the accept/connect masks), so a `ReadMode::Disabled` (write-only/SSE) session detects a graceful peer FIN and fires `onClose(PeerClosed)` — previously the read-gate withheld `EPOLLIN` and left such a session's disconnect undetected. Documented the `ReadMode::Disabled` DR-1 contract (a peer close discards unread buffered inbound). (2) The `SO_ERROR` connect-completion probe is now gated on `connectPending`, so an **established** session's socket error (e.g. peer `RST`) is no longer mislabeled `Connect` (it surfaces as `PeerClosed`/`Socket`). |
| 1.9 | 2026-09-24 | DOC-4: rehomed README-unique content (legacy-name navigation note in §9: `UnifiedSharedTransport` and `SyncAsyncTransport` were consolidated into `Transport`; `SharedTransport`/`SharedUdpTransport` became the internal `TcpEngine`/`UdpEngine`). Restored chronological order of the 1.7/1.8 rows. |
| 1.10 | 2026-09-24 | DOC-4 doc-review fixes: the §9 legacy-names row now cites `coding_trackers:` tracker -21 for the stale `SyncAsyncTransport` comments (`detail/tcp_engine.hpp:470` plus a test comment). §4's "exactly one TU" pitfall is marked disputed: all `transport_impl.hpp` definitions are `inline` and a two-TU link succeeds. Verification is tracked in -21. |
| 1.11 | 2026-09-25 | **TCP/TLS connect-then-send + deterministic setup-close codes** (tracker 2026-09-24-1). (1) A sid returned by the TCP engine's `connect()` is immediately sendable: `sessionSendable` also admits the connecting-sid registry; bytes are buffered FIFO until TCP-established (TLS: until handshake Open) and setup failures surface only via `onClose`. UDP is unchanged (await `onConnect` / use `connectSync`). (2) Setup-close invariant: a peer/network/error/timer-driven close during the TCP phase reports `Connect`, during the TLS handshake `TLSHandshake`; the connect timeout closes `Connect` + `sysErrno` `ETIMEDOUT` (message `"Connect timeout"`, was `Timeout`), the handshake timeout `TLSHandshake` + `ETIMEDOUT`; `sysErrno` is the handshake transport-abort discriminator. (3) TLS setup budget = `connectTimeout` + `handshakeTimeout` (the handshake timer is armed at TCP-established). (4) TCP/TLS write-queue overflow always closes the session (`WriteBackpressure`, never a silent drop); `closeOnBackpressure` applies to UDP only (drops the oldest datagram when `false`); a setup-phase overflow closes `WriteBackpressure` at setup completion before any byte is sent. (5) The write-stall timer is armed only once the session is writable and measures from the last write progress. (6) Review round 1: `connect()`/`addListener()` issued before `start()` are processed by `start()` alone; a setup-overflow close carries `sysErrno` `ENOBUFS`; local resource exhaustion closes `ResourceLimit`; the setup relabel and the `sysErrno` discriminator are client-role only (server-role `TLSHandshake` reports `0`); `GCClosed` is never relabelled; the GC applies the connect/handshake/write-stall deadline to a phase whose timer is not armed (TimerService at capacity, or a lost timer close); the TLS handshake no longer arms `EPOLLOUT` for queued bytes (busy-loop fix); `connectSyncCancellable` keeps polling through engine connect-phase timeouts; `isConnectPhaseTimeout` moved to `transport_types.hpp`; `maxWriteQueue` must be `>= 1`. |
| 1.12 | 2026-09-25 | **UDP connect-then-send parity + structured `NotConnected` + race-free `observe()`** (tracker 2026-09-24-2, Slice A-ext). (1) A sid returned by the UDP engine's `connect()`/`connectViaListener()` is immediately sendable (the `sessionSendable`/`isSessionLive` check now admits a single unified connecting-sid registry for both entry points); datagrams sent during a named-host resolve window are buffered in the pending-connect entry and replayed in order at session insert, with an overflow drop-**oldest** that always keeps **>=1** (unconditional `pop_front`, no `closeOnBackpressure` — a pre-establishment datagram is recovered by SIP retransmission + peer server-transaction absorption). Every UDP pre-insert terminal (resolve/connect/AF/cap/close/shutdown) is routed through one `preInsertTerminal` helper that clears the registry *happens-before* its `onClose`. (2) New `TransportError::NotConnected` (appended after `Unknown`, preserving every prior ordinal); a synchronous `sendAsync` to an unknown/closed/cap-rejected sid reports it (was `Socket`), via a single-decision send path in both engines. (3) `EngineBase::isSessionLive()` (pure virtual) backs a **race-free `observe()`**: the observe-vs-close ownership handoff delivers each observer **exactly once** (never zero, never twice), with a **sentinel-0** "already closed; not retained, not invoked" return when the engine is not running or the async owned-terminal post fails, and the owned terminal delivered **async** (never inline under a caller lock — the SSE upgrade path). (4) Drain uniformity: the session drain now reports `ShuttingDown` (was `Unknown "shutdown"`) on both engines; the UDP shutdown drain invokes residual `RunOnIo`/connect-terminal closures behind a `_qClosed`/`_eventFd` backstop guard so a throwing callback cannot strand a queue waiter. |
| 1.13 | 2026-09-26 | **Engine allocate-then-connect split — `allocateSid()` + `connectWith()` (register-before-connect)** (tracker 2026-09-25-18). New additive engine/Transport primitives: `allocateSid()` mints a `SessionId` WITHOUT publishing anything engine-discoverable (no connecting-registry insert, no command enqueued) so the sid is not yet `sessionSendable` — a `send()` before `connectWith()` is rejected, never dropped; `connectWith(sid, host, port, tls, opts)` then inserts the connecting-registry entry and enqueues the connect command LAST. This lets a caller register state against the sid BEFORE the connect can fail: the register write is carried to the I/O thread by the command-queue mutex's release/acquire edge (the `_cmdMutex`/`_qmx` happens-before; the `eventFd` write is a wakeup only), so a connect failure is delivered to an already-registered sid (the enabler for iora_sip per-session connect-error scoping). On enqueue-fail/closed-queue/throw, `connectWith()` rolls the reservation back and returns err with **no** `onClose` — err XOR onClose for a registered sid; single-shot per sid (a second `connectWith()` for an in-use sid is rejected). The sid-agnostic `connect()` (both engines) and UDP `connectViaListener()` are unchanged (`connect()` is re-expressed through the same shared enqueue helper with the single-shot check disabled). Added on `ITransport`/`EngineBase` as NON-pure virtuals (unsupported default) so existing implementors are unaffected; `send()`/`sendAsync()` signatures unchanged. `connectViaListener()` is intentionally NOT split (connectionless / ICMP path). |
| 1.14 | 2026-10-03 | **UDP `_peerIndex` keyed by `(ListenerId, peer)` — cross-listener demux fix** (tracker 2026-10-02-3). The UDP inbound peer index was keyed by peer source address alone, so one peer source reaching two of the engine's listeners collapsed to a single session and replies egressed the wrong source port (breaking symmetric response routing). It is now keyed by `(listener, peer)`; the index value is the list of twin `SessionId`s for one `(listener, peer)` in insertion order, with the oldest surviving twin as the inbound-dispatch target (closing the target promotes the next with no spurious `onAccept`; closing the last twin drops the key). The `connectViaListener` origination path is indexed per-listener (the old global "peer exists" short-circuit is gone). Added §3.14. Exception-safety: the index slot is reserved before the session is published and the counter bumped, so a mid-create `bad_alloc` cannot wrap `sessionsCurrent`; a throw in the read loop is caught so it cannot silently kill the I/O thread. **Known limitation:** the RFC 3581 §4 *source-IP* half on a wildcard bind is unchanged and tracked separately (`iora/2026-10-03-1`). |
| 1.15 | 2026-10-04 | **UDP wildcard reply source-IP selection — RFC 3581 §4 address-half** (tracker 2026-10-03-1). On a wildcard bind (`0.0.0.0` / `::`) the engine now reads each datagram's local destination via `recvmsg` + `IP_PKTINFO`/`IPV6_RECVPKTINFO` and selects it as the reply **source** via `sendmsg` at both ServerPeer send sites, so a reply egresses from the address the request arrived on (not a kernel-chosen source) — fixing symmetric-NAT/pinhole drops on multi-homed / multi-address hosts. The peer-index key gains the local segment on wildcard binds (`lid\|local\|host:port`; specific binds unchanged); a multicast/broadcast destination is answered unpinned; a pinned source that is no longer local closes the session. Dual-stack `::` captures v4 arrivals via `IP_PKTINFO` and replies v4-mapped (kernel `c8e6ad0829a7` mainline 3.15 + modular-IPv6 fix `5337b5b75cd9` mainline 3.18 / 3.17-stable). `connectViaListener` on a wildcard bind keys under a `<via>` sentinel and *adopts* the real local on the first inbound that misses the exact key (an unadopted via keeps the kernel source). Rewrote §3.14 (wildcard source-IP selection + adopt) and replaced the old known-limitation block with the implemented contract + the remaining limitations (reopen-after-idle-reap, SIP-layer multi-local selection `iora_sip/2026-10-04-1`, originated-source pinning `iora/2026-10-04-1`, `getLocalAddress` `iora/2026-10-04-2`, IPv6 link-local/anycast). |
| 1.17 | 2026-10-04 | **`connectViaListener` optional preferred-source — pin originated requests + the idle-reap response reopen** (tracker 2026-10-04-1). A new 4-arg `connectViaListener(lid, host, port, preferredSourceIp)` (3-arg kept as a no-hint forwarder; `ITransport` default forwards an empty hint and rejects a non-empty one as `Config`; `TcpEngine` returns `Config`) pins the egress **source** on a wildcard bind to a caller-chosen local: the hint is parsed + hint-validated on the caller thread (non-literal / non-unicast / IPv6 link-local → synchronous `Config`, no sid minted), carried by value in the Via command, normalised to the listener family (bare-v4 ⇄ v4-mapped), and seeded **pre-publish** into `Session::localSrc` (no new lock; a seeded via is keyed EXACTLY under `lid\|local\|peer` and is **never** adopted, so it is final from publication). An empty / wildcard hint keeps adopt-on-first-inbound. On a specific bind, a hint equal to the bound address is a no-op and any other is rejected (binary compare, not textual). On a dual-stack `::` listener a v4 source to a **v4-mapped** destination works; a **bare-IPv4** destination on `::` stays `Config` (owned by `iora/2026-10-03-2`). This flips the §3.14 reopen-after-reap limitation — the consumer passes the request's captured local (from `getLocalAddress`, `iora/2026-10-04-2`) when reopening. Dual-stack v4-mapped `sendmsg` needs the same kernel as 1.15 (`c8e6ad0829a7`, mainline 3.15). Updated §3.14 (originated/reopen source pin) + limitations (1)/(5). |
| 1.16 | 2026-10-04 | **`getLocalAddress` returns the captured per-session local; both UDP local getters present UNMAPPED** (tracker 2026-10-04-2). On a wildcard bind `getLocalAddress(sid)` now reports the captured `Session::localSrc` (not the wildcard `getsockname`); `getListenerAddress` stays listener-scoped `getsockname` (its unmap only matters on a `::ffff:` bind). Both present a v4-mapped IPv6 address as bare IPv4 (via the new shared `iora::network::unmappedAddressFromSockaddr`, `IN6_IS_ADDR_V4MAPPED`), native IPv6 bare without brackets; the peer-index key keeps the v4-mapped spelling. The adopt-time `localSrc` write is published under `_sessionRwMutex` unique_lock (before `dst.swap`) so the new cross-thread getter read is race-free (TSan-verified). Scope = UDP LOCAL getters only; `getRemoteAddress`/`onAccept`/`onConnect` and the `TcpEngine` getters still return `::ffff:` until `iora/2026-10-04-3`. §3.14 limitation (4) updated to the implemented contract (DP3 inward re-map, DP4 read-at-receipt, DP5 wildcard-means-no-pin, DP7 asymmetry). |
| 1.18 | 2026-10-16 | **Server mTLS requires a client certificate; mTLS session resumption works** (tracker 2026-09-12-8). On `serverTls`, `verifyPeer` now requires AND verifies a client certificate (`SSL_VERIFY_FAIL_IF_NO_PEER_CERT` added); with `verifyPeer` on, the server context also sets a session id context, so TLS 1.2 session-ID, TLS 1.2 ticket and TLS 1.3 ticket resumption work with client-certificate verification on. §7.4 documents the meaning of `verifyPeer` per role and the TLS 1.3 client-side view of a server-side rejection. |
| 1.19 | 2026-10-23 | **UDP dual-stack origination to a bare-IPv4 destination** (tracker 2026-10-03-2). `connectViaListener` on a listener bound to `::` or a v4-mapped address (`::ffff:a.b.c.d`, `::ffff:0.0.0.0`) now accepts a bare-IPv4 destination (literal or A-only name): `viaFromAddrs` maps it to `::ffff:a.b.c.d` and sends, stores and keys that form, so it meets the inbound key for the same peer. Selection is by **listener address class**: same-family candidates first (unchanged order), a mapped A only as a fallback; a destination the listener cannot reach fails early with `Config` — native-v6 specific bind × IPv4 (bare or mapped), v4-mapped bind × native IPv6 (also a native-IPv6 preferred-source seed on a v4-mapped bind). Reject texts updated. `onConnect`/`getRemoteAddress` still present the mapped form (`iora/2026-10-04-3`). Updated §3.14 limitation (1) and §10. |
| 1.20 | 2026-10-23 | **v4-mapped presentation is uniform across engines** (tracker 2026-10-04-3). `getRemoteAddress`, the `onAccept`/`onConnect` address (UDP and TCP/TLS) and the `TcpEngine` `getLocalAddress`/`getListenerAddress` now present a v4-mapped address as bare IPv4 via `unmappedAddressFromSockaddr`, like the UDP local getters since 1.16. The engines' private `addressFromSockaddr` forwarders are removed. Internal keys and send paths keep the v4-mapped form. Removed the DP7 asymmetry note (§3.14 limitation (4), §API). |
| 1.21 | 2026-12-20 | **Server-side client-certificate name check** (tracker 2026-12-20-1). New `TlsConfig` fields `verifyPeerNames` and `verifyPeerNameFlags` (server role only). When `serverTls.verifyPeerNames` is set, an accepted TLS connection succeeds only if the client certificate matches one of the names; otherwise the handshake fails and the close message ends with `(client certificate: <reason>)`. Invalid lists fail `start()` with a `Config` error. §7.4 documents the rule. |
| 1.22 | 2026-12-23 | **`maxSessions` also refuses outgoing TCP/TLS connects** (tracker 2026-09-16-2). Until now the TCP engine applied the limit only to accepted connections, although outgoing ones counted too. At the limit `connect()` now ends with one `onClose(ResourceLimit, "session cap reached")`, as on UDP, and one `onError`; no socket is created. Accepted and outgoing sessions share one count. Nothing changes with the default `0`. A program that sets `maxSessions` on a TCP/TLS transport and also connects out must size it for both. The code table in §3.5 now lists `ResourceLimit` and `NotConnected`. Corrected: §4.2 and the send-validation row of §9 said that only TCP accepts a send before `onConnect`. |
| 1.23 | 2026-12-26 | **A running transport takes a renewed TLS certificate** (tracker 2026-12-26-18). New `Transport::reloadTlsCertificates()` with `TlsReloadInfo`/`TlsReloadResult` (§2.5, §6.3, §7.4, §8.2, §8.3): new connections use the new certificate, open connections go on, a bad file changes nothing. **ALPN repaired:** the server now answers with exactly one name, chosen by its own order, and ends the handshake when no name is common (§7.4). Corrected: `verifyPeerNames` are set again on each new server context, not only in `start()`. |
| 1.24 | 2026-12-27 | **A silently dropped SIP connection is found in seconds** (tracker 2026-12-26-17). New field `tcpUserTimeout` (`TCP_USER_TIMEOUT`, off by default; §7.2). `forSipTcp()` sets it to 20 s, with `tcpKeepalive.idle` 10 (was 120) and `tcpKeepalive.interval` 4 (was 10) (§7.6). `tcpKeepalive.count` has no effect while the new field is set. |
| 1.25 | 2026-12-27 | **A connection can skip the name check** (tracker coding_trackers `tasks/iora_sip/2026-12-27-2`). New field `TlsClientOptions::checkName`, default `true` (§3.11). |
| 1.26 | 2026-12-27 | **One busy connection or socket no longer holds the I/O thread** (trackers 2026-12-27-1 and 2026-11-12-1). The TCP engine reads about 64 KB from one connection, the UDP engine 16 datagrams from one socket, and then serves the others (§7.2 `useEdgeTriggered`, §10). Before, a peer that sent faster than `onData` handled blocked other sessions, timers, sends and `stop()`. A UDP client session now reads on after an empty datagram. |
| 1.27 | 2026-12-27 | **The I/O thread sleeps while OpenSSL waits in a later handshake** (tracker 2026-12-27-2). After the first TLS handshake a connection can go back into one: a key update (TLS 1.3) or a renegotiation (TLS 1.2). The engine now asks epoll only for the direction that OpenSSL needs (`SSL_want()`). Before, one peer that held such a handshake back could keep a CPU core busy, and a TLS 1.2 renegotiation could stop the connection or close it with a loss of data. No interface or setting changes. New rows in §10. |

---

## 1. Executive Summary

### Problem

Before the transport refactor, iora carried multiple overlapping transport abstractions: four separate config types, three stats types, and a `sync_async_transport.hpp` wrapper layered over raw engine classes. Consumers had to know which of several near-identical types a given API expected, and the sync/async split lived in a distinct wrapper class rather than in one coherent object. Higher layers (SIP, HTTP) had no single interface to mock, so tests reached for real sockets.

### Solution

`include/iora/network/transport.hpp` provides one interface and one concrete class:

- **`iora::network::ITransport`** -- a pure-virtual interface that is the entire public API contract; higher layers accept `ITransport&` so they can be tested against a `TestTransport` double.
- **`iora::network::Transport`** -- the concrete, `final`, shared-ownership-only implementation. It owns exactly one protocol engine (`detail::TcpEngine` for TCP/TLS, or `detail::UdpEngine` for UDP) behind `std::unique_ptr<detail::EngineBase>`; both engines derive from `EngineBase` directly, with no wrapper class between them and `Transport`.
- **`iora::network::TransportConfig`** -- one config struct covering timeouts, I/O tuning, socket options, TLS, batching, rate limiting, and sync-operation settings, with five factory presets (`forSipTcp`, `forSipUdp`, `forHighThroughput`, `forLowLatency`, `minimal`).
- **`iora::network::TransportStats`** -- one 16-field stats snapshot plus an optional `BatchProcessingStats`.
- **`Result<T, TransportErrorInfo>`** -- every fallible operation returns a `Result`, enabling composable, monadic error handling.

### Technical Impact

- **One type per concern.** One interface, one config, one stats, one error descriptor -- no adapter/wrapper indirection on the data path.
- **Zero-copy read path.** `DataCallback` receives an `iora::core::BufferView` over the engine's read buffer plus a `steady_clock` receive timestamp (captured at the read on TCP / the UDP client path; at `onData` dispatch on the UDP listener path — §3.4), so downstream parsers work without a copy.
- **Structurally safe teardown.** Shared ownership guarantees any thread invoking a method co-owns the `Transport` for the call's duration, so `~Transport` can never race a concurrent call on the I/O thread (closes finding C-1).
- **Split-header isolation.** `transport.hpp` never leaks epoll/OpenSSL headers into consumers; the heavy definitions live in `transport_impl.hpp`, included in exactly one translation unit.

---

## 2. System Architecture

### 2.1 Component relationships

```
transport.hpp (public -- lightweight; forward-declares detail::EngineBase, no engine headers)
|
|-- #include "transport_types.hpp"
|     |-- TransportConfig            (timeouts, I/O, socket, sync, TLS, batching, rate limiting; 5 presets)
|     |-- TransportStats             (16 counter/gauge fields + optional BatchProcessingStats)
|     |-- TransportErrorInfo         (code + message + sysErrno + tlsError -- pure error descriptor)
|     |-- TlsClientOptions           (per-connection SNI + cert-identity verification; data-only)
|     |-- TransportAddress, TransportEvent, CancellationToken, ReadMode
|     |-- Protocol / TlsMode / TransportError / ErrorSeverity enums
|     |-- Result<T,E> aliases        (StartResult, ListenResult, ConnectResult, SendResult, ReceiveResult, TlsReloadResult)
|     |-- Callback typedefs          (Accept/Connect/Data/Close/Error/SendComplete/SessionCleanup)
|     |-- SessionId / ListenerId / ObserverId aliases  (all std::uint64_t)
|     |-- kUseConfigSyncTimeout / kFallbackSyncTimeout   (sync-op timeout sentinels)
|     `-- kHttpsHostFlags / kSipHostFlags ...            (host-verification bitmask constants)
|
|-- ITransport (pure-virtual interface -- the entire public API contract)
|     |-- Lifecycle:      start, stop, isRunning, lastError
|     |-- Connection:     addListener, connect (2 overloads), connectViaListener, allocateSid, connectWith, close
|     |-- Async data:     send(BufferView), sendAsync(BufferView, cb)   [+ raw-ptr default overloads]
|     |-- Sync ops:       connectSync (2 overloads), sendSync, receiveSync  [+ *Cancellable defaults]
|     |-- Read modes:     setReadMode, getReadMode
|     |-- Callbacks:      onAccept, onConnect, onData, onClose, onError
|     |-- Observers:      observe, unobserve
|     |-- Introspection:  getListenerAddress, getLocalAddress, getRemoteAddress
|     |-- User data:      setSessionData, getSessionData
|     `-- Stats:          getStats, getProtocol
|
`-- Transport final : public ITransport, public std::enable_shared_from_this<Transport>
      |-- struct PrivateTag                       (passkey: ctors callable only by the factories)
      |-- static tcp(config) / udp(config)        -> std::shared_ptr<Transport>   (only public ctor surface)
      |-- static withEngine(engine, config)       -> std::shared_ptr<Transport>   (private DI/test seam)
      |-- isOnIoThread()                          (Transport-specific; NOT on ITransport)
      |-- reloadTlsCertificates()                 (Transport-specific; NOT on ITransport)
      `-- struct Impl (pimpl -- all internal state; see 3.13)

transport_impl.hpp (include in exactly ONE .cpp file)
|-- #include "transport.hpp" + detail/tcp_engine.hpp + detail/udp_engine.hpp
|-- Transport::Impl definition + setupEngineCallbacks()   (wires engine events -> Transport dispatch)
|-- Transport ctor/dtor/factory definitions (tcp/udp/withEngine)
|-- all Transport method definitions
`-- ITransport default implementations for the *Cancellable methods

detail/engine_base.hpp (internal -- not public API)
|-- detail::EngineBase (abstract): Callbacks struct, lifecycle, connection, data, stats,
|     address introspection, setDscp, setReadEnabled, getIoThreadId/isOnIoThread,
|     scheduleSelfDestruct/detachForTermination
|-- detail::TcpEngine : EngineBase     (TCP/TLS engine)
`-- detail::UdpEngine : EngineBase     (UDP engine)

detail/fd_closer.hpp (internal -- not public API)
`-- detail::FdCloser: move-only RAII fd closer shared by both engines; teardown
      collects fds and ::close()s them only after the session/listener is removed
      from its map under the write lock, so a getter never syscalls on a reused fd
```

### 2.2 Split-header pattern

The transport avoids leaking engine implementation headers (epoll, OpenSSL) into consumer code:

- **`transport.hpp`** -- `ITransport` + `Transport` declarations. Forward-declares `detail::EngineBase`. Safe to include broadly.
- **`transport_types.hpp`** -- all types, enums, config, stats, callbacks. OpenSSL-include-free (so non-TLS TUs can include it); included by `transport.hpp`.
- **`transport_impl.hpp`** -- all `Transport` method definitions; includes the engine headers. Must be included in exactly **one** translation unit per binary.

```cpp
// In your_app.cpp (exactly one TU):
#include <iora/network/transport_impl.hpp>

// In every other file:
#include <iora/network/transport.hpp>
```

### 2.3 Data flow

```mermaid
sequenceDiagram
  participant U as User thread
  participant E as Engine (epoll I/O thread)
  participant CB as Transport dispatch (setupEngineCallbacks)
  participant App as User callback

  U->>E: transport->send(sid, data)
  Note over E: sessionSendable(sid) check (CF-H1: open session, or a TCP sid still connecting);<br/>enqueue on write queue; write eventfd to wake epoll
  E->>E: epoll_wait returns (writable): write to socket
  E->>E: epoll_wait returns (readable): recv();<br/>capture receiveTime = steady_clock::now()
  E->>CB: engine onData(sid, BufferView, receiveTime)
  Note over CB: check ReadMode under syncMutex
  alt ReadMode::Async
    CB->>CB: copy onDataCb under callbackMutex; release
    CB->>App: onDataCb(sid, data, receiveTime)  [no locks held]
  else ReadMode::Sync
    CB->>CB: append to SyncReceiveBuffer; notify parked receiveSync
  else ReadMode::Disabled
    CB->>CB: drop the data (TCP has already removed EPOLLIN via setReadEnabled)
  end
```

### 2.4 Threading model

| Thread | Responsibility |
|---|---|
| Caller / application thread | Calls the public API (`start`, `addListener`, `connect`, `send`, the sync ops, callback setters, `observe`, introspection). Sends enqueue a command to the I/O thread via eventfd; the rest acquire a Transport-level lock briefly. `reloadTlsCertificates` reads files on this thread (§7.4). |
| Engine I/O thread (one per engine) | Runs the epoll loop, performs socket I/O, and fires the engine `Callbacks` into `Transport`'s dispatch handlers. Every user callback runs on this thread. |
| First caller of a sync op | Blocks on a `std::condition_variable` under `syncMutex` until the I/O thread signals completion (or timeout). `connectSync`, `receiveSync`, and now `sendSync` all park this way. |

### 2.5 `Result<T,E>` integration

All fallible `Transport` operations return `Result<T, TransportErrorInfo>` via these aliases:

| Alias | Expands to | Used by |
|-------|-----------|---------|
| `StartResult` | `Result<void, TransportErrorInfo>` | `start()` |
| `ListenResult` | `Result<ListenerId, TransportErrorInfo>` | `addListener()` |
| `ConnectResult` | `Result<SessionId, TransportErrorInfo>` | `connect()`, `connectSync()`, `connectViaListener()`, `connectSyncCancellable()`, `connectWith()` |
| `SendResult` | `Result<std::size_t, TransportErrorInfo>` | `sendSync()`, `SendCompleteCallback` |
| `ReceiveResult` | `Result<std::size_t, TransportErrorInfo>` | `receiveSync()`, `receiveSyncCancellable()` |
| `TlsReloadResult` | `Result<TlsReloadInfo, TransportErrorInfo>` | `reloadTlsCertificates()` |

```cpp
transport->addListener("0.0.0.0", 5060)
  .map([](iora::network::ListenerId lid) { /* listening */ return lid; })
  .mapError([](const iora::network::TransportErrorInfo &err) { /* log err.message */ return err; });
```

### 2.6 Facade summary

`Transport` is a thin, thread-safe facade over one protocol engine:

- **Ownership:** `std::shared_ptr<Transport>` outer, `std::unique_ptr<Impl>` pimpl, `std::unique_ptr<detail::EngineBase>` engine. One protocol per instance; compose two `Transport` objects for multi-protocol (e.g. SIP over UDP + TCP).
- **Concurrency domains:** four independent Transport-level mutexes (`callbackMutex`, `syncMutex`, `observerMutex`, `userDataMutex`) plus the engine's internal locks, held only by the I/O thread. The two domains never nest in a way that forms a cycle (§6).
- **The one invariant that governs everything:** no user-facing lock is held while a user callback runs (copy-then-invoke / copy-then-iterate).

---

## 3. Component Deep Dive

### 3.1 `ITransport` -- the interface

`ITransport` is a single abstract class -- the entire public API contract. `Transport` (production) and `TestTransport` (test double, defined separately) both implement it; higher layers accept `ITransport&` for testability.

Core methods are pure virtual. A handful of convenience methods have **default implementations** in `transport_impl.hpp` that delegate to the pure-virtual core, so a test double need not reimplement them:

| Group | Pure virtual | Default implementations |
|-------|-------------|------------------------|
| Lifecycle | `start`, `stop`, `isRunning`, `lastError` | -- |
| Connection | `addListener`, `connect` (both overloads), `connectViaListener`, `close` | -- |
| Async data | `send(BufferView)`, `sendAsync(BufferView, cb)` | `send(void*, size)`, `sendAsync(void*, size, cb)` |
| Sync connect | `connectSync` (both overloads) | `connectSyncCancellable` |
| Sync data | `sendSync`, `receiveSync` | `sendSyncCancellable`, `receiveSyncCancellable` |
| Read modes | `setReadMode`, `getReadMode` | -- |
| Callbacks | `onAccept`, `onConnect`, `onData`, `onClose`, `onError` | -- |
| Observers | `observe`, `unobserve` | -- |
| Introspection | `getListenerAddress`, `getLocalAddress`, `getRemoteAddress`, `setSessionData`, `getSessionData` | -- |
| Stats | `getStats`, `getProtocol` | -- |

The raw-pointer send defaults wrap the pointer+length in a `BufferView` and delegate; the `*Cancellable` defaults check the token, then run a short sub-timeout loop around the core sync op so `CancellationToken::cancel()` is observed between iterations (see §5.4).

### 3.2 `Transport` -- the concrete class

`Transport` is `final` and **shared-ownership-only**: it is neither copyable nor movable, derives from `std::enable_shared_from_this<Transport>`, and exists **only** inside a `std::shared_ptr<Transport>`.

**Construction.** The only public construction surface is the two protocol factories, which return a `std::shared_ptr<Transport>` and never start or bind:

```cpp
static std::shared_ptr<Transport> tcp(TransportConfig config = {});
static std::shared_ptr<Transport> udp(TransportConfig config = {});
```

The constructors are tag-gated (a private `PrivateTag` passkey) so `std::make_shared` works -- a single allocation, `enable_shared_from_this`-compatible -- without exposing a public constructor. The chosen factory sets `config.protocol`, builds the matching engine, and calls `setupEngineCallbacks()`:

```cpp
if (_impl->config.protocol == Protocol::TCP)
{
  _impl->engine = std::make_unique<TcpEngine>(_impl->config);
}
else
{
  _impl->engine = std::make_unique<UdpEngine>(_impl->config);
}
_impl->setupEngineCallbacks();
```

A private `static std::shared_ptr<Transport> withEngine(std::unique_ptr<detail::EngineBase>, TransportConfig)` factory is the dependency-injection seam; engine-level fault-injection tests reach it through the `test::TransportEngineInjector` friend (whose definition lives only in a test-only header).

**Usage.** Because the handle is a `shared_ptr`, call through `->`:

```cpp
auto transport = iora::network::Transport::tcp();   // std::shared_ptr<Transport>
transport->start();
transport->connect("example.com", 443, iora::network::TlsMode::Client);
```

**Lifecycle invariant.** After construction, `isRunning()` returns `false`; the caller must call `start()` explicitly. The destructor runs the teardown handshake on a non-I/O thread, or the deferred-self-destruct on the I/O thread (a sole owner dropping its last reference from inside its own callback). The buffer-lifecycle mechanics of that handshake are owned by the sync-lifecycle deep dive.

> **Deep dive: [transport_sync_lifecycle.md](transport_sync_lifecycle.md)** -- the blocking sync facade's buffer lifecycle and teardown safety: `SyncReceiveBuffer` + the GC gate, `receiveSync`/`connectSync`/`sendSync` parking, and the four-counter (`activeReceives` / `activeConnects` / `activeFlushes` / `activeSends`) teardown handshake that the destructor and `performTeardown()` run before `_impl` is freed.

**Move/copy semantics: all deleted.** The move ctor, move assignment, copy ctor, and copy assignment are `= delete`. Ownership is shared by copying the `shared_ptr`, never by moving or copying the `Transport`. Deleting move-assignment also removes the former `operator=` teardown path -- the most hazardous teardown code.

#### 3.2.1 Why shared-ownership-only (S-3)

The old move-only value model permitted a use-after-free (finding **C-1**): a `Transport` destroyed from inside one of its own I/O-thread callbacks **while another thread concurrently calls `stop()`**. Making `std::shared_ptr<Transport>` the only ownership model closes this **structurally**: any thread invoking a method holds an owning `shared_ptr` for the call's duration, so an I/O-thread callback can never drop the **last** reference mid-call -- therefore `~Transport` never runs on the I/O thread concurrently with another thread's call. The lone remaining I/O-thread `~Transport` path is a *sole* owner dropping its last reference inside its own callback (single-threaded), handled by the deferred-self-destruct in the sync-lifecycle deep dive.

**Reference-cycle invariant (binds all consumers).** Because a `Transport` is shared and owns its engine which owns the callbacks, a callback (engine or user) must **never** capture an owning `std::shared_ptr<Transport>` of its own `Transport`, nor an owning `shared_ptr` of an object that owns that `Transport` -- either forms a cycle that never collects. Capture the raw `this`/`Impl*` (as the in-library dispatch does), or a `std::weak_ptr` promoted per-use where a callback must keep an owner alive across an async boundary (as `DnsTransport` does).

#### 3.2.2 `isOnIoThread()` -- a Transport-specific accessor

```cpp
bool isOnIoThread() const noexcept;
```

Returns `true` iff the calling thread is this transport's engine I/O thread. It reads an atomic stamped at loop entry and cleared at loop exit, so it is **race-free** and safe to call from any thread concurrently with `start()`/`stop()`; it returns `false` when there is no running I/O thread (pre-start, post-stop, post-detach). Higher layers (e.g. iora_sip) use it to refuse a lifecycle mutation that would otherwise execute on the I/O thread -- such as destroying a transport from within its own callback. This method is **not** part of `ITransport`; it is a `Transport`-only accessor.

### 3.3 `TransportConfig`

One config struct covering all protocol and feature settings; protocol-specific fields are simply ignored when not applicable. See §7 for the full field table with exact defaults. The logical sections are: Protocol, Timeouts, I/O, Socket, Sync operations, TLS, Batching, and Rate limiting, plus five factory presets.

### 3.4 `TransportStats`

A snapshot of engine statistics; all counters start at `0`. Sixteen fields (four connection counters, two TLS counters, two data counters, two engine counters, three GC counters, one backpressure counter, and two session gauges), plus `std::optional<BatchProcessingStats> batchingStats` -- populated when batching is enabled, `std::nullopt` otherwise. See §7.4 for the field-by-field table.

### 3.5 `TransportErrorInfo` and `TransportError`

`TransportErrorInfo` is a pure error descriptor -- it carries no success/failure state; success or failure is expressed structurally by which variant of `Result<T, TransportErrorInfo>` it sits in.

```cpp
struct TransportErrorInfo
{
  TransportError code{TransportError::Unknown};
  std::string message;
  int sysErrno{0};
  int tlsError{0};
};
```

`TransportError` enumerates error categories:

| Value | Meaning |
|-------|---------|
| `None` | No error |
| `Socket` | Socket creation/operation failure |
| `Resolve` | Host resolution failure |
| `Bind` | Bind failure (address in use, permission denied) |
| `Listen` | Listen failure |
| `Accept` | Accept failure |
| `Connect` | The TCP connect phase failed (refused, unreachable, reset, or any peer/network/timer-driven close before TCP-established; `sysErrno` is always non-zero); a connect timeout carries `sysErrno` `ETIMEDOUT` and the message `"Connect timeout"`. An immediate refusal reads `"Connection refused to host:port - ..."`, an immediate `ENETUNREACH`/`EHOSTUNREACH` `"Connection failed to host:port - ..."` |
| `TLSHandshake` | TLS handshake failure, or any peer/network/timer-driven close during the handshake. Client role: `sysErrno != 0` <=> transport abort (`ETIMEDOUT` = handshake timeout; `ECONNRESET`/`EPIPE`/other socket errno; `ECONNABORTED` = EOF without an alert), `sysErrno == 0` <=> TLS-protocol failure (alert incl. `close_notify`, verify or certificate failure). Server role (accepted sessions): always `sysErrno` `0` |
| `TLSIO` | TLS read/write error |
| `PeerClosed` | Remote peer closed the connection, or the kernel gave it up because nothing was acknowledged (`sysErrno` is normally `ETIMEDOUT`, or the last network error of the connection such as `EHOSTUNREACH`; see `tcpUserTimeout`, §7.2). A read or write that meets this error first reports `Socket` or `TLSIO` with the same `sysErrno` |
| `WriteBackpressure` | Write-queue overflow. TCP/TLS always close the session; UDP closes only when `closeOnBackpressure` is true. TCP/TLS setup-phase overflow closes at setup completion with `sysErrno` `ENOBUFS` (zero bytes sent, buffered requests discarded -- failover-safe); an established overflow carries `0` |
| `Config` | Configuration error (also returned by `lastError()` when the transport is uninitialized) |
| `GCClosed` | Closed by the GC safety net (idle/age); never relabelled, even for a TCP session still in setup (only the connect/handshake deadlines, which the GC also applies to an unarmed timer, report `Connect`/`TLSHandshake`) |
| `Cancelled` | Operation cancelled via `CancellationToken`, or a rejected overlapping sync op |
| `Timeout` | Operation timed out (sync-op deadlines, e.g. `"connectSync timed out"`; engine write stall `"Write stall timeout"`, from the timer or the GC fallback) |
| `BufferOverflow` | Sync receive buffer exceeded `maxSyncReceiveBuffer` (data dropped; terminal for that session's buffer) |
| `ShuttingDown` | Transport is being torn down; the sync op was released without completing |
| `TooManyPendingSyncOps` | The concurrent parked-sync-op cap (`config.maxPendingSyncOps`) was reached; the sync op (`connectSync`/`sendSync`/`receiveSync`) was rejected rather than parked |
| `ResourceLimit` | A new outgoing session was refused by a local limit: `maxSessions` reached (both engines, `sysErrno` `0`), or, on TCP/TLS only, an fd, memory or local address limit (errno kept). An accepted connection that is refused reports `Accept` |
| `Unknown` | Unclassified error |
| `NotConnected` | A send named a session that is unknown, closed or was refused |

### 3.6 Callback model

`Transport` uses five individual setter methods; each setter **replaces** the previous callback (there is no chaining on the global callbacks -- use observers for per-session multi-dispatch).

| Setter | Callback signature | Fires when |
|--------|-------------------|------------|
| `onAccept(cb)` | `void(SessionId, const TransportAddress&)` | New connection accepted (success only) |
| `onConnect(cb)` | `void(SessionId, const TransportAddress&)` | Outbound connection established (success only; **not** fired for `connectSync`) |
| `onData(cb)` | `void(SessionId, BufferView, steady_clock::time_point)` | Data received (`ReadMode::Async` only) |
| `onClose(cb)` | `void(SessionId, const TransportErrorInfo&)` | Session closed (all reasons; **not** fired for a `connectSync` session that never escaped to the user) |
| `onError(cb)` | `void(TransportError, const std::string&)` | Transport-level error with no `SessionId` |

Key points:

- **`onAccept`/`onConnect` fire only on success.** Failed accepts are engine-internal retries; failed connects surface via `onClose` (per-session) or `onError` (transport-level).
- **`Connect` is a still-connecting error only.** The engine's `SO_ERROR` connect-completion probe is gated on the session's `connectPending` flag, so a socket error on an **established** session (e.g. a peer `RST` while a write is pending) surfaces as `onClose(PeerClosed)` / `Socket`, **not** `Connect`. A consumer that branches on the close code (e.g. retry-on-connect-failure) can rely on `Connect` meaning the initial connection never completed.
- **Setup-close invariant (TCP engine, client role).** Every peer/network/error/timer-driven close of an outbound session is relabelled centrally in `closeNow`: while the TCP phase is pending it reports `Connect`; during the TLS handshake it reports `TLSHandshake` (the TCP phase wins). The exemption is by code: `Unknown` (app `close()` `"closed by app"`, and the internal-error close of a connect-path or dispatch exception), `ShuttingDown`, `WriteBackpressure`, `ResourceLimit` and `GCClosed` are never relabelled -- so a peer/network close must never be reported as `Unknown`. Accepted (server-role) sessions are not relabelled. **Failover safety:** a `Connect` or `TLSHandshake` close means zero request bytes reached the kernel (`::send` is withheld during the TCP phase and TLS withholds application data until Open), so the request is safe to fail over.
- **`sysErrno` is explicit, `tlsError` is overloaded.** `sysErrno` is the errno captured immediately after the failing syscall, `SO_ERROR` for an event-only trigger (`EPOLLHUP`/`EPOLLERR`/`EPOLLRDHUP`), or an explicit value for timer/app closes -- never ambient errno. `tlsError` may hold an OpenSSL error code, an X509 verify result or an injected code, so classify on `code` + `sysErrno` only. A client-role handshake transport-abort consumer key is `TLSHandshake && sysErrno != 0`. Local resource exhaustion before the connect is issued (`socket()` `EMFILE`/`ENFILE`/`ENOBUFS`/`ENOMEM`, `connect()` `EADDRNOTAVAIL`) closes `ResourceLimit` with that errno, not `Connect`. A connect refused at `maxSessions` closes `ResourceLimit` with `sysErrno` 0.
- **`onData` receives a `BufferView`** -- a non-owning, zero-copy view over the engine's read buffer, which is reused after the callback returns. Copy the data if you need it beyond the callback.
- **`onData` receives `receiveTime`** -- a `steady_clock::time_point`. On TCP (and the UDP client path) it is captured at the read, before parsing. On the UDP **listener** path it is taken at the `onData` call (after `recvmsg`, the `_peerIndex` lookup and any accept/adopt), so it is a delivery timestamp, not a wire-arrival timestamp, for server-peer datagrams. Still monotonic and adequate for coarse RTP jitter; sub-millisecond wire timing is not implied.
- **`onError` carries no `SessionId`** -- it is for non-session transport-level errors (bind failure, epoll error, TLS context init). Per-session errors arrive through `onClose`.

**Copy-then-invoke (HR-6).** Every Transport dispatch handler acquires the relevant mutex only to copy the `std::function` (or observer vector), releases the lock, then invokes the copy -- so **no user callback is ever invoked while a Transport-level lock is held**:

```cpp
cbs.onAccept = [this](SessionId sid, const TransportAddress &addr)
{
  AcceptCallback cb;
  {
    std::lock_guard<std::mutex> lk(callbackMutex);
    cb = onAcceptCb;                 // copy under lock
  }
  if (cb)
  {
    cb(sid, addr);                   // invoke with NO locks held
  }
};
```

Because of this, a callback may safely re-enter the transport (`send`, `close`, `observe`, `unobserve`, `getStats`, `getSessionData`, `setSessionData`). The runtime-guarded exceptions -- `connectSync`/`sendSync`/`receiveSync`/`setReadMode`/`stop`/`addListener` -- are covered in §6.6.

### 3.7 Per-session observers

Observers solve the problem of multiple consumers sharing one session, each needing notification when it closes. The global `onClose` is a single slot; observers provide per-session multi-dispatch.

```cpp
ObserverId oid = transport->observe(sid, [](SessionId sid, const TransportErrorInfo &reason)
{
  // clean up resources tied to this session
});
transport->unobserve(oid);
```

Semantics:

- `observe()` returns a unique `ObserverId` (monotonically increasing, `std::atomic<ObserverId>` seeded at 1).
- Multiple observers may be registered per session.
- Observer callbacks fire **after** the global `onClose`, in registration order.
- All observers for a session are automatically removed when the session closes.
- `unobserve()` returns `true` if the observer existed and was removed.

**Race-free exactly-once handoff (`observe()` vs. a concurrent close).** `observe()` registers the observer, releases `observerMutex`, then asks the engine `isSessionLive(sid)` (an open session **or** a sid still connecting, read under the engine's session lock). The engine clears a session's liveness *happens-before* it dispatches that session's `onClose`, so:

- **live** -- the close handler has not yet reached the observer section; it will fire this observer later. `observe()` returns the real id.
- **not live** -- `observe()` re-takes `observerMutex` and tries to reclaim its own entry from **both** observer maps. If the entry is still present the close handler did not take it, so **this call owns the terminal** and delivers it **asynchronously** on the I/O thread (`runOnIoThread`, reason `Unknown` / `"session already closed"`) -- **never inline on the caller** (so `observe()` is safe to call while holding a caller lock the observer also takes, e.g. the SSE upgrade path under `SseServer::_mutex`). If the entry is absent, the close handler already took it and will fire it.

Either way the observer fires **exactly once** -- never zero, never twice.

**Return-value contract.** `observe()` returns the real `ObserverId` when the observer is retained by the close handler, or when this call owns the terminal and the async post **succeeded** (the callback fires async, its entry already removed, so `unobserve(id)` returns `false` = "may be in flight"). It returns the **sentinel `0`** when the session is already closed **and** the terminal cannot be posted -- the engine is not running (before `start()`, or after `stop()`) or the post fails (queue closed): the callback is **not retained and not invoked**. A caller that must react to an already-closed session (e.g. `sse_stream`) checks for `0` and cleans up itself.

**Close-flow ordering** (from the engine `onClose` dispatch handler):

1. `connectSync` check -- if `sid` is a pending sync connect, deliver the failure to the blocking caller and return; the global `onClose`, observers, and user-data cleanup are all suppressed (the session never escaped to the user).
2. Global `onClose` invoked (copy-then-invoke under `callbackMutex`).
3. Observer list copied and observer maps cleaned up under `observerMutex`; the lock is released.
4. Each observer invoked from the local copy (copy-then-iterate, HR-7).
5. Parked `receiveSync` (if any) woken via the buffer's `closed` flag; otherwise a tombstone buffer is left so a late `receiveSync` returns immediately. Stale tombstones are GC'd when the buffer map exceeds `syncBufferGcThreshold`.
6. `readModes[sid]` erased.
7. User-data cleanup callback invoked **last** (HR-11), after being extracted and removed under `userDataMutex`.

**Reentrant safety.** An observer that calls `close()` on the same session is a no-op (already closing); one that calls `unobserve()` on its own id is safe (copy-then-iterate); one that calls `close()`/`observe()` on a different session is safe (different observer list).

### 3.8 Session introspection and user data

**Address queries** delegate straight to the engine, which serves them under a `shared_lock` on its session/listener maps (the I/O thread takes a `unique_lock` only when inserting/removing entries), so introspection has near-zero contention:

```cpp
TransportAddress getListenerAddress(ListenerId lid) const;  // bound address of a listener (unmapped: bare v4 for a ::ffff: bind)
TransportAddress getLocalAddress(SessionId sid) const;      // local side, UNMAPPED (bare v4, no ::ffff:); UDP wildcard bind returns the captured per-session local -- §3.14 (iora/2026-10-04-2)
TransportAddress getRemoteAddress(SessionId sid) const;     // remote side, UNMAPPED (bare v4, no ::ffff:) -- §3.14 presentation note (iora/2026-10-04-3)
```

All three return an empty `TransportAddress{}` if the session/listener is unknown or its fd has been closed.

> **Note on DSCP.** There is **no** public per-session `setDscp()` on the facade. DSCP marking is configured once at construction via `TransportConfig::dscpValue` and applied by the engine **when the socket is created**, via the shared helper `iora::network::applyDscpToFd(fd, dscp)` (`sockaddr_utils.hpp`). The helper writes the DSCP value into the high 6 bits of the TOS / traffic-class byte: for `AF_INET6` it sets `IPV6_TCLASS` (the family-primary option) plus a best-effort `IP_TOS` so a dual-stack socket carrying an IPv4-mapped peer still marks the mapped-IPv4 egress; for `AF_INET` it sets `IP_TOS`. Both engines forward to this one helper (it was formerly a byte-identical private static in each). The engine also exposes a per-session `setDscp(SessionId, uint8_t)` internally, but that is not part of `ITransport`/`Transport`. (On WSL2, loopback does not deliver `IP_RECVTOS` ancillary data, so tests verify the mark with a local `getsockopt(fd, IP_TOS / IPV6_TCLASS)` readback rather than by observing a received packet.)

**User data** -- one `void*` slot per session with an optional cleanup callback:

```cpp
transport->setSessionData(sid, ctx, [](void *data) { delete static_cast<MyContext *>(data); });
auto *ctx = static_cast<MyContext *>(transport->getSessionData(sid));
```

- One slot per session; compose multiple libraries' data into one struct if needed.
- The cleanup callback fires when the session closes, **after** all observers (step 7 of the close flow).
- Calling `setSessionData` again **replaces** the slot without invoking the previous cleanup -- the caller must clean up the old value before replacing it.
- `getSessionData` returns `nullptr` if nothing was set or the session is unknown.

### 3.9 Sync operations (facade overview)

Synchronous operations are methods on `Transport`, not a separate wrapper layer. They block the calling thread on a `std::condition_variable` under `syncMutex`, and they **throw `std::logic_error` if called from the I/O thread** (they would deadlock waiting for the thread that signals them). Their internal buffer lifecycle and the teardown handshake that keeps a parked waiter from being freed out from under it are owned by the sync-lifecycle deep dive; this section covers only the facade-level contract.

**Timeout sentinels.** The primary sync ops (`connectSync`, `sendSync`, `receiveSync`) default their `timeout` parameter to the sentinel `kUseConfigSyncTimeout` (a `-1 ms` value defined in `transport_types.hpp`). At the top of each op, `Impl::resolveSyncTimeout()` maps any negative value to `config.defaultSyncTimeout` -- so the SIP presets' tuned timeouts (`forSipTcp` 32000 ms, `forSipUdp` 500 ms) apply by default. A misconfigured non-positive `defaultSyncTimeout` is floored to `kFallbackSyncTimeout` (30000 ms) so a sync op never silently degrades to a non-blocking poll; an explicit non-negative timeout (including `0` = non-blocking) is respected as-is. The `*Cancellable` variants are `ITransport` methods with no config access, so they default to the literal `kFallbackSyncTimeout` instead.

**`connectSync`** -- blocks until the TCP handshake (and optional TLS handshake) completes, or the timeout expires. It calls the async `connect()`, registers a pending operation in `pendingConnects`, and waits on a CV that the engine `onConnect` handler signals; the global `onConnect` is **not** fired. **UDP now parks in `pendingConnects` exactly like TCP** (the former short-circuit that returned immediately was removed): it returns only once the I/O thread has registered the session and fired `onConnect`, so the returned `sid` is immediately usable by a subsequent send and does not race the async session insert against the send-time `sessionSendable` check (below). On timeout the pending entry is retained so the eventual `onClose` reaps it and suppresses the spurious global `onClose`; the session is closed and `TransportError::Timeout` is returned. A setup failure reported by the engine first is returned as its `onClose` error -- including the engine watchdogs: `Connect` + `sysErrno` `ETIMEDOUT` (`connectTimeout`) and `TLSHandshake` + `ETIMEDOUT` (`handshakeTimeout`) -- so a caller classifying connect timeouts must accept all three (`isConnectPhaseTimeout`, declared in `transport_types.hpp` next to `TransportErrorInfo`). `connectSyncCancellable` keeps polling through any connect-phase timeout (not only `Timeout`) until its own deadline, then returns `Timeout` `"connectSync timed out"`. If teardown has begun, it returns `TransportError::ShuttingDown`; if the concurrent-sync-op cap is reached, `TransportError::TooManyPendingSyncOps`.

```cpp
ConnectResult connectSync(const std::string &host, std::uint16_t port,
                          TlsMode tls = TlsMode::None,
                          std::chrono::milliseconds timeout = kUseConfigSyncTimeout);
ConnectResult connectSync(const std::string &host, std::uint16_t port, TlsMode tls,
                          const TlsClientOptions &opts,
                          std::chrono::milliseconds timeout = kUseConfigSyncTimeout);
```

The four-argument-plus-timeout overload threads per-connection TLS client identity (see §3.11).

**`sendSync`** -- **blocks until the engine signals send completion** (or the timeout elapses) and returns the byte count on success. It registers a completion op under `syncMutex`, issues the async send (without holding the lock, since the engine may fire the completion synchronously on this thread), and parks on the op's CV that the engine's `SendCompleteCallback` signals; the parked sender is counted in the teardown gate via `activeSends`. It is gated by the concurrent-sync-op cap and returns `TransportError::TooManyPendingSyncOps` when `config.maxPendingSyncOps` parked sync ops are already in flight, and `TransportError::ShuttingDown` if teardown has begun. For the current TCP/UDP engines "completion" is the synchronous post-copy acceptance of the bytes into the engine (not wire transmission or a TLS flush), so completion is effectively immediate today (UDP always; TCP on enqueue) and the timeout rarely elapses -- the parked-waiter machinery is forward-correct for a future engine that defers completion.

**`receiveSync`** -- blocks until data is available in the session's sync receive buffer. The session must be in `ReadMode::Sync`. It copies available bytes into the caller's buffer, sets `len` to the actual count, and returns. It enforces a **single-waiter contract** per session (a second concurrent `receiveSync`, or overlap with a `Sync->Async` flush, returns `TransportError::Cancelled`). If the buffer overflowed it returns `TransportError::BufferOverflow` (terminal -- the caller must close the session); if the peer closed after draining, `TransportError::PeerClosed`; if teardown began, `TransportError::ShuttingDown`; if the concurrent-sync-op cap is reached, `TransportError::TooManyPendingSyncOps`.

> **Send validation (CF-H1).** Both engines reject a `send` to a session that is neither present-and-open nor still connecting, via `sessionSendable(sid)`: `send()` returns `false` for an unknown or closed session instead of silently enqueuing a command the engine would later drop (which used to return `true`, masking a dead connection from SIP RFC 3263 failover). A synchronous `sendAsync` to such a sid reports the structured `TransportError::NotConnected` (was `Socket`). **TCP/TLS:** a sid returned by `connect()` is immediately sendable -- the bytes are buffered FIFO behind the connect until TCP-established (TLS: until handshake Open), a setup failure surfaces only via `onClose` (`Connect`/`TLSHandshake`/`Resolve`/`ResourceLimit`), and a stream write-queue overflow closes the session (`WriteBackpressure`). **UDP (connect-then-send parity, A-ext):** a sid returned by `connect()`/`connectViaListener()` is likewise immediately sendable -- datagrams sent during a named-host resolve window are **buffered in the pending-connect entry** and replayed in order once the session is registered; buffer overflow drops the **oldest** datagram but always keeps **>=1** (a datagram is fire-and-forget and a dropped pre-establishment copy is recovered by SIP retransmission + peer server-transaction absorption, so this is latency, not loss). A UDP setup failure surfaces via `onClose` (`Resolve`/`Connect`/`Config`/`ResourceLimit`). In both engines `true` means accepted, not delivered; a close queued before the send drops it (accepted TOCTOU). The mechanism detail lives in the [sync-lifecycle deep dive](transport_sync_lifecycle.md).

> **Deep dive: [transport_sync_lifecycle.md](transport_sync_lifecycle.md)** -- `SyncReceiveBuffer` fields and invariants, drain-before-close ordering, the tombstone-GC gate, and the four-counter teardown handshake.

### 3.10 Read modes

Each session operates in one of three read modes:

| Mode | Behavior |
|------|----------|
| `ReadMode::Async` | Data delivered via `onData` (default) |
| `ReadMode::Sync` | Data buffered for `receiveSync()` retrieval |
| `ReadMode::Disabled` | Reads suppressed. On TCP the engine removes the session's fd from `EPOLLIN` (no further `recv()`); on UDP (one shared socket) the data is dropped in the dispatch handler. |

```cpp
bool setReadMode(SessionId sid, ReadMode mode);        // false if allowReadModeSwitch is disabled
bool getReadMode(SessionId sid, ReadMode &mode) const; // false if the session is unknown
```

Switching behavior:

- **`Sync` -> `Async`:** buffered data is flushed to the `onData` callback with `syncMutex` released before each invocation (HR-6); the mode flips to `Async` once the buffer drains. A concurrent `receiveSync` on the same session is rejected while the flush is in progress.
- **any -> `Sync`:** a receive buffer is created if one does not already exist.
- **any -> `Disabled`:** `setReadMode` calls `engine->setReadEnabled(sid, false)`. On TCP the engine withholds `EPOLLIN` from the session's epoll interest (via `updateInterest`), so no further `recv()` syscall occurs for the session; during a TLS handshake `EPOLLIN` is forced on regardless, since handshake reads are protocol-level, not application data. On UDP many virtual sessions share one socket, so `setReadEnabled` is a no-op that returns `false` and arriving data is dropped in the dispatch handler.
  - **Peer-disconnect detection is preserved independently of the read-gate.** The TCP engine arms `EPOLLRDHUP` on every session (in `updateInterest` and the accept/connect masks), so a graceful peer FIN still fires `onClose(PeerClosed)` even though `EPOLLIN` is withheld. Without this a read-disabled session would never notice a client disconnect (a graceful FIN presents as `EPOLLRDHUP`/`EPOLLIN`-EOF, never `EPOLLHUP`). **Contract (DR-1):** a peer close while reads are disabled **terminates** the session and **discards** any unread buffered inbound bytes — they are not preserved for a later re-enable. The write-only SSE stream (`sse_stream.hpp` `upgradeToSse`) is the sole consumer of `Disabled`. (A TLS `close_notify` without a following TCP FIN is an exception: it arrives as `EPOLLIN` data, which is gated off, so it is not detected until the peer's stack RSTs or the connection is reaped.)
- **`Disabled` -> any:** `engine->setReadEnabled(sid, true)` restores `EPOLLIN` on TCP.
- **`setReadMode` throws `std::logic_error` on the I/O thread** (a flush invokes `onData`, which could delete the transport and self-deadlock the teardown handshake).
- If `config.allowReadModeSwitch` is `false`, `setReadMode` returns `false`.

### 3.11 Per-connection TLS client identity (`TlsClientOptions`)

The four-argument `connect`/`connectSync` overloads accept a `TlsClientOptions` so a TLS client handshake can present a reference identity via SNI and verify the server certificate against it (RFC 6125 / 9525):

```cpp
struct TlsClientOptions
{
  std::string verifyName;      // reference identity (DNS A-label, e.g. "example.com"), or empty
  unsigned    x509HostFlags{0}; // OpenSSL X509_CHECK_FLAG_* bitmask; 0 = none
  bool        checkName{true};  // false = do not compare the certificate with the reference identity
};
```

The type is **data-only** by design (no `std::function`, no OpenSSL type), so `transport_types.hpp` stays OpenSSL-include-free and can be included by non-TLS TUs. `verifyName` is the reference identity, **distinct from the connect address**: callers pre-resolve to an IP literal before `connect()`, so the connect address is not the domain. An empty `verifyName` falls back to inspecting the connect address (IP literal => no SNI + iPAddress match; resolved name => SNI + DNS match). An IP literal placed in `verifyName` is routed to the no-SNI / iPAddress branch, never sent as SNI.

`checkName = false` skips only the comparison of the certificate with the reference identity. The certificate chain and its dates are still verified, a server without a certificate is still refused, and SNI is still sent for a name. Any holder of a certificate from a trusted CA is then accepted, so use it only when the caller has another reason to trust the peer. It has no effect when `clientTls.verifyPeer` is `false`, because then nothing is verified.

For HTTPS, pass the macro-free constant `kHttpsHostFlags` (RFC 9525 §6.3: `NEVER_CHECK_SUBJECT | NO_PARTIAL_WILDCARDS`) as `x509HostFlags` so callers such as `http_client.hpp` never need an `<openssl/*>` include; its value is locked to the real OpenSSL macros by a `static_assert` in `tcp_engine.hpp`. `transport_types.hpp` also defines the SIP-flavored constants `kSipHostFlags` (RFC 5922: `NO_WILDCARDS | NEVER_CHECK_SUBJECT`) and `kSipHostFlagsAllowWildcards` for the SIP layer.

> **Deep dive: [transport_dns_resolution.md](transport_dns_resolution.md)** -- moving named-host `getaddrinfo` off the epoll I/O thread (host resolution, not the DNS wire protocol). The `TransportConfig::resolveTimeout` field (§7.1) bounds that off-thread resolve.

### 3.12 Batching (facade overview)

When `TransportConfig::batching.enabled` is `true`, the engine collects multiple epoll events and processes them as a group (`EventBatchProcessor`) instead of handling one event per `epoll_wait`. The design is two-path: `loopBatched()` when enabled, the original `loopUnbatched()` otherwise, so there is zero overhead when batching is off. Adaptive sizing grows or shrinks the per-`epoll_wait` event budget within `[1, maxBatchSize]` based on fill rate and processing time.

From the facade, batching is purely a `TransportConfig` concern (§7.5) plus one observability surface: `TransportStats::batchingStats` is populated when batching is enabled and `std::nullopt` otherwise.

```cpp
auto stats = transport->getStats();
if (stats.batchingStats)
{
  auto &bs = *stats.batchingStats;
  // bs.totalBatches, bs.totalEvents, throughput metrics, adaptive adjustments
}
```

Batching adds up to `maxBatchDelay` of latency (with a 1 ms floor from `epoll_wait`'s millisecond granularity), so it is a throughput/latency trade-off -- enable it for bulk relays, disable it for SIP signaling and RTP media. The engine internals are owned by the engine layer, not this facade.

> **Deep dive: [event_batch_processor.md](event_batch_processor.md)** -- the `EventBatchProcessor` itself: the adaptive batch-size controller, the special-fd fast-path, the `statsMutex_` thread-safety model (`getStats()` is the one cross-thread-safe method), and the full API.

### 3.13 Internal state (`Transport::Impl`)

All internal state lives behind a pimpl (`struct Impl`, defined in `transport_impl.hpp`):

| Field group | Members | Guarded by |
|---|---|---|
| Config / engine | `TransportConfig config`, `std::unique_ptr<detail::EngineBase> engine` | -- (config is const after construction; engine is single-owner) |
| Global callbacks | `onAcceptCb`, `onConnectCb`, `onDataCb`, `onCloseCb`, `onErrorCb` | `callbackMutex` |
| Sync ops + teardown | `pendingConnects`, `pendingSends`, `readModes`, `receiveBuffers`, `pendingSyncOps` (concurrent-op cap counter), and the teardown counters `shuttingDown` / `activeReceives` / `activeConnects` / `activeFlushes` / `activeSends` + `teardownCv` | `syncMutex` |
| Observers | `observers` (session -> vector of `{ObserverId, CloseCallback}`), `observerToSession`, `nextObserverId` | `observerMutex` (id counter is atomic) |
| User data | `sessionData` (session -> `{void*, SessionCleanupCallback}`) | `userDataMutex` |

`setupEngineCallbacks()` builds an `EngineBase::Callbacks` whose five lambdas capture the raw `this` (Impl) and route each engine event through the copy-then-invoke dispatch described in §3.6-3.7. The detailed field-by-field semantics of the sync buffers and the teardown handshake are documented in the sync-lifecycle deep dive; this facade guide treats them as an opaque, correctly-synchronized substrate.

### 3.14 UDP inbound session demux (`ServerPeer` identity)

The UDP engine has no accept(); it synthesizes a server-side session (`Role::ServerPeer`) the first time a datagram arrives from a peer, and must map every later datagram from that peer back to the same `SessionId`. That mapping is the engine-internal `_peerIndex`.

**Contract (keyed by `(ListenerId, [local addr,] peer address)`).** `_peerIndex` is keyed by the receiving listener and the peer's source `ip:port` — never by the peer address alone. On a **wildcard** bind the key also carries the datagram's **local destination address** (see "Wildcard source-IP selection" below), so the composite key is `lid|local|host:port`; a **specific** bind omits the local segment (`lid|host:port`, unchanged). A single peer source reaching two of the engine's listeners (e.g. a SIP peer whose fixed source `:5060` reaches a stack bound on both `:5060` and `:5080`) therefore resolves to **two distinct sessions, one per listener**, and each session's replies egress on the fd of the listener the request arrived on — i.e. from the **same local port** (symmetric response routing, RFC 3581 §4 port-half; RFC 4961 symmetric RTP). A `connectViaListener(lid, peer)` origination is indexed under its own key (the `<via>` sentinel on a wildcard bind — see below), so an outbound request on a second listener to a peer already seen on a first is demultiplexed correctly rather than colliding onto the first.

**Twins and promotion.** Several logical sessions to one peer on **one** listener (self-loopback, or multiple `connectViaListener` calls to the same upstream) share a single key; the index value is a list of those twin `SessionId`s in insertion order, and the **oldest surviving** twin is the inbound-dispatch target. Closing a twin removes only its own entry; closing the dispatch target promotes the next-oldest with no spurious `onAccept`; closing the last twin removes the key, so the peer's next datagram is a fresh accept.

**Wildcard source-IP selection (RFC 3581 §4 address-half).** On a wildcard bind (`0.0.0.0` / `::` / `::ffff:0.0.0.0`) the kernel would otherwise choose a reply's source IP from the route table, which on a multi-homed host (or a host with several addresses on one NIC — a keepalived/VRRP VIP, a secondary alias) can differ from the address the request arrived on; a symmetric NAT or strict pinhole then drops the reply. The engine reads inbound via `recvmsg` on **every** listener; **only on a wildcard bind** does it enable `IP_PKTINFO` / `IPV6_RECVPKTINFO`, capture each datagram's **local destination** from the control message, record it on the session, and select it as the reply **source** via `sendmsg` (`ipi_spec_dst` for IPv4; `in6_pktinfo` for IPv6 and v4-mapped) at both the direct and queued-flush send sites. The local address becomes part of the peer-index key, so the *same* peer source reaching two of our local addresses on one wildcard listener splits into two sessions, each answered from its own local IP. A datagram whose destination is multicast/broadcast is answered unpinned (never a valid source). On a wildcard socket a datagram with `MSG_CTRUNC`, a missing pktinfo cmsg, or (on dual-stack) a v4-mapped `IPV6_PKTINFO` with no `IP_PKTINFO` is **dropped** (defensive — unreachable once the checked sockopts succeed). If the selected source is no longer local (e.g. a VIP failed over between receipt and reply), the send fails and the session is closed rather than answered from the wrong source — except where the kernel accepts a non-local source: for IPv6, `net.ipv6.ip_nonlocal_bind` / `IP_FREEBIND` / `IP_TRANSPARENT`; for IPv4 (including the v4-mapped path, which takes the IPv4 route check), only `IP_TRANSPARENT` / header-include (`ip_nonlocal_bind` / `IP_FREEBIND` do **not** bypass the IPv4 egress saddr check). **Dual-stack** `::` binds (`IPV6_V6ONLY=0`) capture v4 arrivals via the delivered `IP_PKTINFO` cmsg and reply with a v4-mapped source; this relies on the kernel honoring a v4-mapped `IPV6_PKTINFO` source on `sendmsg` (upstream `c8e6ad0829a7`, mainline 3.15), plus the modular-IPv6 follow-up `5337b5b75cd9` (mainline 3.18; backported to 3.17-stable / 3.16.y-ckt) when `CONFIG_IPV6=m` — so a practical minimum of 3.15 with IPv6 built in, 3.18 (or a patched 3.16.y/3.17.y) with IPv6 as a module; verified on 6.x. Specific binds keep the pre-task **key and send path** byte-identical (no pktinfo, no local key segment, plain `sendto`); only the receive syscall changed (`recvfrom` → `recvmsg`, behavior-equivalent for a plain read). These sockopts are **checked**: a wildcard `addListener` fails with `TransportError::Socket` ("setsockopt PKTINFO") if `IP_PKTINFO`/`IPV6_RECVPKTINFO` cannot be enabled, and any v6 `addListener` fails ("setsockopt IPV6_V6ONLY") if `IPV6_V6ONLY=0` cannot be set — previously the V6ONLY failure was silent.

**`connectViaListener` on a wildcard bind — adopt-on-first-inbound.** An originated session has no received datagram, so its local dest is unknown; it is keyed under a `<via>` sentinel and sends from the kernel-chosen source until adopted. Adoption happens only when an inbound datagram from that peer **misses the exact key** `lid|local|peer` (no live session already holds it): the first such inbound moves the whole sentinel twin list onto the real key, rewriting each session's stored key so a later close stays consistent. If a live session already holds `lid|local|peer` (an inbound-created session, or an already-adopted bucket), the inbound dispatches there and the sentinel via is **not** adopted; likewise a twin via created *after* an adopt stays in the sentinel bucket. An unadopted via therefore keeps egressing from the kernel source **unless** the caller pins it: the 4-arg `connectViaListener(lid, host, port, preferredSourceIp)` (`iora/2026-10-04-1`, implemented) seeds the via's local **pre-publish** and keys it EXACTLY under `lid|local|peer`, so it egresses from the chosen local from the first datagram and is never adopted (a seeded via is final from publication). An empty / wildcard hint keeps the adopt-on-first-inbound behaviour above. A non-unicast arrival keys under an empty local segment (`lid||host:port`) and never adopts a via.

> **Known limitations.** (1) *Reopen after idle-reap (fixed, consumer-wired):* if a `ServerPeer` is idle-reaped (`idleTimeout` / `maxConnAge`) and a reply is later sent by reopening a `connectViaListener` session (e.g. a 200 OK after a long INVITE ring), the engine now pins that reply's source when the caller passes the request's captured local to the 4-arg `connectViaListener(..., preferredSourceIp)` (`iora/2026-10-04-1`, implemented). The consumer reads the local in `onData` via `getLocalAddress` (`iora/2026-10-04-2`), stores it with the server transaction/dialog, and passes it on the reopen (the stock `iora_sip` wiring is `iora_sip/2026-10-04-8`). Keeping `idleTimeout` (and `maxConnAge`) above the longest expected ring / Timer C remains useful defense-in-depth. On a dual-stack `::` (or v4-mapped) listener the reopen remote may be bare IPv4 or the v4-mapped form; the engine maps a bare IPv4 to `::ffff:a.b.c.d` (`iora/2026-10-03-2`). A listener bound to a native-IPv6 specific address cannot send IPv4 and rejects such a destination with `Config`; a v4-mapped bind likewise rejects a native-IPv6 destination. (2) *SIP-layer session selection:* an application that selects the UDP session by **remote** address alone (as stock `iora_sip` does) can still answer a multi-local wildcard peer on the wrong session until `coding_trackers:` `iora_sip/2026-10-04-1` lands. (3) *IPv6 link-local / anycast:* a reply to our link-local address from a global-address peer can fail (no output interface) and close the session; anycast sources are accepted; a link-local peer may not be adopted (scope-id in the key). (4) *Address presentation (`iora/2026-10-04-2`, implemented):* `getLocalAddress()` now returns the captured per-session local on a wildcard bind (not the wildcard `getsockname`); both UDP local getters present **unmapped** — a v4-mapped IPv6 address renders as bare IPv4 and native IPv6 bare without brackets, detected via `IN6_IS_ADDR_V4MAPPED` (never a `::ffff:` string strip). (For `getListenerAddress` the unmap only matters on a `::ffff:x.y.z.w` bind; a wildcard listener still returns the wildcard, since it is listener-scoped `getsockname`, not per-session.) The internal peer-index key keeps the v4-mapped spelling. A wildcard result (an unadopted `connectViaListener` via, or a non-unicast arrival) means *no pinned local* — substitute the configured advertised address, never emit the wildcard in a SIP header; a reaped / unknown sid returns `{}`. An API that accepts a local address **back** (the 4-arg `connectViaListener` preferred-source, `iora/2026-10-04-1`, implemented) re-maps bare v4 → v4-mapped on an `AF_INET6` listener (do not infer the family from the unmapped string — the engine owns it). **Uniform presentation (`iora/2026-10-04-3`, implemented):** `getRemoteAddress`, the `onAccept`/`onConnect` address and the `TcpEngine` local getters are unmapped too, so local and remote share one spelling on every engine. A caller that passes a presented address to `toSockaddr` for an `AF_INET6` socket must re-map it to `::ffff:a.b.c.d` first. A link-local local carries no zone id and must not be advertised. (5) *Unadopted via:* an **unseeded** `connectViaListener` session (no preferred source) created while a live session already holds `lid|local|peer` stays in the `<via>` sentinel bucket and egresses from the kernel source until that bucket is the one an inbound misses. A **seeded** via (`iora/2026-10-04-1`, implemented) sidesteps this entirely — it is keyed under its own `lid|seed|peer` and pins from the first datagram. Pass a preferred source to pin an originated request. (6) *Not covered here:* native-IPv6 on-wire source selection is unit-tested via the pure cmsg classifier but not driven end-to-end on loopback (only `::1` is local); an oversized datagram (`MSG_TRUNC`, exceeding `ioReadChunk`) is now visible via `recvmsg` but still delivered truncated.

---

## 4. Usage Guide

### 4.1 TCP echo server

```cpp
#include <iora/network/transport_impl.hpp>   // include in exactly ONE .cpp file
#include <iostream>
#include <thread>

int main()
{
  auto transport = iora::network::Transport::tcp();

  transport->onAccept([](iora::network::SessionId sid,
                         const iora::network::TransportAddress &peer)
  {
    std::cout << "accepted " << peer.host << ":" << peer.port << "\n";
  });

  transport->onData([transport](iora::network::SessionId sid,
                                iora::core::BufferView data,
                                std::chrono::steady_clock::time_point)
  {
    transport->send(sid, data);   // echo back (safe to call from a callback)
  });

  auto started = transport->start();
  if (!started)
  {
    std::cerr << "start failed: " << started.error().message << "\n";
    return 1;
  }

  auto listening = transport->addListener("0.0.0.0", 8080);
  if (!listening)
  {
    std::cerr << "listen failed: " << listening.error().message << "\n";
    return 1;
  }

  std::this_thread::sleep_for(std::chrono::hours(24));
  transport->stop();
}
```

> The `onData` lambda captures `transport` (a `shared_ptr`) here only because it is the top-level `main` owner and the transport outlives the process; inside a library, capture the raw `Impl`/`this` or a promoted `weak_ptr` to avoid the reference cycle of §3.2.1.

### 4.2 TCP client: connect then send

```cpp
#include <iora/network/transport_impl.hpp>

using namespace iora::network;

void runClient(std::shared_ptr<Transport> transport)
{
  // send() is issued from onConnect here. A send() right after connect() is also
  // valid on TCP, TLS and UDP: the data waits until the session is set up (TLS:
  // handshake Open).
  transport->onConnect([transport](SessionId sid, const TransportAddress &)
  {
    const std::string msg = "hello";
    transport->send(sid, msg.data(), msg.size());
  });

  transport->onData([](SessionId sid, iora::core::BufferView data,
                       std::chrono::steady_clock::time_point)
  {
    std::string response(reinterpret_cast<const char *>(data.data()), data.size());
    // handle response
  });

  transport->start();
  auto result = transport->connect("127.0.0.1", 8080);   // completes asynchronously
  if (!result)
  {
    // connect enqueue failed
  }
}
```

### 4.3 `connectSync` for connect-then-send

```cpp
auto transport = iora::network::Transport::tcp();
transport->start();

auto result = transport->connectSync("10.0.0.1", 5060,
                                     iora::network::TlsMode::None,
                                     std::chrono::milliseconds{5000});
if (result)
{
  iora::network::SessionId sid = result.value();
  const std::string invite = "INVITE sip:user@example.com SIP/2.0\r\n...";
  transport->send(sid, invite.data(), invite.size());   // sid is guaranteed usable
}
else
{
  // result.error().code is Timeout, ShuttingDown, TooManyPendingSyncOps, or a connect failure
}
```

`connectSync` does **not** fire the global `onConnect` -- the result goes straight to the blocking caller. Passing no explicit timeout uses `config.defaultSyncTimeout` via the `kUseConfigSyncTimeout` sentinel.

### 4.4 TLS client with SNI + certificate-identity verification

```cpp
using namespace iora::network;

// Pre-resolve the domain to an IP literal, then verify against the domain name.
TlsClientOptions opts;
opts.verifyName    = "api.example.com";   // reference identity (SNI + cert match)
opts.x509HostFlags = kHttpsHostFlags;     // RFC 9525 host verification

auto result = transport->connectSync(resolvedIpLiteral, 443, TlsMode::Client, opts,
                                     std::chrono::milliseconds{10000});
```

### 4.5 Config presets

```cpp
using namespace iora::network;

auto sipTcp = Transport::tcp(TransportConfig::forSipTcp());   // keepalive, 1h idle, CS3 DSCP
auto sipUdp = Transport::udp(TransportConfig::forSipUdp());   // 32s idle, 10k sessions, CS3
auto bulk   = Transport::tcp(TransportConfig::forHighThroughput());  // batching on

// Customize from a preset:
auto config = TransportConfig::forSipTcp();
config.idleTimeout      = std::chrono::seconds(7200);
config.serverTls.enabled  = true;
config.serverTls.certFile = "/etc/certs/server.pem";
config.serverTls.keyFile  = "/etc/certs/server.key";
auto tls = Transport::tcp(config);
```

### 4.6 Observers for shared-session error propagation

```cpp
auto oid = transport->observe(sid, [txnId](iora::network::SessionId,
                                           const iora::network::TransportErrorInfo &reason)
{
  transactionManager.onTransportFailure(txnId, reason);
});
// On normal completion:
transport->unobserve(oid);
// If the session closes first, the observer fires and is auto-removed.
```

### 4.7 Anti-patterns

- **Do NOT block in a callback.** Callbacks run on the single I/O thread; blocking (disk I/O, a contended mutex, a network round-trip) stalls all I/O for the transport. Copy the data and post the work to a thread pool (e.g. `iora::core::async`).
- **Do NOT forget `transport_impl.hpp` in exactly one TU.** Including only `transport.hpp` yields linker errors for every `Transport` method; including `transport_impl.hpp` in two TUs yields ODR/duplicate-symbol errors. (**Disputed:** every `Transport` member definition in `transport_impl.hpp` is `inline`, and a two-TU program that includes `http_client.hpp`, and through it `transport_impl.hpp`, in both TUs compiles and links cleanly. Whether the one-TU rule is still needed, here and in the metadata and §2, is **Open -- P2**, tracked `coding_trackers:tasks/iora/backlog/2026-09-24-21_stale-transport-comments-syncasynctransport-and-one-tu_P2.json`.)
- **Do NOT call `stop()`, `addListener()`, or any sync op (`connectSync`/`sendSync`/`receiveSync`) or `setReadMode()` from a callback.** Each throws `std::logic_error` on the I/O thread (deadlock or UB). Use `isOnIoThread()` if you need to branch.
- **UDP connect-then-send is now supported (A-ext).** An async `connect()`/`connectViaListener()` followed immediately by `send()` is accepted: the sid is sendable via the connecting registry, and datagrams are buffered during any named-host resolve window and replayed in order once the session registers (buffer overflow drops oldest, keeps >=1). You no longer need to await `onConnect` (or use `connectSync`) purely to send. As on TCP, a setup failure then arrives via `onClose` (`Resolve`/`Connect`/`Config`/`ResourceLimit`), not as a `send()` failure; `send()` returning `true` still means accepted, not delivered.
- **Do NOT assume a `BufferView` outlives the callback.** The engine reuses its read buffer after `onData` returns -- copy anything you retain.
- **Do NOT capture an owning `shared_ptr<Transport>` of the transport itself in a callback** (reference cycle -- §3.2.1). Capture the raw pointer or a promoted `weak_ptr`.
- **Do NOT run two `receiveSync` calls concurrently on one session** -- the second returns `TransportError::Cancelled` (single-waiter contract).

---

## 5. Call Flow / Sequence Reference

### 5.1 `connectSync` (TCP and UDP) -- success path

| Step | Actor | Action |
|---|---|---|
| 1 | Caller | `connectSync(host, port, tls, opts, timeout)`. |
| 2 | Transport | Throws `std::logic_error` if on the I/O thread; resolve the sentinel/default timeout. TCP and UDP now follow the same parking path (no UDP short-circuit). |
| 3 | Transport | **Acquire `syncMutex`** and hold it continuously through entry into `wait_for` (serializes against teardown). |
| 4 | Transport | Entry fence: if `shuttingDown`, release and return `ShuttingDown`; if the concurrent-op cap is reached, return `TooManyPendingSyncOps`. |
| 5 | Transport | `engine->connect(host, port, tls, opts)` -> `sid`; register `pendingConnects[sid] = op`; construct `ParkGuard` (`++activeConnects`). |
| 6 | Transport | `op->cv.wait_for(lk, timeout, pred)` -- atomically **releases `syncMutex`** while parked. |
| 7 | I/O thread | Handshake (or UDP session insert) completes; engine `onConnect` fires; handler **acquires `syncMutex`**, finds `pendingConnects[sid]`, sets `op->result = ok(sid)`, `op->done = true`, erases the entry, **releases `syncMutex`**, then `op->cv.notify_one()`. |
| 8 | Transport | `wait_for` re-acquires `syncMutex`, sees `op->done`, returns `ConnectResult::ok(sid)`. `ParkGuard` dtor decrements `activeConnects` under the lock and wakes the teardown CV. |

### 5.2 `connectSync` -- timeout / cleanup path

| Step | Actor | Action |
|---|---|---|
| 1-6 | as §5.1 | but the handshake does not complete before `timeout`. |
| 7 | Transport | `wait_for` returns with `op->done == false` and `shuttingDown == false`. |
| 8 | Transport | Mark `sid` sync-owned (suppress globals) under the lock, **release `syncMutex`**, call `engine->close(sid)`, **re-acquire `syncMutex`** (`ParkGuard` still in scope keeps `engine` alive across the close). |
| 9 | Transport | Return `TransportError::Timeout`. The `pendingConnects[sid]` entry is **retained** so the eventual `onClose` reaps it and suppresses the spurious global `onClose`. `ParkGuard` dtor decrements `activeConnects` under the lock. |

### 5.3 Session close -> observers -> user-data cleanup

| Step | Actor | Action / lock |
|---|---|---|
| 1 | I/O thread | Engine fires `onClose(sid, reason)`. |
| 2 | Handler | **Acquire `syncMutex`**; if `sid` is a pending `connectSync`, deliver failure to the caller, **release**, `notify_one`, and return (no global onClose/observers/cleanup). |
| 3 | Handler | **Acquire `callbackMutex`**, copy `onCloseCb`, **release**; invoke it (no lock held). |
| 4 | Handler | **Acquire `observerMutex`**, copy the observer vector, erase the observer maps, **release**. |
| 5 | Handler | Invoke each observer from the copy (copy-then-iterate). |
| 6 | Handler | **Acquire `syncMutex`**; mark the receive buffer `closed` + `notify_all` (or leave a tombstone); erase `readModes[sid]`; GC stale tombstones if the map exceeds `syncBufferGcThreshold`; **release**. |
| 7 | Handler | **Acquire `userDataMutex`**, extract + erase the `UserData`, **release**; invoke the cleanup callback last (no lock held). |

### 5.4 `receiveSyncCancellable` -- polling loop

| Step | Actor | Action |
|---|---|---|
| 1 | Caller | `receiveSyncCancellable(sid, buf, len, token, timeout)`. |
| 2 | Default impl | If `token.isCancelled()`, return `Cancelled`. |
| 3 | Default impl | Loop until the deadline: check the token, compute `remaining`, call `receiveSync(sid, buf, len, min(remaining, 100ms))`. |
| 4 | Default impl | On `ok` or any non-`Timeout` error (e.g. `PeerClosed`, `BufferOverflow`, `ShuttingDown`, `TooManyPendingSyncOps`), return it immediately. |
| 5 | Default impl | On `Timeout`, loop again (re-checking the token) until the deadline; then return `Timeout`. |

---

## 6. Thread Safety Model

### 6.1 Transport-level lock inventory

`Transport` uses four independent mutexes. In practice no code path holds more than one at a time.

| Lock | Order | Protects | Acquired by |
|------|-------|----------|-------------|
| `callbackMutex` | 1 | The five global callback slots | callback setters; the dispatch handlers (to copy before invoking) |
| `syncMutex` | 2 | `pendingConnects`, `pendingSends`, `readModes`, `receiveBuffers`, every `SyncReceiveBuffer`/`SyncConnectOp`/`SyncSendOp` field, `pendingSyncOps`, and the teardown counters | `connectSync`, `sendSync`, `receiveSync`, `setReadMode`, `getReadMode`; the `onConnect`/`onData`/`onClose`/send-completion dispatch handlers; the teardown handshake |
| `observerMutex` | 3 | `observers`, `observerToSession` | `observe`, `unobserve`; the `onClose` handler (to copy the observer list) |
| `userDataMutex` | 4 | `sessionData` | `setSessionData`, `getSessionData`; the `onClose` handler (to extract data for cleanup) |

### 6.2 Lock ordering

The declared order is `callbackMutex (1) -> syncMutex (2) -> observerMutex (3) -> userDataMutex (4)`, but it is a **defensive convention, not a live constraint**: no path holds two Transport-level locks simultaneously. Callbacks are copied under `callbackMutex` and the lock is released before `syncMutex` is taken (and vice-versa).

### 6.3 Per-operation synchronization

| Operation | Synchronization | Notes |
|---|---|---|
| `onAccept/onConnect/onData/onClose/onError` (setters) | `callbackMutex` single-shot | Replace the slot; take effect on the next event. |
| `send` / `sendAsync` / `close` / `connect` / `connectViaListener` | none at the Transport layer; enqueue a command on the engine (after the `sessionSendable` check for sends) | The engine serializes the eventfd wakeup-`write` against its teardown `close` under its command mutex. |
| `connectSync` | `syncMutex` held from before `engine->connect` through entry into `wait_for`; CV signalled by the I/O thread | Throws on the I/O thread. See §5.1-5.2. |
| `receiveSync` | one continuous `syncMutex` hold: find-or-create buffer, single-waiter check, park on the buffer CV, drain | Throws on the I/O thread; single-waiter contract (INV-6). Drain is a `memcpy`, so no user callback runs under the lock. |
| `sendSync` | `syncMutex` to register the completion op + cap check; the async send is issued with the lock released; parks on the op CV, signalled by the engine's `SendCompleteCallback` | Blocks until send completion or timeout; counted in `activeSends` for the teardown gate; returns `TooManyPendingSyncOps` at the cap, `ShuttingDown` during teardown. Throws on the I/O thread. |
| `setReadMode` | `syncMutex` for the mode update + `engine->setReadEnabled` toggle; **released before** each `onData` flush invocation (HR-6) | Throws on the I/O thread; a `Sync->Async` flush is counted in `activeFlushes` for the teardown gate. |
| `getReadMode` / `getSessionData` / `setSessionData` | single-shot `syncMutex` / `userDataMutex` | No CV wait. |
| `observe` / `unobserve` | single-shot `observerMutex` | Id counter is a relaxed atomic. |
| `getListenerAddress/getLocalAddress/getRemoteAddress` / `getStats` | engine `shared_lock` (introspection) / engine internal | Near-zero contention; the I/O thread takes the write lock at session/listener map mutations **and to publish a captured `localSrc` in `adoptWildcardVia`** (iora/2026-10-04-2), so `getLocalAddress`'s cross-thread read of `localSrc` is well-defined. Reader sections are O(1) + at most one `getsockname`/`getpeername`; no blocking/callback under the lock. |
| `reloadTlsCertificates` | no Transport lock; the engine mutex `_tlsReloadMutex`, held while the files are read; then one command to the I/O thread | A `start()` after a `stop()` can wait for a reload that is still running; `stop()` does not wait. The guard of §6.6 does not cover this call: on the I/O thread it does not throw, but it blocks all connections while it reads files. See §7.4. |

### 6.4 Copy-then-invoke / copy-then-iterate (the core invariant)

The single most important rule: **no user-facing lock is held during callback invocation.** Every dispatch handler (§3.6) copies the `std::function` under `callbackMutex`, releases, then invokes; the `onClose` handler copies the observer vector under `observerMutex`, releases, then iterates the copy. This lets a callback safely re-enter the transport and prevents iterator invalidation if an observer calls `unobserve()`. The `sendSync` completion callback likewise updates its op under `syncMutex` and notifies the CV **outside** the lock.

### 6.5 Engine vs Transport lock domains

- **User threads** either enqueue a command to the I/O thread (send/close/connect/addListener) or acquire a Transport lock briefly (observe/setSessionData/setReadMode/getReadMode). Address introspection takes the engine's `shared_lock`. `reloadTlsCertificates` first reads files under an engine mutex and then enqueues (§6.3).
- **The I/O thread** may hold engine-internal locks while firing an engine callback; the Transport dispatch handler then acquires a Transport lock **briefly** to copy state, **releases** it, and invokes user code with **zero locks held**.

Effective order: engine-internal locks (I/O thread) -> Transport locks (briefly, in the dispatch handlers). This is acyclic because user threads never take the engine's callback lock, and the I/O thread releases every lock before invoking user code.

### 6.6 I/O-thread guards

`connectSync`, `sendSync`, `receiveSync`, `setReadMode`, `stop`, and `addListener` compare `std::this_thread::get_id()` against `engine->getIoThreadId()` and throw `std::logic_error` when they match. The check is on thread identity **alone** (not conjoined with `isRunning()`), so it still fires during `shutdownDrain` when `_running` is already false but an I/O-thread callback is executing. `isOnIoThread()` (§3.2.2) reads a separate race-free atomic and is the safe, non-throwing query.

### 6.7 Teardown safety

The destructor (non-I/O-thread path) calls `performTeardown()`, which sets the `shuttingDown` entry fence, stops the engine, and waits on `teardownCv` until all four external-thread counters (`activeReceives`, `activeConnects`, `activeFlushes`, `activeSends`) reach zero -- so no thread is still touching `_impl` when it is freed. Every parked `connectSync` and `sendSync` waiter is always woken on teardown (neither has data to drain); parked `receiveSync` waiters are drained-then-woken by `engine->stop()`'s `onClose` on the normal path. The I/O-thread self-destruction path defers `Impl` deletion to the detached engine thread's post-loop epilogue. The full four-counter handshake, its invariants, and the drain-before-close ordering are documented in **[transport_sync_lifecycle.md](transport_sync_lifecycle.md)**.

---

## 7. Configuration Reference

All fields are members of `TransportConfig` (`transport_types.hpp`). `std::chrono` types carry their own units. Zero generally means "disabled"/"OS default".

### 7.1 Protocol, Timeouts

| Field | Type | Default | Meaning |
|-------|------|---------|---------|
| `protocol` | `Protocol` | `TCP` | Selects the engine (`TcpEngine` vs `UdpEngine`). |
| `idleTimeout` | `std::chrono::seconds` | `600` | Close sessions idle for this long. `0` disables. **On a wildcard UDP SIP listener, keep this above the longest expected INVITE ring / Timer C** — a 2xx reopened after reap loses its pinned reply source (§3.14 limitation 1). |
| `maxConnAge` | `std::chrono::seconds` | `0` (`seconds::zero()`) | Max connection age before forced close. `0` = unlimited. |
| `connectTimeout` | `std::chrono::milliseconds` | `30000` | TCP-phase connect timeout (TCP only). Expiry closes `Connect` + `sysErrno` `ETIMEDOUT`, message `"Connect timeout"`. For TLS the timer is cancelled at TCP-established. |
| `handshakeTimeout` | `std::chrono::milliseconds` | `30000` | TLS handshake timeout (TCP+TLS only), armed at TCP-established, so the TLS setup budget is `connectTimeout + handshakeTimeout` (keep it below SIP Timer B/F = 64*T1 for SIP use). Expiry closes `TLSHandshake` + `ETIMEDOUT`, message `"TLS handshake timeout"`. |
| `resolveTimeout` | `std::chrono::milliseconds` | `5000` | Off-thread name-resolution timeout for the event-driven `doConnect`. `count() == 0` disables it; **SIP transports MUST NOT disable it** (aggregate-budget violation). See the DNS deep dive. |
| `writeStallTimeout` | `std::chrono::milliseconds` | `0` | Close (`Timeout`, `"Write stall timeout"`) when a writable session's non-empty write queue makes no write progress for this long (measured from the last successful write). Never armed during setup. `0` disables. |
| `gcInterval` | `std::chrono::seconds` | `5` | Idle/age garbage-collection sweep interval. |

### 7.2 I/O, Socket

| Field | Type | Default | Meaning |
|-------|------|---------|---------|
| `epollMaxEvents` | `int` | `256` | Max events per `epoll_wait`. |
| `ioReadChunk` | `std::size_t` | `65536` (64 KB) | Read buffer size. |
| `maxWriteQueue` | `std::size_t` | `1024` | Max queued payloads per session; must be `>= 1` (the TCP engine's `start()` rejects `0` with `Config`). Enforced on the I/O thread (overflow is reported asynchronously via `onClose`; `send()` already returned `true`). TCP/TLS never silently drop: overflow always terminates the session. An established session closes `WriteBackpressure`; a setup-phase buffer (TCP connect, TLS handshake, named-host resolve) discards the overflowing payload and closes `WriteBackpressure` + `ENOBUFS` at setup completion before any byte is sent (a failed setup still reports `Connect`/`TLSHandshake`). UDP: per `closeOnBackpressure`. |
| `closeOnBackpressure` | `bool` | `true` | UDP only: on write-queue overflow close the session (`WriteBackpressure`); if `false`, drop the **oldest** queued datagram. Ignored by the TCP engine (stream sessions always close on overflow). |
| `useEdgeTriggered` | `bool` | `true` | Use `EPOLLET`. The engines do not empty a socket in one go: they read a limited group (TCP and TLS about 64 KB, UDP 16 datagrams), arm the socket again with `epoll_ctl(MOD)`, and serve the others. This works the same with `false`. The limits are constants, not settings. |
| `enableTcpNoDelay` | `bool` | `true` | Set `TCP_NODELAY` (TCP only). |
| `soRcvBuf` | `int` | `0` | `SO_RCVBUF`; `0` = OS default. |
| `soSndBuf` | `int` | `0` | `SO_SNDBUF`; `0` = OS default. |
| `dscpValue` | `std::uint8_t` | `0` | DSCP QoS marking (6-bit, max 63). Applied **at socket creation** (when non-zero) via the shared `applyDscpToFd(fd, dscpValue)` helper: `IP_TOS` on `AF_INET`, and `IPV6_TCLASS` (primary) plus best-effort `IP_TOS` on `AF_INET6` for the mapped-IPv4 egress. There is no per-session runtime setter on the facade. |
| `enableHighResolutionTimers` | `bool` | `true` | Sub-second timer precision. |
| `listenBacklog` | `int` | `256` | `listen()` backlog. |
| `tcpKeepalive.enable` | `bool` | `false` | Enable TCP keepalive probes (TCP only). |
| `tcpKeepalive.idle` | `int` | `60` | Seconds without traffic before the first probe. The kernel sends no probe while sent data waits for its ACK, so keepalive alone does not find a dead connection that still has something to send; see `tcpUserTimeout`. |
| `tcpKeepalive.interval` | `int` | `10` | Seconds between probes. |
| `tcpKeepalive.count` | `int` | `3` | Unanswered probes before close. The kernel ignores it while `tcpUserTimeout` is set. |
| `tcpUserTimeout` | `std::chrono::milliseconds` | `0` | TCP/TLS sessions only (`TCP_USER_TIMEOUT`): close the session when sent data stays without an ACK, or the peer keeps its receive window closed, for this long. `0` leaves the kernel default (about 15 minutes or more). While it is set, an idle connection closes when a keepalive probe is unanswered and this time has passed since the last packet from the peer arrived (data or an ACK, so an answered probe starts the time again). So keep `tcpKeepalive.idle + 2 * tcpKeepalive.interval` below it; otherwise one lost probe can close a healthy connection. A value below `connectTimeout` also ends a connect to a silent address earlier. |
| `maxSessions` | `std::size_t` | `0` | Max concurrent sessions; `0` = unlimited. **Enforced by both engines**; accepted and outgoing sessions share one count. At the cap the TCP engine closes an accepted fd (`onError(Accept)`), and an outgoing `connect()` ends with `onClose(ResourceLimit)`. On UDP a datagram from a new peer is dropped silently: no callback, no error, no log. It is the only bound on aggregate per-session receive memory, so `0` on a stream transport means the ceiling is the process fd limit. |

### 7.3 Sync operations

| Field | Type | Default | Meaning |
|-------|------|---------|---------|
| `maxPendingSyncOps` | `std::size_t` | `32` | Max concurrent parked sync ops across all sessions (`connectSync` + `sendSync` + `receiveSync`); `0` = unlimited. An op that would exceed the cap is rejected with `TransportError::TooManyPendingSyncOps` rather than blocking. |
| `maxSyncReceiveBuffer` | `std::size_t` | `1048576` (1 MB) | Max bytes buffered per session in `Sync` mode; an append past this sets the terminal `BufferOverflow` state. |
| `syncBufferGcThreshold` | `std::size_t` | `1024` | Tombstone-GC trigger: when the receive-buffer map exceeds this, `onClose` reclaims closed, drained, unwaited, non-flushing entries. |
| `defaultSyncTimeout` | `std::chrono::milliseconds` | `30000` | Default sync-op timeout used when a caller passes the `kUseConfigSyncTimeout` sentinel (the primary sync ops' default argument). Presets override it (`forSipTcp` 32000 ms, `forSipUdp` 500 ms). A non-positive value is floored to `kFallbackSyncTimeout` (30000 ms) by `resolveSyncTimeout()`. |
| `allowReadModeSwitch` | `bool` | `true` | Allow runtime `Async`/`Sync`/`Disabled` switching; `false` makes `setReadMode` return `false`. |

**Timeout sentinels** (`transport_types.hpp`): `kUseConfigSyncTimeout` is a `-1 ms` sentinel meaning "use `config.defaultSyncTimeout`"; `kFallbackSyncTimeout` is the fixed 30000 ms fallback. The primary sync ops (`connectSync`/`sendSync`/`receiveSync`) default to `kUseConfigSyncTimeout` and resolve it via `Impl::resolveSyncTimeout()`; the `*Cancellable` variants (no config access) default to `kFallbackSyncTimeout`.

### 7.4 TLS, stats

`TransportConfig::serverTls` and `clientTls` are `TlsConfig` (both disabled by default):

| `TlsConfig` field | Type | Default |
|---|---|---|
| `enabled` | `bool` | `false` |
| `defaultMode` | `TlsMode` | `None` |
| `certFile` / `keyFile` / `caFile` / `caPath` / `ciphers` / `alpn` | `std::string` | empty |
| `minVersion` | `int` | `0` (OpenSSL `TLS_method()` default) |
| `verifyPeer` | `bool` | `false` |
| `verifyDepth` | `int` | `4` |
| `verifyPeerNames` | `std::vector<std::string>` | empty (server role only) |
| `verifyPeerNameFlags` | `unsigned` (OpenSSL `X509_CHECK_FLAG_*` bitmask) | `kHttpsHostFlags` |

**`verifyPeer` meaning.** On `clientTls` it verifies the server certificate. On `serverTls` it requires AND verifies a client certificate: a client that presents no certificate, or one that does not chain to `caFile`/`caPath`, is rejected inside the server's TLS handshake (`onAccept` has already fired at TCP accept; the server session then closes with `TLSHandshake`, `onConnect` never fires, and `tlsFailures` is incremented). A CA file or path is mandatory with server `verifyPeer` (`initTls` fails otherwise). OpenSSL checks the client chain for the `ssl_client` purpose: if the leaf or an intermediate certificate carries an extendedKeyUsage extension, it must include `clientAuth`; if the leaf carries a keyUsage extension, it must include `digitalSignature` or `keyAgreement`. A certificate without these extensions is not restricted by them. Session resumption is supported with client-certificate verification on (TLS 1.2 session ID, TLS 1.2 ticket, TLS 1.3 ticket). In TLS 1.3 the client finishes its handshake before the server judges its certificate (RFC 8446 §4.4.2.4), so an iora client rejected by a server sees `onConnect` followed by a `TLSIO` close; in TLS 1.2 it sees a `TLSHandshake` close and no `onConnect`.

**`verifyPeerNames` — client-certificate name check (server role).** When `serverTls.verifyPeerNames` is non-empty, an accepted connection succeeds only if the client certificate matches at least one listed name. Empty (the default) means no name check, exactly as before.
- **Match rule.** OpenSSL compares each name with the certificate's subjectAltName dNSName entries (`X509_check_host`), case-insensitively. A certificate matches if any of its dNSNames matches any listed name. IP and URI SANs never match. With the provided constants (`kHttpsHostFlags`, `kSipHostFlags`, `kSipHostFlagsAllowWildcards`, which all set `X509_CHECK_FLAG_NEVER_CHECK_SUBJECT`) the CN is never used; a custom bitmask without that flag lets OpenSSL fall back to the CN of a certificate that has no dNSName SAN, and a bitmask that also sets `X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT` makes OpenSSL check the CN even when dNSName SANs are present. Each name is compared as written: write it without a trailing dot (unlike `TlsClientOptions::verifyName`, a trailing `.` is not removed), and write an internationalized name as an A-label (`xn--...`). `verifyPeerNameFlags` sets the wildcard rule: the default `kHttpsHostFlags` (the generic RFC 9525 rule) lets a full-label wildcard SAN such as `*.example.com` cover exactly one left-most label and rejects partial wildcards; `kSipHostFlags` rejects every wildcard SAN (RFC 5922 §7.2); `kSipHostFlagsAllowWildcards` accepts full and partial wildcard SANs.
- **When it runs.** The names are set on each new server `SSL_CTX` (in `start()` and at a certificate reload), and every accepted connection inherits them. The check runs inside the TLS handshake, together with the chain check. A rejected client is handled like any other server-side handshake failure: `onAccept` has fired, `onConnect` and `onData` never fire, the session closes with `TLSHandshake` (`sysErrno` 0), and `tlsFailures` is incremented. Session resumption still works for a matching client.
- **Close message.** When names are set and certificate verification failed, the close message ends with `(client certificate: <reason>)`, where `<reason>` is `X509_verify_cert_error_string` of the verify result — for example `hostname mismatch`. OpenSSL reports only the first verify error. It checks the issuer chain and the certificate purpose before the name, so a client from another CA or one without `clientAuth` reports that error instead of `hostname mismatch`. It checks validity dates and signatures after the name, so an expired certificate whose name also does not match reports `hostname mismatch`; after the name is fixed, the next attempt reports `certificate has expired`. A client that presents no certificate gets no suffix. Client-role (outbound) failures never get the suffix.
- **Config errors.** These checks run only when the server TLS context is built, first in `start()` (`serverTls.enabled` and `serverTls.defaultMode == TlsMode::Server`). Without that context the engine accepts no TLS connection, so the list is ignored and is not checked. `start()` fails with `TransportError::Config`, and the message names `serverTls.verifyPeerNames`, when names are set without `verifyPeer`, or when an entry is empty, starts with `.`, contains `*`, or is refused by OpenSSL (for example an embedded NUL). Entry errors name the index, e.g. `serverTls.verifyPeerNames[1] contains '*'`. A leading `.` is refused because OpenSSL would then accept a certificate for any sub-domain of the name, at any depth. A `*` is refused because OpenSSL does not treat a `*` in a listed name as a pattern: it matches it as a plain character, so the entry `*.example.com` would accept a certificate whose SAN is the wildcard `*.example.com`, even with `kSipHostFlags`, which rejects wildcard SANs.
- `verifyPeerNames` on `clientTls` has no effect: outbound identity is per connection (`TlsClientOptions::verifyName`).

**`alpn` — protocol names.** A list of names, separated by `;`, for example `h2;http/1.1`. Empty means no ALPN. Write no spaces: a space becomes part of the name. Names are compared byte for byte, so upper and lower case count. An empty name, or one longer than 255 bytes, is left out without an error. `Transport` has no call that gives the chosen name.
- **Client role.** The names are offered to the server in this order. The connection also succeeds when the server answers without a name.
- **Server role.** The server answers with exactly one name: the first name of its own list that the client also offers (RFC 7301 §3.2). The order of the client does not matter. When the client offers ALPN but no name is common, the server ends the handshake with the alert `no_application_protocol`. A client that offers no ALPN is accepted.

**Certificate reload — `Transport::reloadTlsCertificates()`.** A running TCP/TLS transport takes a renewed certificate without a restart:

```cpp
// Lives as long as the transport.
std::chrono::system_clock::time_point endDate{};

// On a worker thread: once right after start(), then every few minutes.
const auto result = transport->reloadTlsCertificates();
if (result.isOk())
{
  endDate = result.value().notAfter;
}
else
{
  // Nothing was exchanged. result.error().message says why.
}
if (endDate < std::chrono::system_clock::now() + std::chrono::hours(24 * 10))
{
  // Warn: the certificate in use ends soon or has ended, or no call has succeeded yet.
}
```

- **What it does.** It reads the files that the configuration names (`certFile`, `keyFile`, `caFile`) again and builds new TLS contexts from them. Connections that are accepted or opened from then on use the new certificate. Open connections and running handshakes go on with the old one. The server and the client side change together, or neither does. Only `Transport` has this call: `HttpServer` and `WebSocketServer` still need a restart for a new certificate.
- **The answer.** `TlsReloadInfo` describes the certificate that is in use after the call: `changed`, `notAfter` and `leafPem` (the certificate without its chain). It is the server certificate; if the server side has none, the client certificate. If both sides have a certificate, the end date of the client certificate is not in the answer. When it comes from another file, watch that file yourself. `changed` is true when the server or the client side has a new certificate or a new chain; each changed side then gets one log line with its new and its old end date. An end date that the clock cannot hold (after 2262) is given as `time_point::max()`.
- **Unchanged files.** The answer is a success with `changed == false`, no log line is written, and nothing is exchanged. So the call can be made as often as wanted. This is also the answer when the certificate in use has ended, so check the end date after every call.
- **Bad files.** A missing or unreadable file, a file cut inside a certificate or a key, a key that does not fit, a CA file that cannot be loaded, or a new certificate that has ended or is not valid yet: the call returns `TransportError::Config` with the reason, one warning is logged, and the old certificate stays in use. The next call tries again. An error holds no end date: keep the one from the last good answer, as in the example. Repair the files soon: a restart reads them too, and `start()` can then fail. `lastError()` and `onError` are not used.
- **Not checked.** The engine does not check whether a new certificate suits your peers: its names, its kind of key (RSA or ECDSA), its purpose (extendedKeyUsage), and whether its intermediate certificates are complete (§10) and valid. A certificate that ends earlier than the old one is accepted too. With a wrong certificate the call succeeds, and new connections fail later. Check at least the names, for example with `X509_check_host` on `leafPem`.
- **Other errors, without a log line.** `Config` "engine not running" (before `start()`, after `stop()`, and while `start()` runs), "no certificate on this engine", and "no TLS on this engine" (UDP); `ShuttingDown` when the engine stops during the call or the exchange cannot be queued.
- **CA files.** `caFile` and `caPath` are used only with `verifyPeer`. A new `caFile` alone is answered with `changed == false` and is not used until the next new certificate or a restart. But a `caFile` that cannot be loaded is an error at every call, also when the certificate is unchanged. `caPath` is different: OpenSSL searches this folder while it verifies a peer. A CA that is added there under its hash name needs no reload. A CA that was already found there stays trusted until the next new certificate or a restart. A missing folder gives no error.
- **Sessions.** A TLS session from before the exchange is not resumed. The client gets a full handshake with the new certificate.
- **Threads.** The call is thread-safe, also beside `start()` and `stop()`, and two calls run one after the other. It reads files on the thread of the caller: do not call it on the I/O thread or in a callback. It returns when the exchange is queued. A `connect()` after the call uses the new certificate; a connection that is accepted in the same moment can still get the old one.
- **The files.** `certFile` holds the certificate first and then its intermediate certificates; with certbot this is `fullchain.pem`, not `cert.pem`. Write each new file under a temporary name in the same folder and rename it, or switch links as certbot does. Certificate and key are two files, so a call between the two steps can find a pair that does not fit. It returns an error and logs one warning. This is harmless: the next call takes the new pair. Only an error that stays is a fault. The process needs read access at every call, not only at `start()`; with certbot to `live/` and to `archive/`, because `live/` holds only links. In a container, mount the folders and not a single file: after a rename, a single mounted file still shows the old content.

`TransportStats` snapshot fields (all counters start at `0`): `accepted`, `connected`, `closed`, `errors`, `tlsHandshakes`, `tlsFailures`, `bytesIn`, `bytesOut`, `epollWakeups`, `commands`, `gcRuns`, `gcClosedIdle`, `gcClosedAged`, `backpressureCloses` (`std::uint64_t`); `sessionsCurrent`, `sessionsPeak` (`std::size_t`); `batchingStats` (`std::optional<BatchProcessingStats>`).

### 7.5 Batching, rate limiting

| Field | Type | Default | Meaning |
|-------|------|---------|---------|
| `batching.enabled` | `bool` | `false` | Enable event batching in the I/O loop. |
| `batching.maxBatchSize` | `std::size_t` | `64` | Max events per batch. |
| `batching.maxBatchDelay` | `std::chrono::microseconds` | `100` | Max wait for a full batch (rounded up to a 1 ms floor by `epoll_wait`). |
| `batching.adaptiveThreshold` | `std::chrono::microseconds` | `50` | Processing-time threshold for adaptive sizing. |
| `batching.enableAdaptiveSizing` | `bool` | `true` | Adjust batch size with load. |
| `batching.loadFactor` | `double` | `0.75` | Target utilization for adaptive sizing. |
| `acceptRateLimit` | `double` | `0.0` | Max new connections/sec (global). `0` disables. |
| `perIpAcceptRateLimit` | `double` | `0.0` | Max new connections/sec per source IP. `0` disables. |
| `sendRateLimit` | `double` | `0.0` | Max bytes/sec per session. `0` disables. |

### 7.6 Factory presets

| Preset | Protocol | Key settings |
|--------|----------|-------------|
| `forSipTcp()` | TCP | `idleTimeout=3600s`, `tcpNoDelay=true`, `keepalive.enable=true`, `keepalive.idle=10`, `keepalive.interval=4`, `tcpUserTimeout=20s`, `maxPendingSyncOps=64`, `defaultSyncTimeout=32000ms`, `dscpValue=24` (CS3) |
| `forSipUdp()` | UDP | `idleTimeout=32s`, `maxSessions=10000`, `maxPendingSyncOps=64`, `defaultSyncTimeout=500ms`, `dscpValue=24` (CS3). **Note:** the 32 s idle is below a typical INVITE ring on a wildcard bind — raise it per §3.14 limitation (1) for wildcard UDP SIP. |
| `forHighThroughput()` | TCP | `batching.enabled=true`, `maxBatchSize=128`, `maxBatchDelay=200us`, `maxWriteQueue=4096`, `soRcvBuf=soSndBuf=262144` |
| `forLowLatency()` | TCP | `batching.enabled=false`, `tcpNoDelay=true`, `useEdgeTriggered=true`, `maxWriteQueue=256` |
| `minimal()` | TCP | All defaults (`TransportConfig{}`). |

---

## 8. API Reference

### 8.1 `ITransport`

```cpp
namespace iora::network
{

class ITransport
{
public:
  virtual ~ITransport() = default;

  // Lifecycle
  virtual StartResult start() = 0;
  virtual void stop() = 0;
  virtual bool isRunning() const = 0;
  virtual TransportErrorInfo lastError() const = 0;

  // Connection management
  virtual ListenResult addListener(const std::string &bindIp, std::uint16_t port,
                                   TlsMode tls = TlsMode::None) = 0;
  virtual ConnectResult connect(const std::string &host, std::uint16_t port,
                                TlsMode tls = TlsMode::None) = 0;
  virtual ConnectResult connect(const std::string &host, std::uint16_t port, TlsMode tls,
                                const TlsClientOptions &opts) = 0;
  virtual ConnectResult connectViaListener(ListenerId lid, const std::string &host,
                                           std::uint16_t port) = 0;
  virtual bool close(SessionId sid) = 0;

  // Async data
  virtual bool send(SessionId sid, iora::core::BufferView data) = 0;
  virtual void sendAsync(SessionId sid, iora::core::BufferView data,
                         SendCompleteCallback cb = nullptr) = 0;
  virtual bool send(SessionId sid, const void *data, std::size_t len);              // default
  virtual void sendAsync(SessionId sid, const void *data, std::size_t len,
                         SendCompleteCallback cb = nullptr);                         // default

  // Sync connect (primary overloads default to the kUseConfigSyncTimeout sentinel)
  virtual ConnectResult connectSync(const std::string &host, std::uint16_t port,
                                    TlsMode tls = TlsMode::None,
                                    std::chrono::milliseconds timeout =
                                      kUseConfigSyncTimeout) = 0;
  virtual ConnectResult connectSync(const std::string &host, std::uint16_t port, TlsMode tls,
                                    const TlsClientOptions &opts,
                                    std::chrono::milliseconds timeout =
                                      kUseConfigSyncTimeout) = 0;
  virtual ConnectResult connectSyncCancellable(const std::string &host, std::uint16_t port,
                                               CancellationToken &token,
                                               TlsMode tls = TlsMode::None,
                                               std::chrono::milliseconds timeout =
                                                 kFallbackSyncTimeout,
                                               const TlsClientOptions &opts = {});   // default

  // Sync data
  virtual SendResult sendSync(SessionId sid, iora::core::BufferView data,
                              std::chrono::milliseconds timeout =
                                kUseConfigSyncTimeout) = 0;
  virtual ReceiveResult receiveSync(SessionId sid, void *buffer, std::size_t &len,
                                    std::chrono::milliseconds timeout =
                                      kUseConfigSyncTimeout) = 0;
  virtual SendResult sendSyncCancellable(SessionId sid, iora::core::BufferView data,
                                         CancellationToken &token,
                                         std::chrono::milliseconds timeout =
                                           kFallbackSyncTimeout);                    // default
  virtual ReceiveResult receiveSyncCancellable(SessionId sid, void *buffer, std::size_t &len,
                                               CancellationToken &token,
                                               std::chrono::milliseconds timeout =
                                                 kFallbackSyncTimeout);              // default

  // Read modes
  virtual bool setReadMode(SessionId sid, ReadMode mode) = 0;
  virtual bool getReadMode(SessionId sid, ReadMode &mode) const = 0;

  // Callbacks
  virtual void onAccept(AcceptCallback cb) = 0;
  virtual void onConnect(ConnectCallback cb) = 0;
  virtual void onData(DataCallback cb) = 0;
  virtual void onClose(CloseCallback cb) = 0;
  virtual void onError(ErrorCallback cb) = 0;

  // Per-session observers
  virtual ObserverId observe(SessionId sid, CloseCallback cb) = 0;
  virtual bool unobserve(ObserverId id) = 0;

  // Session introspection
  virtual TransportAddress getListenerAddress(ListenerId lid) const = 0;
  virtual TransportAddress getLocalAddress(SessionId sid) const = 0;
  virtual TransportAddress getRemoteAddress(SessionId sid) const = 0;
  virtual void setSessionData(SessionId sid, void *data,
                              SessionCleanupCallback cleanup = nullptr) = 0;
  virtual void *getSessionData(SessionId sid) const = 0;

  // Stats
  virtual TransportStats getStats() const = 0;
  virtual Protocol getProtocol() const = 0;
};

} // namespace iora::network
```

### 8.2 `Transport`

```cpp
namespace iora::network
{

class Transport final : public ITransport,
                        public std::enable_shared_from_this<Transport>
{
private:
  struct PrivateTag {};   // passkey: ctors callable only by the factories
public:
  Transport(PrivateTag, TransportConfig config);
  Transport(PrivateTag, std::unique_ptr<detail::EngineBase> engine, TransportConfig config);
  ~Transport();

  Transport(Transport &&) = delete;              // shared-ownership only
  Transport &operator=(Transport &&) = delete;
  Transport(const Transport &) = delete;
  Transport &operator=(const Transport &) = delete;

  // The only public construction surface.
  static std::shared_ptr<Transport> tcp(TransportConfig config = {});
  static std::shared_ptr<Transport> udp(TransportConfig config = {});

  // Transport-specific accessor (NOT on ITransport): race-free I/O-thread query.
  bool isOnIoThread() const noexcept;

  // Transport-specific (NOT on ITransport): use renewed certificate files (§7.4).
  TlsReloadResult reloadTlsCertificates();

  // All ITransport methods overridden. `using ITransport::connect / connectSync /
  // send / sendAsync` keep the base overloads visible (no hiding).

private:
  static std::shared_ptr<Transport> withEngine(std::unique_ptr<detail::EngineBase> engine,
                                               TransportConfig config);   // DI/test seam
  friend struct iora::network::test::TransportEngineInjector;

  struct Impl;
  std::unique_ptr<Impl> _impl;
};

} // namespace iora::network
```

### 8.3 Type aliases, callback typedefs, and constants

```cpp
using SessionId  = std::uint64_t;
using ListenerId = std::uint64_t;
using ObserverId = std::uint64_t;
using ByteBuffer = std::vector<std::uint8_t>;
using MonoClock  = std::chrono::steady_clock;
using MonoTime   = std::chrono::time_point<MonoClock>;

using StartResult   = Result<void, TransportErrorInfo>;
using ListenResult  = Result<ListenerId, TransportErrorInfo>;
using ConnectResult = Result<SessionId, TransportErrorInfo>;
using SendResult    = Result<std::size_t, TransportErrorInfo>;
using ReceiveResult = Result<std::size_t, TransportErrorInfo>;

// Answer of Transport::reloadTlsCertificates() (§7.4).
struct TlsReloadInfo
{
  bool changed{false};
  std::chrono::system_clock::time_point notAfter{};
  std::string leafPem;
};
using TlsReloadResult = Result<TlsReloadInfo, TransportErrorInfo>;

using AcceptCallback         = std::function<void(SessionId, const TransportAddress &)>;
using ConnectCallback        = std::function<void(SessionId, const TransportAddress &)>;
using DataCallback           = std::function<void(SessionId, iora::core::BufferView,
                                                  std::chrono::steady_clock::time_point)>;
using CloseCallback          = std::function<void(SessionId, const TransportErrorInfo &)>;
using ErrorCallback          = std::function<void(TransportError, const std::string &)>;
using SendCompleteCallback   = std::function<void(SessionId, const SendResult &)>;
using SessionCleanupCallback = std::function<void(void *)>;

// Sync-op timeout sentinels.
static constexpr std::chrono::milliseconds kUseConfigSyncTimeout{-1};      // use config.defaultSyncTimeout
static constexpr std::chrono::milliseconds kFallbackSyncTimeout{30000};    // fixed 30 s fallback

// Host-verification bitmask constants (macro-free; no <openssl/*> needed by consumers).
static constexpr unsigned kHttpsHostFlags = 0x20u | 0x4u;   // RFC 9525: NEVER_CHECK_SUBJECT | NO_PARTIAL_WILDCARDS
static constexpr unsigned kSipHostFlags   = 0x2u | 0x20u;   // RFC 5922: NO_WILDCARDS | NEVER_CHECK_SUBJECT
```

---

## 9. Design Decisions

| Decision | Choice | Rationale |
|----------|--------|-----------|
| Single interface | `ITransport` implemented by `Transport`; engine behind `unique_ptr<EngineBase>` | One class, one interface, one config type. Engine selection is internal. |
| Legacy names retired | `UnifiedSharedTransport` (facade) and `SyncAsyncTransport` (sync wrapper) consolidated into `Transport`; `SharedTransport`/`SharedUdpTransport` renamed to the internal engines `TcpEngine`/`UdpEngine` (`network/detail/tcp_engine.hpp`, `udp_engine.hpp`) | None of the four names exists in `include/` any more (one stale doc comment at `detail/tcp_engine.hpp:470`, and a comment in `tests/network/iora_test_tcp_rapid_send.cpp`, still mention `SyncAsyncTransport`; **Open -- P2**, tracked `coding_trackers:tasks/iora/backlog/2026-09-24-21_stale-transport-comments-syncasynctransport-and-one-tu_P2.json`); code or notes using them map onto `Transport`. |
| Shared-ownership only (S-3) | `shared_ptr<Transport>` factories; move+copy deleted; `enable_shared_from_this` | Closes the C-1 concurrent-teardown UAF structurally -- a caller co-owns the transport for the call's duration. |
| Passkey ctors | Private `PrivateTag` gate | `make_shared` (single alloc, `enable_shared_from_this`-compatible) without a public constructor. |
| Zero-copy read path | `DataCallback` takes `BufferView` + `receiveTime` | Downstream parsing without a copy; `receiveTime` captured at the read on TCP and the UDP client path, at `onData` dispatch on the UDP listener path (§3.4 bullet; coarse RTP jitter only). |
| `Result<T,E>` for errors | All fallible ops return `Result<T, TransportErrorInfo>` | Composable, monadic error handling. |
| Individual callback setters | `onAccept(cb)`, `onConnect(cb)`, ... | Clearer API than one `Callbacks` struct; engines still use one struct internally. |
| `connectSync` wraps async connect (TCP + UDP) | Blocking connect + CV wait; global `onConnect` suppressed; UDP parks like TCP | The result goes to the blocking caller and the returned `sid` is guaranteed usable (no race with the send-time `sessionSendable` check). |
| Blocking `sendSync` | Register a completion op, park on a CV signalled by the engine's `SendCompleteCallback`, gated by `activeSends` | Honors `timeout`; forward-correct for an engine that defers completion. Current engines complete synchronously at enqueue. |
| Send validation (CF-H1) | Engines reject a send to an unknown or closed session (`sessionSendable`); both engines also admit a sid still connecting and buffer its data | A dropped-but-`true` send masked a dead connection from SIP RFC 3263 failover. Connect-then-send needs no `onConnect` round-trip; setup failures surface via `onClose` with a deterministic setup code. |
| Deterministic setup-close codes | Central relabel in `closeNow`; explicit `sysErrno`; connect timeout = `Connect`/`ETIMEDOUT` | A consumer can fail over on `Connect`/`TLSHandshake` (zero bytes sent) and tell a handshake timeout/abort from a verify failure without parsing message text. |
| Stream overflow closes | TCP/TLS ignore `closeOnBackpressure` | Dropping a queued payload silently corrupts a byte stream; closing surfaces the failure. |
| Split-header pattern | `transport.hpp` (light) + `transport_impl.hpp` (one TU) | No epoll/OpenSSL leakage into consumers. `transport_types.hpp` is OpenSSL-include-free. |
| Success-only accept/connect callbacks | No error parameter | Failed accepts are engine-internal; failed connects come via `onClose`/`onError`. |
| Single protocol per instance | Each `Transport` handles TCP, UDP, or TLS/TCP | SIP composes two transports; multi-protocol would add complexity with no clear benefit. |
| Presets on `TransportConfig` | `forSipTcp()`, etc. | Transport stays protocol-agnostic; use-case tuning is a config concern; factories never start or bind. |
| Data-only `TlsClientOptions` | `verifyName` + `x509HostFlags` + `checkName`, no OpenSSL type | Keeps `transport_types.hpp` includable by non-TLS TUs; `kHttpsHostFlags`/`kSipHostFlags` let callers avoid `<openssl/*>`. |
| DSCP at construction only, via shared helper | `config.dscpValue` applied at socket creation by `applyDscpToFd`; no per-session setter on the facade | One QoS knob; `IPV6_TCLASS`-primary + best-effort `IP_TOS` covers dual-stack mapped-IPv4 egress. One helper retired the byte-identical per-engine copies. |
| Sync-timeout sentinel | `kUseConfigSyncTimeout` default arg resolved to `config.defaultSyncTimeout` | Lets the SIP presets' tuned timeouts apply by default without the ops hardcoding 30 s and ignoring config. |
| Read gating at the fd level (C5) | `ReadMode::Disabled` calls `engine->setReadEnabled`; TCP removes `EPOLLIN`; UDP no-op | Avoids the wasted `recv()` syscalls a drop-at-callback disable incurred on TCP; UDP's shared socket cannot gate a single session. |
| `getListenerAddress` distinct name | Not a `getLocalAddress` overload | `ListenerId` and `SessionId` are both `uint64_t`; overloads cannot be distinguished by typedef. |
| I/O-thread guard on identity alone | Not conjoined with `isRunning()` | Still fires during `shutdownDrain` (running false, callback executing); `isOnIoThread()` is the non-throwing query. |
| Four-counter teardown handshake | `activeReceives`/`activeConnects`/`activeFlushes`/`activeSends` gate `~Impl` | No parked waiter/flusher/sender is freed out from under it (detailed in the sync-lifecycle deep dive). |

---

## 10. Known Limitations

| Limitation | Description | Status |
|------------|-------------|--------|
| **`sendSync` completion is enqueue-time for the current engines** | `sendSync` blocks until the engine's `SendCompleteCallback` fires, but the current TCP/UDP engines signal completion at the synchronous post-copy acceptance of the bytes (not wire transmission or a TLS flush), so it returns effectively immediately and the `timeout` rarely elapses. The parked-waiter machinery is forward-correct for a future engine that defers completion. | By design (current engines). |
| **A close queued before a send drops the send** | `sessionSendable` is checked on the caller thread; a close already queued (or a setup failure already in flight) ahead of the `Send` command drops it on the I/O thread after `send()` returned `true`. The loss is always reported by the session's `onClose`. | Accepted TOCTOU (closing it would need `_sessionRwMutex` held across enqueue and dispatch). |
| **Write-queue accounting is on the I/O thread** | `maxWriteQueue` is enforced when the I/O thread processes each `Send`, so a burst accepted by `send()` can exceed the cap before the overflow close is reported. | Tracked (backlog 2026-09-24-3). |
| **`sendSyncCancellable` post-enqueue cancel is advisory** | Because current-engine completion is immediate at enqueue, a `cancel()` observed after the bytes are accepted still returns after they are already queued and will be sent. | Consequence of the current engines' enqueue-time completion above. |
| **`ReadMode::Disabled` on UDP still incurs `recv()`** | UDP multiplexes many virtual sessions over one shared socket, so `setReadEnabled` cannot remove `EPOLLIN` for a single session; disabled UDP sessions still `recv()` and drop the data at the dispatch handler. TCP removes `EPOLLIN` and avoids the syscall. | By design (shared-socket UDP). |
| **Data that still waits can be lost when a TCP/TLS connection closes** | The engine reads about 64 KB from one connection and then runs commands and other sessions. If the connection closes while more than that waits, the rest is dropped. This happens when the application, `stop()` or an engine limit closes it, or when a send fails because the peer has closed or reset the connection. If only the peer closes, nothing is lost: the engine reads to the end of the data first. | Accepted: it needs more than 64 KB of unread data and a close at the same moment. |
| **TLS messages without data do not count toward the read limit** | OpenSSL handles them (for example key updates) inside one `SSL_read` call. A peer that finished the TLS handshake and sends only those without a pause can hold the I/O thread. | Accepted. |
| **Sends wait while a later TLS handshake is open** | After the first handshake OpenSSL can go back into one (key update, renegotiation). Until that handshake is complete it takes no data, so `send()` only fills the write queue. If the peer never completes it, the connection ends with `idleTimeout`, with `writeStallTimeout` if it is set, or when the queue is full (`maxWriteQueue`). | By design of TLS. |
| **`ReadMode::Disabled` and a TLS 1.2 renegotiation (client side)** | If the application switches reading off during a renegotiation and then sends, and data of the server arrives before its handshake answer, the connection closes and that data is lost. | Accepted: to avoid it, the engine would have to read although reading is off. |
| **`BufferOverflow` is terminal per session** | Once a `Sync`-mode append exceeds `maxSyncReceiveBuffer`, the buffer's overflow flag is set and never cleared (dropped bytes corrupt the stream irrecoverably); a retry re-reports `BufferOverflow`. The caller **must** close the session. | By design (N-2). |
| **`maxSessions == 0` leaves per-session receive memory unbounded on a stream transport** | `maxSessions` is the only bound on aggregate per-session receive memory; `0` (the default) means the effective ceiling is the process fd limit. Set it explicitly on untrusted stream transports. The limit then also refuses your own outgoing connects, because both kinds share one count. | By design; document + set per deployment. |
| **A certificate file cut between two certificates is loaded** | `reloadTlsCertificates()` and `start()` accept a file that ends exactly between two certificates, because it is a complete, shorter chain. New connections then lack the intermediate certificate, and a peer that does not know it refuses them. The next reload with the whole file repairs it. | By design: a chain can be shorter on purpose. Write files with a rename (§7.4). |
| **`IoResult` alias not defined** | `using IoResult = Result<void, TransportErrorInfo>` is deferred because the legacy `IoResult` struct still exists in `transport_types.hpp` (used only by `TcpEngine::lastFatalError()`). | Future: add when the legacy struct is removed. |
| **Batching stats are not thread-safe** | `BatchProcessingStats` fields are plain integers; a `getStats()` read while the I/O thread updates them can tear. Suitable for monitoring only. | Accept: monitoring-only, never used for synchronization. |
| **Batching delay floors at 1 ms** | `epoll_wait` has millisecond granularity, so a sub-millisecond `maxBatchDelay` rounds up to 1 ms. | Accept: `epoll_wait` limitation; `io_uring` would be needed for microsecond precision. |
| **UDP wildcard reply source — residual gaps** | On a `0.0.0.0`/`::` bind the reply source is pinned to the request's local (§3.14), but: originated requests and the reopen-after-reap reply are now pinnable via the 4-arg `connectViaListener` preferred-source (`iora/2026-10-04-1`, done; the consumer wiring is `iora_sip/2026-10-04-8`); an UNSEEDED via still uses the kernel source until adopted; an app selecting the UDP session by remote address alone can still mis-pin a multi-local peer; IPv6 link-local/anycast edge cases. `getLocalAddress()` returns the captured local unmapped (`iora/2026-10-04-2`, done). See §3.14 for the full list. | Partly tracked: `iora_sip/2026-10-04-1` (SIP selection); originated/reopen source pin `iora/2026-10-04-1` (done) + consumer `iora_sip/2026-10-04-8` IPv6 link-local/anycast is the only untracked item. |
