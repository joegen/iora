// © Joegen Baclor. All rights reserved.
// Unauthorized use, reproduction, distribution, or modification
// of this library in any form is strictly prohibited.

/// \file MockDnsServer.hpp
/// \brief Advanced mock DNS server for comprehensive DNS client testing
///
/// This provides wire-level DNS message testing with:
/// - Real DNS wire-format responses (including compression, pointers, RDATA)
/// - UDP/TCP network behavior simulation (truncation, fallback, fragmentation)
/// - SOA negative responses with proper RFC 2308 encoding
/// - Pointer compression edge cases and malicious sequences
/// - Raw byte injection and partial frame control
/// - Deterministic RNG hooks for weighted SRV selection testing

#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <memory>
#include <cstring>
#include <iostream>
#include <mutex>
#include <queue>
#include <random>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

/// \brief Advanced mock DNS server for comprehensive testing
class MockDnsServer
{
public:
  /// \brief DNS wire-format response data
  struct WireResponse
  {
    std::vector<std::uint8_t> data;
    bool isTruncated{false};             // Set TC bit for UDP responses
    bool forceInvalidCompression{false}; // Inject malicious compression
    std::chrono::milliseconds delay{0};  // Response delay
    bool shouldTimeout{false};           // Force timeout
    bool shouldDrop{false};              // Drop packet (no response)
  };

  /// \brief TCP frame fragmentation control
  struct TcpFragmentation
  {
    std::vector<std::vector<std::uint8_t>> fragments; // Ordered fragments
    std::vector<std::chrono::milliseconds> delays;    // Delay between fragments
    bool incomplete{false};                           // Leave final fragment unset
  };

  /// \brief DNS query record for structured responses (legacy compatibility)
  struct DnsRecord
  {
    std::string name;
    std::string type; // A, AAAA, SRV, NAPTR, SOA, CNAME, MX, TXT
    std::string value;
    std::uint32_t ttl{3600};
    std::uint16_t priority{0}; // For SRV/MX records
    std::uint16_t weight{0};   // For SRV records
    std::uint16_t port{5060};  // For SRV records

    // SOA-specific fields for negative caching tests
    std::string mname;            // SOA primary nameserver
    std::string rname;            // SOA responsible person
    std::uint32_t serial{1};      // SOA serial
    std::uint32_t refresh{3600};  // SOA refresh
    std::uint32_t retry{1800};    // SOA retry
    std::uint32_t expire{604800}; // SOA expire
    std::uint32_t minimum{86400}; // SOA minimum (negative cache TTL)

    // NAPTR-specific fields (RFC 3403) for service-discovery tests
    std::uint16_t naptrOrder{0};      // NAPTR ORDER
    std::uint16_t naptrPreference{0}; // NAPTR PREFERENCE
    std::string naptrFlags;           // NAPTR FLAGS (e.g. "S", "A")
    std::string naptrService;         // NAPTR SERVICES (e.g. "SIP+D2U")
    std::string naptrRegexp;          // NAPTR REGEXP (usually empty for SIP)
    std::string naptrReplacement;     // NAPTR REPLACEMENT (SRV name or host)
  };

  /// \brief Query behavior configuration
  struct QueryConfig
  {
    std::chrono::milliseconds delay{0};  // Network delay simulation
    bool shouldFail{false};              // Force query failure
    bool shouldTimeout{false};           // Force query timeout
    bool shouldTruncate{false};          // Force UDP truncation (TC=1)
    bool shouldFragmentTcp{false};       // Fragment TCP response
    bool useWireFormat{false};           // Use raw wire response
    bool enableCompression{true};        // Enable name compression
    bool injectMaliciousPointers{false}; // Test pointer loop handling
    bool shouldReturnNodata{false};      // RFC 2308 NODATA (NOERROR, 0 answers, SOA authority)
    bool shouldReturnNodataNoSoa{false}; // NODATA WITHOUT an SOA (must NOT be negative-cached)
    bool shouldRefuse{false};            // REFUSED (rcode 5) — server-local, triggers failover
    bool shouldReturnNotimp{false};      // NOTIMP (rcode 4) — server-local (NAPTR->direct-SRV Q5)
    bool shouldReturnFormerr{false};     // FORMERR (rcode 1) — server-local
    bool shouldReturnReferral{false};    // NOERROR, 0 answers, NS-in-authority, NO SOA (RFC 2308
                                         // §2.2.1 referral — server-local, triggers failover)
    bool shouldReturnTruncatedEmpty{false}; // NOERROR, 0 answers, TC=1 (RFC 2181 §9: never
                                            // authoritative, never cached — server-local)
    bool shouldReturnLameEmpty{false};   // NOERROR, 0 answers, no SOA/NS, RA=0 AND AA=0 (lame /
                                         // non-recursive — server-local, must rotate)
    std::string cnameOnlyTarget;         // if non-empty: NOERROR answer = ONE CNAME to this target,
                                         // no RR of the queried type (CNAME-chain NODATA, RFC 2308
                                         // §2.2); cnameOnlyIncludeSoa controls the authority SOA
    bool cnameOnlyIncludeSoa{true};      // false -> CNAME-only with EMPTY authority (no SOA) -> the
                                         // target was not resolved, so the resolver must rotate (M-1)
    std::string cnameThenATarget;        // if non-empty: NOERROR answer = CNAME(qname->target) AND
    std::string cnameThenAAddr;          // A(target->this addr) — a chased CNAME, still a success
    bool shouldReturnNodataNsAndSoa{false}; // NOERROR/0-answers with BOTH NS and SOA in authority
                                            // (RFC 2308 §2.2.1 type-1 NODATA -> authoritative, stops)
    bool shouldReturnLameNxdomain{false};   // NXDOMAIN with RA=0 AND AA=0 (lame / non-recursive) —
                                            // not trustworthy absence, resolver must rotate (M-2)
    bool cnameOnlyTruncated{false};         // set TC=1 on the cnameOnly response (M-A: a truncated
                                            // CNAME-only+SOA must rotate, never be authoritative)
    bool shouldReturnNodataSoaInAdditional{false}; // NOERROR/0-answers, SOA in the ADDITIONAL section
                                            // only (RFC 2308 §3 violation) -> must NOT negatively
                                            // cache nor be authoritative (L-1)
    std::string answerAddrWithGlue;      // if non-empty: NOERROR answer = A(qname -> this addr),
                                         // authority NS, and ADDITIONAL glue A(glueOwner -> glueAddr)
                                         // — models a server that returns nameserver glue (F-1).
    std::string glueOwner;               // owner name of the additional-section glue A record
    std::string glueAddr;                // IPv4 of the additional-section glue A record
    std::string errorMessage;            // Custom error message
  };

  /// \brief RNG hook for deterministic testing
  using RngHook = std::function<std::uint32_t()>;

  /// \brief Mock DNS server configuration
  struct Config
  {
    std::uint16_t udpPort{0};                     // UDP server port
    std::uint16_t tcpPort{0};                     // TCP server port
    std::chrono::milliseconds defaultDelay{10};   // Default query delay
    std::chrono::milliseconds queryTimeout{5000}; // Query timeout
    bool enableLogging{false};                    // Enable query logging
    bool enableUdp{true};                         // Enable UDP server
    bool enableTcp{true};                         // Enable TCP server
    std::size_t maxUdpSize{512};                  // Max UDP response size
    std::size_t maxTcpFragmentSize{64};           // TCP fragment size for testing
  };

private:
  Config config_;
  std::atomic<bool> running_{false};

  // Server threads
  std::thread udpServerThread_;
  std::thread tcpServerThread_;

  // One thread per accepted TCP client. stop() joins them all, so none can touch *this after it.
  // clientsMutex_ is a leaf lock: no other lock is taken while it is held, and it is never taken
  // while another lock is held.
  std::mutex clientsMutex_;
  std::vector<std::thread> clientThreads_;
  std::unordered_set<int> clientFds_;

  // Socket handles. Written only before the server threads start and after they are joined.
  int udpSocket_{-1};
  int tcpSocket_{-1};

  // DNS records and wire responses
  mutable std::mutex recordsMutex_;
  std::unordered_map<std::string, std::vector<DnsRecord>> records_;
  std::unordered_map<std::string, WireResponse> wireResponses_;
  std::unordered_map<std::string, TcpFragmentation> tcpFragments_;
  std::unordered_map<std::string, QueryConfig> queryConfigs_;
  // Per-(name,type) overrides, checked BEFORE the name-only map so a test can,
  // e.g., time out only the AAAA query for a name whose A query still succeeds
  // (RFC 3263 dual-stack partial-results regression, tracker 2026-09-24-29).
  // Key = name + '\x1f' + uppercase type string ("A"/"AAAA"/"SRV"/...).
  std::unordered_map<std::string, QueryConfig> queryConfigsByType_;

  // Query logging and statistics
  mutable std::mutex logMutex_;
  mutable std::vector<std::string> queryLog_;
  std::atomic<std::uint64_t> udpQueryCount_{0};
  std::atomic<std::uint64_t> tcpQueryCount_{0};
  std::atomic<std::uint64_t> truncatedCount_{0};

  // RNG control for testing
  mutable std::mutex rngMutex_;
  RngHook rngHook_;
  mutable std::mt19937 defaultRng_;

  // Name compression dictionary for wire format responses
  mutable std::unordered_map<std::string, std::uint16_t> compressionTable_;

public:
  MockDnsServer() : config_({}), defaultRng_(std::random_device{}()) {}

  explicit MockDnsServer(const Config &config)
      : config_(config), defaultRng_(std::random_device{}())
  {
  }

  ~MockDnsServer() { stop(); }

  /// \brief Start the mock DNS server with real UDP/TCP sockets
  bool start()
  {
    if (running_.exchange(true))
    {
      return false; // Already running
    }

    try
    {
      if (config_.enableUdp)
      {
        startUdpServer();
        udpServerThread_ = std::thread([this]() { udpServerLoop(); });
      }

      if (config_.enableTcp)
      {
        startTcpServer();
        tcpServerThread_ = std::thread([this]() { tcpServerLoop(); });
      }

      // Wait for servers to initialize
      std::this_thread::sleep_for(std::chrono::milliseconds(100));

      if (config_.enableLogging)
      {
        logQuery("MockDnsServer started - UDP:" + std::to_string(config_.udpPort) +
                 " TCP:" + std::to_string(config_.tcpPort));
      }

      return true;
    }
    catch (const std::exception &e)
    {
      std::cerr << "MockDnsServer: start failed: " << e.what() << std::endl;
      if (config_.enableLogging)
      {
        logQuery("Failed to start MockDnsServer: " + std::string(e.what()));
      }
      // The UDP thread can already run when the TCP bind fails: stop and join it, or the
      // destructor of a joinable std::thread would call std::terminate.
      stop();
      return false;
    }
  }

  /// \brief Stop the mock DNS server
  void stop()
  {
    if (running_.exchange(false))
    {
      // Wake the server threads. The sockets are closed only after the joins: a closed number can
      // be reused by another thread while a server thread still reads it.
      if (udpSocket_ >= 0)
      {
        shutdown(udpSocket_, SHUT_RDWR); // Force wake up recvfrom
      }

      if (tcpSocket_ >= 0)
      {
        shutdown(tcpSocket_, SHUT_RDWR); // Force wake up accept
      }

      if (udpServerThread_.joinable())
      {
        udpServerThread_.join();
      }

      if (tcpServerThread_.joinable())
      {
        tcpServerThread_.join();
      }

      joinClientThreads(); // the accept thread has ended, so no new client can start

      if (udpSocket_ >= 0)
      {
        close(udpSocket_);
        udpSocket_ = -1;
      }

      if (tcpSocket_ >= 0)
      {
        close(tcpSocket_);
        tcpSocket_ = -1;
      }

      if (config_.enableLogging)
      {
        logQuery("MockDnsServer stopped");
      }
    }
  }

  /// \brief Set wire-format response for a query name
  void setWireResponse(const std::string &name, const WireResponse &response)
  {
    std::lock_guard<std::mutex> lock(recordsMutex_);
    wireResponses_[name] = response;
  }

  /// \brief Set TCP fragmentation for a query name
  void setTcpFragmentation(const std::string &name, const TcpFragmentation &fragmentation)
  {
    std::lock_guard<std::mutex> lock(recordsMutex_);
    tcpFragments_[name] = fragmentation;
  }

  /// \brief Add a DNS record
  void addRecord(const DnsRecord &record)
  {
    std::lock_guard<std::mutex> lock(recordsMutex_);
    records_[record.name].push_back(record);
  }

  /// \brief Add multiple DNS records for a name
  void addRecords(const std::string &name, const std::vector<DnsRecord> &recordList)
  {
    std::lock_guard<std::mutex> lock(recordsMutex_);
    for (const auto &record : recordList)
    {
      records_[name].push_back(record);
    }
  }

  /// \brief Configure query behavior for a specific name
  void configureQuery(const std::string &name, const QueryConfig &config)
  {
    std::lock_guard<std::mutex> lock(recordsMutex_);
    queryConfigs_[name] = config;
  }

  /// \brief Configure behavior for a specific (name, record-type) pair.
  /// Takes precedence over the name-only configureQuery() for that type.
  /// \param name Question name (e.g. "dual.example.com")
  /// \param type Uppercase record type string ("A", "AAAA", "SRV", "NAPTR", ...)
  /// \param config Query behavior to apply for that name+type only
  void configureQuery(const std::string &name, const std::string &type, const QueryConfig &config)
  {
    std::lock_guard<std::mutex> lock(recordsMutex_);
    queryConfigsByType_[name + "\x1f" + type] = config;
  }

  /// \brief Clear all DNS records
  void clearRecords()
  {
    std::lock_guard<std::mutex> lock(recordsMutex_);
    records_.clear();
    queryConfigs_.clear();
    queryConfigsByType_.clear();
  }

  /// \brief Get query log
  std::vector<std::string> getQueryLog() const
  {
    std::lock_guard<std::mutex> lock(logMutex_);
    return queryLog_;
  }

  /// \brief Clear query log
  void clearQueryLog()
  {
    std::lock_guard<std::mutex> lock(logMutex_);
    queryLog_.clear();
  }

  // =============================================================================
  // Statistics and Testing Support
  // =============================================================================

  /// \brief Get server statistics
  struct Stats
  {
    std::size_t totalRecords{0};
    std::uint64_t udpQueries{0};
    std::uint64_t tcpQueries{0};
    std::uint64_t truncatedResponses{0};
    bool isRunning{false};
    std::uint16_t udpPort{0};
    std::uint16_t tcpPort{0};
  };

  Stats getStats() const
  {
    std::lock_guard<std::mutex> lock(recordsMutex_);
    Stats stats;
    stats.isRunning = running_;
    stats.udpPort = config_.udpPort;
    stats.tcpPort = config_.tcpPort;
    stats.udpQueries = udpQueryCount_.load();
    stats.tcpQueries = tcpQueryCount_.load();
    stats.truncatedResponses = truncatedCount_.load();

    for (const auto &pair : records_)
    {
      stats.totalRecords += pair.second.size();
    }

    return stats;
  }

  // =============================================================================
  // Test Setup Helpers
  // =============================================================================

  /// \brief Setup common SIP DNS records for testing
  void setupCommonSipRecords()
  {
    // Standard SIP domain
    addRecord({"example.com", "A", "93.184.216.34", 3600, 0, 0, 5060});
    addRecord({"example.com", "SRV", "_sip._udp.example.com", 3600, 10, 5, 5060});

    // SIP proxy records
    addRecord({"proxy1.example.com", "A", "192.168.1.10", 3600, 0, 0, 5060});
    addRecord({"proxy2.example.com", "A", "192.168.1.11", 3600, 0, 0, 5060});

    // Load balancing SRV records with different weights
    addRecord({"loadbalance.example.com", "SRV", "_sip._udp.lb1.example.com", 3600, 10, 10, 5060});
    addRecord({"loadbalance.example.com", "SRV", "_sip._udp.lb2.example.com", 3600, 10, 20, 5060});
    addRecord({"lb1.example.com", "A", "10.0.1.1", 3600, 0, 0, 5060});
    addRecord({"lb2.example.com", "A", "10.0.1.2", 3600, 0, 0, 5060});

    // IPv6 records
    addRecord({"ipv6.example.com", "AAAA", "2001:db8::1", 3600, 0, 0, 5060});
  }

  /// \brief Setup wire-format testing scenarios
  void setupWireFormatTests()
  {
    // Truncated UDP response that triggers TCP fallback
    WireResponse truncatedResponse;
    truncatedResponse.isTruncated = true;
    truncatedResponse.data =
      generateWireResponse("truncated.example.com", 1,
                           {{"truncated.example.com", "A", "192.168.1.100", 3600}}, true, false);
    setWireResponse("truncated.example.com", truncatedResponse);

    // Response with malicious compression pointers
    WireResponse maliciousResponse;
    maliciousResponse.data = generateMaliciousResponse("pointer_loop");
    maliciousResponse.forceInvalidCompression = true;
    setWireResponse("malicious.example.com", maliciousResponse);

    // SOA record for negative caching
    DnsRecord soaRecord;
    soaRecord.name = "negative.example.com";
    soaRecord.type = "SOA";
    soaRecord.mname = "ns1.negative.example.com";
    soaRecord.rname = "admin.negative.example.com";
    soaRecord.minimum = 300; // 5-minute negative cache TTL
    WireResponse soaResponse;
    soaResponse.data = generateSoaResponse("negative.example.com", soaRecord);
    setWireResponse("negative.example.com", soaResponse);

    // TCP fragmentation test
    TcpFragmentation fragmentation;
    auto fullResponse =
      generateWireResponse("fragmented.example.com", 1,
                           {{"fragmented.example.com", "A", "192.168.1.200", 3600}}, true, false);

    // Split into small fragments
    size_t fragmentSize = config_.maxTcpFragmentSize;
    for (size_t i = 0; i < fullResponse.size(); i += fragmentSize)
    {
      size_t size = std::min(fragmentSize, fullResponse.size() - i);
      std::vector<std::uint8_t> fragment(fullResponse.begin() + i, fullResponse.begin() + i + size);
      fragmentation.fragments.push_back(fragment);
      fragmentation.delays.push_back(std::chrono::milliseconds(10));
    }
    setTcpFragmentation("fragmented.example.com", fragmentation);
  }

private:
  // =============================================================================
  // Server Implementation
  // =============================================================================

  void startUdpServer()
  {
    // The member is set only on success, so stop() never closes a number twice.
    const int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
    {
      throw std::runtime_error("Failed to create UDP socket");
    }

    // Allow address reuse
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(config_.udpPort);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0)
    {
      close(fd);
      throw std::runtime_error("Failed to bind UDP socket to port " +
                               std::to_string(config_.udpPort));
    }
    udpSocket_ = fd;
  }

  void startTcpServer()
  {
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
    {
      throw std::runtime_error("Failed to create TCP socket");
    }

    // Allow address reuse
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(config_.tcpPort);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0)
    {
      close(fd);
      throw std::runtime_error("Failed to bind TCP socket to port " +
                               std::to_string(config_.tcpPort));
    }

    if (listen(fd, 5) < 0)
    {
      close(fd);
      throw std::runtime_error("Failed to listen on TCP socket");
    }
    tcpSocket_ = fd;
  }

  void udpServerLoop()
  {
    std::vector<std::uint8_t> buffer(4096);
    struct sockaddr_in clientAddr{};
    socklen_t clientLen = sizeof(clientAddr);

    while (running_)
    {
      ssize_t received = recvfrom(udpSocket_, buffer.data(), buffer.size(), 0,
                                  (struct sockaddr *)&clientAddr, &clientLen);

      if (received <= 0) // 0: woken by stop()
      {
        if (received < 0 && running_) // Only log if not shutting down
        {
          if (config_.enableLogging)
          {
            logQuery("UDP recvfrom error: " + std::string(strerror(errno)));
          }
        }
        continue;
      }

      udpQueryCount_++;

      // Process DNS query and send response
      auto response = processDnsQuery(buffer.data(), received, false);
      if (!response.empty())
      {
        sendto(udpSocket_, response.data(), response.size(), 0, (struct sockaddr *)&clientAddr,
               clientLen);
      }
    }
  }

  void tcpServerLoop()
  {
    while (running_)
    {
      struct sockaddr_in clientAddr{};
      socklen_t clientLen = sizeof(clientAddr);

      int clientSocket = accept(tcpSocket_, (struct sockaddr *)&clientAddr, &clientLen);
      if (clientSocket < 0)
      {
        if (running_) // Only log if not shutting down
        {
          if (config_.enableLogging)
          {
            logQuery("TCP accept error: " + std::string(strerror(errno)));
          }
        }
        continue;
      }

      // Handle TCP client in separate thread to support concurrent connections
      std::lock_guard<std::mutex> lock(clientsMutex_);
      clientFds_.insert(clientSocket);
      clientThreads_.emplace_back(
        [this, clientSocket]()
        {
          handleTcpClient(clientSocket);
          releaseClient(clientSocket);
        });
    }
  }

  void releaseClient(int clientSocket)
  {
    {
      std::lock_guard<std::mutex> lock(clientsMutex_);
      clientFds_.erase(clientSocket);
    }
    close(clientSocket);
  }

  void joinClientThreads()
  {
    std::vector<std::thread> threads;
    {
      std::lock_guard<std::mutex> lock(clientsMutex_);
      for (int fd : clientFds_)
      {
        shutdown(fd, SHUT_RD); // wakes recv; a response in progress can still be sent
      }
      threads.swap(clientThreads_);
    }
    for (auto &thread : threads)
    {
      thread.join();
    }
  }

  void handleTcpClient(int clientSocket)
  {
    // TCP DNS messages are length-prefixed
    std::uint8_t lengthBytes[2];
    if (recv(clientSocket, lengthBytes, 2, MSG_WAITALL) != 2)
    {
      return;
    }

    std::uint16_t messageLength = (lengthBytes[0] << 8) | lengthBytes[1];
    if (messageLength == 0)
    {
      return;
    }

    std::vector<std::uint8_t> queryBuffer(messageLength);
    if (recv(clientSocket, queryBuffer.data(), messageLength, MSG_WAITALL) != messageLength)
    {
      return;
    }

    tcpQueryCount_++;

    // Process query and send response
    auto response = processDnsQuery(queryBuffer.data(), messageLength, true);
    if (!response.empty())
    {
      // Send length-prefixed response
      std::uint16_t responseLength = response.size();
      std::uint8_t lengthPrefix[2] = {static_cast<std::uint8_t>(responseLength >> 8),
                                      static_cast<std::uint8_t>(responseLength & 0xFF)};

      // MSG_NOSIGNAL: the client may be gone, and SIGPIPE would end the test process.
      send(clientSocket, lengthPrefix, 2, MSG_NOSIGNAL);
      send(clientSocket, response.data(), response.size(), MSG_NOSIGNAL);
    }
  }

  // =============================================================================
  // DNS Message Processing
  // =============================================================================

  std::vector<std::uint8_t> processDnsQuery(const std::uint8_t *data, size_t length, bool isTcp)
  {
    // Parse query (simplified - extract question name and type)
    if (length < 12)
      return {}; // Invalid DNS header

    // Extract query ID
    std::uint16_t queryId = (data[0] << 8) | data[1];

    // Parse question section
    size_t nameEndPos = 0;
    std::string questionName = parseQuestionName(data + 12, length - 12, &nameEndPos);

    if (questionName.empty())
    {
      return {};
    }

    // Extract query type (QTYPE) - it's right after the name
    size_t qtypePos = 12 + nameEndPos;
    if (qtypePos + 4 > length)
      return {}; // Need 4 bytes for QTYPE + QCLASS

    std::uint16_t queryType = (data[qtypePos] << 8) | data[qtypePos + 1];

    if (config_.enableLogging)
    {
      logQuery("DNS query: " + questionName + " type=" + std::to_string(queryType) + " via " +
               (isTcp ? "TCP" : "UDP"));
    }

    // A (name,type) or name-only QueryConfig is snapshotted under the lock below
    // and applied AFTER the lock is released (review L-c: never sleep or build a
    // response while holding recordsMutex_).
    bool haveConfig = false;
    QueryConfig queryConfig;

    // Check for configured wire response
    {
      std::lock_guard<std::mutex> lock(recordsMutex_);
      auto wireIt = wireResponses_.find(questionName);
      if (wireIt != wireResponses_.end())
      {
        const auto &wireResponse = wireIt->second;

        // Apply delay if configured
        if (wireResponse.delay.count() > 0)
        {
          std::this_thread::sleep_for(wireResponse.delay);
        }

        if (wireResponse.shouldTimeout || wireResponse.shouldDrop)
        {
          return {}; // No response
        }

        auto response = wireResponse.data;

        // Set correct query ID
        if (response.size() >= 2)
        {
          response[0] = static_cast<std::uint8_t>(queryId >> 8);
          response[1] = static_cast<std::uint8_t>(queryId & 0xFF);
        }

        // Handle truncation for UDP
        if (!isTcp && wireResponse.isTruncated)
        {
          truncatedCount_++;
          if (response.size() >= 2)
          {
            response[2] |= 0x02; // Set TC bit
          }
          // Truncate response to max UDP size
          if (response.size() > config_.maxUdpSize)
          {
            response.resize(config_.maxUdpSize);
          }
        }

        return response;
      }

      // Check for TCP fragmentation
      if (isTcp)
      {
        auto fragIt = tcpFragments_.find(questionName);
        if (fragIt != tcpFragments_.end())
        {
          // For now, return full response - fragmentation would be handled
          // at the socket send level in a real implementation
          const auto &frag = fragIt->second;
          if (!frag.fragments.empty())
          {
            // Combine all fragments
            std::vector<std::uint8_t> combined;
            for (const auto &fragment : frag.fragments)
            {
              combined.insert(combined.end(), fragment.begin(), fragment.end());
            }
            return combined;
          }
        }
      }

      // Snapshot any query-specific configuration. A (name,type) override takes
      // precedence over the name-only config so a test can inject per-type
      // behavior (e.g. AAAA-only timeout). Copy BY VALUE so it is applied after
      // the lock is released (review L-c).
      const std::string qtStr = queryTypeToString(queryType);
      if (!qtStr.empty())
      {
        auto byType = queryConfigsByType_.find(questionName + "\x1f" + qtStr);
        if (byType != queryConfigsByType_.end())
        {
          queryConfig = byType->second;
          haveConfig = true;
        }
      }
      if (!haveConfig)
      {
        auto configIt = queryConfigs_.find(questionName);
        if (configIt != queryConfigs_.end())
        {
          queryConfig = configIt->second;
          haveConfig = true;
        }
      }
    } // recordsMutex_ released here

    // Apply the snapshotted query config OUTSIDE recordsMutex_ (review L-c): the
    // delay sleep and the response builders must not run while holding the lock.
    if (haveConfig)
    {
      // Handle timeout (no response)
      if (queryConfig.shouldTimeout)
      {
        return {}; // No response (simulates timeout)
      }

      // Handle server failure (return SERVFAIL response)
      if (queryConfig.shouldFail)
      {
        return generateServfailResponse(queryId, questionName, queryType);
      }

      // REFUSED / NOTIMP / FORMERR — server-local error rcodes that trigger next-server
      // failover (tracker 2026-09-25-8). RA|rcode, no authority section (RFC 1035 §4.1.1).
      if (queryConfig.shouldRefuse)
      {
        return generateNegativeResponse(queryId, questionName, queryType, 0x85, /*includeSoa=*/false);
      }
      if (queryConfig.shouldReturnNotimp)
      {
        return generateNegativeResponse(queryId, questionName, queryType, 0x84, /*includeSoa=*/false);
      }
      if (queryConfig.shouldReturnFormerr)
      {
        return generateNegativeResponse(queryId, questionName, queryType, 0x81, /*includeSoa=*/false);
      }

      // Handle RFC 2308 NODATA (NOERROR, no answers, SOA in authority)
      if (queryConfig.shouldReturnNodata)
      {
        return generateNodataResponse(queryId, questionName, queryType);
      }

      // NODATA WITHOUT an SOA (RFC 2308 §5 negative-control: must NOT be cached)
      if (queryConfig.shouldReturnNodataNoSoa)
      {
        return generateNodataResponse(queryId, questionName, queryType, /*includeSoa=*/false);
      }

      // REFERRAL (RFC 2308 §2.2.1): NOERROR, 0 answers, an NS record in authority, no SOA. The
      // resolver's failover gate must treat this as SERVER-LOCAL (rotate to follow the referral),
      // distinct from a type-3 NODATA (empty authority) which is authoritative (tracker 2026-09-30-4 H-1).
      if (queryConfig.shouldReturnReferral)
      {
        return generateReferralResponse(queryId, questionName, queryType);
      }

      // TRUNCATED (TC=1) empty NOERROR — never authoritative, never cached (RFC 2181 §9 / F-3).
      if (queryConfig.shouldReturnTruncatedEmpty)
      {
        auto r = generateNegativeResponse(queryId, questionName, queryType, 0x80, /*includeSoa=*/false);
        r[2] |= 0x02; // set TC in flags byte 3 (QR|RD already set)
        return r;
      }

      // LAME / non-recursive empty NOERROR: no SOA, no NS, RA=0 AND AA=0 — not trustworthy evidence
      // of absence, so the resolver must rotate (tracker 2026-09-30-4 F-4).
      if (queryConfig.shouldReturnLameEmpty)
      {
        auto r = generateNegativeResponse(queryId, questionName, queryType, 0x00 /*rcode 0, RA=0*/,
                                          /*includeSoa=*/false);
        return r;
      }

      // CNAME-only NODATA (RFC 2308 §2.2): one CNAME in the answer, no RR of the queried type, plus
      // an authoritative SOA — a positive-looking response the resolver must classify as NODATA
      // (tracker 2026-09-30-4 F-7).
      if (!queryConfig.cnameOnlyTarget.empty())
      {
        auto r = generateCnameOnlyResponse(queryId, questionName, queryType,
                                           queryConfig.cnameOnlyTarget,
                                           queryConfig.cnameOnlyIncludeSoa);
        if (queryConfig.cnameOnlyTruncated)
        {
          r[2] |= 0x02; // set TC (M-A)
        }
        return r;
      }

      // NOERROR/0-answers with an SOA in the ADDITIONAL section only (never authority) — an RFC 2308
      // §3 violation the resolver must NOT treat as negative-cache evidence (L-1).
      if (queryConfig.shouldReturnNodataSoaInAdditional)
      {
        std::vector<std::uint8_t> r;
        appendHeaderAndQuestion(r, queryId, questionName, queryType, /*an=*/0, /*ns=*/0);
        r[11] = 1; // ARCOUNT=1
        appendSoaAuthority(r, questionName); // same SOA RR bytes, but counted in ADDITIONAL
        return r;
      }

      // CNAME chased to an A in the SAME answer -> a real positive answer (F-7 control).
      if (!queryConfig.cnameThenATarget.empty())
      {
        return generateCnameThenAResponse(queryId, questionName, queryConfig.cnameThenATarget,
                                          queryConfig.cnameThenAAddr);
      }

      // RFC 2308 §2.2.1 type-1 NODATA: NOERROR/0-answers with NS AND SOA in authority -> authoritative.
      if (queryConfig.shouldReturnNodataNsAndSoa)
      {
        return generateNodataNsAndSoaResponse(queryId, questionName, queryType);
      }

      // Lame NXDOMAIN: rcode 3 with RA=0 AND AA=0 -> not trustworthy absence, resolver rotates (M-2).
      if (queryConfig.shouldReturnLameNxdomain)
      {
        return generateNegativeResponse(queryId, questionName, queryType, 0x03 /*NXDOMAIN, RA=0*/,
                                        /*includeSoa=*/false);
      }

      // Answer A + authority NS + ADDITIONAL glue A (a different owner) — the resolver must return
      // ONLY the answer address, never the glue (RFC 2181 §5.4.1 / tracker 2026-09-30-4 F-1).
      if (!queryConfig.answerAddrWithGlue.empty())
      {
        return generateAnswerWithGlueResponse(queryId, questionName, queryConfig.answerAddrWithGlue,
                                              queryConfig.glueOwner, queryConfig.glueAddr);
      }

      // Apply delay only for successful responses
      if (queryConfig.delay.count() > 0)
      {
        std::this_thread::sleep_for(queryConfig.delay);
      }
    }

    // Fallback to structured record responses
    return generateStructuredResponse(queryId, questionName, queryType);
  }

  std::string parseQuestionName(const std::uint8_t *data, size_t length, size_t *endPos = nullptr)
  {
    // Simple DNS name parsing (no compression handling for queries)
    std::string name;
    size_t pos = 0;

    while (pos < length)
    {
      std::uint8_t labelLen = data[pos++];
      if (labelLen == 0)
      {
        if (endPos)
          *endPos = pos; // Set end position after null terminator
        break;           // End of name
      }

      if (pos + labelLen > length)
        return ""; // Invalid

      if (!name.empty())
        name += ".";
      name += std::string(reinterpret_cast<const char *>(data + pos), labelLen);
      pos += labelLen;
    }

    return name;
  }

  /// \brief Map a DNS QTYPE numeric code to its record-type string.
  /// Single source of truth shared by the per-(name,type) config lookup in
  /// processDnsQuery and by generateStructuredResponse (review M-c) so the two
  /// mappings cannot drift.
  static std::string queryTypeToString(std::uint16_t queryType)
  {
    switch (queryType)
    {
    case 1:
      return "A";
    case 28:
      return "AAAA";
    case 33:
      return "SRV";
    case 35:
      return "NAPTR";
    case 5:
      return "CNAME";
    case 15:
      return "MX";
    default:
      return "";
    }
  }

  std::vector<std::uint8_t> generateStructuredResponse(std::uint16_t queryId,
                                                       const std::string &questionName,
                                                       std::uint16_t queryType)
  {
    std::lock_guard<std::mutex> lock(recordsMutex_);

    auto recordIt = records_.find(questionName);
    if (recordIt == records_.end())
    {
      return generateNxdomainResponse(queryId, questionName, queryType);
    }

    // Filter records by type
    const auto &allRecords = recordIt->second;
    std::vector<DnsRecord> filteredRecords;

    // Map query type to record type string (shared helper — review M-c)
    const std::string typeStr = queryTypeToString(queryType);

    // Only include records matching the query type
    for (const auto &record : allRecords)
    {
      if (record.type == typeStr)
      {
        filteredRecords.push_back(record);
      }
    }

    if (filteredRecords.empty())
    {
      return generateNxdomainResponse(queryId, questionName, queryType);
    }

    return generateWireResponse(questionName, queryType, filteredRecords, true, false, queryId);
  }

  /// \brief Shared builder for NXDOMAIN / NODATA negative responses.
  /// \param rcodeByte flags byte 3: 0x83 = NXDOMAIN (RA + rcode 3), 0x80 = NOERROR
  ///        (RA, rcode 0 -> NODATA when ANCOUNT=0).
  /// \param includeSoa when true, appends an authority SOA (NSCOUNT=1) so the
  ///        response is negatively cacheable (RFC 2308 §5); when false, NSCOUNT=0
  ///        (a negative response WITHOUT an SOA — must NOT be negatively cached).
  std::vector<std::uint8_t> generateNegativeResponse(std::uint16_t queryId,
                                                     const std::string &questionName,
                                                     std::uint16_t queryType, std::uint8_t rcodeByte,
                                                     bool includeSoa)
  {
    std::vector<std::uint8_t> response;
    response.resize(12);
    response[0] = static_cast<std::uint8_t>(queryId >> 8);
    response[1] = static_cast<std::uint8_t>(queryId & 0xFF);
    response[2] = 0x81; // QR=1, RD=1
    response[3] = rcodeByte;

    // QDCOUNT=1, ANCOUNT=0, NSCOUNT=0-or-1, ARCOUNT=0
    response[4] = 0;
    response[5] = 1;
    response[6] = 0;
    response[7] = 0;
    response[8] = 0;
    response[9] = includeSoa ? 1 : 0;
    response[10] = 0;
    response[11] = 0;

    // Question section - echo the query
    encodeQuestionName(response, questionName);
    response.push_back((queryType >> 8) & 0xFF);
    response.push_back(queryType & 0xFF);
    response.push_back(0);
    response.push_back(1); // CLASS IN

    if (includeSoa)
    {
      // Authority SOA (drives the RFC 2308 negative-cache TTL)
      DnsRecord soaRecord;
      soaRecord.type = "SOA";
      soaRecord.name = questionName;
      soaRecord.mname = "ns1.example.com";
      soaRecord.rname = "admin.example.com";
      soaRecord.minimum = 300;

      auto soaData = generateSoaResponse(questionName, soaRecord);
      response.insert(response.end(), soaData.begin() + 12, soaData.end()); // Skip header
    }

    return response;
  }

  std::vector<std::uint8_t> generateNxdomainResponse(std::uint16_t queryId,
                                                     const std::string &questionName,
                                                     std::uint16_t queryType = 1)
  {
    return generateNegativeResponse(queryId, questionName, queryType, 0x83, /*includeSoa=*/true);
  }

  std::vector<std::uint8_t> generateNodataResponse(std::uint16_t queryId,
                                                   const std::string &questionName,
                                                   std::uint16_t queryType = 1,
                                                   bool includeSoa = true)
  {
    return generateNegativeResponse(queryId, questionName, queryType, 0x80, includeSoa);
  }

  std::vector<std::uint8_t> generateServfailResponse(std::uint16_t queryId,
                                                     const std::string &questionName,
                                                     std::uint16_t queryType = 1)
  {
    // SERVFAIL: 0x82 = RA | rcode 2, no authority section (RFC 1035 §4.1.1).
    return generateNegativeResponse(queryId, questionName, queryType, 0x82, /*includeSoa=*/false);
  }

  /// \brief REFERRAL: NOERROR, 0 answers, ONE NS record in the authority section, NO SOA
  ///        (RFC 2308 §2.2.1). Distinct from a type-3 NODATA (empty authority): the resolver
  ///        must treat a referral as server-local and rotate (tracker 2026-09-30-4 H-1).
  std::vector<std::uint8_t> generateReferralResponse(std::uint16_t queryId,
                                                     const std::string &questionName,
                                                     std::uint16_t queryType = 1)
  {
    std::vector<std::uint8_t> response;
    response.resize(12);
    response[0] = static_cast<std::uint8_t>(queryId >> 8);
    response[1] = static_cast<std::uint8_t>(queryId & 0xFF);
    response[2] = 0x81; // QR=1, RD=1
    response[3] = 0x80; // RA, rcode 0 (NOERROR)

    // QDCOUNT=1, ANCOUNT=0, NSCOUNT=1 (the NS referral), ARCOUNT=0
    response[4] = 0;
    response[5] = 1;
    response[6] = 0;
    response[7] = 0;
    response[8] = 0;
    response[9] = 1;
    response[10] = 0;
    response[11] = 0;

    // Question echo
    encodeQuestionName(response, questionName);
    response.push_back((queryType >> 8) & 0xFF);
    response.push_back(queryType & 0xFF);
    response.push_back(0);
    response.push_back(1); // CLASS IN

    // Authority NS record: NAME + TYPE(NS=2) + CLASS(IN=1) + TTL + RDLENGTH + RDATA(ns name).
    encodeQuestionName(response, questionName);
    response.push_back(0x00);
    response.push_back(0x02); // TYPE NS
    response.push_back(0x00);
    response.push_back(0x01); // CLASS IN
    response.push_back(0x00);
    response.push_back(0x00);
    response.push_back(0x0E);
    response.push_back(0x10); // TTL 3600
    std::size_t rdlengthPos = response.size();
    response.push_back(0x00);
    response.push_back(0x00); // RDLENGTH placeholder
    std::size_t rdataStart = response.size();
    encodeQuestionName(response, "ns1." + questionName); // NSDNAME
    std::size_t rdataLength = response.size() - rdataStart;
    response[rdlengthPos] = (rdataLength >> 8) & 0xFF;
    response[rdlengthPos + 1] = rdataLength & 0xFF;

    return response;
  }

  /// \brief CNAME-only NODATA (RFC 2308 §2.2): NOERROR, one CNAME answer to \p target, no RR of the
  ///        queried type, plus an authoritative SOA. isSuccess() is true (ANCOUNT>0) but the queried
  ///        type is absent — the resolver must classify this as NODATA (tracker 2026-09-30-4 F-7).
  // ---- shared wire-append helpers for the negative/edge builders (F-1/F-7/M-1 tests) ----

  /// \brief Append a domain-name RR (NAME + TYPE + IN + TTL 3600 + RDLENGTH-wrapped name rdata).
  void appendNameRr(std::vector<std::uint8_t> &r, const std::string &owner, std::uint8_t typeLo,
                    const std::string &rdataName)
  {
    encodeQuestionName(r, owner);
    r.push_back(0x00);
    r.push_back(typeLo);
    r.push_back(0x00);
    r.push_back(0x01); // CLASS IN
    r.push_back(0x00);
    r.push_back(0x00);
    r.push_back(0x0E);
    r.push_back(0x10); // TTL 3600
    std::size_t rdlenPos = r.size();
    r.push_back(0x00);
    r.push_back(0x00);
    std::size_t rdataStart = r.size();
    encodeQuestionName(r, rdataName);
    std::size_t rdlen = r.size() - rdataStart;
    r[rdlenPos] = (rdlen >> 8) & 0xFF;
    r[rdlenPos + 1] = rdlen & 0xFF;
  }
  void appendNsRr(std::vector<std::uint8_t> &r, const std::string &owner)
  {
    appendNameRr(r, owner, 0x02 /*NS*/, "ns1." + owner);
  }
  void appendCnameRr(std::vector<std::uint8_t> &r, const std::string &owner, const std::string &target)
  {
    appendNameRr(r, owner, 0x05 /*CNAME*/, target);
  }
  void appendSoaAuthority(std::vector<std::uint8_t> &r, const std::string &name)
  {
    DnsRecord soaRecord;
    soaRecord.type = "SOA";
    soaRecord.name = name;
    soaRecord.mname = "ns1.example.com";
    soaRecord.rname = "admin.example.com";
    soaRecord.minimum = 300;
    auto soaData = generateSoaResponse(name, soaRecord);
    r.insert(r.end(), soaData.begin() + 12, soaData.end()); // skip the 12-byte header
  }
  /// \brief Fill the 12-byte header + echo the question. Returns nothing; counts passed in.
  void appendHeaderAndQuestion(std::vector<std::uint8_t> &r, std::uint16_t queryId,
                               const std::string &questionName, std::uint16_t queryType,
                               std::uint16_t an, std::uint16_t ns)
  {
    r.resize(12);
    r[0] = static_cast<std::uint8_t>(queryId >> 8);
    r[1] = static_cast<std::uint8_t>(queryId & 0xFF);
    r[2] = 0x81; // QR=1, RD=1
    r[3] = 0x80; // RA, NOERROR
    r[4] = 0;
    r[5] = 1; // QDCOUNT=1
    r[6] = (an >> 8) & 0xFF;
    r[7] = an & 0xFF;
    r[8] = (ns >> 8) & 0xFF;
    r[9] = ns & 0xFF;
    r[10] = 0;
    r[11] = 0;
    encodeQuestionName(r, questionName);
    r.push_back((queryType >> 8) & 0xFF);
    r.push_back(queryType & 0xFF);
    r.push_back(0);
    r.push_back(1); // CLASS IN
  }

  std::vector<std::uint8_t> generateCnameOnlyResponse(std::uint16_t queryId,
                                                      const std::string &questionName,
                                                      std::uint16_t queryType,
                                                      const std::string &target, bool includeSoa)
  {
    std::vector<std::uint8_t> response;
    appendHeaderAndQuestion(response, queryId, questionName, queryType, /*an=*/1,
                            /*ns=*/includeSoa ? 1 : 0);
    appendCnameRr(response, questionName, target);
    if (includeSoa)
    {
      // SOA -> authoritative CNAME-chain NODATA + RFC 2308 §5 negative TTL. Without it, the CNAME
      // target was not resolved (empty authority) -> the resolver must rotate (M-1).
      appendSoaAuthority(response, questionName);
    }
    return response;
  }

  /// \brief NOERROR: CNAME(questionName->target) AND A(target->addr) in the SAME answer — a chased
  ///        CNAME that IS a positive answer (F-7 control: must still resolve).
  std::vector<std::uint8_t> generateCnameThenAResponse(std::uint16_t queryId,
                                                       const std::string &questionName,
                                                       const std::string &target,
                                                       const std::string &addr)
  {
    std::vector<std::uint8_t> response;
    appendHeaderAndQuestion(response, queryId, questionName, /*A*/ 1, /*an=*/2, /*ns=*/0);
    appendCnameRr(response, questionName, target);
    appendARecordRr(response, target, addr);
    return response;
  }

  /// \brief RFC 2308 §2.2.1 type-1 NODATA: NOERROR/0-answers with BOTH NS and SOA in authority —
  ///        authoritative (the SOA is the deciding marker), so the resolver must NOT rotate.
  std::vector<std::uint8_t> generateNodataNsAndSoaResponse(std::uint16_t queryId,
                                                           const std::string &questionName,
                                                           std::uint16_t queryType)
  {
    std::vector<std::uint8_t> response;
    appendHeaderAndQuestion(response, queryId, questionName, queryType, /*an=*/0, /*ns=*/2);
    appendNsRr(response, questionName);
    appendSoaAuthority(response, questionName);
    return response;
  }

  /// \brief Append an A-record RR (NAME + A/IN + TTL + 4-byte rdata) to \p response.
  static void appendARecordRr(std::vector<std::uint8_t> &response, const std::string &owner,
                              const std::string &ipv4)
  {
    // NAME
    {
      std::istringstream iss(owner);
      std::string label;
      while (std::getline(iss, label, '.'))
      {
        if (label.empty())
        {
          continue;
        }
        response.push_back(static_cast<std::uint8_t>(label.size()));
        response.insert(response.end(), label.begin(), label.end());
      }
      response.push_back(0);
    }
    response.push_back(0x00);
    response.push_back(0x01); // TYPE A
    response.push_back(0x00);
    response.push_back(0x01); // CLASS IN
    response.push_back(0x00);
    response.push_back(0x00);
    response.push_back(0x0E);
    response.push_back(0x10); // TTL 3600
    response.push_back(0x00);
    response.push_back(0x04); // RDLENGTH 4
    // RDATA: 4 octets of the dotted-quad
    std::istringstream iss(ipv4);
    std::string octet;
    int n = 0;
    while (std::getline(iss, octet, '.') && n < 4)
    {
      response.push_back(static_cast<std::uint8_t>(std::stoi(octet)));
      ++n;
    }
    while (n++ < 4)
    {
      response.push_back(0);
    }
  }

  /// \brief NOERROR: answer A(questionName->answerIp), authority NS, additional glue A(glueOwner->
  ///        glueIp). Models a recursive server that returns nameserver glue in the additional
  ///        section — which must NEVER be returned as the queried host's address (RFC 2181 §5.4.1 /
  ///        tracker 2026-09-30-4 F-1).
  std::vector<std::uint8_t> generateAnswerWithGlueResponse(std::uint16_t queryId,
                                                           const std::string &questionName,
                                                           const std::string &answerIp,
                                                           const std::string &glueOwner,
                                                           const std::string &glueIp)
  {
    const bool hasGlue = !glueOwner.empty() && !glueIp.empty();
    std::vector<std::uint8_t> response;
    response.resize(12);
    response[0] = static_cast<std::uint8_t>(queryId >> 8);
    response[1] = static_cast<std::uint8_t>(queryId & 0xFF);
    response[2] = 0x81; // QR=1, RD=1
    response[3] = 0x80; // RA, NOERROR
    response[4] = 0;
    response[5] = 1; // QDCOUNT=1
    response[6] = 0;
    response[7] = 1; // ANCOUNT=1 (the answer A)
    response[8] = 0;
    response[9] = 1; // NSCOUNT=1 (authority NS)
    response[10] = 0;
    response[11] = hasGlue ? 1 : 0; // ARCOUNT (glue A)

    // Question echo
    encodeQuestionName(response, questionName);
    response.push_back((1 >> 8) & 0xFF);
    response.push_back(1 & 0xFF); // QTYPE A
    response.push_back(0);
    response.push_back(1); // CLASS IN

    // Answer: the real A record for the queried name.
    appendARecordRr(response, questionName, answerIp);

    // Authority: an NS record (owner=questionName -> ns1.questionName).
    encodeQuestionName(response, questionName);
    response.push_back(0x00);
    response.push_back(0x02); // TYPE NS
    response.push_back(0x00);
    response.push_back(0x01); // CLASS IN
    response.push_back(0x00);
    response.push_back(0x00);
    response.push_back(0x0E);
    response.push_back(0x10); // TTL
    std::size_t nsRdlenPos = response.size();
    response.push_back(0x00);
    response.push_back(0x00);
    std::size_t nsRdataStart = response.size();
    encodeQuestionName(response, "ns1." + questionName);
    std::size_t nsRdlen = response.size() - nsRdataStart;
    response[nsRdlenPos] = (nsRdlen >> 8) & 0xFF;
    response[nsRdlenPos + 1] = nsRdlen & 0xFF;

    // Additional: glue A for a DIFFERENT owner (the nameserver) — must not become the answer.
    if (hasGlue)
    {
      appendARecordRr(response, glueOwner, glueIp);
    }

    return response;
  }

  void encodeQuestionName(std::vector<std::uint8_t> &buffer, const std::string &name)
  {
    // Root ("." or "") encodes to a single 0x00 label (the canonical wire form a
    // real server emits), NOT an empty-label byte followed by a terminator.
    if (name.empty() || name == ".")
    {
      buffer.push_back(0);
      return;
    }

    // Simple DNS name encoding. Skip empty labels (e.g. a trailing dot in an FQDN)
    // so they don't emit a stray zero-length label.
    std::istringstream iss(name);
    std::string label;

    while (std::getline(iss, label, '.'))
    {
      if (label.empty())
      {
        continue;
      }
      buffer.push_back(static_cast<std::uint8_t>(label.length()));
      buffer.insert(buffer.end(), label.begin(), label.end());
    }
    buffer.push_back(0); // End of name
  }

  void logQuery(const std::string &query) const
  {
    if (!config_.enableLogging)
      return;

    std::lock_guard<std::mutex> lock(logMutex_);
    queryLog_.push_back(query);
  }

  // =============================================================================
  // Wire Format Generation (Method Stubs - To Be Implemented)
  // =============================================================================

  std::vector<std::uint8_t>
  generateWireResponse(const std::string &queryName, std::uint16_t queryType,
                       const std::vector<DnsRecord> &records, bool enableCompression,
                       bool injectMaliciousPointers, std::uint16_t queryId = 0x1234)
  {
    std::vector<std::uint8_t> response;

    // DNS Header (12 bytes)
    response.resize(12);

    // Transaction ID (from query)
    response[0] = (queryId >> 8) & 0xFF;
    response[1] = queryId & 0xFF;

    // Flags: QR=1 (response), AA=1 (authoritative), RD=1 (recursion desired)
    response[2] = 0x85; // 10000101
    response[3] = 0x00; // No errors (RCODE = 0)

    // Question count
    response[4] = 0;
    response[5] = 1;

    // Answer count
    response[6] = 0;
    response[7] = static_cast<std::uint8_t>(records.size());

    // Authority and Additional counts (0)
    response[8] = response[9] = response[10] = response[11] = 0;

    // Question Section
    encodeQuestionName(response, queryName);

    // QTYPE (2 bytes)
    response.push_back((queryType >> 8) & 0xFF);
    response.push_back(queryType & 0xFF);

    // QCLASS (2 bytes) - IN = 1
    response.push_back(0x00);
    response.push_back(0x01);

    // Answer Section
    for (const auto &record : records)
    {
      // NAME - use compression pointer to question if same name
      if (enableCompression && record.name == queryName)
      {
        response.push_back(0xC0); // Compression pointer
        response.push_back(0x0C); // Offset to name in question (after header)
      }
      else
      {
        encodeQuestionName(response, record.name);
      }

      // TYPE
      std::uint16_t recordType = 1; // A record
      if (record.type == "AAAA")
        recordType = 28;
      else if (record.type == "CNAME")
        recordType = 5;
      else if (record.type == "MX")
        recordType = 15;
      else if (record.type == "SRV")
        recordType = 33;
      else if (record.type == "NAPTR")
        recordType = 35;

      response.push_back((recordType >> 8) & 0xFF);
      response.push_back(recordType & 0xFF);

      // CLASS (IN = 1)
      response.push_back(0x00);
      response.push_back(0x01);

      // TTL (4 bytes)
      std::uint32_t ttl = record.ttl;
      response.push_back((ttl >> 24) & 0xFF);
      response.push_back((ttl >> 16) & 0xFF);
      response.push_back((ttl >> 8) & 0xFF);
      response.push_back(ttl & 0xFF);

      // RDLENGTH and RDATA
      if (record.type == "A")
      {
        // IPv4 address (4 bytes)
        response.push_back(0x00);
        response.push_back(0x04); // RDLENGTH = 4

        // Parse IP address
        std::istringstream iss(record.value);
        std::string octet;
        while (std::getline(iss, octet, '.'))
        {
          response.push_back(static_cast<std::uint8_t>(std::stoi(octet)));
        }
      }
      else if (record.type == "AAAA")
      {
        // IPv6 address (16 bytes)
        response.push_back(0x00);
        response.push_back(0x10); // RDLENGTH = 16

        // Parse IPv6 address (simplified - hardcode common test addresses)
        if (record.value == "2001:db8::1")
        {
          std::vector<std::uint8_t> ipv6 = {0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
                                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01};
          response.insert(response.end(), ipv6.begin(), ipv6.end());
        }
        else if (record.value == "2001:db8::2")
        {
          std::vector<std::uint8_t> ipv6 = {0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
                                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02};
          response.insert(response.end(), ipv6.begin(), ipv6.end());
        }
        else
        {
          // Fallback for other IPv6 addresses - zero address
          for (int i = 0; i < 16; i++)
          {
            response.push_back(0x00);
          }
        }
      }
      else if (record.type == "SRV")
      {
        // SRV record: Priority(2) + Weight(2) + Port(2) + Target(variable)
        std::size_t rdlengthPos = response.size(); // Position of RDLENGTH field
        response.push_back(0x00);                  // RDLENGTH high byte (placeholder)
        response.push_back(0x00);                  // RDLENGTH low byte (placeholder)

        std::size_t rdataStart = response.size(); // Start of actual RDATA

        // Priority (2 bytes)
        response.push_back((record.priority >> 8) & 0xFF);
        response.push_back(record.priority & 0xFF);

        // Weight (2 bytes)
        response.push_back((record.weight >> 8) & 0xFF);
        response.push_back(record.weight & 0xFF);

        // Port (2 bytes)
        response.push_back((record.port >> 8) & 0xFF);
        response.push_back(record.port & 0xFF);

        // Target name
        encodeQuestionName(response, record.value);

        // Update RDLENGTH
        std::size_t rdataLength = response.size() - rdataStart;
        response[rdlengthPos] = (rdataLength >> 8) & 0xFF;
        response[rdlengthPos + 1] = rdataLength & 0xFF;
      }
      else if (record.type == "NAPTR")
      {
        // NAPTR RDATA (RFC 3403): ORDER(2) PREFERENCE(2) FLAGS(char-str)
        // SERVICES(char-str) REGEXP(char-str) REPLACEMENT(domain-name)
        std::size_t rdlengthPos = response.size();
        response.push_back(0x00); // RDLENGTH placeholder
        response.push_back(0x00);

        std::size_t rdataStart = response.size();

        response.push_back((record.naptrOrder >> 8) & 0xFF);
        response.push_back(record.naptrOrder & 0xFF);
        response.push_back((record.naptrPreference >> 8) & 0xFF);
        response.push_back(record.naptrPreference & 0xFF);

        // Character-strings: single length byte then bytes
        auto pushCharString = [&response](const std::string &s)
        {
          response.push_back(static_cast<std::uint8_t>(s.size()));
          response.insert(response.end(), s.begin(), s.end());
        };
        pushCharString(record.naptrFlags);
        pushCharString(record.naptrService);
        pushCharString(record.naptrRegexp);

        // REPLACEMENT is a domain-name (root "." if empty)
        if (record.naptrReplacement.empty() || record.naptrReplacement == ".")
        {
          response.push_back(0x00); // root label
        }
        else
        {
          encodeQuestionName(response, record.naptrReplacement);
        }

        std::size_t rdataLength = response.size() - rdataStart;
        response[rdlengthPos] = (rdataLength >> 8) & 0xFF;
        response[rdlengthPos + 1] = rdataLength & 0xFF;
      }
      else
      {
        // For other record types, encode as name
        std::size_t rdlengthPos = response.size(); // Position of RDLENGTH field
        response.push_back(0x00);                  // RDLENGTH high byte (placeholder)
        response.push_back(0x00);                  // RDLENGTH low byte (placeholder)

        std::size_t rdataStart = response.size(); // Start of actual RDATA

        encodeQuestionName(response, record.value);

        // Update RDLENGTH
        std::size_t rdataLength = response.size() - rdataStart;
        response[rdlengthPos] = (rdataLength >> 8) & 0xFF;
        response[rdlengthPos + 1] = rdataLength & 0xFF;
      }
    }

    return response;
  }

  std::vector<std::uint8_t> generateSoaResponse(const std::string &domain,
                                                const DnsRecord &soaRecord)
  {
    std::vector<std::uint8_t> response;
    response.resize(12); // DNS header placeholder

    // Authority record: NAME + TYPE + CLASS + TTL + RDLENGTH + RDATA

    // NAME (use compression pointer to question or encode full name)
    encodeQuestionName(response, domain);

    // TYPE: SOA = 6
    response.push_back(0x00);
    response.push_back(0x06);

    // CLASS: IN = 1
    response.push_back(0x00);
    response.push_back(0x01);

    // TTL (4 bytes)
    std::uint32_t ttl = soaRecord.ttl;
    response.push_back((ttl >> 24) & 0xFF);
    response.push_back((ttl >> 16) & 0xFF);
    response.push_back((ttl >> 8) & 0xFF);
    response.push_back(ttl & 0xFF);

    // SOA RDATA
    std::size_t rdlengthPos = response.size();
    response.push_back(0x00); // RDLENGTH placeholder
    response.push_back(0x00);

    std::size_t rdataStart = response.size();

    // MNAME (primary nameserver)
    encodeQuestionName(response, soaRecord.mname);

    // RNAME (responsible person)
    encodeQuestionName(response, soaRecord.rname);

    // Serial (4 bytes)
    std::uint32_t serial = soaRecord.serial;
    response.push_back((serial >> 24) & 0xFF);
    response.push_back((serial >> 16) & 0xFF);
    response.push_back((serial >> 8) & 0xFF);
    response.push_back(serial & 0xFF);

    // Refresh (4 bytes)
    std::uint32_t refresh = soaRecord.refresh;
    response.push_back((refresh >> 24) & 0xFF);
    response.push_back((refresh >> 16) & 0xFF);
    response.push_back((refresh >> 8) & 0xFF);
    response.push_back(refresh & 0xFF);

    // Retry (4 bytes)
    std::uint32_t retry = soaRecord.retry;
    response.push_back((retry >> 24) & 0xFF);
    response.push_back((retry >> 16) & 0xFF);
    response.push_back((retry >> 8) & 0xFF);
    response.push_back(retry & 0xFF);

    // Expire (4 bytes) - use refresh value as default
    response.push_back((refresh >> 24) & 0xFF);
    response.push_back((refresh >> 16) & 0xFF);
    response.push_back((refresh >> 8) & 0xFF);
    response.push_back(refresh & 0xFF);

    // Minimum TTL (4 bytes)
    std::uint32_t minimum = soaRecord.minimum;
    response.push_back((minimum >> 24) & 0xFF);
    response.push_back((minimum >> 16) & 0xFF);
    response.push_back((minimum >> 8) & 0xFF);
    response.push_back(minimum & 0xFF);

    // Update RDLENGTH
    std::size_t rdataLength = response.size() - rdataStart;
    response[rdlengthPos] = (rdataLength >> 8) & 0xFF;
    response[rdlengthPos + 1] = rdataLength & 0xFF;

    return response;
  }

  std::vector<std::uint8_t> generateMaliciousResponse(const std::string &maliciousType)
  {
    // TODO: Implement malicious response generation for robustness testing
    // Types: "pointer_loop", "invalid_compression", "buffer_overflow", etc.

    std::vector<std::uint8_t> response;

    if (maliciousType == "pointer_loop")
    {
      // Create a response with circular name compression pointers
      response.resize(20);
      // DNS header
      response[2] = 0x84; // Response flags

      // Question name with pointer loop: ptr -> ptr (circular)
      response[12] = 0xC0;
      response[13] = 0x0E; // Pointer to offset 14
      response[14] = 0xC0;
      response[15] = 0x0C; // Pointer to offset 12 (loop!)
    }

    return response;
  }
};