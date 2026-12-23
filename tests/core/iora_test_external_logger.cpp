// Copyright (c) 2025 Joegen Baclor
// SPDX-License-Identifier: MPL-2.0
//
// This file is part of Iora, which is licensed under the Mozilla Public
// License 2.0. See the LICENSE file or <https://www.mozilla.org/MPL/2.0/> for
// details.

#define CATCH_CONFIG_MAIN
#include "test_helpers.hpp"
#include <catch2/catch.hpp>

#include <algorithm>
#include <chrono>
#include <mutex>
#include <thread>
#include <string>
#include <vector>

namespace
{
struct LogCapture
{
  iora::core::Logger::Level level;
  std::string formattedMessage;
  std::string rawMessage;
};

std::vector<LogCapture> capturedLogs;
// The handler can be invoked concurrently by the async worker AND by a flush()
// on another thread (both drain the external-handler queue), so the shared
// vector must be synchronized — otherwise the two push_back calls race.
std::mutex capturedLogsMutex;

void externalLogHandler(iora::core::Logger::Level level, const std::string &formattedMessage,
                        const std::string &rawMessage)
{
  std::lock_guard<std::mutex> lock(capturedLogsMutex);
  capturedLogs.push_back({level, formattedMessage, rawMessage});
}
} // namespace

TEST_CASE("External log handler", "[logger][external]")
{
  capturedLogs.clear();

  SECTION("External handler receives logs")
  {
    // Register external handler
    iora::core::Logger::setExternalHandler(externalLogHandler);
    iora::core::Logger::setLevel(iora::core::Logger::Level::Debug);

    // Log some messages
    iora::core::Logger::info("Test info message");
    iora::core::Logger::warning("Test warning message");
    iora::core::Logger::error("Test error message");

    // Flush to ensure all messages are processed
    iora::core::Logger::flush();

    REQUIRE(capturedLogs.size() == 3);

    REQUIRE(capturedLogs[0].level == iora::core::Logger::Level::Info);
    REQUIRE(capturedLogs[0].rawMessage == "Test info message");
    REQUIRE(capturedLogs[0].formattedMessage.find("Test info message") != std::string::npos);
    REQUIRE(capturedLogs[0].formattedMessage.find("[INFO]") != std::string::npos);

    REQUIRE(capturedLogs[1].level == iora::core::Logger::Level::Warning);
    REQUIRE(capturedLogs[1].rawMessage == "Test warning message");

    REQUIRE(capturedLogs[2].level == iora::core::Logger::Level::Error);
    REQUIRE(capturedLogs[2].rawMessage == "Test error message");

    // Clear external handler
    iora::core::Logger::clearExternalHandler();
    capturedLogs.clear();
  }

  SECTION("External handler with async mode")
  {
    capturedLogs.clear();

    // Initialize with async mode
    iora::core::Logger::init(iora::core::Logger::Level::Debug, "", true);
    iora::core::Logger::setExternalHandler(externalLogHandler);

    // Log some messages
    iora::core::Logger::debug("Async debug message");
    iora::core::Logger::info("Async info message");

    // Flush then shutdown to ensure the async worker has fully completed
    // all handler invocations. flush() only drains the queue, but the
    // worker may still be mid-handler-call. shutdown() joins the worker
    // thread, guaranteeing all calls are done.
    iora::core::Logger::flush();
    iora::core::Logger::clearExternalHandler();
    iora::core::Logger::shutdown();

    REQUIRE(capturedLogs.size() == 2);
    // The worker and flush() can each deliver one message at the same time, so the order of the
    // two handler calls is not defined (docs: logger_external_handlers, "Concurrency").
    std::sort(capturedLogs.begin(), capturedLogs.end(),
              [](const LogCapture &a, const LogCapture &b) { return a.level < b.level; });
    REQUIRE(capturedLogs[0].level == iora::core::Logger::Level::Debug);
    REQUIRE(capturedLogs[0].rawMessage == "Async debug message");
    REQUIRE(capturedLogs[1].level == iora::core::Logger::Level::Info);
    REQUIRE(capturedLogs[1].rawMessage == "Async info message");

    capturedLogs.clear();
  }

  SECTION("Async mode without flush(): the worker delivers one thread's messages in order")
  {
    {
      std::lock_guard<std::mutex> lock(capturedLogsMutex);
      capturedLogs.clear();
    }
    iora::core::Logger::init(iora::core::Logger::Level::Debug, "", true);
    iora::core::Logger::setExternalHandler(externalLogHandler);

    constexpr std::size_t kMessages = 200;
    for (std::size_t i = 0; i < kMessages; ++i)
    {
      const std::string text = "ordered message " + std::to_string(i);
      if (i % 2 == 0)
      {
        iora::core::Logger::debug(text);
      }
      else
      {
        iora::core::Logger::info(text);
      }
    }

    // No flush() and no shutdown() before the checks: each would deliver next to the worker.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    std::vector<LogCapture> delivered;
    while (delivered.size() < kMessages && std::chrono::steady_clock::now() < deadline)
    {
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
      std::lock_guard<std::mutex> lock(capturedLogsMutex);
      delivered = capturedLogs;
    }
    iora::core::Logger::clearExternalHandler();
    iora::core::Logger::shutdown();

    REQUIRE(delivered.size() == kMessages);
    for (std::size_t i = 0; i < kMessages; ++i)
    {
      INFO("message " << i);
      REQUIRE(delivered[i].rawMessage == "ordered message " + std::to_string(i));
      REQUIRE(delivered[i].level == (i % 2 == 0 ? iora::core::Logger::Level::Debug
                                                : iora::core::Logger::Level::Info));
    }
    capturedLogs.clear();
  }

  SECTION("File logging disabled when external handler active")
  {
    capturedLogs.clear();

    // Initialize with file logging
    std::string testLogFile = "/tmp/test_external_handler.log";
    std::filesystem::remove(testLogFile); // Clean up any existing file

    iora::core::Logger::init(iora::core::Logger::Level::Info, testLogFile);

    // Log a message normally (should go to file)
    iora::core::Logger::info("Message before external handler");
    iora::core::Logger::flush();

    // Set external handler (should disable file logging)
    iora::core::Logger::setExternalHandler(externalLogHandler);

    // Log messages (should go to external handler only)
    iora::core::Logger::info("Message with external handler");
    iora::core::Logger::flush();

    // Verify external handler received the message
    REQUIRE(capturedLogs.size() == 1);
    REQUIRE(capturedLogs[0].rawMessage == "Message with external handler");

    // Clear external handler and clean up
    iora::core::Logger::clearExternalHandler();
    iora::core::Logger::shutdown();
    std::filesystem::remove(testLogFile);
    capturedLogs.clear();
  }
}