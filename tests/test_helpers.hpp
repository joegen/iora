// Copyright (c) 2025 Joegen Baclor
// SPDX-License-Identifier: MPL-2.0
//
// Shared test helpers for Iora test suite
// This file contains common utilities used across multiple test files

#pragma once

// Include the full iora header for now - tests need full access
#include "iora/iora.hpp"
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <ctime>
#include <dlfcn.h>
#include <filesystem>
#include <fstream>
#include <random>
#include <system_error>
#include <thread>
#include <unistd.h>

namespace iora::test
{

/// \brief Automatic logger initialization for tests
struct LoggerInit
{
  LoggerInit() { iora::core::Logger::setLevel(iora::core::Logger::Level::Debug); }
};

/// \brief Static logger initializer - call once per test executable
inline void initializeTestLogging()
{
  static LoggerInit init;
  (void)init; // Suppress unused variable warning
}

/// \brief Type alias for automatic service shutdown
using AutoServiceShutdown = iora::IoraService::AutoServiceShutdown;

/// \brief Calls IoraService::shutdown() at scope exit and swallows any exception.
/// Needs no service reference, so it is safe before init() and after a failed init().
struct ScopedShutdown
{
  ~ScopedShutdown()
  {
    try
    {
      iora::IoraService::shutdown();
    }
    catch (...)
    {
    }
  }
};

/// \brief Helper function to create IoraService from CLI-style arguments (DEPRECATED)
/// Use initServiceFromConfig() with Config objects instead
inline iora::IoraService &initServiceFromArgs(int argc, const char *args[])
{
  // Convert argc/argv to Config object
  iora::IoraService::Config config;

  for (int i = 1; i < argc; i++)
  {
    std::string arg = args[i];

    if (arg == "--port" && i + 1 < argc)
    {
      config.server.port = std::stoi(args[i + 1]);
      i++; // Skip the value
    }
    else if (arg == "--state-file" && i + 1 < argc)
    {
      config.state.file = args[i + 1];
      i++; // Skip the value
    }
    else if (arg == "--log-file" && i + 1 < argc)
    {
      config.log.file = args[i + 1];
      i++; // Skip the value
    }
    else if (arg == "--log-level" && i + 1 < argc)
    {
      config.log.level = args[i + 1];
      i++; // Skip the value
    }
    else if (arg == "--config" && i + 1 < argc)
    {
      config.configFile = args[i + 1];
      i++; // Skip the value
    }
  }

  iora::IoraService::init(config);
  return iora::IoraService::instanceRef();
}

/// \brief Helper function to create IoraService from Config object
inline void initServiceFromConfig(const iora::IoraService::Config &config)
{
  iora::IoraService::init(config);
}

/// \brief RAII helper for temporary test files
class TempFileManager
{
public:
  TempFileManager() = default;
  ~TempFileManager() { cleanup(); }

  void addFile(const std::string &filename) { _files.push_back(filename); }

  void cleanup()
  {
    for (const auto &file : _files)
    {
      std::remove(file.c_str());
    }
    _files.clear();
  }

private:
  std::vector<std::string> _files;
};

/// \brief Helper for testing with temporary directories
class TempDirManager
{
public:
  TempDirManager(const std::string &prefix = "iora_test_")
  {
    std::string buf = "/tmp/" + prefix + "XXXXXX";
    if (::mkdtemp(buf.data()) == nullptr)
    {
      throw std::system_error(errno, std::generic_category(), "TempDirManager: mkdtemp");
    }
    _dir = buf;
  }

  ~TempDirManager()
  {
    std::error_code ec;
    std::filesystem::remove_all(_dir, ec);
  }

  const std::string &path() const { return _dir; }
  std::string filePath(const std::string &filename) const { return _dir + "/" + filename; }

private:
  std::string _dir;
};

/// \brief Helper to wait for a condition with timeout
template <typename Predicate>
bool waitFor(Predicate pred, std::chrono::milliseconds timeout = std::chrono::milliseconds(5000))
{
  auto start = std::chrono::steady_clock::now();
  while (!pred())
  {
    if (std::chrono::steady_clock::now() - start > timeout)
    {
      return false;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  return true;
}

/// \brief Like waitFor, but yields between two looks instead of sleeping 10 ms: for a race that
/// would be over by then. Returns the last value of \p pred.
template <typename Predicate>
bool yieldUntil(Predicate pred, std::chrono::milliseconds timeout = std::chrono::seconds(10))
{
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  while (!pred())
  {
    if (std::chrono::steady_clock::now() >= deadline)
    {
      return pred();
    }
    std::this_thread::yield();
  }
  return true;
}

/// \brief Helper to generate random strings for testing
inline std::string generateRandomString(size_t length = 10)
{
  static const char charset[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  std::random_device rd;
  std::mt19937 gen(rd());
  std::uniform_int_distribution<> dis(0, sizeof(charset) - 2);

  std::string result;
  result.reserve(length);
  for (size_t i = 0; i < length; ++i)
  {
    result += charset[dis(gen)];
  }
  return result;
}

} // namespace iora::test