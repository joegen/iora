// Copyright (c) 2025 Joegen Baclor
// SPDX-License-Identifier: MPL-2.0
//
// This file is part of Iora, which is licensed under the Mozilla Public
// License 2.0. See the LICENSE file or <https://www.mozilla.org/MPL/2.0/> for
// details.

#pragma once

/// @file service_heartbeat.hpp
/// @brief A file that tells another program on the same machine that this service lives, and a file
/// with which that program can order maintenance.
///
/// Needs std::to_chars for double (g++ 11 or newer). iora.hpp does not include this header.

#include "iora/core/errno_utils.hpp"
#include "iora/core/logger.hpp"
#include "iora/parsers/json.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <exception>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

namespace iora
{
namespace core
{

/// \brief One number of a service.
struct HeartbeatNumber
{
  /// [a-z][a-z0-9_]{0,99}, not beginning with "service_". The name of a counter ends with "_total".
  std::string name;
  /// At most 5. Names as above, but not "service". Values: 1 to 128 printable ASCII characters
  /// without '"' and '\'.
  std::vector<std::pair<std::string, std::string>> labels;
  /// std::uint64_t: a counter, it only rises while the process lives (0 to 2^53).
  /// double: a gauge, any finite number. Give a gauge always as double: a std::size_t would become
  /// a counter without a warning.
  std::variant<std::uint64_t, double> value;
};

/// \brief What a service says about itself in one heartbeat.
struct HeartbeatContent
{
  /// The end of the maintenance that the service uses now. Empty: no maintenance.
  std::optional<std::chrono::steady_clock::time_point> maintenanceUntil;
  /// How much work would be lost by a stop now (0 to 2^53). Empty: not known.
  std::optional<std::uint64_t> activeWork;
  /// At most 500.
  std::vector<HeartbeatNumber> numbers;
};

namespace detail
{

constexpr std::uint64_t HEARTBEAT_MAX_INTEGER = std::uint64_t{1} << 53;
constexpr std::size_t HEARTBEAT_MAX_NUMBERS = 500;
constexpr std::size_t HEARTBEAT_MAX_BYTES = 65536;
constexpr std::int64_t HEARTBEAT_MAX_ORDER_MS = 60000;

inline bool isPrintableAscii(char c) { return c >= ' ' && c <= '~'; }

inline bool isLowerOrDigit(char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); }

/// [A-Za-z0-9][A-Za-z0-9_-]{0,63}
inline bool isHeartbeatServiceName(std::string_view name)
{
  const auto letterOrDigit = [](char c) { return isLowerOrDigit(c) || (c >= 'A' && c <= 'Z'); };
  return !name.empty() && name.size() <= 64 && letterOrDigit(name.front()) &&
         std::all_of(name.begin(), name.end(),
                     [&](char c) { return letterOrDigit(c) || c == '_' || c == '-'; });
}

/// The rule for the name of a number and of a label.
inline bool isHeartbeatNumberName(std::string_view name)
{
  return !name.empty() && name.size() <= 100 && name.front() >= 'a' && name.front() <= 'z' &&
         std::all_of(name.begin(), name.end(),
                     [](char c) { return isLowerOrDigit(c) || c == '_'; }) &&
         name.rfind("service_", 0) != 0;
}

inline bool isHeartbeatLabelValue(std::string_view value)
{
  return !value.empty() && value.size() <= 128 &&
         std::all_of(value.begin(), value.end(),
                     [](char c) { return isPrintableAscii(c) && c != '"' && c != '\\'; });
}

/// What is wrong with \p number on its own, or nullptr.
inline const char *heartbeatNumberFault(const HeartbeatNumber &number)
{
  if (!isHeartbeatNumberName(number.name))
  {
    return "wrong name";
  }
  if (const auto *counter = std::get_if<std::uint64_t>(&number.value))
  {
    constexpr std::string_view END = "_total";
    const std::string_view name = number.name;
    if (name.size() < END.size() || name.substr(name.size() - END.size()) != END)
    {
      return "the name of a counter must end with _total";
    }
    if (*counter > HEARTBEAT_MAX_INTEGER)
    {
      return "counter above 2^53";
    }
  }
  else if (!std::isfinite(std::get<double>(number.value)))
  {
    return "the value is not a finite number";
  }
  if (number.labels.size() > 5)
  {
    return "more than 5 labels";
  }
  std::set<std::string_view> names;
  for (const auto &[name, value] : number.labels)
  {
    if (!isHeartbeatNumberName(name) || name == "service")
    {
      return "wrong label name";
    }
    if (!names.insert(name).second)
    {
      return "the same label twice";
    }
    if (!isHeartbeatLabelValue(value))
    {
      return "wrong label value";
    }
  }
  return nullptr;
}

/// The shortest text that gives \p value again, with '.' in every locale.
inline std::string heartbeatGaugeText(double value)
{
  char text[32];
  const auto result = std::to_chars(text, text + sizeof(text), value);
  return std::string(text, result.ptr);
}

inline std::int64_t toMilliseconds(std::chrono::steady_clock::time_point time)
{
  return std::chrono::duration_cast<std::chrono::milliseconds>(time.time_since_epoch()).count();
}

/// \brief The end of the maintenance that an order file asks for, or nothing.
///
/// An order counts only for the process that took \p startedMs, and only when it ends after
/// \p nowMs and at most 60 s later. Everything else means: no maintenance.
inline std::optional<std::int64_t> orderedMaintenanceEnd(std::string_view text,
                                                         std::int64_t startedMs, std::int64_t nowMs)
{
  const auto parsed = parsers::Json::parse(text);
  if (!parsed.ok)
  {
    return std::nullopt;
  }
  // These comparisons are also false for another type: 1.0 is not 1.
  const parsers::Json &order = parsed.value;
  const parsers::Json &until = order["valid_until_ms"];
  const bool forThisProcess = order["format"] == 1 && order["order"] == "maintenance" &&
                              order["for_started_ms"] == parsers::Json(startedMs);
  if (!forThisProcess || !until.isInt())
  {
    return std::nullopt;
  }
  const std::int64_t untilMs = until.getInt();
  if (untilMs <= nowMs || untilMs - nowMs > HEARTBEAT_MAX_ORDER_MS)
  {
    return std::nullopt;
  }
  return untilMs;
}

/// What does not change between two rounds of one start().
struct HeartbeatIdentity
{
  std::string name;
  std::string version;
  std::int64_t startedMs{0};
};

/// \brief The text of the heartbeat file, without a line end.
///
/// \p reportFault is called with a name and a reason for each entry that is left out.
/// \throws std::length_error for more than 500 numbers or more than 65,536 bytes
inline std::string
heartbeatText(const HeartbeatIdentity &identity, std::int64_t writtenMs,
              const std::string &writtenUtc, const HeartbeatContent &content,
              const std::function<void(const std::string &, const char *)> &reportFault)
{
  // The source can need some time after it has read the end: then the maintenance may be over.
  const std::int64_t untilMs =
    content.maintenanceUntil ? toMilliseconds(*content.maintenanceUntil) : writtenMs;
  const bool maintenance = untilMs > writtenMs;

  std::string activeWork = "null";
  if (content.activeWork && *content.activeWork <= HEARTBEAT_MAX_INTEGER)
  {
    activeWork = std::to_string(*content.activeWork);
  }
  else if (content.activeWork)
  {
    reportFault("active_work", "above 2^53, written as not known");
  }

  std::string text = "{\"format\":1,\"name\":\"" + identity.name +
                     "\",\"version\":" + parsers::Json(identity.version).dump() +
                     ",\"started_ms\":" + std::to_string(identity.startedMs) +
                     ",\"written_ms\":" + std::to_string(writtenMs) + ",\"written_utc\":\"" +
                     writtenUtc + "\",\"state\":\"" + (maintenance ? "maintenance" : "normal") +
                     "\",\"maintenance_until_ms\":" +
                     (maintenance ? std::to_string(untilMs) : std::string("null")) +
                     ",\"active_work\":" + activeWork + ",\"numbers\":[";

  std::map<std::string, std::size_t> typeOfName;
  std::set<std::string> seen;
  std::size_t count = 0;
  for (const auto &number : content.numbers)
  {
    if (const char *fault = heartbeatNumberFault(number))
    {
      reportFault(number.name, fault);
      continue;
    }
    const std::size_t type = number.value.index();
    if (typeOfName.emplace(number.name, type).first->second != type)
    {
      reportFault(number.name, "the same name as a counter and as a gauge");
      continue;
    }
    auto sorted = number.labels;
    std::sort(sorted.begin(), sorted.end());
    std::string labels;
    for (const auto &[name, value] : sorted)
    {
      labels += (labels.empty() ? "\"" : ",\"") + name + "\":\"" + value + "\"";
    }
    if (!seen.insert(number.name + "{" + labels).second)
    {
      reportFault(number.name, "the same name and labels twice");
      continue;
    }
    if (++count > HEARTBEAT_MAX_NUMBERS)
    {
      throw std::length_error("more than 500 numbers");
    }
    const auto *counter = std::get_if<std::uint64_t>(&number.value);
    const std::string value = counter ? std::to_string(*counter)
                                      : heartbeatGaugeText(std::get<double>(number.value));
    text += (count == 1 ? "{\"name\":\"" : ",{\"name\":\"") + number.name + "\",\"type\":\"" +
            (counter ? "counter" : "gauge") + "\",\"labels\":{" + labels + "},\"value\":" + value +
            "}";
  }
  text += "]}";
  if (text.size() > HEARTBEAT_MAX_BYTES)
  {
    throw std::length_error("more than 65,536 bytes");
  }
  return text;
}

/// The time now as 2027-02-07T02:00:10Z.
inline std::string utcNow()
{
  const std::time_t now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
  std::tm parts{};
  ::gmtime_r(&now, &parts);
  char text[32];
  const std::size_t size = std::strftime(text, sizeof(text), "%Y-%m-%dT%H:%M:%SZ", &parts);
  return std::string(text, size);
}

/// \brief Replaces \p folder/\p name with one rename. A reader sees the old or the new file, never
/// a part. At any fault the old file stays and no other file is left.
/// \throws std::runtime_error with the reason
inline void replaceFile(const std::string &folder, const std::string &name, const std::string &text)
{
  const std::string path = folder + "/" + name;
  const std::string newPath = folder + "/." + name + ".new";
  int fd = ::open(newPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
  // Called directly after the call that failed: it reads errno first.
  const auto fail = [&](const char *step)
  {
    const int error = errno;
    if (fd >= 0)
    {
      ::close(fd);
    }
    ::unlink(newPath.c_str());
    throw std::runtime_error(std::string(step) + " " + newPath + ": " + errnoMessage(error));
  };
  if (fd < 0)
  {
    fail("open");
  }
  for (std::size_t done = 0; done < text.size();)
  {
    const ssize_t written = ::write(fd, text.data() + done, text.size() - done);
    if (written >= 0)
    {
      done += static_cast<std::size_t>(written);
    }
    else if (errno != EINTR)
    {
      fail("write");
    }
  }
  // The umask does not count: another user reads the file.
  if (::fchmod(fd, 0644) != 0)
  {
    fail("fchmod");
  }
  if (::close(std::exchange(fd, -1)) != 0)
  {
    fail("close");
  }
  if (std::rename(newPath.c_str(), path.c_str()) != 0)
  {
    fail("rename");
  }
}

/// \brief The text of a normal file of at most 65,536 bytes, or nothing. Never waits: a pipe or a
/// link is no normal file.
inline std::optional<std::string> readSmallFile(const std::string &path)
{
  const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0)
  {
    return std::nullopt;
  }
  struct Closer
  {
    int fd;
    ~Closer() { ::close(fd); }
  } const closer{fd};
  struct stat info{};
  if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode))
  {
    return std::nullopt;
  }
  std::string text(HEARTBEAT_MAX_BYTES + 1, '\0');
  std::size_t size = 0;
  while (size < text.size())
  {
    const ssize_t got = ::read(fd, &text[size], text.size() - size);
    if (got == 0)
    {
      break;
    }
    if (got > 0)
    {
      size += static_cast<std::size_t>(got);
    }
    else if (errno != EINTR)
    {
      return std::nullopt;
    }
  }
  if (size > HEARTBEAT_MAX_BYTES)
  {
    return std::nullopt;
  }
  text.resize(size);
  return text;
}

} // namespace detail

/// \brief Writes <folder>/from-service/heartbeat.json every 10 seconds, on its own thread.
///
/// The file is JSON and says that the service lives, if it is in maintenance, how much active work
/// it has, and its numbers. Another program reads the file and judges its age. Put the folder on a
/// file system in memory. This class makes no folder.
///
/// With an order sink each round first reads <folder>/to-service/order.json. The other program
/// writes it to ask for maintenance, which ends by itself. A missing or wrong order means: no
/// maintenance.
///
/// A round without a file is logged once when it begins and once when a file is written again. The
/// next round always tries again.
class ServiceHeartbeat
{
public:
  struct Config
  {
    /// The folder that has the sub folders from-service and, for orders, to-service. Only one
    /// running ServiceHeartbeat may use it, in this process and in all others: two of them would
    /// write into the same new file.
    std::string folder;
    /// [A-Za-z0-9][A-Za-z0-9_-]{0,63}
    std::string name;
    /// 1 to 100 printable ASCII characters. Any other text is written as "not known".
    std::string version;
  };

  /// Called once in each round, after the sink, on the thread of this object and without a lock.
  /// Not called in a round whose sink throws. When the source throws, this round writes no file.
  /// It must return after a limited time, because stop() and the destructor wait for it: a source
  /// that asks another program needs a time limit.
  using ContentSource = std::function<HeartbeatContent()>;

  /// Called once in each round before the source, on the same thread and without a lock, with the
  /// end of the ordered maintenance or with nothing: no maintenance. When it throws, this round
  /// writes no file. It must return after a limited time too.
  ///
  /// Keep the end itself and compare it with the clock at each use. No call comes when the end is
  /// reached, and none after stop(). Other threads that read it need an atomic or a lock of yours.
  using OrderSink = std::function<void(std::optional<std::chrono::steady_clock::time_point>)>;

  static constexpr std::chrono::milliseconds INTERVAL{10000};

  /// \param order may be empty: then no order file is read
  /// \param interval only for tests: readers expect INTERVAL
  /// \throws std::invalid_argument when config.name is not valid
  ServiceHeartbeat(Config config, ContentSource content, OrderSink order = {},
                   std::chrono::milliseconds interval = INTERVAL)
      : _folder(std::move(config.folder)), _content(std::move(content)), _order(std::move(order)),
        _interval(interval)
  {
    if (!detail::isHeartbeatServiceName(config.name))
    {
      throw std::invalid_argument("ServiceHeartbeat: wrong name");
    }
    const std::string &version = config.version;
    const bool goodVersion = !version.empty() && version.size() <= 100 &&
                             std::all_of(version.begin(), version.end(), detail::isPrintableAscii);
    _identity.name = std::move(config.name);
    _identity.version = goodVersion ? version : "not known";
  }

  ~ServiceHeartbeat() { stop(); }

  ServiceHeartbeat(const ServiceHeartbeat &) = delete;
  ServiceHeartbeat &operator=(const ServiceHeartbeat &) = delete;

  /// \brief Starts the thread. The first round begins at once; each start() makes at least one.
  ///
  /// Each start() has its own started_ms in the file. start() and stop() are called by one thread
  /// at a time. All that the source and the sink use must live until stop() has returned.
  /// \throws std::logic_error when it runs already
  /// \throws std::system_error when the thread cannot be made; start() may be called again
  void start()
  {
    if (_thread.joinable())
    {
      throw std::logic_error("ServiceHeartbeat: already started");
    }
    {
      std::lock_guard<std::mutex> lock(_mutex);
      _stop = false;
    }
    // Take the next millisecond and wait for it, so that two starts never have the same value.
    const auto started = std::chrono::time_point_cast<std::chrono::milliseconds>(
                           std::chrono::steady_clock::now()) +
                         std::chrono::milliseconds(1);
    std::this_thread::sleep_until(started);
    _identity.startedMs = detail::toMilliseconds(started);
    _thread = std::thread([this]() { run(); });
  }

  /// \brief Waits for the running round and ends the thread. The last file stays where it is.
  ///
  /// May be called twice, and without start(). start() may be called again after it. The destructor
  /// calls it. Do not hold a lock that the source, the sink or a log handler takes. Do not call
  /// it, or the destructor, from one of them: that ends the process. Call it before main() returns.
  void stop() noexcept
  {
    {
      std::lock_guard<std::mutex> lock(_mutex);
      _stop = true;
    }
    _wake.notify_all();
    if (_thread.joinable())
    {
      _thread.join();
    }
  }

private:
  void run() noexcept
  {
    for (;;)
    {
      const auto begin = std::chrono::steady_clock::now();
      round();
      std::unique_lock<std::mutex> lock(_mutex);
      if (_wake.wait_until(lock, begin + _interval, [this]() { return _stop; }))
      {
        return;
      }
    }
  }

  void round() noexcept
  {
    try
    {
      if (_order)
      {
        _order(readOrder());
      }
      const HeartbeatContent content = _content();
      const std::int64_t writtenMs = detail::toMilliseconds(std::chrono::steady_clock::now());
      const std::string text =
        detail::heartbeatText(_identity, writtenMs, detail::utcNow(), content,
                              [this](const std::string &name, const char *fault)
                              { reportFault(name, fault); });
      detail::replaceFile(_folder + "/from-service", "heartbeat.json", text);
      if (_failing)
      {
        _failing = false;
        log(Logger::Level::Info, "the heartbeat file is written again", "");
      }
    }
    catch (const std::exception &e)
    {
      roundFailed(e.what());
    }
    catch (...)
    {
      roundFailed("unknown exception");
    }
  }

  /// An error with the order means no maintenance and never stops the heartbeat.
  std::optional<std::chrono::steady_clock::time_point> readOrder() const noexcept
  {
    try
    {
      const auto text = detail::readSmallFile(_folder + "/to-service/order.json");
      // The clock is read after the file. With an older time a good order could seem to end more
      // than 60 s later.
      const std::int64_t nowMs = detail::toMilliseconds(std::chrono::steady_clock::now());
      const auto untilMs =
        text ? detail::orderedMaintenanceEnd(*text, _identity.startedMs, nowMs) : std::nullopt;
      if (untilMs)
      {
        return std::chrono::steady_clock::time_point(std::chrono::milliseconds(*untilMs));
      }
    }
    catch (...)
    {
    }
    return std::nullopt;
  }

  void roundFailed(const char *reason) noexcept
  {
    if (!_failing)
    {
      _failing = true;
      log(Logger::Level::Error, "no heartbeat file is written: ", reason);
    }
  }

  /// One line for each name in the life of this object, at most 500 lines.
  void reportFault(const std::string &name, const char *fault)
  {
    if (_reportedNames.size() >= detail::HEARTBEAT_MAX_NUMBERS ||
        !_reportedNames.insert(name).second)
    {
      return;
    }
    std::string shown = name;
    std::replace_if(
      shown.begin(), shown.end(), [](char c) { return !detail::isPrintableAscii(c); }, '?');
    log(Logger::Level::Error, "left out '" + shown + "': ", fault);
  }

  /// A log handler of the user can throw. That must not end the thread or the round.
  static void log(Logger::Level level, std::string_view text, std::string_view reason) noexcept
  {
    try
    {
      std::string line = "[ServiceHeartbeat] ";
      line += text;
      line += reason;
      Logger::log(level, line);
    }
    catch (...)
    {
    }
  }

  const std::string _folder;
  const ContentSource _content;
  const OrderSink _order;
  const std::chrono::milliseconds _interval;
  detail::HeartbeatIdentity _identity; ///< startedMs is set while no thread runs

  // Only the thread uses these.
  bool _failing{false};
  std::set<std::string> _reportedNames;

  std::mutex _mutex; ///< Guards _stop. Not held during a round.
  std::condition_variable _wake;
  bool _stop{false};
  std::thread _thread; ///< The last member
};

} // namespace core
} // namespace iora
