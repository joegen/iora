// Copyright (c) 2025 Joegen Baclor
// SPDX-License-Identifier: MPL-2.0
//
// This file is part of Iora, which is licensed under the Mozilla Public
// License 2.0. See the LICENSE file or <https://www.mozilla.org/MPL/2.0/> for
// details.

#define CATCH_CONFIG_MAIN
#include "iora/core/service_heartbeat.hpp"
#include "test_helpers.hpp"
#include <catch2/catch.hpp>

#include <sys/stat.h>
#include <time.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <limits>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using namespace std::chrono_literals;
using iora::core::HeartbeatContent;
using iora::core::HeartbeatNumber;
using iora::core::Logger;
using iora::core::ServiceHeartbeat;
using iora::parsers::Json;
namespace detail = iora::core::detail;
namespace fs = std::filesystem;

namespace
{

constexpr std::uint64_t MAX_INTEGER = std::uint64_t{1} << 53;

std::chrono::steady_clock::time_point atMs(std::int64_t ms)
{
  return std::chrono::steady_clock::time_point(std::chrono::milliseconds(ms));
}

std::int64_t monotonicMs()
{
  timespec now{};
  ::clock_gettime(CLOCK_MONOTONIC, &now);
  return std::int64_t{now.tv_sec} * 1000 + now.tv_nsec / 1000000;
}

/// The whole file, or nothing when it is not there.
std::optional<std::string> readFile(const std::string &path)
{
  std::ifstream in(path, std::ios::binary);
  if (!in)
  {
    return std::nullopt;
  }
  return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

/// A folder as the service gets it.
struct ServiceFolder
{
  iora::test::TempDirManager dir{"iora_heartbeat_"};
  std::string from{dir.filePath("from-service")};
  std::string file{from + "/heartbeat.json"};

  ServiceFolder() { fs::create_directory(from); }

  ServiceHeartbeat::Config config() const { return {dir.path(), "test-service", "1.0"}; }

  std::string text() const { return readFile(file).value_or(""); }

  Json json() const { return Json::parseOrThrow(text()); }

  std::int64_t activeWork() const { return json()["active_work"].getInt(); }

  /// Every file and folder below the folder, without the folder itself.
  std::set<std::string> entries() const
  {
    std::set<std::string> out;
    for (const auto &entry : fs::recursive_directory_iterator(dir.path()))
    {
      out.insert(fs::relative(entry.path(), dir.path()).string());
    }
    return out;
  }
};

/// Holds the source (or the sink) of each round until the test lets it go on. Round N is over when
/// round N+1 has entered.
class Rounds
{
public:
  /// Called by the source or the sink. Returns the number of the round, from 1.
  int enter()
  {
    std::unique_lock<std::mutex> lock(_mutex);
    const int round = ++_entered;
    _changed.notify_all();
    _changed.wait(lock, [&]() { return _open || _released >= round; });
    return round;
  }

  /// Lets the rounds up to \p round go on and waits until the next one has entered.
  bool finish(int round)
  {
    release(round);
    return awaitEntered(round + 1);
  }

  void release(int round)
  {
    std::lock_guard<std::mutex> lock(_mutex);
    _released = round;
    _changed.notify_all();
  }

  bool awaitEntered(int round)
  {
    std::unique_lock<std::mutex> lock(_mutex);
    return _changed.wait_for(lock, 30s, [&]() { return _entered >= round; });
  }

  int entered()
  {
    std::lock_guard<std::mutex> lock(_mutex);
    return _entered;
  }

  void open()
  {
    std::lock_guard<std::mutex> lock(_mutex);
    _open = true;
    _changed.notify_all();
  }

private:
  std::mutex _mutex;
  std::condition_variable _changed;
  int _entered{0};
  int _released{0};
  bool _open{false};
};

/// Opens the gate when a check fails, so that the destructor of the heartbeat can return. Declare
/// it after the heartbeat.
struct Opener
{
  Rounds &rounds;
  ~Opener() { rounds.open(); }
};

/// Takes the log lines of the heartbeat while it lives.
class LogLines
{
public:
  explicit LogLines(bool throws = false)
  {
    Logger::setLevel(Logger::Level::Info);
    Logger::setExternalHandler(
      [this, throws](Logger::Level, const std::string &, const std::string &line)
      {
        if (line.find("[ServiceHeartbeat]") == std::string::npos)
        {
          return;
        }
        {
          std::lock_guard<std::mutex> lock(_mutex);
          _lines.push_back(line);
        }
        if (throws)
        {
          throw std::runtime_error("log handler");
        }
      });
  }
  ~LogLines() { Logger::clearExternalHandler(); }
  LogLines(const LogLines &) = delete;
  LogLines &operator=(const LogLines &) = delete;

  std::vector<std::string> get()
  {
    std::lock_guard<std::mutex> lock(_mutex);
    return _lines;
  }

  std::size_t count() { return get().size(); }

private:
  std::mutex _mutex;
  std::vector<std::string> _lines;
};

HeartbeatContent work(int activeWork)
{
  HeartbeatContent content;
  content.activeWork = static_cast<std::uint64_t>(activeWork);
  return content;
}

HeartbeatNumber counter(const std::string &name, std::uint64_t value = 1)
{
  return {name, {}, value};
}

HeartbeatNumber gauge(const std::string &name, double value = 1.0) { return {name, {}, value}; }

std::vector<HeartbeatNumber> manyGauges(int count, const std::string &prefix = "n")
{
  std::vector<HeartbeatNumber> list;
  for (int i = 0; i < count; ++i)
  {
    list.push_back(gauge(prefix + std::to_string(i)));
  }
  return list;
}

using Labels = std::vector<std::pair<std::string, std::string>>;

/// What detail::heartbeatText makes of \p content, with the names that it reports.
struct Made
{
  std::string text;
  std::vector<std::string> faults;

  explicit Made(const HeartbeatContent &content, const std::string &version = "1.0")
  {
    text = detail::heartbeatText({"test-service", version, 1000}, 2000, "2027-02-07T02:00:10Z",
                                 content, [this](const std::string &name, const char *)
                                 { faults.push_back(name); });
  }

  Json json() const { return Json::parseOrThrow(text); }

  std::vector<std::string> names() const
  {
    std::vector<std::string> out;
    const Json parsed = json();
    for (const auto &number : parsed["numbers"].getArray())
    {
      out.push_back(number["name"].getString());
    }
    return out;
  }
};

HeartbeatContent numbers(std::vector<HeartbeatNumber> list)
{
  HeartbeatContent content;
  content.numbers = std::move(list);
  return content;
}

} // namespace

// ═══════════════════════════════════════════════════════════════════
// The text of the file
// ═══════════════════════════════════════════════════════════════════

TEST_CASE("T-SF-1 the text has exactly the fields of the contract", "[heartbeat][text]")
{
  SECTION("with everything")
  {
    HeartbeatContent content = work(12);
    content.maintenanceUntil = atMs(2001);
    content.numbers = {
      {"jobs_done_total", {{"queue", "fast"}, {"kind", "a b"}}, std::uint64_t{1234}},
      counter("bytes_total", MAX_INTEGER),
      gauge("load", 0.5),
      gauge("depth", 3.0),
      gauge("tiny", 1e-7),
      gauge("huge", 1e300)};
    const Made made(content, "v1 \"x\" \\");
    CHECK(made.text ==
          "{\"format\":1,\"name\":\"test-service\",\"version\":\"v1 \\\"x\\\" \\\\\","
          "\"started_ms\":1000,\"written_ms\":2000,\"written_utc\":\"2027-02-07T02:00:10Z\","
          "\"state\":\"maintenance\",\"maintenance_until_ms\":2001,\"active_work\":12,"
          "\"numbers\":["
          "{\"name\":\"jobs_done_total\",\"type\":\"counter\","
          "\"labels\":{\"kind\":\"a b\",\"queue\":\"fast\"},\"value\":1234},"
          "{\"name\":\"bytes_total\",\"type\":\"counter\",\"labels\":{},"
          "\"value\":9007199254740992},"
          "{\"name\":\"load\",\"type\":\"gauge\",\"labels\":{},\"value\":0.5},"
          "{\"name\":\"depth\",\"type\":\"gauge\",\"labels\":{},\"value\":3},"
          "{\"name\":\"tiny\",\"type\":\"gauge\",\"labels\":{},\"value\":1e-07},"
          "{\"name\":\"huge\",\"type\":\"gauge\",\"labels\":{},\"value\":1e+300}]}");
    CHECK(made.faults.empty());
    CHECK(made.json()["version"].getString() == "v1 \"x\" \\");
  }
  SECTION("with nothing")
  {
    CHECK(Made(HeartbeatContent{}).text ==
          "{\"format\":1,\"name\":\"test-service\",\"version\":\"1.0\",\"started_ms\":1000,"
          "\"written_ms\":2000,\"written_utc\":\"2027-02-07T02:00:10Z\",\"state\":\"normal\","
          "\"maintenance_until_ms\":null,\"active_work\":null,\"numbers\":[]}");
  }
  SECTION("the maintenance is over at its end")
  {
    HeartbeatContent content;
    content.maintenanceUntil = atMs(2000) + 999us;
    const Made made(content);
    CHECK(made.json()["state"].getString() == "normal");
    CHECK(made.json()["maintenance_until_ms"].isNull());
  }
}

TEST_CASE("T-SF-1 a bad entry is left out and the rest is there", "[heartbeat][text]")
{
  const double infinity = std::numeric_limits<double>::infinity();
  const std::vector<std::pair<std::string, HeartbeatNumber>> bad = {
    {"empty name", gauge("")},
    {"begins with a digit", gauge("1abc")},
    {"capital letter", gauge("Abc")},
    {"minus", gauge("a-b")},
    {"101 letters", gauge(std::string(101, 'a'))},
    {"service_", gauge("service_x")},
    {"counter without _total", counter("abc")},
    {"counter above 2^53", counter("abc_total", MAX_INTEGER + 1)},
    {"not a number", gauge("abc", std::numeric_limits<double>::quiet_NaN())},
    {"infinite", gauge("abc", infinity)},
    {"minus infinite", gauge("abc", -infinity)},
    {"6 labels",
     {"abc", {{"a", "1"}, {"b", "1"}, {"c", "1"}, {"d", "1"}, {"e", "1"}, {"f", "1"}}, 1.0}},
    {"wrong label name", {"abc", {{"A", "1"}}, 1.0}},
    {"label service", {"abc", {{"service", "1"}}, 1.0}},
    {"label service_x", {"abc", {{"service_x", "1"}}, 1.0}},
    {"label twice", {"abc", {{"a", "1"}, {"a", "2"}}, 1.0}},
    {"empty label value", {"abc", {{"a", ""}}, 1.0}},
    {"label value of 129", {"abc", {{"a", std::string(129, 'x')}}, 1.0}},
    {"label value outside ASCII", {"abc", {{"a", "\xc3\xa9"}}, 1.0}},
    {"label value with a line end", {"abc", {{"a", "x\n"}}, 1.0}},
    {"label value with a quote", {"abc", {{"a", "\""}}, 1.0}},
    {"label value with a backslash", {"abc", {{"a", "\\"}}, 1.0}},
    {"same entry, labels in another order", {"first", {{"b", "2"}, {"a", "1"}}, 2.0}},
    {"same name as the other type", {"both_total", {{"a", "1"}}, std::uint64_t{1}}},
  };
  for (const auto &[what, entry] : bad)
  {
    CAPTURE(what);
    const Made made(numbers({{"first", {{"a", "1"}, {"b", "2"}}, 1.0}, gauge("both_total"), entry,
                             gauge("last")}));
    CHECK(made.names() == std::vector<std::string>{"first", "both_total", "last"});
    CHECK(made.faults == std::vector<std::string>{entry.name});
  }
}

TEST_CASE("T-SF-1 the limits: the last good value and the first bad one", "[heartbeat][text]")
{
  const auto isGood = [](const HeartbeatNumber &number)
  { return Made(numbers({number})).faults.empty(); };

  CHECK(isGood(gauge(std::string(100, 'a'))));
  CHECK(isGood({"abc", {{std::string(100, 'a'), std::string(128, '~')}}, 1.0}));
  CHECK_FALSE(isGood({"abc", {{std::string(101, 'a'), "x"}}, 1.0}));
  CHECK(isGood({"abc", {{"a", "1"}, {"b", "1"}, {"c", "1"}, {"d", "1"}, {"e", "1"}}, 1.0}));
  CHECK(isGood(counter("abc_total", 0)));
  CHECK(isGood(counter("abc_total", MAX_INTEGER)));

  HeartbeatContent content;
  content.activeWork = MAX_INTEGER;
  CHECK(Made(content).json()["active_work"].getInt() == static_cast<std::int64_t>(MAX_INTEGER));
  content.activeWork = MAX_INTEGER + 1;
  CHECK(Made(content).json()["active_work"].isNull());
  CHECK(Made(content).faults == std::vector<std::string>{"active_work"});

  CHECK(Made(numbers(manyGauges(500))).names().size() == 500);
  CHECK_THROWS_AS(Made(numbers(manyGauges(501))), std::length_error);
  auto withBad = manyGauges(500);
  withBad.insert(withBad.begin(), gauge("Bad"));
  CHECK(Made(numbers(withBad)).names().size() == 500);

  // The version fills the text: its length is checked by the constructor, not here.
  constexpr std::size_t MAX_BYTES = 65536;
  const std::size_t rest = MAX_BYTES - Made(HeartbeatContent{}, "").text.size();
  CHECK(Made(HeartbeatContent{}, std::string(rest, 'x')).text.size() == MAX_BYTES);
  CHECK_THROWS_AS(Made(HeartbeatContent{}, std::string(rest + 1, 'x')), std::length_error);
}

// ═══════════════════════════════════════════════════════════════════
// The file
// ═══════════════════════════════════════════════════════════════════

TEST_CASE("T-SF-1 the file: place, rights, times and version", "[heartbeat][file]")
{
  ServiceFolder folder;
  struct Environment
  {
    mode_t mask{::umask(077)};
    std::optional<std::string> zone;
    Environment()
    {
      if (const char *old = std::getenv("TZ"))
      {
        zone = old;
      }
      ::setenv("TZ", "XYZ-5", 1);
      ::tzset();
    }
    ~Environment()
    {
      ::umask(mask);
      if (zone)
      {
        ::setenv("TZ", zone->c_str(), 1);
      }
      else
      {
        ::unsetenv("TZ");
      }
      ::tzset();
    }
  } environment;
  // Not std::time(): it can be one tick of the kernel behind the clock of the class.
  const auto utcSeconds = []()
  { return std::chrono::system_clock::to_time_t(std::chrono::system_clock::now()); };

  ServiceHeartbeat heartbeat(folder.config(), []() { return work(7); }, {}, 1h);
  const auto beforeMs = monotonicMs();
  const auto before = utcSeconds();
  heartbeat.start();
  heartbeat.stop();
  const auto afterMs = monotonicMs();
  const auto after = utcSeconds();

  CHECK(folder.entries() == std::set<std::string>{"from-service", "from-service/heartbeat.json"});
  struct stat info{};
  REQUIRE(::stat(folder.file.c_str(), &info) == 0);
  CHECK((info.st_mode & 07777) == 0644);

  const Json json = folder.json();
  CHECK(json["name"].getString() == "test-service");
  CHECK(json["version"].getString() == "1.0");
  CHECK(json["active_work"].getInt() == 7);
  CHECK(json["started_ms"].getInt() >= beforeMs);
  CHECK(json["written_ms"].getInt() >= json["started_ms"].getInt());
  CHECK(json["written_ms"].getInt() <= afterMs);

  std::tm parts{};
  const std::string utc = json["written_utc"].getString();
  REQUIRE(utc.size() == 20);
  const char *end = ::strptime(utc.c_str(), "%Y-%m-%dT%H:%M:%SZ", &parts);
  REQUIRE(end == utc.c_str() + utc.size());
  const std::time_t written = ::timegm(&parts);
  CHECK(written >= before);
  CHECK(written <= after);
}

TEST_CASE("T-SF-1 a wrong name is refused, a wrong version is not known", "[heartbeat][file]")
{
  ServiceFolder folder;
  const auto make = [&](const std::string &name, const std::string &version)
  {
    ServiceHeartbeat heartbeat({folder.dir.path(), name, version},
                               []() { return HeartbeatContent{}; }, {}, 1h);
    heartbeat.start();
    heartbeat.stop();
    return folder.json();
  };
  CHECK(make(std::string(64, 'A'), "1")["name"].getString() == std::string(64, 'A'));
  CHECK(make("0a_B-", "1")["name"].getString() == "0a_B-");
  for (const std::string &name : {std::string(65, 'a'), std::string(), std::string("-a"),
                                  std::string("a b"), std::string("a\"")})
  {
    CAPTURE(name);
    CHECK_THROWS_AS(make(name, "1"), std::invalid_argument);
  }
  CHECK(make("a", "x")["version"].getString() == "x");
  CHECK(make("a", std::string(100, 'x'))["version"].getString() == std::string(100, 'x'));
  for (const std::string &version :
       {std::string(), std::string(101, 'x'), std::string("1\n"), std::string("\xc3\xa9")})
  {
    CAPTURE(version);
    CHECK(make("a", version)["version"].getString() == "not known");
  }
}

TEST_CASE("T-SF-1 the maintenance ends while the source works", "[heartbeat][file]")
{
  ServiceFolder folder;
  Rounds rounds;
  ServiceHeartbeat heartbeat(
    folder.config(),
    [&]()
    {
      HeartbeatContent content;
      const bool over = rounds.entered() == 1;
      content.maintenanceUntil = std::chrono::steady_clock::now() + (over ? 1ms : 10min);
      rounds.enter();
      return content;
    },
    {}, 0ms);
  const Opener opener{rounds};
  heartbeat.start();
  REQUIRE(rounds.finish(1));
  CHECK(folder.json()["state"].getString() == "maintenance");
  CHECK(folder.json()["maintenance_until_ms"].getInt() > folder.json()["written_ms"].getInt());
  const auto entered = monotonicMs();
  REQUIRE(iora::test::waitFor([&]() { return monotonicMs() > entered + 2; }));
  REQUIRE(rounds.finish(2));
  CHECK(folder.json()["state"].getString() == "normal");
  CHECK(folder.json()["maintenance_until_ms"].isNull());
}

TEST_CASE("T-SF-1 a mistake in the numbers gives one line", "[heartbeat][file][log]")
{
  ServiceFolder folder;
  LogLines log;
  Rounds rounds;
  std::vector<HeartbeatNumber> list = {gauge("Bad\n"), gauge("good")};
  ServiceHeartbeat heartbeat(
    folder.config(),
    [&]()
    {
      rounds.enter();
      return numbers(list);
    },
    {}, 0ms);
  const Opener opener{rounds};
  heartbeat.start();
  REQUIRE(rounds.finish(3));
  CHECK(folder.json()["numbers"].getArray().size() == 1);
  REQUIRE(log.count() == 1);
  CHECK(log.get().front().find("'Bad?'") != std::string::npos);

  const std::string last = folder.text();
  list = manyGauges(501);
  REQUIRE(rounds.finish(5));
  CHECK(folder.text() == last);
  REQUIRE(log.count() == 2);
  CHECK(log.get().back().find("500") != std::string::npos);
}

TEST_CASE("T-SF-1 at most 500 lines for bad names", "[heartbeat][file][log]")
{
  ServiceFolder folder;
  LogLines log;
  const auto list = manyGauges(501, "Bad");
  ServiceHeartbeat heartbeat(
    folder.config(), [&]() { return numbers(list); }, {}, 1h);
  heartbeat.start();
  heartbeat.stop();
  CHECK(log.count() == 500);
  CHECK(folder.json()["numbers"].getArray().empty());
}

TEST_CASE("T-SF-2 a reader never sees a part of a file", "[heartbeat][file][whole_file]")
{
  ServiceFolder folder;
  constexpr int ROUNDS = 10000;
  std::atomic<int> round{0};
  std::atomic<std::size_t> different{0};
  std::vector<HeartbeatNumber> list;
  for (int i = 0; i < 150; ++i)
  {
    list.push_back({"n" + std::to_string(i), {{"a", std::string(70, 'x')}}, 0.0});
  }
  ServiceHeartbeat heartbeat(
    folder.config(),
    [&]()
    {
      HeartbeatContent content = work(++round);
      list.front().value = static_cast<double>(round);
      list.back().value = static_cast<double>(round);
      content.numbers = list;
      return content;
    },
    {}, 0ms);

  std::atomic<bool> stop{false};
  std::string fault;
  std::size_t smallest = detail::HEARTBEAT_MAX_BYTES;
  heartbeat.start();
  std::thread reader(
    [&]()
    {
      std::set<std::int64_t> seen;
      while (!stop && fault.empty())
      {
        const auto text = readFile(folder.file);
        if (!text)
        {
          fault = seen.empty() ? "" : "the file is not there";
          continue;
        }
        const auto parsed = Json::parse(std::string_view(*text));
        if (!parsed.ok)
        {
          fault = "no JSON, " + std::to_string(text->size()) + " bytes";
          continue;
        }
        smallest = std::min(smallest, text->size());
        const auto number = parsed.value["active_work"].getInt();
        if (parsed.value["numbers"].getArray().back()["value"].getInt() != number)
        {
          fault = "two rounds in one file";
        }
        seen.insert(number);
        different = seen.size();
      }
      stop = true; // after a fault the main thread need not wait
    });
  const bool enough = iora::test::waitFor(
    [&]() { return (round >= ROUNDS && different >= 100) || stop; }, 100s);
  stop = true;
  reader.join();
  heartbeat.stop();
  CHECK(fault == "");
  CHECK(enough);
  CHECK(smallest > 16384);
}

TEST_CASE("T-SF-3 a source that throws writes no file", "[heartbeat][file][log]")
{
  ServiceFolder folder;
  LogLines log(true);
  Rounds rounds;
  ServiceHeartbeat heartbeat(
    folder.config(),
    [&]()
    {
      const int round = rounds.enter();
      if (round == 2)
      {
        throw std::runtime_error("broken source");
      }
      if (round == 3)
      {
        throw 3;
      }
      return work(round);
    },
    {}, 0ms);
  const Opener opener{rounds};
  heartbeat.start();
  REQUIRE(rounds.finish(1));
  const std::string first = folder.text();
  CHECK(folder.activeWork() == 1);
  CHECK(log.count() == 0);
  // A file that is written again would have another time.
  const auto written = folder.json()["written_ms"].getInt();
  REQUIRE(iora::test::waitFor([&]() { return monotonicMs() > written + 1; }));
  REQUIRE(rounds.finish(2));
  CHECK(folder.text() == first);
  REQUIRE(rounds.finish(3));
  CHECK(folder.text() == first);
  REQUIRE(rounds.finish(4));
  CHECK(folder.activeWork() == 4);
  REQUIRE(log.count() == 2);
  CHECK(log.get().front().find("broken source") != std::string::npos);
}

TEST_CASE("T-SF-5 a folder that is missing or closed", "[heartbeat][file][log]")
{
  ServiceFolder folder;
  LogLines log;
  Rounds rounds;
  ServiceHeartbeat heartbeat(
    folder.config(), [&]() { return work(rounds.enter()); }, {}, 0ms);
  const Opener opener{rounds};

  SECTION("missing")
  {
    fs::remove(folder.from);
    heartbeat.start();
    REQUIRE(rounds.finish(3));
    CHECK(folder.entries().empty());
    fs::create_directory(folder.from);
  }
  SECTION("closed")
  {
    if (::geteuid() == 0)
    {
      WARN("root can write everywhere: case left out");
      return;
    }
    fs::permissions(folder.from, fs::perms(0555));
    heartbeat.start();
    REQUIRE(rounds.finish(3));
    CHECK(folder.entries() == std::set<std::string>{"from-service"});
    fs::permissions(folder.from, fs::perms(0755));
  }
  CHECK(log.count() == 1);
  REQUIRE(rounds.finish(5));
  CHECK(folder.activeWork() == 5);
  CHECK(folder.entries() == std::set<std::string>{"from-service", "from-service/heartbeat.json"});
  CHECK(log.count() == 2);
}

// Started by service_heartbeat_full_folder.sh: from-service is a file system of 4 KB.
TEST_CASE("T-SF-5 a folder that is full", "[.][full_folder]")
{
  const char *path = std::getenv("IORA_FULL_FOLDER");
  REQUIRE(path != nullptr);
  const std::string from = std::string(path) + "/from-service";
  const std::string file = from + "/heartbeat.json";
  LogLines log;
  Rounds rounds;
  ServiceHeartbeat heartbeat(
    {path, "test-service", "1.0"},
    [&]()
    {
      const int round = rounds.enter();
      HeartbeatContent content = work(round);
      if (round == 1)
      {
        content.numbers = manyGauges(100);
      }
      return content;
    },
    {}, 0ms);
  const Opener opener{rounds};
  const auto activeWork = [&]()
  { return Json::parseOrThrow(readFile(file).value_or(""))["active_work"].getInt(); };

  heartbeat.start();
  REQUIRE(rounds.finish(1)); // larger than the file system
  CHECK(fs::is_empty(from));
  CHECK(log.count() == 1);
  REQUIRE(rounds.finish(2));
  CHECK(activeWork() == 2);
  CHECK(log.count() == 2);
  REQUIRE(rounds.finish(3)); // the old file holds the only page
  CHECK(std::distance(fs::directory_iterator(from), fs::directory_iterator()) == 1);
  CHECK(activeWork() == 2);
  CHECK(log.count() == 3);
  fs::remove(file);
  REQUIRE(rounds.finish(4));
  CHECK(activeWork() == 4);
  CHECK(log.count() == 4);
}

TEST_CASE("T-SF-6 a link in the place of the new file is not followed", "[heartbeat][file]")
{
  ServiceFolder folder;
  const std::string other = folder.dir.filePath("other");
  std::ofstream(other) << "untouched";
  fs::create_symlink(other, folder.from + "/.heartbeat.json.new");
  Rounds rounds;
  ServiceHeartbeat heartbeat(
    folder.config(), [&]() { return work(rounds.enter()); }, {}, 0ms);
  const Opener opener{rounds};
  heartbeat.start();
  REQUIRE(rounds.finish(1));
  CHECK(readFile(other) == std::optional<std::string>("untouched"));
  CHECK_FALSE(readFile(folder.file));
  REQUIRE(rounds.finish(2));
  CHECK(readFile(other) == std::optional<std::string>("untouched"));
  CHECK(folder.activeWork() == 2);
}

// ═══════════════════════════════════════════════════════════════════
// The thread
// ═══════════════════════════════════════════════════════════════════

TEST_CASE("T-SF-4 each start makes one round, also when stop comes at once", "[heartbeat][thread]")
{
  Logger::setLevel(Logger::Level::Info);
  const bool withSink = GENERATE(false, true);
  CAPTURE(withSink);
  ServiceFolder folder;
  // Not atomic: stop() and the destructor must give the order.
  int calls = 0;
  int orders = 0;
  const ServiceHeartbeat::OrderSink sink = [&](const auto &) { ++orders; };
  std::int64_t lastStarted = 0;
  int wrong = 0;
  for (int i = 0; i < 1000; ++i)
  {
    {
      // With this interval a lost wake-up in stop() hangs until the limit of ctest.
      ServiceHeartbeat heartbeat(
        folder.config(),
        [&]()
        {
          ++calls;
          return HeartbeatContent{};
        },
        withSink ? sink : nullptr, 1h);
      heartbeat.start();
      if (i % 2 == 0)
      {
        heartbeat.stop();
      }
    }
    const auto started = folder.json()["started_ms"].getInt();
    wrong += (calls != i + 1 || started <= lastStarted) ? 1 : 0;
    lastStarted = started;
  }
  CHECK(wrong == 0);
  CHECK(calls == 1000);
  CHECK(orders == (withSink ? 1000 : 0));
}

TEST_CASE("T-SF-4 stop waits for the running round and leaves the file", "[heartbeat][thread]")
{
  const bool inSink = GENERATE(false, true);
  CAPTURE(inSink);
  ServiceFolder folder;
  Rounds rounds;
  std::atomic<bool> returned{false};
  bool returnedEarly = true;
  // The round is held in the source or in the sink.
  const ServiceHeartbeat::OrderSink sink = [&](const auto &) { rounds.enter(); };
  ServiceHeartbeat heartbeat(
    folder.config(), [&]() { return work(inSink ? 1 : rounds.enter()); }, inSink ? sink : nullptr,
    1h);
  const Opener opener{rounds};
  heartbeat.start();
  REQUIRE(rounds.awaitEntered(1));
  std::thread helper(
    [&]()
    {
      // Correct code is never early, so it always uses the whole time.
      iora::test::waitFor([&]() { return returned.load(); }, 200ms);
      returnedEarly = returned;
      rounds.open();
    });
  heartbeat.stop();
  returned = true;
  helper.join();
  CHECK_FALSE(returnedEarly);
  CHECK(folder.activeWork() == 1);
}

// A row for ThreadSanitizer: a call after stop() would be a data race on calls or orders, which the
// main thread changes too. In a normal build the row with the held round shows that stop() waits.
TEST_CASE("T-SF-4 the source and the sink are not called after stop", "[heartbeat][thread]")
{
  Logger::setLevel(Logger::Level::Info);
  const bool withSink = GENERATE(false, true);
  CAPTURE(withSink);
  ServiceFolder folder;
  for (int i = 0; i < 50; ++i)
  {
    // Not atomic: only the thread uses them until stop() has returned.
    int calls = 0;
    int orders = 0;
    const ServiceHeartbeat::OrderSink sink = [&](const auto &) { ++orders; };
    std::atomic<bool> enough{false};
    ServiceHeartbeat heartbeat(
      folder.config(),
      [&]()
      {
        enough = ++calls >= 3;
        return HeartbeatContent{};
      },
      withSink ? sink : nullptr, 0ms);
    heartbeat.start();
    REQUIRE(iora::test::yieldUntil([&]() { return enough.load(); }));
    heartbeat.stop();
    const int after = ++calls;
    REQUIRE(after >= 4);
    REQUIRE(++orders == (withSink ? after : 1));
  }
}

TEST_CASE("T-SF-4 a late round begins at once and none is made up", "[heartbeat][thread]")
{
  ServiceFolder folder;
  Rounds rounds;
  std::chrono::steady_clock::time_point begin; // not atomic: the gate gives the order
  ServiceHeartbeat heartbeat(
    folder.config(),
    [&]()
    {
      begin = std::chrono::steady_clock::now();
      return work(rounds.enter());
    },
    {}, 50ms);
  const Opener opener{rounds};
  heartbeat.start();
  REQUIRE(rounds.awaitEntered(1));
  // One good try is enough, so a stall of the host does no harm. Code that waits 50 ms after the
  // end of a late round has no good try.
  bool atOnce = false;
  for (int round = 1; round < 40 && !atOnce; round += 2)
  {
    std::this_thread::sleep_for(200ms);
    const auto opened = std::chrono::steady_clock::now();
    REQUIRE(rounds.finish(round));
    atOnce = begin - opened < 50ms;
    REQUIRE(rounds.finish(round + 1));
    REQUIRE(begin - opened >= 50ms);
  }
  CHECK(atOnce);
}

TEST_CASE("T-SF-4 start and stop in any order", "[heartbeat][thread]")
{
  ServiceFolder folder;
  Rounds rounds;
  ServiceHeartbeat heartbeat(
    folder.config(), [&]() { return work(rounds.enter()); }, {}, 0ms);
  const Opener opener{rounds};
  heartbeat.stop();
  heartbeat.start();
  REQUIRE(rounds.finish(1));
  const auto started = folder.json()["started_ms"].getInt();
  CHECK_THROWS_AS(heartbeat.start(), std::logic_error);
  REQUIRE(rounds.finish(2));
  CHECK(folder.activeWork() == 2);
  CHECK(folder.json()["started_ms"].getInt() == started);
  rounds.open();
  heartbeat.stop();
  heartbeat.stop();
  const auto last = folder.activeWork();
  heartbeat.start();
  heartbeat.stop();
  CHECK(folder.activeWork() > last);
  CHECK(folder.json()["started_ms"].getInt() > started);
}

// ═══════════════════════════════════════════════════════════════════
// The order file
// ═══════════════════════════════════════════════════════════════════

namespace
{

/// The text of an order; \p more is added as it is.
std::string orderText(const std::string &forStarted, const std::string &validUntil,
                      const std::string &more = "", const std::string &format = "1",
                      const std::string &word = "maintenance")
{
  return "{\"format\":" + format + ",\"order\":\"" + word + "\",\"for_started_ms\":" + forStarted +
         ",\"valid_until_ms\":" + validUntil + more + "}";
}

/// A heartbeat with a sink. The test changes the order while the source is held; the next round
/// then calls the sink.
struct OrderedService
{
  using End = std::optional<std::chrono::steady_clock::time_point>;

  ServiceFolder folder;
  std::string file{folder.dir.filePath("to-service/order.json")};
  Rounds rounds;
  std::vector<End> ends; // not atomic: the gate gives the order
  std::atomic<bool> sinkThrows{false};
  int round{1}; ///< The round whose source is held
  ServiceHeartbeat heartbeat;
  Opener opener{rounds};

  OrderedService()
      : heartbeat(
          folder.config(), [this]() { return work(rounds.enter()); },
          [this](const End &end)
          {
            ends.push_back(end);
            if (sinkThrows)
            {
              throw std::runtime_error("broken sink");
            }
          },
          0ms)
  {
    fs::create_directory(folder.dir.filePath("to-service"));
    heartbeat.start();
    REQUIRE(rounds.awaitEntered(1));
    next(); // now there is a file, and started() can read it
  }

  /// Ends the held round and waits for the next one. Returns what its sink call got. Use it inside
  /// REQUIRE, not CHECK: after a fault each further call would wait 30 s again.
  End next()
  {
    if (!rounds.finish(round))
    {
      throw std::runtime_error("the next round did not come");
    }
    ++round;
    return ends.back();
  }

  std::string started() const { return std::to_string(folder.json()["started_ms"].getInt()); }

  void order(const std::string &text) const { std::ofstream(file, std::ios::binary) << text; }
};

} // namespace

TEST_CASE("T-SF-7 which orders count", "[heartbeat][order]")
{
  const auto end = [](const std::string &text)
  { return detail::orderedMaintenanceEnd(text, 1000, 50000); };

  CHECK(end(orderText("1000", "50001")) == 50001);
  CHECK(end(orderText("1000", "110000")) == 110000);
  CHECK(end(orderText("1000", "60000", ",\"written_utc\":\"x\",\"new\":[1]")) == 60000);

  const std::vector<std::pair<std::string, std::string>> bad = {
    {"ends now", orderText("1000", "50000")},
    {"ended 1 ms ago", orderText("1000", "49999")},
    {"60,001 ms ahead", orderText("1000", "110001")},
    {"far away", orderText("1000", "9223372036854775807")},
    {"long ago", orderText("1000", "-9223372036854775807")},
    {"format 2", orderText("1000", "60000", "", "2")},
    {"format as text", orderText("1000", "60000", "", "\"1\"")},
    {"format with a point", orderText("1000", "60000", "", "1.0")},
    {"another word", orderText("1000", "60000", "", "1", "stop")},
    {"another process", orderText("1001", "60000")},
    {"end with a point", orderText("1000", "60000.0")},
    {"start with a point", orderText("1000.0", "60000")},
    {"no format", "{\"order\":\"maintenance\",\"for_started_ms\":1000,\"valid_until_ms\":60000}"},
    {"no word", "{\"format\":1,\"for_started_ms\":1000,\"valid_until_ms\":60000}"},
    {"no start", "{\"format\":1,\"order\":\"maintenance\",\"valid_until_ms\":60000}"},
    {"no end", "{\"format\":1,\"order\":\"maintenance\",\"for_started_ms\":1000}"},
    {"no object", "[1]"},
  };
  for (const auto &[what, text] : bad)
  {
    CAPTURE(what);
    CHECK_FALSE(end(text));
  }

  const std::string whole = orderText("1000", "60000");
  CHECK(end(whole) == 60000);
  for (std::size_t size = 0; size < whole.size(); ++size)
  {
    CAPTURE(size);
    CHECK_FALSE(end(whole.substr(0, size)));
  }
}

TEST_CASE("T-SF-7 the order file", "[heartbeat][order][file]")
{
  OrderedService service;
  CHECK_FALSE(service.ends.front());
  CHECK_FALSE(service.ends.back());
  const std::string started = service.started();
  const std::int64_t untilMs = monotonicMs() + 45000;
  const std::string good = orderText(started, std::to_string(untilMs));
  const auto isGood = [&](const OrderedService::End &end) { return end && *end == atMs(untilMs); };

  service.order(good);
  REQUIRE(isGood(service.next()));
  service.order(good.substr(0, good.size() - 1));
  REQUIRE_FALSE(service.next());
  service.order(orderText(std::to_string(std::stoll(started) - 1), std::to_string(untilMs)));
  REQUIRE_FALSE(service.next());

  service.order(good + std::string(65536 - good.size(), ' '));
  REQUIRE(isGood(service.next()));
  service.order(good + std::string(65537 - good.size(), ' '));
  REQUIRE_FALSE(service.next());

  const std::string other = service.folder.dir.filePath("other");
  std::ofstream(other) << good;
  fs::remove(service.file);
  fs::create_symlink(other, service.file);
  REQUIRE_FALSE(service.next());

  fs::remove(service.file);
  REQUIRE(::mkfifo(service.file.c_str(), 0644) == 0);
  REQUIRE_FALSE(service.next());

  fs::remove(service.file);
  service.order(good);
  REQUIRE(isGood(service.next()));
}

TEST_CASE("T-SF-8 a bad order or a broken sink", "[heartbeat][order][file][log]")
{
  LogLines log;
  OrderedService service;
  service.order("no order");
  REQUIRE_FALSE(service.next());
  const int withBadOrder = service.round;
  service.next();
  CHECK(service.folder.activeWork() == withBadOrder);
  CHECK(log.count() == 0);

  // The sink of the next round throws, so that round does not ask the source.
  const int held = service.round;
  service.sinkThrows = true;
  service.rounds.release(held);
  REQUIRE(iora::test::waitFor([&]() { return log.count() == 1; }, 30s));
  CHECK(service.folder.activeWork() == held);
  CHECK(log.get().front().find("broken sink") != std::string::npos);
  service.sinkThrows = false;
  service.next();
  service.next();
  CHECK(service.folder.activeWork() == held + 1);
  CHECK(log.count() == 2);
}

TEST_CASE("T-SF-9 the order goes away", "[heartbeat][order][file]")
{
  OrderedService service;
  service.order(orderText(service.started(), std::to_string(monotonicMs() + 45000)));
  REQUIRE(service.next());
  REQUIRE(service.next());
  const auto calls = service.ends.size();
  fs::remove(service.file);
  REQUIRE_FALSE(service.next());
  CHECK(service.ends.size() == calls + 1);
}
