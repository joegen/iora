# Iora ServiceHeartbeat -- Architecture & Programmer's Guide

[Back to index](../../README.md)

| | |
|---|---|
| **Version** | 1.0 |
| **Date** | 2027-01-02 |
| **Status** | IMPLEMENTED |
| **Header** | `include/iora/core/service_heartbeat.hpp` (not part of `iora.hpp`: include it by name) |
| **Namespace** | `iora::core` |
| **Dependencies** | `iora/core/errno_utils.hpp`, `iora/core/logger.hpp`, `iora/parsers/json.hpp`, the standard library and POSIX files. Needs `std::to_chars` for `double`: g++ 11 or newer. |

---

## Revision History

| Version | Date | Changes |
|---|---|---|
| 1.0 | 2027-01-02 | First version: the heartbeat file and the order file. |

---

## 1. Executive Summary

### Problem

A program that supervises a service on the same machine has simple questions. Does the service live? Is it in maintenance? How much work is open? What do its counters say? Usual answers have a price:

- A port needs a server, often a password and a firewall rule.
- A log line stops when the disk hangs, and it must be parsed.
- "The process exists" says nothing about a process that hangs.

### Solution

- **`ServiceHeartbeat`** has one thread. Every 10 seconds it asks the service for its state and writes one small JSON file. The age of the file is the sign of life.
- **`HeartbeatContent`** and **`HeartbeatNumber`** are what the service gives: the end of a maintenance, the open work, and up to 500 numbers.
- The file is replaced with one `rename`. A reader sees the old file or the new one, never a part.
- With an **`OrderSink`** the class also reads an order file. With it the other program can ask for maintenance, which ends by itself.
- Mistakes do not stop the service: a wrong number is left out, a wrong order means "no maintenance", and a round that fails is tried again 10 seconds later.

### Technical Impact

- One thread and one round every 10 seconds. The class takes no lock while it calls the service.
- The file has at most 65,536 bytes.
- No socket, no password, no extra library.

---

## 2. System Architecture

### 2.1 Component relationships

```
iora::core  (service_heartbeat.hpp)
|
|-- HeartbeatNumber     name, labels, value (std::uint64_t = counter, double = gauge)
|-- HeartbeatContent    maintenanceUntil, activeWork, numbers
|
|-- ServiceHeartbeat    (not copyable, not movable)
|   |-- _content  : ContentSource      gives a HeartbeatContent in each round
|   |-- _order    : OrderSink          gets the ordered end of maintenance; may be empty
|   |-- _identity : name, version, started_ms
|   |-- _mutex, _wake, _stop           only for stop()
|   `-- _thread                        the last member
|
`-- detail                             functions without state, used by the class and its tests
    |-- heartbeatText()                checks the content and makes the text
    |-- orderedMaintenanceEnd()        decides if an order counts
    |-- replaceFile()                  write, fchmod, close, rename
    `-- readSmallFile()                a normal file of at most 65,536 bytes
```

### 2.2 The files

```
<Config::folder>/
|-- from-service/heartbeat.json    written by this class, mode 0644
`-- to-service/order.json          written by the other program, read only when there is a sink
```

The class makes no folder. Use a file system in memory, for example below `/run`. Then the disk plays no part, and the files are gone after a restart of the machine, like the clock that they use.

### 2.3 One round

```mermaid
sequenceDiagram
  participant T as own thread
  participant F as files
  participant S as service

  T->>F: read to-service/order.json (only with a sink)
  T->>S: OrderSink(end or nothing)
  T->>S: ContentSource()
  S-->>T: HeartbeatContent
  T->>T: heartbeatText() checks and makes the text
  T->>F: write .heartbeat.json.new, then rename to heartbeat.json
  T->>T: wait until 10 s after the begin of this round, or stop()
```

### 2.4 Threading model

| Thread | Responsibility |
|---|---|
| The thread of the user | Constructor, `start()`, `stop()`, destructor |
| The own thread, from `start()` to `stop()` | All rounds: both files, the sink, the source, the log lines |

---

## 3. Component Deep Dive

### 3.1 The heartbeat file

```json
{"format":1,"name":"mail-gateway","version":"2.4.1","started_ms":812345678,"written_ms":812355690,
 "written_utc":"2027-02-07T02:00:10Z","state":"normal","maintenance_until_ms":null,"active_work":12,
 "numbers":[{"name":"mails_sent_total","type":"counter","labels":{"queue":"fast"},"value":1234}]}
```

The real file is one line.

| Key | Meaning |
|---|---|
| `format` | The number 1 |
| `name`, `version` | From `Config`. A wrong version is written as `not known` |
| `started_ms` | The time of `start()`. It is different for each start and so names the process |
| `written_ms` | When this text was made |
| `written_utc` | The same moment for people. A program should not judge it |
| `state` | `normal` or `maintenance` |
| `maintenance_until_ms` | The end of the maintenance, or `null` in the state `normal` |
| `active_work` | A whole number, or `null` when it is not known |
| `numbers` | The good entries, at most 500 |

All times that end with `_ms` are whole milliseconds of `std::chrono::steady_clock`, on Linux `CLOCK_MONOTONIC`. Another process on the same kernel, in the same time namespace, has the same clock, so it can compute the age of the file.

The state is `maintenance` only when the end is later than `written_ms`. So a source that needs some time can never produce a file whose maintenance is over already.

### 3.2 The numbers

Each entry is checked before the write. A bad one is a mistake in the program. It is left out, and the rest of the file is written.

| Part | Rule |
|---|---|
| Name | `[a-z][a-z0-9_]{0,99}`, not beginning with `service_` |
| Counter (`std::uint64_t`) | The name ends with `_total`, the value is at most 2^53 |
| Gauge (`double`) | Any finite number. It is written in its shortest form, with a point in every locale: `0.5`, `3`, `1e-07` |
| Labels | At most 5, each name once. Names as above, but not `service` |
| Label value | 1 to 128 printable ASCII characters without `"` and `\` |
| All entries | The same name with the same labels only once. One name is always a counter or always a gauge |

Each name with a bad entry gives one log line in the life of the object, with the first fault. Later faults under the same name are not logged. There are at most 500 such lines.

`active_work` above 2^53 is written as `null`, with one log line.

### 3.3 Replacing the file

`detail::replaceFile()` opens `.heartbeat.json.new` in the same folder with `O_NOFOLLOW`, writes the whole text, sets the mode 0644 whatever the umask is, closes the file and renames it. At any fault it deletes the new file and the old one stays. There is no `fsync`, because the folder should be in memory.

Two objects with the same folder would write into the same new file. So only one running `ServiceHeartbeat` may use a folder, over all processes.

### 3.4 A round that fails

These give a round without a file: an exception of the source or the sink, more than 500 good numbers, more than 65,536 bytes, or a fault of the file system. The old file then gets old, which is the right sign for the reader.

The log has one line when this begins, with the first reason, and one line when a file is written again. An exception from a log handler of the user does not end the thread.

### 3.5 The order file

```json
{"format":1,"order":"maintenance","for_started_ms":812345678,"valid_until_ms":812390690}
```

An order counts only when all of this holds:

- It is a normal file, no link and no pipe, of at most 65,536 bytes, and it is JSON.
- `format` is 1 and `order` is `maintenance`.
- `for_started_ms` is the `started_ms` of this start. So an old order never reaches a new process.
- `valid_until_ms` is later than now, and at most 60 seconds later.
- The three numbers are written without a decimal point.

Everything else means "no maintenance", without a log line. Keys that are not known are ignored. Opening the file never waits.

The sink is called in every round before the source: with the end, or with nothing. When it throws, the source is not called in this round and no file is written.

Keep the end that the sink gets, and compare it with the clock at each use. No call comes when the end is reached, and none after `stop()`. Other threads that read the end need an atomic or a lock.

To keep a maintenance going, the other program writes a new order with a later end. The file is read only once in each round, so write the new order clearly more than 10 seconds before the old end: for example every 10 seconds, with an end 45 seconds ahead. Replace the file with one `rename`, because a part of a file means "no maintenance".

---

## 4. Usage Guide

### 4.1 A service that reports itself

```cpp
#include "iora/core/service_heartbeat.hpp"

#include <atomic>
#include <cstdint>

int main()
{
  std::atomic<std::uint64_t> sent{0};
  std::atomic<std::uint64_t> open{0};

  iora::core::ServiceHeartbeat heartbeat(
    {"/run/mail-gateway", "mail-gateway", "2.4.1"},
    [&]()
    {
      iora::core::HeartbeatContent content;
      content.activeWork = open.load();
      content.numbers.push_back({"mails_sent_total", {{"queue", "fast"}}, sent.load()});
      content.numbers.push_back({"queue_fill", {}, 0.25});
      return content;
    });
  heartbeat.start();

  // ... the work of the service ...

  heartbeat.stop();
  return 0;
}
```

`sent` and `open` are declared before the heartbeat, so they live longer than it.

### 4.2 A service that accepts maintenance

```cpp
#include "iora/core/service_heartbeat.hpp"

#include <chrono>
#include <mutex>
#include <optional>

/// Keeps the end of the maintenance. Every new request asks isOn().
class Maintenance
{
public:
  using Time = std::chrono::steady_clock::time_point;

  void set(std::optional<Time> end)
  {
    std::lock_guard<std::mutex> lock(_mutex);
    _end = end;
  }

  std::optional<Time> end() const
  {
    std::lock_guard<std::mutex> lock(_mutex);
    return _end;
  }

  bool isOn() const
  {
    const auto until = end();
    return until && std::chrono::steady_clock::now() < *until;
  }

private:
  mutable std::mutex _mutex;
  std::optional<Time> _end;
};

int main()
{
  Maintenance maintenance;
  iora::core::ServiceHeartbeat heartbeat(
    {"/run/mail-gateway", "mail-gateway", "2.4.1"},
    [&]()
    {
      iora::core::HeartbeatContent content;
      content.maintenanceUntil = maintenance.end();
      return content;
    },
    [&](std::optional<Maintenance::Time> end) { maintenance.set(end); });
  heartbeat.start();

  const bool refuseNewRequests = maintenance.isOn();

  heartbeat.stop();
  return refuseNewRequests ? 1 : 0;
}
```

The service compares the end with the clock each time. So the maintenance ends on time, also when no further call of the sink comes.

### 4.3 A gauge from an integer

```cpp
#include "iora/core/service_heartbeat.hpp"

#include <vector>

iora::core::HeartbeatNumber queueLength(const std::vector<int> &queue)
{
  return {"queue_length", {}, static_cast<double>(queue.size())};
}
```

Without the cast the value would be a counter, and the entry would be left out because its name does not end with `_total`.

### 4.4 Anti-patterns

- Do NOT keep only "maintenance: yes or no" from the sink. No call comes at the end itself, and none after `stop()`. Keep the end and compare it with the clock.
- Do NOT call another program in the source or the sink without a time limit. `stop()` and the destructor wait for the running round.
- Do NOT hold a lock that the source, the sink or a log handler takes while you call `stop()` or destroy the object.
- Do NOT let the object run until `main()` has returned. Call `stop()` or destroy it before, also when the object is static.
- Do NOT call `stop()` or the destructor from the source, the sink or a log handler. That ends the process.
- Do NOT give `active_work` as 0 when it is not known. Leave it empty. A reader may take 0 as "a stop loses nothing".

---

## 5. Call Flow / Sequence Reference

### 5.1 `start()`

| Step | What happens |
|---|---|
| 1 | When the thread runs already: `std::logic_error`, nothing changes |
| 2 | Lock `_mutex`, `_stop = false`, unlock |
| 3 | Wait for the next whole millisecond and take it as `started_ms` |
| 4 | Make the thread. When that fails: `std::system_error`, and `start()` may be called again |

### 5.2 A good round

| Step | What happens |
|---|---|
| 1 | With a sink: read the order file, then the clock, then call the sink |
| 2 | Call the source |
| 3 | Read both clocks, check the content, make the text |
| 4 | Write the new file, `fchmod`, close, rename |
| 5 | After a failure before: one log line |
| 6 | Lock `_mutex`, wait on `_wake` until 10 s after the begin of the round or until `_stop` |

A round that needs longer than 10 s is followed by the next one at once. Lost rounds are not made up.

### 5.3 A round that fails, and `stop()`

| Step | What happens |
|---|---|
| 1 | The fault is caught. Nothing leaves the thread |
| 2 | One log line, when the round before was good |
| 3 | `stop()` from the user: lock `_mutex`, `_stop = true`, unlock, notify, join |
| 4 | The running round ends first, then the thread. The last file stays and gets old |

---

## 6. Thread Safety Model

| Operation | Synchronization | Notes |
|---|---|---|
| `start()`, `stop()`, destructor | One thread at a time, by the user | `stop()` may be called twice and without `start()` |
| `_stop` | `_mutex` | The only value that `_mutex` guards. It is not held during a round |
| `ContentSource`, `OrderSink` | None | Called on the own thread, the sink first, without a lock of this class, never after `stop()` has returned |
| `_identity` | Order of `start()` and the thread | Written only while no thread runs |
| The state for the log | None | Only the own thread uses it |
| The files | One writer and a `rename` | No lock file |

What the source and the sink share with other threads must be protected by the user, for example with atomics or a lock.

Each `start()` makes at least one round, also when `stop()` comes at once.

---

## 7. Configuration Reference

| Parameter | Default | Valid | Notes |
|---|---|---|---|
| `Config::folder` | none | A folder with `from-service` and, for orders, `to-service` | It is not checked in the constructor. Without `from-service` each round fails. Without `to-service` there is no maintenance, and no log line says so |
| `Config::name` | none | `[A-Za-z0-9][A-Za-z0-9_-]{0,63}` | Else the constructor throws `std::invalid_argument` |
| `Config::version` | none | 1 to 100 printable ASCII characters | Else the file says `not known` |
| `content` | none | A callable | Needed. It is not checked: when it is empty, every round fails |
| `order` | empty | A callable or empty | Empty: no order file is read |
| `interval` | `INTERVAL` = 10,000 ms | | Only for tests. Readers expect 10 s |

---

## 8. API Reference

```cpp
struct HeartbeatNumber
{
  std::string name;
  std::vector<std::pair<std::string, std::string>> labels;
  std::variant<std::uint64_t, double> value;
};

struct HeartbeatContent
{
  std::optional<std::chrono::steady_clock::time_point> maintenanceUntil;
  std::optional<std::uint64_t> activeWork;
  std::vector<HeartbeatNumber> numbers;
};

class ServiceHeartbeat
{
public:
  struct Config
  {
    std::string folder;
    std::string name;
    std::string version;
  };

  using ContentSource = std::function<HeartbeatContent()>;
  using OrderSink = std::function<void(std::optional<std::chrono::steady_clock::time_point>)>;

  static constexpr std::chrono::milliseconds INTERVAL{10000};

  ServiceHeartbeat(Config config, ContentSource content, OrderSink order = {},
                   std::chrono::milliseconds interval = INTERVAL);
  ~ServiceHeartbeat();

  ServiceHeartbeat(const ServiceHeartbeat &) = delete;
  ServiceHeartbeat &operator=(const ServiceHeartbeat &) = delete;

  void start();
  void stop() noexcept;
};
```

---

## 9. Design Decisions

| Decision | Rationale |
|---|---|
| Files, no port | No server, no password, no firewall. The rights of the folders say who may write |
| One `rename` for each change | A reader needs no lock and never sees a part |
| A steady clock for all judged times | A change of the wall clock must not make a service look dead |
| A source that throws gives no file | A service whose numbers are broken must not look healthy |
| A bad entry is left out, the file is written | One mistake must not hide that the service lives |
| A bad order means no maintenance | In doubt the service works |
| An order names the start it is for, and ends by itself | An old file must not put a new process into maintenance, and a dead supervisor must not leave one behind |
| The last file stays after `stop()` | Its age says everything. There is no second rule for "stopped" |
| The class writes the text itself | The JSON class of iora prints a `double` with six digits and in the locale of the process |
| The header is not in `iora.hpp` | It needs a newer compiler than the rest, and few programs need it |

---

## 10. Known Limitations

- The heartbeat shows that one thread works, not that the service does its job. Give numbers that show that, or test the service itself as well.
- A source or a sink that never returns stops the heartbeat, and `stop()` then never returns.
- A folder on a disk or a network can hang. Use a file system in memory.
- The class has no reader for the heartbeat and no writer for the order.
- After a suspend of the machine the steady clock has not moved on, so the file does not look older.
