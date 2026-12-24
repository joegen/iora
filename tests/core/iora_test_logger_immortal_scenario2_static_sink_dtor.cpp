// Copyright (c) 2025 Joegen Baclor
// SPDX-License-Identifier: MPL-2.0
//
// This file is part of Iora, which is licensed under the Mozilla Public License 2.0.
// See the LICENSE file or <https://www.mozilla.org/MPL/2.0/> for details.
//
// Probe for tracker 2026-07-23-4, SCENARIO 2 (destroyed-singleton access from a
// later static destructor). This is a static-destruction-ORDER bug with NO
// concurrency, no handler dispatch, and no std::exit(): a namespace-scope static
// sink that does NOT touch the logger during its own construction completes
// construction BEFORE Logger::getData()'s LoggerData (which is first constructed
// only when the test logs from main()). [basic.start.term] then destroys
// LoggerData FIRST; the sink's destructor — running LATER — calls
// Logger::clearExternalHandler() (the guide's own recommended teardown, §4.2),
// which re-enters getData(). Pre-fix (Meyers singleton) that returns a reference
// to a DESTROYED function-local static and locks a destroyed std::mutex — UB.
// Under the fix (immortal getData(), tracker option C) getData() returns a
// live singleton and the sink destructor is safe.
//
// THE ASSERTION IS A CLEAN PROCESS EXIT. The sink's destructor runs during static
// destruction, AFTER Catch2's main() returns, so no REQUIRE can observe it. The
// destructor itself checks that the logger still delivers a record to a handler, and
// ends the process with code 1 if it does not.
//
// NON-VACUITY (H-1): a "clean exit under a timeout + ASan" check passes under BOTH
// the fixed and the buggy build, because ASan does NOT poison a function-local
// static's storage after its destructor runs (the bytes stay addressable) and the
// process exits regardless. The deterministic discriminator is a MUTANT build that
// reverts getData() to a DESTROYED form and, ideally, poisons the object so the
// post-destruction lock is a hard failure. This probe is validated against such a
// mutant during implementation; see the tracker's test_requirements and the
// step-0 gate record. (The "sink that logs in its constructor" sibling — the old
// "safe direction" — is intentionally NOT included: under the immortal fix nothing
// is destroyed, so it discriminates nothing and must not be counted as coverage,
// per L-1.)

#define CATCH_CONFIG_MAIN
#include <catch2/catch.hpp>

#include <iora/core/logger.hpp>

#include <cstdio>
#include <cstdlib>
#include <string>

using iora::core::Logger;

namespace
{
// Namespace-scope static sink. Constructed during static INITIALIZATION and
// DELIBERATELY does not touch the logger in its constructor, so LoggerData's
// construction completes AFTER this object's — making LoggerData the first to be
// destroyed. The destructor runs the documented teardown (clearExternalHandler),
// re-entering getData() during static destruction: the exact scenario-2 path. Then it
// uses the logger once more: a live singleton delivers the record.
struct StaticSink
{
  StaticSink() = default; // MUST NOT log / touch the logger here (see above)
  ~StaticSink()
  {
    Logger::clearExternalHandler();
    int delivered = 0;
    Logger::setExternalHandler(
      [&delivered](Logger::Level, const std::string &, const std::string &) { ++delivered; });
    Logger::info("from a static destructor");
    Logger::clearExternalHandler();
    if (delivered != 1)
    {
      std::fprintf(stderr, "FAILED: the logger delivered %d of 1 records in a static destructor\n",
                   delivered);
      std::_Exit(1);
    }
  }
};

// This is the object whose destructor exercises the bug. Its storage duration is
// static; nothing here logs until main() runs.
StaticSink g_staticSink;
} // namespace

TEST_CASE("scenario 2: static sink clears the handler in its destructor after "
          "LoggerData — clean exit (immortal getData)",
          "[logger][immortal][scenario2]")
{
  // First logger touch happens HERE, in main(), so LoggerData is constructed
  // after g_staticSink and is therefore destroyed before it.
  Logger::init(Logger::Level::Info, "", /*async=*/false);
  Logger::setExternalHandler(
    [](Logger::Level, const std::string &, const std::string &) {});
  Logger::info("touch the logger from main so LoggerData constructs after the sink");

  // The real test is g_staticSink.~StaticSink() during static destruction.
}
