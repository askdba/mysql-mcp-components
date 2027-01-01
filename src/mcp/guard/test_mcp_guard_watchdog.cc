/*
   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License, version 2.0,
   as published by the Free Software Foundation.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License, version 2.0, for more details.
*/

// Test for mcp_guard_watchdog.h (no server needed): the waits of remove(), pause(),
// stop(), abandon() and the destructor against a kill function that blocks, the gate
// that keeps a KILL from a statement that has ended, the slow-down after
// Timing::max_kills, and the tickets dropped as idle. The kill function is a fake that
// blocks where a scenario tells it to. It is meant to be run under the sanitizers too:
//   T=src/mcp/guard/test_mcp_guard_watchdog.cc
//   g++ -std=c++17 -Wall -Wextra -pthread -o /tmp/t $T && /tmp/t
//   g++ -std=c++17 -O1 -g -fsanitize=thread -pthread -o /tmp/t $T &&
//     setarch "$(uname -m)" -R /tmp/t
//   g++ -std=c++17 -O1 -g -fsanitize=address,undefined -pthread -o /tmp/t $T && /tmp/t
// (setarch -R: ThreadSanitizer cannot place its shadow memory under the address space
// randomization of recent kernels, and stops with "unexpected memory mapping".) With
// -DMCP_GUARD_TEST_HOOKS it also covers test_set_slowdown(), which exists only then.
// Prints a line per check and ends with "ok (0 failures)"; a run takes about 8 s.
//
// The intervals are the watchdog's Timing, shortened. No check depends on something
// happening quickly: what must not be waited for is blocked for good or is a minute
// long while the check allows seconds, and what must take at least an interval is
// measured between the kills themselves.
//
// Nor does one depend on this thread being quick (it stalls for tens of milliseconds at
// a time under ThreadSanitizer on a shared machine, and the worker retries after 10):
//   - The fake kill reads what it is to do before it shows that it has started, so a
//     scenario may change the mode as soon as it has seen the kill in `entered`, and a
//     ticket is added only once the mode is the one its kills are to find.
//   - A counter is waited for with >= where a retry can take it further; where the
//     exact number is the point, the worker is brought to rest first (paused(),
//     settled()) and the number is read then.
//   - retired_idle() is what a caller asks as it starts a statement, and the worker
//     acts on it (a kIdle of the kill in flight is not acted on): it is asked where a
//     scenario has a statement start, once, and not polled to see how far the worker is.

#include "mcp_guard_watchdog.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <functional>
#include <mutex>
#include <random>
#include <set>
#include <thread>
#include <vector>

using mcp_guard::StatementWatchdog;
using KillResult = StatementWatchdog::KillResult;
using Clock = std::chrono::steady_clock;
using std::chrono::milliseconds;

static int failures = 0;
#define CHECK(cond, what)                                 \
  do {                                                    \
    if (!(cond)) {                                        \
      std::printf("FAIL %s (line %d)\n", what, __LINE__); \
      ++failures;                                         \
    } else {                                              \
      std::printf("ok   %s\n", what);                     \
    }                                                     \
  } while (0)

static void scenario(const char *what) { std::printf("-- %s\n", what); }

// What a blocked kill waits on: the component registry's lock, in the server.
struct Latch {
  std::mutex m;
  std::condition_variable cv;
  bool open = false;
  void wait() {
    std::unique_lock<std::mutex> l(m);
    cv.wait(l, [&] { return open; });
  }
  void release() {
    {
      std::lock_guard<std::mutex> l(m);
      open = true;
    }
    cv.notify_all();
  }
  void reset() {
    std::lock_guard<std::mutex> l(m);
    open = false;
  }
};

// What the fake kill function does; it reads the mode once, as it starts, before it
// counts itself in `entered`: the mode a scenario sets after it has seen a kill there is
// the next kill's.
enum Mode {
  kPlain,            // admitted, sent after plain_kill_ms
  kBlockBeforeGate,  // blocked while it connects, before its gate
  kBlockAfterAdmit,  // blocked while its KILL statement executes
  kDeny,             // the server refuses the KILL (1095)
  kIdleNow,          // the connection is seen to run no statement
  kIdleBlocked,      // the same, and the kill is blocked after it looked
  kPermanentNow,     // this entry can never kill
  kStress,           // random short sleeps before the gate and after it
  kStressIdle        // the same, and one kill in three sees the connection idle
};
static std::atomic<int> mode{kPlain};
static Latch latch;
static std::atomic<int> plain_kill_ms{0};
static std::atomic<int> entered{0}, admitted_count{0}, refused_count{0}, returned{0};
static std::atomic<int> thread_inits{0}, thread_ends{0};
static std::atomic<int> idle_reports{0}, idle_registered{0}, denied_seen_logged{0};
// A KILL that was sent for a statement whose remove() had returned, or that was still
// executing then: what the gate is there to prevent.
static std::atomic<int> violations{0};
static constexpr size_t kMaxTickets = 8192;
static std::atomic<bool> ended[kMaxTickets];  // by ticket: its remove() has returned
static void mark_ended(uint64_t ticket) {
  if (ticket < kMaxTickets) ended[ticket] = true;
}
static bool has_ended(uint64_t ticket) { return ticket < kMaxTickets && ended[ticket].load(); }

// The KILLs that were admitted, and what the slowed hook was told.
static struct {
  std::mutex m;
  std::vector<Clock::time_point> times;  // when each was admitted
  std::set<unsigned long long> connections;
  int slowed_calls = 0;
  unsigned long long slowed_connection = 0;
  unsigned slowed_kills = 0;
  milliseconds slowed_interval{0};
  int admitted_at_slowed = 0, denied_logged_at_slowed = 0;
} seen;

static int slowed_calls() {
  std::lock_guard<std::mutex> l(seen.m);
  return seen.slowed_calls;
}
static bool was_killed(unsigned long long connection_id) {
  std::lock_guard<std::mutex> l(seen.m);
  return seen.connections.count(connection_id) != 0;
}
// The shortest time between two successive KILLs, from KILL number `from` (1 is the
// first) to the last one seen.
static long shortest_gap_ms(size_t from) {
  std::lock_guard<std::mutex> l(seen.m);
  long shortest = -1;
  for (size_t i = from; i < seen.times.size(); ++i) {
    const long gap =
        std::chrono::duration_cast<milliseconds>(seen.times[i] - seen.times[i - 1]).count();
    if (shortest < 0 || gap < shortest) shortest = gap;
  }
  return shortest;
}

static KillResult fake_kill(const StatementWatchdog::Target &target,
                            StatementWatchdog::KillGate &gate) {
  const int m = mode.load();
  ++entered;
  if (m == kBlockBeforeGate) latch.wait();
  if (m == kIdleNow || m == kIdleBlocked) {
    if (m == kIdleBlocked) latch.wait();
    ++idle_reports;
    const bool reg = gate.registered();
    if (reg) ++idle_registered;
    ++returned;
    return reg ? KillResult::kIdle : KillResult::kCancelled;
  }
  if (m == kPermanentNow) {
    ++returned;
    return KillResult::kPermanent;
  }
  if (m == kStressIdle) {
    thread_local std::mt19937 rng(777);
    std::this_thread::sleep_for(std::chrono::microseconds(rng() % 1500));
    if (rng() % 3 == 0) {
      ++idle_reports;
      ++returned;
      return gate.registered() ? KillResult::kIdle : KillResult::kCancelled;
    }
  }
  if (m == kStress) {
    thread_local std::mt19937 rng(12345);
    std::this_thread::sleep_for(std::chrono::microseconds(rng() % 2000));
  }
  if (!gate.admit()) {
    ++refused_count;
    ++returned;
    return KillResult::kCancelled;
  }
  {
    std::lock_guard<std::mutex> l(seen.m);
    seen.times.push_back(Clock::now());
    seen.connections.insert(target.connection_id);
  }
  ++admitted_count;
  if (has_ended(gate.ticket())) ++violations;
  if (m == kBlockAfterAdmit) latch.wait();
  if (m == kPlain) std::this_thread::sleep_for(milliseconds(plain_kill_ms.load()));
  if (m == kStress) {
    thread_local std::mt19937 rng(54321);
    std::this_thread::sleep_for(std::chrono::microseconds(rng() % 1500));
  }
  if (has_ended(gate.ticket())) ++violations;
  gate.landed();
  ++returned;
  if (m == kDeny) {
    if (target.denied_logged) ++denied_seen_logged;
    return KillResult::kDenied;
  }
  return KillResult::kSent;
}

static StatementWatchdog::Hooks hooks() {
  StatementWatchdog::Hooks h;
  h.thread_init = [] { ++thread_inits; };
  h.thread_end = [] { ++thread_ends; };
  h.kill = fake_kill;
  h.slowed = [](const StatementWatchdog::Target &t, unsigned kills, milliseconds interval) {
    std::lock_guard<std::mutex> l(seen.m);
    ++seen.slowed_calls;
    seen.slowed_connection = t.connection_id;
    seen.slowed_kills = kills;
    seen.slowed_interval = interval;
    // The next KILL is an interval away: these are the counts of the KILL that did it.
    seen.admitted_at_slowed = admitted_count.load();
    seen.denied_logged_at_slowed = denied_seen_logged.load();
  };
  return h;
}

// Short intervals, and no slow-down unless a scenario sets one.
static StatementWatchdog::Timing timing() {
  StatementWatchdog::Timing t;
  t.rekill = milliseconds(30);
  t.retry = milliseconds(10);
  t.land_wait = milliseconds(400);
  t.pause_wait = milliseconds(300);
  t.exit_wait = milliseconds(200);
  t.max_kills = 1000000;
  return t;
}

// For what must not be waited for: far longer than a check allows (kSoon).
static constexpr milliseconds kNever{60000};
static constexpr long kSoon = 5000;  // ms: "at once", on a machine that is busy

static long ms_since(Clock::time_point t0) {
  return std::chrono::duration_cast<milliseconds>(Clock::now() - t0).count();
}
static bool wait_for(const std::function<bool()> &f, int ms = 10000) {
  const auto t0 = Clock::now();
  while (!f()) {
    if (ms_since(t0) > ms) return false;
    std::this_thread::sleep_for(milliseconds(1));
  }
  return true;
}
// The worker at rest, for a count or an answer that must not change under the check. Both
// wait for the batch of kills the worker is in, the worker having acted on what they
// returned, and have no other effect on a ticket. (pause() returns at once when the
// worker is in no kill, also when one is due and not started: to wait for a certain kill,
// see it in `entered` or `returned` first.) pause() gives up after pause_wait, so it is
// asked again: a worker that is slow is not one that is blocked.
// paused(): and it starts no kill until resume().
static bool paused(StatementWatchdog &w) {
  return wait_for([&] { return w.pause(); });
}
// settled(): and it goes on.
static bool settled(StatementWatchdog &w) {
  if (!paused(w)) return false;
  w.resume();
  return true;
}
// Tickets start at 1 in every watchdog: forget the previous scenario's.
static void reset_counts() {
  entered = admitted_count = refused_count = returned = 0;
  idle_reports = idle_registered = denied_seen_logged = 0;
  violations = 0;
  for (auto &e : ended) e = false;
  std::lock_guard<std::mutex> l(seen.m);
  seen.times.clear();
  seen.connections.clear();
  seen.slowed_calls = 0;
  seen.slowed_connection = 0;
  seen.slowed_kills = 0;
  seen.slowed_interval = milliseconds(0);
  seen.admitted_at_slowed = seen.denied_logged_at_slowed = 0;
}

// ----- a statement's end against a kill in flight ---------------------------------------

static void end_does_not_wait_for_a_kill_before_its_gate() {
  scenario("a kill is blocked before its gate and the statement ends: the end does not wait, "
           "and the KILL is not sent");
  StatementWatchdog::Timing t = timing();
  t.land_wait = kNever;
  StatementWatchdog w(hooks(), t);
  const int ends = thread_ends.load();
  CHECK(w.start(), "start");
  mode = kBlockBeforeGate;
  latch.reset();
  reset_counts();
  const uint64_t n = w.add(7, "u@h", 10);
  CHECK(wait_for([] { return entered.load() == 1; }), "the kill is in flight");
  auto t0 = Clock::now();
  const bool r = w.remove(n);
  const long took = ms_since(t0);
  mark_ended(n);
  CHECK(r && took < kSoon, "remove() returns at once while the kill is blocked");
  const uint64_t n1 = w.add(7, "u@h", 60000);  // the connection's next statement
  latch.release();
  CHECK(wait_for([] { return returned.load() == 1; }), "the blocked kill returns");
  CHECK(refused_count.load() == 1 && admitted_count.load() == 0,
        "the gate refuses the KILL of the ended statement: the next one is not killed");
  CHECK(!w.landing(n), "nothing is landing");
  CHECK(w.remove(n1), "the next statement ends");
  CHECK(w.pause(), "pause with no kill in flight");
  w.stop();
  CHECK(thread_ends.load() == ends + 1, "stop joins the worker, which called thread_end");
}

static void end_waits_for_an_admitted_kill() {
  scenario("a KILL is executing and the statement ends: the end waits for it to return");
  StatementWatchdog::Timing t = timing();
  t.land_wait = kNever;
  StatementWatchdog w(hooks(), t);
  w.start();
  mode = kBlockAfterAdmit;
  latch.reset();
  reset_counts();
  const uint64_t n = w.add(8, "u@h", 10);
  CHECK(wait_for([] { return admitted_count.load() == 1; }), "the KILL is admitted");
  std::atomic<bool> removed{false}, result{false};
  std::thread session([&] {
    result = w.remove(n);
    mark_ended(n);
    removed = true;
  });
  std::this_thread::sleep_for(milliseconds(100));
  CHECK(!removed.load(), "remove() waits while the KILL executes");
  CHECK(w.landing(n), "landing() is true meanwhile");
  latch.release();
  session.join();
  CHECK(result.load(), "remove() returns true once the KILL has returned");
  CHECK(violations.load() == 0, "the KILL landed before the statement's end returned");
  w.pause();
  w.stop();
}

static void end_gives_up_on_a_kill_that_does_not_return() {
  scenario("a KILL is executing and does not return: the end waits land_wait, not longer");
  StatementWatchdog w(hooks(), timing());
  w.start();
  mode = kBlockAfterAdmit;
  latch.reset();
  reset_counts();
  const uint64_t n = w.add(9, "u@h", 10);
  wait_for([] { return admitted_count.load() == 1; });
  const auto t0 = Clock::now();
  const bool r = w.remove(n);
  const long took = ms_since(t0);
  CHECK(!r && took >= 350, "remove() gives up after land_wait and returns false");
  CHECK(w.landing(n), "landing() says the KILL can still arrive");
  CHECK(!w.pause(), "pause() fails while that kill is in flight");
  latch.release();
  CHECK(wait_for([&] { return !w.landing(n); }), "landing() is false once it returned");
  CHECK(w.remove(n), "removing the ticket again is a no-op");
  w.pause();
  w.stop();
}

static void end_reported_while_the_kill_session_looks() {
  scenario("the statement's end is reported while the kill session looks at the connection: "
           "no lost end is assumed");
  StatementWatchdog::Timing t = timing();
  t.land_wait = kNever;
  StatementWatchdog w(hooks(), t);
  w.start();
  mode = kIdleBlocked;
  latch.reset();
  reset_counts();
  const uint64_t n = w.add(44, "u@h", 1);
  CHECK(wait_for([] { return entered.load() == 1; }), "the kill is in flight");
  const auto t0 = Clock::now();
  const bool r = w.remove(n);
  CHECK(r && ms_since(t0) < kSoon, "remove() returns at once");
  latch.release();
  CHECK(wait_for([] { return returned.load() == 1; }), "the kill returns");
  CHECK(idle_reports.load() == 1 && idle_registered.load() == 0,
        "the ticket was no longer registered: the kill does not report the connection idle");
  CHECK(!w.retired_idle(n), "and the ticket is not retired idle");
  mode = kPlain;
  const uint64_t n2 = w.add(44, "u@h", 1);
  CHECK(wait_for([] { return admitted_count.load() >= 1; }), "the worker goes on");
  CHECK(w.remove(n2), "remove");
  CHECK(w.pause(), "pause");
  w.stop();
}

// ----- component deinit and process exit against a kill in flight -----------------------

static void pause_does_not_hang_on_a_blocked_kill() {
  scenario("deinit while a kill is blocked: pause() fails after pause_wait, the worker goes "
           "on, and a restarted worker has none of the earlier tickets");
  StatementWatchdog w(hooks(), timing());
  w.start();
  mode = kBlockBeforeGate;
  latch.reset();
  reset_counts();
  const uint64_t n = w.add(10, "u@h", 10);
  wait_for([] { return entered.load() == 1; });
  const auto t0 = Clock::now();
  const bool p = w.pause();
  CHECK(!p && ms_since(t0) >= 250, "pause() fails after pause_wait, and does not hang");
  mode = kPlain;
  latch.release();
  CHECK(wait_for([] { return returned.load() >= 2; }),
        "the worker kept running: the statement is killed again");
  CHECK(w.pause(), "pause() succeeds once no kill is blocked");
  const int before = entered.load();
  std::this_thread::sleep_for(milliseconds(120));
  CHECK(entered.load() == before, "no kill starts while paused");
  w.resume();
  CHECK(wait_for([&] { return entered.load() > before; }), "kills resume");
  CHECK(w.pause(), "pause again");
  w.stop();
  CHECK(w.start(), "start again after stop");
  const int again = entered.load();
  std::this_thread::sleep_for(milliseconds(150));
  CHECK(entered.load() == again, "the restarted worker has no earlier ticket to kill");
  CHECK(w.remove(n), "removing a forgotten ticket is harmless");
  const uint64_t n2 = w.add(13, "u@h", 10);
  CHECK(wait_for([&] { return entered.load() > again; }), "the restarted worker kills");
  w.remove(n2);
  w.pause();
  w.stop();
}

static void abandoned_worker_sends_no_kill() {
  scenario("deinit while a kill is blocked: the worker is abandoned, sends no KILL when it "
           "is released, and a new worker runs meanwhile");
  StatementWatchdog w(hooks(), timing());
  w.start();
  mode = kBlockBeforeGate;
  latch.reset();
  reset_counts();
  const int ends = thread_ends.load();
  const uint64_t n = w.add(11, "u@h", 10);  // still running when the guard is uninstalled
  wait_for([] { return entered.load() == 1; });
  CHECK(!w.pause(), "pause() fails");
  // Neither may wait for the worker, which is blocked for good: returning is the proof.
  w.abandon();
  w.abandon();  // and again: nothing to do
  w.stop();
  // Reinstalled while the abandoned worker is still blocked: a second worker runs. Its
  // kills are plain ones from the first (the blocked kill function has read its mode):
  // set after the ticket was added, the new worker's kill could find the old mode and
  // wait on the same latch.
  mode = kPlain;
  CHECK(w.start(), "start() makes a new worker");
  const uint64_t m = w.add(12, "u@h", 10);
  CHECK(wait_for([] { return admitted_count.load() >= 1; }),
        "the new worker kills other statements");
  CHECK(w.remove(m), "remove");
  // The new worker has nothing left to kill, or to be refused, once it is through with
  // the kill it may be in: what is counted from here on is the abandoned worker's.
  CHECK(settled(w), "the new worker is through with that statement's kills");
  const int admitted_before = admitted_count.load(), refused_before = refused_count.load();
  latch.release();
  CHECK(wait_for([&] { return refused_count.load() == refused_before + 1; }),
        "the abandoned worker's kill is refused at the gate: it sends no KILL");
  std::this_thread::sleep_for(milliseconds(150));
  CHECK(admitted_count.load() == admitted_before && !was_killed(11),
        "its statement's ticket was dropped at the new start: no KILL from the new worker");
  CHECK(thread_ends.load() == ends, "the abandoned worker did not call thread_end");
  CHECK(w.remove(n), "remove");
  CHECK(w.pause(), "pause");
  w.stop();
  CHECK(thread_ends.load() == ends + 1, "the new worker called thread_end");
}

static void pause_waits_for_one_kill_not_the_batch() {
  scenario("pause() in the middle of a batch waits for the kill in flight, not for the batch");
  StatementWatchdog::Timing t = timing();
  t.pause_wait = kNever;
  StatementWatchdog w(hooks(), t);
  w.start();
  mode = kPlain;
  plain_kill_ms = 150;  // twelve of them: a batch of 1.8 s
  reset_counts();
  uint64_t tickets[12];
  for (int i = 0; i < 12; ++i) tickets[i] = w.add(20 + i, "u@h", 5);
  wait_for([] { return entered.load() >= 1; });
  const bool p = w.pause();
  const int before = entered.load();
  CHECK(p && before < 12, "pause() returned with most of the batch not started");
  std::this_thread::sleep_for(milliseconds(150));
  CHECK(entered.load() == before, "the rest of the batch is not killed while paused");
  // A ticket of the batch that was put back is removed like any other.
  CHECK(w.remove(tickets[11]), "remove of a put-back ticket");
  plain_kill_ms = 0;
  w.resume();
  CHECK(wait_for([] {
          for (int i = 0; i < 11; ++i)
            if (!was_killed(20 + i)) return false;
          return true;
        }),
        "the rest is killed after resume");
  CHECK(!was_killed(31), "but for the ticket that was removed");
  for (int i = 0; i < 11; ++i) w.remove(tickets[i]);
  w.pause();
  w.stop();
}

static void destroyed_with_its_worker_blocked() {
  scenario("the watchdog is destroyed with its worker blocked in a kill (process exit after a "
           "failed deinit): no std::terminate, the thread is let go");
  auto *w = new StatementWatchdog(hooks(), timing());
  w->start();
  mode = kBlockBeforeGate;
  latch.reset();
  reset_counts();
  const int ends = thread_ends.load();
  w->add(30, "u@h", 10);
  wait_for([] { return entered.load() == 1; });
  const auto t0 = Clock::now();
  delete w;  // a joinable std::thread destroyed here would call std::terminate
  CHECK(ms_since(t0) >= 150, "the destructor waits exit_wait, then lets the thread go");
  latch.release();
  CHECK(wait_for([] { return returned.load() == 1; }), "the abandoned worker finishes its kill");
  CHECK(refused_count.load() == 1 && admitted_count.load() == 0, "and sends no KILL");
  std::this_thread::sleep_for(milliseconds(50));
  CHECK(thread_ends.load() == ends, "an abandoned worker does not call thread_end");
}

static void destroyed_with_an_idle_worker() {
  scenario("the watchdog is destroyed with an idle worker: joined, without the exit_wait");
  StatementWatchdog::Timing t = timing();
  t.exit_wait = kNever;
  auto *w = new StatementWatchdog(hooks(), t);
  w->start();
  mode = kPlain;
  reset_counts();
  w->add(31, "u@h", 60000);
  const auto t0 = Clock::now();
  delete w;
  CHECK(ms_since(t0) < kSoon, "the destructor joins an idle worker at once");
}

// ----- the slow-down after Timing::max_kills ---------------------------------------------

static void slowed_down_after_max_kills() {
  scenario("after max_kills KILLs a ticket is kept, and killed at slow_rekill (issue 26)");
  CHECK(StatementWatchdog::Timing().max_kills == 120, "the default is 120 KILLs");
  CHECK(StatementWatchdog::Timing().slow_rekill == milliseconds(60000),
        "and then one every 60 s");
  StatementWatchdog::Timing t = timing();
  t.rekill = milliseconds(10);
  t.max_kills = 5;
  t.slow_rekill = milliseconds(150);
  StatementWatchdog w(hooks(), t);
  w.start();
  mode = kPlain;
  reset_counts();
  const uint64_t n = w.add(41, "u@h", 1);
  CHECK(wait_for([] { return slowed_calls() == 1; }), "the slowed hook is called");
  {
    std::lock_guard<std::mutex> l(seen.m);
    CHECK(seen.admitted_at_slowed == 5, "after exactly max_kills KILLs");
    CHECK(seen.slowed_connection == 41, "for that connection");
    CHECK(seen.slowed_kills == 5 && seen.slowed_interval == milliseconds(150),
          "and is told the number of KILLs and the interval from now on");
  }
  CHECK(wait_for([] { return admitted_count.load() >= 8; }), "the ticket is kept: KILLs go on");
  const long gap = shortest_gap_ms(5);
  std::printf("     KILLs 5 to 8 came %ld ms apart or more (slow_rekill 150 ms, rekill 10 ms)\n",
              gap);
  CHECK(gap >= 150, "at the slow interval, not the rekill interval");
  CHECK(slowed_calls() == 1, "the hook is called once");
  CHECK(!w.retired_idle(n), "a slowed ticket is registered, not retired");
  // Between two kills: one in flight is landing, rightly, and would be counted late.
  CHECK(paused(w), "pause between two kills");
  CHECK(!w.landing(n) && w.remove(n), "the statement's end removes it");
  const int at_end = entered.load();
  w.resume();
  std::this_thread::sleep_for(milliseconds(350));
  CHECK(entered.load() == at_end, "no kill after its end");
  CHECK(w.pause(), "pause");
  w.stop();
}

static void slow_down_is_per_statement() {
  scenario("the slow-down is a statement's: the connection's next statement is killed at the "
           "rekill interval again");
  StatementWatchdog::Timing t = timing();
  t.rekill = milliseconds(5);
  t.max_kills = 2;
  t.slow_rekill = kNever;
  StatementWatchdog w(hooks(), t);
  w.start();
  mode = kPlain;
  reset_counts();
  const uint64_t n = w.add(46, "u@h", 1);
  CHECK(wait_for([] { return slowed_calls() == 1; }), "a statement is slowed down");
  CHECK(w.remove(n), "it ends");
  const uint64_t n2 = w.add(46, "u@h", 1);
  // Its second KILL would be slow_rekill (a minute) away if the count had been kept.
  CHECK(wait_for([] { return slowed_calls() == 2; }),
        "the next statement gets max_kills KILLs of its own, at the rekill interval");
  CHECK(admitted_count.load() == 4, "two KILLs each");
  CHECK(w.remove(n2), "remove");
  CHECK(w.pause(), "pause");
  w.stop();
}

static void refused_kills_count_and_are_retried() {
  scenario("KILLs the server refuses (1095) count towards the slow-down, and are tried for as "
           "long as the statement runs");
  StatementWatchdog::Timing t = timing();
  t.rekill = milliseconds(5);
  t.max_kills = 3;
  t.slow_rekill = milliseconds(100);
  StatementWatchdog w(hooks(), t);
  w.start();
  mode = kDeny;
  reset_counts();
  const uint64_t n = w.add(42, "u@h", 1);
  CHECK(wait_for([] { return slowed_calls() == 1; }), "slowed down after refused KILLs");
  {
    std::lock_guard<std::mutex> l(seen.m);
    CHECK(seen.admitted_at_slowed == 3, "after exactly max_kills of them");
    CHECK(seen.denied_logged_at_slowed == 2,
          "the attempts after the first were told that the refusal was logged");
  }
  CHECK(wait_for([] { return admitted_count.load() >= 6; }), "a refused KILL is still tried again");
  CHECK(shortest_gap_ms(3) >= 100, "at the slow interval");
  mode = kPlain;  // the statement left the DEFINER routine: KILLs reach it now
  const int denied_until = admitted_count.load();
  CHECK(wait_for([&] { return admitted_count.load() > denied_until + 1; }),
        "and a later one reaches the statement");
  CHECK(slowed_calls() == 1, "the hook was called once");
  // Between two kills: one that was started and had not counted itself would be
  // counted after its statement's end.
  CHECK(paused(w), "pause between two kills");
  CHECK(w.remove(n), "remove");
  const int at_end = entered.load();
  w.resume();
  std::this_thread::sleep_for(milliseconds(250));
  CHECK(entered.load() == at_end, "no kill after that");
  CHECK(w.pause(), "pause");
  w.stop();
}

static void slowed_ticket_can_still_be_dropped() {
  scenario("a slowed ticket whose connection is then seen idle is dropped and retired; one "
           "whose kill can never work is dropped (issue 26)");
  StatementWatchdog::Timing t = timing();
  t.rekill = milliseconds(5);
  t.max_kills = 2;
  t.slow_rekill = milliseconds(50);
  StatementWatchdog w(hooks(), t);
  w.start();
  mode = kPlain;
  reset_counts();
  const uint64_t n = w.add(45, "u@h", 1);
  CHECK(wait_for([] { return slowed_calls() == 1; }), "slowed down");
  mode = kIdleNow;  // its statement ended unreported, and the connection waits
  CHECK(wait_for([] { return idle_registered.load() >= 1; }), "a kill sees it idle");
  CHECK(settled(w) && idle_reports.load() == 1 && w.retired_idle(n),
        "dropped as idle at the next look");
  const int at_drop = entered.load();
  std::this_thread::sleep_for(milliseconds(200));
  CHECK(entered.load() == at_drop, "no further kill session");
  CHECK(w.remove(n) && !w.retired_idle(n), "remove");
  mode = kPermanentNow;
  const uint64_t n2 = w.add(45, "u@h", 1);
  CHECK(wait_for([&] { return entered.load() == at_drop + 1; }), "a kill reports kPermanent");
  std::this_thread::sleep_for(milliseconds(100));
  CHECK(entered.load() == at_drop + 1 && !w.retired_idle(n2), "dropped, not retired");
  CHECK(w.remove(n2), "remove");
  CHECK(w.pause(), "pause");
  w.stop();
}

#ifdef MCP_GUARD_TEST_HOOKS
static void test_hook_changes_the_slow_down() {
  scenario("test_set_slowdown() (test builds): the values it sets are the ones kills go by, "
           "and the ones the slowed hook is told");
  StatementWatchdog::Timing t = timing();
  t.rekill = milliseconds(5);
  StatementWatchdog w(hooks(), t);  // max_kills 1000000: no slow-down as constructed
  w.start();
  mode = kPlain;
  reset_counts();
  w.test_set_slowdown(2, milliseconds(120));
  const uint64_t n = w.add(47, "u@h", 1);
  CHECK(wait_for([] { return slowed_calls() == 1; }), "slowed down after the 2 KILLs it set");
  {
    std::lock_guard<std::mutex> l(seen.m);
    CHECK(seen.admitted_at_slowed == 2 && seen.slowed_kills == 2 &&
              seen.slowed_interval == milliseconds(120),
          "the hook is told 2 KILLs and 120 ms, not the constructor's values");
  }
  CHECK(wait_for([] { return admitted_count.load() >= 4; }), "KILLs go on");
  CHECK(shortest_gap_ms(2) >= 120, "at the interval it set");
  CHECK(w.remove(n), "remove");
  w.test_set_slowdown(3, milliseconds(1500));
  const uint64_t n2 = w.add(47, "u@h", 1);
  CHECK(wait_for([] { return slowed_calls() == 2; }), "set again: the next statement is slowed");
  {
    std::lock_guard<std::mutex> l(seen.m);
    CHECK(seen.slowed_kills == 3 && seen.slowed_interval == milliseconds(1500),
          "and the hook is told 3 KILLs and 1500 ms");
  }
  CHECK(w.remove(n2), "remove");
  CHECK(w.pause(), "pause");
  w.stop();
}
#endif

// ----- a connection that is seen to run no statement (a statement end that was lost) ----

static void idle_connection_loses_its_ticket() {
  scenario("the connection is seen idle: the ticket is dropped without a KILL, and the "
           "connection's next statement is watched");
  StatementWatchdog::Timing t = timing();
  t.rekill = milliseconds(10);
  StatementWatchdog w(hooks(), t);
  w.start();
  mode = kIdleNow;
  reset_counts();
  const uint64_t n = w.add(43, "u@h", 1);  // its end is never reported
  CHECK(wait_for([] { return returned.load() == 1; }), "the kill function ran");
  std::this_thread::sleep_for(milliseconds(200));  // 20 rekill intervals
  CHECK(entered.load() == 1, "no further kill session for the idle connection");
  CHECK(idle_registered.load() == 1 && admitted_count.load() == 0,
        "it was registered, and no KILL was sent");
  CHECK(slowed_calls() == 0, "an idle drop is not a slow-down");
  CHECK(!w.landing(n) && w.remove(n), "the late remove() is a no-op");
  mode = kPlain;
  const uint64_t n2 = w.add(43, "u@h", 1);
  CHECK(wait_for([] { return admitted_count.load() >= 1; }),
        "the connection's next statement is watched and killed");
  CHECK(w.remove(n2), "remove");
  CHECK(w.pause(), "pause");
  w.stop();
}

static void retired_idle_only_for_a_ticket_dropped_as_idle() {
  scenario("retired_idle() is true only for a ticket dropped as idle, until its remove() "
           "(issue 23)");
  StatementWatchdog::Timing t = timing();
  t.rekill = milliseconds(10);
  t.max_kills = 2;
  StatementWatchdog w(hooks(), t);
  w.start();
  CHECK(!w.retired_idle(0) && !w.retired_idle(12345), "false for no ticket and an unknown one");
  mode = kIdleNow;
  reset_counts();
  const uint64_t n = w.add(50, "u@h", 60000);
  CHECK(!w.retired_idle(n), "false while the ticket is registered, before its deadline");
  CHECK(w.remove(n) && !w.retired_idle(n), "false after remove() of a registered ticket");
  const uint64_t n1 = w.add(50, "u@h", 1);  // its end is never reported
  CHECK(wait_for([] { return returned.load() >= 1; }), "the kill saw the connection idle");
  // Asked once the worker has acted on that: asked while the kill is in flight, it is a
  // statement that starts under the ticket, and the ticket is rightly kept.
  CHECK(settled(w), "the worker acted on it");
  CHECK(w.retired_idle(n1), "true after the ticket was dropped as idle");
  CHECK(w.retired_idle(n1), "and still true when asked again");
  std::this_thread::sleep_for(milliseconds(100));
  CHECK(entered.load() == 1, "asking does not bring the ticket back: no further kill session");
  CHECK(w.remove(n1), "remove() of the retired ticket");
  CHECK(!w.retired_idle(n1), "false after remove()");
  mode = kPlain;  // KILLs reach the server: slowed down after max_kills
  const uint64_t n2 = w.add(50, "u@h", 1);
  CHECK(wait_for([] { return slowed_calls() == 1; }), "a ticket is slowed down after max_kills");
  CHECK(!w.retired_idle(n2), "false for a ticket that was slowed down");
  CHECK(w.remove(n2) && !w.retired_idle(n2), "and after its remove()");
  mode = kPermanentNow;
  const int before = returned.load();
  const uint64_t n3 = w.add(50, "u@h", 1);
  CHECK(wait_for([&] { return returned.load() == before + 1; }), "a kill reports kPermanent");
  std::this_thread::sleep_for(milliseconds(50));
  CHECK(returned.load() == before + 1, "the ticket was dropped (no further kill)");
  CHECK(!w.retired_idle(n3), "false for a ticket dropped as kPermanent");
  CHECK(w.remove(n3), "remove");
  // Dropped as idle, and its caller never asks or removes: a new start() forgets it.
  mode = kIdleNow;
  const int before2 = returned.load();
  const uint64_t n4 = w.add(51, "u@h", 1);
  CHECK(wait_for([&] { return returned.load() >= before2 + 1; }), "another is dropped as idle");
  CHECK(settled(w) && w.retired_idle(n4), "retired");
  CHECK(w.pause(), "pause");
  w.stop();
  CHECK(w.retired_idle(n4), "still known with the worker stopped");
  CHECK(w.start() && !w.retired_idle(n4),
        "a new start() forgets the earlier worker's retired tickets");
  CHECK(w.pause(), "pause");
  w.stop();
}

static void statement_started_while_the_connection_was_seen_idle() {
  scenario("a statement starts under the ticket while the kill session sees the connection "
           "idle: the ticket is kept, and the statement is killed");
  StatementWatchdog::Timing t = timing();
  t.retry = milliseconds(10);
  t.rekill = kNever;
  StatementWatchdog w(hooks(), t);
  w.start();
  mode = kIdleBlocked;  // the look has been made (idle); the kill has not returned
  latch.reset();
  reset_counts();
  const uint64_t n = w.add(52, "u@h", 1);
  CHECK(wait_for([] { return entered.load() == 1; }), "the kill is in flight");
  CHECK(!w.retired_idle(n),
        "the caller asks at its next start: not retired, the statement runs under the ticket");
  mode = kPlain;  // the connection runs that statement now
  latch.release();
  // At least once: the retry, 10 ms later, may have returned as well by now.
  CHECK(wait_for([] { return returned.load() >= 1; }), "the kill returns kIdle");
  CHECK(wait_for([] { return admitted_count.load() == 1; }),
        "the ticket was kept, and the statement is killed at the retry interval");
  CHECK(idle_reports.load() == 1 && idle_registered.load() == 1,
        "the ticket was registered when it reported idle, the one time it did");
  CHECK(!w.retired_idle(n), "the ticket is not retired idle");
  CHECK(w.remove(n) && !w.retired_idle(n), "remove");
  CHECK(settled(w), "the worker is through with that statement's kills");
  // The same without a start in between: the kIdle is acted on.
  mode = kIdleBlocked;
  latch.reset();
  reset_counts();
  const uint64_t n2 = w.add(52, "u@h", 1);
  CHECK(wait_for([] { return entered.load() == 1; }), "a second kill is in flight");
  latch.release();
  // Nothing may ask about the ticket before the worker has acted on that kill.
  CHECK(settled(w) && w.retired_idle(n2),
        "nothing started meanwhile: the ticket is retired idle");
  CHECK(entered.load() == 1, "by that one kill session");
  // A start during one kill does not protect the ticket from a later kill's kIdle.
  mode = kIdleBlocked;
  latch.reset();
  reset_counts();
  const uint64_t n3 = w.add(53, "u@h", 1);
  CHECK(wait_for([] { return entered.load() == 1; }), "a third kill is in flight");
  CHECK(!w.retired_idle(n3), "a start during it");
  mode = kIdleNow;  // that statement ends, its end unreported too; the connection idles
  latch.release();
  // The first kill's kIdle is not acted on and the second one's is: no question in
  // between, which would be another start, and a third kill session.
  CHECK(wait_for([] { return returned.load() >= 2; }), "the kill is tried again");
  CHECK(settled(w) && w.retired_idle(n3),
        "the next look finds it idle and the ticket is retired");
  CHECK(entered.load() == 2 && admitted_count.load() == 0,
        "by the second kill session, with no KILL sent");
  CHECK(w.remove(n2) && w.remove(n3), "remove");
  CHECK(w.pause(), "pause");
  w.stop();
}

// ----- everything at once, for the sanitizers ---------------------------------------------

static void stress_ends_against_kills_and_pauses() {
  scenario("stress: 8 sessions' statements end while their kills connect, execute and "
           "return, and a deinit pauses and resumes");
  StatementWatchdog::Timing t = timing();
  t.rekill = milliseconds(2);
  t.retry = milliseconds(1);
  t.land_wait = kNever;
  t.pause_wait = milliseconds(50);
  StatementWatchdog w(hooks(), t);
  w.start();
  mode = kStress;
  reset_counts();
  std::atomic<bool> done{false};
  std::atomic<int> removes_false{0}, pauses{0};
  std::vector<std::thread> sessions;
  for (int c = 0; c < 8; ++c)
    sessions.emplace_back([&, c] {
      std::mt19937 rng(c + 1);
      for (int i = 0; i < 400; ++i) {
        const uint64_t n = w.add(100 + c, "u@h", 1 + rng() % 3);
        std::this_thread::sleep_for(std::chrono::microseconds(rng() % 5000));
        if (!w.remove(n)) ++removes_false;
        mark_ended(n);
      }
    });
  std::thread deinit([&] {
    while (!done.load()) {
      if (w.pause()) {
        ++pauses;
        std::this_thread::sleep_for(milliseconds(2));
        w.resume();
      }
      std::this_thread::sleep_for(milliseconds(7));
    }
  });
  for (auto &s : sessions) s.join();
  done = true;
  deinit.join();
  std::printf("     kills entered=%d admitted=%d refused at the gate=%d pauses=%d\n",
              entered.load(), admitted_count.load(), refused_count.load(), pauses.load());
  CHECK(violations.load() == 0,
        "no KILL was sent, or still executing, after its statement's end returned");
  CHECK(removes_false.load() == 0, "no remove() gave up");
  CHECK(admitted_count.load() > 50 && refused_count.load() > 50,
        "both sides of the gate were exercised");
  CHECK(wait_for([&] { return w.pause(); }), "pause");
  w.stop();
}

static void stress_idle_reports_and_slow_down() {
  scenario("stress: idle reports, KILLs, a slow-down after 2 and ends together, with the "
           "callers asking retired_idle()");
  StatementWatchdog::Timing t = timing();
  t.rekill = milliseconds(1);
  t.retry = milliseconds(1);
  t.land_wait = kNever;
  t.max_kills = 2;
  t.slow_rekill = milliseconds(2);
  StatementWatchdog w(hooks(), t);
  w.start();
  mode = kStressIdle;
  reset_counts();
  std::atomic<int> removes_false{0}, retired_seen{0}, retired_lost{0}, retired_after_remove{0};
  std::vector<std::thread> sessions;
  for (int c = 0; c < 8; ++c)
    sessions.emplace_back([&, c] {
      std::mt19937 rng(c + 100);
      for (int i = 0; i < 300; ++i) {
        const uint64_t n = w.add(200 + c, "u@h", 1 + rng() % 2);
        std::this_thread::sleep_for(std::chrono::microseconds(rng() % 8000));
        // As the guard does at a top-level start: ask, with the worker at any point.
        if (rng() % 2 == 0 && w.retired_idle(n)) {
          ++retired_seen;
          if (!w.retired_idle(n)) ++retired_lost;  // stays true until remove()
        }
        if (!w.remove(n)) ++removes_false;
        if (w.retired_idle(n)) ++retired_after_remove;
        mark_ended(n);
      }
    });
  for (auto &s : sessions) s.join();
  std::printf("     kills entered=%d admitted=%d idle reports=%d slowed=%d\n", entered.load(),
              admitted_count.load(), idle_reports.load(), slowed_calls());
  CHECK(violations.load() == 0,
        "no KILL was sent, or still executing, after its statement's end returned");
  CHECK(removes_false.load() == 0, "no remove() gave up");
  std::printf("     retired_idle() true for %d tickets\n", retired_seen.load());
  CHECK(retired_seen.load() > 5, "retired_idle() was true for tickets dropped as idle");
  CHECK(retired_lost.load() == 0, "and stayed true until remove()");
  CHECK(retired_after_remove.load() == 0, "no ticket is retired idle after its remove()");
  CHECK(idle_reports.load() > 20 && slowed_calls() > 0 && admitted_count.load() > 50,
        "every path was exercised");
  CHECK(wait_for([&] { return w.pause(); }), "pause");
  w.stop();
}

int main() {
  std::setvbuf(stdout, nullptr, _IOLBF, 0);  // a run that hangs shows where, in a CI log
  end_does_not_wait_for_a_kill_before_its_gate();
  end_waits_for_an_admitted_kill();
  end_gives_up_on_a_kill_that_does_not_return();
  end_reported_while_the_kill_session_looks();
  pause_does_not_hang_on_a_blocked_kill();
  abandoned_worker_sends_no_kill();
  pause_waits_for_one_kill_not_the_batch();
  destroyed_with_its_worker_blocked();
  destroyed_with_an_idle_worker();
  slowed_down_after_max_kills();
  slow_down_is_per_statement();
  refused_kills_count_and_are_retried();
  slowed_ticket_can_still_be_dropped();
#ifdef MCP_GUARD_TEST_HOOKS
  test_hook_changes_the_slow_down();
#endif
  idle_connection_loses_its_ticket();
  retired_idle_only_for_a_ticket_dropped_as_idle();
  statement_started_while_the_connection_was_seen_idle();
  stress_ends_against_kills_and_pauses();
  stress_idle_reports_and_slow_down();
  std::printf("%s (%d failures)\n", failures ? "FAILED" : "ok", failures);
  return failures ? 1 : 0;
}
