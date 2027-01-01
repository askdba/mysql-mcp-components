/*
   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License, version 2.0,
   as published by the Free Software Foundation.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License, version 2.0, for more details.
*/

// The statement watchdog of component_mcp_guard: which statement is due for a KILL, and
// what a statement's end, a component deinit and a process exit may wait for. Kept free
// of server headers (the kill itself is a function the component supplies) so that these
// waits can be exercised on their own, with a kill that blocks, under ThreadSanitizer.

#ifndef MCP_GUARD_WATCHDOG_H
#define MCP_GUARD_WATCHDOG_H

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <exception>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace mcp_guard {

// MySQL's max_execution_time covers only top-level read-only SELECT statements. Watch every
// top-level MCP statement so the same floor also stops DO, stored-program calls and lock waits.
//
// What may wait for a kill, and why (each of these was a hang or an abort once):
//
// A kill is a session of its own: connect, KILL QUERY <connection id>, close. It takes
// the component registry's read lock (to acquire and to release its services), and on
// 8.4 an UNINSTALL COMPONENT holds that lock for writing through the deinit of the
// component it unloads (see pause()), which may itself be waiting for a statement to end
// (component_mcp joins its running tool call). So a kill can be blocked for as long as
// some statement runs, and nothing a statement's end waits for may be a kill in that
// state.
//
// KILL QUERY names a connection, not a statement. Sent for statement N, it interrupts
// whatever that connection runs when it arrives; if N has ended and N+1 has started,
// N+1. The server protects a statement from a kill that arrives before it starts (the
// flag is cleared after the statement end event, sql_parse.cc mysql_execute_command, and
// at the start of the next command, dispatch_command; a connection that waits for its
// next command does not take the flag at all, THD::awake), so the kill is harmless when
// it arrives no later than N's end event, which is where remove() is called from.
//
// Both hold with a gate around the one step that matters (KillGate): the kill function
// calls admit() immediately before it sends the KILL, on a session that is already
// connected, and landed() as soon as the KILL has returned. admit() refuses when the
// statement has ended (its ticket was removed), and remove() waits only for a kill
// between admit() and landed():
//   - A kill that is connecting, or blocked on the registry, has not been admitted.
//     remove() marks its ticket cancelled and returns at once; the kill is refused at
//     the gate when it gets there and no KILL is sent.
//   - A kill that has been admitted is executing its KILL statement, on an open session,
//     with, ordinarily, nothing left to acquire. remove() waits for it, so it arrives
//     during N's end event, as before.
// That second wait is bounded all the same (Timing::land_wait): the server gives no
// guarantee about what a statement in flight may wait for (the registry again, for one:
// a session's event caches are filled anew from it at the first event after a component
// that listens to events was loaded or unloaded, reference_cache cache.cc), and an
// unbounded wait here is a server that hangs. If the bound expires, remove() returns
// false and the KILL for N can still arrive later, on a later statement of the
// connection. The caller then refuses that connection's statements until
// landing(ticket) is false, so the late KILL meets a refusal, not a running statement.
// That leaves the KILL that arrives after the server last cleared the flag for a
// statement (at the start of its command or, for a later statement of a multi-statement
// packet, at the end of the one before) and before the guard is asked about that
// statement, which is while it is parsed: it has returned by then, landing(ticket) is
// false, and the server would interrupt the statement ("Query execution was
// interrupted", 1317). Its flag is still on the session, though, and the caller reads
// it: when landing(ticket) has become false and the flag is set, it refuses that one
// statement too, before it runs. It takes a KILL statement that executes for longer
// than land_wait and returns within that one window.
// What is left is what the caller is not asked about. A command that raises no
// statement event (COM_STMT_PREPARE) can be interrupted by a late KILL that arrives
// during it. And in a multi-statement packet, a late KILL that arrives between a
// statement's end and the server's look at the flag before the next one
// (dispatch_command's loop) ends the packet there: the statements after it are not run.
//
// A ticket is not trusted to be removed. The server does not always report a statement's
// end (none is raised when another audit consumer refuses the same start, nor on some
// early returns), and the caller then drops the ticket only at the connection's next
// statement: on a connection that sends none, the ticket stayed, and its connection was
// sent a KILL QUERY every rekill interval for good (a kill session each time, and a KILL
// that could meet the connection's next statement as it started). Two things bound that:
//   - The kill function may report that the connection is not running a statement at
//     all (kIdle): the statement the ticket is for has then ended, whatever was
//     reported, and the ticket is dropped without a KILL.
//   - After Timing::max_kills KILLs that reached the server (kSent, and kDenied: the
//     server refused it) a ticket gets its next ones at Timing::slow_rekill, and the
//     slowed hook is called for it, once. A kill session that could not be made (kRetry)
//     has not tried at all and does not count. The ticket is not dropped (it was, and a
//     stored procedure whose statements each took one KILL and went on then ran
//     unwatched, see Timing::max_kills): it stays until its statement's end is reported,
//     its caller's next statement or disconnect, or kIdle, so what is left of the kills
//     for good is one every slow_rekill at a connection whose statement has ended
//     unreported and that cannot be seen to be idle (a proxy-authenticated session,
//     whose KILL is refused as well).
// The caller is not told when a ticket is dropped by the worker, and still holds its
// number. That is harmless for remove(), but a caller that lets a later statement run
// under a ticket it holds (the prepared statement of an EXECUTE runs under the EXECUTE's)
// would let it run under one that is gone, with no deadline at all. A ticket dropped as
// idle is therefore remembered until its remove(), and retired_idle() tells the caller:
// the connection was seen to run nothing, so whatever the caller counted as open is over
// and its next statement is a new one, to be registered. A ticket dropped as kPermanent
// is not remembered: its statement may well be running still, and it is left without a
// deadline on purpose, with everything it runs.
class StatementWatchdog {
 public:
  using Clock = std::chrono::steady_clock;

  enum class KillResult {
    kSent,       // the KILL reached the server: re-kill later
    kRetry,      // the kill session could not be made: try again at the short retry
    kDenied,     // the server refused this KILL (1095), which can be a passing state:
                 // keep the entry and try again at the re-kill interval
    kPermanent,  // this entry can never kill (logged), or its connection is gone: drop
                 // it, stop retrying
    kIdle,       // the connection is running no statement: the ticket's statement has
                 // ended without its end being reported. Drop the entry (and remember
                 // it, see retired_idle()); no KILL was sent
    kCancelled   // the gate refused (the statement has ended, or the worker was
                 // abandoned): no KILL was sent
  };

  struct Target {
    unsigned long long connection_id = 0;
    std::string user, host;
    bool denied_logged = false;  // the 1095 refusal of this statement's KILL was logged
  };

  struct Timing {
    std::chrono::milliseconds rekill{5000};  // between two KILLs of a statement still running
    // After a kill session that could not be made, and after one that found the
    // connection idle as its caller started a statement (see retired_idle()).
    std::chrono::milliseconds retry{1000};
    // remove(): for an admitted KILL to return. A KILL statement takes well under a
    // millisecond; this is the bound on a server that is stuck, not a tuning value.
    std::chrono::milliseconds land_wait{5000};
    // pause(): for the kill in flight to return. A kill takes a few milliseconds unless
    // it is blocked, and it may be blocked by the caller (see pause()).
    std::chrono::milliseconds pause_wait{2000};
    // The destructor: for the worker to exit before the thread is given up.
    std::chrono::milliseconds exit_wait{1000};
    // KILLs that reached the server (kSent, kDenied) before a ticket's next ones come at
    // slow_rekill: 120, ten minutes of them at the rekill interval. The first KILL QUERY
    // stops a statement that can be stopped at all; what is still registered after 120
    // is a statement that does not act on them, one whose KILL the server refuses, a
    // stored procedure whose statements each end quietly when killed (a bare SLEEP()
    // takes one KILL per statement and the procedure goes on), or a ticket whose
    // statement is gone and whose connection could not be seen to be idle. Only the
    // last of these is a ticket for nothing, and it cannot be told from the others, so
    // the ticket is kept and costs one kill session every slow_rekill.
    unsigned max_kills = 120;
    std::chrono::milliseconds slow_rekill{60000};  // between two KILLs after max_kills
  };

 private:
  struct Entry {
    Clock::time_point next;
    Target target;
    bool busy = false;       // in the worker's current batch: only the worker erases it
    bool admitted = false;   // its KILL statement is executing (between admit and landed)
    bool cancelled = false;  // removed while busy: the worker erases it, and sends no KILL
    bool reused = false;     // its caller started a statement under it during this kill
    unsigned kills = 0;      // KILLs that reached the server for it (kSent, kDenied)
  };

  struct Shared;

  // One worker thread's own flags (guarded by Shared::mutex). A worker can outlive the
  // watchdog's interest in it (abandon(), the destructor), and a new one can be started
  // meanwhile: what tells a worker to go, and what it reports, is its own.
  struct Worker {
    bool stop = false;       // leave the loop
    bool abandoned = false;  // detached: send no KILL, do not call thread_end
    bool in_kill = false;    // running a batch of kills, mutex released
    bool exited = false;     // has left its loop and touches nothing more
  };

 public:
  // One kill, handed to the kill function.
  class KillGate {
   public:
    // To be called immediately before the KILL is sent. False: the statement has ended,
    // send nothing (and return kCancelled).
    bool admit() {
      std::lock_guard<std::mutex> lock(s_->mutex);
      auto it = s_->entries.find(ticket_);
      if (it == s_->entries.end() || it->second.cancelled || w_->abandoned) return false;
      it->second.admitted = true;
      return true;
    }
    // To be called as soon as the KILL has returned, before the kill session is closed
    // (closing takes the registry lock).
    void landed() {
      {
        std::lock_guard<std::mutex> lock(s_->mutex);
        auto it = s_->entries.find(ticket_);
        if (it != s_->entries.end()) it->second.admitted = false;
      }
      s_->cv.notify_all();
    }
    uint64_t ticket() const { return ticket_; }
    // Whether the statement is still registered, as admit() would find it, without
    // admitting anything: for a kill function that is about to report kIdle and wants
    // to know whether the end was really lost or has just been reported.
    bool registered() const {
      std::lock_guard<std::mutex> lock(s_->mutex);
      auto it = s_->entries.find(ticket_);
      return it != s_->entries.end() && !it->second.cancelled && !w_->abandoned;
    }

   private:
    friend class StatementWatchdog;
    KillGate(Shared *s, const Worker *w, uint64_t ticket) : s_(s), w_(w), ticket_(ticket) {}
    Shared *s_;
    const Worker *w_;
    uint64_t ticket_;
  };

  // Plain function pointers: thread_init and thread_end run on the worker around its
  // loop (either may be null); kill runs on the worker with no lock held, and so does
  // slowed (may be null), which is told of a ticket that has had Timing::max_kills KILLs,
  // with the two values that were in effect for it: how many KILLs that was, and the
  // interval its next ones come at.
  struct Hooks {
    void (*thread_init)() = nullptr;
    void (*thread_end)() = nullptr;
    KillResult (*kill)(const Target &, KillGate &) = nullptr;
    void (*slowed)(const Target &, unsigned kills, std::chrono::milliseconds interval) = nullptr;
  };

  explicit StatementWatchdog(Hooks hooks) : StatementWatchdog(hooks, Timing()) {}
  StatementWatchdog(Hooks hooks, Timing timing) : s_(std::make_shared<Shared>(hooks, timing)) {}

  StatementWatchdog(const StatementWatchdog &) = delete;
  StatementWatchdog &operator=(const StatementWatchdog &) = delete;

  // The process can exit, and this object be destroyed, with the worker still running:
  // when a deinit failed before it stopped the watchdog (the server then keeps the
  // component loaded, also at shutdown, where nothing calls deinit again) exit() runs
  // the static destructors with the thread alive. A joinable std::thread destroyed
  // there calls std::terminate, so the server aborted instead of shutting down. And the
  // worker cannot simply be joined: it may be inside a kill that is blocked for good.
  // So: ask it to stop, give it a moment, and join it if it has left its loop; otherwise
  // detach it, as abandon() does.
  ~StatementWatchdog() {
    if (!thread_.joinable()) return;
    bool exited;
    {
      std::unique_lock<std::mutex> lock(s_->mutex);
      worker_->stop = true;
      worker_->abandoned = true;
      s_->cv.notify_all();
      exited = s_->cv.wait_for(lock, s_->timing.exit_wait, [&] { return worker_->exited; });
    }
    if (exited)
      thread_.join();
    else
      thread_.detach();
  }

  // Returns false when the thread could not be created: component init must then fail
  // cleanly instead of letting std::thread's exception escape into mysqld's init path.
  bool start() {
    std::lock_guard<std::mutex> lock(s_->mutex);
    if (thread_.joinable()) return true;
    s_->paused = false;
    // No ticket of an earlier worker's time is anybody's any more. They are all gone
    // when the library was unloaded in between, but not when it stayed mapped
    // (abandon()): a statement that was still running at the uninstall never has its
    // end reported, and its ticket would have the new worker send that connection a
    // KILL QUERY every rekill interval for good. (An abandoned worker that is still in
    // its kill looks its entry up again when it returns, and finds none.)
    s_->entries.clear();
    s_->idle.clear();
    try {
      worker_ = std::make_shared<Worker>();
      thread_ = std::thread(run, s_, worker_);
    } catch (const std::exception &) {  // std::system_error, std::bad_alloc
      worker_.reset();
      return false;
    }
    return true;
  }

  // Call pause() first when stopping from component deinit; see pause().
  void stop() {
    {
      std::lock_guard<std::mutex> lock(s_->mutex);
      if (!thread_.joinable()) return;
      worker_->stop = true;
    }
    s_->cv.notify_all();
    thread_.join();
    std::lock_guard<std::mutex> lock(s_->mutex);
    worker_.reset();
  }

  // For a deinit whose pause() failed: the worker is inside a kill that does not return
  // (most likely because it waits for the lock this deinit runs under), so it can be
  // neither joined nor waited for, and failing the deinit is worse than it looks: the
  // server keeps a component whose unload failed on the ignore list of its event
  // channels (reference_cache channel.cc, service_notification), so the guard would stay
  // installed, with its variables, and see no statement any more.
  // The worker is told to go and detached instead. From then on it sends no KILL (the
  // gate refuses), gives back the tickets of its batch, does not call the thread_end
  // hook and exits as soon as its kill function returns. Everything it touches until
  // then is in Shared and Worker, which it holds references to, and in the caller's
  // kill function: THE CALLER MUST KEEP THAT CODE MAPPED (the component pins its
  // library before it calls this). A later start() makes a new worker.
  void abandon() {
    {
      std::lock_guard<std::mutex> lock(s_->mutex);
      if (!thread_.joinable()) return;
      worker_->stop = true;
      worker_->abandoned = true;
      worker_.reset();
    }
    s_->cv.notify_all();
    thread_.detach();
  }

  // On 8.4, UNINSTALL COMPONENT runs deinit while the server holds the component
  // registry's write lock (8.4.11 dynamic_loader.cc: lock_registry_for_write is held
  // through unload_do_deinitialize_components; the same at shutdown, from
  // mysql_dynamic_loader_imp::deinit), and a kill session takes the registry's read
  // lock to acquire its services (mysql_command_services_imp.cc: srv_registry->acquire).
  // Joining the worker from deinit while a kill is in flight would therefore wait on a
  // thread that waits on the lock deinit's caller holds: the server hangs with the
  // registry locked. (26.10.0 releases the lock before it calls deinit; a kill is then
  // not blocked by the uninstall, but can be by anything else that holds the lock.)
  // So deinit first pauses the worker. pause() asks it to start no further kill and
  // waits, for at most Timing::pause_wait, for the one in flight to return (the rest of
  // its batch is put back, to be killed after resume()). A kill that is not blocked
  // returns within milliseconds, and pause() then guarantees that no kill starts until
  // resume() or stop(). A kill that has not returned by then is taken to be blocked on
  // the caller's lock: pause() gives up, leaves the worker running as before and returns
  // false. The caller then has abandon(), not stop().
  bool pause() {
    std::unique_lock<std::mutex> lock(s_->mutex);
    s_->paused = true;
    const auto quiet = [&] { return worker_ == nullptr || !worker_->in_kill; };
    if (s_->cv.wait_for(lock, s_->timing.pause_wait, quiet)) return true;
    s_->paused = false;
    s_->cv.notify_all();
    return false;
  }

  void resume() {
    {
      std::lock_guard<std::mutex> lock(s_->mutex);
      s_->paused = false;
    }
    s_->cv.notify_all();
  }

  uint64_t add(unsigned long long connection_id, const std::string &account,
               unsigned long timeout_ms) {
    const size_t at = account.rfind('@');
    if (connection_id == 0 || timeout_ms == 0 || at == std::string::npos) return 0;
    std::lock_guard<std::mutex> lock(s_->mutex);
    const uint64_t ticket = s_->next++;
    Entry &e = s_->entries[ticket];
    e.next = Clock::now() + std::chrono::milliseconds(timeout_ms);
    e.target.connection_id = connection_id;
    e.target.user = account.substr(0, at);
    e.target.host = account.substr(at + 1);
    s_->cv.notify_all();
    return ticket;
  }

  // The statement has ended. Returns once no KILL for it can be sent any more, without
  // waiting for a kill that has not reached its gate (see the class comment). False only
  // when an admitted KILL did not return within Timing::land_wait: it may still arrive,
  // until landing(ticket) is false.
  bool remove(uint64_t ticket) {
    if (ticket == 0) return true;
    std::unique_lock<std::mutex> lock(s_->mutex);
    s_->idle.erase(ticket);
    auto it = s_->entries.find(ticket);
    if (it == s_->entries.end()) return true;
    if (it->second.admitted) {
      s_->cv.wait_for(lock, s_->timing.land_wait, [&] {
        it = s_->entries.find(ticket);
        return it == s_->entries.end() || !it->second.admitted;
      });
      it = s_->entries.find(ticket);
      if (it == s_->entries.end()) return true;
    }
    if (!it->second.busy) {
      s_->entries.erase(it);
      return true;
    }
    // The worker has it in its batch (its kill is waiting its turn, connecting, closing
    // its session, or, when remove() gave up above, still executing): the worker drops
    // the entry when it gets back to it.
    it->second.cancelled = true;
    return !it->second.admitted;
  }

  // To be asked when the caller starts another statement while it holds a ticket (see
  // the class comment). True: the ticket was dropped because its connection was seen to
  // run no statement (kIdle); it stays true until remove(ticket). False for a ticket
  // that is registered, and for one that left in any other way.
  // The kill function looks at the connection before the worker acts on what it saw, so
  // a statement can start in between, on a connection just seen idle: the worker would
  // then drop the ticket under a statement the caller has just placed under it. Asking
  // here is what tells the worker: a kIdle from a kill that was in flight during this
  // call is not acted on, and the kill is tried again at the retry interval, when it
  // finds the connection running the statement, or idle once more.
  bool retired_idle(uint64_t ticket) {
    if (ticket == 0) return false;
    std::lock_guard<std::mutex> lock(s_->mutex);
    if (s_->idle.count(ticket) != 0) return true;
    auto it = s_->entries.find(ticket);
    if (it != s_->entries.end() && it->second.busy) it->second.reused = true;
    return false;
  }

#ifdef MCP_GUARD_TEST_HOOKS
  // Test builds only: another Timing::max_kills and slow_rekill, for the kills that
  // return from now on.
  void test_set_slowdown(unsigned max_kills, std::chrono::milliseconds slow_rekill) {
    std::lock_guard<std::mutex> lock(s_->mutex);
    s_->timing.max_kills = max_kills;
    s_->timing.slow_rekill = slow_rekill;
  }
#endif

  // True while the KILL of a ticket that remove() returned false for can still arrive.
  bool landing(uint64_t ticket) {
    if (ticket == 0) return false;
    std::lock_guard<std::mutex> lock(s_->mutex);
    auto it = s_->entries.find(ticket);
    return it != s_->entries.end() && it->second.admitted;
  }

 private:
  // Everything a worker uses, with its Worker. The worker holds a reference, so it
  // outlives a StatementWatchdog destroyed while the worker is blocked in a kill.
  struct Shared {
    Shared(Hooks h, Timing t) : hooks(h), timing(t) {}
    const Hooks hooks;
    Timing timing;  // guarded by mutex; changed only by test_set_slowdown()
    std::mutex mutex;
    std::condition_variable cv;
    std::map<uint64_t, Entry> entries;
    // Tickets dropped as idle (kIdle) and not removed by their caller yet: at most one
    // for each caller that holds a ticket. See retired_idle().
    std::set<uint64_t> idle;
    uint64_t next = 1;
    bool paused = false;  // deinit asked the worker to start no kill
  };

  static void run(std::shared_ptr<Shared> s, std::shared_ptr<Worker> w) {
    if (s->hooks.thread_init != nullptr) s->hooks.thread_init();
    std::unique_lock<std::mutex> lock(s->mutex);
    while (!w->stop) {
      if (s->paused) {  // deinit is deciding: start no kill (see pause())
        s->cv.wait(lock, [&] { return !s->paused || w->stop; });
        continue;
      }
      auto next = Clock::time_point::max();
      for (const auto &[ticket, e] : s->entries)
        if (!e.busy && e.next < next) next = e.next;
      if (next == Clock::time_point::max())
        s->cv.wait(lock);
      else
        s->cv.wait_until(lock, next);
      if (w->stop) break;
      if (s->paused) continue;
      std::vector<uint64_t> due;
      const auto now = Clock::now();
      for (auto &[ticket, e] : s->entries)
        if (!e.busy && e.next <= now) {
          e.busy = true;
          due.push_back(ticket);
        }
      if (due.empty()) continue;
      // Kills are sequential, in ticket order. A busy entry is erased only by the worker
      // whose batch it is in, so each lookup below finds its entry.
      w->in_kill = true;  // from here until the batch is done, pause() waits
      for (const uint64_t ticket : due) {
        auto it = s->entries.find(ticket);
        if (it == s->entries.end()) continue;
        if (it->second.cancelled) {  // ended while it waited its turn: no kill session
          s->entries.erase(it);
          continue;
        }
        if (w->stop || s->paused) {  // put back, still due
          it->second.busy = false;
          continue;
        }
        const Target target = it->second.target;
        it->second.reused = false;
        lock.unlock();
        KillGate gate(s.get(), w.get(), ticket);
        const KillResult r = s->hooks.kill(target, gate);
        lock.lock();
        it = s->entries.find(ticket);
        bool slowed = false;
        unsigned slowed_kills = 0;
        std::chrono::milliseconds slowed_interval{0};
        if (it != s->entries.end()) {
          it->second.admitted = false;
          const bool idle = r == KillResult::kIdle && !it->second.reused;
          if (it->second.cancelled || r == KillResult::kPermanent || idle) {
            // Ended, or retrying cannot help (logged by the kill). A cancelled ticket
            // has had its remove(): nobody will ask about it.
            if (idle && !it->second.cancelled) s->idle.insert(ticket);
            s->entries.erase(it);
          } else {
            // kCancelled without a cancelled entry is an abandoned worker's: the
            // statement still runs and is the next worker's to kill, at once.
            if (r == KillResult::kDenied) it->second.target.denied_logged = true;
            it->second.busy = false;
            if (r == KillResult::kSent || r == KillResult::kDenied)
              slowed = ++it->second.kills == s->timing.max_kills;
            if (slowed) {  // as they are now: test_set_slowdown() may change them
              slowed_kills = it->second.kills;
              slowed_interval = s->timing.slow_rekill;
            }
            // A kIdle that was not acted on (see retired_idle()) is looked at again soon.
            if (r != KillResult::kCancelled)
              it->second.next =
                  Clock::now() + (r == KillResult::kRetry || r == KillResult::kIdle
                                      ? s->timing.retry
                                      : it->second.kills >= s->timing.max_kills
                                            ? s->timing.slow_rekill  // see Timing::max_kills
                                            : s->timing.rekill);
          }
        }
        s->cv.notify_all();
        if (slowed && s->hooks.slowed != nullptr) {
          lock.unlock();
          s->hooks.slowed(target, slowed_kills, slowed_interval);
          lock.lock();
        }
      }
      w->in_kill = false;
      s->cv.notify_all();
    }
    const bool abandoned = w->abandoned;
    lock.unlock();
    if (!abandoned && s->hooks.thread_end != nullptr) s->hooks.thread_end();
    lock.lock();
    w->exited = true;
    lock.unlock();
    s->cv.notify_all();
  }

  std::shared_ptr<Shared> s_;
  std::shared_ptr<Worker> worker_;  // the running worker's, or null (guarded by s_->mutex)
  std::thread thread_;
};

}  // namespace mcp_guard

#endif  // MCP_GUARD_WATCHDOG_H
