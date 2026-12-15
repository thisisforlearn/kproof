# signal/exit/fork hunt — findings (2026-12-15)

Scope audited (read-only): `linux/kernel/signal.c`, `linux/kernel/exit.c`,
`linux/kernel/fork.c` only (kernel tree HEAD
`36727e33dc6a7655d52370afb22696a0b418d70c`, shallow single-commit checkout).
Outside files were consulted only to verify callee invariants (pid lookup,
compat sigset copying, `oom_adj_mutex` writer). No kernel files were
modified; no build/run was performed. Scratch dir:
`artifacts/tmp-w7-sig/` (empty).

Score = overall merger/confidence score out of 5, including proof
feasibility in QEMU (deterministic syscall trigger preferred).

Every line citation below was re-read after drafting.

## Duplicate-search gate (HARD GATE) — status for every finalist

All finalists below are **UNVERIFIED** for duplicates; no duplicate was
confirmed, but the search services were unreachable from this environment:

- `websearch` tool — queries on `rt_sigpending sigsetsize`,
  legacy `clone()` upper-32-bit truncation, and syzbot signal/sigqueue
  bugs all failed `HTTP 402`.
- `lore.kernel.org/all/?q=rt_sigpending+sigsetsize` and
  `patchwork.kernel.org/api/patches/?q=clone+lower_32+flags` — both
  returned an Anubis bot-wall ("Making sure you're not a bot!").
- syzbot dashboard (`syzkaller.appspot.com`) was reachable (homepage
  lists open bugs across subsystems), but no targeted per-finalist
  subsystem query could be extracted from it in this environment.

Per instructions, unreachable => UNVERIFIED (not dropped). **Re-run
lore/PatchWork/syzbot searches for each title below before submitting any
of them.**

---

## F1. `do_notify_parent()` upgrades `exit_signal == 0` to `SIGCHLD` after a parent exec — and can then auto-reap a child that was never meant to autoreap

Score: **3/5** (impact 2, confidence 3, proof 5) — Duplicate: UNVERIFIED

Locations:

- `kernel/signal.c:2251-2252`: `valid_signal(0)` is true (`sig <= _NSIG`),
  so `sig == 0` reaches the conversion below; it does not warn/return.
- `kernel/signal.c:2262-2269`: `if (sig != SIGCHLD) { if (parent_exec_id
  mismatch) sig = SIGCHLD; }` — this intentionally downgrades non-SIGCHLD
  exit signals from a pre-exec child to `SIGCHLD` for the new parent
  image, but it also matches `sig == 0` ("deliver no exit signal"),
  a value reachable via `clone3()`/`clone()` with `exit_signal/CSIGNAL
  == 0` and without `CLONE_AUTOREAP` (`kernel/fork.c:2780` accepts 0;
  the autoreap case is separately rejected there only via
  `kernel/fork.c:2080-2087` in `copy_process()`).
- `kernel/signal.c:2307-2327`: once `sig` has been rewritten to
  `SIGCHLD`, the `SIG_IGN`/`SA_NOCLDWAIT` autoreap test fires and sets
  `autoreap = true` (and zeroes `sig`).
- `kernel/exit.c:760-772` (`exit_notify()`): `autoreap` from
  `do_notify_parent(tsk, tsk->exit_signal)` flips the leader straight
  to `EXIT_DEAD` and `release_task()`s it — no zombie is left.
- Contrast `kernel/exit.c:1166` (`eligible_child()`): an
  `exit_signal == 0` child is a "clone" child (`!= SIGCHLD`), i.e. it
  is waitable via `__WCLONE`/`__WALL` — the no-exec path indeed leaves
  it a zombie for `wait4()` (the `sig == SIGCHLD` autoreap test at
  `signal.c:2307` cannot fire when `sig` stays 0).

Analysis: exec() by the parent should not change the waitability of a
child created before the exec. With no exec, the `exit_signal == 0`
child stays zombie until reaped with `__WALL|__WCLONE`, and nobody gets
a signal. After an exec (new image), the same child is silently
converted to a `SIGCHLD` child; if the new image sets
`SIGCHLD` to `SIG_IGN` (a common daemon pattern) or `SA_NOCLDWAIT`, the
child is auto-reaped — exit status/rusage are destroyed before the new
image can `wait4()` it (`ECHILD`). Exec-id downgrade of a *nonzero*
custom exit signal is defensible; downgrading the "no signal" sentinel
0 is not — it manufactures both a signal and autoreap semantics the
creator never asked for. Note the `CLONE_AUTOREAP` children are not
affected either way (`signal.c:2329-2332` re-zeroes `sig`), which makes
the accidental-autoreap path for plain `exit_signal == 0` children the
odd one out.

Trigger (deterministic, QEMU): raw `clone3()` (or `clone()`) with
`exit_signal = 0`, no `CLONE_AUTOREAP`; child blocks on a pipe, then
`_exit(42)`. Parent `execve()`s a helper (passing the child pid) that
does `signal(SIGCHLD, SIG_IGN)` *first*, then releases the child via
the pipe and loops `wait4(child, &st, __WALL|WNOHANG)`. Baseline: the
child is auto-reaped at exit; `wait4` returns `-1/ECHILD` and no
`SIGCHLD` handler ever runs. Patched (guard below): child remains a
zombie; `wait4` returns the pid with status `42 << 8`. Control leg
without the exec (parent just sets `SIG_IGN` and waits `__WALL`)
already returns the status on baseline — that asymmetry is the bug.

Proof feasibility (5/5): pure userspace, two pipes for
synchronization, no races/timing windows, no special config. Raw
syscalls via `syscall(SYS_clone3, ...)` are needed only to pass
`exit_signal = 0` cleanly; legacy `clone()` with `CSIGNAL == 0` works
too.

Suggested fix direction: narrow the conversion at `signal.c:2262` to
nonzero signals only, e.g. `if (sig && sig != SIGCHLD)` (keep the
`valid_signal(0)` early handling). That preserves the security-domain
downgrade for real custom exit signals while leaving "no signal"
children signal-less and normally waitable. (Maintainer may prefer
computing the autoreap test from the pre-conversion signal instead;
either kills the manufactured autoreap.)

## F2. Legacy `clone()` silently truncates the upper 32 bits of `clone_flags` — clone3-only flags and unknown high bits are dropped instead of rejected

Score: **2/5** (impact 1, confidence 4, proof 5, acceptance 1) —
Duplicate: UNVERIFIED

Locations:

- `kernel/fork.c:2933-2943` (`SYSCALL_DEFINE5(clone, ...)` normal-order
  variant; the `CLONE_BACKWARDS*` variants at `fork.c:2911-2931` feed
  the same `lower_32_bits()` pattern):
  `.flags = (lower_32_bits(clone_flags) & ~CSIGNAL)` and
  `.exit_signal = (lower_32_bits(clone_flags) & CSIGNAL)`.
  Reservation is silent: no check that bits 32..63 are zero.
- Contrast `kernel/fork.c:3042-3049` (`clone3_args_valid()`):
  unknown flag bits are rejected (`kargs->flags & ~(CLONE_LEGACY_FLAGS
  | CLONE_CLEAR_SIGHAND | CLONE_INTO_CGROUP | CLONE_AUTOREAP |
  CLONE_NNP | CLONE_PIDFD_AUTOKILL | CLONE_EMPTY_MNTNS)`).

Analysis: on 64-bit, a raw `clone()` caller can pass the clone3-only
flags defined at `(1ULL << 32)`..`(1ULL << 37)` (e.g.
`CLONE_CLEAR_SIGHAND`, `CLONE_AUTOREAP`) or arbitrary bits up to
bit 63. All of them vanish in `lower_32_bits()` before
`kernel_clone()`/`copy_process()` ever see them: the child is created
*successfully* with the parent's sighand table inherited (for
`CLONE_CLEAR_SIGHAND`), normally reaped (for `CLONE_AUTOREAP`), etc. —
the exact opposite of the silently-dropped request, with no error.
`clone3()` on the same values returns `-EINVAL`. I.e. the identical
flag word is a hard error on one syscall and a silent semantic no-op
on its predecessor. Note `uapi/linux/sched.h:36-42` labels bits
32..37 "Flags for the clone3() syscall", which cuts against honoring
them on `clone()` — the complaint is the *silence*, not the
non-support: garbage/unknown high bits should fail loudly like
clone3, not be half-applied by truncation. All low-32 bits are
currently assigned (CSIGNAL 0-7 plus `CLONE_*` 8-31), so no
legitimate low-bit flag is affected by rejecting only bits >= 32.

Trigger (QEMU): parent installs a `SIGUSR1` handler; raw
`syscall(SYS_clone, SIGCHLD | (1UL << 32) /* CLONE_CLEAR_SIGHAND */,
0, &ptid, 0, 0)`. Baseline: returns a pid; child (before exec) still
sees the inherited handler (`sigaction(SIGUSR1, NULL, &old)` reports
the custom handler). Patched: `-EINVAL`, no child. Same leg with
flag bit 40 set (unknown) — baseline succeeds, clone3 fails.

Proof feasibility (5/5): single-threaded, no config dependency
(beyond a 64-bit guest for the upper bits to exist). Raw syscall
needed; glibc's `clone()` wrapper takes `int` flags and cannot
express the test.

Suggested fix direction: in the legacy `clone` syscall wrappers
(`fork.c:2911-2944`, whichever variant an arch compiles), reject
nonzero upper bits before building `kernel_clone_args`, e.g.
`if (clone_flags >> 32) return -EINVAL;` guarded so 32-bit builds
are unaffected. Acceptance risk is real (somebody may pass garbage
high bits hoping they are ignored — that is precisely the behaviour
clone3 already refuses), hence the low score; flag it honestly to
maintainers as an ABI-tightening.

## F3. `rt_sigpending()` (and compat) accept `sigsetsize < sizeof(sigset_t)` and silently truncate the returned mask

Score: **2/5** (impact 1, confidence 4, proof 5, acceptance 2) —
Duplicate: UNVERIFIED

Locations:

- `kernel/signal.c:3476-3488` (`sys_rt_sigpending`): only
  `if (sigsetsize > sizeof(*uset)) return -EINVAL;` (line 3480), then
  `copy_to_user(uset, &set, sigsetsize)` (line 3485). Any smaller
  size — including 0, with a NULL `uset` — returns 0 having copied a
  prefix of the mask.
- `kernel/signal.c:3492-3502` (compat): same `>`-only test (line 3497)
  feeding `put_compat_sigset(..., sigsetsize)`.
- Every sibling in the same file requires exact equality:
  `rt_sigprocmask` `signal.c:3411`, compat `signal.c:3441`,
  `rt_sigtimedwait` `signal.c:3901` (+ time32/compat variants
  `:3933/:3965/:3996`), `rt_sigaction` `signal.c:4723` (compat
  `:4751`), `rt_sigsuspend` `signal.c:4948` (compat `:4962`),
  `set_user_sigmask` `signal.c:3364`. The kerneldoc at
  `signal.c:3474` even says `@sigsetsize: size of sigset_t type or
  larger` while the code rejects larger — the comment and code
  disagree, and neither matches the siblings.

Analysis: purely functional/contractual — the caller asks "give me
my pending mask, my buffer is N bytes" and the kernel claims success
with the high signals (32..64 need the top half of the 8-byte
`sigset_t`) silently missing. `rt_sigpending(set, 4)` after blocking
+ raising signal 40 returns 0 with bit 40 absent from the copied
prefix; a size-0 call is a successful no-op even with `set == NULL`.
No other `rt_*` syscall in the file lets a short size through; the
man-page contract for all of them is `sigsetsize == sizeof(sigset_t)`
or `-EINVAL`. A userspace bug passing the wrong size (e.g. an
`old_sigset_t` size from a sigpending port) therefore gets silently
wrong data instead of an error at the exact call site.

Trigger (QEMU): block `SIGRTMIN+6` (40), `raise()` it,
`rt_sigpending(buf, 4)` — baseline `0`, bit 39 (signal 40) not
observable in `buf`; `rt_sigpending(buf, 8)` then shows it.
`rt_sigpending(NULL, 0)` — baseline `0`. Patched: both short calls
`-EINVAL`.

Proof feasibility (5/5): single-threaded, no races, no config
dependencies (compat leg needs a compat guest, native leg does not).

Suggested fix direction: change both tests to
`if (sigsetsize != sizeof(*uset)) return -EINVAL;`
(`signal.c:3480` and `:3497`), matching all siblings, and fix the
stale kerneldoc at `signal.c:3474`. Acceptance risk: a hypothetical
caller deliberately querying a prefix of the mask would break —
none is known, and the sibling syscalls already forbid it.

## F4. Kill-family syscalls return `-ESRCH` instead of `-EINVAL` for an invalid signal when the target pid does not exist

Score: **2/5** (impact 1, confidence 4, proof 5, acceptance 2) —
Duplicate: UNVERIFIED

Locations:

- The only signal-range check on the user path is
  `check_kill_permission()` at `kernel/signal.c:812-813`
  (`if (!valid_signal(sig)) return -EINVAL;`), which is reached only
  *after* a target task has been found:
  - `kill_pid_info_type()` `signal.c:1500-1507`: `pid_task()` NULL =>
    returns the preset `-ESRCH` without ever calling
    `group_send_sig_info()`/`check_kill_permission()`.
  - `do_send_specific()` `signal.c:4215-4234`: `find_task_by_vpid()`
    NULL (or tgid mismatch) => `-ESRCH`; `check_kill_permission()`
    at line 4218 runs only inside the found-task branch. This backs
    `tkill`/`tgkill` (`signal.c:4258-4281`) and
    `rt_tgsigqueueinfo` (`signal.c:4323-4334`).
  - `kill_something_info()` `signal.c:1617-1651` (backs `kill()`):
    `pid > 0` goes through `kill_pid_info_type()` above; `pid == -1`
    with no eligible processes returns `-ESRCH` (line 1646) without
    any validity check.
  - `do_rt_sigqueueinfo()` `signal.c:4283-4291` adds an `-EPERM`
    pre-check but no range check before `kill_proc_info()`.
- In-file precedents validate first: `kill_pid_usb_asyncio()`
  `signal.c:1574-1575` and `send_sig_info()` `signal.c:1663-1664`
  check `valid_signal()` before any lookup; `pidfd_send_signal()`
  validates its flags (`signal.c:4164-4169`) before resolving the
  pidfd.

Analysis: `kill(999999, 9999)`, `tkill(999999, -3)`,
`tgkill(999999, 999999, 65)`, `rt_sigqueueinfo(999999, 9999, ...)` and
`pidfd_send_signal(dead_pidfd, 9999, NULL, 0)` all return `-ESRCH`
("no such process") for what is actually a malformed argument, while
the same invalid signal to an *existing* pid correctly returns
`-EINVAL` from line 812. Argument validation should not depend on
whether the target happens to exist (and pid existence itself races
— the same call can flip errno with no userspace change). `sig == 0`
probes are unaffected: `valid_signal(0)` is true, and the existing
`sig`-guards (`signal.c:1463`, `:4223`) still skip delivery.

Trigger (QEMU): matrix of the five calls above against a
guaranteed-nonexistent pid (e.g. `getpid()` + a large offset, or a
reaped child's pid) with sig = 9999 / -3 / 65. Baseline: `-ESRCH`
for every invalid-signal leg, `-EINVAL` only when aimed at a live
pid. Patched: `-EINVAL` in all invalid legs, `-ESRCH` unchanged for
valid sig 0..64.

Proof feasibility (5/5): single-threaded, no races (use a pid above
`pid_max` for the nonexistent legs), no config dependencies.

Suggested fix direction: add `if (!valid_signal(sig)) return
-EINVAL;` at the syscall entry layer — `kill_something_info()`
(`signal.c:1617`), `do_send_specific()` (`signal.c:4210`),
`do_rt_sigqueueinfo()`/`do_rt_tgsigqueueinfo()`
(`signal.c:4283/:4323`), and `do_pidfd_send_signal()`
(`signal.c:4101`, alongside its existing flags check). Note
`valid_signal()` takes `unsigned long`, so negative `int` signals
convert huge and are rejected, as at line 812 today.

## F5. `copy_signal()` copies `oom_score_adj{,_min}` without `oom_adj_mutex` — the plain-`fork()` path races `__set_oom_adj()` (KCSAN)

Score: **2/5** (impact 1, confidence 4 in the race, proof 3) —
Duplicate: UNVERIFIED

Locations:

- `kernel/fork.c:1787-1788` (`copy_signal()`):
  `sig->oom_score_adj = current->signal->oom_score_adj;` and the
  `_min` twin, with no lock. (The sibling field copy three lines
  earlier *is* locked: `task_lock(current->group_leader)` around the
  `rlim` memcpy at `fork.c:1774-1776`.)
- `kernel/fork.c:1968-1985` (`copy_oom_score_adj()`): explicitly
  "We need to synchronize with `__set_oom_adj`" and re-reads both
  fields under `oom_adj_mutex` (lines 1978-1984) — but only when
  `(clone_flags & (CLONE_VM|CLONE_THREAD|CLONE_VFORK)) == CLONE_VM`
  (line 1975). Plain `fork()` (no `CLONE_VM`) skips the refresh, so
  its inherited values come solely from the unlocked read.
- Writer (callee verified out of scope): `fs/proc/base.c:1155-1157`
  stores both fields under `oom_adj_mutex` (taken at `:1116`), and
  the cross-process propagation stores at `:1174-1176` likewise.

Analysis: `oom_score_adj`/`_min` are plain `short`s in
`signal_struct`. A thread of the parent writing
`/proc/<pid>/oom_score_adj` (holding `oom_adj_mutex`) races a sibling
thread's `fork()` reading the fields unlocked in `copy_signal()`.
No torn-value heroics are possible for aligned shorts, so impact is
KCSAN-noise plus a formally unsynchronized inheritance (child can
snapshot either side of a concurrent update — the same staleness the
`CLONE_VM` refresh at `fork.c:1981-1983` already acknowledges and
fixes for its case, just not for the common plain-fork case).

Trigger (QEMU): `CONFIG_KCSAN=y` guest. Thread A loops `fork()` +
`_exit` in the child; thread B loops writes of alternating values
(-1000/1000) to `/proc/self/oom_score_adj`. KCSAN reports the race
`fork.c:1787` (read) vs `fs/proc/base.c:1155` (write), both under
the thread-group's `signal_struct`.

Proof feasibility (3/5): KCSAN splat is the oracle (baseline splats,
patched silent); fork/write churn makes it reproduce in seconds on
SMP, but it is a race, not a single deterministic syscall — hence 3,
not 5. No functional (non-KCSAN) observable is claimed.

Suggested fix direction: read both fields under `oom_adj_mutex` in
`copy_signal()` (`fork.c:1787-1788`), mirroring the locked `rlim`
copy above it; no lock nesting arises (callers do not hold
`oom_adj_mutex` here, and the later `copy_oom_score_adj()` refresh
takes it again sequentially). Keep the existing `CLONE_VM`-only
`MMF_MULTIPROCESS` logic in `copy_oom_score_adj()` untouched.

---

## Areas examined and NOT promoted (with reasons)

- **Sigqueue ucount accounting**: `sig_get_ucounts()`
  (`signal.c:384-413`), `sigqueue_alloc()` (`:428-445`),
  `__sigqueue_free()` (`:447-458`), `collect_signal()` (`:559-607`)
  and the flush family (`:474-508`, `:756-774`, `:1957-1978`) were
  traced alloc->queue->dequeue/flush: every `inc_rlimit_get_ucounts`
  success is paired with exactly one `dec_rlimit_put_ucounts` on the
  alloc-failure, over-limit, dequeue (`__sigqueue_free`), ignored
  (`sigqueue_free_ignored`/`posixtimer_sig_ignore`) and exit-flush
  paths; preallocated timer queues consistently route through
  `posixtimer_sigqueue_putref`. No orphan/double-put found.
  `task_can_queue_signal()` (`signal.c:1053-1061`) correctly refuses
  `PIDTYPE_PID` queueing onto `PF_EXITING` tasks, so `exit_signals()`
  (`signal.c:3200-3242`) cannot leak a per-thread queue, and the
  lockless `flush_sigqueue(&shared_pending)` in `release_task()`
  (`exit.c:299-308`) is safe because `__exit_signal()` has already
  NULLed `sighand` under `siglock` (`exit.c:214`) — checked against
  `lock_task_sighand()`'s `SLAB_TYPESAFE_BY_RCU` protocol
  (`signal.c:1395-1433`).
- **`complete_signal()` group-exit fast path** (`signal.c:970-1041`):
  sets the `SIGKILL` pending *bit* on every thread without a
  sigqueue — correct, since `__send_signal_locked()` never allocates
  a queue for `SIGKILL` (`signal.c:1095`) and
  `flush_sigqueue_mask()` removes bits independently of list nodes.
- **`kill_pid_info_type()` retry loop** (`signal.c:1500-1513`): the
  unbounded `for(;;)` only spins when a task was found but
  `lock_task_sighand()` failed (i.e. it was unhashed mid-lookup);
  `__unhash_process()` (`exit.c:134-154`) detaches the pid before
  `sighand` is NULLed, so the next iteration's `pid_task()` returns
  NULL (or the new leader from `de_thread()`) — terminates.
- **Tasklist/siglock ordering**: `copy_process()` (tasklist write at
  `fork.c:2467` then siglock at `:2487`), `__exit_signal()`
  (tasklist->siglock), `do_notify_parent()` (tasklist held ->
  parent siglock at `signal.c:2306`), and the reverse edges in
  `get_signal()`/`do_signal_stop()` which drop siglock before taking
  `tasklist_lock` (`signal.c:2920-2936`, `:2701-2716`) are mutually
  consistent; no inversion found.
- **`exit_mm()` / `mm_update_next_owner()`** (`exit.c:452-589`):
  owner handoff rechecks `tsk->mm` under `task_lock` in
  `__try_to_set_owner()` (`:458-466`), which is the same lock
  `exit_mm()` uses to clear `current->mm` (`:566-583`); the
  `mm_users <= 1` early-out (`:504-507`) and the no-owner fallback
  (`:537-541`) only ever publish `owner == NULL`, which consumers
  already tolerate. No MM-owner UAF verified.
- **`copy_process()` error-path labels** (`fork.c:2597-2677`):
  the asymmetries are intentional and were verified line by line —
  `copy_fs` failure goes to `bad_fork_cleanup_semundo` (skip
  `exit_fs`) because `copy_fs()` returns before taking any fs ref on
  its `-EAGAIN` path (`fork.c:1645-1652`) and leaves `p->fs == NULL`
  on its `-ENOMEM` path (`:1654-1656`), while `dest->files` is NULLed
  pre-emptively (`:2204-2205`) so `exit_files(p)` on the error path
  is a safe no-op until `copy_files()` runs; `copy_signal` failure
  skips `bad_fork_cleanup_signal` because `tsk->signal` is NULL on
  its only failure path (`:1747-1750`); `CLONE_VM` `exec_state`
  sharing (`fork.c:1597-1611`) is `put_`-balanced by `free_task()`
  (`fork.c:561`) on every `bad_fork_free` descent. One dangling
  pointer was noted but not promoted: `bad_fork_cleanup_mm`
  (`fork.c:2620-2631`) NULLs `p->mm` but not `p->active_mm` before
  `mmput()` — however the child has never run (no lazy-TLB state),
  is not yet attach-visible, and no code in the subsequent cleanup
  chain (`free_task`, `exit_thread` aside, which is arch code) was
  found to dereference `active_mm`; normal `exit_mm()` likewise
  leaves `active_mm` set deliberately.
- **`clone3` scalar validation** (arch stack/TLS args excluded per
  brief): `set_tid_size` is bounded by `MAX_PID_NS_LEVEL` before the
  `set_tid_size * sizeof(pid_t)` copy (`fork.c:2972`, `:3004-3007` —
  no overflow at the bound), `exit_signal` high bits are rejected at
  `:2984` and range-checked by `valid_signal()` in `kernel_clone()`
  (`:2780`), `cgroup` requires `size >= CLONE_ARGS_SIZE_VER2` and
  `<= INT_MAX` when `CLONE_INTO_CGROUP` is set (`:2987-2989`), and
  `CLONE_SIGHAND|CLONE_CLEAR_SIGHAND` / `CLONE_THREAD|CLONE_PARENT`
  with an exit signal are rejected at `:3058-3064` (the remaining
  combinations are caught in `copy_process()` at `:2040-2113`). No
  validation hole found in scope.
- **`unshare()` flag flow** (`fork.c:3196-3376`): the bit-adding
  cascades (`CLONE_NEWUSER -> CLONE_THREAD|CLONE_FS`, `CLONE_VM ->
  CLONE_SIGHAND -> CLONE_THREAD`, `UNSHARE_EMPTY_MNTNS -> CLONE_NEWNS
  -> CLONE_FS` at `:3266-3284`) only add bits already inside the
  `check_unshare_flags()` allow-mask (`:3198-3201`, which includes
  `CLONE_NS_ALL`), and high bits above 32 are rejected by the mask
  test — no truncation. `UNSHARE_EMPTY_MNTNS` reusing the
  `CLONE_PARENT_SETTID` bit position is the documented
  bit-reuse pattern for unshare (cf. `CLONE_NEWTIME` in CSIGNAL
  space), not a validation bug.
- **`wait_task_*` refcounting** (`exit.c:1178-1447`): the `WNOWAIT`
  and stopped/continued paths `get_task_struct()` before dropping
  `tasklist_lock` (`:1191`, `:1378`, `:1430`); the reaping path's
  post-`cmpxchg` lockless reads of `p->signal` are safe because the
  `EXIT_DEAD` transition makes this waiter the sole releaser (the
  `zap_leader` cascade in `release_task()` only fires on
  `EXIT_ZOMBIE`, `exit.c:276-289`). `waitid()` writing a zeroed
  `siginfo` on the `WNOHANG`-no-event path (`exit.c:1822-1845`) was
  checked — the designated initializer zeroes the remaining fields.
- **`ignore_signals()` / `flush_signal_handlers()` lockless handler
  writes** (`signal.c:511-540`): called only for `kthreadd` at boot
  (`kernel/kthread.c:793`), for the not-yet-visible fork child in
  `copy_sighand()` (`fork.c:1709-1711`, after the memcpy under the
  parent's siglock), and from exec paths holding the relevant locks
  — no userspace-reachable race found.
- **`do_sigtimedwait()` timeout handling** (`signal.c:3831-3880`):
  `timeout == 0` correctly short-circuits to `-EAGAIN` polling and
  `ts == NULL` correctly sleeps indefinitely via a NULL `to`; the
  `real_blocked` save/restore around the sleep is under siglock.
- **`sys_sigpending()` dead check** (`signal.c:4631`):
  `sizeof(old_sigset_t) > sizeof(*uset)` compares a type with
  itself and can never fire, but the copy that follows uses the
  correct fixed size — harmless dead code, not promoted.
