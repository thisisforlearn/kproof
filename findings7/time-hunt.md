# kernel/time hunt — wave 7 (2026-12-15)

Tree: `linux/` 7.4.0-rc6 (single squashed commit `36727e33d`, no history).
Scope honoured: `kernel/time/` only — `posix-timers.c`, `hrtimer.c`,
`alarmtimer.c`, `tick-*.c`, `timekeeping.c`, plus `posix-cpu-timers.c`
(the brief's "posix CPU timer lifetime" item lives there). Kernel tree
read-only; nothing built/run/committed. All line numbers re-read and
confirmed in this tree after drafting each finding.

## Duplicate-search gate (HARD GATE) — BLOCKED, all findings UNVERIFIED

Attempted 2026-12-15, every channel failed:

- web search (3 queries: RLIMIT_CPU/NSEC_PER_SEC overflow; timer_settime
  invalid-flags EINVAL; aux-clock inject_offset overflow) → HTTP 402.
- lore.kernel.org/all/?q=RLIMIT_CPU+NSEC_PER_SEC+overflow → Anubis
  proof-of-work bot wall.
- patchwork.kernel.org API search → same Anubis wall.
- syzbot dashboard search → transport error.
- DuckDuckGo HTML → captcha.

Per instructions: no finding below is claimed novel; each is
**UNVERIFIED** pending a human lore/PatchWork/syzbot re-search before
any submission. Local prior-wave reports (`findings/…findings6/`) were
checked: no previous kernel/time hunt exists (only incidental mentions
in `findings6/procfs-hunt.md`, `findings6/watchdog-hunt.md`).

## Score legend

Overall /5 = severity × mergeability × novelty-confidence, with QEMU
proof feasibility noted separately per finding. UNVERIFIED dup status
caps every score.

---

## F1. RLIMIT_CPU seconds→nanoseconds multiplication wraps to ~0.3 s (POSIX CPU timers)

**Score: 3/5** (QEMU proof feasibility: 5/5, deterministic).
Class: integer overflow in `kernel/time/posix-cpu-timers.c`.
Privilege needed: setrlimit(2) on self (soft raise allowed up to the
hard limit, no capability needed when hard is already unlimited, the
common init/systemd default; root in the QEMU guest trivially).

### Exact sites (all re-confirmed)

```c
// posix-cpu-timers.c:24-31  (fork path; cpu_limit = RLIMIT_CPU rlim_cur,
//                            kernel/fork.c:1736-1737)
pct->bases[CPUCLOCK_PROF].nextevt = cpu_limit * NSEC_PER_SEC;   // L28

// posix-cpu-timers.c:42-49  (prlimit path, called from kernel/sys.c:1560)
u64 nsecs = (u64)rlim_new * NSEC_PER_SEC;                       // L44

// posix-cpu-timers.c:1120-1126 (per-tick enforcement re-computation)
u64 softns = (u64)soft * NSEC_PER_SEC;                          // L1125
u64 hardns = (u64)hard * NSEC_PER_SEC;                          // L1126
```

Contrast with the rest of the subsystem, which is careful here:
`posix_cpu_timer_set()` (L807-811) deliberately routes through
`timespec64_to_ktime()` *because* "that clamps the maximum value to
KTIME_MAX and avoid[s] multiplication overflows". The three RLIMIT_CPU
sites above do a bare u64 multiply of a user-controlled seconds value
(`struct rlimit.rlim_cur/max` are `unsigned long`, only validated as
`cur <= max` in `do_prlimit`, kernel/sys.c:1514-1518 — no magnitude cap
for 64-bit native tasks; compat tasks are capped at
`COMPAT_RLIM_INFINITY` = 2^32-1 s, whose product fits).

### Arithmetic (verified by execution, scratch python)

2^64 / 1e9 = 18446744073. So any soft limit ≥ 18446744074 s wraps:

```
soft = 18446744074 s  →  soft * 1e9 mod 2^64 = 290048384 ns ≈ 0.29 s
soft = 18446744073 s  →  18446744073000000000 ns (fits, no wrap)
```

18446744074 s ≈ 584 years is a perfectly legal rlimit value
(RLIM_INFINITY is 2^64-1).

### Syscall trigger

```c
struct rlimit rl = { .rlim_cur = 18446744074ULL,
                     .rlim_max = 18446744074ULL };
prlimit(0, RLIMIT_CPU, &rl, NULL);   /* or setrlimit(RLIMIT_CPU, &rl) */
for (;;) ;                            /* burn ~0.3 s of group CPU time */
```

Fork variant: set the limit, then `fork()` — the child inherits it via
`posix_cputimers_group_init()` (L28) with the already-wrapped
`nextevt`, so no prlimit call on the victim is needed.

### Observed (expected) wrong behaviour

1. `update_rlimit_cpu()` (L44) stores 290048384 into
   `bases[CPUCLOCK_PROF].nextevt` via `set_process_cpu_timer()`.
2. Next tick(s): `check_process_timers()` recomputes the same wrapped
   `softns` (L1125); once group CPU time ≥ 0.29 s,
   `check_rlimit(ptime, softns, SIGXCPU, …)` fires (L1134).
   Default disposition of SIGXCPU is terminate+core. The process asked
   for a 584-year CPU allowance and is killed after ~0.3 s CPU.
3. After each SIGXCPU the kernel does `rlim_cur = soft + 1` (L1135),
   which still wraps (next threshold +1 s of CPU), so a process that
   ignores/blocks SIGXCPU gets one per CPU-second thereafter.
4. Hard-limit variant is worse: with soft = 100 s (no wrap) and
   hard = 18446744074 s (wraps to 0.29 s), the hard check at L1129-1131
   sends **SIGKILL** at 0.29 s CPU — i.e. the process is SIGKILLed
   *before* its 100 s soft limit, and `check_process_timers()` returns
   early (see Rejected R4) with that wrapped state.

Impact is bounded (a process shooting its own/its children's rlimit,
~584-year values only), hence severity 2. But it is a plain,
deterministically triggerable u64 overflow reachable from unprivileged
setrlimit with default-hard-unlimited processes, in code whose sibling
paths explicitly saturate. Fix sketch: saturate the three multiplies,
e.g. `mul_u64_sat`-style clamp to `U64_MAX` (or clamp seconds to
`U64_MAX / NSEC_PER_SEC`) at L28, L44, L1125, L1126 — behaviour for all
currently-sane limits unchanged.

QEMU proof: trivial C oracle (above) — record time-to-SIGXCPU;
unpatched ≈ 0.3 s CPU, patched = no signal. No racing needed.

**Dup status: UNVERIFIED (search blocked, see header).**

---

## F2. `timer_settime()` / `clock_nanosleep()` silently accept unknown flag bits

**Score: 2/5** (QEMU proof feasibility: 5/5, pure errno oracle).
Class: missing value validation, `kernel/time/posix-timers.c`.
Privilege needed: none (own timers).

### Exact sites (re-confirmed)

- `do_timer_settime()` validates only the timespecs
  (`posix-timers.c:929-931`); `tmr_flags` is never checked anywhere on
  the way in (`SYSCALL_DEFINE4(timer_settime)`, L961-981).
- `common_timer_set()` uses only `flags & TIMER_ABSTIME` (L905, L909).
- `posix_cpu_timer_set()` likewise only tests `timer_flags &
  TIMER_ABSTIME` (`posix-cpu-timers.c:846`).
- `clock_nanosleep()` (L1396-1420) checks `timespec64_valid()` (L1411)
  and then only the ABSTIME bit (L1413-1414); the CPU-clock and
  tick paths repeat the pattern.

The in-tree counter-example proving the intended pattern:
`alarm_timer_nsleep()` **does** reject unknown bits —
`alarmtimer.c:777-778`: `if (flags & ~TIMER_ABSTIME) return -EINVAL;`
— but alarm *timers* go through the same unvalidating
`common_timer_set()`, so `timer_settime()` on
CLOCK_REALTIME_ALARM/CLOCK_BOOTTIME_ALARM also accepts garbage flags.

### Trigger

```c
timer_t t; timer_create(CLOCK_MONOTONIC, NULL, &t);
struct itimerspec its = { .it_value.tv_nsec = 1 };
timer_settime(t, 0xdeadbeef /* any non-ABSTIME bits */, &its, NULL);
    /* unpatched: returns 0 and arms the timer; POSIX expects -1/EINVAL */
clock_nanosleep(CLOCK_MONOTONIC, 0x40000000, &ts, NULL);
    /* unpatched: sleeps as a plain relative sleep */
```

### Impact / mergeability honesty

No memory-safety impact; this is API-conformance validation. Kernel
history is lenient about unknown flag bits on old syscalls, so a
maintainer may reasonably wontfix this — hence 2/5 despite the trivial
oracle and the alarm-nsleep inconsistency. If submitted, frame it as
consistency with `alarm_timer_nsleep()` and POSIX `EINVAL` for invalid
flags, and expect discussion about userspace relying on leniency.
Fix sketch: `if (flags & ~TIMER_ABSTIME) return -EINVAL;` in
`do_timer_settime()` and in `clock_nanosleep()`/`clock_nanosleep_time32`
(up-front, before any timer lookup side effects).

**Dup status: UNVERIFIED (search blocked).**

---

## F3. Signed overflow in CRIU restore-mode timer-ID advance (`req_id + 1`)

**Score: 1/5** (QEMU proof feasibility: 3/5). Minor/cleanup-grade.

### Exact site (re-confirmed)

```c
// posix-timers.c:157-172
static int posix_timer_add(struct k_itimer *timer, int req_id) {
    ...
    atomic_set(&sig->next_posix_timer_id, req_id + 1);   // L171
```

`req_id` (signed `int`) may be `INT_MAX`: restore-mode validation at
`do_timer_create()` L483-485 accepts `(unsigned int)req_id <= INT_MAX`,
i.e. INT_MAX itself. `INT_MAX + 1` is signed overflow (UB in C; the
kernel builds with `-fno-strict-overflow`, so it wraps to INT_MIN in
practice, after which the next normal allocation masks with
`& INT_MAX` at L177 and yields ID 0). Observable behaviour is identical
to an unsigned wrap, so this is a formal-UB/one-line-cleanup item
(`(int)((unsigned int)req_id + 1)`), not a security bug. Recorded for
completeness; expect "won't fix / harmless" unless a maintainer wants
the UB gone during the posix-timers rework.

Trigger: `prctl(PR_TIMER_CREATE_RESTORE_IDS_ON)`, `timer_create()` with
`*created_timer_id == INT_MAX`, then a normal `timer_create()`
returns ID 0.

**Dup status: UNVERIFIED (search blocked).**

---

## Investigated and rejected (do not submit)

### R1. Aux-clock `ADJ_SETOFFSET` overflow in `__timekeeping_inject_offset()` — NOT exploitable

Suspect was `timekeeping.c:1785-1791` (aux branch): `offs = ktime_add(
offs_aux, timespec64_to_ktime(*ts))` with only a `ktime_add(now, offs)
< 0` sanity check, unlike the core branch's `timespec64_valid_settod`
check (L1768-1773). Re-derivation (verified by brute-force execution
over boundary values) shows the check is actually sufficient given the
invariant `aux_now = now + offs_aux ≥ 0` (maintained by every accepted
injection) and `timespec64_to_ktime()` clamping the delta to
[KTIME_MIN, KTIME_MAX]: acceptance ⇔ wrap(aux_now + delta) ≥ 0, and
the only deltas that make it ≥ 0 are the intended huge-positive ones
(wrap-to-positive via a huge negative delta would require
delta < KTIME_MIN − aux_now ≤ KTIME_MIN, impossible after clamping).
Also gated behind `CONFIG_POSIX_AUX_CLOCKS` (default n, Kconfig:208),
CAP_SYS_TIME, and a sysfs-enabled aux clock. Dropped.

### R2. `it_overrun` s64 overflow via CLOCK_REALTIME abstime-0 SIGEV_NONE timers — bounded, no overflow

`common_timer_get()` (posix-timers.c:708-709) adds
`hrtimer_forward()` results into `it_overrun`. A SIGEV_NONE interval
timer with abstime expiry 0 and interval 1 ns yields one addition of
≈1.8e18 (epoch ns) — large but < s64 max 9.2e18; `hrtimer_forward()`
(hrtimer.c:1089-1121) clamps interval to `hrtimer_resolution` and
`incr * orun ≤ delta`, its caller clamps `it_overrun_last` to INT_MAX
for userspace (posix-timers.c:283-289), and `timer_settime` resets
`it_overrun` (L866-876), so no wrap is reachable before signal
semantics reset it. Dropped.

### R3. POSIX CPU timer lifetime UAF audit — design holds

Audited `timer_lock_sighand()` loop (posix-cpu-timers.c:556-599),
`handle_posix_cpu_timers()` firing-list walk (L1445-1548),
`posix_cpu_timer_wait_running()` RCU/task-work mutex handshake
(L1294-1314), `do_cpu_nanosleep()` stack-timer retry loop (L1688-1697),
and `lock_timer()`'s lock-as-reference scheme (posix-timers.c:604-656,
RCU lookup + `it_lock`-held validation against invalidation in
`posix_timer_delete()` L1028-1063). The expiry-list → TIMER_RETRY →
`timer_wait_running` protocol rechecks under sighand lock after every
wait; the plain `spin_lock` in the firing loop (L1533) is safe because
every other `it_lock` acquisition is `spin_lock_irq*` (same-CPU hardirq
interleave is therefore impossible while the lock is held literally).
No UAF found; no claim made.

### R4. `expiry_active` left set on RLIMIT_CPU hard-limit return — moot

`check_process_timers()` returns early at L1129-1131 (hard limit →
SIGKILL sent) without clearing `pct->expiry_active` (cleared only at
L1147). Technically stale, but SIGKILL to the thread group is
unblockable/fatal, so the signal_struct is torn down before the stale
flag can be observed by userspace. Dropped as a standalone bug
(mention only as context inside F1's hard-limit variant).

### R5. `bump_cpu_timer()` shift/`1LL << i` (posix-cpu-timers.c:137-145) — unreachable

Overflow would need a CPU-clock sample > ~2^63 ns (292 years of
consumed CPU time); `now` here is real accumulated cputime, not a
user-supplied absolute clock like CLOCK_REALTIME. Dropped.

### R6. Cross-process CLOCK_PROCESS_CPUTIME_ID timers — ambiguous, not filed

`pid_for_clock()` (posix-cpu-timers.c:57-95) requires
`same_thread_group()` only for per-thread clocks; process clocks only
require the target PID to be a live TGID. Creating a process-CPU timer
against another process appears to be long-standing kernel behaviour
(signal still delivered to the creator via `it_pid` from
`good_sigevent()`); without upstream-history evidence (tree is
squashed, dup search blocked) this cannot be presented as a new bug.

---

## Bottom line

One solid, deterministically triggerable overflow (F1, RLIMIT_CPU
wrap in three places, all in `posix-cpu-timers.c`), one conformance
validation gap (F2), one formal-UB nit (F3). Everything else audited
in the brief's areas (timer_create/settime value validation beyond
F2/F3, hrtimer expiry races including the new
`remove_and_enqueue_same_base()` in-place update at hrtimer.c:1261-1310,
alarmtimer forwarding, tick-sched next-event maths, timekeeping
ADJ_FREQUENCY/ADJ_TICK/ADJ_SETOFFSET validation at
timekeeping.c:2895-2971, aux-clock injection) held up under re-read.
**All findings UNVERIFIED for duplicates — lore/PatchWork/syzbot were
unreachable (bot walls/402/transport errors); re-search before any
submission.** Recommended submission order if re-search is clean:
F1 first (saturating-multiply patch + prlimit oracle), F2 optionally
bundled as a consistency cleanup, F3 only if a maintainer is already
touching `posix_timer_add()`.
