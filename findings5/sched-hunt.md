# sched/locking hunt — findings5/sched-hunt.md

Kernel: `D:\bugs-in-linux\linux` (7.4-rc6, shallow, HEAD `36727e33d`).
READ-ONLY audit, no build/run. All line numbers re-read from the tree on
2026-12-14. Scope audited: `kernel/sched/{fair,rt,deadline,core,core_sched,
syscalls,membarrier,psi,autogroup,loadavg,cpuacct,stats,debug,topology,
isolation,completion,swait,wait,wait_bit}.c`, `kernel/locking/{semaphore,
percpu-rwsem,lockdep,lockdep_proc,lock_events,mutex,rtmutex}.c` (skim).
Two out-of-scope callees are cited as *context* where unavoidable and
marked as such (`kernel/cgroup/cpuset.c` `dl_rebuild_rd_accounting`,
`kernel/time/hrtimer.c` `hrtimer_forward`, `fs/seq_file.c` `traverse`).

## Duplicate check (HARD GATE) — UNVERIFIED for all candidates

Web search returned HTTP 402 for every query below, and
lore.kernel.org / patchwork.kernel.org presented an Anubis bot-wall, so
lore/PatchWork/syzbot could **not** be queried live. Verdict for every
candidate: **UNVERIFIED — re-run before submitting.**

| # | Queries attempted | Result |
|---|---|---|
| 1 | `websearch`: "lore.kernel.org task_scan_min division by zero scan_size_mb sched numa balancing"; "syzbot kernel/sched/fair.c task_nr_scan_windows division by zero" | HTTP 402 |
| 1 | `webfetch`: lore `?q=task_scan_min+division+by+zero`; patchwork `?q=scan_size`; syzkaller dashboard search | Anubis bot-wall; syzkaller URL 404 |
| 2 | `websearch`: "lore.kernel.org sched_rt_handler rebuild_sched_domains on read sysctl sched_rt_period_us"; `"sched_rt_handler" "rebuild_sched_domains" read` | HTTP 402 |
| 2 | `webfetch`: lore `?q=sched_rt_handler+rebuild_sched_domains` | Anubis bot-wall |
| 3 | `websearch`: "lore.kernel.org sched_group_set_rt_period ktime overflow rt_period_us"; "patchwork.kernel.org tg_set_rt_bandwidth rt_period overflow KTIME_MAX" | HTTP 402 |
| 3 | `webfetch`: patchwork `?q=rt_period` | Anubis bot-wall |

---

## Candidate 1 — `scan_size_mb=0` (debugfs) → divide-by-zero in NUMA scan period calc — 3/5

**Where:** `kernel/sched/fair.c:2454-2471` (`task_nr_scan_windows`),
`:2476-2488` (`task_scan_min`); tunable bound at
`kernel/sched/debug.c:737` (`debugfs_create_u32("scan_size_mb", 0644, …,
&sysctl_numa_balancing_scan_size)`, default 256 at `fair.c:2407`).

```c
/* fair.c:2464-2470 */
nr_scan_pages = MB_TO_PAGES(sysctl_numa_balancing_scan_size); /* 0 if size==0 */
rss = get_mm_rss(p->mm);
if (!rss)
        rss = nr_scan_pages;
rss = round_up(rss, nr_scan_pages);
return rss / nr_scan_pages;              /* div-by-zero */

/* fair.c:2478-2483 */
unsigned int scan_size = READ_ONCE(sysctl_numa_balancing_scan_size);
if (scan_size < MAX_SCAN_WINDOW)
        windows = MAX_SCAN_WINDOW / scan_size;   /* div-by-zero */
```

`debugfs_create_u32` accepts 0 with no lower bound, and neither consumer
guards zero. `task_scan_min()` is reached before the existing
`if (!pages) return;` guard in the scan worker (`fair.c:4344-4348`):
`task_scan_max()`/`task_scan_start()` are called at `:4330-4331` first.
The simplest path is fork: `init_numa_balancing()` (`fair.c:4537`) calls
`task_scan_max(current)` at `:4577` for any `CLONE_VM` thread creation.

**Trigger (deterministic):** `CONFIG_NUMA_BALANCING=y`, debugfs mounted,
`echo 0 > /sys/kernel/debug/sched/numa_balancing/scan_size_mb`, then
create a thread (`pthread_create`) or run any mm = NULL-free task through
a NUMA scan window → `#DE` in `task_scan_min`/`task_nr_scan_windows`.

**Privilege:** root-only debugfs write (0644, debugfs is root-mounted).
Root-crasher class, same as the module-loader candidates in
`findings5/module-hunt.md`; a debugfs tunable must still never oops.

**Fix:** guard at the consumers (the global is also the semantic
"0 = disable scanning" already assumed at `fair.c:4347`):
`if (scan_size) windows = MAX_SCAN_WINDOW / scan_size;` in
`task_scan_min()`, and in `task_nr_scan_windows()` use
`nr_scan_pages = max(MB_TO_PAGES(...), 1UL)` (or early-return 1).
Optionally also reject 0 in the debugfs file with a minmax handler.

**QEMU proof:** trivial — boot with `NUMA_BALANCING`, write 0, spawn a
thread; expect `division error` BUG in `task_nr_scan_windows` vs clean
run after fix. **3/5** (crash is certain, but root-only).

## Candidate 2 — reading `sched_rt_period_us`/`sched_rt_runtime_us` rebuilds all sched domains — 3/5

**Where:** `kernel/sched/rt.c:2872-2912` (`sched_rt_handler`), rebuild at
`:2909`. The sysctl entries are mode 0644 (`rt.c:34-50`), i.e.
world-readable, and the handler is called for reads with `write == 0`:

```c
ret = proc_dointvec_minmax(table, write, buffer, lenp, ppos);  /* :2884 */
if (!ret && write) { ... sched_dl_do_global(); }               /* :2886 */
...
sched_domains_mutex_unlock();                                  /* :2902 */
rebuild_sched_domains();                                       /* :2909 unconditional */
return ret;
```

On a plain read (and on a failed/undone write) nothing changed, yet
`rebuild_sched_domains()` runs a full domain partition cycle:
`generate_sched_domains()` + `partition_sched_domains()` (matching
partitions are reused, `topology.c:3439-3497`, so no new domains are
built when identical), and then unconditionally
`dl_rebuild_rd_accounting()` (`topology.c:3528`), which walks every
cpuset and every task in it (`kernel/cgroup/cpuset.c:984-1021`,
*context, out of scope*) — all under `cpus_read_lock` + `cpuset_mutex` +
`sched_domains_mutex`. Sibling handlers gate this correctly, e.g.
`sched_energy_aware_handler` (`topology.c:306-310`) and
`sysctl_numa_balancing` (`core.c:4761-4766`) only act on `write`.

**Trigger (deterministic, unprivileged):**
`while :; do cat /proc/sys/kernel/sched_rt_period_us; done` — each read
iterates all cpusets/tasks for DL accounting and serialises against CPU
hotplug and cpuset writes globally. Rebuild latency grows with cpuset
count/task count; measurable stall/DoS without any privilege.

**Fix:** gate the rebuild on a successful write, after dropping the
locks: `if (!ret && write) rebuild_sched_domains();` (the `undo:` path
already leaves `ret < 0`, restored values need no rebuild). Optionally
also skip when `old_period/old_runtime` are unchanged.

**QEMU proof:** High feasibility — create many cpusets with tasks, time
1000 sysctl reads (expect ≫100 ms total and
`rebuild_sched_domains_locked`/`dl_rebuild_rd_accounting` in profiles)
vs ~O(1) reads after fix. **3/5** (real unprivileged DoS/latency, no
crash; one-line fix).

## Candidate 3 — cgroup RT period unbounded → ktime sign wrap, RT throttling bypass/timer storm — 2/5

**Where:** `kernel/sched/rt.c:2820-2831` (`sched_group_set_rt_period`),
`:2749-2778` (`tg_set_rt_bandwidth`, store at `:2777`);
cgroup file `cpu.rt_period_us` write_u64 (`core.c:10350-10353`).

```c
/* rt.c:2824-2827 — only u64 multiplication overflow is checked */
if (rt_period_us > U64_MAX / NSEC_PER_USEC)
        return -EINVAL;
rt_period = rt_period_us * NSEC_PER_USEC;
...
/* rt.c:2762-2769 — runtime is bounded (max_rt_runtime), period is not */
if (rt_period == 0)
        return -EINVAL;
if (rt_runtime != RUNTIME_INF && rt_runtime > max_rt_runtime)
        return -EINVAL;
...
tg->rt_bandwidth.rt_period = ns_to_ktime(rt_period);   /* :2777 */
```

`ktime_t` is signed 64-bit ns. Any `rt_period_us` above
`KTIME_MAX/1000` ≈ 9.22e15 (but below the u64 check at 1.84e16) passes,
e.g. `10000000000000000` → period_ns = 1e19 → `ns_to_ktime()` wraps to a
negative `ktime_t`. Readback masks it: `sched_group_rt_period()`
(`rt.c:2833-2840`) reconverts with `ktime_to_ns()` (u64 cast), returning
the same huge value. In the period timer
(`sched_rt_period_timer`, `rt.c:101-123`) the negative interval hits
`hrtimer_forward()`'s clamp `interval < hrtimer_resolution`
(*context* `kernel/time/hrtimer.c:1102-1103`), so the timer is re-armed
at ~resolution rate instead of the configured period: RT runtime is
replenished effectively continuously (throttling bypass for the group)
plus constant timer-softirq churn, whenever an RT task in the group
starts bandwidth accounting (`start_rt_bandwidth`, `rt.c:156-162`).

Contrast with the bounded siblings: CFS bandwidth period is capped at
1 s (`tg_set_bandwidth`, `core.c:10158-10159`), global RT period is an
`int` sysctl (`rt.c:18,269`), and RT *runtime* is capped at
`max_rt_runtime` in the very same function (`rt.c:2768`). The period
bound is the missing third.

**Trigger:** `CONFIG_RT_GROUP_SCHED=y`, cgroup v1 cpu controller,
delegate/`echo 10000000000000000 > cpu.rt_period_us`, set a finite
`cpu.rt_runtime_us`, run a `SCHED_FIFO` task in the group → runtime
never effectively exhausts (task runs far beyond quota/period) and the
period timer fires at resolution rate. Needs cgroup-owner write access
to `rt_period_us` and an RT task.

**Fix:** bound the period where runtime is already bounded:
in `tg_set_rt_bandwidth()` add
`if (rt_period > (u64)KTIME_MAX) return -EINVAL;` (central, also covers
the readback path in `sched_group_set_rt_runtime`), and/or check
`rt_period_us > KTIME_MAX / NSEC_PER_USEC` in
`sched_group_set_rt_period()`.

**QEMU proof:** Medium — v1 cgroup + RT task, measure runtime consumed
vs configured quota (unbounded after wrap, `-EINVAL` on write after
fix). **2/5** (real bound asymmetry with a concrete wrap, but effect is
throttling bypass/CPU burn rather than a crash, and setup is heavier).

---

## Rejected / checked-clean (with reasons)

- **core_sched cookie race (suspected pi_lock/rq_lock mismatch):**
  safe — `task_rq_lock()` takes `p->pi_lock` before `rq->lock`
  (`core.c:793-800`), serialising `sched_core_clone_cookie()`'s
  read+`refcount_inc` (`core_sched.c:101-110`, pi_lock held) against
  `sched_core_update_cookie()`'s assignment (`core_sched.c:62,76`);
  the `put_cookie(old)` after unlock cannot interleave while the
  cloner holds pi_lock.
- **lockdep_proc `lc_start`/`ls_start` unbounded index**
  (`lockdep_proc.c:128-137`, `:599-612`): unreachable — seq_file
  `traverse()` always starts at index 0 and advances via `.next()` by
  output bytes (*context* `fs/seq_file.c:91-141`); user `lseek`/`pread`
  cannot inject an arbitrary index into `.start()`.
- **`update_task_scan_period` possible div0** (`fair.c:3677`):
  unreachable — every membuf fault increments
  `numa_faults_locality[0|1]` in the same `task_numa_fault()` call
  (`fair.c:4218-4220`), and membuf/locality are reset together, so
  `shared > 0 ⇒ local+remote > 0`.
- **`dl_server_apply_params` div-by-`dl_bw_cpus`** (`deadline.c:1920-1932`
  via `__dl_add/__dl_sub`): the only userspace caller
  (`debug.c:413-418`) rejects offline CPUs under `rq_lock_irqsave`
  first; an online+active CPU is always in its own root-domain span, so
  `cpus ≥ 1`. No reachable zero found.
- **uclamp sysctl cross-validation** (`core.c:2054-2114`): post-parse
  checks (`min > max`, both `> SCHED_CAPACITY_SCALE`, incl.
  `min_rt_default`) with undo under `uclamp_mutex` reject negative
  (stored as huge unsigned) and >1024 values.
- **`tg_set_cfs_bandwidth` µs→ns overflow** (`core.c:9867-9874`):
  unreachable — `tg_set_bandwidth` bounds period/quota/burst against
  `U64_MAX/NSEC_PER_USEC` and `MAX_BW` before conversion
  (`core.c:10138-10169`).
- **`sched_tunable_scaling_names[]` index** (`debug.c:1287`): the sole
  writer validates `< SCHED_TUNABLESCALING_END` (`debug.c:183-188`).
- **lockdep `seq_stats` name_version truncation** (`lockdep_proc.c:498-505`):
  `snprintf(..., 3, ...)` bounds the write; versions >9 display
  truncated (acknowledged XXX) — cosmetic only.
- **RT global sysctl handlers** (`rt.c:2854-2912`): signed
  period/runtime validation with undo is sound (apart from candidate 2);
  `sched_rr_handler` resets ≤0 to the default slice (`rt.c:2926-2932`).
- **sched domain debugfs fields** (`debug.c:800-822`): root-only
  performance tunables; values <100 for `imbalance_pct` only
  mis-decide balancing, no crash path found. Domain debugfs removal is
  serialised by `sched_domains_mutex` in the rebuild paths and by
  debugfs file-proxy semantics for open files.

## Ranking

| # | Bug | Class | Priv | Score |
|---|-----|-------|------|-------|
| 1 | `scan_size_mb=0` div0 in NUMA scan calc | crash (`#DE`) | root (debugfs) | **3/5** |
| 2 | `sched_rt_*` sysctl read rebuilds sched domains | unprivileged DoS / latency | none (read) | **3/5** |
| 3 | RT cgroup period ktime wrap | throttling bypass + timer storm | cgroup owner + RT task | 2/5 |

Recommended order: 2 (one-line gate, unprivileged trigger, easy timing
proof), 1 (two small guards), then 3 (period bound in
`tg_set_rt_bandwidth`). **All three are UNVERIFIED against
lore/PatchWork/syzbot until the web gate works — re-run the queries in
the table above before submitting any of them.**
