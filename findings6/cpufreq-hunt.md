# cpufreq core hunt — findings6/cpufreq-hunt.md

Kernel: `D:\bugs-in-linux\linux` (7.4-rc6, shallow single-commit HEAD
`36727e33d`). READ-ONLY audit, no build/run; arithmetic below was checked
with executed local calculations only. All line numbers re-read from the
tree on 2026-12-14.

Scope audited (exclusive): `drivers/cpufreq/cpufreq.c`,
`drivers/cpufreq/cpufreq_stats.c`, `drivers/cpufreq/freq_table.c`,
`drivers/cpufreq/cpufreq_governor.c`, `cpufreq_governor.h`,
`cpufreq_governor_attr_set.c`. Out-of-scope callees are cited as *context*
where unavoidable and marked as such: `cpufreq_ondemand.c` (sets
`rate_mult`), `include/linux/pm_qos.h` + `kernel/power/qos.c` (QoS callee
of the scaling stores), `include/linux/cpufreq.h` (inline freq-table
search helpers), `virtual-cpufreq.c` (proof-feasibility context only).

## Duplicate check (HARD GATE) — UNVERIFIED for all candidates

Web search returned HTTP 402 for every query below, and
lore.kernel.org / patchwork.kernel.org presented an Anubis bot-wall, so
lore/PatchWork/syzbot could **not** be queried live. Verdict for every
candidate: **UNVERIFIED — re-run before submitting.** Do not submit any
candidate below until the gate passes on a reachable network.

| # | Queries attempted | Result |
|---|---|---|
| 1 | `websearch`: "lore.kernel.org cpufreq dbs_update sampling_rate rate_mult division by zero" | HTTP 402 |
| 1 | `webfetch`: lore `?q=dbs_update+sampling_rate+division+by+zero` | Anubis bot-wall |
| 2 | `websearch`: "syzbot cpufreq scaling_min_freq kstrtoul freq_qos truncation" | HTTP 402 |
| 2 | `webfetch`: patchwork `?q=cpufreq+scaling_min_freq` | Anubis bot-wall |
| 3 | `websearch`: "lore.kernel.org cpufreq_stats time_in_state sprintf PAGE_SIZE overflow" | HTTP 402 |
| 3 | `webfetch`: syzkaller dashboard | transport error |
| 4 | `websearch`: "patchwork.kernel.org cpufreq __resolve_freq freq_table index -1" | HTTP 402 |
| 4 | (same Anubis/402 infrastructure as above) | unreachable |

## Candidate 1 — `sampling_rate * rate_mult` u32 overflow → divide-by-zero in `dbs_update()` — 4/5

**Where:** `drivers/cpufreq/cpufreq_governor.c:138` (product),
`:211` / `:242-243` (division `:243`); store validation at
`:52-56` (`sampling_rate_store()`, lower bound only);
`drivers/cpufreq/cpufreq_governor.h:44` (`sampling_rate` is
`unsigned int`), `:96` (`rate_mult` is `unsigned int`).

```c
/* cpufreq_governor.c:138 */
sampling_rate = dbs_data->sampling_rate * policy_dbs->rate_mult; /* u32 wrap */
/* ... */
if (unlikely(idle_time > 2 * sampling_rate)) {          /* :242 */
        unsigned int periods = idle_time / sampling_rate; /* :243 div-by-zero */
```

Neither factor is range-checked against the other:
`sampling_rate_store()` accepts any value `>=
CPUFREQ_DBS_MIN_SAMPLING_INTERVAL` (:53) up to `UINT_MAX`, and the
ondemand governor (context: `cpufreq_ondemand.c:127`) sets
`rate_mult = sampling_down_factor` (validated there only to
`1..100000`, `cpufreq_ondemand.c:226`) whenever load exceeds
`up_threshold` while `cur < max`; `od_dbs_update()` returns the same
wrapping product (`cpufreq_ondemand.c:176`), so the sampling delay
also collapses to 0 and samples become back-to-back.

**Trigger (deterministic arithmetic, executed):** with
`sampling_down_factor = 2` and `sampling_rate = 2147483648`
(both accepted by their stores), the next `dbs_update()` computes
`(2147483648 * 2) mod 2^32 == 0` (verified locally; likewise
`134217728 * 100000 mod 2^32 == 0` at the down-factor maximum).
Sequence: set the two tunables, run a spin load above `up_threshold`
with `cur < max` (sets `rate_mult`), then stop the load. The first
sample after the load drops has `rate_mult` still set (it is only
reset *after* `dbs_update()` returns, in the low-load branch) and
`idle_time > 0` (load fell *because* the CPU idled), so :242 is true
with `sampling_rate == 0` and :243 divides by zero → `#DE` oops on
x86. The same overflow also corrupts the `2 * sampling_rate`
comparisons at :211/:242 for any product `>= 2^31`.

**Privilege:** root-only sysfs writes (governor tunables are 0644
under a root-owned sysfs), ondemand governor active. Root-crasher
class; a core governor must still never `#DE` on values its own
store handlers accepted.

**Fix:** compute the product in 64-bit and saturate/clamp in
`dbs_update()` so it can never be 0 for non-zero inputs (and guard
the division); additionally cap `sampling_interval` in
`sampling_rate_store()` to a sane maximum well below
`UINT_MAX / max_rate_mult`. The ondemand return value at
`cpufreq_ondemand.c:176` (context) needs the same clamp.

**QEMU proof:** x86-64 guest gives a native divide-error oops.
Practical drivers in a VM: see "Proof feasibility" below
(virtual-cpufreq needs the performance governor first to establish
`cur != 0`; arm64 needs `CONFIG_UBSAN` since AArch64 `udiv` by zero
does not trap). **4/5** — certain crash from accepted inputs, but
root-only and needs a cpufreq driver + ondemand in the guest.

## Candidate 2 — `scaling_min_freq`/`scaling_max_freq` stores truncate `unsigned long` to `s32` QoS value — 3/5

**Where:** `drivers/cpufreq/cpufreq.c:743-759` (`store_one()` macro,
`kstrtoul()` at :750, passed straight to the QoS callee at :754);
callee signature is `int freq_qos_update_request(struct
freq_qos_request *req, s32 new_value)` (context:
`include/linux/pm_qos.h:325`), and the QoS core rejects negative
values except the `PM_QOS_DEFAULT_VALUE` (INT_MIN) sentinel
(context: `kernel/power/qos.c:545-547`, check at :687).

```c
unsigned long val;
ret = kstrtoul(buf, 0, &val);                                  /* 64-bit range */
ret = freq_qos_update_request(&policy->object##_freq_req, val); /* -> s32 */
```

**Trigger (64-bit):** `echo 4294967296 > scaling_max_freq` parses
successfully into `val`, truncates to `s32` 0, and is accepted
(store returns `count`): the max QoS request silently becomes 0
and `cpufreq_set_policy()`'s verify clamps the policy to
`min == max == cpuinfo.min_freq` instead of returning an error.
`echo 2147483648 > scaling_min_freq` truncates to `INT_MIN`, which
*passes* the QoS validator as the no-constraint sentinel, while
`4294967295` truncates to -1 and is rejected — three overlapping
inconsistent behaviours for inputs that should all be `-ERANGE`.
Frequencies are `unsigned int` kHz in the policy
(`cpufreq_verify_within_cpu_limits()`, context
`include/linux/cpufreq.h:512-517`), and the QoS ceiling is
`FREQ_QOS_MAX_DEFAULT_VALUE == S32_MAX` (context
`include/linux/pm_qos.h:80`), so any value `> S32_MAX` is
unrepresentable and must be rejected, not wrapped.

**Privilege:** root-only (0644). No crash; silent wrong-limit
behaviour. Still a straightforward, mergeable validation fix of a
class the kernel accepts regularly.

**Fix:** parse with `kstrtouint()` and reject `val > S32_MAX` with
`-EINVAL` in `store_one()` before the QoS update.

**QEMU proof:** trivial on any cpufreq driver — write
`4294967296` to `scaling_max_freq`, observe success + readback of
`cpuinfo.min_freq` instead of an error. **3/5** (proof certain,
impact is correctness-only).

## Candidate 3 — unbounded `sprintf()` in `time_in_state` and `scaling_available_frequencies` shows overflow the PAGE_SIZE sysfs buffer — 2/5

**Where:** `drivers/cpufreq/cpufreq_stats.c:73-103`
(`show_time_in_state()`, unbounded `sprintf(buf + len, ...)` at
:99-100) and `drivers/cpufreq/freq_table.c:229-258`
(`show_available_freqs()`, unbounded `sprintf(&buf[count], ...)` at
:253-255). The sibling `show_trans_table()` in the same stats file
already does this correctly with `sysfs_emit_at()`, a
`PAGE_SIZE - 1` bound and `-EFBIG` (context:
`cpufreq_stats.c:128-174`, guard at :169-172) — these two shows
were missed.

**Trigger:** `time_in_state` emits `"%u %llu\n"` per state
(~17-20 chars for realistic MHz frequencies and uptime clock_t
values) → overflow past 4096 bytes at roughly 205-230 states.
`scaling_available_frequencies` emits `"%u "` per entry (~8 chars
for 7-digit kHz) → overflow at roughly 512 entries. `state_num` /
the freq table length are driver/DT controlled and never capped
by `cpufreq_table_validate_and_sort()` (`freq_table.c:342-367`
checks duplicates/sortedness only). Reading the sysfs file (0444)
then writes past the kernfs PAGE_SIZE buffer.

**Privilege:** read-only trigger, but requires a driver/DT with
hundreds of distinct entries — no in-tree driver approaches this
(virtual-cpufreq caps at 64 entries, context
`virtual-cpufreq.c:65,280`), so this needs a synthetic large
OPP table. Hence the low score despite the clear code flaw.

**Fix:** convert both shows to `sysfs_emit_at()` with the same
`len >= PAGE_SIZE - 1` → `-EFBIG` pattern already used by
`show_trans_table()`.

**QEMU proof:** arm64 virt + `cpufreq-dt` with a synthetic DTB
carrying ~600 distinct OPPs (distinct frequencies are required to
pass the duplicate check at `freq_table.c:301-305`); then
`cat scaling_available_frequencies` / `cat stats/time_in_state`
under KASAN. Feasible but artificial. **2/5**.

## Candidate 4 — `cpufreq_stats_create_table()` allocation-size `unsigned int` wrap → undersized buffer, heap OOB on first transition — 2/5

**Where:** `drivers/cpufreq/cpufreq_stats.c:214-246`
(`alloc_size` at :218/:233-235, `kzalloc(alloc_size)` at :238,
pointer layout at :242-244); the undersized buffer is then written
at :291 (`trans_table[old_index * max_state + new_index]++`) and
zeroed at :44 (`memset(..., count * count * sizeof(int))`).

```c
unsigned int alloc_size;
alloc_size = count * sizeof(int) + count * sizeof(u64);
alloc_size += count * count * sizeof(int);   /* wraps mod 2^32 */
```

**Trigger (executed arithmetic):** with `count == 32768` valid
entries the intended allocation is `32768*4 + 32768*8 +
32768^2*4 = 2^32 + 393216` bytes, but the `unsigned int` wraps to
exactly **393216** bytes, so `kzalloc()` succeeds undersized.
`trans_table` then starts at byte 393216 — exactly one past the
allocation — and the first recorded transition between two
distinct frequencies writes out of bounds. (The correctly computed
~4 GiB allocation would simply fail and stats would be skipped
gracefully, which is the behaviour the wrap subverts.) The same
wrap exists in the :44 `memset` length on 32-bit (`size_t` 32-bit).

**Privilege/reachability:** requires a driver/DT freq table with
32768 entries — no in-tree driver does this; a synthetic table is
needed. The quadratic `trans_table` is already impractical far
below this, which is why the fix belongs in the core allocator
math rather than relying on drivers.

**Fix:** compute with `size_t` + `check_mul_overflow()` (or reject
counts above a sane cap) in `cpufreq_stats_create_table()`; fail
soft (no stats) on overflow, as the current `!count` early return
at :222-223 already does.

**QEMU proof:** synthetic 32768-entry table (test driver or huge
DTB) + one frequency transition; KASAN slab-out-of-bounds. Very
artificial. **2/5**.

---

## Investigated and ruled out (do not submit)

- **`__resolve_freq()` unchecked `-1` index**
  (`cpufreq.c:489-493` assigns the `int` return of
  `cpufreq_frequency_table_target()` to `unsigned int idx` and
  dereferences `policy->freq_table[idx]`). The sorted search
  helpers (context `include/linux/cpufreq.h:817-1059`) can return
  -1 only for an empty/all-invalid table or all-inefficient
  entries; the all-inefficient case is retried without the
  efficiency filter at `cpufreq.h:1108-1111`, the unsorted path
  returns 0 with a WARN (`freq_table.c:191-194`), and an
  empty/all-boost-disabled table is rejected by
  `cpufreq_frequency_table_cpuinfo()` returning `-EINVAL` when
  `min_freq == ~0` (`freq_table.c:60-61`) during policy online
  (`cpufreq.c:1457`). No reachable in-tree path to idx == -1 was
  found; a defensive `idx < 0` check is harmless but not a
  standalone bug.
- **Unsorted RELATION_C tie-break reads
  `table[optimal.driver_data]`** (`freq_table.c:182-184`) with
  `driver_data` initialised to `~0` (:119): the read is only
  evaluated when `diff == optimal.frequency` (short-circuit `||`),
  i.e. `diff == ~0u`, which needs freq/target at opposite ends of
  the full u32 range — impossible after clamping to policy
  cpuinfo limits with any real table. Not reachable.
- **`gov_update_sample_delay(policy_dbs, 0)`** at
  `cpufreq_governor.c:77` and `:606` vs the helper at
  `cpufreq_governor.h:105-109`: passing 0 sets `sample_delay_ns`
  to 0, which forces an immediate sample on the next util update;
  the work handler then resets the delay from the governor's
  return value (`cpufreq_governor.c:278`). Self-correcting by
  design (force-resample), not submitted. (Tree is shallow, so no
  blame history was available locally.)
- **`store_scaling_governor()`** (`cpufreq.c:805-837`): `%15s`
  into `char[CPUFREQ_NAME_LEN]` with `CPUFREQ_NAME_LEN == 16`
  (context `cpufreq.h:33`) is correctly sized; the prefix match in
  `cpufreq_parse_policy()` (:662-671) is lax for `setpolicy`
  drivers but causes no overflow or OOB.
- **`store_scaling_setspeed()`** (`cpufreq.c:910-926`) uses
  `kstrtouint()` correctly; the value is clamped downstream by
  `__cpufreq_driver_target()`/`__resolve_freq()`. (The userspace
  governor itself is outside the assigned scope.)
- **`cpufreq_show_cpus()` empty-mask `i--`**
  (`cpufreq.c:874-889`): the sysfs show/store wrappers take the
  policy read/write guard and reject inactive policies
  (`cpufreq.c:985-1016`), and active policies always have a
  non-empty `cpus`/`related_cpus` mask; no in-scope caller passes
  an empty mask.
- **NULL-governor deref on last-CPU offline**
  (`strscpy(policy->last_governor, policy->governor->name, ...)`
  at `cpufreq.c:1708`): `cpufreq_set_policy()` can leave
  `policy->governor == NULL` when both the new *and* restored old
  governor fail to start (:2799-2803), but the only start path
  that fails on `!policy->cur` is ondemand
  (`cpufreq_governor.c:552`), and an ondemand governor could only
  have become the old governor with `cur != 0`; making both fail
  otherwise needs persistent allocation failure. Reachability
  unproven — defensive NULL check only, not a finalist.
- **Policy/governor lifetime on hotplug:** `cpufreq_cpu_get()`
  takes a kobject reference under `cpufreq_driver_lock`
  (`cpufreq.c:208-229`); sysfs show/store hold the policy rwsem
  and check inactive (:985-1016); governor stop removes update
  hooks and `synchronize_rcu()`s (`cpufreq_governor.c:370-378`)
  and syncs irq/work before `free_policy_dbs_info()`
  (`cpufreq_governor.c:581-591,406-420`); stats are freed under
  the policy write guard in `cpufreq_policy_put_kobj()`
  (`cpufreq.c:1226-1246`). No concrete UAF was found in scope.

## Proof feasibility summary (QEMU / virtual driver)

- `virtual-cpufreq` (context `drivers/cpufreq/virtual-cpufreq.c`)
  is a real in-tree test driver (target + fast_switch, :263-265,
  compatible `qemu,virtual-cpufreq`) but has **no `.get`**, caps
  the perf table at 64 entries (:65,:280), and leaves `cur == 0`
  for multi-entry tables — so for Candidate 1 the guest must first
  select the `performance` governor (which drives `cur` to max)
  or use a single-entry table (which sets `cur` at init,
  :163-168), then switch to ondemand. Host/VMM support for the
  device is the main unknown; an out-of-tree dummy driver or
  arm64 `cpufreq-dt` with a synthetic DTB are fallbacks.
- Candidates 1-2 are provable with any working cpufreq driver in
  QEMU (Candidate 1 needs x86-64 for the `#DE`, or arm64 +
  `CONFIG_UBSAN` for the divide-by-zero report). Candidates 3-4
  need synthetic large freq tables (custom DTB/test driver), which
  is why they score lowest despite real code flaws.

| # | Candidate | Score |
|---|---|---|
| 1 | `sampling_rate * rate_mult` overflow → `dbs_update()` div-by-zero | 4/5 |
| 2 | scaling_min/max `kstrtoul` → `s32` QoS truncation | 3/5 |
| 3 | unbounded `sprintf` in `time_in_state` / `scaling_available_frequencies` | 2/5 |
| 4 | stats `alloc_size` u32 wrap → heap OOB | 2/5 |
