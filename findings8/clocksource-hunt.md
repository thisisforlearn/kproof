# clocksource hunt — wave 8 (2026-12-15)

Tree: `linux/` 7.4.0-rc6 (single squashed commit, no history).
Scope honoured: `drivers/clocksource/` + `kernel/time/clocksource.c` only
(posix-timers etc. were wave 7, not touched). Kernel tree read-only;
nothing built/run/committed/submitted. All cited file:lines re-read and
confirmed in this tree after drafting each finding. Two arithmetic/list
claims verified by executing scratch Python (freq=0 derivation; list_add
double-link simulation) — no scratch files left in tree.

## Duplicate-search gate (HARD GATE) — BLOCKED, all findings UNVERIFIED

Attempted 2026-12-15, every channel failed:

- web search (4 queries: available_clocksource_show PAGE_SIZE overflow;
  sun5i_rate_cb unregister double-register; scx200_hrt ppm divide-by-zero;
  timer-realtek torn systimer read) → HTTP 402 each.
- lore.kernel.org/all/?q=available_clocksource_show+PAGE_SIZE → Anubis
  proof-of-work bot wall.
- patchwork.kernel.org API search → same Anubis wall.

Per instructions: no finding is claimed novel; each is **UNVERIFIED**
pending a human lore/PatchWork/syzbot re-search before any submission.
Local prior reports (`findings/`…`findings7/`) checked: no previous
drivers/clocksource hunt (wave 7 `findings7/time-hunt.md` was
`kernel/time/` posix-timer scope, no overlap except incidental mentions).

## Score legend

Overall /5 = severity × mergeability × novelty-confidence (UNVERIFIED
caps everything), QEMU proof feasibility noted separately per finding.

---

## F1. sun5i hstimer rate-change notifier: lost clocksource on ABORT, and list corruption on failed PRE-unregister

**Score: 3/5** (QEMU proof feasibility: 2/5 — no sun5i machine in QEMU;
needs Allwinner sun5i/sun20i hardware or QEMU model. Code path is
nevertheless deterministic once the preconditions below hold.)
Class: clocksource registration lifetime / error-path handling,
`drivers/clocksource/timer-sun5i.c:sun5i_rate_cb()`.

### Exact sites (re-confirmed)

```c
// timer-sun5i.c:167-189
static int sun5i_rate_cb(struct notifier_block *nb,
			 unsigned long event, void *data)
{
	switch (event) {
	case PRE_RATE_CHANGE:
		clocksource_unregister(&cs->clksrc);            // L175: ret ignored
		break;
	case POST_RATE_CHANGE:
		clocksource_register_hz(&cs->clksrc, ndata->new_rate);  // L179: unconditional
		clockevents_update_freq(&cs->clkevt, ndata->new_rate);
		...
		break;
	default:                                             // ABORT_RATE_CHANGE lands here
		break;
	}
	return NOTIFY_DONE;                                    // L188: always
}
```

Core side: `clocksource_unregister()` can fail with `-EBUSY`
(`kernel/time/clocksource.c:1367-1371` — current clocksource with no
fallback via `clocksource_select_fallback()`; `clocksource_find_best()`
L1089-1106 returns NULL when `!finished_booting`, list empty, or — in
oneshot mode — every remaining source lacks
`CLOCK_SOURCE_VALID_FOR_HRES`). `__clocksource_register_scale()`
(L1318-1328) unconditionally enqueues via `clocksource_enqueue()`
(L1205-1217) with no already-registered guard, while
`clocksource_unregister()` (L1400) does guard double-unregister with
`!list_empty(&cs->list)` — registration is the unguarded direction.

### Defect A — ABORT permanently loses the clocksource

PRE unregisters the clocksource, expecting POST to re-register it at
the new rate. The clk core (`drivers/clk/clk.c:2606-2612`): if any
PRE_RATE_CHANGE consumer in the tree returns NOTIFY_BAD, the rate
change is aborted and ABORT_RATE_CHANGE is broadcast — POST never
fires. `sun5i_rate_cb()` has no ABORT case, so it hits `default` and
returns NOTIFY_DONE without re-registering. Result: the hstimer
clocksource is gone for the rest of the boot (driver is
`suppress_bind_attrs`, L374, so no rebind path). Timekeeping stays
wherever the PRE-unregister fallback switch put it.

The in-tree contract is visible in sibling drivers in the same
directory, both of which handle ABORT explicitly:
`timer-cadence-ttc.c:315-323` (`ttc_rate_change_clocksource_cb`) and
`arm_global_timer.c:325-332` (`gt_clk_rate_change_cb`) restore state
on ABORT, and both return NOTIFY_BAD from PRE on validation failure
(ttc L264/267/289, gt L294/300).

### Defect B — failed PRE-unregister → double list_add → list cycle

If the PRE unregister itself fails with `-EBUSY` (sun5i is
`curr_clocksource` and, in oneshot/HRT mode, is the only
HRES-valid source — true on DTs without an arch-timer clocksource,
e.g. sun20i-d1-class boards; the jiffies fallback is not HRES-valid),
`sun5i_rate_cb` still returns NOTIFY_DONE, the rate change proceeds,
and POST calls `clocksource_register_hz()` on a clocksource that is
still linked.

Verified by simulating the kernel list ops: with list
`head->jiffies->sun5i->head`, a second `list_add(&sun5i.list, head)`
yields `head->sun5i->jiffies->sun5i->jiffies->…` — a cycle that
never revisits the head (the second node's `next` is unchanged).
Every subsequent `list_for_each_entry` walk under
`clocksource_mutex` (`clocksource_show`, `__clocksource_select`,
suspend/resume walks) spins forever holding the mutex: system hang.

### Fix sketch

Driver: in PRE, `ret = clocksource_unregister(&cs->clksrc); if (ret)
return NOTIFY_BAD;` and remember "unregistered" state; in ABORT,
re-register at `ndata->old_rate` iff that state is set (a blind
re-register in ABORT would itself double-add when PRE failed).
Optional core hardening: in `__clocksource_register_scale()`, WARN and
return `-EBUSY` if `!list_empty(&cs->list)` under `clocksource_mutex`,
mirroring the existing double-unregister guard at L1400.

Proof on hardware: root in guest, `clk_set_rate` on the hstimer parent
(via debugfs clk subtree / a DVFS consumer) for Defect A (force a
second consumer's PRE to return NOTIFY_BAD, then check
`/sys/devices/system/clocksource/clocksource0/available_clocksource`
lost `sunxi_timer` — name is `of_node->name`, L203); Defect B needs
the sole-HRES precondition, then a plain rate change and a read of
`available_clocksource` (hangs pre-fix).

**Dup status: UNVERIFIED (search blocked, see header).**

---

## F2. `available_clocksource_show()` overflows PAGE_SIZE count (sysfs WARN + truncation)

**Score: 2/5** (QEMU proof feasibility: 4/5 — needs a test module
registering many dummy clocksources, then an unprivileged read; no
special hardware.)
Class: sysfs show buffer accounting, `kernel/time/clocksource.c`.

### Exact site (re-confirmed)

```c
// clocksource.c:1517-1542 (available_clocksource_show)
mutex_lock(&clocksource_mutex);
list_for_each_entry(src, &clocksource_list, list) {
	...
	count += snprintf(buf + count,                                  // L1532-1534
			  max((ssize_t)PAGE_SIZE - count, (ssize_t)0),
			  "%s ", src->name);
}
mutex_unlock(&clocksource_mutex);

count += snprintf(buf + count,                                     // L1538-1539
		  max((ssize_t)PAGE_SIZE - count, (ssize_t)0), "\n");
return count;
```

`snprintf()` returns the would-be length, so once the sum of
`"%s "` entries exceeds PAGE_SIZE (4096), `count` keeps growing past
the buffer: subsequent calls pass `buf + count` (out of the
PAGE_SIZE allocation) with size clamped to 0, and the final return
value exceeds PAGE_SIZE. The sysfs layer does not let text leak past
the page — `fs/sysfs/file.c:73-77` (seq show path) and `:122-125`
(kernfs read path) both WARN ("OOB write or bad count … at
available_clocksource_show") and truncate to PAGE_SIZE-1 — so impact
is a WARN splat, a silently truncated clocksource list, and formally
UB pointer arithmetic (`buf + count` beyond the object) on every
iteration past the end. `current_clocksource_show()` (L1416-1427)
correctly uses `sysfs_emit()`; this sibling show is the odd one out.

### Trigger / arithmetic

Clocksource names are `CS_NAME_LEN` = 32 max for the override buffer
(`kernel/time/timekeeping.h:34`) but `cs->name` pointers are
unbounded strings. Worst realistic-ish case: 31-char names + space =
32 bytes/entry → 129 entries overflow (verified: 4096/32 = 128 fits
exactly, entry 129 pushes past). Stock kernels register ~10
clocksources, so this needs a root-loaded test module calling
`clocksource_register_hz()` ~130 times with rating-0 dummy sources
(valid `.read`), then `cat available_clocksource` from any uid.

### Fix sketch

Accumulate with `sysfs_emit_at()` (kernel/time pattern used at
L1423 for the sibling attr) and stop adding entries once the emit
reports ≥ PAGE_SIZE, or clamp `count = min(count, PAGE_SIZE - 1)`
before the final newline emit and return the clamped value.

**Dup status: UNVERIFIED (search blocked).**

---

## F3. `scx200_hrt` ppm=-1000000 → freq 0 → do_div(…,0) panic in clocksource registration

**Score: 2/5** (QEMU proof feasibility: 1/5 — gated by real SCx200
hardware presence; code path verified by arithmetic execution.)
Class: missing parameter validation → divide-by-zero,
`drivers/clocksource/scx200_hrt.c`.

### Exact sites (re-confirmed)

```c
// scx200_hrt.c:27-29,77-83
static int ppm;                       // module_param(ppm, int, 0)
module_param(ppm, int, 0);            // "+-adjust to actual XO freq (ppm)"
...
freq = (HRT_FREQ + ppm);              // HRT_FREQ = 1000000 (L40), u32 freq
if (mhz27)
	freq *= 27;
return clocksource_register_hz(&cs_hrt, freq);   // L83, unchecked
```

```c
// kernel/time/clocksource.c
__clocksource_update_freq_scale(): if (freq) { ...calc... }  // L1233: skipped at 0
	cs->maxadj = clocksource_max_adjustment(cs);               // L1262: 0*11/100 = 0
	clocksource_update_max_deferment(cs);                      // L1278
clocks_calc_max_nsecs():                                   // L1042-1043
	max_cycles = ULLONG_MAX;
	do_div(max_cycles, mult + maxadj);    // mult==0 & maxadj==0 -> div by zero
```

### Trigger and expected behaviour

`insmod scx200_hrt.ko ppm=-1000000` (root; executes before any
protection in-tree — verified by executing the arithmetic:
`1000000 + (-1000000) = 0`, `mult+maxadj = 0`). `freq==0` is a legal
register argument only for "special" clocksources that self-define
mult/shift (`__clocksource_register`, jiffies-style); `cs_hrt`
self-defines nothing (static zero-init, mask 32 at L52), so the
registration reaches `do_div` by zero: #DE panic on x86 (`BUG()`
territory on other arches). The init gate
`if (!scx200_cb_present()) return -ENODEV;` (L62-63) limits this to
actual Geode/SCx200 hardware, and ppm=-1000001 wraps `freq` to
4294967295 instead (nonsense rate, no crash) — so only the exact
-1000000 (or mhz27 equivalent) panics.

### Fix sketch

Driver: validate after computing `freq`: `if (!freq) return
-EINVAL;` (and arguably clamp ppm to a sane range, e.g.
`|ppm| < HRT_FREQ/10`). Belt-and-braces core guard: in
`clocks_calc_max_nsecs()` or `__clocksource_update_freq_scale()`,
WARN/return when `!freq && !cs->mult` instead of dividing by zero —
that also covers the other in-tree callers that pass an unchecked
`clk_get_rate()` result (several, e.g. `dw_apb_timer.c:366`,
`mmio.c:73`, `timer-cadence-ttc.c:378`); those are DT/clk-trusted
today, so the driver-side check is the mergeable minimum.

**Dup status: UNVERIFIED (search blocked).**

---

## Investigated and rejected (do not submit)

### R1. `current_clocksource_show()` NULL `curr_clocksource` deref — unreachable

Suspect was `clocksource.c:1423` (`curr_clocksource->name`, no NULL
check). Both implementations of `clocksource_default_clock()` return
a static object, never NULL (`kernel/time/jiffies.c:66-73` weak
default; s390 override `arch/s390/kernel/time.c:240-243`), it runs at
`fs_initcall` (`clocksource_done_booting`, L1187-1200) before the
sysfs device exists (`device_initcall`, L1578), and
`clocksource_unbind()` refuses (`-EBUSY`, L1367-1371) to remove the
current source with no fallback. No window for a NULL read. Dropped.

### R2. Watchdog core (freq/skew/lifetime) — design holds

Audited `clocksource_watchdog()` + `watchdog_check_freq()` +
`watchdog_check_cpu_skew()`/`__watchdog_check_cpu_skew()`/
`watchdog_check_skew()`/`watchdog_wait_seq()` (L300-526),
`__clocksource_watchdog_kthread()` (L776-808), register/unregister
paths (L1295-1405) and locking order: register takes
`clocksource_mutex` → `watchdog_lock` (L1318-1323); the kthread takes
the same order (L782-796 under the mutex from L803); the timer
callback takes only `watchdog_lock` (L647) and watchdog dequeue under
the same lock (L1383-1386) serialises list removal against the
timer's `cs->read()` walks, so freed-after-unregister sources are
not read by the watchdog. `watchdog_set_result()`'s
seq-before-result store order (L295-296) correctly unblocks
`watchdog_wait_seq()` with a `false` return. `clocksource_dequeue_watchdog()`
no-ops for `cs == watchdog` (L766) only after `clocksource_unbind()`
has already installed a fallback or returned `-EBUSY` (L1360-1365).
No UAF/deadlock found; no claim made.

### R3. Torn 64-bit counter reads — all in-tree patterns check out, one needs a datasheet

Checked every hi/lo composition in the directory: hi-lo-hi retry in
`arm_global_timer.c:66-83`, `timer-tegra186.c:384-406` (56-bit,
snapshot hi both sides), `timer-rda.c:157-169`, `timer-sprd.c:164-175`,
`timer-clint.c:87-94`, `mips-gic-timer.c:31-41`, `exynos_mct.c:177-188`,
`timer-imx-sysctr.c:52-65`, `arm_arch_timer_mmio.c:121-130` — all
correct. Hardware-latched reads are explicitly documented where
relied on: `em_sti.c:103-110` ("hardware buffers the 48-bit count …
Always read STI_COUNT_H before STI_COUNT_L") and
`timer-goldfish.c:37-43` (low read updates latched high). The one
undocumented case, `timer-realtek.c:33-44` (`rtk_ts64_read()`: LSB
then MSB, no retry, used only for clockevent compare programming at
L68-79), cannot be claimed from the tree alone: the prescribed read
order plausibly implies an MSB latch like goldfish's, and if it did
not latch, a torn read would schedule the compare ~2^32 ticks
(~4295 s at the 1 MHz systimer) out — but probability per read is
~1e-10 and confirming requires the Realtek TRM, which is not in-tree.
Not filed; check the TRM before any claim.

### R4. Ignored `-EBUSY` from `clocksource_unregister()` elsewhere — unreachable in those drivers

`timer-tegra186.c:557-559` (remove), `ingenic-timer.c:350`,
`ingenic-sysost.c:537`, `timer-atmel-tcb.c:498` (early-init error
paths) and the devm actions in `timer-nxp-stm.c:180-184` /
`timer-ti-dm.c:1248-1252` all ignore the return value. In the
`__init` TIMER_OF paths the source can never be `curr_clocksource`
when cleanup runs: `clocksource_find_best()` returns NULL while
`!finished_booting` (L1089), so early registration never switches
selection away from the default. The post-boot devm drivers
(nxp-stm, ti-dm, tegra186) run on ARM platforms that always have the
arch-counter clocksource as an HRES-valid fallback, so the `-EBUSY`
branch is not taken there. Sun5i (F1) is the exception precisely
because it is a post-boot notifier path on platforms that may have
no HRES fallback at all. No standalone claim beyond F1.

### R5. `timer-atmel-st.c` `read_CRTR()` unbounded retry (L31-43) — not deterministically triggerable

Reads the 32 kHz CRTR via syscon regmap until two reads agree.
The regmap is MMIO-backed (fast vs the 30 µs tick), so the loop
terminates in practice; no input makes it spin forever that can be
produced without fault-injecting the bus. Dropped.

### R6. `clocksource_mmio_init()` leak on registration failure (`mmio.c:53-74`) — unreachable today

`__clocksource_register_scale()` currently always returns 0
(L1329-1330), so the never-freed `cs` allocation cannot leak via
that path as the tree stands. Noted only as future-proofing context
for the F3 core-guard sketch.

---

## Bottom line

One real registration-lifetime bug with two distinct failure modes
(F1, sun5i notifier: permanent clocksource loss on rate-change ABORT
plus list-cycle hang when PRE-unregister returns `-EBUSY` — both
fixed by the TTC/GT-style NOTIFY_BAD + ABORT-restore pattern already
in-tree), one sysfs accounting overflow (F2, WARN/truncation with
~130 registered clocksources), and one root-only divide-by-zero
(F3, scx200 ppm=-1000000). Watchdog core, sysfs current-source show,
and all explicitly-documented hi/lo counter reads held up under
re-read. **All findings UNVERIFIED for duplicates — lore/PatchWork
were unreachable (Anubis wall) and web search returned HTTP 402;
re-search before any submission.** Recommended order if re-search is
clean: F1 first (driver fix + optional core double-register guard),
F2 as a small sysfs_emit_at cleanup, F3 only bundled with the core
freq-0 guard or if a maintainer is touching scx200 anyway.
