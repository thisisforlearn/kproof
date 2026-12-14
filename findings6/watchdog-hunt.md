# Watchdog core hunt — findings (2026-12-14)

Scope audited (read-only): `linux/drivers/watchdog/watchdog_core.c`,
`linux/drivers/watchdog/watchdog_dev.c`, `linux/include/linux/watchdog.h`,
`linux/drivers/watchdog/watchdog_core.h`, core-adjacent
`watchdog_hrtimer_pretimeout.c` / `watchdog_pretimeout.c` / `pretimeout_*.c`
governors, and `softdog.c` as the simple, QEMU-emulatable platform driver
(`CONFIG_SOFT_WATCHDOG` is tristate, `drivers/watchdog/Kconfig:169-178`).
Hardware-specific register-programming drivers were out of scope and no
finding is located in `drivers/rtc`. Kernel tree HEAD
`36727e33dc6a7655d52370afb22696a0b418d70c` (shallow clone). No kernel files
were modified; no build/run was performed.

Score = overall merger/confidence score out of 5, including proof feasibility
in QEMU (softdog is a pure hrtimer device usable in a VM; no other hardware
is needed for any finalist below except where a small fake watchdog test
driver is noted).

## Duplicate-search gate (HARD GATE) — status for every finalist

All finalists below are **UNVERIFIED** for duplicates, because the search
services were unreachable from this environment:

- `websearch` (4 queries: sysfs timeout_show race, softdog module_put race,
  deferred-registration unregister NULL, pretimeout timeout==0) — all failed
  `HTTP 402`.
- `lore.kernel.org/all/?q=...` and `patchwork.kernel.org/project/linux-watchdog/`
  — returned an Anubis bot-wall ("Making sure you're not a bot!").
- DuckDuckGo HTML search — anomaly/captcha challenge page, no results.
- syzbot dashboard was reachable: `https://syzkaller.appspot.com/upstream/s/watchdog`
  shows the watchdog subsystem with no open bugs listed (0 fixed labelled,
  parent subsystem kernel only); no targeted query for any finalist could be
  extracted from the dashboard.

Per instructions, unreachable => UNVERIFIED (not dropped). **Re-run
lore/PatchWork/syzbot searches for each title below before submitting any
of them.** No duplicate was confirmed for any finalist.

---

## F1. Sysfs `timeout`/`pretimeout` readers race with ioctl writers (no `wd_data->lock`)

Score: **3/5** (impact 2, code confidence 4, proof 4) — Duplicate: UNVERIFIED

Location: `drivers/watchdog/watchdog_dev.c:532-538` (`timeout_show`) and
`watchdog_dev.c:559-566` (`pretimeout_show`), against the writers at
`watchdog_dev.c:383-407` (`watchdog_set_timeout()`, core branch writes
`wdd->timeout` at line 398 and clears `wdd->pretimeout` at lines 400-401)
and `watchdog_dev.c:416-433` (`watchdog_set_pretimeout()`, writes
`wdd->pretimeout` at line 430). All ioctl writers hold `wd_data->lock`;
the neighbouring sysfs readers `status_show` (`watchdog_dev.c:493-506`) and
`timeleft_show` (`watchdog_dev.c:517-530`) correctly take the same lock —
`timeout_show`/`pretimeout_show` do not.

```c
532  static ssize_t timeout_show(...)
533  {
534      struct watchdog_device *wdd = dev_get_drvdata(dev);
535
536      return sysfs_emit(buf, "%u\n", wdd->timeout);
537  }
...
559  static ssize_t pretimeout_show(...)
...
564      return sysfs_emit(buf, "%u\n", wdd->pretimeout);
```

Analysis: `wdd->timeout`/`wdd->pretimeout` are plain unsigned ints mutated
under `wd_data->lock` by `WDIOC_SETTIMEOUT`/`WDIOC_SETPRETIMEOUT` (and by
driver `set_timeout` ops). The unlocked sysfs reads are formal data races
(KCSAN-reportable) even though an aligned 32-bit read will not tear on
common architectures; sibling attributes in the same file demonstrate the
intended locking discipline, so this is an inconsistency bug, not a design
choice. The other unlocked readers in this block are not affected:
`bootstatus`/`min_timeout`/`max_timeout`/`info` fields are set before
registration and never written afterwards, and `state`/`nowayout` use
atomic bit operations.

Trigger: any process able to read the sysfs attribute (typically root, or
whatever udev group policy applies) concurrently with a process issuing
`WDIOC_SETTIMEOUT` on the open watchdog fd.

Proof feasibility (QEMU, 4/5): boot a KCSAN kernel with
`CONFIG_SOFT_WATCHDOG=y` (softdog has no `set_timeout` op, so the core
branch at line 398 performs the write under lock), run one thread looping
`ioctl(fd, WDIOC_SETTIMEOUT, 1)` / `(..., 60000)` and another looping
`cat /sys/class/watchdog/watchdog0/timeout`. KCSAN reports
`timeout_show` (watchdog_dev.c:537) racing `watchdog_set_timeout`
(watchdog_dev.c:398). The `pretimeout` half needs
`CONFIG_SOFT_WATCHDOG_PRETIMEOUT=y` so the attribute is visible
(`wdt_is_visible`, line 644).

Suggested fix direction: take `wd_data->lock` in `timeout_show` /
`pretimeout_show`, copy the value, unlock, then `sysfs_emit` (mirroring
`status_show`/`timeleft_show`).

## F2. Failed deferred registration is reported as success; later unregister dereferences NULL `wd_data` (and frees a bogus ID)

Score: **3/5** (impact 4, code confidence 4, proof 2) — Duplicate: UNVERIFIED

Location: `drivers/watchdog/watchdog_core.c:475-489`
(`watchdog_deferred_registration()`, return value ignored at line 485),
`watchdog_core.c:385-397` (`watchdog_register_device()` returns 0 for the
deferred path), `watchdog_core.c:426-434` + `400-416`
(`watchdog_unregister_device()` / `__watchdog_unregister_device()`),
`drivers/watchdog/watchdog_dev.c:1174-1179`
(`watchdog_cdev_unregister()` dereferences `wdd->wd_data` unconditionally).

```c
479  while (!list_empty(&wtd_deferred_reg_list)) {
482      wdd = list_first_entry(...);
484      list_del(&wdd->deferred);
485      __watchdog_register_device(wdd);   /* ret discarded */
486  }
```

```c
1176  struct watchdog_core_data *wd_data = wdd->wd_data;
1179  cdev_device_del(&wd_data->cdev, &wd_data->dev);   /* NULL + offset */
```

Analysis: a driver probed before `subsys_initcall_sync(watchdog_init)`
gets `watchdog_register_device()` == 0 regardless of outcome, because
registration is deferred. If the real registration later fails — IDA
exhaustion (`MAX_DOGS` = 32, `watchdog_core.h:36`; `___watchdog_register_device`
returns the negative ID at `watchdog_core.c:291-292` before ever assigning
`wdd->id`), or `watchdog_dev_register()` failure (the error path clears
`wdd->wd_data` at `watchdog_dev.c:1157-1158`) — the driver has already
completed probe successfully and will call `watchdog_unregister_device()`
from its remove path, as every watchdog driver does. Once
`wtd_deferred_reg_done` is true that routes to
`__watchdog_unregister_device()`, which calls `watchdog_dev_unregister()`
→ `watchdog_cdev_unregister()` with `wd_data == NULL` and crashes in
`cdev_device_del`. Even if the NULL deref were avoided, line 415
`ida_free(&watchdog_ida, wdd->id)` would free a stale/never-allocated ID
(0 for a statically allocated `watchdog_device` whose ID assignment never
ran), corrupting the IDA against the device that legitimately owns ID 0.

Trigger: early-initcall watchdog driver (the exact use case the deferred
mechanism exists for, `watchdog_core.c:51-62`), registration failure at
deferred time, then device/driver removal. Failure injection is the only
hard part: exhausting the 32 IDs with fake devices, or forcing
`cdev_device_add` failure.

Proof feasibility (QEMU, 2/5): custom test module at an initcall level
earlier than `subsys_initcall_sync` registering fake `watchdog_device`s
until the IDA is exhausted, plus a 33rd deferred device whose remove path
calls `watchdog_unregister_device()` — expect NULL-deref oops in
`watchdog_cdev_unregister`. Deterministic once IDs are exhausted, but
requires a purpose-built test driver, hence 2/5.

Suggested fix direction: record registration success (e.g. make
`watchdog_cdev_unregister()`/`__watchdog_unregister_device()` bail out
when `!wdd->wd_data`, and only `ida_free` an ID that was actually
allocated), and/or propagate the deferred failure instead of discarding
it at line 485.

## F3. Softdog: ping during the expiry callback re-arms the timer without a module reference — next expiry does an unmatched `module_put`

Score: **3/5** (impact 3, code confidence 4, proof 3) — Duplicate: UNVERIFIED

Location: `drivers/watchdog/softdog.c:79-84` (`softdog_fire()` —
unconditional `module_put(THIS_MODULE)` as its first action) versus
`softdog.c:134-139` (`softdog_ping()` takes the reference only when the
timer looks inactive):

```c
79   static enum hrtimer_restart softdog_fire(struct hrtimer *timer)
80   {
81       static bool soft_reboot_fired;
83       module_put(THIS_MODULE);
...
134  static int softdog_ping(struct watchdog_device *w)
135  {
136      if (!hrtimer_active(&softdog_ticktock))
137          __module_get(THIS_MODULE);
138      hrtimer_start(&softdog_ticktock, ktime_set(w->timeout, 0),
139              HRTIMER_MODE_REL);
```

Analysis: `hrtimer_active()` returns true while the callback is running
(`kernel/time/hrtimer.c:1996-2012`: "the callback function is running …
base->running == timer"), and `hrtimer_start()` from another CPU during
the callback legitimately re-enqueues the timer for the next expiry
(`__run_hrtimer`, `kernel/time/hrtimer.c:2090-2095` comment). So a ping
(write/keepalive ioctl) that lands inside `softdog_fire()` sees
"active", skips `__module_get`, yet re-arms the timer. The get/put pair
that `softdog_ping`/`softdog_stop`/`softdog_fire` are supposed to balance
is then off by one: the *next* firing executes `module_put()` with no
matching get, driving the module refcount to zero while the timer is
armed (and, if an fd is open, stealing the core's open-time reference).
From there `rmmod` can unload softdog.ko with a live hrtimer whose
callback points into freed module text. The stop side was checked and is
not the culprit: if `softdog_stop()`'s `hrtimer_cancel()` (line 155)
races a running callback, `hrtimer_try_to_cancel()` returns -1 then 0
(`kernel/time/hrtimer.c:1658-1672`, `1780-1791`), so stop correctly does
not put a second time — the imbalance is specifically the ping-vs-callback
re-arm. Reachable configurations: `CONFIG_SOFT_WATCHDOG=m` (built-in
softdog immune) and, for a survivable callback, `soft_noboot=1` (the
panic/reboot paths end the machine anyway; the `pr_crit` in the noboot
path widens the window usefully).

Trigger: `insmod softdog.ko soft_noboot=1`, open `/dev/watchdog`, set a
1 s timeout via `WDIOC_SETTIMEOUT`, and hammer `write(fd, "x", 1)` from a
thread so a ping lands inside the expiry callback; repeat across expiries.

Proof feasibility (QEMU, 3/5): softdog runs unmodified in a VM. Observe
`/sys/module/softdog/refcnt` decreasing by one per lost race while the
device stays open/armed; final confirmation is `rmmod softdog` succeeding
with a pending expiry followed by a crash on fire. The race window is
small per expiry but the write-loop makes hits across many 1 s cycles
realistic; hence 3/5, not higher.

Suggested fix direction: make the reference manipuation
callback-race-proof — e.g. take the reference when re-arming unless the
timer is active *and not in callback* (`hrtimer_callback_running()`), or
track armed state atomically and only `module_put` on the
armed→fired transition performed by the callback itself.

## F4. Pretimeout accepted when `timeout == 0`, then `timeout - pretimeout` underflows in the core hrtimer pretimeout

Score: **2/5** (impact 2, code confidence 4, proof 2) — Duplicate: UNVERIFIED

Location: validation at `include/linux/watchdog.h:196-200`
(`watchdog_pretimeout_invalid()`), acceptance at
`drivers/watchdog/watchdog_dev.c:416-433` (`watchdog_set_pretimeout()`),
and the arithmetic at
`drivers/watchdog/watchdog_hrtimer_pretimeout.c:30-38`
(`watchdog_hrtimer_pretimeout_start()`:

```c
199  return t && wdd->timeout && t >= wdd->timeout;   /* watchdog.h */
...
32   if (!(wdd->info->options & WDIOF_PRETIMEOUT) &&
33       wdd->pretimeout &&
34       !watchdog_pretimeout_invalid(wdd, wdd->pretimeout) &&
35       !test_bit(_WDOG_SUSPENDED, &wdd->wd_data->status))
36       hrtimer_start(&wdd->wd_data->pretimeout_timer,
37                     ktime_set(wdd->timeout - wdd->pretimeout, 0),
38                     HRTIMER_MODE_REL);
```

Analysis: `timeout == 0` is a legitimate core state ("we don't know the
timeout", `watchdog_dev.c:835-839`, returned as `-EOPNOTSUPP` by
`WDIOC_GETTIMEOUT`). In that state `watchdog_pretimeout_invalid()` can
never fire, so `WDIOC_SETPRETIMEOUT` accepts *any* nonzero pretimeout.
On the next ping/start, the generic hrtimer pretimeout path passes its
own invalid-check for the same reason and computes
`ktime_set(0 - pretimeout, 0)`: the unsigned subtraction wraps to
~2^32 seconds (~136 years), so the pretimeout event silently never
fires instead of the ioctl being rejected. The identical subtraction in
softdog (`softdog.c:142-145`) has the same shape but is not reachable
that way — softdog's `min_timeout` is 1 and its timeout is validated at
init (`softdog.c:178-181`, `187`), so the bug locus is the core helper +
core hrtimer path for drivers whose timeout starts at 0. Secondary
effect: a later `WDIOC_SETTIMEOUT` that makes the timeout valid does not
re-validate/re-arm the hrtimer pretimeout (`watchdog_set_timeout()`
only clears `pretimeout` in the no-`set_timeout`-op branch,
`watchdog_dev.c:397-401`), leaving the wrapped timer in place until the
next ping.

Trigger: driver with `timeout == 0` at open time and hrtimer pretimeout
enabled (`CONFIG_WATCHDOG_HRTIMER_PRETIMEOUT=y`, driver without
`WDIOF_PRETIMEOUT`): open device, `WDIOC_SETPRETIMEOUT` with any value,
then ping — pretimeout governor is never notified.

Proof feasibility (QEMU, 2/5): softdog cannot reach it (see above), so a
small fake watchdog test driver/module with `timeout = 0` initialised is
needed: open, `WDIOC_SETPRETIMEOUT=5` (unexpectedly succeeds), write a
byte to ping, then read `/proc/timer_list`-equivalent/debug or simply
observe that no pretimeout fires at 5 s before a would-be 10 s timeout.
Deterministic, but needs the fake driver; hence 2/5.

Suggested fix direction: treat a zero timeout as invalid for any nonzero
pretimeout (`return t && (!wdd->timeout || t >= wdd->timeout);`), and/or
guard the subtraction in `watchdog_hrtimer_pretimeout_start()` (and
softdog's ping) so it can never be entered with `pretimeout >= timeout`.

---

## Areas examined and NOT promoted (with reasons)

- **Open/release module+device refcount handoff
  (`watchdog_dev.c:877-1022`, `1105-1114`, `1153-1163`, `1196-1207`):**
  the conditional get in `watchdog_open()` (only when not HW-running,
  lines 917/929) vs conditional put in `watchdog_release()` (only when
  not running at release, lines 1017-1020) vs register-time get
  (lines 1106-1107), error-path get/put (lines 1153-1156) and
  unregister-time get/put (lines 1196-1199, skipped while `_WDOG_DEV_OPEN`
  so release performs it after `wdd` is nulled) were traced through all
  hw-running × open/unregister orderings, including magic-close,
  `WDIOS_DISABLECARD` while open, and unregister-while-open. The handoff
  is balanced in every ordering found; the only refcount defect in this
  area is softdog's own (F3). `stream_open()` at line 943 cannot fail,
  so no leak on that path.
- **`WDIOC_*` timeout overflow:** `watchdog_timeout_invalid()`
  (`include/linux/watchdog.h:176-193`) rejects `t > UINT_MAX/1000`, which
  exactly bounds the `timeout * 1000` computations at
  `watchdog_dev.c:82` and `:107`. No overflow reachable via
  `WDIOC_SETTIMEOUT` for conforming drivers. (A driver that hard-codes a
  `wdd->timeout` above the bound at registration is never validated by
  `___watchdog_register_device()` — driver-contract territory, not
  promoted.)
- **`WDIOC_SETOPTIONS` with options == 0** returns the carried-over
  `-ENOIOCTLCMD` from `watchdog_ioctl_op()` (`watchdog_dev.c:783-785,
  799-811`), which the VFS layer maps to `-ENOTTY`
  (`fs/ioctl.c:52-54`). Wrong-feeling for a valid command but defensible
  for a no-op option set; not promoted.
- **Reboot notifier NULL `stop` deref hypothesis**
  (`watchdog_core.c:159-177` calls `wdd->ops->stop` unchecked): the
  notifier is only registered when `ops->stop` exists
  (`watchdog_core.c:320-334`), including under the `stop_on_reboot`
  module-parameter override (lines 316-322). Unreachable as far as
  verified.
- **Hrtimer pretimeout callback racing `wdd = NULL`**
  (`watchdog_hrtimer_pretimeout.c:18` dereferences `wd_data->wdd`
  locklessly): `watchdog_hrtimer_pretimeout_stop()` is called under
  `wd_data->lock` before `wdd` is nulled in both unregister paths
  (`watchdog_dev.c:1152`, `:1194`), and `hrtimer_cancel()` waits out a
  running callback; ping paths that could re-arm the timer also need
  the lock. No window found. (Suspend, `watchdog_dev.c:1364-1366`,
  cancels after dropping the lock but `wdd` is not nulled there —
  at most a spurious pretimeout notification during suspend entry.)
- **Governor lifetime / set-vs-unregister races**
  (`watchdog_pretimeout.c:80-100`, `154-178`): selection and assignment
  are serialised by `governor_lock` and pointer publication by
  `pretimeout_lock`, and unregister resets every registered
  `wdd->gov`. Not promoted. Noted but not promoted: the governor
  callback is invoked with `pretimeout_lock` held from hrtimer hardirq
  context (`watchdog_pretimeout.c:102-114`); all in-tree governors
  (panic/noop/dump) tolerate that as far as verified.
- **`watchdog_write()` magic-char scan** (`watchdog_dev.c:712-751`):
  byte-at-a-time `get_user` with the allow-release bit touched outside
  the lock — bit ops are atomic, the opener is privileged (single-open
  root device), and the ping itself is taken under the lock with a
  `wdd` re-check. No lifetime defect found.
- **Pretimeout sysfs governor store, compat ioctl:** governor store is
  bounds/name-checked via `find_governor_by_name()`; `compat_ptr_ioctl`
  is safe because the `WDIOC_*` payloads (`int`, `struct watchdog_info`)
  have identical 32/64-bit layouts.
- **Softdog stop double-put hypothesis:** eliminated — see F3 analysis
  of `hrtimer_cancel()` return semantics.
- **`old_wd_data` unlocked assignment at registration**
  (`watchdog_dev.c:1116-1117`, vs locked readers at `:886-893` and
  `:1182-1184`): a formal KCSAN race on a pointer-sized store, but it
  happens-before `misc_register()` publishes `/dev/watchdog` and driver
  probe/remove serialises register vs unregister for a given device.
  Left as a note; F1 is the substantive unlocked-access finding.
