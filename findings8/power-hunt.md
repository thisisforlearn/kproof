# kproof findings8 — kernel/power hunt (2026-12-15)

Scope audited (exclusive): `linux/kernel/power/{main.c,suspend.c,hibernate.c,qos.c,wakelock.c}`
(sysfs in main.c, suspend/resume paths in suspend.c, hibernation in hibernate.c, PM QoS in qos.c).
Kernel tree READ-ONLY; no build/run/commit/push performed by this hunt. All proofs below are
static/code-path proofs with a QEMU reproduction sketch. No candidate was executed in a guest.

## HARD GATE — duplicate search (lore / Patchwork / syzbot): UNVERIFIED for every candidate

Recorded attempts on 2026-12-15, all blocked before any result could be inspected:

- Web search (5 queries: `arch_resume_nosmt`/`create_image`, `software_resume`/`swsusp_close`,
  `cpu_latency_qos_write` validation, `pm_freeze_timeout_store` truncation, `pm_wake_lock`
  timeout overflow): every query failed with HTTP 402.
- `https://lore.kernel.org/all/?q=arch_resume_nosmt+create_image`: returned an Anubis
  bot-check page ("Making sure you're not a bot"), no search results.
- `https://patchwork.kernel.org/api/1.2/patches/?name=arch_resume_nosmt`: same Anubis bot wall.
- `https://syzkaller.appspot.com/search?q=cpu_latency_qos_write`: returned the generic
  unfiltered open-bugs dashboard; the query was not applied to a filtered result set, so it
  neither confirms nor rules out a syzbot report for any candidate.

Consequence per gate rules: no candidate is dropped (no positive duplicate evidence was found),
but **every candidate below is UNVERIFIED for duplicates and must not be submitted until a human
repeats lore/PatchWork/syzbot searches from a real browser**. Scores already reflect this.

## QEMU / proof-feasibility summary

- Actual S3 ("deep"/PM_SUSPEND_MEM) entry in QEMU TCG is likely unavailable/unreliable, and none
  of the candidates needs it: P3/P4/P5 need no sleep transition at all; P6 needs only the
  early-failure path of suspend-to-idle (`freeze`); P1/P2 need `CONFIG_HIBERNATION` plus a
  swap/resume block device (virtio disk or loop file), which QEMU can provide, but P1 needs a
  *failing* syscore/CPU-offline hook and P2 needs a crafted image header — see per-candidate notes.
- Score definition: /5 overall mergeability = correctness confidence × impact × proof feasibility
  (× duplicate-certainty; here capped by UNVERIFIED gate).

---

## P1 — `create_image()`: `arch_resume_nosmt()` overwrites the real error with 0

**Score 3/5** (logic certain, impact is lost error/misreported success, runtime proof needs fault injection)
**Location:** `linux/kernel/power/hibernate.c:389-390`, reached from `:344-346` and `:352-355`
(claim re-read and confirmed).

```c
344  error = pm_sleep_disable_secondary_cpus();
345  if (error || hibernation_test(TEST_CPUS))
346      goto Enable_cpus;
...
352  error = syscore_suspend();
353  if (error) {
354      pr_err("Some system devices failed to power down, aborting\n");
355      goto Enable_irqs;
356  }
...
385  Enable_cpus:
386      pm_sleep_enable_secondary_cpus();
387
388      /* Allow architectures to do nosmt-specific post-resume dances */
389      if (!in_suspend)
390          error = arch_resume_nosmt();
```

Why it is wrong: both error paths above land at `Enable_cpus` with `in_suspend == 0` (it is only
set to 1 at `hibernate.c:361`, after these points), so line 390 unconditionally replaces `error`
with the nosmt result. The weak default `arch_resume_nosmt()` (`hibernate.c:316-319`) returns 0,
and the only in-tree override (`arch/x86/power/hibernate.c:232-255`, reference only) returns 0 on
the normal path. Net effect: a genuine `syscore_suspend()` or CPU-disable failure is reported
upward as success. `hibernation_snapshot()` then keys off `!in_suspend` for cleanup (correct
resume message), but `hibernate()` (`hibernate.c:857-859`) logs "Hibernation image restored
successfully" for an attempt that never created an image, and `/sys/power/state` writers see
success. The assignment is only harmless on the paths where `error` is already 0
(wakeup-pending abort at `:358-359`, successful restore where nosmt failure should propagate).

Fix sketch (preserve first error, still run the nosmt dance):

```c
if (!in_suspend) {
    int ret = arch_resume_nosmt();
    if (!error)
        error = ret;
}
```

Proof feasibility: needs a syscore op (or CPU-hotplug failure) that fails only during hibernate
image creation — i.e. a small test module, or a KUnit-less fault-injection hook; a plain QEMU
hibernate-to-swap boot does not trigger it. Static reachability is unambiguous (label flow above).

## P2 — `software_resume()`: two early-error exits leak the exclusively-held resume bdev file

**Score 3/5** (clear lifetime leak by contrast with sibling exits; proof needs crafted header + unavailable compressor)
**Location:** `linux/kernel/power/hibernate.c:1044-1048` and `:1060-1062` → `:1085-1091`
(claim re-read and confirmed).

`swsusp_check(true)` at `:1031` opens the resume device with an exclusive holder and, on success,
deliberately leaves `hib_resume_bdev_file` open for the caller (see `kernel/power/swap.c:1569-1613`,
reference: on error it `bdev_fput`s at `:1600-1602`; on success the caller owns the close). Two
exits in `software_resume()` never close it:

1. Compression-algorithm-unavailable exit (`:1044-1048`): sets `-EOPNOTSUPP` and `goto Unlock`
   (`:1090-1091`), never calling `swsusp_close()`.
2. `PM_RESTORE_PREPARE` notifier failure (`:1060-1062`): `goto Restore` (`:1085-1091`), also no close.

Sibling exits do close, proving intent: acquire-failure calls `swsusp_close()` at `:1054`, and
freeze failures go through `Close_Finish` (`:1094-1095`). `swsusp_close()` itself
(`kernel/power/swap.c:1618-1626`, reference) just `fput`s and does not reset the global, so the
fix must close exactly once on the pre-`load_image_and_restore()` exits only (that helper already
closes at `hibernate.c:744,749`; a blanket close at `Restore` would double-`fput`).

Effect: the resume block device stays exclusively held by the kernel for the life of the boot
(the global file pointer is simply abandoned/overwritten by any later attempt), instead of being
released when resume fails and boot continues normally.

Fix sketch: `swsusp_close()` before `goto Unlock` at `:1047`, and route the `:1061` failure
through close-once cleanup (e.g. add close to the notifier-failure branch, not to shared `Restore`).

Proof feasibility: in a QEMU guest with `CONFIG_HIBERNATION`, point `/sys/power/resume` at a loop
file whose sector 0 carries a crafted header: `sig` = `"S1SUSPEND\0"` at PAGE_SIZE offset 4086,
`flags` at offset 4072 without `SF_NOCOMPRESS_MODE` and with the LZ4 flag
(`struct swsusp_header`, `kernel/power/swap.c:103-112`, reference), on a kernel built without that
compressor. `resume_store` (`hibernate.c:1315`) then hits exit (1); a second attempt/sysfs check
shows the device still held. Crafting is doable offline; the notifier exit (2) needs a failing
`PM_RESTORE_PREPARE` notifier and is the weaker half — the compression exit alone suffices for P2.

## P3 — PM QoS misc devices validate the same input inconsistently; `cpu_dma_latency` silently eats invalid writes

**Score 3/5** (easiest runtime proof of the set — no suspend needed; impact is silent no-op vs documented ABI)
**Locations:** `linux/kernel/power/qos.c:383-402` (`cpu_latency_qos_write`), `:295-310`
(`cpu_latency_qos_update_request`, helper), `:476-500` (`cpu_wakeup_latency_qos_write`)
(claims re-read and confirmed).

- `cpu_latency_qos_write` parses any s32 (binary 4-byte or hex via `kstrtos32_from_user`, `:388-397`),
  then calls the void helper and **returns `count` unconditionally** (`:399-401`). The helper silently
  returns without applying anything when `cpu_latency_qos_value_invalid(new_value)` — i.e. any
  negative except `PM_QOS_DEFAULT_VALUE` (-1) (`qos.c:223-226,295-298`). So writing e.g. binary
  `-2` "succeeds" (returns 4) but changes nothing.
- The sibling `cpu_wakeup_latency_qos_write` rejects all negatives with `-EINVAL` (`:494-495`) —
  including -1, which `pm_qos_update_target` would otherwise convert to the constraint's
  `default_value` (`qos.c:107-110`); for wakeup that default is `PM_QOS_RESUME_LATENCY_NO_CONSTRAINT`
  (`:420-426`). `Documentation/admin-guide/pm/cpuidle.rst:589-590` states cpu_wakeup_latency "works
  according to the 'cpu_dma_latency' file from user space point of view", so the asymmetry is
  user-visible and undocumented.

Fix sketch: validate in `cpu_latency_qos_write` before the update —
`if (value < 0 && value != PM_QOS_DEFAULT_VALUE) return -EINVAL;` — and (secondary, maintainer's
call) apply the same condition instead of bare `value < 0` in the wakeup writer so -1 means
"default" on both devices.

Proof feasibility: high. QEMU guest, root: open `/dev/cpu_dma_latency` (`CONFIG_CPU_IDLE=y`
registers it, `qos.c:412-416,517-540`), write 4-byte s32 `-2` → expect `-EINVAL`, observe return
4 with the read-back value unchanged (default 2000000000 µs); same write to
`/dev/cpu_wakeup_latency` (needs `CONFIG_PM_QOS_CPU_SYSTEM_WAKEUP=y`) returns `-EINVAL` today.
No suspend/S3 involved.

## P4 — `/sys/power/pm_freeze_timeout`: 64-bit `kstrtoul` silently truncates into a 32-bit `unsigned int`

**Score 2/5** (trivial fix and trivial proof; root-only sysfs, low impact)
**Location:** `linux/kernel/power/main.c:1030-1041` (claim re-read and confirmed); destination type
`unsigned int freeze_timeout_msecs` at `kernel/power/process.c:26` (reference).

```c
1034  unsigned long val;
1036  if (kstrtoul(buf, 10, &val))
1039  freeze_timeout_msecs = val;   /* unsigned long -> unsigned int, no range check */
```

On 64-bit, writing `4294967297` (2^32+1) is accepted by `kstrtoul` and truncates to `1` ms;
writing `18446744073709551615` becomes `4294967295`. `cat` re-reads the truncated value, so the
writer's intent is silently changed rather than rejected with `-ERANGE`. (32-bit kernels are
unaffected: `unsigned long` is 32-bit there and `kstrtoul` errors.) Fix: use `kstrtouint()`
into an `unsigned int`, matching the variable. Proof: one `echo`/`cat` pair in any QEMU guest
with `CONFIG_FREEZER`; no suspend needed.

## P5 — `pm_wake_lock` timeout: u64 rounding overflow + u32 truncation turn "near-infinite" into instant expiry

**Score 2/5** (crisp arithmetic; needs `CAP_BLOCK_SUSPEND`, so privileged-only)
**Location:** `linux/kernel/power/wakelock.c:238-242` (claim re-read and confirmed).

```c
238  if (timeout_ns) {
239      u64 timeout_ms = timeout_ns + NSEC_PER_MSEC - 1;
241      do_div(timeout_ms, NSEC_PER_MSEC);
242      __pm_wakeup_event(wl->ws, timeout_ms);
```

Two defects compound: (a) `timeout_ns + 999999` wraps modulo 2^64 for `timeout_ns` near
`U64_MAX` (input is user-supplied via `kstrtou64` at `:226`, so `18446744073709551615` is
accepted); (b) even without wrap, `timeout_ms` (u64) is implicitly truncated to the
`unsigned int msec` parameter of `__pm_wakeup_event` (`include/linux/pm_wakeup.h:208`,
reference) for any timeout above ~49.7 days. Worst case, `U64_MAX` ns wraps to `timeout_ms = 0`,
and `pm_wakeup_ws_event` treats `msec == 0` as immediate deactivation
(`drivers/base/power/wakeup.c:797-800`, reference) — the maximal requested hold becomes no hold.
Fix sketch: clamp before conversion, e.g. saturate `timeout_ms` at `UINT_MAX` (and compute the
rounding without overflow). Proof: guest with `CONFIG_PM_WAKELOCKS`: `printf 'x 18446744073709551615\n' > /sys/power/wake_lock`
as a `CAP_BLOCK_SUSPEND` holder, then read `/sys/power/wake_lock` — the source is not active.

## P6 — `enter_state()`: `trace_suspend_resume(..., true)` left unbalanced on five early exits

**Score 2/5** (observability bug only; proof via the s2idle+pm_test path needs no S3)
**Location:** `linux/kernel/power/suspend.c:584` vs early returns at `:587-590` (return -EAGAIN),
`:592-594` (-EINVAL), `:595-596` (-EBUSY), `:604-606` (fs-sync error → `Unlock`), `:613-615`
(`suspend_prepare` error → `Unlock`); the matching `false` trace is only emitted at `:620`
(claim re-read and confirmed). Any of those exits leaves a dangling `suspend_enter` start event
with no end event. Fix sketch: emit the `false` trace on those exits (or move the `true` trace
below the validation/trylock/fsync gauntlet). Proof: QEMU guest with `CONFIG_PM_SLEEP_DEBUG`,
write `processors` to `/sys/power/pm_test`, enable the `power:suspend_resume` tracepoint, then
write `freeze` to `/sys/power/state` — hits the `-EAGAIN` exit at `:589` with an unmatched start.

## P7 — `/sys/power/image_size` + `/sys/power/reserved_size`: `sscanf("%lu")` accepts negatives and trailing garbage

**Score 2/5** (same family as P4; root-only, mostly cosmetic until the huge-value path)
**Locations:** `linux/kernel/power/hibernate.c:1350-1361` and `:1371-1383` (claims confirmed in
full-file read). `sscanf(buf, "%lu", &size) == 1` accepts `"-1"` (wraps to `ULONG_MAX`),
`"123junk"`, and leading-whitespace forms; `kstrtoul()` would reject all of these. The wrapped
`ULONG_MAX` then feeds `DIV_ROUND_UP(image_size/reserved_size, PAGE_SIZE)` arithmetic in
`kernel/power/snapshot.c:1882-1884` (reference; out of this hunt's fix scope), where the
round-up itself overflows — so a nonsense huge request silently becomes a near-zero reserve
instead of an error. Fix: `kstrtoul(buf, 10, &size)` in both stores. Proof: `echo -1 > /sys/power/image_size; cat /sys/power/image_size` prints `18446744073709551615` on 64-bit. No hibernation run needed for the parsing proof.

---

## Examined and NOT counted (checked, no bug claimed)

- **`decode_state`/`decode_suspend_state`/`disk_store` length handling** (`main.c:243-260,772-797`;
  `hibernate.c:1209-1257`): `len` is `int` derived from a sysfs `size_t n` bounded by `PAGE_SIZE`,
  and post-newline bytes are ignored by design (the `memchr('\n')` pattern). `disk_store`'s
  `strlen(hibernation_modes[i])` without a NULL check looks alarming next to `disk_show`, but the
  enum entries and the designated-initializer array are co-variant under `CONFIG_SUSPEND`, so
  indices `HIBERNATION_FIRST..MAX` have no holes in any config — no NULL deref.
- **`state_store` "disk" when hibernation unavailable** (`main.c:783-785,820-821`): correctly funnels
  to `hibernate()`, which returns `-EPERM` when `!hibernation_available()` (`hibernate.c:774-777`).
- **`autosleep_store` `strcmp(buf, "off")`** (`main.c:932-934`): safe — kernfs guarantees
  NUL-termination (`fs/kernfs/file.c:336`, reference). Embedded-NUL inputs ("off\0junk") are
  accepted as "off", but that is root-only trivia, not counted.
- **`suspend_enter` error-label omissions** (`suspend.c:427-501`): skipping `wake()` after
  `dpm_suspend_late` failure and skipping s2idle `restore_early` after `platform_suspend_prepare_late`
  failure match the documented callback contract (`include/linux/suspend.h:88-99`: `wake` runs after
  `prepare_late`/`enter`; those have not run yet on those paths) and the only in-tree
  s2idle `prepare_late` never fails. Reviewed; no counted bug (contrast P1, where the error is
  actively overwritten, not merely a callback skipped).
- **`pm_show_wakelocks`/sysfs emit_at overrun** (`wakelock.c:38-59`): `sysfs_emit_at` is bounds-
  checked and returns 0 with a WARN at `at >= PAGE_SIZE` (`fs/sysfs/file.c:784-792`, reference);
  no overrun.
- **`mem_sleep_store` vs CXL**: setting `mem_sleep_current` while `cxl_mem_active()` only fails
  later at suspend time with `-ENOSYS` (`suspend.c:258-262,513-514`) — arguably late, not incorrect.

## Bottom line

7 candidates: P1 (hibernate error clobber) and P2 (resume bdev leak) are the substantive finds;
P3 (QoS validation asymmetry) has the cheapest proof; P4–P7 are small, safe, well-scoped fixes.
All seven are **duplicate-UNVERIFIED** due to the blocked lore/PatchWork gate above — re-run that
search from a browser before drafting any patch.
