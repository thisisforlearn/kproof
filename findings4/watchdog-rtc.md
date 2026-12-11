# watchdog + RTC (iTCO_wdt / rtc-cmos) — broad hunt, QEMU devices

Date: 2026-12-11. Tree: `D:\bugs-in-linux\linux` HEAD `36727e33dc6a` (2026-12-07), read-only.
Scope read in full: `drivers/watchdog/iTCO_wdt.c`, `drivers/mfd/lpc_ich.c` (cell creation),
`drivers/watchdog/watchdog_core.c`, `drivers/watchdog/watchdog_dev.c`, `include/linux/watchdog.h`,
`drivers/rtc/rtc-cmos.c` (note: dev interface is `drivers/rtc/dev.c`, not `rtc-dev.c`),
`drivers/rtc/rtc-mc146818-lib.c`, `drivers/rtc/interface.c`, `drivers/rtc/sysfs.c`,
`drivers/rtc/class.c`. No build/run; only this file written.

**Verdict summary**

| # | Finding | Guest trigger class | Severity shape | Mergeability |
|---|---|---|---|---|
| 0 | Premise correction: no iTCO on QEMU `pc`/PIIX4; iTCO exists only on `q35`/ICH9 (§1) | — | harness must use q35 | n/a |
| 1 | iTCO foreign-bind to `gpio_ich` cell → `intel_pmc_gcr_update()` on type-confused priv: hang or Oops | root `driver_override`+bind on q35 | soft-lockup / null-ish deref in probe | 3/5 |
| 2 | `wakealarm_store()` relative-time signed overflow silently *disables* the armed alarm | sysfs write to rtc0 `wakealarm` | wrong semantics (+UBSAN splat) | 4/5 |
| 3 | `cmos_validate_alarm()`/`cmos_check_wkalrm()`/`cmos_aie_poweroff()` use uninitialized `rtc_time` when `cmos_read_time()` fails (pm_trace window) | pm_trace suspend cycle with armed alarm | KMSAN uninit-use; conditional OOB read in `rtc_month_days()` | 4/5 |
| 4 | sysfs `wakealarm` check-then-set races `/dev/rtc0` ioctls and clobbers alarms (documented in code, still functional) | two-thread hammer, sysfs vs ioctl | lost/replaced wake alarm | 2/5 |
| 5 | `cmos_do_probe()` allocate-failure path skips `cmos_rtc.dev = NULL` (poisons all future probes) + stale-state unwind gaps | fault injection on probe alloc | permanent `-EBUSY`, dangling priv fields | 4/5 |
| 6 | Watchdog core: deferred-registration failure → later unregister NULL-derefs `wd_data` and double-frees the IDA id | early built-in watchdog + reg failure + unbind | Oops + IDA corruption | 3/5 |

Mergeability: 5 = trivial/uncontroversial, 1 = likely wontfix.

## 1. Premise correction — iTCO does not exist on QEMU `pc` (PIIX4); it exists on `q35` (ICH9)

Evidence:

- Kernel: `drivers/mfd/lpc_ich.c:1165-1241` (`lpc_ich_init_wdt`) creates the `iTCO_wdt`
  MFD cell only for PCI IDs in `lpc_ich_ids[]` (`:723-962`), starting at ICH
  `0x2410` (`:798`). There is no `0x7113` (PIIX4 PM, function 3) entry and no
  `piix4_wdt` driver in the tree (only `drivers/i2c/busses/i2c-piix4.c` and
  `drivers/power/reset/piix4-poweroff.c` match `piix4`).
- QEMU upstream (fetched 2026-12-11): `hw/acpi/piix4.c` implements a 64-byte PM
  IO block (PM1 timer/control, GPE) with **no TCO subregion**; `hw/acpi/ich9.c`
  sets `enable_tco = true` by default (`ich9_pm_reset_properties`) and
  `hw/acpi/ich9_tco.c` implements the TCO IO ports (`TCO_TMR` stored as full
  `uint16_t` — so the driver's write/read-back check in
  `iTCO_wdt_set_timeout()` `iTCO_wdt.c:368-376` passes on q35, and ping via
  `TCO_RLD` reload works; note QEMU counts two expiries before
  `watchdog_perform_action()`, an emulation quirk, not a kernel bug).
- On q35 the chain is: ICH9-LPC `8086:2918` → `lpc_ich` (already registered as a
  PCI glue driver) → TCO IO resource `PMBASE+0x60..0x7f`, SMI `PMBASE+0x30..0x33`,
  GCS MEM `RCBA+0x3410` (`lpc_ich.c:1186-1221`); `iTCO_version = 2` for
  `[LPC_ICH9]` (`:490-494`). `lpc_ich_init_wdt()` bails if `acpi_has_watchdog()`
  (`:1174`) — QEMU q35 provides no WDAT, so the cell is created.
- RTC: MC146818 on ISA bus IRQ8 exists on both `pc` and `q35`
  (`rtc_cmos` platform device, `arch/x86/kernel/rtc.c`); all RTC findings below
  are triggerable on either machine.

Consequence: every iTCO reproducer below must run `-machine q35`. On `-machine pc`
`/dev/watchdog` simply never appears and any probe-path test is vacuous.

Negative results from the hunt (checked, no bug found):

- **WDIOC_SETTIMEOUT/KEEPALIVE vs ping worker**: all serialized by
  `wd_data->lock` (`watchdog_dev.c:775` ioctl, `:741` write, `:229`
  `watchdog_ping_work`). iTCO sets `max_hw_heartbeat_ms = 0`, so per
  `watchdog_need_worker()` (`:100-101`) the kernel ping worker never runs for it
  (except the boot-enabled not-yet-opened case). `WDIOC_SETTIMEOUT` with `0` or
  huge values is rejected in core (`watchdog_timeout_invalid`,
  `include/linux/watchdog.h:190-192`; `watchdog_dev.c:391`) and again pre-write
  in the driver (`iTCO_wdt.c:361-365`), so no software/hardware timeout
  divergence on QEMU.
- **iTCO probe memory unwind**: all allocations are devm (`:465`, `:479`,
  `:499`, `:520`, `:585`), so memory does not leak on failure. The only residue
  is hardware side effects before the TCO region claim (`update_no_reboot_bit(false)`
  at `:505`, SMI_EN toggle at `:515`) — see F1 for the case where that order
  matters. Globals `heartbeat` (mutated at `:580`) and shared static `ident`
  (`:551`) are minor warts, not finalists.
- **RTC UIE emulation**: `rtc-cmos` provides no `.update_irq_enable`, so the core
  emulates UIE with the alarm timerqueue (`interface.c:620-673`). The UIP-retry
  path in `cmos_set_alarm_callback` looked like it could lose a hardware AF, but
  `__rtc_set_alarm()` returns `-ETIME` for the boundary case (`interface.c:500-507`)
  and `rtc_timer_enqueue()` schedules `irqwork` (`:899-901`), so the software
  timer still fires. No lost-interrupt bug found there.
- **`rtc_dev_ioctl` unlock-before-call** (`drivers/rtc/dev.c:267-394`): each
  dropped `ops_lock` is re-taken inside the core helper it calls; the
  `RTC_ALM_SET` read-time→set-alarm TOCTOU degrades to `-ETIME`/`-EINVAL`, not
  memory unsafety.

## 2. Duplicate check — no duplicate patch found in reachable sources

Attempts on 2026-12-11 (lore via the real browser after the Anubis
proof-of-work cleared; `websearch` tool returned HTTP 402):

| Query | Source | Result |
|---|---|---|
| `"no_reboot_use_pmc"` (5 hits), `"to_pci_dev" iTCO_wdt`, `iTCO_wdt driver_override` | lore `all/` | Only old feature series (intel PMC MFD conversion, stable releases). No probe-validation / parent-type patch. |
| `cmos_validate_alarm`, `"pm_trace_rtc_valid" cmos`, `"cmos_do_probe" cleanup`, `rtc-cmos probe cleanup cmos_rtc.dev` | lore `all/` | "Do not require IRQ if ACPI alarm is used" series and UIP-timeout backports only. Nothing on ignored `read_time` errors or probe unwind state. |
| `wakealarm_store`, `wakealarm overflow`, `"wakealarm" "EBUSY" race` | lore `all/` | 2013-era sysfs patches only (DEVICE_ATTR_RW switch etc.). No overflow or locking fix. |
| `"watchdog_cdev_unregister" NULL`, `watchdog_deferred_registration unregister` | lore `all/` | Old core rework series ("Cancel timer if cdev_device_add() fails", "Add missing locks"); no deferred-failure/unregister-state fix found in top hits. |
| `wakealarm_store` | syzbot upstream search | 404 (no route/report found, same as other hunts). |
| in-tree | HEAD `36727e33` code | All six code patterns below are present verbatim at HEAD — no in-tree fix. |

Caveat: lore search is relevance-ranked and the stable-release noise is heavy;
re-run the exact-phrase queries from a normal browser before posting any of
these. On the evidence reachable today, F1–F3 in particular have no duplicate.

## F1. iTCO_wdt foreign-bind to the `gpio_ich` cell: type-confused PMC priv → hang/Oops in probe

**Evidence** (all line refs verified in tree):

1. `iTCO_wdt_probe()` accepts any platform device with non-NULL platdata and an
   IO resource 0 — it never validates the device actually is an iTCO cell:
   `drivers/watchdog/iTCO_wdt.c:457-471` (`pdata` null-check only), then
   `p->pci_dev = to_pci_dev(dev->parent)` at `:474` unconditionally casts the
   parent to `struct pci_dev`.
2. `iTCO_wdt_no_reboot_bit_setup()` (`:256-278`): if
   `pdata->no_reboot_use_pmc` is set, it takes
   `pmc = dev_get_drvdata(pdev->dev.parent)` and selects
   `update_no_reboot_bit_pmc` with **no type check on that drvdata**.
3. The GPIO cell's platdata is `struct lpc_ich_info`
   (`drivers/mfd/lpc_ich.c:1055-1062`, `:1154-1156`), whose layout collides
   exactly with `struct itco_wdt_platform_data`
   (`include/linux/platform_data/itco_wdt.h:21-25` vs
   `include/linux/mfd/lpc_ich.h`): both are `char name[32]` followed by an
   `unsigned` version/`iTCO_version` at offset 32. The next field diverges fatally:
   itco's `bool no_reboot_use_pmc` (offset 36) reads the GPIO cell's
   `enum lpc_gpio_versions gpio_version` — for ICH9 that is
   `ICH_V9_GPIO = 4` (`lpc_ich.c:490-494`, enum in `lpc_ich.h`), i.e. **true**.
4. So on q35, binding iTCO_wdt to `gpio_ich` walks: `version=2` accepted →
   SMI res = GPIO cell resource 1 (GPE0 IO, requested at `iTCO_wdt.c:479`) →
   pmc branch taken, GCS ioremap skipped (`:497` requires `!no_reboot_use_pmc`,
   false here) → first hardware touch is
   `update_no_reboot_bit(pmc, false)` at `:505` →
   `update_no_reboot_bit_pmc()` (`:247-254`) →
   `intel_pmc_gcr_update(pmc, PMC_GCR_PMC_CFG_REG, ...)`
   (`drivers/mfd/intel_pmc_bxt.c:107-126`): `spin_lock(&pmc->gcr_lock)` then
   `readl(pmc->gcr_mem_base + 8)`.
5. But `pmc` here is the LPC PCI device's drvdata `struct lpc_ich_priv`
   (`lpc_ich.c:1387-1408`): `{enum chipset; int abase; int actrl_pbase;
   int gbase; int gctrl; int abase_save; int actrl_pbase_save; int gctrl_save;}`.
   Reinterpreted as `struct intel_pmc_dev` (`intel_pmc_bxt.h:22-28`):
   `gcr_mem_base` (offset 16) = `{gctrl=0x4c, abase_save}` and `gcr_lock`
   (offset 24) = `actrl_pbase_save` — the saved config byte(s) written by
   `lpc_ich_enable_acpi_space()` (`lpc_ich.c:1006-1008`), initialized to `-1`
   (`:1394`). A non-zero saved byte makes the fake spinlock word non-zero
   forever (hang); a zero word lets `spin_lock` pass and `readl()` then
   dereferences `(saved_byte<<32)|0x4c`, an unmapped/non-canonical address
   (Oops). Either branch is a deterministic probe-time fault **before** the
   TCO region is even claimed (`:520`), and there is no call to
   `dev_is_pci(dev->parent)`, no version-range check, and no cell-name check
   anywhere on this path. This is the "register/config access before
   validation" exception — not the generic BAR pattern.

**Guest trigger** (q35, root in guest; `CONFIG_GPIO_ICH` need not be enabled —
the cell exists regardless, bound or not):

```sh
# /sys/bus/platform/devices/gpio_ich.0.auto (name may vary: gpio_ich*)
D=$(basename /sys/bus/platform/devices/gpio_ich*)
echo $D > /sys/bus/platform/devices/$D/driver/unbind   # if bound; ignore error
echo iTCO_wdt > /sys/bus/platform/devices/$D/driver_override
echo $D > /sys/bus/platform/drivers/iTCO_wdt/bind
# expected: bind never returns (soft lockup in intel_pmc_gcr_update
# _raw_spin_lock) or kernel Oops at readl in intel_pmc_gcr_update
```

**Signature**: `INFO: task bind:... blocked for more than N seconds` /
soft-lockup stack in `intel_pmc_gcr_update` (`intel_pmc_bxt.c:114`), or
`BUG: kernel NULL pointer dereference` / `#PF` at `readl` (`:115`) with
`pmc` pointing at an `lpc_ich_priv`. The legit iTCO cell on the same machine
probes fine, proving this is the foreign-bind path only.

**Fix sketch**: validate provenance before any hardware touch in
`iTCO_wdt_probe()`: require `dev_is_pci(dev->parent)`, reject
`pdata->version` outside `1..6` (and non-`iTCO_wdt*` device name), and only
honor `no_reboot_use_pmc` when the parent's drvdata really is an
`intel_pmc_dev` (e.g. parent driver is `intel_pmc_bxt`). A NULL check inside
`intel_pmc_gcr_update()` is necessary hygiene but insufficient here (the
pointer is non-NULL, just wrong-typed) — the name/parent check is load-bearing.

**Benefit**: kills a deterministic hang/Oops reachable by a single
`driver_override` write; also hardens the `to_pci_dev(dev->parent)` cast for
every other misbind. **Mergeability: 3/5** — root-only trigger lowers
severity, but misbind-robustness fixes of exactly this shape are routinely
accepted for platform drivers.

## F2. `wakealarm_store()` relative overflow silently disables the armed alarm

**Evidence**: `drivers/rtc/sysfs.c:177-206`. `kstrtos64()` accepts up to
`INT64_MAX`; the `+` (adjust) path then does `alarm += now` (`:180-181`) with
no overflow check. For input `+9223372036854775807`, `now` (~1.7e9) makes the
`s64` addition overflow (UBSan: signed overflow) and wrap negative; the
`alarm > now` test at `:182` then fails, execution falls into the
"disable" branch (`:199-206`), and `rtc_set_alarm()` with `enabled=0`
cancels whatever alarm was armed — returning success (`n`) to userspace.
The `+=` (push) path has the same unchecked addition at `:192-193`
(`alarm += push`, where `push` is the existing alarm's expires). Absolute
huge values do *not* take this path (`alarm > now` is true, downstream
`rtc_valid_tm`/cmos 1-day validation rejects) — the bug is specific to the
pre-check arithmetic on the relative forms.

**Guest trigger** (both machines, root):

```sh
echo "+3600" > /sys/class/rtc/rtc0/wakealarm   # arm alarm; cat shows it
echo "+9223372036854775807" > /sys/class/rtc/rtc0/wakealarm
echo $?        # 0 — success, but:
cat /sys/class/rtc/rtc0/wakealarm   # empty: alarm silently cancelled
# with CONFIG_UBSAN: "runtime error: signed integer overflow" at sysfs.c:181
```

**Signature**: functional — armed wakealarm disappears with no error;
UBSAN splat at `drivers/rtc/sysfs.c:181` on sanitizer builds. No crash.

**Fix sketch**: use `check_add_overflow()` on both additions
(`alarm += now`, `alarm += push`) and return `-ERANGE`/`-EINVAL` on overflow,
before the `alarm > now` branch decision.

**Benefit**: a typo'd/huge relative wakealarm currently disarms a pending
wakeup (e.g. scheduled suspend-resume) instead of failing loudly. **Mergeability: 4/5**
— small, self-contained, obvious.

## F3. Ignored `cmos_read_time()` errors → uninitialized `rtc_time` use (pm_trace window)

**Evidence**:

- `cmos_read_time()` (`rtc-cmos.c:245-263`) returns `-EIO` **without touching
  `*t`** when `!pm_trace_rtc_valid()` (`:253-254`). `pm_trace_rtc_abused`
  is set by `set_magic_time()` during a traced suspend
  (`drivers/base/power/trace.c:114`) and cleared only in the
  `PM_POST_SUSPEND`/`PM_POST_HIBERNATION` notifier (`trace.c:257-262`) —
  i.e. it is still set while device resume callbacks run.
- Three callers ignore the return and use the buffer as valid time:
  `cmos_validate_alarm()` (`rtc-cmos.c:433`, `struct rtc_time now;`
  uninitialized), `cmos_check_wkalrm()` (`:1331`), and
  `cmos_aie_poweroff()` (`:1237`).
- Contrast the UIP-timeout path, which is safe: `mc146818_get_time()`
  memsets the result on timeout (`rtc-mc146818-lib.c:160-163`). The pm_trace
  `-EIO` path is the reachable uninitialized-use case on a *working* QEMU RTC.
- Downstream damage: `rtc_tm_to_time64(&now)` on garbage (`:439`, `:1332`),
  and on FADT systems with `day_alrm` set, `rtc_month_days(tm_mon, ...)`
  (`:459`, `:478`) indexes `rtc_days_in_month[month]` with **no bounds check**
  (`drivers/rtc/lib.c:30-32`) — a garbage `tm_mon` is a `.rodata` OOB read.

**Guest trigger** (pc or q35, `CONFIG_PM_SLEEP`; S3 must work — it does on
SeaBIOS/OVMF q35/pc):

```sh
echo "+5" > /sys/class/rtc/rtc0/wakealarm     # arm AIE so suspend_ctrl has RTC_AIE
echo 1 > /sys/power/pm_trace
echo mem > /sys/power/state                   # wakes in ~5s via RTC alarm
# during resume, before PM_POST_SUSPEND clears pm_trace_rtc_abused:
# cmos_resume() -> cmos_check_wkalrm() -> cmos_read_time() == -EIO,
# t_now computed from uninitialized stack rtc_time
```

**Signature**: KMSAN `use-of-uninitialized-value` in `rtc_tm_to_time64` /
`cmos_check_wkalrm` (and `cmos_validate_alarm` if the BIOS-changed-alarm
restore at `:1349` fires); on day-alarm FADTs, KASAN global-buffer-overflow
read in `rtc_month_days`. Without sanitizers: spurious `cmos_interrupt()`
from the `t_now >= alarm_expires` test at `:1338`.

**Fix sketch**: check every `cmos_read_time()` return in the three callers
(bail out / propagate), and zero-initialize the `rtc_time` locals as belt
and braces.

**Benefit**: removes genuine uninit-memory use (and a potential OOB read)
on a debug feature (`pm_trace`) that is explicitly for diagnosing suspend
problems — precisely when developers will have it enabled. **Mergeability: 4/5**.

## F4. sysfs `wakealarm` check-then-set races `/dev/rtc0` alarm ioctls

**Evidence**: `wakealarm_store()` reads the current alarm, decides
`-EBUSY`/push, then calls `rtc_set_alarm()` as a separate locked operation
(`drivers/rtc/sysfs.c:182-210`); the code itself admits the hole
(`:183-185`: "we can't entirely prevent that here, without even the minimal
locking from the /dev/rtcN api"). The race is real in the current core:
`rtc_read_alarm()` (`interface.c:431`) and `rtc_set_alarm()` (`:531`) each
take/release `ops_lock` separately, and `RTC_ALM_SET` programs the hardware
alarm with `enabled=0` (`dev.c:283`), presenting a "disabled" window that
sysfs interprets as free to overwrite. A naive "hold `ops_lock` in sysfs"
fix deadlocks (`rtc_lock` here is the non-reentrant `ops_lock` mutex taken
by both helpers) — a proper fix needs a core helper that does
read-check-set under one acquisition.

**Guest trigger** (root, two threads):

```c
/* T1: loop ioctl(fd, RTC_WKALM_SET, {enabled=1, time=now+3600}) */
/* T2: loop write(wakealarm_fd, absolute now+7200)  -> expect -EBUSY
       while T1's alarm is armed; observe success + alarm replaced */
```

**Signature**: functional only — `wakealarm` show / `RTC_WKALM_RD` returns
the other writer's time despite the writer that "won" the race reporting
success; a scheduled system wakeup fires at the wrong time or not at all.

**Fix sketch**: add an internal `rtc_set_alarm_if_disabled()` (or unlocked
variants) in the RTC core and use it from sysfs, holding `ops_lock` across
check+enqueue.

**Benefit**: makes the documented `-EBUSY` semantics true. **Mergeability: 2/5**
— known/documented limitation, fix touches core API surface; may be
wontfix'd as "don't mix the two ABIs", but the busy-check as written is a
false promise.

## F5. `cmos_do_probe()` unwind: allocate-failure path leaves `cmos_rtc.dev` set forever

**Evidence** — exact label audit of `cmos_do_probe()` (`rtc-cmos.c:953-1180`):

| Failure point | Jump | State left behind |
|---|---|---|
| `devm_rtc_allocate_device()` fails (`:1054-1058`) | `cleanup0` | **`cmos_rtc.dev` stays non-NULL** (`:1051` set it), `cmos_rtc.rtc` = ERR_PTR, `cmos_rtc.iomem`/`irq` stale. Every future probe hits `if (cmos_rtc.dev) return -EBUSY` (`:972`) for the life of the kernel. |
| `mc146818_does_rtc_work()` / 24h-only / HPET-register / `request_irq` failures (`:1069-1129`) | `cleanup1` | `dev=NULL` ok, but `cmos_rtc.rtc`/`iomem`/`irq` still point at devm-freed/stale data (only cleared in `cmos_do_remove()`, which never runs for a failed probe). Dormant until next probe overwrites them; `device_init_wakeup(true)` from `acpi_cmos_wake_setup()` (`:897`) is never undone on any failure path (nor in `cmos_do_remove()`). |
| `devm_rtc_register_device()` fails (`:1136-1138`) | `cleanup2` | `free_irq` + `cleanup1` — correct. |
| `request_irq` failure after HPET registration | `cleanup1` | `hpet_registered` correctly masks/unregisters HPET (`:1169-1172`) — correct. |

**Guest trigger**: fault injection only (deterministic with
`CONFIG_FAULT_INJECTION`/`fail_nth` targeted at the `devm_rtc_allocate_device`
allocations during `insmod rtc-cmos.ko`): probe fails once, then every
re-probe/reload returns `-EBUSY` at `:972` even though no RTC device exists,
until reboot.

**Signature**: `rtc_cmos` permanently absent after one injected probe
failure; second load logs the `-EBUSY` path with no device present.

**Fix sketch**: move the state clearing (`dev=NULL`, `rtc=NULL`,
`iomem=NULL`, `irq=-1`, and `device_init_wakeup(dev,false)` if ACPI setup
ran) into the common `cleanup0` tail so *all* paths unwind identically;
keep the success-path assignments unchanged.

**Benefit**: probe retry after transient allocation failure works as
expected; no dangling static state. **Mergeability: 4/5** (one-line-class
move; maintainers may ask why failures are reachable — fault injection is
the standard answer).

## F6. Watchdog core: deferred-registration failure poisons later unregister

**Evidence**:

- `watchdog_register_device()` returns **0 without registering** when called
  before `watchdog_deferred_registration()` sets `wtd_deferred_reg_done`
  (`drivers/watchdog/watchdog_core.c:385-396`); `devm_watchdog_register_device`
  therefore installs the devm unregister action (`:452-472`).
- The deferred flush ignores failure: `__watchdog_register_device(wdd)`
  return discarded (`:479-486`).
- On failure inside `___watchdog_register_device()`, the IDA id is freed
  (`:296-297`, `:309-311`) and/or `watchdog_dev_unregister()` is called
  (`:330-332`), which sets `wdd->wd_data = NULL`
  (`watchdog_dev.c:1157-1158`, `:1200-1201`).
- Later, driver unbind runs the devm action →
  `watchdog_unregister_device()` → `__watchdog_unregister_device()`
  (`watchdog_core.c:400-416`) → `watchdog_dev_unregister()` →
  `watchdog_cdev_unregister()` dereferences `wdd->wd_data` **unchecked**
  (`watchdog_dev.c:1176-1179`: `cdev_device_del(&wd_data->cdev, ...)` with
  `wd_data == NULL`), and then `ida_free(&watchdog_ida, wdd->id)`
  (`watchdog_core.c:415`) frees an id that was already freed (and may since
  have been reallocated to another watchdog).

**Reachability note (honest scoping)**: iTCO itself does *not* hit the
deferred branch — `module_platform_driver` is `device_initcall` and a
loadable module probes long after the `subsys_initcall_sync` watchdog init
(`watchdog_core.c:509`) set `done=true`. This is reachable by early built-in
watchdog drivers (the deferred mechanism's raison d'être, `:51-62`) whose
registration then fails, plus fault injection. It is included because the
hunt explicitly scoped `__watchdog_register_device` error paths, and the
failure mode (register returns success, unregister oopses) is severe.

**Guest trigger**: built-in early watchdog on q35 whose
`watchdog_dev_register()` fails at flush time (e.g. `cdev_device_add`
failure via fault injection, or legacy-misc `EBUSY` retry also failing),
then root unbinds the platform device:
`echo <dev> > /sys/bus/platform/drivers/<drv>/unbind`.

**Signature**: `BUG: kernel NULL pointer dereference` in
`watchdog_cdev_unregister` (`watchdog_dev.c:1179`), preceded/followed by
IDA `WARNING` on the double `ida_free`.

**Fix sketch**: make unregister state-aware — track "actually registered"
(e.g. only call `watchdog_dev_unregister`/`ida_free` when `wd_data` /
registration succeeded), or guard `if (!wd_data) return;` in
`watchdog_cdev_unregister()` and skip the `ida_free` when the flush already
released the id. Propagating the flush error is not possible retroactively
(probe already returned 0), so the guard is the core fix.

**Benefit**: unbind after a failed early registration is a clean no-op
instead of an Oops + IDA corruption that can free another device's id.
**Mergeability: 3/5**.

## Bottom line

On QEMU the RTC half is fully live on both machines; the iTCO half is live
only on q35 (F0). The two most postable items are **F2** (deterministic
functional overflow in `wakealarm`, trivial fix) and **F1** (deterministic
foreign-bind hang/Oops with an unusually clean struct-layout collision —
worth the maintainer conversation despite the root-only trigger). F3 is a
genuine uninit-use with a clean KMSAN signature under `pm_trace`; F4–F6 are
real but need either core-API work (F4), fault injection (F5), or an
early-init watchdog (F6) to trigger.
