# hwmon core hunt — 2026-12-15

- Scope (exclusive): `drivers/hwmon/hwmon.c` ONLY (hwmon framework).
  Adjacent files (`include/linux/hwmon.h`, thermal/device cores, a few
  drivers, `Documentation/hwmon/hwmon-kernel-api.rst`) were read-only
  evidence for reachability/API contract. Kernel tree READ-ONLY at
  `D:\bugs-in-linux\linux` (shallow HEAD `36727e33d`, single squashed
  commit — no local git history for prior-fix checks). Nothing was
  modified, built, run, or committed. Every line citation below was
  re-read in-tree to confirm.
- Duplicate gate (HARD GATE): `websearch` failed HTTP 402 on all
  queries (x3, incl. syzbot query). `webfetch` of lore.kernel.org
  (all/ and hwmon/ searches, incl. `hwmon_notify_event template NULL`
  and `hwmon_thermal_notify`) and patchwork.kernel.org (project list
  + API projects endpoint) returned the Anubis bot wall
  ("Making sure you're not a bot!"). syzbot dashboard search URL
  returned 404 and the search gateway was blocked, so syzbot was
  unreachable. **All finalists are UNVERIFIED for duplicate status** —
  none confirmed submitted, none dropped as a dupe. Re-run
  lore/PatchWork/syzbot searches before submitting any of these.

## Finalists

| # | Bug | Score /5 | Proof feasibility |
|---|-----|----------|-------------------|
| 1 | `hwmon_notify_event()` dereferences a NULL sysfs template for `hwmon_chip_register_tz` (hole in chip template table passes the bounds check) | **3/5** | 5/5 deterministic with a synthetic test module calling the exported API on a valid hwmon device; `vsnprintf` derefs the NULL format at `lib/vsprintf.c:2887` |
| 2 | `tzdata` list is manipulated/iterated with no lock: `hwmon_thermal_notify()` (IRQ/work context) races devres `list_del` + thermal-zone unregister/free on device removal (UAF of `tzd` / list corruption) | **3/5** | 2/5 needs a REGISTER_TZ driver whose IRQ/work is not quiesced before hwmon unregister (IRQ requested before hwmon registration, or cancel-work action registered before hwmon) + DT thermal zone; KASAN/KCSAN + unbind-under-alert loop. In-tree lm75/lm90/adt7x10 are safe only by devres LIFO ordering convention |
| 3 | `INIT_LIST_HEAD(&hwdev->tzdata)` runs **after** `device_register()` — sysfs is live with a zeroed (NULL-linked) list head | **2/5** | 3/5 synthetic driver whose `read` callback calls `hwmon_notify_event()` + userspace read loop during probe/unbind; no in-tree caller identified in the window |
| 4 | `hwmon_thermal_set_trips()` programs the `±INT_MAX` "no trip" sentinels into hardware `temp_min`/`temp_max` registers, silently clobbering sysfs-configured limits on single-sided thermal zones | **2/5** | 3/5 synthetic/DT setup logging write values (zone with only high-side trips); tested in-tree drivers clamp, so impact is clobber/extreme-limit rather than overflow |
| 5 | Synchronous thermal update inside `hwmon_notify_event()` re-acquires `hwdev->lock` in `hwmon_thermal_get_temp()` — self-deadlock if the caller holds the hwmon lock (the documented IRQ-handler pattern) on a REGISTER_TZ device | **2/5** | 4/5 deterministic hang with a synthetic REGISTER_TZ driver that calls notify under `hwmon_lock`; no in-tree victim found (all in-tree callers notify unlocked or via work) |

---

## 1. NULL template deref in `hwmon_notify_event()` — 3/5

**File:** `drivers/hwmon/hwmon.c:789-815` (evidence: `include/linux/hwmon.h:36-52,578-592` in hwmon.c)

### Mechanism (confirmed in-tree)

- `hwmon_notify_event()` validates `type`/`attr` against table sizes
  (`hwmon.c:802-805`) and then uses the template unchecked:
  ```c
  templates = __templates[type];              // :807
  template = templates[attr];                 // :808
  scnprintf(sattr, MAX_SYSFS_ATTR_NAME_LENGTH, template, base + channel); // :812
  ```
- The chip table `hwmon_chip_attrs[]` (`hwmon.c:578-592`) has no entry
  for `hwmon_chip_register_tz` (enum value 4, `hwmon.h:41`; the table
  also omits `hwmon_chip_pec`=14, but the array size is set by the
  highest designated initializer `hwmon_chip_beep_enable`=13, so
  `__templates_size[hwmon_chip]` = 14 at `hwmon.c:775-787`).
  `attr=4` therefore passes `attr >= __templates_size[type]` and
  yields `template == NULL`.
- `scnprintf()` → `vscnprintf()` → `vsnprintf()` dereferences the
  format pointer unconditionally at `lib/vsprintf.c:2887`
  (`while (*fmt.str)`) → NULL-deref crash.
- The sibling generator already treats holes correctly:
  `hwmon_genattrs()` skips them (`hwmon.c:874`,
  `if (attr >= template_size || !templates[attr]) continue;`).
  `hwmon_notify_event()` is the only other consumer of the tables and
  lacks the check. All other template tables (temp/in/curr/power/
  energy/humidity/fan/pwm/intrusion) are fully populated in-tree, so
  the chip `register_tz` hole is the only reachable NULL today.

### Reachability

Any in-tree/out-of-tree hwmon driver calling the exported
`hwmon_notify_event(dev, hwmon_chip, hwmon_chip_register_tz, ch)`
(kernel API misuse, not userspace-triggerable). The function's own
validation style (bounds checks + `-EINVAL` at `:802-805`) shows
invalid input is meant to be rejected, not crash.

### Proof feasibility — 5/5

Synthetic module: register any hwmon device, call the API above;
deterministic crash in `vsnprintf` before/after fix is a clean
`-EINVAL`. No hardware needed.

### Suggested fix (not applied)

Add `if (!template) return -EINVAL;` after `hwmon.c:808`, mirroring
`:874`. One line; also guards against future enum holes.

---

## 2. Unsynchronised `tzdata` list vs thermal unregister (UAF) — 3/5

**File:** `drivers/hwmon/hwmon.c:228-266,302-316`
(evidence: `drivers/thermal/thermal_core.c:1632-1658`,
`drivers/base/core.c:3966,3982`)

### Mechanism (confirmed in-tree)

- `hwmon_thermal_notify()` iterates `hwdev->tzdata` and calls
  `thermal_zone_device_update(tzdata->tzd, ...)` with **no lock**
  (`hwmon.c:310-314`). It is reached synchronously from the exported
  `hwmon_notify_event()` (`hwmon.c:817-818`), typically from IRQ
  handlers/work (e.g. `lm75.c:364`, `lm90.c:1127-1152` via report work,
  `adt7x10.c:88-92`).
- Removal is the devres action `hwmon_thermal_remove_sensor()` =
  bare `list_del(data)` (`hwmon.c:228-231`), also with no lock. It
  runs (devres LIFO on the hwmon child) immediately before the
  preceding `devm_thermal_of_zone_register` release and the
  `devm_kzalloc_obj` tdata free (`hwmon.c:240,247);` registered in
  that order at `:240`/`:247-248`, action added at `:258`, node added
  at `:263`).
- `thermal_zone_device_unregister()` frees the zone itself
  (`thermal_core.c:1652-1657`: completion wait, `ida_free`, `kfree(tz)`),
  and `device_del()` runs all of the hwmon child's devres actions
  (`drivers/base/core.c:3982`) after removing sysfs attrs (`:3966`) —
  i.e. sysfs quiescing does **not** quiesce IRQ/work callers of
  `hwmon_notify_event()`. A notify racing removal can therefore:
  traverse a node being `list_del`'d (corruption), read
  `tzdata->tzd` after the thermal core freed it, or enter
  `thermal_zone_device_update()` on a freed zone (whose first action
  is taking the zone lock, `thermal_core.c:638-644`).
- The core provides no synchronisation and no documented requirement
  to quiesce interrupt sources before `hwmon_device_unregister()`
  (`hwmon.c:1142-1157` docs are silent; kernel-api docs at
  `hwmon-kernel-api.rst:88-106` describe notify/locking without
  mentioning this ordering). Current in-tree users are safe only by
  devres LIFO convention: IRQ/work-cancellation is registered
  **after** hwmon registration in `lm75.c:786-799`,
  `lm90.c:2911,2919,2925` (stop-work action after hwmon, IRQ last),
  and `adt7x10.c:358-368`. A driver that requests its IRQ (or adds a
  cancel-work devm action) **before** registering hwmon — an equally
  natural probe order — hits the race on unbind.

### Proof feasibility — 2/5

Needs a REGISTER_TZ driver + DT thermal zone + alert source fired
continuously while unbinding; KASAN (tz UAF) / KCSAN (list race) +
repeated bind/unbind loop. Flaky but principled; a synthetic driver
with pre-registered IRQ makes it reproducible.

### Suggested fix (not applied)

Add a dedicated `tzdata` mutex to `struct hwmon_device` (not
`hwdev->lock` — see #5): hold it across the `thermal_zone_device_update()`
call in notify, and in `hwmon_thermal_remove_sensor()` before
`list_del()`. Serialising notify against the remove action (which
precedes thermal unregister in devres LIFO) closes the
list/`tzd`/tdata lifetime window. Initialise it before
`device_register()` (see #3).

---

## 3. `tzdata` list head initialised after sysfs exposure — 2/5

**File:** `drivers/hwmon/hwmon.c:939,1004,1010`

### Mechanism (confirmed in-tree)

`hwdev` is zero-allocated (`kzalloc_obj`, `:939`), so `tzdata` starts
as `{NULL, NULL}` — not a valid empty list. `device_register(hdev)`
at `:1004` creates the sysfs groups during `device_add()`
(`drivers/base/core.c` device_add creates class/dev groups;
`device_add_groups` calls at `core.c:2977-2988`), i.e. the device is
visible and its read/write callbacks are invokable by userspace,
**before** `INIT_LIST_HEAD(&hwdev->tzdata)` at `:1010`. Any
`hwmon_thermal_notify()` in that window (`hwmon.c:310`) dereferences
`container_of(NULL)` (node is member 0 of `hwmon_thermal_data`,
`:68-73`) → NULL deref on `tzdata->index`. Thermal registration
itself happens after (`:1012-1017`), so the window is between
sysfs creation and line 1010.

### Reachability / caveat

Requires a notify call during the probe window — e.g. a driver whose
`read` callback (invoked via the just-created sysfs files, with the
hwmon `dev` passed in) calls `hwmon_notify_event()`. No in-tree
driver was found doing this; IRQ-driven callers register IRQs after
hwmon. Latent ordering bug; fix is trivial and risk-free.

### Suggested fix (not applied)

Move `INIT_LIST_HEAD(&hwdev->tzdata)` to alongside the other
pre-registration initialisation (before `:1004`), e.g. next to
`mutex_init_with_key` at `:947`.

---

## 4. `±INT_MAX` trip sentinels written to hardware limits — 2/5

**File:** `drivers/hwmon/hwmon.c:186-221`
(evidence: `drivers/thermal/thermal_core.c:555,590`,
`drivers/thermal/thermal_trip.c:54-80`)

### Mechanism (confirmed in-tree)

`__thermal_zone_device_update()` initialises `low = -INT_MAX`,
`high = INT_MAX` (`thermal_core.c:555`) and passes them to
`thermal_zone_set_trips()` (`:590`), which calls the zone's
`set_trips` op whenever the window changes (`thermal_trip.c:63-77`;
prev values are also initialised to the sentinels at
`thermal_core.c:1311-1312`, so the first update always fires).
`hwmon_thermal_set_trips()` forwards both values verbatim to the
driver write callbacks for `hwmon_temp_min`/`hwmon_temp_max` when
the config bits are set (`hwmon.c:206-218`), with no sentinel check.
On a zone with trips on only one side (common: passive-only zones),
the missing side is programmed to `±INT_MAX` millidegrees on every
window change — silently overwriting any `temp_min`/`temp_max`
value the administrator set via sysfs (the same callbacks back the
sysfs stores, `hwmon.c:492-499`).

### Impact caveat

Tested in-tree REGISTER_TZ drivers clamp (`adt7470.c:607`,
`tmp108.c:227`, `jc42.c:193-195`), so the effect there is
"clobbered to clamp extreme" (e.g. jc42 writes lower limit 0 °C /
−40 °C extended on a no-low-trip zone) rather than register overflow.
Non-clamping drivers would receive out-of-range values. Either way,
writing a "no bound" sentinel into a hardware threshold register —
and clobbering a sysfs-visible setting as a side effect of a thermal
poll — is not the documented `set_trips` contract
(`Documentation/driver-api/thermal/sysfs-api.rst:66-69`).

### Proof feasibility — 3/5

DT zone with only high-side trips + a REGISTER_TZ sensor with
`HWMON_T_MIN` (e.g. jc42/tmp108-class, or synthetic): log writes, or
set `temp1_min` via sysfs, trigger a zone update crossing a window
change, observe `temp1_min` changed without a sysfs store.

### Suggested fix (not applied)

In `hwmon_thermal_set_trips()`, skip the min write when
`low == -INT_MAX` and the max write when `high == INT_MAX`.

---

## 5. Self-deadlock: notify → thermal get_temp under `hwdev->lock` — 2/5

**Files:** `drivers/hwmon/hwmon.c:444,470,496` (lock taken around
driver callbacks), `:817-818` (notify → thermal), `:167-184`
(`get_temp` re-takes the same mutex at `:174`)

### Mechanism (confirmed in-tree)

Core sysfs show/store paths hold `hwdev->lock` across driver
`read`/`read_string`/`write` callbacks. `hwmon_thermal_get_temp()`
also takes `hwdev->lock` (`guard(mutex)(&hwdev->lock)`, `:174`) and
is invoked synchronously by `thermal_zone_device_update()` from
`hwmon_thermal_notify()` (`:312-313`), itself called from the
exported `hwmon_notify_event()` (`:818`). A driver that calls
`hwmon_notify_event(hwmon_temp, ...)` while holding the hwmon lock —
either directly via `hwmon_lock()` (the documented pattern for IRQ
handlers, `hwmon-kernel-api.rst:88-94`) or from within its own
read/write callback — self-deadlocks the non-recursive mutex the
first time a REGISTER_TZ temp sensor is attached to a DT zone.
The kernel-api docs (`:96-106`) describe notify without warning
about holding the lock; the deadlock also triggers with CONFIG_THERMAL_OF
zones attached even though plain sysfs notify would be lock-free.

### Caveat

No in-tree caller was found holding the lock across notify (lm90
schedules report work instead, `lm90.c:1198-1199,1091-1106`; lm75/
adt7x10/mc34vr500 notify unlocked). This is a latent API trap for
future/out-of-tree drivers following the documented locking guidance.

### Proof feasibility — 4/5

Synthetic REGISTER_TZ driver calling notify under
`guard(hwmon_lock)`: deterministic hang + lockdep "possible deadlock"
splat on first temp notify with an attached zone.

### Suggested fix (not applied)

Options for maintainer discussion: (a) defer the thermal update in
`hwmon_thermal_notify()` (per-zone scheduled work, cancelled with the
existing remove action — composes with #2's lock), or (b) document
"must not call with hwmon_lock held" and `lockdep_assert_not_held`.
(a) is the behavioural fix; (b) is the minimal doc patch.

---

## Investigated and dropped

- **energy64 on 32-bit (`hwmon.c:446-447`):** `(long *)&val64` looks
  truncating, but all in-tree energy64 drivers cast to `s64 *` and
  write all 8 bytes (`ina238.c:739`, `ltc2947-core.c:581`,
  `ltc4282.c:609`, `ltc4283.c:555`). Correct for the established
  contract; at most a doc ambiguity in `hwmon.h:436-437`. Dropped.
- **Chip name lifetime (`hwdev->name = name`, `hwmon.c:995`, read
  unlocked at `:78`):** borrowed pointer, but the API contract puts
  lifetime on the caller (`hwmon-kernel-api.rst:76-86`); label is
  core-duplicated (`hwmon.c:988`) by contrast. Documented behaviour,
  no in-tree violation found. Dropped (hardening-only).
- **Sysfs store truncation:** `hwmon_attr_store()` parses with
  `kstrtol` into `long` and the ops `.write` takes `long`
  (`hwmon.c:492,498-499`; `hwmon.h:440-441`) — no core narrowing
  (unlike power_supply). Range validation is driver territory; core
  has no range metadata. Dropped.
- **`device_register()` error path double-put (`hwmon.c:1005-1007`):**
  `device_add()` always balances with `put_device` at
  `drivers/base/core.c:3806`; the subsequent core `put_device` is the
  correct final drop. No double-free. Dropped.
- **Open-sysfs vs unregister UAF:** kernfs active references +
  `device_remove_attrs()` waiting (`core.c:3966`) and device
  refcounting defer `hwmon_dev_release()` (mutex destroy at
  `hwmon.c:141`) until the last reference; devm ordering frees
  drvdata only after hwmon child removal. No window found. Dropped.
- **`hwmon_thermal_set_trips()` first-temp-entry `config[index]`
  (`hwmon.c:198-206`):** multiple `hwmon_temp` channel-info entries
  would create duplicate sysfs names and fail registration, so the
  single-entry assumption holds for all registrable drivers. Dropped.
- **PEC store NULL `chip` deref (`hwmon.c:382-385`):**
  `device_find_child()` matches any hwmon child; a chip-less sibling
  would NULL-deref. But the code documents the single-hwmon-child
  assumption (`hwmon.c:343-345`) and both PEC users (lm90, max31827)
  register exactly one hwmon child per i2c client (the PEC file is
  created by that same child at `:1027-1033`). Hardening-only
  (`match` could require `->chip`); not submitted as a bug.
- **`info[0]` must be chip (`hwmon.c:1012-1014`)** for TZ/PEC:
  matches the documented/tested driver layout
  (`hwmon-kernel-api.rst:227-242`); all REGISTER_TZ/PEC drivers put
  chip first (lm90 builds `info[0]=chip_info` at `lm90.c:2823`).
  Dropped.
- **`read_string` returning NULL `*str`:** kernel `printf %s` handles
  NULL without dereferencing the string; wrong output only, and it's
  a driver callback contract violation. Dropped.
