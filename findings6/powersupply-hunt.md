# Power-supply core hunt — 2026-12-14

- Scope (exclusive): `drivers/power/supply/power_supply_core.c`,
  `power_supply_sysfs.c`, `power_supply_leds.c`, and core helpers in the
  same files (battery-info/OCV helpers, thermal glue); adjacent
  read-only evidence from `power_supply_hwmon.c` (core helper) and
  in-tree drivers is cited only for reachability. Read-only tree at
  `D:\bugs-in-linux\linux`, shallow HEAD `36727e33d` (single squashed
  commit — no local git history available for prior-fix checks).
  No kernel files were modified; nothing was built or run, per
  instructions. Every candidate below was re-read in-tree to confirm
  exact file:line. Several initially suspicious spots were investigated
  and **dropped as invalid** (see "Investigated and dropped").
- Duplicate gate (HARD GATE): web search gateway returned HTTP 402 on
  all queries; lore.kernel.org and patchwork.kernel.org are behind an
  Anubis bot wall (webfetch returned the proof-of-work page). syzbot
  was therefore also unreachable. **All finalists are marked
  UNVERIFIED for duplicate status** — none could be confirmed
  submitted, none dropped as a dupe. Re-check lore/PatchWork/syzbot
  before submitting any of these.

## Finalists

| # | Bug | Score /5 | Proof feasibility |
|---|-----|----------|-------------------|
| 1 | Sysfs store silently truncates user values > `INT_MAX` to `int` (64-bit `kstrtol` → `value.intval`), and accepts out-of-range/unavailable enum values into `set_property` | **3/5** | 5/5 deterministic with in-tree `test_power` extension writable prop; no hardware needed. Impact: root-writable only, silent misprogramming |
| 2 | Empty DT OCV table (`ocv-capacity-table-N = <>`, count 0) yields a non-NULL `ZERO_SIZE_PTR` table with size 0; `power_supply_ocv2cap_simple()` then dereferences entry 0 (address 16) — same pattern in `power_supply_temp2resist_simple()` | **3/5** | Code trace conclusive; runtime proof needs a `simple-battery` DT + an OCV driver (sc27xx/adc-helper/rk817) or a KUnit call to the exported helper with len 0 |
| 3 | Pre-initialisation gate (`use_cnt`/`initialized`) is defeated by taking a reference: `power_supply_get_by_name()`/`get_by_reference()`/`get_system_batteries()` increment `use_cnt` during the `device_add()`→`initialized=true` window, after which `__power_supply_get/set_property()` call the driver's callbacks before probe finished | **2/5** | Needs a concurrent kernel finder thread + a driver whose `get_property` touches post-register state; elaborate but the gate defeat is provable by inspection |
| 4 | Thermal glue `power_supply_read_temp()`: unchecked `val.intval * 100` signed overflow (tenths-of-°C → milli-°C), while the identical conversion in hwmon already uses `check_mul_overflow()` | **2/5** | 5/5 as a code pattern (fix mirrors hwmon); runtime trigger needs a driver returning TEMP > 21,474,836 tenths (≈2.1M °C) |

---

## 1. Sysfs store truncates out-of-range integers; enum range/mask not validated — 3/5

**Files:** `drivers/power/supply/power_supply_sysfs.c`,
`drivers/power/supply/power_supply_hwmon.c`

### Mechanism (confirmed in-tree)

1. `power_supply_store_property()` (`power_supply_sysfs.c:444-480`)
   parses the user buffer as a 64-bit `long`:
   ```c
   ret = kstrtol(buf, 10, &long_val);   // :466
   ...
   ret = long_val;                       // :470  (ssize_t)
   value.intval = ret;                   // :473  (int — silent truncation)
   ```
   On 64-bit, `kstrtol` accepts values up to `LONG_MAX`; assigning to
   the `int` in `union power_supply_propval` (`include/linux/power_supply.h:243-246`)
   wraps modulo 2^32. Examples: `4294967297` → `1`, `2147483648` →
   `INT_MIN`, `8589934692` → `100`. The store then **returns success**
   (`return count;`, `power_supply_sysfs.c:479`), so the writer believes
   the intended value was programmed while the driver received a
   wrapped one. On 32-bit `long`==`int` and `kstrtol` already rejects
   overflow, so this is a 64-bit-only gap. Related instance of the same
   pattern: `power_supply_hwmon_write()` truncates the hwmon `long val`
   into `int` **before** its overflow check
   (`power_supply_hwmon.c:282` `pspval.intval = val;` then
   `check_mul_overflow(...,1000,...)` at `:292-294`), which makes the
   check ineffective for inputs > `INT_MAX` (temp path `:300` likewise).
2. Enum handling has the same validation hole in the other direction:
   the store first matches against the **full** static text list
   (`power_supply_sysfs.c:454-457`, e.g. `POWER_SUPPLY_CHARGE_BEHAVIOUR_TEXT`
   `:148-153`) and then accepts **any integer** via the fallback at
   `:463-471` — no range check against `text_values_len`, and no check
   of the advertised availability masks that the core itself owns
   (`desc->charge_behaviours`, `charge_types`, `usb_types`,
   `load_switches` in `include/linux/power_supply.h:271-273,317`).
   The exported parse helpers do validate the mask
   (`power_supply_charge_behaviour_parse()`,
   `power_supply_sysfs.c:637-649`), but the sysfs store path never
   calls them. Whether an unavailable value is rejected is therefore
   driver-dependent: `test_power` checks the mask itself
   (`test_power.c:157-160`), but e.g. `bd71828-power.c:607-615` treats
   **any** non-AUTO value as "inhibit charge" in its `else` branch, so
   writing the unadvertised `force-discharge`/`inhibit-charge-awake`
   (mask at `bd71828-power.c:673-674` is only AUTO|INHIBIT) is silently
   accepted and mapped to inhibit instead of `-EINVAL`.

Affected writable properties are the threshold/limit class:
`CHARGE_CONTROL_*_THRESHOLD`, `CAPACITY_ALERT_MIN/MAX`,
`INPUT_CURRENT_LIMIT`, `INPUT_POWER_LIMIT`, `CALIBRATE`, ext props, etc.
Writes are owner-root only (`S_IWUSR`, `power_supply_sysfs.c:499-500`),
so this is a silent-misprogramming/robustness bug, not a privilege bug:
a privileged daemon that formats a 64-bit value (e.g. from a config
value ≥ 2^31, or a `-1`-style sentinel written as `4294967295`) gets
success while the driver acts on the wrapped small/negative value.

### Fix sketch (for submitter)

Use `kstrtoint()` in `power_supply_store_property()` so out-of-range
input fails with `-ERANGE`; for enum-typed attrs reject integers
outside `0 <= v < text_values_len`, and validate the mask-backed
properties (`CHARGE_BEHAVIOUR`, `CHARGE_TYPES`, `USB_TYPE`,
`LOAD_SWITCH`) against the desc/ext availability bits in core.
Same one-line truncation fix in `power_supply_hwmon_write()`
(parse/check in `long` domain before narrowing to `int`).

### Proof recipe (not executed here — build/run forbidden by task)

Boot with `test_power` (in-tree): its battery extension prop
`MANUFACTURE_YEAR` is writable (`test_power.c:308-314`) and its
`set_property` stores `val->intval` unchecked (`test_power.c:296-298`).
`echo 4294967297 > .../manufacture_year` currently succeeds and reads
back `1`; after the fix it must fail with `ERANGE` and leave the value
unchanged. Deterministic, no hardware.

**Duplicate status: UNVERIFIED** (lore/PatchWork/syzbot unreachable, see header).

---

## 2. Empty OCV/resist table from DT → `ZERO_SIZE_PTR` dereference in OCV helpers — 3/5

**Files:** `drivers/power/supply/power_supply_core.c`

### Mechanism (confirmed in-tree)

1. In `power_supply_get_battery_info()`, each `ocv-capacity-table-<i>`
   is validated only for `proplen < 0 || proplen % 2 != 0`
   (`power_supply_core.c:897-903`). An **empty but present** DT property
   has count 0, which passes. It then allocates
   `kzalloc_objs(*propdata, proplen)` (`:905`) and
   `devm_kzalloc_objs(&psy->dev, *table, tab_len)` with `tab_len = 0`
   (`:918-922`). Zero-size devm allocation returns `ZERO_SIZE_PTR`
   (`drivers/base/devres.c:947-948`; `ZERO_SIZE_PTR` is `(void *)16`,
   and `include/linux/slab.h:264-271` explicitly warns dereferencing it
   faults). So the driver ends up with `ocv_table[i] = ZERO_SIZE_PTR`
   (non-NULL!) and `ocv_table_size[i] = 0`.
2. `power_supply_find_ocv2cap_table()` only bails on
   `!info->ocv_table[0]` (`power_supply_core.c:1285`) — `ZERO_SIZE_PTR`
   passes — and returns it with `*table_len = 0` (`:1301-1302`).
3. `power_supply_batinfo_ocv2cap()` checks only `!table`
   (`:1312-1316`), then `power_supply_ocv2cap_simple(table, 0, ocv)`
   (`:1253-1275`) runs: loop body never executes, `i == 0`, so
   `high = low = 0` and it dereferences `table[0].ocv/capacity`
   (`:1270-1274`) — a read from address 16 → fault. A negative
   `table_len` (possible for static-table users) takes the identical path.
4. `power_supply_temp2resist_simple()` (`:1142-1164`) has the identical
   missing guard (`i==0` → `table[0]`), unlike
   `power_supply_vbat2ri()` which correctly checks
   `table_len <= 0` first (`:1204`) — the asymmetry shows the intended
   contract. (For resist tables the DT path happens to early-out on
   `proplen == 0` at `:936`, so the exploitable instance is the OCV one;
   the helper-level guard is still missing for exported-API callers.)

Reachable callers that only check `!table`:
`sc27xx_fuel_gauge.c:1013-1024` (find → `kmemdup_array` len 0 →
`ocv2cap_simple`), `adc-battery-helper.c:139-141` via
`power_supply_batinfo_ocv2cap()` (its init check `!ocv_table[0]` at
`adc-battery-helper.c:289` likewise passes `ZERO_SIZE_PTR`), and
`rk817_charger.c:783` via `batinfo_ocv2cap`.

Note the neighbouring validations already reject too many temps
(`len > POWER_SUPPLY_OCV_TEMP_MAX`, `:877-880`) and odd cell counts
(`:898`) — an empty table slipping through is inconsistent with that
validation intent. Input is firmware DT (e.g. a board DT / overlay
with `ocv-capacity-table-0 = <>;`), i.e. trusted-but-often-generated
data; other DT parsers in this function treat such malformed counts as
errors.

### Fix sketch

Reject `proplen == 0` for OCV tables in
`power_supply_get_battery_info()` (or skip the entry), skip
`ocv_table_size[i] <= 0` entries in
`power_supply_find_ocv2cap_table()`, and add
`if (!table || table_len <= 0) return -EINVAL;` guards to
`power_supply_ocv2cap_simple()` and `power_supply_temp2resist_simple()`
mirroring `power_supply_vbat2ri()`.

### Proof recipe (not executed)

Either (a) boot a `simple-battery` DT with
`ocv-capacity-celsius = <25>; ocv-capacity-table-0 = <>;` plus a
battery using `power_supply_batinfo_ocv2cap()` and read `capacity`;
or (b) a KUnit test calling the exported
`power_supply_ocv2cap_simple(tbl, 0, ocv)` — pre-fix it faults on
`ZERO_SIZE_PTR`, post-fix it returns `-EINVAL`.

**Duplicate status: UNVERIFIED** (unreachable, see header).

---

## 3. `use_cnt` initialisation gate defeated by taking a reference mid-register — 2/5

**Files:** `drivers/power/supply/power_supply_core.c`

### Mechanism (confirmed in-tree)

The core deliberately blocks driver callbacks until registration
completes: `use_cnt` is only incremented at `:1852` (with the comment
at `:1843-1851` explaining `device_add()` uevents must not reach
`get_property` before probe finished), and
`__power_supply_get_property()` returns `-EAGAIN` while
`atomic_read(&psy->use_cnt) <= 0 && !psy->initialized` (`:1394-1398`).

But three reference-taking APIs increment `use_cnt` unconditionally,
with no `initialized` check:

- `power_supply_get_by_name()`: `atomic_inc(&psy->use_cnt)` (`:471`)
- `power_supply_get_by_reference()`: `atomic_inc(&psy->use_cnt)` (`:680`)
- `__power_supply_populate_system_batteries_array()`: `atomic_inc(&epsy->use_cnt)` (`:537`)

A device becomes findable via the class as soon as `device_add()`
returns (`:1821`), yet `initialized` is not set until `:1853` — the
window in between includes thermal registration, LED-trigger creation
and hwmon registration (`:1829-1841`), all sleepable. A concurrent
kernel thread that finds the supply in that window and takes a
reference flips `use_cnt` from 0 to 1, after which
`__power_supply_get_property()` proceeds straight into the driver's
`get_property` (`:1411-1412`) — and `__power_supply_set_property()`
has **no `initialized` check at all**, only the same `use_cnt <= 0`
test (`:1458-1459`). Driver callbacks thus run before the registering
driver's probe has finished initialising its private state (the exact
scenario the `:1844-1851` comment tries to prevent for uevents).
`power_supply_get_system_batteries()` is a concrete in-tree trigger:
its count phase reads `SCOPE` via `get_property_direct()`
(`:485-488`, returns true/system on error), and its populate phase
takes the `use_cnt` reference at `:537` — tcpm
(`drivers/usb/typec/tcpm/tcpm.c:1514`) is the in-tree caller.

Real-world hit rate is limited (most drivers finish setting up
`drv_data` before registering, and the window needs a concurrent
finder), but the guard's purpose is precisely this window, and the
fix is tiny. (`initialized`/`removing` are also plain bools read
without `READ_ONCE`/lock in places — e.g. `:1395`, `:181`, uevent
check at `power_supply_sysfs.c:602` vs the `epc_sem`-locked write at
`:1958-1959` — KCSAN-visible benign races worth fixing alongside.)

### Fix sketch

Check `!psy->initialized` first in both
`__power_supply_get_property()` and `__power_supply_set_property()`
(return `-EAGAIN`), independent of `use_cnt`; `initialized` is never
cleared on unregister, so post-register behaviour is unchanged and
lifetime remains governed by `use_cnt`/`removing`/`epc_sem`.

### Proof recipe (not executed)

Instrument a test driver (or `test_power` variant) to log entry into
`get_property` vs a "probe done" flag set after
`power_supply_register()` returns, plus a kernel thread hammering
`power_supply_get_by_name()` during registration; pre-fix the callback
fires with probe-done==false, post-fix finds return `-EAGAIN` until
registration completes.

**Duplicate status: UNVERIFIED** (unreachable, see header).

---

## 4. Thermal `power_supply_read_temp()` unchecked `*100` overflow — 2/5

**Files:** `drivers/power/supply/power_supply_core.c`,
`drivers/power/supply/power_supply_hwmon.c` (contrast)

`power_supply_read_temp()` converts the driver's TEMP (tenths of °C,
per `include/linux/power_supply.h:24-27`) to milli-°C with a bare
signed multiply (`power_supply_core.c:1691-1692`):
`*temp = val.intval * 100;`. Any driver value above 21,474,836 tenths
(≈2,147,483.6 °C) is signed-overflow UB and wraps to a
negative/garbage thermal-zone temperature. The identical conversion
for hwmon was already hardened in-tree:
`check_mul_overflow(pspval.intval, 100, &pspval.intval)` returning
`-EOVERFLOW` (`power_supply_hwmon.c:256-258`) — the thermal copy was
missed. Reachability requires a (broken/noisy) driver returning an
extreme TEMP; the fix is a one-liner mirroring hwmon, which is what
makes it mergeable despite low impact.

**Duplicate status: UNVERIFIED** (unreachable, see header).

---

## Investigated and dropped

- **LED trigger `activate()` UAF on unregister**
  (`power_supply_leds.c:28-36`): dropped. `led_trigger_unregister()`
  takes each LED's `trigger_lock` and clears the trigger under
  `synchronize_rcu()` discipline (`drivers/leds/led-triggers.c:457-478`),
  `activate()` runs from `led_trigger_set()` under the same lock
  (`led-triggers.c:288-309`), `psy` outlives `power_supply_remove_triggers()`
  (called before `device_unregister()` at `power_supply_core.c:1965-1968`),
  and `power_supply_get_property()` re-checks `removing` under
  `epc_sem` (`power_supply_core.c:1423-1426`).
- **`power_supply_battery_bti_in_range()` overflow**
  (`power_supply_core.c:1333-1336`): dropped — all in-tree producers use
  small constants (1500–7000 Ω, 20–40 %:
  `samsung-sdi-battery.c:672-893`, `ab8500_bmdata.c:210-213`); the
  product cannot overflow. No DT path sets these fields.
- **`power_supply_get_maintenance_charging_setting()` negative index**
  (`power_supply_core.c:1235`): dropped — the only callers pass
  constants 0/1 (`ab8500_chargalg.c:1464,1497`); a negative index is a
  caller bug, not a core-reachable input.
- **`power_supply_get_system_batteries()` count/populate TOCTOU**:
  dropped — populate bounds-checks against the allocated size and
  returns `-EOVERFLOW` (`power_supply_core.c:532-533`), releases taken
  refs and frees the array on error (`:562-565`), and the tcpm caller
  handles 0/negative returns (`tcpm.c:1514-1518,1605`).
- **Uevent duplicate `POWER_SUPPLY_TYPE` + `removing` race**
  (`power_supply_sysfs.c:602-617`): the TYPE index is added explicitly
  at `:609` and again in the `0..POWER_SUPPLY_ATTR_CNT` loop at
  `:613-617`. Duplicate uevent var with identical value — cosmetic,
  last-wins in userspace. The mid-loop `removing` flip is contained:
  per-property reads go through `get_property()`'s `-ENODEV` handling
  (`:564-570`) under `epc_sem`, and the TYPE fast path (`:377-378`) only
  reads the static `desc->type`. No UAF; not worth a patch alone.
- **Extension-list locking in hwmon `is_visible`**
  (`power_supply_hwmon.c:191` → `power_supply_property_is_writeable()`
  at `power_supply_core.c:1515-1528`, which iterates the extensions
  list): not a live bug — every `power_supply_add_hwmon_sysfs()` caller
  holds `extensions_sem` (read guard at `power_supply_core.c:1833-1841`
  during register; write guard in
  `power_supply_register_extension()` `:1589` /
  `power_supply_unregister_extension()` `:1641` via
  `power_supply_update_sysfs_and_hwmon()`). Fragile ownership contract
  (lockdep-asserted via `power_supply_for_each_extension`), but sound today.
- **`power_supply_changed_work()` / `power_supply_unregister()` races**:
  dropped — `removing` is published under `epc_sem` write lock which
  waits for in-flight `get/set_property` and `external_power_changed`
  readers (`power_supply_core.c:1423,1486,1550-1555,1958-1959`), and
  `cancel_work_sync()`/`cancel_delayed_work_sync()` follow
  (`:1961-1962`) before `device_unregister()` (`:1968`). This is the
  recently-hardened design and it holds up under re-read.
- **`adc-battery-helper.c` arithmetic** (`:122,158,163`): outside the
  enumerated scope files; inputs are ADC-driver-bounded measurements.
  Noted only because its init check participates in finalist #2's
  reachability chain.
