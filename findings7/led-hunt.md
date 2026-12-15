# kproof — LED core hunt (2026-12-15)

Scope audited (exclusive): `drivers/leds/led-core.c`, `led-class.c`,
`led-triggers.c`. Note: `led-sysfs.c` does not exist in this tree
(kernel 7.4-rc6 snapshot, HEAD `36727e33d`) — sysfs brightness lives in
`led-class.c`; per-trigger delay sysfs lives in trigger drivers
(out of scope, not hunted). All candidates below re-read and confirmed
at the cited lines on 2026-12-15. Nothing in the kernel tree modified;
no build/run performed (proof feasibility assessed only).

## Duplicate gate (HARD GATE) — status for ALL candidates: UNVERIFIED

Attempted 2026-12-15:

- lore.kernel.org search (`?q="led_module_get"` etc.): blocked by
  Anubis bot check ("Making sure you're not a bot!", PoW page).
- patchwork.kernel.org API (`/api/patches/?name=...`): same Anubis block.
- websearch tool: HTTP 402 for all four queries.
- syzbot dashboard fetched, but its search is JS/fragment-based; no
  filtered result could be obtained via fetch.
- Local tree: `grep -i led-class|led_trigger|brightness_store` over
  `findings*/ report/ patches/` found no prior LED-core candidate
  (only an unrelated powersupply note). None of the bugs below is
  fixed in-tree (buggy code present at HEAD).

Per gate rules: no candidate could be confirmed non-duplicate, so all
are marked **UNVERIFIED (duplicate search blocked)** and must be
re-checked on lore/PatchWork/syzbot before submission. No candidate
was dropped as a known duplicate.

Scoring: /5 combining severity × reachability × proof feasibility
(QEMU: leds-gpio / leds-pwm / virtual test LED) × fix clarity.

---

## 1. NULL deref in led_module_get()/led_put() for NULL-parent LEDs — 4/5

`drivers/leds/led-class.c:232` and `:285`:

```c
if (!try_module_get(led_cdev->dev->parent->driver->owner)) {   // :232
...
module_put(led_cdev->dev->parent->driver->owner);              // :285
```

`led_cdev->dev->parent` is NULL whenever the LED was registered with a
NULL parent — a supported, in-tree registration mode:
`led_classdev_register(NULL, ...)` in
`drivers/macintosh/via-pmu-led.c:111`,
`drivers/platform/x86/hp/hp_accel.c:335`,
`drivers/platform/x86/dell/dell-wmi-led.c:175`
(parent is forwarded verbatim to `device_create_with_groups()` at
`led-class.c:537`). Any consumer calling `led_get()` /
`devm_led_get()` / `devm_of_led_get[_optional]()` (all funnel through
`led_module_get()`, `led-class.c:223-238`, via `led_get():374` and
`fwnode_led_get():276`) for such an LED dereferences NULL
(`parent->driver`) and oopses. Same for a parent whose driver has
been detached (`parent->driver == NULL`). `led_put()` (`:283-287`)
has the identical unsafe deref, so both directions must be fixed
symmetrically.

Fix (mergeable, 3 lines): derive the owner safely and rely on
`try_module_get(NULL)`/`module_put(NULL)` being NULL-safe
(`kernel/module/main.c:947-972` — verified):

```c
struct device *p = led_cdev->dev->parent;
struct module *owner = (p && p->driver) ? p->driver->owner : NULL;
```

Proof feasibility: **5/5 deterministic**. QEMU/test driver registers an
LED with parent=NULL (mimicking via-pmu) plus an `led_add_lookup()`
entry, then a dummy consumer calls `devm_led_get()` → instant NULL
oops pre-fix, success post-fix. No hardware needed.

## 2. led_classdev_unregister() vs led_trigger_register() race → activate-after-unregister / dangling trig_list — 3/5

`drivers/leds/led-class.c:601-638` unregisters in this order:
remove trigger under `trigger_lock` (`:612-615`),
`LED_UNREGISTERING` set (`:618`), stop blink, `flush_work`,
`device_unregister()` (`:631`), and only **then** `list_del(&node)`
under `leds_list_lock` (`:633-635`).

Meanwhile `led_trigger_register()` (`led-triggers.c:444-451`) walks
`leds_list` under `down_read(&leds_list_lock)` and, for any LED with
`!trigger && default_trigger`, calls `led_match_default_trigger()`
(`led-triggers.c:374-385`) → `__led_trigger_set()`, which adds the LED
to `trig->led_cdevs` (`:290`), runs `trig->activate()` (`:309`), and
`device_add_groups(led_cdev->dev, ...)` (`:315`).

Interleaving: unregister drops the trigger, unregisters the device,
then blocks (or is about to block) on `down_write(&leds_list_lock)`.
A concurrent trigger-module load in that window still finds the dying
LED on `leds_list`, sees `!trigger`, and re-activates a default
trigger on a device already unregistered (device possibly already
freed — register loop holds no per-device ref), running the trigger's
`activate()`/hardware programming while the provider driver is being
removed. If activation succeeds, the LED is left on
`trig->led_cdevs` with no later cleanup (unregister already passed
its trigger-removal stage): after the provider frees `led_cdev`, the
next `led_trigger_event()`/`led_trigger_blink()` RCU walk
(`led-triggers.c:575-577, 614`) dereferences freed memory (KASAN UAF).

Fix: move the `leds_list_lock`+`list_del()` block to the top of
`led_classdev_unregister()` (before trigger removal/device_unregister)
so a register walk either completes first (unregister then removes
that trigger normally) or never sees the LED; optionally also set
`LED_UNREGISTERING` before dropping `trigger_lock` and check it in
`led_match_default_trigger()`.

Proof feasibility: **2/5**. Needs timing stress in QEMU: virtual LED
with `default_trigger="timer"`, loop `insmod/rmmod ledtrig-timer`
against provider unload under KASAN. Plausible but slow/flaky to hit;
code-level interleaving is unambiguous.

## 3. Oneshot blink delays leak across LEDs (shared inout pointers) — 3/5

`drivers/leds/led-triggers.c:602-622`: `led_trigger_blink_setup()`
passes the **same** `&delay_on, &delay_off` to
`led_blink_set_oneshot()` for every LED on the trigger (`:616-617`).
The non-oneshot branch is safe (by-value, `:619`), but the oneshot
path's parameters are inout: `led_blink_setup()` (`led-core.c:220-234`)
lets the driver's `blink_set` rewrite them (documented contract,
`leds.h:155-157`), and cores default them to 500/500 (`led-core.c:230-231`).
Real drivers do rewrite: e.g. `leds-bcm6328.c:170-173` substitutes
defaults, `leds-aw2013.c:205-208` forces 500/500. So with a general
trigger (disk/mtd oneshot triggers are general, multi-LED) the first
LED's driver-adjusted delays are imposed on every subsequent LED
instead of the caller's requested delays.

Fix: copy to per-iteration locals inside the loop:

```c
unsigned long on = delay_on, off = delay_off;
led_blink_set_oneshot(led_cdev, &on, &off, invert);
```

Proof feasibility: **5/5 deterministic**. QEMU: two virtual LEDs on
the `disk` trigger (or a small test caller of
`led_trigger_blink_oneshot()`), first LED's `blink_set` logs/rewrites
delays (500/500 from 0/0), second (software-blink) LED observably
gets 500/500 instead of its own defaults. Impact is wrong blink
timing only — hence severity caps the score.

## 4. brightness_store truncation + delayed-path clamp bypass — 3/5

Two linked sites:

(a) `drivers/leds/led-class.c:61-70`: `kstrtoul()` into
`unsigned long state`, then `led_set_brightness(led_cdev, state)`
implicitly truncates to `unsigned int`. On 64-bit, writing
`4294967296` becomes `0`: because `state != LED_OFF`, it calls
`led_trigger_remove_hw_control()` instead of `led_trigger_remove()`
(`:65-68`) yet actually turns the LED off — inconsistent trigger
state vs writing `0`. Writing `4294967297` silently becomes
brightness 1. No `-ERANGE`/clamp to `max_brightness` on the sysfs path.

(b) `drivers/leds/led-core.c:309-318` vs `:365-373`: the direct path
clamps via `led_set_brightness_nosleep()` (`min(value, max)`), but
the deferred path stores the **unclamped** value in
`delayed_set_value` (also plain `int`, `leds.h:177`), and the work
handler passes it straight to the driver via
`set_brightness_delayed_set_brightness()` → `__led_set_brightness*()`
(`led-core.c:123-144, 177-178`) with no `min()`. Many in-tree callers
pass `LED_FULL` (255) regardless of `max_brightness`
(e.g. `ledtrig-cpu.c:87`, `ledtrig-camera.c:22-30`); for an
`max_brightness=10` PWM LED the delayed path hands 255 to
`leds-pwm`'s `brightness_set_blocking`, computing duty > period and
failing in `pwm_apply_might_sleep()` ("Setting an LED's brightness
failed"), where the direct path would have clamped.

Fix: parse with `kstrtouint()` in `brightness_store()` (rejects
>UINT_MAX with `-ERANGE`), and clamp at store time in
`led_set_brightness()`: `delayed_set_value =
min(brightness, led_cdev->max_brightness)` (same for
`new_blink_brightness` at `:316`).

Proof feasibility: (a) **5/5 deterministic** — QEMU leds-gpio:
`echo 4294967296 > brightness` turns LED off but leaves a timer
trigger attached (vs `0` which removes it); (b) 3/5 — needs the
`LED_SET_BRIGHTNESS`/`LED_BLINK_DISABLE` pending window (trigger
activity + sysfs write race), observable via leds-pwm error log.

## 5. Stale brightness_hw_changed_kn used after removal — 2/5

`drivers/leds/led-class.c:147-160`: `led_remove_brightness_hw_changed()`
does `sysfs_put(kn)` + `device_remove_file()` but never NULLs
`brightness_hw_changed_kn`. The very next function,
`led_classdev_notify_brightness_hw_changed()` (`:153-160`), guards
with `WARN_ON(!kn)` — a check that can never fire after removal
because the pointer is stale-non-NULL — then writes the field and
calls `sysfs_notify_dirent(stale_kn)`. A late notify (ACPI/event
work racing driver removal; many x86 platform drivers call this from
event handlers, e.g. `asus-wmi.c`, `dell-laptop.c`, `thinkpad_acpi.c`)
after `led_classdev_unregister()` (`:628-629`) is a kernfs UAF.

Fix: `led_cdev->brightness_hw_changed_kn = NULL;` after `sysfs_put()`
in `led_remove_brightness_hw_changed()` — makes the existing WARN
guard effective.

Proof feasibility: **2/5**. Needs a driver whose notify path can run
concurrently with unregister (contrivable with a test driver +
timer/work calling notify during unload under KASAN). Ranked last:
API contract for calling notify after unregister is undefined, so
maintainer may treat the NULL-ing as hardening rather than a fix.

---

## Explicitly checked and NOT reported

- `trigger_read()`/`led_trigger_format()` (`led-triggers.c:131-194`):
  two-pass length computation is stable — both passes hold
  `triggers_list_lock` read + `trigger_lock` read, names immutable.
  No truncation/overflow found.
- `led_blink_set_oneshot()` (`led-core.c:258-274`) lacks
  `timer_delete_sync()` (unlike `led_blink_set()`), so timer callback
  can race field updates in `led_set_software_blink()`. Judged
  benign-by-design: oneshot is documented as not-to-sleep
  (`leds.h:355`), aligned `unsigned long` accesses can't tear into a
  harmful value — at worst one mismatched blink period. Not reported.
- `trigger_may_offload_to_hw_show()` (`led-triggers.c:202-213`)
  prints `hw_control_trigger` with `%s`; `is_visible` (`:226-227`)
  hides the attr when NULL and the field is set once pre-registration
  by drivers. Not reachable as NULL. Not reported.
- `brightness_store()` `kstrtoul` overflow >ULONG_MAX correctly
  returns `-ERANGE` (only the 32-bit truncation in #4a is wrong).
