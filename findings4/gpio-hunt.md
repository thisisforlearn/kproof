# GPIO core + gpio-sim broad hunt (2026-12-11)

Scope audited (read-only): `drivers/gpio/gpiolib.c`, `gpiolib-sysfs.c`,
`gpiolib-cdev.c`, `gpio-sim.c`, `include/linux/gpio/driver.h`,
`include/uapi/linux/gpio.h`, plus the configfs depend implementation
(`fs/configfs/dir.c`, `include/linux/configfs.h`) needed to judge gpio-sim.

Preconditions for the gpio-sim triggers: gpio-sim loaded, configfs mounted,
guest root (configfs writes / sysfs GPIO writes / `live` toggle are
root-only in practice, as in syzkaller-style testing). Chip nodes are
`/dev/gpiochipN` for the sim bank once `live=1`.

Duplicate check: web search returned HTTP 402, lore.kernel.org served an
Anubis bot wall and DuckDuckGo a challenge, so no external hit could be
retrieved either way. In-tree, the adjacent chip-removal hardening (SRCU
chip guard, `device_notifier` in `gpiolib-cdev.c:1011-1028,1523-1535`) is
present, but none of the four findings below is handled in tree (verified
by code inspection). Re-check lore with the keywords in each finding
before posting.

---

## F1. gpio-sim: hog created while live → configfs BUG_ON on deactivate (deterministic panic)

- **Evidence**
  - `gpio_sim_line_config_make_hog_item()` `drivers/gpio/gpio-sim.c:1396-1421`
    takes `dev->lock` but never checks `gpio_sim_device_is_live(dev)`. Every
    sibling mutation does: bank label `:1102-1103`, num_lines `:1146-1147`,
    line name `:1183-1184`, hog name `:1256-1257`, hog direction
    `:1311-1312`, hog active_low `:1352-1353`, `make_line_group :1466-1467`,
    `make_bank_group :1520-1521`.
  - Same audit miss: `gpio_sim_line_config_valid_store()`
    `gpio-sim.c:1209-1226` also lacks the live check (all other stores
    return `-EBUSY` while live) — silently changes reserved-range config
    under a running chip.
  - At activate, `gpio_sim_device_lockup_configfs()` `gpio-sim.c:976-1001`
    depends each line's leaf item: the hog item if a hog exists, else the
    line item (`:991-992`). A hog created *after* activation is therefore
    never depended, but at deactivate `live_store` (`:1031-1032`) re-walks
    the list, now picks `&line->hog->item`, and calls
    `configfs_undepend_item_unlocked()` on it.
  - That decrements a `s_dependent_count` that is 0:
    `configfs_undepend_item()` `fs/configfs/dir.c:1212-1213`
    `BUG_ON(sd->s_dependent_count < 1)`.
- **Guest trigger (single-threaded, deterministic)**
  ```
  mount -t configfs none /sys/kernel/config
  cd /sys/kernel/config/gpio-sim
  mkdir dev1; mkdir dev1/bank0; echo 8 > dev1/bank0/num_lines
  mkdir dev1/bank0/line0
  echo 1 > dev1/live            # chip appears; line0 item depended
  mkdir dev1/bank0/line0/hog    # succeeds (should be -EBUSY)
  echo 0 > dev1/live            # deactivate -> undepend never-depended hog
  ```
- **Signature**: kernel `BUG: ... at fs/configfs/dir.c:1213` in
  `configfs_undepend_item` ← `gpio_sim_device_lockup_configfs`
  (`gpio-sim.c:998`) ← `gpio_sim_device_config_live_store` (`:1032`);
  panic/hang depending on `CONFIG_BUG` handling. Also leaks the depended
  count on the line item.
- **Fix sketch**: add `if (gpio_sim_device_is_live(dev)) return ERR_PTR(-EBUSY);`
  in `gpio_sim_line_config_make_hog_item()` (under the existing
  `guard(mutex)(&dev->lock)`), and the same `-EBUSY` guard in
  `gpio_sim_line_config_valid_store()`, matching every other attribute.
- **Benefit**: removes a one-file-write deterministic panic in the
  designated GPIO test driver; restores the "config frozen while live"
  invariant the lockup code assumes.
- **Mergeability: 5/5.** Confidence: high (pure code-path proof, no race
  needed).

## F2. gpio-sim: lockup/unlockup walks bank/line lists without `dev->lock` (UAF race)

- **Evidence**
  - `gpio_sim_device_lockup_configfs()` `gpio-sim.c:977-1001` walks
    `dev->bank_list` / `bank->line_list` and dereferences
    `line->hog`/`line->group` with **no lock held**.
  - It is called before taking `dev->lock` on activate (`:1015-1016`) and
    after releasing it on deactivate/failure (`:1031-1032`), while
    `gpio_sim_device_config_live_store()` only holds the lock for the
    activate/deactivate call itself (`:1018-1025`).
  - All list mutations take `dev->lock`: `make_line_group :1464-1479`,
    line release `:1428-1429`, bank release `:1489-1490`, hog release
    `:1379-1380`, `make_bank_group :1518-1532` — none of which the lockup
    walker excludes. Configfs `su_mutex`/dirent locking does not cover
    these lists (depend only spins `configfs_dirent_lock` briefly,
    `fs/configfs/dir.c:1106-1129`).
  - Each `configfs_depend_item_unlocked()` rescans the whole dentry tree,
    so with a max-size bank (1024 lines, `gpio-sim.c:38,429`) the unlocked
    window is long (O(n²) tree scans).
- **Guest trigger**
  - Thread A: `echo 1 > dev1/live` (or `echo 0`) on a device with many
    banks/lines.
  - Thread B, concurrently: `mkdir dev1/bank0/line999` (accepted while
    `is_live()` is still false during the pre-lockup phase, `:1016`
    before `pdev` is set) or `rmdir dev1/bank0/line<N>` for a line the
    walker has not reached yet (dependent_count still 0, so configfs
    rmdir proceeds; release `list_del`+`kfree(line)` at `:1428-1432`).
  - Outcomes: (a) iterator dereferences freed `line->siblings`/`line->hog`
    — KASAN slab-use-after-free in `gpio_sim_device_lockup_configfs`;
    (b) a line added during the walk is included by `activate()` (which
    re-reads the list under `dev->lock`) but was never depended, so it can
    be `rmdir`'d while live, freeing `line->name` still referenced by the
    swnode `gpio-line-names` (`:790-800`) and hence by `desc->name` read
    via `GPIO_V2_GET_LINEINFO`/`debugfs gpio`.
- **Signature**: KASAN use-after-free (slab) in
  `gpio_sim_device_lockup_configfs` list iteration, or UAF read of
  `desc->name` in `gpio_desc_to_lineinfo` (`gpiolib-cdev.c:2260-2261`)
  after freeing a live line.
- **Fix sketch**: hold `dev->lock` across the whole live transition in
  `gpio_sim_device_config_live_store()` — move the `lockup(true)` call
  inside the guard before `activate()`, and `lockup(false)` inside the
  guard after `deactivate()`. Lock ordering is safe: depend/undepend take
  only the short-lived `configfs_dirent_lock` spinlock and never wait on
  `dev->lock` while holding it (rmdir drops the spinlock before the
  release callback takes `dev->lock`, `fs/configfs/dir.c:1510-1527,1565-1577`).
- **Benefit**: closes a genuine UAF in the testing driver reachable with
  two configfs threads; makes depend set exactly match the activated set.
- **Mergeability: 4/5** (same patch series as F1; needs a maintainer ack
  on lock ordering). Confidence: high on the race window, medium on
  hitting (a) vs (b) per run — use 1024 lines to widen it.

## F3. gpiolib-sysfs: export vs chip-unregister race leaks `gpiod_data` + line request

- **Evidence**
  - `export_gpio_desc()` `gpiolib-sysfs.c:504-510`: `GPIOD_FLAG_SYSFS` is
    set **after** `gpiod_export()` returns, and `gpiod_export()`'s
    `sysfs_lock` (`:756`, function-scope guard released at `:854`) is not
    held across the `set_bit`.
  - `gpiochip_sysfs_unregister()` `:1064-1067` only unexports/frees descs
    with `GPIOD_FLAG_SYSFS`, then unregisters the chip class devices and
    `kfree(gdev_data)` (`:1072-1073`) whose `exported_lines` list holds
    this desc's `gpiod_data` (`:852`, `:960-965` frees it via
    `gpiod_unexport_unlocked`, parented on the since-freed
    `cdev_id->kobj`).
  - Missed descs are never freed by chip removal (the line stays
    `REQUESTED` via `gpiod_request_user`, holding gdev/module refs), and
    `gpiod_unexport_unlocked()` also early-returns without clearing
    `GPIOD_FLAG_EXPORT` when `gdev_get_data()` is NULL (`:932-934`).
- **Guest trigger**
  ```
  # sim bank live, thread A loops:  for off in 0..7: echo $off > /sys/class/gpio/chip0/export
  # thread B loops:                 echo 0 > .../gpio-sim/dev1/live; echo 1 > .../live
  ```
  Hitting the window between `gpiod_export()` returning and `set_bit`
  (`:504-510`) makes `gpiochip_sysfs_unregister()` skip the line.
- **Signature**: kmemleak reports for `gpiod_data` + group name, leaked
  gdev/module reference (sim platform device / module cannot be freed),
  `EXPORT|SYSFS|REQUESTED` stuck on a desc whose chip is gone.
- **Fix sketch**: set `GPIOD_FLAG_SYSFS` inside `gpiod_export()` while
  `sysfs_lock` is held (new parameter or a `gpiod_export_locked` helper),
  or make `gpiochip_sysfs_unregister()` iterate `GPIOD_FLAG_EXPORT`
  descs instead of `SYSFS`. Must preserve the EXPORT-vs-SYSFS semantics
  for kernel-exported lines.
- **Benefit**: prevents a permanent per-hit leak of a requested line and
  its sysfs state on hot-unplug of any GPIO chip, not just gpio-sim.
- **Mergeability: 3/5** (needs care around who owns EXPORT-only lines).
  Confidence: medium — window is a few instructions; loop both threads
  and use several offsets per cycle.

## F4. gpiolib-cdev: `lineinfo_changed_notify()` leaks its context on ENODEV

- **Evidence**
  - `lineinfo_changed_notify()` `gpiolib-cdev.c:2595-2609`: `ctx` is
    allocated, then `if (ret) { fput(fp); return NOTIFY_DONE; }` after
    `gpio_desc_to_lineinfo()` fails with `-ENODEV` (`:2254-2256`, chip
    already NULL) — `ctx` is never `kfree`d (the success path frees it in
    `lineinfo_changed_func:2562`).
  - Reachable because the direction wrappers release the SRCU chip guard
    before notifying: `gpiod_direction_output_raw()` `gpiolib.c:3200-3211`
    and `gpiod_direction_input()` `:3053-3064` call
    `gpiod_line_state_notify()` after `*_nonotify()` returned, with no
    outer SRCU held on the sysfs path (`direction_store`
    `gpiolib-sysfs.c:149-160` holds only `data->mutex`). Chip removal can
    interpose (`gpiochip_remove` `:1459-1460` NULLs chip + syncs SRCU).
- **Guest trigger**
  ```
  fd = open("/dev/gpiochip0"); GPIO_V2_GET_LINEINFO_WATCH_IOCTL(offset 0)
  # A: flip /sys/class/gpio/chip0/gpio0/direction in/out in a loop (line exported first)
  # B: toggle sim live 0/1 in a loop
  ```
- **Signature**: kmemleak: unreleased `lineinfo_changed_ctx` allocations
  accumulating per hit; unbounded kernel memory growth in a loop.
- **Fix sketch**: `kfree(ctx);` before the early `return NOTIFY_DONE;`
  (one line). Optionally also clear the watched bit on
  `gpio_desc_to_lineinfo()` failure in `lineinfo_get`/`lineinfo_get_v1`
  (`gpiolib-cdev.c:2446-2447,2404-2405` only clear it on copy_to_user
  failure).
- **Benefit**: trivial leak fix in a hot notify path.
- **Mergeability: 5/5** for the one-liner (reachability is racy, hence
  confidence medium), **4/5** overall.

---

## Checked and rejected (not findings)

- **gpio-sim reserved ranges with offset ≥ num_lines**: inert.
  `gpiochip_apply_reserved_ranges()` `gpiolib.c:771-774` skips
  `start >= ngpio` / `start+count > ngpio` before `bitmap_clear`.
- **`num_lines` store has no upper bound** (`gpio-sim.c:1128-1152`):
  probe rejects `> GPIO_SIM_NGPIO_MAX` with `-ERANGE` (`:429-430`) before
  any allocation; `activate()` then fails cleanly with `-ENXIO`.
  Self-inflicted config error only.
- **Chardev v2 flag validation**: thorough. `gpio_v2_line_flags_validate`
  (`gpiolib-cdev.c:1161-1218`) rejects unknown bits (`~GPIO_V2_LINE_VALID_FLAGS`,
  `USED` not requestable), INPUT+OUTPUT, both event clocks, edges/drive/
  bias without direction, conflicting bias; config validate (`:1220-1258`)
  rejects `num_attrs > 10`, non-zero padding and non-zero unused attrs.
  Unvalidated attr ids/masks beyond `num_lines` are inert (only FLAGS/
  DEBOUNCE/OUTPUT_VALUES lookups consume them). No infoleak found:
  lineinfo/chipinfo/events are memset before copy-out
  (`:2252,2354,754,883`), compat structs are 8-byte aligned
  (`:41-54`).
- **gpiochip add/remove refcounting**: initial gdev ref taken in
  `gpiochip_add_data_with_key` (`gpiolib.c:1214-1240`) and dropped in
  `gpiochip_remove:1487-1488` / error path `:1416-1417`; chip pointer
  NULLed + `synchronize_srcu` before callbacks are cut off (`:1458-1460`);
  sysfs/cdev error paths unwind correctly (`gpiolib-sysfs.c:1039-1046`,
  `gpiolib-cdev.c:2840-2845`). No double-put found.
- **IRQ parent handling** (`gpiolib.c:2030-2036` `irq_set_parent` via
  `irq.parents[0]`/`irq.map[hwirq]`): not guest-reachable via gpio-sim
  (sim uses its own `irq_sim` domain, `gpio-sim.c:463-467,205-210`);
  through DT the domain size bounds `hwirq`. `gpiochip_irqchip_remove`
  not restoring mask/unmask hooks for non-immutable chips (`:2371-2380`)
  only matters for a static shared `irq_chip`, which `gpiochip_set_irq_hooks`
  already warns about (`:2197-2205`).
- **`linereq_set_config` partial failure** (`gpiolib-cdev.c:1448-1463`):
  non-atomic across lines in principle, but gpio-sim's
  direction/set_config ops never fail, so no guest-deterministic trigger.
- **`gpiod_get_direction` cached-flag race** (`gpiolib.c:493`): stale
  `IS_OUT` cache at worst; same-desc userspace paths are serialized by
  `config_mutex`/exclusive request. Benign.
- **`for_each_hwgpio` ERR_PTR label** (`driver.h:556-560`): `kfree` on an
  `ERR_PTR(-ENOMEM)` from `gpiochip_dup_line_label` needs allocation
  failure injection; not guest-deterministic.
