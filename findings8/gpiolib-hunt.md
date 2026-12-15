# gpiolib core hunt (wave 8) — 2026-12-15

Scope (exclusive): `linux/drivers/gpio/gpiolib.c`, `gpiolib-of.c`,
`gpiolib-sysfs.c`, `gpiolib-cdev.c` only. Kernel tree read-only, snapshot
`36727e33dc6a` (7.4-rc6, 2026-12-07). No kernel files modified, nothing
built/run. All line numbers re-read/confirmed in this snapshot.

Headline: 4 unsubmitted candidates below. Several obvious-seeming cdev
bugs were **dropped as already-submitted duplicates** (see gate log) —
do not resubmit those.

Scores are overall /5 (confidence × mergeability × proof feasibility).
Proof via gpio-sim in QEMU is assessed per candidate; two candidates
need an OF/DT platform (arm64 `virt` + PL061), not gpio-sim.

---

## 1. OF dynamic GPIO hogs are never removed: `desc->hog` is never set

**Score: 4/5** (confidence 5/5, proof 3/5, impact functional/leak-of-line)

### Evidence

- `drivers/gpio/gpiolib.c:5204-5237` `gpiod_hog()`: sets
  `GPIOD_FLAG_IS_HOGGED`, calls `gpiochip_request_own_desc()`, never
  records which node hogged the line.
- `drivers/gpio/gpiolib.c:978-1080` `gpiochip_add_hog()`: generic fwnode
  replacement for the old OF-specific hog code; calls `gpiod_hog()` at
  line 1074 and likewise never sets `desc->hog`.
- `drivers/gpio/gpiolib-of.c:760-768` `of_gpiochip_remove_hog()` frees a
  hog only if `READ_ONCE(desc->hog) == hog`.
- `drivers/gpio/gpiolib-of.c:814-824` `OF_RECONFIG_CHANGE_REMOVE` path
  relies entirely on that comparison.
- Whole-tree grep (`git grep '->hog'`): for `struct gpio_desc` the only
  writes are `WRITE_ONCE(desc->hog, NULL)` in `gpiolib.c:2741`
  (free path). **No assignment of a node pointer exists anywhere.**
  Descs are kzalloc'd, so `desc->hog` is always NULL and the remove
  comparison (non-NULL node) never matches.

History: the 2024 locking-rework patch "[PATCH v3 02/24] gpio: of:
assign and read the hog pointer atomically" merely converted an
*existing* `desc->hog = hog` in the since-deleted
`of_gpiochip_add_hog()` to WRITE_ONCE. When hogs were later moved into
the core as fwnode-generic (`gpiochip_add_hog()`/`gpiod_hog()`, Mar 2026
series), the assignment was lost. This is a regression in current code,
not a dupe of the 2024 patch (see gate log).

### Trigger

CONFIG_OF_DYNAMIC=y. Apply a DT overlay that adds a `gpio-hog` child
under a GPIO controller node (hog is added, line requested/output set).
Remove the overlay: `of_gpio_notify()` REMOVE clears OF_POPULATED and
announces success, but the line stays requested/hogged forever (until
chip removal calls `gpiochip_free_hogs()`). Re-applying the hog then
hits the early `test_and_set_bit(IS_HOGGED)` success return at
`gpiolib.c:5216`, so the new node's direction/value/name are silently
not applied either.

### Fix sketch

In `gpiochip_add_hog()` (OF case), after successful `gpiod_hog()`:
`WRITE_ONCE(desc->hog, to_of_node(fwnode))` under
`IS_ENABLED(CONFIG_OF_DYNAMIC)` (field exists only there,
`gpiolib.h:219-221`). Consider setting it inside `gpiod_hog()` before
`gpiochip_request_own_desc()` if a fwnode parameter is threaded through;
post-success assignment is the minimal fix. `gpiod_free_commit()`
already clears it (`gpiolib.c:2741`).

### Proof feasibility (3/5)

Not gpio-sim: gpio-sim is instantiated via configfs/swnodes, and the
buggy path is the OF reconfig notifier. Realistic proof: arm64 QEMU
`virt` (PL061 GPIO chip in-tree), CONFIG_OF_DYNAMIC + OF_OVERLAY,
configfs device-tree overlay adding/removing a hog node under the PL061
node; observe line still hogged in `/sys/kernel/debug/gpio` after
overlay removal. Setup is fiddly but no custom driver needed.

---

## 2. `gpio-reserved-ranges`: u32 wrap in `start + count` bypasses bounds check, then `bitmap_clear()` scribbles out of bounds

**Score: 4/5** (confidence 5/5, proof 4/5, impact heap OOB write on malformed DT)

### Evidence

`drivers/gpio/gpiolib.c:767-775`:

```c
while (size) {
    u32 count = ranges[--size];
    u32 start = ranges[--size];

    if (start >= gc->ngpio || start + count > gc->ngpio)
        continue;

    bitmap_clear(gc->gpiodev->valid_mask, start, count);
}
```

`start`/`count` are u32 from the `gpio-reserved-ranges` device
property. With `start=1`, `count=0xFFFFFFFF`, `start+count` wraps to 0
(defined unsigned wrap), the check passes, and
`bitmap_clear(valid_mask, 1, 4294967295)` runs on a bitmap allocated
for `gc->ngpio` bits (`gpiolib.c:712-724,788` — e.g. 1 long for PL061's
8 lines). Deterministic heap-buffer-overflow write / crash during
`gpiochip_add_data_with_key()` → `gpiochip_init_valid_mask()`.

### Trigger

Any GPIO chip whose node carries
`gpio-reserved-ranges = <1 0xffffffff>;` (presence of the property is
enough to allocate the valid_mask, `gpiolib.c:785`). DT/firmware is
ostensibly trusted, but overlays are root-supplied and firmware bugs
must not corrupt the heap; the rest of this parser already bounds-checks
ranges, this wrap is the hole.

### Fix sketch

Replace the condition with the wrap-safe form (valid only after the
`start >= ngpio` check):

```c
if (start >= gc->ngpio || count > gc->ngpio - start)
    continue;
```

### Proof feasibility (4/5)

Easy in QEMU arm64 `virt`: custom DTB (host `dtc`, not a kernel build)
adding `gpio-reserved-ranges = <1 0xffffffff>` to the PL061 node →
boot-time KASAN heap-buffer-overflow in `bitmap_clear` /
`gpiochip_apply_reserved_ranges` during PL061 probe. gpio-sim via DT
could also carry the property, PL061 is simpler.

---

## 3. `valid_mask` bitmap leaked when `gpiochip_init_valid_mask()` fails

**Score: 3/5** (confidence 5/5, proof 2/5, impact small leak per failed probe)

### Evidence

`drivers/gpio/gpiolib.c:781-802`:

```c
gc->gpiodev->valid_mask = gpiochip_allocate_mask(gc);
...
ret = gpiochip_apply_reserved_ranges(gc);
if (ret)
    return ret;                       /* allocated mask never freed */

if (gc->init_valid_mask)
    return gc->init_valid_mask(gc, gc->gpiodev->valid_mask, gc->ngpio);
                                            /* driver error → leak */
```

Caller at `gpiolib.c:1328-1330` jumps to `err_remove_from_list` on
failure. The error ladder (`gpiolib.c:1398-1418`) only reaches
`err_free_valid_mask` (line 1410) from later failures
(of/pin-range/hog/irqchip errors); `err_remove_from_list` (line 1412)
skips it, goes straight to `err_put_device`. `gpiodev_release()`
(`gpiolib.c:907-923`) frees descs/label/ida but **not** `valid_mask`.
Result: one `BITS_TO_LONGS(ngpio)`-word bitmap leaked per failed
registration (repeatable across deferred-probe retries).

Note the IRQ-chip twin `gpiochip_irqchip_init_valid_mask()`
(`gpiolib.c:1647-1661`) does not have this bug (void callback, no
post-allocation failure) and its failures do free via
`err_remove_irqchip_mask` — asymmetry confirms the omission.

### Trigger

Chip with `gc->init_valid_mask` returning an error, or
`device_property_read_u32_array("gpio-reserved-ranges")` failing
between count and read in `gpiochip_apply_reserved_ranges()`
(`gpiolib.c:760-765`). The `int` return of the callback is part of the
API contract; gpiolib must clean up on error regardless of how rarely
in-tree callbacks fail today.

### Fix sketch

Free on both error exits in `gpiochip_init_valid_mask()`:

```c
ret = gpiochip_apply_reserved_ranges(gc);
if (ret) {
    gpiochip_free_valid_mask(gc);
    return ret;
}
...
ret = gc->init_valid_mask(...);
if (ret)
    gpiochip_free_valid_mask(gc);
return ret;
```

(or route the caller to `err_free_valid_mask`; freeing in the helper
is cleaner and matches `gpiochip_free_mask()` nulling the pointer.)

### Proof feasibility (2/5)

Not gpio-sim: gpio-sim has no `init_valid_mask` callback and the
reserved-ranges read failure is hard to induce deterministically from
its swnode properties. Proof route for submitter: QEMU with a test
chip whose `init_valid_mask` returns `-EINVAL` (or reserved-ranges
read fault injection) + kmemleak/KASAN; one leaked allocation per
failed `gpiochip_add_data_with_key()`. Code-inspection proof is
complete (allocation lifetime vs error ladder), hence 3/5 despite
clunky runtime proof.

---

## 4. Unchecked `of_property_read_string_index()` → `strlen()` on uninitialised name in pin-range parsing

**Score: 3/5** (confidence 5/5, proof 2/5, impact possible crash / KMSAN uninit-use on malformed DT)

### Evidence

`drivers/gpio/gpiolib-of.c:925` declares `const char *name;`
(uninitialised). Numeric-range branch, lines 985-993:

```c
if (has_group_names) {
    of_property_read_string_index(np, group_names_propname, index, &name);
    if (strlen(name)) {          /* return ignored; name may be uninit */
```

`of_property_read_string_index()` docs (`include/linux/of.h:1325`):
"The out_string pointer is modified only if a valid string can be
decoded." On failure `name` keeps uninitialised stack garbage and
`strlen(name)` dereferences it. The special-range branch directly
below (`gpiolib-of.c:1029-1033`) does this correctly — checks `ret`
before `strlen` — proving the numeric branch is the odd one out.

### Trigger

GPIO controller node with a `gpio-ranges` list containing at least two
numeric (count != 0) ranges that fall inside this chip, plus a
`gpio-ranges-group-names` property with fewer strings than the range
index being parsed (or a non-string entry at that index). At the
out-of-range index the read fails `-ENODATA`, `name` is garbage,
`strlen()` crashes or reads arbitrary stack until a NUL. With a
registered pinctrl device for the range (`of_pinctrl_get()` at
`gpiolib-of.c:952` must succeed first).

### Fix sketch

Mirror the else-branch: capture `ret`, `break` (or return error) on
failure before touching `name`; optionally initialise `name = NULL`
and guard `strlen` — the ret check alone suffices.

```c
ret = of_property_read_string_index(np, group_names_propname, index, &name);
if (ret)
    break;
if (strlen(name)) { ... }
```

### Proof feasibility (2/5)

Needs an OF platform with a real pinctrl provider plus the malformed
`gpio-ranges`/`gpio-ranges-group-names` properties — arm64 QEMU
`virt`+PL061 alone is insufficient (`of_pinctrl_get()` defers without
a pinctrl device). A SoC-like QEMU target with combined pinctrl+gpio
or a synthetic pinctrl-single DT node would be needed; crash
determinism depends on stack garbage (KMSAN would flag the uninit use
deterministically). Static proof is conclusive.

---

## Duplicate gate (HARD GATE) — dropped as already submitted

Searched 2026-12-15 via lore.kernel.org in the real browser (webfetch
is Anubis-blocked, websearch returned HTTP 402 — see log). The
following real bugs in scope were found in-tree but **dropped** because
fixes are already submitted (several dated 2026-12-10..13, after this
tree's rc6 snapshot):

| Bug (all confirmed present in tree) | Submitted fix found | Verdict |
|---|---|---|
| `gpiod_set_array_value_complex()` fastpath missing the `BITS_TO_LONGS(ngpio) <= BITS_TO_LONGS(array_size)` guard that the get path has (`gpiolib.c:3585` vs set path `3923-3925`); gpio-sim `set_multiple` + undersized caller bitmap → OOB read | "[PATCH v3 5/9] gpiolib: Avoid undersized array bitmap in set fastpath" — Lee Jones, 2026-12-13 (also v2, v1) | **DUPE — dropped** |
| `lineinfo_changed_notify()` leaks `ctx` when `gpio_desc_to_lineinfo()` fails with `-ENODEV` (missing `kfree(ctx)`, `gpiolib-cdev.c:2605-2609`) | "[PATCH] gpio: cdev: fix memory leak in lineinfo_changed_notify" (+ replies, in gpio-fixes pull for 7.4-rc7) | **DUPE — dropped** |
| HTE ts desc leak: `hte_edge_setup()` succeeds `hte_ts_get()` but `hte_request_ts_ns()` fails; `line->edflags` not yet set so `edge_detector_stop()` never `hte_ts_put()`s (`gpiolib-cdev.c:728-735` vs `993-1001,1752`) | "[PATCH 1/6] gpiolib: cdev: release the HTE line when its request fails" — Eli Gavril, 2026-12-13 | **DUPE — dropped** |
| `gpiod_is_shared()` NULL-deref via regulator (`gpiolib.c:4227-4230` lacks VALIDATE_DESC) | "[PATCH] regulator: core: Fix NULL pointer dereference in regulator_ena_gpio_request()" — Tuo Li, 2026-12-08 | **DUPE — dropped** |
| Unsafe `gpio_device_get_chip()` derefs after `gpio_device_find()` drops SRCU (lookup paths) | "[PATCH v17 3/4] gpio: Leverage revocable for accessing struct gpio_chip" series — Tzung-Bi Shih, 2026-12-07 | **DUPE-class — dropped** |

## Rejected / unproven leads (inspected, not submitted)

- **Watched-bit leak** (`gpiolib-cdev.c:2404-2405,2445-2447`): watch
  bit set before `gpio_desc_to_lineinfo()`, cleared only on
  `copy_to_user()` failure, not on `-ENODEV`. Rejected: the only
  failure is chip vanishing, after which the fd is permanently dead
  (`gpio_ioctl` returns `-ENODEV` before reaching watch code), so the
  stuck bit is never observable. No impact.
- **`gpiod_free_commit()` with chip gone leaves REQUESTED set**
  (`gpiolib.c:2728-2757`): label *is* freed (CVE-2026-143473 fix
  present); stale flag is unobservable on a dangling chip (debugfs and
  cdev bail on NULL chip first). Rejected.
- **Sysfs `value_kn` put-before-free_irq window**
  (`gpiolib-sysfs.c:949-957`): legacy `sysfs_notify_dirent()` irq
  handler could theoretically run after `device_unregister()` frees
  the node but before `free_irq()`. kernfs nodes are RCU-freed and the
  window is sub-microsecond vs RCU grace; no deterministic trigger
  established. Rejected as unproven (needs interrupt-storm stress +
  KASAN to even attempt).
- **`gpiod_unexport()` after chip removal leaks `desc_data`**
  (`gpiolib-sysfs.c:932-934` returns early when `gdev_get_data()` is
  NULL): requires driver to violate the unexport-before-remove
  ordering; the SYSFS-flagged case is already handled by
  `gpiochip_sysfs_unregister()` (Mar 2026 stable fix in tree).
  Rejected as API misuse.
- **Reserved-range adjacent parsers** (pin-range `offset+count` int
  arithmetic in `gpiolib-of.c:978-1006`): signed-overflowy but the
  trim logic mostly clips safely; too murky vs the clean u32 wrap in
  candidate 2. Not submitted.
- **HTE clock-change shortcut** in `edge_detector_update()`
  (`gpiolib-cdev.c:1112-1122`): switching EVENT_CLOCK_HTE while
  sw-debounced returns without reconfiguring the detector. Plausible
  but entangled with Eli Gavril's Dec-13 HTE series (5/6 consolidates
  these flags) and unprovable without Tegra HTE hardware. Rejected
  (UNVERIFIED/dup-risk).
- Chardev ioctl surface (`gpiolib-cdev.c` GET_LINE/GET_VALUES/
  SET_CONFIG/lineinfo): num_lines, num_attrs, padding, mask, offsets,
  event_buffer_size all bounds-checked (`1667,1228-1244,1713,1703-1706`);
  compat layout uses `__aligned_u64` throughout. No overflow found.
  Debugfs seq (`gpiolib.c:5527-5622`) SRCU + per-desc `desc_srcu`
  handling audited clean.

## Duplicate-search log (queries + verdicts)

Method: lore.kernel.org via connected browser (200s). `websearch`
failed HTTP 402 for all queries; `webfetch` to lore/patchwork hits
Anubis bot wall; DuckDuckGo/Bing unusable; GitHub code search requires
sign-in. PatchWork: `patchwork.kernel.org/` loads but there is no
GPIO project (`/project/linux-gpio/list/` = 404, no gpio link on
project list) → PatchWork verdict **UNVERIFIED** for all candidates
(lore mirrors the mailing list where any such patch would appear).
Syzbot: `dashboard.syzbot.org/textsearch` transport/DNS failure and
`syzbot.openos.org` NXDOMAIN → **UNVERIFIED**; lore query
`syzbot gpio gpiolib` returned no relevant report. All lore verdicts
below are from the browser searches actually performed.

Candidate 1 (hog): queries `"of_gpiochip_remove_hog"`,
`"desc->hog" "to_of_node"`, `"WRITE_ONCE(desc->hog"`,
`"gpiochip_add_hog" "hog" pointer assign`,
`gpio hog "OF_RECONFIG_CHANGE_REMOVE" leak`, `"gpiod_hog" hog node`,
`"desc->hog" gpio`. Hits: 2024 v3 02/24 atomic-hog patch (verified by
opening lore message 20240208095920.8035-3: only converted existing
assignment to WRITE_ONCE — already merged, not a fix for current
loss), Mar-2026 "move hogs into GPIO core" (introduced current code) —
**no fix re-adding the assignment found → kept.**

Candidate 2 (reserved-ranges): queries
`"gpiochip_apply_reserved_ranges" overflow` (no results),
`"gpio-reserved-ranges" overflow bitmap_clear`,
`"start + count" "gc->ngpio" gpio`,
`"gpiochip_apply_reserved_ranges"`. Only stable-release mail churn —
**no duplicate → kept.**

Candidate 3 (valid_mask leak): queries `"gpiochip_init_valid_mask" leak`,
`"valid_mask" "err_remove_from_list" gpiochip`,
`gpiolib "valid_mask" free error path leak`,
`"gpiochip_free_valid_mask" leak`. No matching fix (revocable series
mention is unrelated) — **kept.**

Candidate 4 (pin-range strlen): queries
`"gpio-ranges-group-names" strlen`,
`"of_gpiochip_add_pin_range" "group" name`,
`"Group name of numeric GPIO ranges"`,
`"of_property_read_string_index" "gpio-ranges-group-names"`. Only
formatting/rename series — **no duplicate → kept.**

Gate searches that produced the DROPPED dupes:
`gpiod_set_array_value_complex BITS_TO_LONGS ngpio` (Lee Jones patch),
`"lineinfo_changed_notify"` (leak patch + rc7 pull),
`hte_edge_setup hte_ts_put gpiolib-cdev` (Eli Gavril 1/6),
`"gpiod_is_shared" NULL` (regulator patch),
`"gpio_device_get_chip" NULL deref` (no results; revocable series via
`gpiod_free_commit` query), `"gpio: cdev: fix" 2026` (also surfaced a
waitqueue-deadlock patch — current tree code already contains the
chip-check wakeup pattern, not pursued).
