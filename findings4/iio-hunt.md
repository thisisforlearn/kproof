# kproof — drivers/iio sysfs surface hunt

Date: 2026-12-11. Tree: `D:\bugs-in-linux\linux`, 7.4-rc6 (shallow snapshot).
Scope read in full: `drivers/iio/industrialio-*.c` (core, buffer, trigger,
event, sw-device/trigger, triggered-event), `drivers/iio/dummy/`,
`include/linux/iio/{iio,trigger,trigger_consumer,buffer_impl,sw_device}.h`,
plus `drivers/iio/buffer/kfifo_buf.c` for the dummy's buffer backend.

Method: read whole sysfs store/show handlers and their callees first;
discarded candidates that self-checking disproved (see "Rejected" below);
duplicate-checked every finalist before inclusion.

Duplicate-check sources and limits:

- lore.kernel.org is behind an Anubis bot check and the built-in web
  search returned HTTP 402, so lore was searched via the MARC
  linux-iio mirror (subject and body searches, quoted below per item).
- Current upstream master files were fetched from
  raw.githubusercontent.com/torvalds/linux/master and diffed by eye
  against this tree: all three finalists are byte-identical upstream,
  i.e. unfixed there.
- syzbot: `syzkaller.appspot.com/buglist?manager=ci-upstream` open-bug
  first page contains no iio/dummy titles; the dashboard exposes no
  usable title filter, so this is a spot check, not exhaustive.
- Local `findings/`, `findings2/`, `findings3/`, `patches/`: no hits for
  `current_trigger`, `str_to_fixpoint`, `evgen_poke` (grep, 2026-12-11).

## Finalist 1 — `current_trigger_show()` dereferences `indio_dev->trig` with no lock and no reference

Mergeability: 3/5. Benefit: robustness (UAF, Cc: stable material).

### Evidence

`drivers/iio/industrialio-trigger.c:414-422`:

```c
static ssize_t current_trigger_show(...)
{
	struct iio_dev *indio_dev = dev_to_iio_dev(dev);

	if (indio_dev->trig)
		return sysfs_emit(buf, "%s\n", indio_dev->trig->name);
	return 0;
}
```

No `mlock`, no `iio_trigger_get()`. The only lifetimes keeping
`trig`/`trig->name` alive are the consumer reference owned by
`indio_dev->trig` itself and the trigger driver's allocation reference.
`current_trigger_store()` (`industrialio-trigger.c:438-493`) swaps
`indio_dev->trig` and drops the old reference with `iio_trigger_put()`
(lines 473-480; `iio_trigger_put` at `include/linux/iio/trigger.h:87-91`
does `module_put` + `put_device`). `iio_trig_release()`
(`industrialio-trigger.c:507-530`) frees the object and the name
(`kfree(trig->name)` line 528) when the device refcount reaches zero.
A software trigger removed via configfs drops its allocation reference
independently (`iio_sw_trigger_destroy`, `industrialio-sw-trigger.c:123-130`),
so the consumer put in a concurrent store can be the last put.

This is the residual half of the store/store race: Yu Zhang's
"[PATCH v3] iio: trigger: fix use-after-free in current_trigger_store()
on concurrent writers" (2026-11-09, Message-ID
20261109095728.59024-1-yuz08559@gmail.com; applied to fixes-togreg per
Jonathan Cameron 2026-11-29 and listed in the 2026-12-08
"IIO: 2nd set of fixes for 7.4" pull) makes the *store* hold `mlock`
across the swap, but its diff leaves `current_trigger_show()` untouched
(the show function appears unchanged in the v3 context lines).
Jonathan Cameron's "[PATCH 03/15] iio: core: allow writing the current
trigger when it is immutable" (2026-11-30) also does not touch show.
A MARC subject search for `current_trigger_show` returns only the Yu
thread. The reader in show is therefore still unserialised against the
(mnow-fixed) store's put and against trigger removal — worth a small
follow-up patch, ideally against fixes-togreg on top of Yu's.

### Guest trigger (sysfs writes sequence)

Config: `CONFIG_IIO_SIMPLE_DUMMY{,_BUFFER,_EVENTS}=y`, evgen loaded,
two software triggers created via configfs
(`/sys/kernel/config/iio/triggers/hrtimer/trigger0`, `trigger1`, or the
loop trigger), one dummy device via
`/sys/kernel/config/iio/devices/dummy/dummy0`.

Three threads on `/sys/bus/iio/devices/iio:deviceN` (and configfs):

1. loop: `cat trigger/current_trigger`
2. loop: alternate the two trigger names into
   `trigger/current_trigger` (`echo trigger0 > ...`, `echo trigger1 > ...`)
   and occasionally an empty write (clears, `trig = NULL` path at
   `industrialio-trigger.c:455,473`)
3. loop: remove/recreate one software trigger in configfs
   (`rmdir .../triggers/hrtimer/trigger0`), which unregisters and frees
   it once the consumer reference is dropped by thread 2

### Expected signature

KASAN slab-use-after-free in `current_trigger_show` /
`sysfs_emit("%s", trig->name)` (or in the `strcmp` paths through
`__iio_trigger_find_by_name` if reuse has occurred), freed by
`iio_trig_release` (`kfree(trig->name)`, `industrialio-trigger.c:528`),
allocated by `__iio_trigger_alloc`. Without thread 3 the object usually
survives on the allocation reference, so show prints a stale but valid
name — the removal thread is what makes it a UAF.

### Fix sketch

Hold `mlock` across the read+emit in show, matching the store side:

```c
guard(mutex)(&iio_dev_opaque->mlock);
if (indio_dev->trig)
	return sysfs_emit(buf, "%s\n", indio_dev->trig->name);
return 0;
```

Soundness: while show holds `mlock`, the store cannot swap+put, so the
consumer reference keeps the trigger alive even if the trigger driver
concurrently drops its allocation reference; if show runs after a swap
it reads the new trigger under the same lock. `sysfs_emit` may sleep, so
a mutex (not a spinlock) is correct here. Alternative: take a device
reference under the same lock and `put_device` after emitting; the guard
version is smaller.

## Finalist 2 — iio_simple_dummy: several state fields written/read without `st->lock` (KCSAN data races)

Mergeability: 3/5. Benefit: robustness of the reference/test driver
(KCSAN-clean under the configurations syzbot and testers actually run;
the dummy is the template vendors copy).

### Evidence

The dummy state has a dedicated `struct mutex lock`
(`drivers/iio/dummy/iio_simple_dummy.h:37`, "lock to ensure state is
consistent") and most accessors take it — but not these:

- Write side, no lock: `IIO_CHAN_INFO_PROCESSED` activity values
  (`iio_simple_dummy.c:469-483`, assignments at 476/479) and
  `IIO_CHAN_INFO_CALIBHEIGHT` (`iio_simple_dummy.c:515-522`, assignment
  at 518). Neighbouring branches in the same function *do* lock
  (dac 454, steps 465, calibscale 489, calibbias 501, enable 508).
- Read side, locked: activity via `__iio_dummy_read_processed`
  (`iio_simple_dummy.c:302-327`, `guard(mutex)` at 308) and calibheight
  (`iio_simple_dummy.c:410-419`, lock at 411) — paired with the unlocked
  writes above.
- Event config/value accessors take no lock at all:
  `iio_simple_dummy_read_event_config` (`iio_simple_dummy_events.c:30-38`),
  `..._write_event_config` (52-100), `..._read_event_value` (118-130),
  `..._write_event_value` (142-154) — all plain `st->event_{en,val}`
  accesses. These are called from core sysfs stores
  `iio_ev_state_store`/`iio_ev_value_store`
  (`drivers/iio/industrialio-event.c:276-367`), which take no lock.
- The threaded-IRQ event handler reads the same fields unlocked:
  `st->activity_running > st->event_val` (`iio_simple_dummy_events.c:192`)
  and `st->activity_walking < st->event_val` (line 201). The handler is
  the threaded half of `request_threaded_irq(..., IRQF_ONESHOT)`
  (line 247-252), i.e. sleepable context, so taking `st->lock` is legal.

(The hard-IRQ primary `iio_simple_dummy_get_timestamp`, lines 156-163,
writes `event_timestamp` without the lock; that one is safe to leave —
`IRQF_ONESHOT` masks the line while the thread runs, so primary and
thread cannot be concurrent for the same IRQ.)

No MARC hits for a dummy locking/KCSAN fix (subject searches
`KCSAN iio_simple_dummy`, `dummy race`, `activity_running` return only
unrelated driver work; last dummy locking work is David Lechner's 2024
automatic-lock conversion, which left the sites above).

### Guest trigger (sysfs writes sequence)

Config as in Finalist 1, plus `CONFIG_KCSAN=y` guest. Dummy device
created via configfs; evgen slot 0 (first dummy allocated).

- Writer thread: loop writing `in_activity_running_input`
  (`IIO_CHAN_INFO_PROCESSED`, `industrialio-core.c:173`),
  `in_steps_calibheight` (`IIO_CHAN_INFO_CALIBHEIGHT`, shared-by-type),
  `events/in_voltage0_thresh_rising_value` and
  `events/in_voltage0_thresh_rising_en` (core event sysfs,
  `industrialio-event.c:414-435`).
- Reader thread: loop reading the same four attributes.
- Poker thread: loop `echo 1 > /sys/bus/iio/devices/iio_evgen/poke_ev0`
  then `echo 2 > ...` (reg_data 1/2 drives the handler paths at
  `iio_simple_dummy_events.c:191-208` that read activity/event_val).

All sysfs stores to the same attribute via different open file
descriptors execute concurrently (no kernfs serialisation), and the
poke-driven threaded handler runs on another CPU.

### Expected signature

`BUG: KCSAN: data-race in iio_dummy_write_raw` (write at
`iio_simple_dummy.c:476/479/518` vs read in `__iio_dummy_read_processed`
or `iio_dummy_read_raw` CALIBHEIGHT), and
`data-race in iio_simple_dummy_write_event_value /
iio_simple_dummy_event_handler` on `event_val`/`activity_*`.
No memory corruption (aligned int/bool), hence robustness/KCSAN-noise
grade rather than a crash — but this is exactly the configuration in
which syzbot exercises the dummy driver.

### Fix sketch

Consistent `guard(mutex)(&st->lock)` (or `scoped_guard` in the switch
branches) at: activity assignments in `iio_dummy_write_raw`,
`CALIBHEIGHT` assignment, all four event config/value accessors, and
around the activity/event_val comparisons in
`iio_simple_dummy_event_handler` (copy to locals under the lock, then
act). No behavioural change; clamping of activity (0..100) stays
outside/inside the guard as convenient.

## Finalist 3 — iio_dummy_evgen: `poke_ev*` store writes regs unlocked, races the IRQ handler, and mutates state before checking the IRQ exists

Mergeability: 2/5. Benefit: robustness (KCSAN + torn reg_id/reg_data
pair delivered to the dummy event handler; keeps test-driver runs
deterministic).

### Evidence

`drivers/iio/dummy/iio_dummy_evgen.c:133-155`:

```c
ret = kstrtoul(buf, 10, &event);
...
iio_evgen->regs[this_attr->address].reg_id   = this_attr->address;
iio_evgen->regs[this_attr->address].reg_data = event;

irq = irq_find_mapping(iio_evgen->irq_sim_domain, this_attr->address);
ret = irq_set_irqchip_state(irq, IRQCHIP_STATE_PENDING, true);
```

- The evgen has a mutex (`iio_dummy_evgen.lock`, line 38) used by
  `iio_dummy_evgen_get_irq` (80) and `..._release_irq` (106) — but
  `iio_evgen_poke` never takes it, and the consumer side cannot either:
  the dummy handler dereferences the raw `st->regs` pointer
  (`iio_simple_dummy_events.c:180-183` dev_dbg of `reg_id`/`reg_data`,
  `switch (st->regs->reg_data)`), set once in
  `iio_simple_dummy_events_register` (line 245) via
  `iio_dummy_evgen_get_regs`.
- Two concurrent pokes to the same `poke_evN` (different fds) can
  interleave the two-field write; a poke can also land while the
  threaded handler from a previous poke is still reading the pair,
  giving a torn (reg_id, reg_data) and a KCSAN race report
  (poke write vs handler read).
- If the slot has no mapping (poke_ev9 with fewer than 10 dummy
  devices, or after `irq_dispose_mapping` in release), the regs are
  still written and only then does `irq_find_mapping` return 0;
  `irq_set_irqchip_state(0, ...)` returns `-EINVAL`
  (`kernel/irq/manage.c:2785-2789`, verified in this tree), so the
  store fails *after* mutating evgen state. There is no `!irq` check.
- Related latent hole in the same file, not chosen as the headline
  because it needs allocation failure rather than sysfs input:
  `iio_dummy_evgen_get_irq` marks `inuse[i]=true` and breaks even if
  `irq_create_mapping` returns 0 (lines 83-85), and
  `iio_dummy_evgen_get_regs` then dereferences
  `irq_get_irq_data(0)` (lines 113-118) — include the `!ret`/NULL
  checks in the same patch if the maintainer wants them.

MARC searches (`evgen poke`, `iio_dummy_evgen`) show no poke-locking
work; upstream master is identical for this file.

### Guest trigger (sysfs writes sequence)

Config as in Finalist 2 (evgen module loaded, at least one dummy).

- Thread A: `for ((;;)); do echo 1 > /sys/bus/iio/devices/iio_evgen/poke_ev0; done`
- Thread B: same with `echo 2`, `echo 3`
- Reader (optional): open the dummy's event chrdev
  (`IIO_GET_EVENT_FD_IOCTL` on `/dev/iio:deviceN`) and read events;
  even without a reader the threaded handler runs and reads regs.

And the simple deterministic half: with only one dummy device,
`echo 1 > .../iio_evgen/poke_ev9` returns `-EINVAL` yet leaves
`regs[9]` written (observable only via the side effect / KCSAN).

### Expected signature

`BUG: KCSAN: data-race in iio_evgen_poke` vs
`iio_simple_dummy_event_handler` on `regs[N].reg_{id,data}`; torn-pair
symptom is a dev_dbg line whose `id` and the `switch`ed `reg_data`
(e.g. event code pushed differs from the logged id) — visible with
`dynamic_debug` on the dummy driver. Secondary: `-EINVAL` store to
unmapped `poke_evN` after state mutation.

### Fix sketch

Serialise producers and the consumer snapshot with the existing lock:

- `iio_evgen_poke`: take `iio_evgen->lock` (guard), first
  `irq = irq_find_mapping(...)`; if `!irq` return `-ENODEV` *before*
  touching regs; write regs and set pending while holding the lock.
- Consumer: stop dereferencing `st->regs` in the handler; add a small
  exported helper in evgen, e.g.
  `iio_dummy_evgen_read_regs(irq, &id, &data)` that takes the same lock
  and copies both fields, and use it in
  `iio_simple_dummy_event_handler` (threaded context, mutex OK).
  `st->regs`/`iio_dummy_evgen_get_regs` can then go away or stay for
  compat. Also add the `irq_create_mapping` failure check in
  `iio_dummy_evgen_get_irq` while there.

## Rejected (already submitted, unreachable, or disproved on re-reading)

- **`current_trigger_store()` unlocked swap (store/store and
  store/buffer-enable UAF)** — real, and exactly as severe as first
  read (`industrialio-trigger.c:438-493`: checks under a scoped guard,
  then unlocked `oldtrig` read, `indio_dev->trig` write and double-put;
  demonstrable KASAN refcount/UAF with two writers on an iio_dummy).
  **Already submitted**: Yu Zhang v3 2026-11-09 (see Finalist 1),
  applied to fixes-togreg, in the 2026-12-08 fixes pull. Excluded.
- **`__iio_str_to_fixpoint()` signed-overflow on long digit strings**
  (`industrialio-core.c:1008-1066`, `i = i*10 + digit` unchecked;
  reachable via any writable fixed-point channel attribute and via
  `iio_ev_value_store`). **Already submitted twice over**: Arnav Kapoor
  "[PATCH v2] iio: core: fix signed integer overflow in
  iio_str_to_fixpoint()" 2026-10-22 (check_mul/add_overflow, `-ERANGE`;
  Jonathan Cameron replied 2026-11-01) and Rodrigo Alencar's
  e-notation series "[PATCH v6 6/7] iio: core: use kstrtodec64() to
  parse fixed-point values" 2026-11-14, which replaces the parser
  wholesale (its diff context already contains Arnav's overflow fix,
  so the two are stacked/sequential). The sign-only/empty-string
  acceptance of the old parser is likewise covered by the replacement.
  Excluded. Residual note: Arnav's patch and Rodrigo's both leave the
  *fractional* accumulation as-is on the argument that in-tree
  `fract_mult ≤ 10^8` bounds it (verified: all in-tree callers use
  ≤100000000, `f ≤ 999999990`) — no separate fractional-overflow bug.
- **Dummy sw-device leak on configfs rmdir** (`iio_simple_dummy.c:26-28`
  type has no release; probe allocates `swd` at line 591, remove frees
  only `indio_dev`). Real (192-byte leak per mkdir/rmdir, kmemleak).
  **Already submitted**: Lin Tzu Yang "[PATCH] iio: dummy: free the sw
  device on configfs release" 2026-12-02 (Message-ID
  20261202101313.944902-1), reviewed by Jonathan Cameron 2026-12-06.
  Excluded. (Checked the interplay: the patch's release callback would
  not double-free the probe error path at line 674, because
  `config_group_init_type_name` runs only on the success path, line 662.)
- **Buffer demux timestamp offset / bounce-buffer UAF / DMA-BUF fence
  and attachment lifetimes** (`industrialio-buffer.c` demux and dmabuf
  sections) — all in the 2026-12-08 fixes pull ("use cached timestamp
  offset in demux", "fix bounce buffer use-after-free on unregister",
  "hold a reference while DMA-BUF is attached", "let the block keep its
  DMA fence"). Also not reachable with the dummy (kfifo has no dmabuf
  ops, `iio_buffer_attach_dmabuf` returns `-EPERM` for it). Excluded.
- **`iio_device_buffer_getfd()` negative index**
  (`industrialio-buffer.c:2042-2058`) — looks like unchecked
  `attached_buffers[idx]`, but `attached_buffers_cnt` is
  `unsigned int` (`iio-opaque.h:55`), so a negative `idx` converts to a
  huge unsigned and fails the `idx >= cnt` check with `-ENODEV`.
  Disproved.
- **`iio_trigger_detach_poll_func()` with `pf->irq == 0`** would do
  `clear_bit(0 - trig->subirq_base, pool)` (negative index,
  `industrialio-trigger.c:266-270,332-353`) and an unbalanced
  `module_put`. Unreachable in-tree: the only
  `INDIO_EVENT_TRIGGERED` user via `iio_triggered_event_setup` is
  hi8435, which never presets `indio_dev->trig`, so the first store's
  `oldtrig` is NULL and detach is skipped; after a store attaches,
  later detaches are paired. Immutable-trigger devices (dln2-adc,
  lmp91000) are rejected with `-EPERM` before any swap. Latent API
  footgun only — a defensive `if (!pf->irq) return 0;` guard is
  reasonable hardening but not guest-triggerable today.
- **`length` sysfs show wraps for values > INT_MAX**
  (`length_show`, `industrialio-buffer.c:696-702`, prints `buffer->length`
  with `%d` while `watermark_show` correctly uses `%u`): writing
  `3000000000` to `buffer/length` reads back negative. Cosmetic;
  the subsequent enable fails cleanly in kfifo's overflow guard
  (`kfifo_buf.c:35-36`). Not proposed — below the mergeability bar
  alone, worth folding into any future length_store cleanup.
- **Buffer sysfs show/store lock asymmetry** (`length_show`,
  `watermark_show`, `enable_show`, `iio_scan_el_show` read unlocked
  while stores take `mlock` and reject `-EBUSY` while active): benign
  aligned-word races, no torn-value consequence beyond KCSAN noise;
  stores themselves are correctly serialised against enable/disable.
  Not proposed.
- **Dummy buffer handler `fakedata[j]` indexing**
  (`iio_simple_dummy_buffer.c:83-84`) — checked: timestamp scan index 4
  is *not* in `active_scan_mask` (timestamp enable is the separate
  `scan_timestamp` bool, `industrialio-buffer.c:615-637,987`), and the
  four data channels are indices 0-3 (`iio_simple_dummy.h:105-110`), so
  no OOB. Disproved.
