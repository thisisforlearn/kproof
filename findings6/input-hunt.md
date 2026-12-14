# Input core hunt — findings6 (2026-12-14)

Scope audited (read-only): `linux/drivers/input/{input.c,evdev.c,mousedev.c,joydev.c,input-poller.c}`.
Note: there is no `input-polldev.c` in this tree; the polling support file is
`input-poller.c`, which is what was audited for that scope item.
Kernel: 7.4.0-rc6 (`linux/Makefile`), HEAD `36727e33dc6a` (2026-12-07, shallow clone).
Out-of-scope callees (`ff-core.c`, `input-compat.c`, `input-mt.c`, `uinput.c`) were read
only to confirm reachability/bounds of in-scope code; no bug below is located in them.

Method: manual re-read of all five files (ioctl dispatch and validation, event-buffer
ring accounting, connect/disconnect vs open-fd lifetimes, FF entry points), arithmetic
recomputed for the claimed overflows, then duplicate search per finalist (see
“Duplicate-search log”). No kernel files modified, nothing built or run, no
`git send-email` prepared (per standing preference, any future submission would be
plain-text copy-paste).

## Verdict summary

| # | Bug | Score /5 | Dup verdict |
|---|-----|----------|-------------|
| 1 | mousedev touchpad path: unclamped out-of-range ABS values → s32 multiplication overflow | 2 | No duplicate found on MARC mirror; lore/PatchWork/syzbot-direct UNVERIFIED |
| 2 | joydev connect: correction-coefficient derivation overflows on extreme (but valid) absinfo ranges | 2 | Adjacent submitted fix covers `joydev_correct()` only, not this derivation; direct lore/PatchWork/syzbot UNVERIFIED |
| 3 | mousedev mix device: `mousedev_mix->packet.buttons` shared across devices without synchronisation (KCSAN) | 2 | No duplicate found on MARC mirror; lore/PatchWork/syzbot-direct UNVERIFIED |
| 4 | input-poller: `poll_interval` written under `dev->mutex` but read locklessly by work/sysfs (KCSAN) | 1 | No duplicate found on MARC mirror; lore/PatchWork/syzbot-direct UNVERIFIED |

Four further candidates were confirmed in-tree and then **dropped as exact duplicates
of already-submitted patches** — see “Dropped duplicates”.

---

## 1. mousedev touchpad: raw (unclamped) ABS values overflow the relative-motion scaling

**Where:** `drivers/input/mousedev.c:122-165` (`mousedev_touchpad_event`), esp.
:135-144 (ABS_X) and :152-161 (ABS_Y); entry at :358-360; touch state at :319-344,382-391.

```c
/* mousedev.c:134-144 */
if (mousedev->touch && mousedev->pkt_count >= 2) {
    size = input_abs_get_max(dev, ABS_X) -
            input_abs_get_min(dev, ABS_X);
    if (size == 0)
        size = 256 * 2;
    tmp = ((value - fx(2)) * 256 * FRACTION_DENOM) / size;   /* :140 */
```

`value` is used **raw**: unlike the absolute-mouse sibling path
`mousedev_abs_event()` (:182 `value = clamp(value, min, max)`), the touchpad path
never clamps the reported coordinate to the device's absinfo range, and the input
core does not clamp either (`input_handle_abs_event()`, input.c:156-206, only
defuzzes/dedups). The multiplication `(value - fx(2)) * 256 * 128` is plain s32:
a delta of only ~65,536 already overflows (65536 × 32768 = 2³¹). `size` is also a
plain `max - min` s32 subtraction (:135-136, :152-153), so an absinfo range wider
than s32 (craftable, see Finding 2) overflows there before the division.

**Trigger (ioctl-created device, then event injection):** create a uinput touchpad
matching mousedev id table entry 4 (`mousedev.c:1027-1037`: EV_KEY+EV_ABS,
BTN_TOOL_FINGER, ABS_X/ABS_Y/ABS_PRESSURE/ABS_TOOL_WIDTH; sane absinfo
0..1000, fuzz/flat 0); open `/dev/input/mouse0` so the mousedev handle is open;
inject via the uinput fd: `BTN_TOUCH=1, SYN_REPORT`; `ABS_X=10, ABS_Y=10,
SYN_REPORT`; `ABS_X=11, ABS_Y=11, SYN_REPORT`; then `ABS_X=200000, SYN_REPORT`.
At the last packet `pkt_count >= 2` and `fx(2)` is the first packet's 10, so the
delta is 199990 and `199990 * 32768 = 6,553,272,320` overflows s32 (wraps to a
negative garbage timestamp-scaled delta). Verified by simulating the fx()/pkt_count
history (`:389-390` shifts `fx(0)=fx(1)` per SYN_REPORT): diff = 200000 in the
equivalent 0-based sequence. A real broken/malicious touchpad reporting
out-of-range coordinates reaches the same code without uinput. ABS_Y (`:157`) is
identical, including the unary minus applied to the product.

Impact: UBSAN signed-overflow splat; on `-fno-strict-overflow` builds a wrapped,
wild relative dx/dy fed into `mousedev_notify_readers()` (clamped only later at
 ±127 in `mousedev_packet()`, :576-580, after passing through client `pos_x/pos_y`
clamping). No memory unsafety.

**Fix sketch:** clamp `value` to `[min, max]` for the axis (as `mousedev_abs_event`
already does; ABS_Y should clamp against ABS_Y but keep the ABS_X size for scale
per the existing comment), compute `size` with `check_sub_overflow()` and fall back
to the 512 default on overflow, and/or do the scaling in s64 and saturate
`packet.dx/dy` before narrowing to `int`.

**Score: 2/5.** Code-certain, one-function fix, and the missing clamp is visibly
inconsistent with the sibling path. Capped at 2 because reachability needs a
touchpad-class device (uinput creator or broken hardware — both already privileged
to inject input) and the effect is a UBSAN splat/wrong motion, not corruption.
Proof is nevertheless easy: QEMU + a short uinput script as above under
UBSAN+MOUSEDEV.

---

## 2. joydev connect: check-correction coefficients overflow on extreme absinfo ranges

**Where:** `drivers/input/joydev.c:967-986` (`joydev_connect` coefficient derivation),
in particular :976 `(max + min) / 2`, :977-978 `t ∓ flat`, :980-981
`(max - min) / 2 - 2 * flat`; the resulting `coef[0..3]` (s32 fields,
`include/uapi/linux/joystick.h:76-80`) are consumed by `joydev_correct()` (:68-86)
on every axis event and every `JSIOCSCORR` refresh (:549-552).

All four derivations are plain s32 arithmetic on device-supplied absinfo
(`input_abs_get_max/min/flat`). Ranges that pass uinput's own validation
(`uinput_validate_absinfo()`: `max >= min`, and `flat <= max-min` when the range
itself doesn't overflow — uinput.c:419-456, read as reachability evidence) still
overflow here:

**Trigger:** on `/dev/uinput`, set EV_ABS + ABS_X bit, `UI_ABS_SETUP` ABS_X with
`minimum=1500000000, maximum=2100000000, flat=600000000, fuzz=0`, then
`UI_DEV_CREATE`. Validation passes (range = 600,000,000, flat equals it), the
device registers, joydev attaches (joydev id entry 1, `joydev.c:1028-1033`;
not blacklisted, not an absolute mouse), and `joydev_connect()` computes
`(2100000000 + 1500000000) / 2` — 3,600,000,000 overflows s32 at :976 before any
`/dev/js*` open. UBSAN splat during device creation; coefficients are then
garbage for the life of the device. (A negative-side variant overflows :980
`max - min` instead.)

This is a *residual* next to a submitted patch, not a duplicate of it: the
submitted `[PATCH v3] Input: joydev - avoid signed overflow in the broken-axis
correction` (Guanglei Zhu, 2026-11-04; read in full) rewrites only
`joydev_correct()`; it does not touch the connect-time derivation at :967-986.
Once that patch lands, the s64 fix inside `joydev_correct()` will faithfully
consume the already-wrapped coefficients produced here.

**Fix sketch:** derive in s64 (`t`, range and flat promoted), clamp each stored
coefficient to the s32 field range, and fall back to `JS_CORR_NONE` for a given
axis when the range does not fit — mirroring the existing
`max == min → JS_CORR_NONE` guard at :969-972.

**Score: 2/5.** Deterministic trigger (device creation ioctl, no race, no event
injection needed) and a small fix in the same file the submitted v3 touches, so it
can ride along or follow it. Capped at 2: needs uinput-creation privilege (or a
host/virtio device advertising absurd abs ranges) and impact is UBSAN + wrong
axis scaling, not memory corruption.

---

## 3. mousedev mix (`/dev/input/mice`): shared buttons word raced across devices

**Where:** `drivers/input/mousedev.c:252-258` (`mousedev_key_event` writes both the
per-device packet and `mousedev_mix->packet.buttons`), :330-336 (tap emulation
toggles mix bit 0 around two notify calls), :276/:300 (`mousedev_notify_readers()`
reads `mousedev->packet.buttons` — i.e. the mix word when notifying mix readers),
:393-394 (every device's SYN_REPORT notifies mix readers with its own packet).

Per-device packets are written under that device's input-`event_lock` (input core
serialises events per `input_dev` only). The mix aggregator has no lock of its
own: two mousedev devices' `EV_KEY`/`EV_SYN` handling runs concurrently on
different CPUs and both do set/clear-bit on `mousedev_mix->packet.buttons`
(atomic bitops, so no lost update) while mix-reader notification plain-reads the
word at :276 and :300. That is a KCSAN-reportable data race (plain read vs atomic
RMW write), and semantically a button change from device B landing inside device
A's tap-toggle window (:330-336) is folded into A's tap packet in the mix stream.

**Trigger:** two mousedev-class devices (e.g. two uinput mice created via
`UI_DEV_CREATE`, or a real mouse plus a virtual one), a reader open on
`/dev/input/mice` (or `/dev/psaux` with `CONFIG_INPUT_MOUSEDEV_PSAUX`), and two
threads injecting alternating BTN_LEFT/BTN_RIGHT press/release packets
(`EV_KEY` + `EV_SYN_REPORT` via the uinput fds) — KCSAN build reports the race on
`packet.buttons`; the tap path (BTN_TOUCH tap on a muxed touchpad, :322-336)
widens the window.

**Fix sketch:** snapshot the mix buttons word with `READ_ONCE()` in
`mousedev_notify_readers()` and serialise the tap toggle (set, notify, clear, and
the key-event mix update) with a small spinlock on `struct mousedev` (the mix
device), taken in `mousedev_key_event()`/`mousedev_touchpad_touch()` around the
mix-word access only. No sleeping locks — event path is atomic-context.

**Score: 2/5.** Real race, small fix, but consequence is a KCSAN splat plus
occasionally merged button state in the legacy mix stream — no corruption, and
the atomic bitops prevent lost updates. Proof needs a KCSAN kernel and
concurrent injection on two devices; feasible in QEMU with two uinput mice, but
non-deterministic, which keeps it at 2.

---

## 4. input-poller: `poll_interval` written under mutex, read locklessly by work and sysfs

**Where:** `drivers/input/input-poller.c:31` (work requeue reads
`poller->poll_interval`), :58 (`input_dev_poller_start`), :127-144 (exported getter
and sysfs show), versus the writer at :160-175 (`input_dev_set_poll_interval`
validates against min/max locklessly, then writes `poll_interval` at :168 under
`guard(mutex)(&input->mutex)` and cancels/requeues the work).

The delayed-work callback (`input_dev_poller_work()`, :38-45) reads
`poll_interval` on every cycle with no lock and no `READ_ONCE`, while a root
sysfs write to the `poll` attribute (0644, :179-180) writes it under
`input->mutex`. Sequence for the race: work is inside `poller->poll()` (CPU 0),
store thread writes the new interval and enters `cancel_delayed_work_sync()`
(CPU 1, :166-173); the work then reaches `input_dev_poller_queue_work()` and reads
the field concurrently with the write that the not-yet-returned cancel is waiting
on. Sysfs show (`:144`) and `input_get_poll_interval()` (:127-133) have the same
unlocked-read pairing. (The min/max *driver* setters at :113-125 are init-time
only and are not claimed; the store's pre-mutex min/max reads at :160-164 are
included in the fix sketch for completeness.)

**Trigger:** a polled input device opened (work running), root thread looping
`echo <in-range> > .../poll` on the sysfs attribute, KCSAN kernel. Root-only
(0644 attr) and the value is a single aligned `unsigned int`, so in practice no
torn read — this is a KCSAN-cleanliness/correctness-of-synchronisation bug, not a
memory-safety bug. Proof feasibility is the limiting factor: needs a polled
device under QEMU (e.g. `adc-joystick`/`gpio-keys-polled` via a test platform
device, or a small test module using `input_setup_polling()`) plus a KCSAN build
and iteration.

**Fix sketch:** use `READ_ONCE()`/`WRITE_ONCE()` accessors for `poll_interval`
(and move the store's min/max validation under the mutex it already takes), or
read the interval under `input->mutex` in the work — the former is preferable
since the work must not take the mutex that the store holds across
`cancel_delayed_work_sync()`.

**Score: 1/5.** Genuine missing synchronisation with an obvious one-line-class
fix, but benign in effect (single-word aligned field, root-only writer) and the
KCSAN proof is the most elaborate of the four. Included for completeness as the
lowest-ranked finding.

---

## Dropped duplicates (confirmed in-tree, already submitted — NOT claimed)

1. **joydev legacy-read undefined shift** (`joydev.c:356-357`,
   `(abs/256+128) >> glue.JS_CORR.x/y` with `x/y` copied unvalidated by
   `JS_SET_CAL`/`JS_SET_ALL`). Exact duplicate of “[PATCH v2] Input: joydev - avoid
   an undefined shift in the legacy 0x read”, Guanglei Zhu, 2026-11-04
   (Message-ID `20261104030708.791730-1-zhugl3@xiaopeng.com`; clamps the shift
   count to 0..31 at the use site). Read in full. **Dropped.**
2. **joydev `joydev_correct()` signed overflow** (`joydev.c:76-78`, user-supplied
   coefficients via `JSIOCSCORR`). Exact duplicate of “[PATCH v3] Input: joydev -
   avoid signed overflow in the broken-axis correction”, Guanglei Zhu,
   2026-11-04 (Message-ID `20261104055058.854710-1-zhugl3@xiaopeng.com`; computes
   in s64 and clamps once; reviewed on-thread by Dmitry Torokhov).
   Finding 2 above is only the connect-time derivation that this diff does not
   touch. **Dropped as claimed; derivation residual kept.**
3. **`input_defuzz_abs_event()` overflow via `EVIOCSABS` fuzz** (input.c:71-85,
   extreme `fuzz` set by EVIOCSABS at evdev.c:1225-1254, reached by injecting an
   ABS event). Same trigger/subject as “[PATCH] driver: input: fix UBSAN warning
   in input_defuzz_abs_event”, liujian, 2018-11-02 (syzkaller report in-thread;
   Dmitry Torokhov queried the 32-bit `long` cast and the thread stalled — the
   code at HEAD is still unfixed). Re-submitting the arithmetic fix, or an
   EVIOCSABS-validation variant on the identical trigger, would collide with that
   thread. **Dropped per hard gate** (a revival must address the 32-bit objection
   first).
4. **evdev `packet_head` data race in `evdev_read()`/`evdev_poll()`**
   (lockless reads vs `__pass_event()` writes). Exact duplicate of
   “[PATCH] Input: evdev: fix data race in evdev_read() and evdev_poll()”, Osama
   Abdelkader, 2026-02-08 (KCSAN/syzbot `extid=1b327485934adf39955b`; protects the
   reads with `buffer_lock`). Read in full (diff touches only those reads, so the
   separate `clk_type` read at evdev.c:261 is not claimed here either — same
   pending-patch area). **Dropped.**
5. **EVIOCSFF errno mapping** (evdev.c:1182-1184 returns `-EFAULT` for
   `input_ff_effect_from_user()` size errors). Already the subject of “[PATCH v2
   1/2] Input: evdev: propagate EVIOCSFF copy errors correctly”, Iván Ezequiel
   Rodriguez, 2026-08-31. Read in full; cosmetic errno only and not claimed.

## Areas checked and found sound (no claim)

- **EVIOCGMTSLOTS size accounting** (evdev.c:922-944): `max_slots = (size - 4) / 4`
  with `size < 4` underflows `size_t`, but on 64-bit the value truncates to
  `int -1` (verified: sizes 0-3 all give -1), so the loop is skipped and 0 is
  returned — no kernel-memory write. On 32-bit it yields a large positive bound,
  writes are capped by `mt->num_slots` (≤1024 via `input_mt_init_slots`) through
  `put_user()` into the caller's own VMA only. Ugly but no kernel OOB; not claimed
  (a `size < sizeof(__u32)` early return would still be a fine opportunistic
  cleanup).
- **EVIOCGABS/EVIOCSABS and EVIOCGBIT index masking** (evdev.c:1200-1256, :781-803):
  `_IOC_NR & ~ABS_MAX` / `& ~EV_MAX` range checks bound `t` to the absinfo array
  and type to the switch with `-EINVAL` default; `ABS_MT_SLOT` is rejected for
  writes (:1242). Sound as far as indexing goes (value-range issues are Findings
  2 / dropped #3).
- **evdev ring accounting** (`__pass_event` :217-245, `__evdev_flush_queue`
  :104-144, `__evdev_queue_syn_dropped` :146-166): bufsize is a power of two ≥ 64
  (`evdev_compute_buffer_size` :457-464; hint is bounded in practice — MT slots
  capped at 1024, tracking-id estimate clamped 2..32 at input.c:2207-2210), the
  full-buffer case retains SYN_DROPPED + newest event, and `packet_head` gating
  of reads is consistent.
- **Disconnect vs open fds** (evdev/mousedev/joydev): the `cdev` parent reference
  keeps the handler struct alive while fds are open; client lists are RCU with
  `synchronize_rcu()` on detach; `*_close_device()`'s `exist && !--open`
  short-circuit prevents a second `input_close_device()` after cleanup has
  closed the handle (evdev.c:405-413, mousedev.c:439-447, joydev.c:218-226);
  mousedev mix-list `get_device()`/`put_device()` pairing (:951/:971) and
  connect-error destroy path (:985-989) balance.
- **joydev axis/button remap validation** (joydev.c:444-507): entries used for
  `absmap[]`/`keymap[]` indexing are validated (`<= ABS_MAX`, `BTN_MISC..
  KEY_MAX`) for `i < nabs/nkey`; over-long tails beyond nabs/nkey are stored but
  never used as indexes (loops at :191, :304, :355, :467, :501 are all bounded by
  nabs/nkey), and stale `absmap` values left by a partial remap are always
  `< nabs`. Semantic slot duplication on remap is possible but bounded — not
  claimed.
- **Force feedback entry points in scope**: EVIOCSFF size is exactly checked by
  `input_ff_effect_from_user()` before upload; EVIOCGEFFECTS' `dev->ff` deref
  (evdev.c:1083-1084) has no reachable NULL path found (`input_ff_create()` sets
  evbit+ff together, `input_ff_destroy()` clears evbit first, uinput rejects
  EV_FF without `ff_effects_max`); EVIOCRMFF id bounds are enforced in
  `check_effect_access()`. The `put_user(effect.id)` failure-after-upload case
  (evdev.c:1190) only orphans the caller's own effect until fd close flush —
  self-DoS, not claimed.
- **input.c `vals[]` accounting** (`input_event_dispose` :318-356): the
  `num_vals >= max_vals - 2` flush trigger keeps the SLOT+event (+synthetic SYN)
  sequence in bounds, including the direct dispose calls from
  `input_set_keycode()` (:1004-1007); autorepeat/keycode index paths are
  range-checked (`is_event_supported`, `keycode > KEY_MAX` rejection at :975).
- **input-poller lifetimes**: work is cancelled synchronously on close/inhibit
  (input.c:709-710, :1798-1799) and sysfs getters assume `poller != NULL` only
  behind `input_poller_attrs_visible` (:202-209) with the poller freed in device
  release (:1641) after `device_del` — no NULL-deref claim (Finding 4 is only the
  interval synchronisation).

## Duplicate-search log (hard gate)

Direct `lore.kernel.org`/`patchwork.kernel.org` results via the `websearch` tool
failed HTTP 402 on every query this run, and no direct lore/PatchWork/syzbot
verification is claimed: **lore/PatchWork/syzbot-direct are UNVERIFIED for every
entry.** Searches were run against the MARC mirror (`marc.info`, subject search
`q=t&s=…` over linux-input/linux-kernel/git-commits-head/linux-stable-commits)
and full message diffs were read wherever a hit was relevant. Exact queries:

1. Finding 1 (mousedev touchpad overflow)
   - `mousedev_touchpad_event+overflow`, `mousedev+overflow`,
     `mousedev+signed+overflow`, `mousedev_abs_event`, `mousedev_touchpad` —
     no relevant hits (only ancient touchpad-feature posts).
   - `KCSAN+mousedev`, `mousedev_mix` — *No hits found* (Finding 3).
   - Verdict: no duplicate found on the mirror; UNVERIFIED direct.
2. Finding 2 (joydev connect coefficients)
   - `joydev` (subject) surfaced the two Nov-2026 Guanglei Zhu patches at the top;
     both were read in full (above). The v3 overflow diff touches only
     `joydev_correct()` — the :967-986 derivation is untouched, so the residual
     stands. `joydev_connect+coef`, `joydev+overflow+connect` — *No hits found*.
   - Verdict: adjacent submitted fix, this derivation unaddressed; UNVERIFIED direct.
3. Findings 1/3 area (evdev races/FF)
   - `evdev` (subject) and `evdev+overflow`, `evdev+race`, `EVIOCSFF`,
     `EVIOCGMTSLOTS` — hits read in full where relevant: the Osama Abdelkader
     `packet_head` race patch (2026-02-08, dropped #4), the Iván Ezequiel
     Rodriguez EVIOCSFF errno patch (2026-08-31, dropped #5), plus merged history
     (EVIOCSABS partial-copy zeroing, info-leak and type-index sanitisation
     CVEs) that does not cover Findings 1-4. `EVIOCSABS` subject search confirmed
     no validation patch (only the merged partial-copy zeroing commits).
4. Finding 4 (input-poller)
   - `input-poller`, `input_poll+interval+race`, `input-poller+poll_interval` —
     only an old precision discussion thread; no fix. *No hits found* for the
     race queries.
   - Verdict: no duplicate found on the mirror; UNVERIFIED direct.
5. Dropped duplicates'
   - `joydev` subject search (hits 1-5 are the Zhu v2/v3 shift and overflow
     threads); `input_defuzz_abs_event` (2018 liujian thread, Dmitry's 32-bit
     objection — read in full); `evdev+data+race+read` (Abdelkader patch, read in
     full). All dropped from the claimed set.
