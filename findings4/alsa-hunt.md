# ALSA dummy + core PCM/ioctl hunt (2026-12-11)

Scope read in full/relevant parts: `sound/drivers/dummy.c`,
`sound/core/pcm_native.c` (hw_refine/hw_params/rules, status/delay/link/drop
paths, mmap fault), `sound/core/info.c`, `include/uapi/sound/asound.h`.
Kernel tree read-only; nothing built/run. All triggers below are *sketches*
for a tiny guest C helper (raw ioctls or alsa-lib equivalents), not tested
here.

Duplicate check (honest limits): lore.kernel.org is behind an Anubis
botwall from this environment, the integrated web search returned HTTP 402,
Bing `site:lore.kernel.org dummy_systimer` returned no relevant lore hits,
and the local kernel git is a single-commit snapshot (no history to grep).
So "no duplicate found" means *none found in accessible sources*, not proof
of novelty — re-check lore/syzbot properly before posting. Nothing in the
snapshot (recent `guard()`/`kzalloc_obj`/`timer_shutdown_sync` conversions
in dummy.c) touches the lines below.

---

## F1. systimer: u32 `frac_*` fields can loop forever; `base_time` never set in prepare

**Evidence** (`sound/drivers/dummy.c`):

- `struct dummy_systimer_pcm` (231-244): `frac_pos`, `frac_period_rest`,
  `frac_buffer_size`, `frac_period_size` are all `unsigned int`.
- `dummy_systimer_prepare()` (298-311) sets `frac_buffer_size = buffer_size*HZ`,
  `frac_period_size = period_size*HZ`, `frac_period_rest = frac_period_size`,
  but **does not set `base_time`**. Only `dummy_systimer_start()` (271-279)
  sets `base_time = jiffies`. A freshly `kzalloc`'d substream has
  `base_time == 0` (or a stale start time after reuse).
- `dummy_systimer_update()` (252-269):
  ```c
  delta = jiffies - dpcm->base_time;
  ...
  delta *= dpcm->rate;                       /* unsigned long */
  dpcm->frac_pos += delta;                   /* truncated to u32 */
  while (dpcm->frac_pos >= dpcm->frac_buffer_size) ...
  while (dpcm->frac_period_rest <= delta) {  /* u32 promoted to ulong */
      dpcm->elapsed++;
      dpcm->frac_period_rest += dpcm->frac_period_size;
  }
  ```
  If `delta > UINT_MAX`, the second loop condition is **always true**:
  `frac_period_rest` (u32, max 4294967295) can never exceed `delta`, and the
  `+= frac_period_size` wraps modulo 2^32. Infinite loop, `int elapsed`
  overflowing meanwhile, with `dpcm->lock` held (callers: pointer under
  `guard(spinlock)`, 328-336; timer callback under `spinlock_irqsave`,
  313-326).

  Threshold: `delta_jiffies * rate > 2^32-1`, i.e. at rate 48000 about
  89.5 s of jiffies at HZ=1000 (358 s at HZ=250); at rate 5500, 781 s at
  HZ=1000 (verified arithmetically).

- Why "never started but RUNNING" is reachable: core only calls
  `.pointer` for running streams (`snd_pcm_status64` calls
  `snd_pcm_update_hw_ptr` when running, pcm_native.c:1147-1154; linked-group
  updater likewise, 2148-2150), but for **linked** streams only the trigger
  master gets `.trigger(START)` (`snd_pcm_do_start` returns early for
  non-master, pcm_native.c:1565-1571) while the whole group is put in
  RUNNING state. A linked slave therefore has state RUNNING with
  `base_time` still 0/stale — its first STATUS/poll/read/write update
  computes `delta = jiffies - 0` (guest uptime).
- Same latent flaw in the hrtimer backend, non-crashing variant:
  `dummy_hrtimer_prepare()` (447-463) also never sets `base_time` (only
  start does, 404-412); a linked slave's pointer computes position from
  ktime 0, giving garbage hw_ptr/possible instant XRUN. Mention in same
  patch.

**Prerequisites:** systimer backend — module loaded with `hrtimer=0`
(module param, dummy.c:85-86) or a kernel without `CONFIG_HIGH_RES_TIMERS`.
Default on typical x86 builds is hrtimer=1, which lowers severity/PR but
the systimer path is still shipped and selectable.

**Guest trigger sketch** (guest uptime > ~90 s, trivially true by helper
start time; host may also just sleep 100 s in guest before running):

```c
int p = open("/dev/snd/pcmC0D0p", O_RDWR);
int c = open("/dev/snd/pcmC0D0c", O_RDWR);
/* both: HW_PARAMS format=S16_LE rate=48000 ch=2 period=64 buffer=1024,
   SW_PARAMS, PREPARE */
ioctl(p, SNDRV_PCM_IOCTL_LINK, c);        /* link, same state PREPARED */
ioctl(p, SNDRV_PCM_IOCTL_START);          /* group starts; only master
                                             trigger runs -> slave systimer
                                             base_time stays 0 */
/* slave is RUNNING: */
ioctl(c, SNDRV_PCM_IOCTL_STATUS, &st);    /* -> update_hw_ptr -> .pointer
                                             -> dummy_systimer_update loops */
```

**Signature:** soft lockup / watchdog: `BUG: soft lockup - CPU#x stuck for
22s! ... dummy_systimer_update` / `dummy_systimer_pointer`; if reached via
the timer callback, hard lockup (`spinlock_irqsave` held). Guest CPU pegged,
call never returns.

**Fix sketch:** widen `frac_pos/frac_period_rest/frac_buffer_size/
frac_period_size` to `unsigned long` (or u64) and replace the two loops
with division (`elapsed += delta/frac_period_size; frac_period_rest =
... % ...`, `frac_pos %= frac_buffer_size` via `div64`-style helpers);
also initialise `base_time = jiffies` in `dummy_systimer_prepare()` (and
`base_time = ktime_get()` in `dummy_hrtimer_prepare()`) so never-started
linked slaves report a sane position.

**Benefit:** robustness — removes a deterministic guest hang.
**Mergeability: 3/5.** Honest assessment: this is a test driver and a
non-default backend (`hrtimer=0`) plus an obscure LINK combination; Iwai's
bar for such corner cases is high and he may ask for the reproducer above.
Counterpoints in our favour: the fix is small, self-contained, no ABI
change, the overflow is a plain arithmetic bug (not "root shot foot"), and
`elapsed` signed overflow is UB on top. Include the 10-line reproducer
sketch in the commit message.

---

## F2. Debug proc-file can poison `pcm_hw` into div-by-zero / truncated-timer hang

**Evidence:**

- `dummy_proc_write()` (dummy.c:1000-1027, built only under
  `CONFIG_SND_DEBUG && CONFIG_SND_PROC_FS`, 914) parses `name value` lines
  from `/proc/asound/cardN/dummy_pcm` and writes **any** parsed u64 straight
  into `dummy->pcm_hw` fields (`formats`, `rates`, `rate_min/max`,
  `channels_min/max`, `buffer_bytes_max`, `period_bytes_min/max`,
  `periods_min/max`) with no range/consistency validation and no lock.
  Next `dummy_pcm_open()` copies it wholesale: `runtime->hw = dummy->pcm_hw`
  (581). Core constraints are then derived from the poisoned hw
  (pcm_native.c:2824-2871).
- Division sites that trust the resulting runtime values:
  - `dummy_hrtimer_prepare()`: `sec = period / rate;`
    `div_u64(... , rate)` (457-459) — `rate==0` ⇒ kernel #DE.
  - `dummy_systimer_rearm()`: `DIV_ROUND_UP(dpcm->frac_period_rest,
    dpcm->rate)` (248-249), called from start — `rate==0` ⇒ #DE.
  - `dummy_hrtimer_pointer()`: `div_u64_rem(delta, runtime->buffer_size,
    &pos)` (443) — zero buffer would be #DE (reachability via interval
    rules less direct; rate==0 is the clean case: set `rate_min 0` /
    `rate_max 0`, user's rate interval refines to the single value 0 and
    `snd_pcm_hw_params_choose` picks min).
  - Systimer truncation variant (no zero needed): set
    `buffer_bytes_max`/`period_bytes_max` huge and pick U8/1ch with
    `buffer_size` a multiple of 2^29 (HZ=1000): `frac_buffer_size =
    (u32)(buffer_size*HZ) == 0` (536870912*1000 mod 2^32 = 0, verified),
    then F1's first `while (frac_pos >= frac_buffer_size)` never ends.

**Prerequisites (the weak part):** `CONFIG_SND_DEBUG` + proc fs; file mode
0444|0200 = root-writable (info.c:874). So this needs root in the guest —
a root helper in a kproof/QEMU guest satisfies it, an unprivileged attacker
does not.

**Guest trigger sketch:** as root, `printf "rate_min 0\nrate_max 0\n" >
/proc/asound/card0/dummy_pcm` (values are parsed on close, info.c:385-386);
then helper: open playback, HW_PARAMS (any, rate refines to 0),
`SNDRV_PCM_IOCTL_PREPARE` ⇒ panic in `dummy_hrtimer_prepare` (default
backend); with `hrtimer=0`, PREPARE+START ⇒ panic in
`dummy_systimer_rearm`. Signature: `division by zero in kernel` /
`Kernel panic - not syncing: Fatal exception in interrupt/process context`
around PREPARE/START ioctls. Frame counts, formats and channel choices are
irrelevant beyond reaching prepare.

**Fix sketch:** defence in depth, independent of proc values: reject
`!rate || !period_size || !buffer_size` with `-EINVAL` in both timer
`prepare()` implementations (core normally guarantees non-zero, so no ABI
change), and/or validate in `dummy_proc_write`/`dummy_pcm_open`
(`rate_min>=1`, `min<=max` pairs, `period_bytes_min<=period_bytes_max<=
buffer_bytes_max`, cap `buffer_bytes_max`). F1's widening removes the
truncation half.

**Benefit:** robustness (no #DE from a debug knob).
**Mergeability: 2/5 — likely WONTFIX as a standalone proc-validation
patch.** The proc file exists precisely so root can bend hw constraints to
test generic PCM rules; Iwai may reasonably say "root + CONFIG_SND_DEBUG,
don't do that". The narrow version — zero-guards in `prepare()` bundled
with F1 as "harden dummy timer against bogus runtime values" — is the
realistic vehicle (borderline 3/5 as part of F1). Do not oversell the
threat model.

---

## F3. `dummy_hrtimer_free()` frees the timer object without cancelling it

**Evidence:**

- `dummy_hrtimer_free()` (dummy.c:479-484) is just `kfree(dpcm)` — no
  `hrtimer_cancel`, doesn't clear `running`. Contrast systimer:
  `dummy_systimer_free()` uses `timer_shutdown_sync()` (352-358).
- The callback (385-402) dereferences `dpcm` (`atomic_read(&dpcm->running)`,
  `hrtimer_forward_now(timer, dpcm->period_time)`,
  `snd_pcm_period_elapsed(dpcm->substream)`) and is a softirq-context
  hrtimer firing every period (min period ~64 frames @48k ≈ 1.3 ms).
- Normal close paths are covered by core: drop/hw_free/prepare call
  `snd_pcm_sync_stop()` first (pcm_native.c:2381, 999, 2083), and
  `dummy_hrtimer_sync_stop` does `hrtimer_cancel` (424-430). The gap is
  paths that skip sync_stop: e.g. disconnect — `snd_pcm_drop` returns
  `-EBADFD` immediately for DISCONNECTED (2369-2371) with no sync_stop,
  yet `snd_pcm_release_substream` proceeds to `ops->close` (2884-2890)
  ⇒ `dummy_pcm_close` ⇒ bare `kfree` while a callback may be pending or
  executing on another CPU.

**Guest trigger sketch:** helper loops: open playback, hw_params
(period 64 @48000, smallest period ⇒ most frequent callbacks), prepare,
start; second thread repeatedly unbinds/rebinds the platform device
(`echo snd_dummy.0 > /sys/bus/platform/drivers/snd_dummy/unbind`, or
rmmod/modprobe churn) and closes the fd. Race window is narrow (callback
must be in flight across free) so expect to iterate; KASAN build makes
detection reliable when hit.

**Signature:** `BUG: KASAN: slab-use-after-free in dummy_hrtimer_callback`
(+ `hrtimer_forward_now`/`atomic_read(&dpcm->running)`), or corrupted
`period_time` causing erratic timer restart on freed memory.

**Fix sketch:** `atomic_set(&dpcm->running, 0); hrtimer_cancel(&dpcm->timer);`
before `kfree` in `dummy_hrtimer_free` — mirror systimer's
`timer_shutdown_sync`.

**Benefit:** robustness (removes a latent timer UAF pattern; also makes
the two backends symmetric for future readers).
**Mergeability: 3/5.** The one-line asymmetry fix is easy for Iwai to
accept *if* framed as "free must cancel, like systimer does"; expect the
question "can close actually race here given sync_stop?" — answer with the
disconnect path above and, ideally, a KASAN splat from the guest loop.
Without a splat it may be taken as harmless cleanup or deferred.

---

## Ruled out / not finalists

- **Stock hw_params combos (unprivileged):** core refine rejects
  empty/zero intervals before dummy ops run (mask/interval refine,
  rules and hw-derived minmax, pcm_native.c:289-476, 2621-2871).
  Model quirks check out: emu10k1's `BUFFER_BYTES ≤ UINT_MAX` playback
  constraint (dummy.c:151) is intersected with hw `buffer_bytes_max`
  128 KiB added later in `snd_pcm_hw_constraints_complete` (2844-2845).
  Worst stock systimer values (ca0106: 131056 frames × HZ=1000 ≈ 1.3e8)
  fit u32; rate/period/buffer are non-zero for all models. `TICK_TIME`
  is unconstrained but unused by dummy runtime.
- **copy/copy_silence with user frame counts:** core frame accounting
  (avail/boundary splitting in the write/read paths behind
  `SNDRV_PCM_IOCTL_*_FRAMES`, pcm_native.c:3429-3480) bounds what reaches
  the callbacks; dummy's are no-ops anyway (dummy.c:647-659). Capture
  "reads" return success leaving the *user's own* buffer untouched (no
  kernel leak), playback data is discarded — intended `/dev/null`
  semantics. `fill_silence` no-op only means the shared fake page keeps
  old contents. No crash found.
- **fake_buffer mmap aliasing:** core fault handler bounds `offset`
  against `PAGE_ALIGN(dma_bytes)` (pcm_native.c:4032-4048, 4148-4152);
  dummy returning the same global page for every offset/substream
  (661-665) aliases logical pages and shares data between processes
  opening the dummy device, but the page is a zeroed kernel page — by
  design for a fake buffer, not a kernel-memory disclosure. Likely
  WONTFIX; not ranked.
- **Mixer controls:** volume put clamps to module-param min/max
  (755-778), capsrc masks `&1` (802-816), iobox rejects `item[0] > 1`
  — unsigned, so negatives wrap and are rejected (835-867). Iobox
  toggles `INACTIVE` on CD controls without `mixer_lock` (no lock taken
  in iobox get/put at all); benign race on an int/flag, and the CD
  control pointers are set before card registration (889-912), so no
  NULL deref via userspace. No finalist.
- **`sound/core/info.c` text path:** `snd_info_get_line`/`get_str`
  (586-647) are bounds-checked against the 16 KiB-capped text buffer
  (291-331); dummy's parser (dummy.c:1006-1026) stays in its 64/20-byte
  stack buffers. One asymmetry noted: binary-entry write (info.c:163-183)
  lacks the read path's `pos >= entry->size` guard (152-153), so
  `entry->size - pos` can underflow after seek-past-end — but dummy
  creates only a *text* entry, so there is no guest trigger via snd-dummy;
  would need a `SNDRV_INFO_CONTENT_DATA` file with a write op. Worth a
  one-line core clamp someday, not a dummy finding.
- **hrtimer pointer overflow:** `delta * rate` in
  `dummy_hrtimer_pointer` (440-444) needs ~12 years @48k to wrap u64;
  result is still reduced modulo `buffer_size`. Non-issue practically.

## Overall assessment

ALSA's bar (Takashi Iwai) for test-driver-only bugs is real: snd-dummy is
`/dev/null` for audio, upstream will not prioritise exotic combinations.
F1 is the only finding with a clean unprivileged-user trigger (guest user
who can open the dummy device + `hrtimer=0` + LINK ioctls, uptime >90 s)
and a hard hang; F2 needs root + `CONFIG_SND_DEBUG` and is honestly
2/5 standalone; F3 is a textbook missing-cancel asymmetry whose
reachability hinges on the disconnect race. Suggested posting order
F1(+F2 guards bundled) → F3, each with the guest reproducer sketch and a
KASAN/watchdog splat obtained in-guest.
