# fd/event core hunt — findings5/fdcore-hunt.md

Date: 2026-12-14. Kernel snapshot: `linux/` at `36727e33dc6a7655d52370afb22696a0b418d70c`
(2026-12-07, shallow/single-commit tree; no other history available locally).
Scope audited (exclusive): `fs/eventpoll.c`, `fs/eventfd.c`, `fs/timerfd.c`,
`fs/signalfd.c`, `fs/pipe.c`, `fs/anon_inodes.c`, `fs/fhandle.c`.
Method: full read of the smaller files, full read of `eventpoll.c`/`pipe.c` in
sections, targeted greps for refcounts/accounting/overflow. No build, no run,
no kernel modification (per instructions). All line numbers re-read/confirmed
in the snapshot during writing. Out-of-scope files were only read to confirm
callee semantics (e.g. `hrtimer_forward()` returning 0 when `expires > now`).

## HARD GATE — duplicate search (all finalists)

Web verification was **unreachable** in this environment, so every verdict below
is **UNVERIFIED** (not "no duplicate exists"):

- `websearch` tool: HTTP 402 on all queries (timerfd fdinfo race; epoll
  `ep_get_upwards_depth_proc`; pipe prealloc accounting; syzbot timerfd overflow).
- `webfetch https://lore.kernel.org/all/?q=timerfd_show+ticks+fdinfo`:
  Anubis bot-wall page ("Making sure you're not a bot!"), no results readable.
- `webfetch https://patchwork.kernel.org/search/?q=eventpoll+ep_get_upwards_depth_proc`:
  same Anubis bot wall.
- Shell `curl` to `patchwork.kernel.org/api/patches/?q=timerfd`: same bot wall;
  `public-inbox.org/all/?q=timerfd_show`: 404; `syzkaller.appspot.com/upstream/fixed/recent`:
  no usable output. DuckDuckGo HTML search: CAPTCHA challenge.

Queries that should be re-run by the parent before submission, per finalist:
lore `timerfd_show ticks`, `signalfd_show_fdinfo sigmask`, `timerfd_restart hrtimer_forward_now`,
`anon_pipe_prealloc pipe_bufs accounting`, `pipe_prealloc user pages hard`;
PatchWork same strings; syzbot dashboard search `timerfd`, `signalfd`, `pipe_bufs`.
**Drop any finalist found there.** All scores below are pre-dedup.

---

## F1 — timerfd/signalfd fdinfo shows unlocked mutable state (data races)

**Score: 3/5** (impact 2 — torn/KCSAN-only info leak of own fd state;
confidence 4.5 — plain from code; QEMU feasibility 4 — needs
`CONFIG_KCSAN`+`CONFIG_PROC_FS` stress in guest, no privilege).

`fs/timerfd.c:357-360` takes `ctx->wqh.lock` only to snapshot
`value`/`interval`, unlocks, then prints mutable fields unlocked:

```c
fs/timerfd.c:369  (unsigned long long)ctx->ticks,        // after unlock at :360
fs/timerfd.c:370  ctx->settime_flags,                     // after unlock at :360
```

Writers hold `wqh.lock`: `ctx->ticks++` (`fs/timerfd.c:63`, also `:112,:242,:332,:397,:559`),
`ctx->settime_flags` (`fs/timerfd.c:266`, called from `do_timerfd_settime`
with the lock held at `:503/:539-541`). (`ctx->clockid` at `:368` is immutable
after create and is not claimed.) On 32-bit the unlocked u64 `ticks` read can
also tear. Contrast `fs/eventfd.c:288-298`, which correctly snapshots `count`
under the lock (the pattern timerfd should follow).

Same pattern in `fs/signalfd.c:246-253`: `sigmask = ctx->sigmask;` (:251)
with **no lock at all**, while the writer `do_signalfd4()` updates it under
`current->sighand->siglock` (`fs/signalfd.c:305-306`) and the readers in
`signalfd_poll`/`signalfd_dequeue` read it under that lock (`:71-72`, `:175-176`).
`sigmask` is a 128-byte `sigset_t`, so fdinfo can print a torn mask mixing two
generations. Related minor: `fs/eventpoll.c:1365,1371` (`ep_show_fdinfo`)
prints `epi->ffd.file->f_pos` under `ep->mtx` but `f_pos` writers on the
watched file do not take `ep->mtx` — same fdinfo race family, lower priority.

Deterministic-ish reproducer (unprivileged, two threads/processes sharing the fd):
thread A loops `timerfd_settime()` (toggling flags/interval) + `read()` /
`TFD_IOC_SET_TICKS`, or `signalfd(fd, mask_i)` alternating two masks;
thread B loops reading `/proc/self/fdinfo/<fd>`. Under KCSAN this splats on
`timerfd.c:369-370` / `signalfd.c:251` vs the writers above; without KCSAN,
torn `ticks:`/mixed `sigmask:` lines are directly observable.
Fix sketch: snapshot `ticks`+`settime_flags` under `wqh.lock` in timerfd
(or print under the lock); take `sighand->siglock` (or snapshot) in signalfd show.

Duplicate verdict: **UNVERIFIED** (queries above).

## F2 — timerfd periodic restart underflows ticks when CLOCK_REALTIME jumps backwards

**Score: 3.5/5** (impact 3 — wrong read semantics/`-EAGAIN`/0-byte reads on an
expired timerfd; confidence 4 — `forward==0` path verified in callee;
QEMU feasibility 4.5 — root guest, fully deterministic; needs `CAP_SYS_TIME`,
which caps severity).

Both restart helpers subtract 1 unconditionally:

```c
fs/timerfd.c:201  u64 ticks = alarm_forward_now(&ctx->t.alarm, ctx->tintv) - 1;
fs/timerfd.c:218  u64 ticks = hrtimer_forward_now(&ctx->t.tmr, ctx->tintv) - 1;
```

with the comment "to account for ctx->ticks++ in __timerfd_triggered()".
But `hrtimer_forward()`/`alarm_forward()` return **0 when the expiry is in
the future** (`delta < 0`, confirmed in `kernel/time/hrtimer.c:1094-1097` and
`kernel/time/alarmtimer.c:414-417`). The `expired==1` invariant
("expiry <= now") is broken by a backward `CLOCK_REALTIME` jump between
expiry and the deferred restart, which happens on `read()`
(`fs/timerfd.c:339-340: ticks += timerfd_restart(ctx)`) or
`timerfd_gettime()` (`fs/timerfd.c:557-559: ctx->ticks += timerfd_restart(ctx)`).
`_restart` then also re-arms at the (now future) expiry via
`timerfd_hrtimer_start()` (:220)/`timerfd_alarm_start()` (:203), which
succeeds, so `__timerfd_triggered()` does **not** run and the `-1` is never
compensated: restart returns `ULLONG_MAX`.

Deterministic trigger (root in QEMU guest):
1. `timerfd_create(CLOCK_REALTIME, 0)`; `timerfd_settime` abstime=now+0.2s, interval=1s.
2. Sleep 0.3s — timer fires once (`ticks=1, expired=1`), not re-armed.
3. `settimeofday(now-10s)` (`CAP_SYS_TIME`) — expiry is now in the future.
4. Nonblocking `read()` (or blocking `read()`/`timerfd_gettime`):
   expected 8-byte value ≥1; actual: restart returns `ULLONG_MAX`,
   `1 + ULLONG_MAX` wraps to 0 in the read path (`fs/timerfd.c:340,343-348`)
   so **no bytes are copied** and the syscall returns `-EAGAIN` despite
   `poll()` reporting readable, or a bogus 0-byte read in the blocking case;
   in the gettime path `ctx->ticks` wraps 1→0, silently discarding the
   pending expiration. Next reads then block until the re-armed expiry.
   Consider also `CLOCK_REALTIME_ALARM` via the identical alarm path (:201).

Fix sketch: have `timerfd_*_restart()` return 0 (not `forward-1`) when
forward returns 0, or guard at call sites; keep the `__timerfd_triggered`
accounting only when the start actually triggers.
Note `TFD_TIMER_CANCEL_ON_SET` timers are already handled via
`timerfd_canceled()` (`fs/timerfd.c:153-159,321-325`); plain periodic
REALTIME timers are the exposed case.

Duplicate verdict: **UNVERIFIED** (queries above; also check `ECANCELED/clock was set` lore).

## F3 — pipe prealloc pool pages escape `user->pipe_bufs` accounting

**Score: 2.5/5** (impact 2.5 — quota bypass bounded at 2 retained pages/pipe,
8 transient; confidence 4 on the accounting gap, 2.5 that upstream considers
it a bug rather than accepted cache overhead; QEMU feasibility 2.5 —
observable only indirectly: per-user pipe pages vs resident kernel pages).

Ring buffers are charged to `user->pipe_bufs` at allocation
(`fs/pipe.c:849-868`, `nr_accounted = pipe_bufs`) and on resize
(`fs/pipe.c:1429-1446`). The new per-pipe page pool is not charged anywhere:

- `anon_pipe_prefill_and_lock()` allocates up to `PIPE_PREALLOC_MAX` (8) pages
  outside the lock with `alloc_page(GFP_HIGHUSER | __GFP_ACCOUNT)`
  (`fs/pipe.c:146-167`) — memcg-accounted, but invisible to pipe_bufs.
- `anon_pipe_put_page()` retains released pages in the pool
  (`fs/pipe.c:210-212`), and `anon_pipe_trim_and_unlock()` deliberately
  **keeps `PIPE_PREALLOC_KEEP` (2) pages per pipe** after every read/write
  (`fs/pipe.c:181-192`, called at `:429` and `:614`).

Net effect: a pipe at the soft-limit minimum charges 2 bufs but retains
2 pool pages (2× actual small-pipe pages vs accounted); under an admin-set
`fs.pipe-user-pages-hard`, an unprivileged user gets up to ~2 extra kernel
pages per pipe beyond the hard quota (transiently 8 during a large write).
When over the soft limit `alloc_pipe_info` shrinks the ring to 2
(`fs/pipe.c:851-854`) but nothing shrinks/skip-populates the pool.
Trigger: set `pipe-user-pages-hard` low (root sysctl in guest); unprivileged
loop of `pipe2()` + 8KiB write/read per pipe to populate pools; count pipes
created (accounted OK) vs kernel memory held in pools (e.g. via memcg
`memory.current` delta with a tight cgroup limit, where the pages *are*
charged — the bypass is specifically of the pipe-specific quota, so the
cleanest in-guest signal is reaching a memory-cgroup limit with far fewer
accounted pipe bufs than the limit implies, or slab/pageinfo inspection).
Fix sketch: charge retained pool pages in `nr_accounted` (account/unaccount
on push/pop/trim), or trim the pool to 0 for users over the soft limit.

Duplicate verdict: **UNVERIFIED** (queries above).

---

## Audited and dropped (no confirmed mergeable bug)

- **Epoll teardown/refcount (`fs/eventpoll.c`)**: `ep_get`/`ep_put` pairing
  (alloc `:1452`, per-epi get `:1888`, puts at `:1174,:1249,:1428`) and the
  three removal paths (A `ep_remove` `:1154`, B `ep_clear_and_put` `:1238`,
  C `eventpoll_release_file` `:1397`) serialize on `ep->mtx`; the
  `epi_fget()` bail-out (`:1168-1170`) correctly hands off to path C, which
  is guaranteed to run because `file_ref_get` failure implies `__fput()` is
  in flight (`fs/file_table.c:503` runs `eventpoll_release()` first).
  `ep_poll_callback` POLLFREE handshake (`:1579-1600` vs `:890-910`) and
  pwq freeing in `ep_unregister_pollwait` (`:916-926`) appear sound.
  No deterministic UAF constructed; not claimed.
- **Epoll loop/path checks**: `ep_get_upwards_depth_proc` (`:2447-2459`) has
  no explicit depth bound and shares the `gen`/`loop_check_depth` cache with
  the downward walk. Suspected cache-poisoning/cycle bypass could not be
  constructed: ep-ep inserts are forced through `epnested_mutex`
  (`:2609-2626`), direct edges into `inserting_into` are checked before
  recursion (`:2421`), and the gen is bumped at check start/end
  (`:2619,:2637,:2648`). Flagged here only as an audit note, not a finding.
- **Epoll_ctl count limits**: `max_user_watches` check-then-inc
  (`fs/eventpoll.c:1826-1829`) is approximate (percpu batching) by design;
  `path_count_inc` (`:1671-1680`) stops at the limit before int overflow;
  `EP_MAX_EVENTS` check (`:2780-2785`) bounds the multiplication. No overflow.
- **eventfd**: counter saturates at `ULLONG_MAX` in `eventfd_signal_mask`
  (`fs/eventfd.c:73-74`) and writes are bounds-checked (`:258-266`); no wrap.
- **timerfd expiration overflow (non-clock-jump paths)**: `ticks` wrapping
  via 1ns intervals needs ~centuries of elapsed time; `TFD_IOC_SET_TICKS`
  (`fs/timerfd.c:387-401`) sets an arbitrary u64 but the ABI is "set ticks",
  wrapping thereafter is a logic oddity, not memory-unsafe. Dropped, except F2.
- **signalfd read/poll, anon_inodes, fhandle**: `signalfd_dequeue` loop
  (`fs/signalfd.c:167-210`), `__anon_inode_getfile` error paths
  (`fs/anon_inodes.c:141-180`, module ref balanced), and fhandle size checks
  (`fs/fhandle.c:46,377-383`) showed no concrete deterministic bug.
  (`get_epoll_tfile_raw_ptr` at `fs/eventpoll.c:2929-2950` returns a raw
  pointer, but its kcmp caller only compares pointers numerically.)
- **Pipe ring accounting (non-pool)**: `alloc_pipe_info` revert paths
  (`fs/pipe.c:849-880`), `pipe_set_size` accounting around
  `pipe_resize_ring` (`:1429-1447`), and `fifo_open` reader/writer counts
  (`:1199-1284`) are balanced; `FIONREAD` u32 wrap needs a ≥512MiB filled
  pipe (root-sized), dropped as impractical.

## Bottom line for parent

Submit F2 first (most deterministic), then F1 (two one-line-ish fdinfo
snapshots; check lore first — fdinfo races are a commonly-fixed class).
Treat F3 as "quota accounting question for pipe maintainers" unless lore
shows the pool was intentionally unaccounted. All duplicate verdicts are
UNVERIFIED due to the unreachable/bot-walled search services above — re-run
the listed queries before sending anything.
