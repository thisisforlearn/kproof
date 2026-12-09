# FIX 2 — guest reproducer driver + log checker + trigger diagnosis (kproof, 2026-12-09)

Scope edited: `ci/scripts/repro-f2fs.sh`, `ci/scripts/check-log.sh` only
(+ this file). Kernel tree read-only. No build/run/QEMU was performed.
Inputs: `findings/audit1-guest.md` (B1–B3 + majors), `findings/fresh-f2fs.md`,
`findings/audit1-ci.md` M7, CI run 48353648512 baseline evidence (kernel
`36727e33dc6a`), vendored repro `ci/repro/f2fs-repro.c`, kernel evict paths.

## Diagnosis first (Task 1)

### (a) What one repro cycle actually does

`main()` (`f2fs-repro.c:2252-2258`) mmaps fixed regions, forks **6 workers**
(`procid` 0–5), then the parent `sleep(1000000)`s forever — it never returns
0 by construction. Each worker calls `use_temporary_dir()` (mkdtemp
`./syzkaller.XXXXXX`) and enters `loop()` (`f2fs-repro.c:828-860`):

1. `mkdir ./<iter>`, `reset_loop()` (`:752-761`, `LOOP_CLR_FD` on
   `/dev/loop<procid>`, result ignored), `fork()` a grandchild.
2. Grandchild: `chdir(./<iter>)`, `setup_test()` (`:763-770`:
   `PR_SET_PDEATHSIG=SIGKILL`, `setpgrp()` into its **own** group,
   `oom_score_adj=1000`), `execute_one()`, `exit(0)`.
3. `execute_one()` (`:794-822`) prints `executing program`, then for
   `call` 0..2 dispatches one thread from a pool of 16 via
   `thr()`→`execute_call()`, waiting 4050 ms for call 0, 50 ms otherwise.
4. **Call 0 — the only mount** (`:865-2211`):
   `syz_mount_image(fs="f2fs", dir="./file0", flags=0, opts=<blob>,
   chdir=1, size=0x54fe, img=<embedded zlib image>)` (`:2208-2210`).
   Inside `syz_mount_image()` (`:558-626`): `setup_loop_device()`
   (`:504-545`) decompresses the image into a memfd, opens
   `/dev/loop<procid>`, `LOOP_SET_FD` (one `EBUSY`→`LOOP_CLR_FD` retry);
   `mkdir ./file0`; opts copied with `strncpy(opts, mount_opts, 256-32)`
   (`:584`) — f2fs gets **no appended opts** (the iso9660/ext/xfs/gfs2
   branches at `:585-603` don't apply); `mount(loopname, ./file0, "f2fs", 0, opts)`;
   `open(./file0)`; because `chdir=1`, `chdir(./file0)` (grandchild cwd is
   now the f2fs root); finally `reset_loop_device()` (`:547-556`,`:622-623`)
   issues `LOOP_CLR_FD` — silently `EBUSY`/ignored while mounted.
5. **Call 1 — `chmod("./file0", 0)`** (`:2219-2220`). Grandchild cwd is the
   mountpoint, so this dirties the **f2fs root inode's mode/ctime** — the
   inode metadata writeback that must then strand `FI_DIRTY_INODE`.
6. **Call 2 — bind remount-ro** (`:2232-2234`):
   `mount(NULL, ".", NULL, MS_REMOUNT|MS_RDONLY /*0x21*/, NULL)`.
   Kernel-side, `__f2fs_remount` on RO does `sync_inodes_sb()` +
   `f2fs_sync_fs(sb,1)` (`linux/fs/f2fs/super.c:3017-3022`) — a full
   writeback opportunity for that root inode, before any eviction.
7. Grandchild exits (dropping cwd refs). Worker `waitpid`s (5 s cap, else
   `kill_and_wait()` SIGKILLs the grandchild group, `:717-750`,`:849-857`),
   then `remove_dir(./<iter>)` (`:858`, `:629-715`): repeated
   `umount2(dir, MNT_FORCE|UMOUNT_NOFOLLOW)`, recursive umount/unlink/rmdir.
   **This is the only umount in the cycle, and it is in the worker, after
   the grandchild exits.** Loop, forever, ~seconds per cycle.

There is **no overlayfs mount and no explicit `umount` call in
`execute_call`** (grep: `overlay` 0 hits in the whole file; `umount2`
appears only in `remove_dir`/`kill_and_wait` helpers). Audit M7 is correct.

### (b) Why no BUG fired in our guest — missing triggers, in causal order

CI evidence: image mounted hundreds of times on loop0..5 (`invalid crc
value`, `Corrupted max_depth of 3: 4294967295`, `Mounted with checkpoint
version = 48b305e4`), iterations `rc=137`, clean poweroff, **no BUG**.
Mounts and per-cycle `remove_dir` umounts clearly happened. Three things
were missing, and only the first is strictly fatal:

**1. (Primary) No fault-injection mount opts — the stranding mechanism is
never armed.** Decoded the opts blob (comment copy at `f2fs-repro.c:877-889`
and the actual `memcpy` bytes for `0x2000000009c0` in call 0): length
`0x101`; printable runs are only
`lazytime,noinline_xattr,lazytime,nobarrier`, `ive_logs=4,user_xattr`,
`e=lfs,alloc`, `mode=default,`. `fault_injection`, `fault_type`,
`fault_rate` appear **nowhere** in the file (grep 0 hits). Worse, the blob
contains NUL padding at offset 43 (`...nobarrier\0\0\0\0ive_logs=4...`):
`mount(2)` opts is a NUL-terminated string and `strncpy` stops at the first
NUL, so the kernel only ever sees `lazytime,noinline_xattr,lazytime,nobarrier`.
Everything after the first NUL is dead bytes. Corroborated by the serial
log: syzbot's crashing runs print `build fault injection rate/type` lines
(`findings/fresh-f2fs.md` latest-crash console); ours printed none, no
`inject inconsistent footer` line. Without `FAULT_INCONSISTENT_FOOTER`
injection on the `__get_node_cache` path (nid 29 in the syzbot trace),
the `-ENOENT` silent writeback failure (`fs/f2fs/inode.c:766-767` →
`f2fs_write_inode()` returns 0 at `:810-813`, `FI_DIRTY_INODE` stranded)
has no proven producer in this guest: the definitions above show
`inode.c:986-988`:

```c
if (likely(!f2fs_cp_error(sbi) && !is_sbi_flag_set(sbi, SBI_CP_DISABLED)))
    f2fs_bug_on(sbi, is_inode_flag_set(inode, FI_DIRTY_INODE));
```

so the BUG needs the flag set **and** both guard flags clear at evict.
Other writeback failures trip the guard the other way:
`f2fs_update_inode_cache()` calls `f2fs_stop_checkpoint()` on most errors
(`inode.c:774-777` per fresh-f2fs), setting CP error → guard suppresses
the BUG. Only the silent `-ENOENT` route (or prune-before-writeback)
reaches the BUG with the guard clear.

**2. Every cycle gives writeback three chances to heal the flag before
eviction.** (i) remount-ro sync (`super.c:3017-3022`); (ii) umount:
`generic_shutdown_super()` does `sync_filesystem(sb)` **before**
`evict_inodes(sb)` (`linux/fs/super.c:702,709`); (iii) `remove_dir`'s
force-umounts. Absent fault injection, the chmod-dirtied root inode's
writeback succeeds at (i) or (ii), `f2fs_update_inode()` clears
`FI_DIRTY_INODE` (`inode.c:665`), and `f2fs_post_evict_inode()` sees a
clean inode. The umount trigger existed; the stranded state did not.

**3. (Secondary) No forced eviction of leaked mounts, and no icache
pressure route.** Syzbot has two proven evict callers
(`findings/f2fs-evict.md`/`fresh-f2fs.md`): umount
(`evict → evict_inodes → generic_shutdown_super`) and kswapd prune
(`evict → dispose_list → prune_icache_sb → super_cache_scan → shrink_slab`).
Our old driver engineered neither for *stragglers*:
- Orphan workers (audit B2) kept cycling after each `timeout -s KILL`
  (which kills only the parent); when a worker was finally killed
  mid-cycle, its grandchild's mount was leaked under
  `./syzkaller.*/<iter>/file0` with nobody to umount it.
- `poweroff -f` at the end is `reboot(RB_POWER_OFF)` with **no
  sync/umount** (audit1-guest M3.2): leaked f2fs mounts were never taken
  through `generic_shutdown_super` at all; inodes still referenced by
  orphan cwd/mounts were simply never evicted before poweroff.
- Nothing induced icache pruning: no `drop_caches`, no memory pressure
  beyond incidental churn in 512 M. `drop_caches=3` (new teardown) is the
  synchronous equivalent of the kswapd prune route for zero-ref inodes —
  it cannot create the stranded flag, but it evicts inodes that
  `poweroff -f`/leaks previously stranded *unevicted*.

The absence of overlayfs (syzbot's latest trace mounts overlay over the
f2fs lowerdir before crashing in kswapd) removes an extra iput/ref-churn
producer, but older syzbot umount-stack crashes prove overlay is not
strictly required **if fault injection is present**. It is not, here.

**Honest limit:** the guest-side fixes below remove the false-negative
contributors this driver controls (orphans, leaked mounts, skipped final
umount, unverified `done`). They **cannot** substitute for the missing
fault-injection opts baked into the vendored blob. If a re-run still
shows mounts + clean poweroff and no BUG, the next fix must be
repro-side (re-vendor the syzbot C repro whose opts carry
`fault_injection=...256,...fault_type=...`, or regenerate it) — that file
is outside this fixer's edit permissions. Baseline `expect-crash` will
then (correctly) FAIL until the repro is fixed; that is the checker doing
its job, not a driver regression.

### (c) Teardown steps that force eviction (now after *every* iteration)

1. `sync` — flush what legitimately can be flushed (also what umount
   itself does first; harmless and spec-ordered).
2. `echo 3 > /proc/sys/vm/drop_caches` (guarded, logged on failure) —
   synchronous icache+dcache prune: zero-ref inodes on still-mounted
   f2fs superblocks reach `f2fs_evict_inode` via the prune route
   (`fs/inode.c:1025 prune_icache_sb` → `dispose_list` → `evict`),
   covering the kswapd-shaped crash without waiting for memory pressure.
3. For each remaining f2fs mount in `/proc/mounts`: `umount "$mp"` —
   `generic_shutdown_super()` → `sync_filesystem` → `evict_inodes`
   forces eviction of every zero-ref inode on that superblock, including
   mounts leaked by group-killed grandchildren whose worker never ran
   `remove_dir`. Also frees `/dev/loop<procid>` slots for next iteration.
4. `sync` + `drop_caches` again, then log `teardown done`.

Sequencing note: step 1/3's syncs can legitimately *heal* a transiently
dirty inode whose writeback succeeds — that is correct kernel behaviour,
and exactly why fault injection (item b.1) is the load-bearing missing
piece, not more syncing. The `-ENOENT`-stranded flag survives sync by
construction (`f2fs_write_inode` returns 0 without clearing it), so steps
2–3 still expose it once it exists.

## What changed

### `ci/scripts/repro-f2fs.sh` (busybox ash, `set -u` only)

- **Preflight (loud, fail-flagged):** `/f2fs-repro` executable; `setsid`
  available (`command -v`); `/dev/loop0` exists; `/tmp` writable (probe
  file `: > /tmp/.f2fs-repro-probe`); prints the f2fs line from
  `/proc/filesystems` and fails if absent. Any failure sets `fail_flag`,
  skips iterations, ends with `F2FS-REPRO: failed ...`.
  Numeric env sanity (`RUN_SECS`/`ITERATIONS`/`WATCHDOG_SECS`) runs
  **before** the watchdog is armed (a bad value would otherwise make the
  watchdog `sleep` fail and power off instantly — audit m2), resets to
  defaults and sets the fail flag.
- **Budget check (logged):** defaults `3*30 + 3*15 = 135s < 240s` watchdog;
  fails if configured `ITERATIONS*RUN_SECS + ITERATIONS*15 >= WATCHDOG_SECS`.
  Watchdog (`poweroff -f` at 240 s) and `panic_on_oops=1` retained.
- **`run_once` via setsid + process-group kill (fixes audit B2/M5):**
  `setsid /f2fs-repro & rp=$!`; background killer
  `(sleep "$RUN_SECS"; kill -9 "-$rp") & kp=$!`; `wait "$rp"`; cancel
  killer (`kill`+`wait` on `$kp`); then cleanup loop (≤5×: `kill -9 -rp`,
  `kill -0 -rp` test, `sleep 1`) and survivor assertion. If the group
  still answers `kill -0`, a `/proc/[0-9]*/stat` scan distinguishes live
  members (→ fail) from not-yet-reaped zombies under PID 1 (→ logged,
  treated dead; orphans reparent to the `/init` shell script, which may
  lag reaping). BusyBox `timeout` dependency removed entirely.
  Expected `rc=137` (128+SIGKILL; parent sleeps forever by construction);
  any other rc sets the fail flag and logs the iteration.
- **`teardown()` after each iteration** per (c) above: `sync`,
  drop_caches (guarded `||` log), snapshot f2fs mountpoints from
  `/proc/mounts` via `awk '$3=="f2fs"'`, `umount "$mp"` each (best-effort,
  logged), `sync`, drop_caches again, log `teardown done`,
  `teardown_ok=1`.
- **Final marker:** `F2FS-REPRO: done` only if `fail_flag=0` and final
  `teardown_ok=1`; else `F2FS-REPRO: failed fail_flag=... teardown_ok=...`
  (fixes audit B3). `poweroff -f` retained.

Dependency note: `setsid` must be in the initramfs — the parallel CI
fix adds `setsid ps` applets to `ci/scripts/make-initramfs.sh`
(`required_applets` + symlink list, observed in working tree). My
`/proc` survivor scan needs only `cat`-equivalents already packed
(`sed`, `awk`, `printf` builtin); `ps` is not required by this driver.

### `ci/scripts/check-log.sh` (bash, `set -euo pipefail`)

- **expect-crash (audit B1):** for each
  `kernel BUG at fs/f2fs/inode\.c:` line (via `grep -n`), PASS only if a
  `f2fs_post_evict_inode\+0x` frame appears within the **following 30
  lines** (`sed -n` window + `grep -qE`). Candidates at
  `inode.c:877!` (`f2fs_pre_evict_inode`, dirty-pages BUG at
  `inode.c:877`) are explicitly ineligible; if they are the *only*
  inode.c BUGs, FAIL names the wrong-assertion reason. Independent
  whole-log greps are gone, so a stray `f2fs_evict_inode:` warn elsewhere
  can no longer corroborate a wrong BUG.
- **expect-clean:** FAIL if **any** `kernel BUG at fs/f2fs/inode\.c:`
  anywhere (including `:877`) or any `Kernel panic`; REQUIRE warn regex
  `inode is dirty, ino:` (literal colon — matches the in-tree patched
  string `"f2fs_evict_inode: inode is dirty, ino:%llu"` at
  `patches/f2fs-evict-fix.patch:65-67`, which uses
  `f2fs_warn_ratelimited`); REQUIRE `F2FS-REPRO: done`; REQUIRE ≥2 lines
  matching `finished rc=137` (`grep -c`). Failure keeps the last-150-lines
  dump.

## Validation performed (static + synthetic; no kernel/QEMU run)

This Windows host has no busybox and the task forbids running the guest;
validation used MSYS2 `sh`/`bash` (syntax + host-side checker tests only)
and Python static scans:

- `sh -n ci/scripts/repro-f2fs.sh` (MSYS2 sh) — OK.
  `bash -n ci/scripts/check-log.sh` — OK.
- Python scan: LF-only in both files; no odd-quote lines; no `[[`,
  no ash `local`, no `pipefail` in the guest script; the only `==` is
  inside the awk program; no `timeout` invocation (word appears only in
  comments explaining its removal).
- `check-log.sh` executed under MSYS2 bash against 9 synthetic logs —
  all behaved per spec:
  crash PASS (988+co-located frame within 30) ✓; crash PASS when a 877
  BUG precedes a real 988 ✓; crash FAIL for 877-only ✓; crash FAIL for
  frame at +31 lines ✓; crash FAIL for 988 with only an unrelated
  `f2fs_evict_inode:` warn (the old B1 false-pass shape) ✓;
  clean PASS (colon warn + done + 3×`finished rc=137`) ✓;
  clean FAIL on any inode.c BUG incl. 877 ✓; clean FAIL with only one
  `finished rc=137` ✓; clean FAIL on `ino=`-equals warn (documents the
  colon coupling: if the patch string ever reverts to `ino=%llx`, this
  checker false-fails — by design per task spec; widen to `ino[:=]` only
  together with a patch change). Synthetic-log harness was deleted after use.

## Validation limits / unverified risks (state plainly)

1. **Not booted.** No QEMU run was performed (forbidden here). BusyBox ash
   semantics for `kill -9/-0 -$rp` (negative-pgid form), `setsid` fork
   behaviour, and `wait` returning 137 were **not** exercised against the
   real busybox binary (none on this host). Failure modes are loud by
   design: a mis-parsed group kill ⇒ `wait` never returns 137 / survivors
   asserted ⇒ `F2FS-REPRO: failed`, checker FAILs — never a silent PASS.
   `setsid` fork caveat: if the `setsid` child is already a process-group
   leader it forks and `$!` is not the session leader's pid; in a
   non-interactive ash script background jobs are not group leaders
   (no job control), so in-place `setsid()` is expected — unverified
   against busybox specifically.
2. **Baseline may still not crash** (see b.1). Driver fixes maximize
   eviction opportunities and attribution; they cannot inject faults the
   vendored opts don't request. Expect-crash staying red after this fix
   points at the repro blob, not the driver.
3. **Inline-frame form:** syzbot's newest trace shows
   `RIP: f2fs_post_evict_inode fs/f2fs/inode.c:988 [inline]` (no `+0x`
   after the function) with the offset frame on `f2fs_evict_inode+0x...`.
   Per task spec the checker requires `f2fs_post_evict_inode\+0x`; an
   inlined crash whose trace never prints that exact frame would FAIL
   expect-crash (false negative, loud). If observed in a real baseline
   log, widen the frame regex to also accept
   `f2fs_post_evict_inode ` (inline RIP form) — not done here because the
   spec's co-location test is exact.
4. **Teardown mountpoint parsing:** mountpoints containing spaces appear
   in `/proc/mounts` escaped as `\040`; `awk '$2'` yields the escaped
   form and `umount` will fail (logged, continuing). Repro mountpoints
   (`./syzkaller.XXXXXX/<iter>/file0`) contain no spaces, so this is a
   documented limitation, not an expected path.
5. **Zombie disambiguation** via `/proc/*/stat` assumes `comm` without
   `)` (true for `f2fs-repro`); the `sed 's/^.*) //'` strip is greedy to
   the last `) `. `RUN_SECS=0` remains a footgun (killer can fire before
   the group exists; `wait` then blocks until the watchdog) — defaults
   are 30×3=90 s < 240 s and the budget guard rejectsvalues that don't fit.

## Files

- Modified: `ci/scripts/repro-f2fs.sh`, `ci/scripts/check-log.sh`
- Written: `findings/fix-guest.md` (this file)
- Nothing else touched; kernel tree untouched.
