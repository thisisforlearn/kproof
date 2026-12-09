# FIX4 FORENSICS — CI run 48365112526 (run 4) serial logs, both legs (kproof, 2026-12-09)

Scope (read-only except this file + scratch under `artifacts/fix4-forensics/`
(`analyze.py`, `analyze2.py`, `analyze3.py`, `stats.txt`)): the two run-4
artifacts `artifacts/r4-baseline/serial.log` (235866 B, 3706 lines) and
`artifacts/r4-patched/serial.log` (231212 B, 3633 lines), counted/grepped with
python3 (all counts below are executed counts, not eyeball estimates);
`ci/scripts/repro-f2fs.sh` v3, `ci/repro/f2fs-repro.c` (footer append
`:611-628`, calls `:2236-2262`), `ci/scripts/check-log.sh`;
kernel `fs/f2fs/{super,node,f2fs,xattr,namei}.c/h` (read-only spot reads).
Mechanistic claims under test: `findings/audit3-guest.md` (B1 producer inert,
B2 footer-at-174 unreachable) and `findings/fix3-guest.md` (producer route
implemented, firing empirical).

Headline: **the footer injection never fired in either leg (0 firings over
867 mounts), and the producer never dirtied anything (0/4 file creations
succeeded, both legs)**. Both legs then failed at Evaluate for the stated
reasons with a completely clean kernel log otherwise: no `WARNING`, `BUG`,
`Oops`, `Call Trace`, panic, `inode is dirty`, `Stopped filesystem`,
`EFSCORRUPTED`, `NEED_FSCK` or `ENOENT` anywhere in either log. The producer
*did* find live f2fs mounts (twice per leg, in the first ~100 ms after the
`Mounted` line) — but the create failed every time with a shell
`Argument list too long` error that the driver's own log line mislabels as
"(read-only mount?)". Timing/aliasing is a real but secondary factor: the
producer caught a mount only 2 times per 3×30 s run.

## 1. Arming: armed on every mount, injection fired on none

| Pattern (substring count) | baseline | patched |
|---|---|---|
| `build fault injection rate: 174` | **439** | **428** |
| `build fault injection type: 0x200000` | **439** | **428** |
| `Mounted with checkpoint version = 48b305e4` | 439 | 428 |
| `inject inconsistent footer` (exact) | 0 | 0 |
| `F2FS-fs (loopN): inject ` (any fault type) | 0 | 0 |
| `inconsistent node block` (footer-fail warn, `node.c:1586`) | 0 | 0 |
| `Stopped filesystem` | 0 | 0 |

Per-loop-device arming counts are identical for rate, type and `Mounted`
lines (one trio per successful mount, all six workers):

| loop | baseline rate/type/Mounted | patched rate/type/Mounted |
|---|---|---|
| loop0 | 70 | 71 |
| loop1 | 72 | 70 |
| loop2 | 73 | 73 |
| loop3 | 76 | 71 |
| loop4 | 74 | 73 |
| loop5 | 74 | 70 |
| total | 439 | 428 |

Sample (baseline lines 394–396):
`[    3.273431] F2FS-fs (loop1): build fault injection rate: 174` /
`[    3.273492] F2FS-fs (loop1): build fault injection type: 0x200000`.
These are the mount-time prints at `fs/f2fs/super.c:92` and `:99`
(`f2fs_build_fault_attr`), and the same function resets the shared counter
(`atomic_set(&ffi->inject_ops, 0)`, `super.c:90`) on every mount.

**Did footer injection ever fire? No — 0 times in either leg, on no loop
device.** Three independent tells are all absent: no
`inject inconsistent footer in …` line (the `f2fs_info_ratelimited` print at
`fs/f2fs/f2fs.h:2164-2165`; ratelimited, but a first firing prints), no
`inconsistent node block, node_type:…` warn (the failure output of the
footer sanity check at `fs/f2fs/node.c:1586-1590`, reached via the
`time_to_inject(sbi, FAULT_INCONSISTENT_FOOTER)` at `node.c:1581`), and no
`Stopped filesystem`/`stop_checkpoint` consequence. Caveat, stated
honestly: both prints are ratelimited, so the log strictly proves "no
*printed* firing"; combined with zero `EFSCORRUPTED`/`NEED_FSCK` text and
zero suppression markers, "never fired" is the only reading consistent with
all 867 mounts. This empirically confirms audit3 B2's bound (10–50
footer-eligible calls per mount ≪ 174, counter reset per mount) — and, just
as importantly, **no mount was ever suppressed**: the guard stayed clear
throughout, so the legs' failure is absence of a strand, not a manufactured
`CP_ERROR`.

## 2. Producer activity: found mounts twice per leg, dirtied nothing

Producer counts (identical pattern in both legs):

| Pattern | baseline | patched |
|---|---|---|
| `producer:` lines total | 4 | 4 |
| `producer: dirtied …` (create+chmod success) | **0** | **0** |
| `producer: write failed …` | 2 | 2 |
| `producer: chmod 600 failed …` | 0 | 0 |
| `producer: drop_caches done …` | 2 | 2 |
| `producer: drop_caches failed …` | 0 | 0 |
| shell stderr `repro-f2fs.sh: line 299: can't create …` | 2 | 2 |
| `.kproof_dirty` lines | 6 | 6 |

Every attempt, verbatim (userspace lines carry no kernel timestamp; the
preceding kernel lines are shown as serial-order context):

Baseline, iteration 1 (lines 1776–1781):
```
[   43.745143] F2FS-fs (loop3): Mounted with checkpoint version = 48b305e4
[   43.745509] F2FS-fs (loop3): Corrupted max_depth of 3: 4294967295
/repro-f2fs.sh: line 299: can't create /syzkaller.hJ5IEb/6/file0/.kproof_dirty_72_1: Argument list too long
F2FS-REPRO: producer: write failed for /syzkaller.hJ5IEb/6/file0/.kproof_dirty_72_1 (mp=/syzkaller.hJ5IEb/6/file0, read-only mount?)
[   43.791765] sh (1736): drop_caches: 3
F2FS-REPRO: producer: drop_caches done after dirty /syzkaller.hJ5IEb/6/file0/.kproof_dirty_72_1 (mp=/syzkaller.hJ5IEb/6/file0)
```

Baseline, iteration 2 (lines 3559–3566): same shape —
`[   95.571174] F2FS-fs (loop5): Mounted …`, `[   95.572885] … Corrupted max_depth …`,
`/repro-f2fs.sh: line 299: can't create /syzkaller.QDvRIe/21/file0/.kproof_dirty_72_1: Argument list too long`,
`F2FS-REPRO: producer: write failed for … (mp=/syzkaller.QDvRIe/21/file0, read-only mount?)`,
`[   95.665317] sh (3399): drop_caches: 3`, drop-done line.

Patched, iteration 2 (lines 2747–2752 and 3266–3277): same shape —
`can't create /syzkaller.P1vsP9/4/file0/.kproof_dirty_71_1: Argument list too long`
(loop4 `Mounted` 75.428318) and
`can't create /syzkaller.Uqp0Gc/16/file0/.kproof_dirty_71_2: Argument list too long`
(loop1 `Mounted` 89.801061), each followed by its `write failed … (read-only mount?)`
and `drop_caches done after dirty …` lines.

Answers to the task questions:

- **Did the producer find live f2fs mounts? Yes — twice per leg.** The
  producer logs only when its `awk '$3 == "f2fs"'` scan (`repro-f2fs.sh:295`)
  returns a mountpoint; empty scans are silent (there is no per-scan log
  line in v3). Each catch listed exactly one mountpoint (one attempt per
  catch). Distinct attempted mountpoints: baseline
  `/syzkaller.hJ5IEb/6/file0`, `/syzkaller.QDvRIe/21/file0`; patched
  `/syzkaller.P1vsP9/4/file0`, `/syzkaller.Uqp0Gc/16/file0` — **2 distinct
  mountpoints per leg**. (The only other mountpoint named anywhere is the
  patched teardown umount `/syzkaller.Uqp0Gc/23/file0`, §2 below, for 3
  distinct visible paths in that leg.)
- **Did file creation/chmod succeed? Creation failed 4/4; chmod was never
  reached.** `printf x > file` is `repro-f2fs.sh:299`; the `chmod 600` at
  `:300` runs only inside the success branch, and there are 0 `dirtied`
  and 0 `chmod failed` lines. The `drop_caches done after dirty …` lines
  are misleading wording: the drop at `:305-309` executes unconditionally
  after a failed write too, and the kernel confirms it ran (the four
  `sh (1736|3399|3335): drop_caches: 3` lines above). No inode was created,
  let alone dirtied.
- **The failure was not read-only.** The driver's `(read-only mount?)` is a
  hardcoded guess in the log string (`repro-f2fs.sh:303`), not the errno.
  The actual shell stderr immediately preceding each `write failed` line
  (line 299 of the driver) says `Argument list too long` (E2BIG text) in
  all 4 attempts, both legs. The string `Read-only file system`/`EROFS`
  appears **0 times** in either log (the only `read-only` hits are the boot
  line `Write protecting the kernel read-only data` and the driver's own
  parenthetical). In the f2fs tree the only `-E2BIG` returns are the
  file-block-offset overflow (`fs/f2fs/node.c:812`) and the xattr-size
  check (`fs/f2fs/xattr.c:658`); `fs/f2fs/namei.c:502` returns
  `-ENAMETOOLONG` for over-long names (this 18-char name is not one). The
  log alone does not prove which path returned the error — §5 ranks this.

Preflight and teardown (the rest of the driver log; 35 `F2FS-REPRO:` lines
baseline, 37 patched — the +2 are the one patched umount pair):

- Preflight fully passed both legs, e.g. baseline lines 371–383:
  `F2FS-REPRO: watchdog armed (240s)`, `preflight ok: /f2fs-repro executable`,
  `preflight ok: setsid available`, `preflight ok: /dev/loop0 exists`,
  `preflight ok: /tmp writable`, `preflight ok: f2fs listed in /proc/filesystems`
  (the bare `\tf2fs` line at baseline 379 / patched 382 is the `grep f2fs
  /proc/filesystems` output at `repro-f2fs.sh:135`),
  `budget: iterations*run_secs=90s + cleanup/teardown allowance=45s = 135s < watchdog 240s`,
  `preflight done fail_flag=0`. The only preflight-adjacent failures are the
  expected `mount sysfs failed (already mounted by /init?)` /
  `mount devtmpfs failed (already mounted by /init?)` usability notes.
- Iterations: `iteration N finished rc=137` **3× per leg** (baseline lines
  1477/2584/3697; patched 1448/2535/3622), `F2FS-REPRO: done` 1× per leg,
  `F2FS-REPRO: ERROR` 0, `watchdog fired` 0.
- Teardown: `teardown done teardown_ok=1` **3× per leg**, each teardown
  logging both `drop_caches (prune-before-sync) done` and
  `second drop_caches done` (kernel-confirmed: 6× `sh (71|72): drop_caches: 3`
  from the main shell per leg, 8 kernel drop lines total including the 2
  producer drops). Umount attempts in teardown: **baseline 0** (all three
  iterations — the repro workers had already unmounted everything via
  `remove_dir`, so the umount loop at `repro-f2fs.sh:175-183` saw an empty
  list); **patched 1**, in iteration 2 only:
  `F2FS-REPRO: teardown: umount /syzkaller.Uqp0Gc/23/file0` /
  `… done` (lines 3626–3627), 0 umount failures. No `kill_session:` lines
  in either leg.

## 3. Eviction/writeback evidence: none — the kernel log is six messages, repeated

Counts in **both** legs (all zero unless noted): `WARNING` 0, `BUG` 0,
`kernel BUG at fs/f2fs/inode.c:` 0, `inode.c:877` 0, `inode.c:988` 0,
`Oops` 0, `Call Trace` 0, `RIP:` 0, `Kernel panic` 0, `inode is dirty` 0
(neither the post-evict warn nor the delete-path warn),
`f2fs_post_evict_inode` 0, `f2fs_pre_evict_inode` 0, `EFSCORRUPTED` 0,
`NEED_FSCK` 0, `ENOENT` 0, `EIO` 0, `I/O error` 0, `evict` 0, `writeback` 0,
`remount` 0, `Stopped filesystem` 0. `umount` appears only as the 2 patched
teardown userspace lines; `panic` appears twice per leg only inside the
boot command line (`[    0.000000] Command line: console=ttyS0,115200
earlyprintk=serial,ttyS0,115200 panic=-1 oops=panic loglevel=7`, line 17).
A case-insensitive `error` search over the whole log (excluding
`F2FS-REPRO:`) finds exactly one hit per leg, at boot:
`[    1.205821] faux_driver regulatory: Direct firmware load for regulatory.db failed with error -2`
(baseline line 350; patched `[    1.236713] … -2`, line 353) — unrelated.

Stronger: the complete `F2FS-fs` message taxonomy in each log is exactly
six messages, each once per mount — `build fault injection rate: 174`,
`build fault injection type: 0x200000`, `invalid crc value`,
`f2fs_recover_fsync_data: recovery fsync data, check_only: 0`, `Mounted with
checkpoint version = 48b305e4`, `Corrupted max_depth of 3: 4294967295`
(439 each baseline; 428 each patched, with one patched `invalid crc value`
glued mid-line after `executing program` at line 1718:
`executing program[   43.089253] F2FS-fs (loop4): invalid crc value` — hence
427 line-anchored + 1 glued = 428 by substring). There are no other f2fs
kernel messages in 3706/3633 lines. So: no eviction errors, no writeback
errors, no remount activity *printed*, no corruption complaints beyond the
per-mount `invalid crc`/`Corrupted max_depth` pair that every mount of this
image produces.

Honest limit: clean eviction is silent, so the logs cannot count evictions;
what they prove is that **no inode was evicted while dirty** (that event
prints a BUG/warn on baseline and the patched warn on the patched kernel —
both absent, including the delete-path warn that baseline would print).
The 867 mounts were unmounted by the repro's own `remove_dir`
(`f2fs-repro.c:654-740`) after each cycle, evidently without incident.

Checker 877 handling (`ci/scripts/check-log.sh`): the scan loop at
`:69-88` explicitly skips any `fs/f2fs/inode.c:877!` BUG line
(`saw_877=true; continue`, `:72-75`) so a `:877` window can never anchor a
crash PASS; `:97-99` FAILs an 877-only log with the "wrong assertion"
message; clean mode FAILs on any inode.c BUG at `:103`. In these logs none
of that machinery engaged: `bug_seen=false` in both legs (0 `BUG` substring
hits at all), so baseline failed at the generic `:100` message ("no kernel
BUG at fs/f2fs/inode.c:<n> with a f2fs_post_evict_inode frame …") and the
patched leg passed the no-BUG (`:103`), no-panic (`:104-106`) and arming
(`:107`, 428 hits) gates and failed exactly at the warn gate (`:108`,
"fix warning … never fired") — before the `done`/rc=137 gates, which it
would have passed anyway (1× `done`, 3× `finished rc=137`).

## 4. Timing reconstruction

Userspace `F2FS-REPRO:` lines are untimestamped; kernel-clock brackets
below use the nearest preceding/following `[\s*T]` kernel lines (serial
order). Iteration brackets (kernel seconds):

| boundary | baseline bracket | patched bracket |
|---|---|---|
| iter0 start → first kernel activity | (1.981, 3.258] | (2.060, 3.387] |
| iter0 finished | [32.088, 34.541) | [31.966, 34.688) |
| iter1 start bracket | ~34.550 | ~34.697 |
| iter1 finished | [65.435, 68.005) | [65.712, 68.235) |
| iter2 start bracket | ~68.011 | ~68.243 |
| iter2 finished | [98.639, 101.523) | [99.268, 102.805) |
| `done` printed | ≤101.530 | ≤102.805 (next line is ACPI S5) |

Each iteration's active span is ≈29–31 s of kernel time, matching
`RUN_SECS=30` group-kill; each finish→next-start teardown/cleanup gap is
≈2.5 s of kernel silence punctuated only by the teardown `drop_caches`
lines. Mounts per iteration (by serial position): baseline 146/146/147,
patched 141/144/143. `executing program` lines per iteration: baseline
150/152/153, patched 147/149/147.

Mount-cycle timing (from the 439/428 `Mounted` timestamps, t=3.312→98.637
baseline, 3.431→99.260 patched):

- Consecutive `Mounted` lines across all 6 workers: median gap 0.131 s
  (baseline) / 0.129 s (patched), mean 0.218/0.224 s, p90 ≈0.50/0.49 s —
  a mount completes roughly every 130–220 ms somewhere in the system.
- Same-loop `Mounted`→next-`Mounted` (one worker's full loop() cycle:
  loop setup + decompress + mount + chmod + remount-RO + exit +
  `remove_dir` umount/unlink + next iteration): pooled median **1.244 s**
  baseline (mean 1.318, p10 1.010, p90 1.381, range 0.627–5.685) and
  **1.271 s** patched (mean 1.357, p10 1.048, p90 1.407, range
  0.683–5.721); 97% of cycles <2 s in both legs, the tail being
  inter-iteration teardown gaps. Per-loop medians are all 1.22–1.30 s.
- `Corrupted max_depth` follows its `Mounted` by median 0.0019 s /
  0.0022 s (max <8 ms) — it is part of the mount/first-lookup sequence on
  every cycle, not a producer artifact.
- **Producer catches vs iteration boundaries**: baseline attempts at
  kernel ≈43.7 s (iteration 1, ~9 s in) and ≈95.6 s (iteration 2, ~27 s
  in, ~3 s before that iteration's finish bracket); **0 attempts in
  iteration 0**. Patched attempts at ≈75.4 s and ≈89.8 s, both in
  iteration 2; **0 attempts in iterations 0 and 1**. Each attempt's serial
  position is 3 lines after a `Mounted`+`Corrupted` pair on loop3/loop5
  (baseline) or loop4/loop1 (patched), and the producer's own
  `drop_caches` kernel line lands 47/94 ms (baseline) and 71/80 ms
  (patched) after that mount's `Mounted` timestamp — i.e. every catch
  happened while that mount was <~100 ms old, inside its RW window before
  the repro's chmod (`f2fs-repro.c:2248`) / bind-remount-RO (`:2261-2262`)
  sequence could plausibly have completed and been unmounted.

Did mounts live long enough for the 2 s producer loop? The per-worker
cycle (1.24 s median) already exceeds the scan period's *aliasing* comfort:
the mount-visible window per cycle is only the mount→umount slice of that
1.24 s (the rest is loop decompression, `remove_dir` teardown, forks), and
the RW slice is smaller still (mount return → remount-RO in the same
grandchild). The producer sleeps 2 s between scans (`repro-f2fs.sh:311`)
plus scan/attempt work; over 90 s that is at most ~45 scans, and it caught
a mount exactly twice per leg — always exactly one mountpoint, always
<100 ms after `Mounted`. Scans that found nothing are invisible in the log
(no per-scan line), so the exact miss count is unobservable; but 2 catches
with 0 RO-failures (an RO catch would log a different shell error) shows
the catches that did happen landed in the RW slice, and the binding
constraint there was not timing.

## 5. Verdict per mechanism

(i) **Arming fired? Armed yes, injection no.** 439/428 mounts armed
(rate 174 + type 0x200000 printed per mount, all six loop devices), 0
footer injections in 867 mounts, 0 `Stopped filesystem`. Audit3 B2 is
empirically confirmed: at rate 174 with a per-mount counter reset, the
threshold is never reached by this program. No suppression occurred
either — the failure mode is pure absence.

(ii) **Producer dirtied anything? No.** 0/2 creates succeeded per leg
(4/4 across the run), chmod never reached, 0 dirtied inodes, 0 files.
The producer's post-attempt `drop_caches` did run (kernel-confirmed) but
pruned nothing of its own. (The repro's own unaided route — chmod of
`./file0` at `f2fs-repro.c:2248` — likewise left no trace: no warn/BUG.)

(iii) **Any inode evicted while dirty? No evidence, and positive evidence
against.** No post-evict warn, no delete-path warn, no BUG at any line
number, in either leg, across 867 mount/unmount cycles each ending in
`remove_dir` umounts plus 3 teardown prune-first (and 3 post-umount)
`drop_caches` passes per leg. Nothing was stranded; nothing needed healing-or-not because nothing
dirty was ever created by the producer.

(iv) **What was specifically missing — ranked:**

1. **The producer's create fails deterministically on the image's root
   directory (direct log evidence, sufficient alone).** 4/4 attempts, both
   legs, both kernels, same instant relative to mount (<100 ms in, RW
   window), same shell error text `Argument list too long` from
   `repro-f2fs.sh:299`. The driver's "(read-only mount?)" label is wrong —
   an RO mount would produce `Read-only file system` text, which appears
   nowhere. Whatever the corrupted root (every mount prints `invalid crc
   value` + `Corrupted max_depth of 3: 4294967295`) does to a guest
   `open(O_CREAT)` in that directory, it fails before any inode exists for
   chmod/drop_caches to work on. This is the proximate cause of both
   Evaluate failures, and it was invisible in rounds 2–3 because no
   previous run had serial evidence at this spot.
2. **Footer injection at 174/mount never reaches threshold (direct log
   evidence, independently sufficient).** 0 firings/867 mounts confirms
   audit3 B2's per-mount call bound. This route was never going to strand
   or suppress anything in this program; it can be dropped or re-justified
   with per-mount counts, but it is not why a strand is missing — the image
   route (rank 1) is the one the design relies on.
3. **Scan aliasing thinned the catches (contributing, not root cause).**
   2 s scan vs ~1.24 s worker cycle and a sub-100 ms RW slice: 2 catches
   per leg, 0 in baseline iter0 and patched iter0–1. But the catches that
   occurred failed at create (rank 1), so perfect catching would only have
   produced more E2BIG lines. "Producer never saw a mount" is false;
   "producer never dirtied" is true.
4. **Audit3 B1's LRU/LOCKED-heal argument remains untested by this run**
   (code-derived, neither confirmed nor refuted by run-4 logs): because
   create never succeeded, the logs contain no dirtied inode whose prune
   behavior could be observed. If rank 1 is fixed, B1 predicts the current
   producer still cannot strand; run-4 neither proves nor disproves it.

**Instrumentation that would prove rank 1 (and close ranks 3–4) next run —
driver-only additions to `dirty_producer_loop`:**

- Per-scan line, even when empty: `producer: scan#<n> mounts=[<list>]`
  (one line per 2 s scan; makes the denominator — total scans vs catches —
  observable for the first time).
- At each attempt, dump the exact `/proc/mounts` line for that mountpoint:
  `producer: mounts_line=$(grep " $mp " /proc/mounts)` — its `rw`/`ro`
  field settles RW-vs-RO at the attempt instant (today's logs cannot).
- `ls -la "$mp"` and `stat "$mp"` before the create attempt, and again
  after the drop_caches (root dir mode/ino, whether `.kproof_dirty_…`
  ever appears, whether the directory is readable/listable at all).
- Log the create and chmod exit codes separately and immediately
  (`printf …; echo "producer: create rc=$? file=… mp=…"`, same for chmod,
  plus `stat`/`ls -i` of the file on success to record its inode number) —
  replacing the current combined branch + hardcoded "(read-only mount?)"
  guess, and keeping the shell's own stderr line (already on serial).
- A control attempt per scan context: same create in `/tmp`
  (`producer: control create rc=…`) to separate a shell/mechanism fault
  in the producer itself from an f2fs-root fault.
- On create success, `stat` the known image file (`$mp/file0` does not
  exist there — the mountpoint *is* `…/file0`; use `stat "$mp"` = root
  ino) and retry-create once after 100 ms, logging both rc's, to test
  whether the E2BIG is transient (early-mount state) or permanent for
  that mount.

With those lines, a single run distinguishes: create-fails-always (rank 1,
permanent), create-fails-only-early (timing), create-succeeds-but-chmod/
prune behavior (rank 4/B1 testable at last, with the dirtied ino named).

## Validation limits

READ-ONLY analysis as briefed: no repo/kernel files modified (this file +
scratch under `artifacts/fix4-forensics/` only), nothing built, committed or
booted. Counts are substring/line counts over the two artifact logs as
downloaded (sizes above match the brief); userspace driver lines are
untimestamped in the serial log, so attempt timings are brackets from
neighbouring kernel timestamps as noted. The E2BIG mechanism inside f2fs is
identified only to the two candidate `-E2BIG` sites in tree; the log proves
the errno text and its uniformity, not the internal path.
