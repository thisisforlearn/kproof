# kernel BUG in jffs2_do_read_inode — verification (extid 40179a6b1f86287d2848)

Verified 2026-12-10 against local tree `D:\bugs-in-linux\linux` (mainline, HEAD per prior
triage 36727e33dc6a 2026-12-07) and the live syzbot page/thread/C-repro fetched today.
Prior triage (`findings/fresh-syzbot.md` rank 1) was directionally right but imprecise in
two places, corrected below: (a) the trigger is not primarily "open_by_handle_at racing a
normal eviction" — it requires the `iget_failed()` unhash-before-evict path (or GC fetch);
(b) the C repro uses loop+block2mtd, **not** mtdram.

## 1. Syzbot bug page (fetched 2026-12-10)

- Status: **upstream open**, subsystem `jffs2`, label `prio:normal`. Reported
  2026-12-03 07:10 (first crash 7d12h ago, last 3d15h ago at fetch time).
- **Crashes: 4** listed: 2026-12-02 (693c2e04e3f1, ci-upstream-kasan-gce-smack-root),
  2026-12-05 ×2 and 2026-12-06 (28a23309c8e4, smack-root + badwrites-root). All x86-64 GCE,
  KASAN, PREEMPT_RT(full). Still crashing on Dec-06 HEAD — not fixed, not invalid.
- Repro: **C only** (no syz repro). AI jobs: `repro-c` **Reproduced ✅** (2026-12-05),
  cause-bisect (points at 2005 commit 67e345d17ff8 "[JFFS2] Prevent ino cache removal for
  inodes in use" — treat as hint, mechanism below is the real story), security assessment
  (DenialOfService ✅, not memory-corruption/exploitable).
- **Two distinct crashing stacks** (both at `fs/jffs2/readinode.c:1365`, R09/R12 = 6):
  1. Original report 2026-12-03, `Comm: jffs2_gcd_mtd0`:
     `jffs2_iget (fs.c:277) ← jffs2_gc_fetch_inode (fs.c:673) ←
     jffs2_garbage_collect_pass (gc.c:454) ← jffs2_garbage_collect_thread`.
  2. C-repro crash 2026-12-05, `Comm: syz-executor269`:
     `jffs2_iget (fs.c:277) ← generic_fh_to_dentry (fs/libfs.c:1472) ←
     exportfs_decode_fh_raw ← do_handle_open` (i.e. `open_by_handle_at`).
  Preceding log lines in sample 2 are diagnostic: `requested to read a nonexistent ino 2`,
  `Eep. Trying to read_inode #2 when it's already in state 5!` (×1), then `nonexistent ino 2`
  again, then BUG. State 5 = READING was hit-and-handled (−ENOENT) twice before state 6 crashed.
- Discussions: exactly **1 thread, 0 human replies** — `[syzbot] [jffs2?] kernel BUG in
  jffs2_do_read_inode`, containing only the two syzbot messages (2026-12-03 initial +
  2026-12-05 "C reproducer found"). One "retest repro" patch-test request 2026-12-05 with
  **no patch attached** (retest on HEAD 28a23309c8e4). No PATCH label, no fix-bisect, no
  AI-patch job listed (unlike several other syzbot bugs).

## 2. Code re-verification (local tree)

### State enum — `fs/jffs2/nodelist.h:188-194` (in-memory only, not on-disk)

```c
#define INO_STATE_UNCHECKED     0  /* CRC checks not yet done */
#define INO_STATE_CHECKING      1  /* CRC checks in progress */
#define INO_STATE_PRESENT       2  /* In core */
#define INO_STATE_CHECKEDABSENT 3  /* Checked, cleared again */
#define INO_STATE_GC            4  /* GCing a 'pristine' node */
#define INO_STATE_READING       5  /* In read_inode() */
#define INO_STATE_CLEARING      6  /* In clear_inode() */
```

There is **no INO_STATE_BAD/PENDING** — 7 values total, all kernel-RAM state in
`struct jffs2_inode_cache`. A crafted image cannot encode state 6 on-disk; it can only
arrange for the kernel to *enter* CLEARING at a racy moment (see §2.4). **A race is required.**

### The crashing switch — `fs/jffs2/readinode.c:1339-1366` (`jffs2_do_read_inode`, under `c->inocache_lock`)

```c
switch(f->inocache->state) {
case INO_STATE_UNCHECKED:
case INO_STATE_CHECKEDABSENT:
    f->inocache->state = INO_STATE_READING;
    break;
case INO_STATE_CHECKING:
case INO_STATE_GC:
    /* wait for whoever's got it to finish */
    sleep_on_spinunlock(&c->inocache_wq, &c->inocache_lock);
    goto retry_inocache;
case INO_STATE_READING:
case INO_STATE_PRESENT:
    /* Eep... read_inode() again before clear_inode() has finished */
    JFFS2_ERROR("Eep. Trying to read_inode #%u when it's already in state %d!\n", ...);
    f->inocache = NULL;             /* -> -ENOENT below (ino != 1) */
    break;
default:
    BUG();                          /* readinode.c:1365 — CLEARING (6) lands here */
}
```

With CLEARING added, `default` becomes unreachable for any defined enum value (only memory
corruption / a future 8th state hits it). All 7 states audited: UNCHECKED/CHECKEDABSENT
(claim, correct), CHECKING/GC (wait, correct — owners wake wq, see below), PRESENT/READING
(fail-cleanly, correct), **CLEARING (missing → BUG — the bug)**.

### Where CLEARING is set — `jffs2_do_clear_inode`, `fs/jffs2/readinode.c:1413-1447`

```c
mutex_lock(&f->sem);
deleted = f->inocache && !f->inocache->pino_nlink;
if (f->inocache && f->inocache->state != INO_STATE_CHECKING)
    jffs2_set_inocache_state(c, f->inocache, INO_STATE_CLEARING);   // :1422-1423
if (f->metadata) { ... jffs2_free_full_dnode(f->metadata); }
jffs2_kill_fragtree(&f->fragtree, deleted?c:NULL);                  // :1431, loops, cond_resched
... free dents ...
if (f->inocache && f->inocache->state != INO_STATE_CHECKING) {
    jffs2_set_inocache_state(c, f->inocache, INO_STATE_CHECKEDABSENT); // :1440-1441, wakes wq
    if (f->inocache->nodes == (void *)f->inocache)
        jffs2_del_ino_cache(c, f->inocache);
}
mutex_unlock(&f->sem);
```

Exit from CLEARING is **guaranteed** (barring a hang in the frees): `jffs2_set_inocache_state`
(`fs/jffs2/nodelist.c:408-414`) sets state under `inocache_lock` and `wake_up(&c->inocache_wq)`.
`sleep_on_spinunlock` (`fs/jffs2/os-linux.h:41-49`) adds a waitqueue entry, sleeps
TASK_UNINTERRUPTIBLE with the spinlock *released*, so the clearing thread can always take
`inocache_lock` and complete the transition. (The `!= CHECKING` guards exist for the
CRC-check caller `jffs2_do_crccheck_inode` (readinode.c:1392-1411), which sets CHECKING
instead; its caller in gc.c resets to CHECKEDABSENT at gc.c:242.)

### How a second reader reaches do_read_inode in CLEARING — the iget_failed hole

Normal path is safe: `evict()` calls `op->evict_inode()` **before** `remove_inode_hash()`
(`fs/inode.c:828-837`; jffs2 hooks this at `fs/jffs2/fs.c:238-251`), so while CLEARING runs
the dying inode is still hashed with I_FREEING and `iget_locked()` waits in
`__wait_on_freeing_inode()`. `jffs2_iget` itself short-circuits (`fs.c:265-269`): a found
inode without I_NEW is returned without calling do_read_inode.

The hole is `iget_failed()` (`fs/bad_inode.c:245-250`):

```c
void iget_failed(struct inode *inode) {
    make_bad_inode(inode);   /* remove_inode_hash(inode) FIRST — bad_inode.c:209 */
    unlock_new_inode(inode);
    iput(inode);             /* now evict -> jffs2_do_clear_inode, unhashed */
}
```

`jffs2_iget` calls `iget_failed()` on any do_read_inode/read_dnode error (`fs.c:364-369`);
creation paths (`jffs2_create/mkdir/symlink/mknod`, and `jffs2_new_inode` insert failure)
do the same. Once unhashed, a concurrent `iget_locked()` for the same ino allocates a
**brand-new** VFS inode (no freeing-wait), `jffs2_iget` sees I_NEW, and `jffs2_do_read_inode`
looks up the shared `inocache` — which the evicting thread has meanwhile put in CLEARING.
Lock picture at BUG: victim holds its *own* new inode's `f->sem` + I_NEW (`fs.c:271-277`)
and `inocache_lock` (briefly, in do_read_inode); clearer holds the *old* inode's `f->sem`.
Different objects — no self-deadlock, and (verified by grep) neither `do_clear_inode`,
`jffs2_kill_fragtree`, nor `jffs2_mark_node_obsolete` (`nodemgmt.c:586+`, takes
`erase_free_sem` + `erase_completion_lock`) acquires `c->alloc_sem`, which the GC victim
*does* hold (gc.c:134) across `jffs2_gc_fetch_inode` (gc.c:454). See caveat in §3 re xattr.

### The C repro's exact trigger (fetched, `x=16cb5e6d580000`)

Self-built 384 KiB image (6×64 KiB blocks, written to a **loop device → block2mtd**,
erase-size 65536, mounted jffs2 at `/tmp/jffs2_mnt`):
- ino 2: 32 dirents (`badlink_0..31`, DT_LNK, pino 1), **50 disjoint REG data nodes**
  (frags at 1000+d·64 — explicitly "to widen clear_inode window"), then the latest node is a
  **symlink with csize=500 > JFFS2_MAX_NAME_LEN (254)**; padding makes block 0 very_dirty;
  blocks 1–3 very_dirty (GC pressure), 4–5 free.
- Threads ×20 s: 10 dentry readers (`stat/lstat/open/readlink /tmp/jffs2_mnt/badlink_*`),
  10 handle readers (`open_by_handle_at(mount_fd, {ino=2,gen=0}, O_RDONLY)` in a tight loop),
  2 writers (create/write/unlink scratch files), 1 kicker (`kill(gcd_pid, SIGHUP)` every
  100 µs to stir `jffs2_gcd_mtd0`), optional HW-breakpoint delay injector on
  `jffs2_kill_fragtree` (~500 µs/hit; repro continues without it if unavailable).

Kernel sequence per cycle: dentry reader → `jffs2_iget(2)` → CHECKEDABSENT→READING →
`jffs2_do_read_inode_internal` → symlink case `csize(500) > 254` returns **-ENAMETOOLONG**
(readinode.c:1269-1270) **leaving state = READING** (this and ~7 sibling error returns at
:1226/:1233/:1274/:1285/:1301/:1306/:1313 skip the READING→CHECKEDABSENT reset that
:1164/:1173/:1204 do perform) → `iget_failed()` unhashes → `iput`→`evict`→`do_clear_inode`
sets CLEARING → `jffs2_kill_fragtree` walks 50 frags (vacating slowly, `cond_resched()`
per frag, nodelist.c:581) → a handle-reader thread's fresh iget (or GC's fetch) observes
CLEARING → `BUG()` 1365. The state-5 "Eep" log line in the crash is the same race landing
a few µs earlier (while still READING), handled as -ENOENT. **Deterministic-ish, not
deterministic**: pure race, but massively amplified (50-frag window × 10 spinning handle
threads × optional breakpoint stall); syzbot's AI `repro-c` job reproduced it on 2026-12-05.

### Two more unguarded CLEARING sites in gc.c (same root omission)

1. CRC-check phase, `gc.c:198-231`: selection loop (gc.c:163-165) only skips
   CHECKEDABSENT/PRESENT, so a CLEARING inocache with `pino_nlink != 0` is picked, then
   `switch(ic->state)` has cases CHECKEDABSENT/PRESENT (skip), GC/CHECKING (`BUG()` :209),
   READING (wait :211-223), UNCHECKED (fallthrough to CHECKING) — **CLEARING hits
   `default: BUG()` at gc.c:226**.
2. GC main phase, `gc.c:365-419`: CHECKEDABSENT/PRESENT handled, UNCHECKED/CHECKING/GC
   `BUG()` (:395), READING dropped-`alloc_sem`+wait+return (:397-418) — **CLEARING has no
   case and no default**, so it silently falls through, drops `inocache_lock`, and calls
   `jffs2_gc_fetch_inode(c, inum, !nlink)` (gc.c:454) → `jffs2_iget` → the reported BUG
   (this is exactly stack 1 above).

Precedents already in-tree that CLEARING is a legitimate transient: `jffs2_del_ino_cache`
refuses to free the cache in READING/CLEARING (nodelist.c:476-482); `jffs2_gc_fetch_inode`'s
unlinked path uses `ilookup()` + wait-if-not-CHECKEDABSENT instead of iget (fs.c:630-666);
`generic_fh_to_dentry` (fs/libfs.c:1460-1476) is a dumb pass-through to `jffs2_iget`, so the
fix belongs in jffs2, not exportfs.

## 3. Fix design

**Recommended (minimal, semantics-restoring): treat CLEARING like CHECKING/GC — wait and retry**
in `jffs2_do_read_inode`. This replicates exactly what `__wait_on_freeing_inode` would have
done had `iget_failed` not unhashed first: after CLEARING → CHECKEDABSENT, retry claims the
inocache (→READING) and reads the inode afresh — a *valid* inode opened via
`open_by_handle_at` mid-eviction now succeeds instead of spuriously failing, and in the
repro the retry simply re-fails cleanly with -ENAMETOOLONG (then its own `iget_failed`
cycle repeats without panicking).

```diff
--- a/fs/jffs2/readinode.c
+++ b/fs/jffs2/readinode.c
@@ -1345,6 +1345,7 @@ int jffs2_do_read_inode(...)
 		case INO_STATE_CHECKING:
 		case INO_STATE_GC:
+		case INO_STATE_CLEARING:
 			/* If it's in either of these states, we need
 			   to wait for whoever's got it to finish and
 			   put it back. */
```

Safety argument: (i) sleeper releases `inocache_lock` (os-linux.h:46) so clearer can finish;
(ii) clearer *must* exit CLEARING via `jffs2_set_inocache_state(..., CHECKEDABSENT)` which
wakes `inocache_wq` (nodelist.c:408-414, readinode.c:1441) — no lost wakeup, same guarantee
CHECKING/GC waits already rely on; (iii) waiter holds only its own new inode's `f->sem`/I_NEW,
never the dying inode's `f->sem`; (iv) no `alloc_sem` is taken by the clear/mark-obsolete
path (grep-verified; mark_obsolete takes `erase_free_sem`/`erase_completion_lock`, neither
held by the sleeper), so even the GC caller (holding `alloc_sem` since gc.c:134) cannot
deadlock the clearer. **Caveat to confirm before posting:** with `CONFIG_JFFS2_FS_XATTR`,
`jffs2_do_clear_inode` first calls `jffs2_xattr_delete_inode` (readinode.c:1418) — verify it
cannot block on `alloc_sem`; if it can, the gc.c-side cases below (which drop `alloc_sem`
before sleeping, mirroring READING at gc.c:404) become mandatory rather than optional.
No UAF risk: the waiter never touches the dying inode's fragtree/dents/metadata — it only
re-reads `ic->state` under `inocache_lock` after each wakeup, and `jffs2_del_ino_cache`
already refuses to free an ic in CLEARING (nodelist.c:481).

**Completeness (same pattern, gc.c):** add CLEARING beside READING in both GC switches —
CRC phase (gc.c:211): save `check_ino`, drop `alloc_sem`, sleep, `return 0`;
main phase (gc.c:397): drop `alloc_sem`, sleep, `return 0`. With these, GC never even enters
fetch while CLEARING, closing BUG sites gc.c:226 and the gc.c:454 fallthrough independently
of the readinode fix. Each is a copy of the adjacent READING case; risk is review surface,
not semantics.

**Rejected/minimal alternative:** group CLEARING with READING/PRESENT (log + `inocache=NULL`
→ -ENOENT). One line, zero deadlock surface, matches the existing "Fail. That's probably
better than allowing it to succeed" stance — acceptable if a maintainer prefers it, but it
makes `open_by_handle_at` on a perfectly valid file fail transiently with ENOENT (arguably
should be -EIO), and GC passes abort with error (harmless; background thread retries).
Return-`-EIO`-instead-of-wait has the same downside. **Do not** return a partially-read inode
under any variant, and do not special-case ino 1: nulling `f->inocache` for ino 1 falls into
the alloc-fresh-root-cache path (readinode.c:1370-1383) while the old cache is still CLEARING
— another reason the wait-and-retry form is cleaner than the fail form.

**Keeping `default: BUG()`:** after the fix it is unreachable for all 7 defined states and
state cannot be set from disk, so keeping it (minimal patch) is defensible; downgrading to
`pr_err + -ENOENT` is optional hardening against future enum additions, recommend leaving
it out of a first patch to keep review trivial. **Adjacent, separate-patch-worthy:** make
`jffs2_do_read_inode_internal` reset READING→CHECKEDABSENT on *all* error returns (as at
:1164) instead of relying solely on `iget_failed`→evict to rescue the state — shrinks the
stuck-READING window but is not required to fix this BUG.

Fixes tag: the 2005 bisect (67e345d17ff8) is the commit that made CLEARING a
non-freeable in-flight state; whether to claim it as `Fixes:` is maintainer's call — the
missing switch case is effectively as old. Include `Reported-by: syzbot+40179a6b...` per
syzbot instructions regardless.

## 4. Duplicate check

- Syzbot bug page + full Google Groups thread fetched: only syzbot messages (2026-12-03
  initial with GC stack; 2026-12-05 C-repro-found with handle stack). **No human reply, no
  [PATCH], no fix-bisect, no AI-patch job** for this bug.
- lore.kernel.org, patchwork.kernel.org and git.kernel.org all returned an Anubis bot-wall
  to the fetcher on 2026-12-10, and the web-search tool failed (HTTP 402) — lore/patchwork
  could **not** be searched directly from here. Mitigation: syzbot's thread mirrors the lore
  thread and its Discussions table would show a PATCH reply; none exists. Residual risk is
  low but nonzero — re-check lore (`jffs2_do_read_inode INO_STATE_CLEARING`) in a real
  browser before posting. No fix for this BUG exists in the local tree (verified present).

## 5. CI feasibility (QEMU guest)

Correcting prior triage: repro needs **loop + block2mtd, not mtdram**. Proposed config:
`CONFIG_JFFS2_FS=y`, `CONFIG_MTD=y`, `CONFIG_MTD_BLOCK2MTD=y` (repro writes
`/sys/module/block2mtd/parameters/block2mtd`), `CONFIG_BLK_DEV_LOOP=y`,
`CONFIG_FHANDLE=y` (open_by_handle_at; confirmed in syzbot config), `CONFIG_PERF_EVENTS=y`
+ HW-breakpoint support (optional; repro degrades gracefully without — confirmed available
in syzbot config), `CONFIG_SMP=y` with **≥2 vCPUs** (race is cross-CPU; repro pins to CPUs),
root in-guest (mount + sysfs param + kill gcd). PREEMPT_RT not required for the mechanism
(syzbot used it; plain SMP + amplified window should hit — untested assumption, flag it).

Steps: build guest kernel (optionally KASAN; BUG is a plain `ud2`, KASAN not needed) →
boot QEMU (KVM strongly preferred over TCG for a timing race) with static C repro in
initramfs/rootfs → run repro as root → expect `kernel BUG at fs/jffs2/readinode.c:1365`
(or the state-5 Eep line then BUG) within the 20 s window; on fixed kernel expect clean
completion ("Completed testing run cleanly") with only -ENAMETOOLONG/EIO-class errors.

Determinism rating: **MED** (HIGH with KVM + ≥4 vCPU + HW-breakpoint delay; LOW-MED per
single run under TCG without it — loop the repro N times; the 50-frag `kill_fragtree` +
10 spinning `open_by_handle_at` threads make hits frequent, and syzbot already reproduced
it once via its AI repro-c job). No fault injection, network, or real hardware needed;
the crafted image is generated by the repro itself in-guest. CI should treat "no BUG in
N runs" on the *unfixed* kernel as inconclusive, and "no BUG + repro completes" on the
*fixed* kernel (same N) as the pass signal, ideally with the breakpoint injector enabled
to maximize window exposure.

## Verdict

**Mergeability: 4/5** — one-line wait-case in `jffs2_do_read_inode`
(+ optional mirror cases in gc.c), pattern-identical to adjacent CHECKING/GC/READING
handling, guaranteed wakeup, no new locking, C repro available; −1 for the
wait-vs-fail-cleanly judgment call and the xattr/`alloc_sem` caveat a reviewer will probe.

Fix sketch: add `case INO_STATE_CLEARING:` to the wait-and-retry group in
`jffs2_do_read_inode` (readinode.c:1345-1352) so a reader racing `jffs2_do_clear_inode`
sleeps on `inocache_wq` and retries into CHECKEDABSENT→READING instead of hitting
`default: BUG()`; optionally mirror CLEARING beside READING in both `gc.c` switches
(:211 CRC phase, :397 main phase, dropping `alloc_sem` before sleeping) to close the
gc.c:226 BUG and the gc.c:454 fallthrough for the GC-thread stack.
