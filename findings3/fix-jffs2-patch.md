# fix-jffs2-patch — INO_STATE_CLEARING handling (extid 40179a6b1f86287d2848)

Patch: `patches/jffs2-clearing-fix.patch` (created 2026-12-11)
Kernel tree `D:\bugs-in-linux\linux` HEAD `36727e33d` was **not modified**
(`git status --porcelain -- fs/jffs2/` empty after validation; edited copies
lived only under `artifacts\tmp-jffs2\a|b` and were diffed with
`git diff --no-index`).

## 1. Mechanism re-verification (current tree, line numbers verified 2026-12-11)

### 1.1 Enum (`fs/jffs2/nodelist.h:188-194`)

```c
#define INO_STATE_UNCHECKED     0  /* CRC checks not yet done */
#define INO_STATE_CHECKING      1  /* CRC checks in progress */
#define INO_STATE_PRESENT       2  /* In core */
#define INO_STATE_CHECKEDABSENT 3  /* Checked, cleared again */
#define INO_STATE_GC            4  /* GCing a 'pristine' node */
#define INO_STATE_READING       5  /* In read_inode() */
#define INO_STATE_CLEARING      6  /* In clear_inode() */
```

Identical to `findings2/jffs2-bug.md` §2. No delta.

### 1.2 Full switch in `jffs2_do_read_inode` (`fs/jffs2/readinode.c:1339-1366`, under `c->inocache_lock`)

```c
switch(f->inocache->state) {
case INO_STATE_UNCHECKED:              // 1340
case INO_STATE_CHECKEDABSENT:          // 1341
    f->inocache->state = INO_STATE_READING;
    break;
case INO_STATE_CHECKING:               // 1345
case INO_STATE_GC:                     // 1346
    /* If it's in either of these states, we need
       to wait for whoever's got it to finish and
       put it back. */
    dbg_readinode("waiting for ino #%u in state %d\n", ino, f->inocache->state);
    sleep_on_spinunlock(&c->inocache_wq, &c->inocache_lock);
    goto retry_inocache;
case INO_STATE_READING:                // 1354
case INO_STATE_PRESENT:                // 1355
    /* Eep. This should never happen. It can
    happen if Linux calls read_inode() again
    before clear_inode() has finished though. */
    JFFS2_ERROR("Eep. Trying to read_inode #%u when it's already in state %d!\n", ino, f->inocache->state);
    /* Fail. That's probably better than allowing it to succeed */
    f->inocache = NULL;
    break;
default:                               // 1364
    BUG();                             // 1365
}
```

`INO_STATE_CLEARING` (6) has no case and lands in `default: BUG()` at :1365.
All 7 defined states audited: UNCHECKED/CHECKEDABSENT claim, CHECKING/GC wait,
READING/PRESENT fail-clean, CLEARING missing. Identical to prior report.

### 1.3 CHECKING/GC semantics and the wakeup guarantee (no lost wakeup / no livelock)

* `sleep_on_spinunlock` (`fs/jffs2/os-linux.h:41-49`) is the macro:
  `DECLARE_WAITQUEUE; add_wait_queue(wq,&__wait); set_current_state(TASK_UNINTERRUPTIBLE); spin_unlock(s); schedule(); remove_wait_queue(...)`.
  The waitqueue entry is added **while `inocache_lock` is still held**
  (the caller holds it across the state check), and the lock is only
  dropped immediately before `schedule()`. A state transition therefore
  cannot slip between the check and the sleep: any transition out of the
  waited-on state must take `inocache_lock`, and its `wake_up` is ordered
  after our enqueue. Classic no-lost-wakeup construction, same as the
  existing CHECKING/GC waits rely on.
* Wakeup source: `jffs2_set_inocache_state` (`fs/jffs2/nodelist.c:408-414`)
  takes `inocache_lock`, sets `ic->state`, `wake_up(&c->inocache_wq)`,
  unlocks. Every exit from CHECKING/GC/CLEARING in-tree goes through a
  `jffs2_set_inocache_state(...CHECKEDABSENT/PRESENT...)` call
  (readinode.c:1165/1174/1205/1217/1322/1441, gc.c:242, gc.c:432-433
  hand-rolled equivalent) — i.e. each transition both changes state and
  wakes the wq. Waiters re-check state under the lock on retry
  (`goto retry_inocache` re-runs `jffs2_get_ino_cache`), so spurious
  wakeups are harmless and the loop re-sleeps if the state is still a
  transient one.
* Livelock/starve: the sleeper releases `inocache_lock`, so the owner
  (CRC-checker / GC pristine copier / clearer) can always acquire it and
  complete the transition; the owner never needs the sleeper's locks
  (see §1.5/§2.3). After the owner finishes, the state is a settled
  state (CHECKEDABSENT or PRESENT) or the ic is unlinked — see §2.1.
  The only repeat-loop is "another transient owner claimed it first",
  which is the pre-existing CHECKING/GC behaviour and makes progress
  globally (each round completes one read/check/clear).

### 1.4 CLEARING lifecycle (`jffs2_do_clear_inode`, `readinode.c:1413-1447`)

```c
jffs2_xattr_delete_inode(c, f->inocache);                       // :1418, before CLEARING
mutex_lock(&f->sem);
deleted = f->inocache && !f->inocache->pino_nlink;
if (f->inocache && f->inocache->state != INO_STATE_CHECKING)
    jffs2_set_inocache_state(c, f->inocache, INO_STATE_CLEARING); // :1422-1423
if (f->metadata) { ... jffs2_mark_node_obsolete / free ... }
jffs2_kill_fragtree(&f->fragtree, deleted?c:NULL);              // :1431, cond_resched loop
... free dents ...
if (f->inocache && f->inocache->state != INO_STATE_CHECKING) {
    jffs2_set_inocache_state(c, f->inocache, INO_STATE_CHECKEDABSENT); // :1440-1441, wakes wq
    if (f->inocache->nodes == (void *)f->inocache)
        jffs2_del_ino_cache(c, f->inocache);
}
mutex_unlock(&f->sem);
```

* CLEARING is entered at :1423 via `jffs2_set_inocache_state` (so entry
  itself also wakes `inocache_wq` — benign: a CHECKING/GC waiter re-checks
  and re-sleeps; a CLEARING waiter cannot exist before entry).
* Exit from CLEARING (when state != CHECKING at entry) is unconditional
  at :1441 to `CHECKEDABSENT` + wake, then optionally
  `jffs2_del_ino_cache`. The `!= CHECKING` guards cover the CRC-check
  caller `jffs2_do_crccheck_inode` (:1405-1407, sets CHECKING, calls this
  as cleanup); its caller resets to CHECKEDABSENT at `gc.c:242`, waking
  the wq. So a waiter on CHECKING is woken by gc.c:242, a waiter on
  CLEARING by readinode.c:1441. No path leaves a settled-state waiter
  asleep (barring a hang inside the frees/kill_fragtree, pre-existing).
* `jffs2_del_ino_cache` (`nodelist.c:457-485`) unlinks under
  `inocache_lock` and frees only if `state != READING && state != CLEARING`
  (:481-482) — precedent that CLEARING/READING ic's are in-flight and
  must not be freed under a concurrent looker.

### 1.5 iget_failed hole — re-verified, machinery names corrected vs prior sketch

* Normal eviction: `evict()` (`fs/inode.c:798-854`) calls
  `op->evict_inode(inode)` at :829 **before** `remove_inode_hash(inode)`
  at :837. JFFS2's hook `jffs2_evict_inode` (`fs.c:238-251`) does
  `truncate_inode_pages_final; clear_inode; jffs2_do_clear_inode`.
  While CLEARING runs the dying inode is still hashed with I_FREEING,
  and `iget_locked` waits in `__wait_on_freeing_inode`
  (`fs/inode.c:2613+`), woken by `inode_wake_up_bit(inode, __I_NEW)` at
  `fs/inode.c:850` after unhash. `jffs2_iget` (`fs.c:265-269`) also
  short-circuits: a found inode without I_NEW is returned untouched.
* Failed-iget path: `iget_failed` (`fs/bad_inode.c:245-250`) is exactly

  ```c
  make_bad_inode(inode);   /* remove_inode_hash first: bad_inode.c:209 */
  unlock_new_inode(inode);
  iput(inode);             /* -> evict -> jffs2_evict_inode -> do_clear_inode, unhashed */
  ```

  `jffs2_iget` calls it on any `jffs2_do_read_inode`/`jffs2_read_dnode`
  error (`fs.c:364-369`, label `error:`/`error_io:`); creation paths
  (`jffs2_create/mkdir/symlink/mknod` in `dir.c:222/446/590/768`, and
  `jffs2_new_inode` insert failure `fs.c:486-487` per syzbot AI analysis)
  do the same. Rate: after `make_bad_inode` unhashes, a concurrent
  `iget_locked` cannot find the dying inode, allocates a fresh I_NEW
  inode, and `jffs2_do_read_inode` looks up the *shared* inocache —
  which the evicting thread may meanwhile have put in CLEARING.
  `__wait_on_freeing_inode` is bypassed precisely because the inode
  is unhashed before eviction starts. **Prior report's claim verified
  verbatim** (it cited `fs/bad_inode.c:245-250` and `make_bad_inode`
  unhash-first; still exact).
* How READING gets stuck first (repro): the symlink case at
  `readinode.c:1269-1270` returns `-ENAMETOOLONG` (csize 500 > 254)
  without the READING→CHECKEDABSENT reset that sibling error returns
  at :1164-1165/:1173-1174/:1204-1205 perform; ~7 such returns
  (:1226/:1233/:1270/:1274/:1285/:1301/:1306/:1313). `iget_failed`
  then drives eviction, which sets CLEARING (:1423). The state-5 "Eep"
  line in the syzbot log is the same race landing while still READING.
* Lock picture at BUG: victim holds its *own* new inode's `f->sem`
  (`fs.c:275`, locked across `jffs2_do_read_inode` fs.c:277) + I_NEW,
  and `inocache_lock` briefly; clearer holds the *old* inode's `f->sem`.
  Different objects ⇒ no self-deadlock. Neither `do_clear_inode`,
  `jffs2_kill_fragtree`, nor `jffs2_mark_node_obsolete`
  (`nodemgmt.c:586+`, takes `erase_free_sem` + `erase_completion_lock`)
  acquires `c->alloc_sem`, which the GC victim holds (`gc.c:134`)
  across `jffs2_gc_fetch_inode` (gc.c:454). **xattr caveat from prior
  report resolved:** `jffs2_xattr_delete_inode` (`xattr.c:596-612`)
  takes `xattr_sem` and calls `delete_xattr_ref` →
  `unrefer_xattr_datum` (mark-obsolete class locks only; no `alloc_sem`
  acquisition found in that chain), and crucially it runs at
  readinode.c:1418 *before* CLEARING is set at :1423 — so it can never
  block a waiter that is already sleeping on CLEARING; a waiter
  arriving during the xattr phase instead sees READING/PRESENT and
  takes the existing fail-clean path. The gc.c hunks below drop
  `alloc_sem` before sleeping anyway, mirroring READING, so the GC
  thread additionally never holds `alloc_sem` across a CLEARING sleep.

### 1.6 Deltas vs `findings2/jffs2-bug.md`

1. **No mechanism delta.** Enum values, switch layout, CLEARING set/exit
   sites, `sleep_on_spinunlock` semantics, `iget_failed` unhash-first,
   and the `__wait_on_freeing_inode` bypass all re-verify exactly as
   prior report §§2–3 described, at the same file:line (HEAD unchanged
   `36727e33d`).
2. **Syzbot page has grown an AI cause-bisect** since 2026-12-10 fetch:
   it now carries an "AI-generated root cause summary" (AI job
   04b4d0fa, bisect-cause) reaching the *same* conclusion, including
   both gc.c sites, and a "Fix Direction" paragraph matching this
   patch. It is analysis only — no patch attached (see §3). Prior
   report said "no AI-patch job"; still true — this is cause-bisect,
   not a patch job.
3. **Prior report's open caveat (xattr/`alloc_sem` blocker question) is
   now closed** as in §1.5 above: xattr delete precedes CLEARING entry
   and does not take `alloc_sem`. This upgrades the gc.c mirror hunks
   from "mandatory if xattr blocks" to "include for symmetry/defence
   and because the CRC-phase switch BUG()s independently" (see §2.2).
4. Prior report cited `jffs2_gc_fetch_inode`'s unlinked path
   (`ilookup()` + wait-if-not-CHECKEDABSENT, fs.c:644-666) as precedent —
   re-verified: at :657-661 it indeed sleeps on any non-CHECKEDABSENT
   state (including CLEARING) without BUG. Consistent with the fix.

## 2. Fix design (decisive) and per-hunk rationale

### 2.1 `fs/jffs2/readinode.c` — CLEARING joins CHECKING/GC wait-and-retry

```diff
 		case INO_STATE_CHECKING:
 		case INO_STATE_GC:
+		case INO_STATE_CLEARING:
-			/* If it's in either of these states, we need
+			/* If it's in any of these states, we need
```

Semantics match CHECKING exactly, proven from §1.3/§1.4: both are
transient owner-held states exited via `jffs2_set_inocache_state(...,
CHECKEDABSENT)` + `wake_up(inocache_wq)` with `inocache_lock` released
during the sleep. Retry target is therefore correct and identical:
after CLEARING the state is CHECKEDABSENT (ic still linked, nodes !=
self) → retry claims it (→READING) and reads afresh; or the ic was
unlinked+freed by `jffs2_del_ino_cache` after the CHECKEDABSENT
transition (nodes == self) → re-lookup under `inocache_lock` returns
NULL → clean `-ENOENT` (ino != 1). The waiter never dereferences the
stale `f->inocache` pointer across the sleep — `retry_inocache`
reassigns it from `jffs2_get_ino_cache` under the lock — and
`jffs2_del_ino_cache` cannot free an ic in CLEARING (:481), while the
post-transition free is serialized by the same lock against the
re-lookup. **No UAF.** The waiter holds only its own new inode
(refcounted/I_NEW, `f->sem` = its own `jffs2_inode_info`, fs.c:265-277);
during the sleep the dying inode is owned solely by the-clearing
thread under the *old* inode's `f->sem`. Failing clean (-ENOENT)
instead was rejected: spurious failure for a valid inode raced by
eviction, and for ino 1 it would fall into the alloc-fresh-cache path
(readinode.c:1370-1383) while the old cache is still CLEARING —
wait-and-retry avoids both. `default: BUG()` kept: unreachable for all
7 defined states after this change; state is RAM-only, not settable
from on-disk media.

### 2.2 `fs/jffs2/gc.c` — both GC switches gain CLEARING beside READING (included)

Both are reachable to a BUG/fallthrough on CLEARING the same way, so
both hunks are included (not optional):

* **CRC-check phase (`gc.c:198-230`):** selection loop (:163-165) skips
  only CHECKEDABSENT/PRESENT, so a CLEARING ic with `pino_nlink != 0`
  is picked; the switch has CHECKEDABSENT/PRESENT (skip),
  GC/CHECKING (`BUG()` :209), READING (wait+return :211-223),
  `default: BUG()` (:226), UNCHECKED (fallthrough). CLEARING →
  `default: BUG()`. Fix: `case INO_STATE_CLEARING:` grouped with
  READING — same body sets `c->check_ino = ic->ino`, drops
  `alloc_sem` (held since gc.c:134), `sleep_on_spinunlock`, `return 0`.
  Next pass re-scans from that ino; by then the ic is CHECKEDABSENT
  (skipped by selection) or PRESENT/gone. The `ic` pointer is not
  dereferenced after the sleep (only `ic->ino` before it).
* **Main GC phase (`gc.c:365-419`):** CHECKEDABSENT/PRESENT,
  UNCHECKED/CHECKING/GC `BUG()`, READING (drop `alloc_sem` at :404,
  sleep, `return 0` at :397-418) — CLEARING has no case and there is
  **no default**, so it falls through, drops `inocache_lock` (:452),
  and calls `jffs2_gc_fetch_inode` (:454) → `jffs2_iget` → the reported
  BUG (stack 1: `jffs2_gcd_mtd0`). Fix: `case INO_STATE_CLEARING:`
  grouped with READING — drops `alloc_sem` before sleeping (lock held
  there, verified gc.c:134 + comment :401-402 "read_inode() needs to
  get the alloc_sem"), sleeps, returns 0; no `ic` deref after sleep.
  This also means GC no longer relies on the readinode fix while
  holding `alloc_sem` (defence in depth; §1.5 shows clearer doesn't
  need `alloc_sem`, but mirroring READING is the established pattern).

Comment text in the main-phase READING case was deliberately **not**
edited (adding a case line only): rewording the block comment
triggered 2 checkpatch warnings (see §4 history) for zero semantic
gain; the adjacent `dbg` already prints the numeric state.

## 3. Duplicate check (2026-12-11)

* **Syzbot bug page fetched** (`extid=40179a6b1f86287d2848`): status
  upstream open, subsystem jffs2, 4 crashes, C-repro reproduced
  (2026-12-05). Discussions: **1 thread, 0 human replies** — only the
  two syzbot messages (2026-12-03 initial GC stack; 2026-12-05
  C-repro/handle stack). "Last patch testing requests": 1 entry dated
  2026-12-05 labelled `retest repro` with **empty Patch column** (no
  patch attached; retested HEAD `28a23309c8e4` only). AI jobs present:
  repro-c (reproduced), bisect-cause (04b4d0fa, now published on the
  page with root-cause analysis matching §1), assessment-security
  (DoS only). **No PATCH label, no fix-bisect, no AI-patch job, no
  human reply proposing a fix.**
* **lore.kernel.org / patchwork.kernel.org:** both returned the Anubis
  bot-wall to the fetcher (2026-12-11, `?q="INO_STATE_CLEARING"+jffs2`
  and the thread URL `6b1115f2...@google.com`); web search tool failed
  HTTP 402. Direct lore search was therefore **not possible from this
  environment** (same limitation as prior report §4). Mitigation:
  syzbot's Discussions table mirrors the lore thread and would show a
  PATCH reply; none exists. Residual risk low but nonzero — re-check
  lore (`jffs2_do_read_inode INO_STATE_CLEARING`) in a real browser
  before posting.
* **Verdict: not a duplicate.** No existing patch found; nothing to
  DROP. (If a lore patch surfaces later, this patch is functionally
  the 3-line-per-site form sketched by syzbot's own AI analysis.)

## 4. Validation (all run 2026-12-11, cwd `linux\`, MSYS2 perl)

`git apply --check --verbose ..\patches\jffs2-clearing-fix.patch` → exit 0:

```
Checking patch fs/jffs2/gc.c...
Checking patch fs/jffs2/readinode.c...
APPLY_EXIT:0
```

checkpatch (`D:\MSYS2\usr\bin\perl.exe scripts/checkpatch.pl --strict ..\patches\jffs2-clearing-fix.patch`):

```
WARNING: The commit message has 'syzkaller', perhaps it also needs a 'Fixes:' tag?

total: 0 errors, 1 warnings, 0 checks, 23 lines checked

NOTE: For some of the reported defects, checkpatch may be able to
      mechanically convert to the typical style using --fix or --fix-inplace.

..\patches\jffs2-clearing-fix.patch has style problems, please review.
```

**0 errors.** The single warning is expected and unavoidable under the
task's constraints: the required `Reported-by:`/`Closes:` trailers
contain "syzkaller" and no `Fixes:` commit is proven (the 2005 bisect
candidate 67e345d17ff8 is an AI hint, not verified as introducing
commit — see prior report §3). Perceived perl "uninitialized value
$maintained_status" lines on stderr are a checkpatch/MAINTAINERS
environment quirk (files not in local MAINTAINERS lookup), not patch
defects. An earlier draft that reworded the gc.c main-phase block
comment produced 2 extra warnings (block-comment style) and was
reverted to case-line-only (§2.2).

`git send-email --dry-run --to=linux-mtd@lists.infradead.org
..\patches\jffs2-clearing-fix.patch` → exit 0 (`Result: OK`, `Dry-OK`;
cc's correctly picked up author + syzbot from trailers).

Whitespace/LF scan of the patch file: 0 CR bytes (LF only); trailing
whitespace on exactly 4 lines, all of them mandatory patch syntax
(3 single-space empty context lines + the `-- ` signature separator).
No other trailing whitespace.

Diffstat (exact, `git apply --stat`):

```
 fs/jffs2/gc.c        |    2 ++
 fs/jffs2/readinode.c |    3 ++-
 2 files changed, 4 insertions(+), 1 deletion(-)
```

The embedded diffstat in the patch header matches these numbers.

## 5. Patch header

```
From: Vaibhav Agarwal <contectforbusiness@proton.me>
Date: Fri, 11 Dec 2026 12:00:00 +0000
Subject: [PATCH] jffs2: handle INO_STATE_CLEARING in jffs2_do_read_inode
Reported-by: syzbot+40179a6b1f86287d2848@syzkaller.appspotmail.com
Closes: https://syzkaller.appspot.com/bug?extid=40179a6b1f86287d2848
Signed-off-by: Vaibhav Agarwal <contectforbusiness@proton.me>
(no Fixes: — no introducing commit proven)
```
