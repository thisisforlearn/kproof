# kproof wave7 — fix for F1: key SysV `sem_undo` by IPC namespace

- Date: 2026-12-15. Kernel: `linux/` 7.4-rc6, snapshot `36727e33d` (same as `findings7/ipc-hunt.md` F1, score 4/5, lore-clean per `findings7/TRIAGE.md`).
- Artifact: `patches/ipc-sem-undo-ns-fix.patch` (format-patch, 1 mail). **Patch-only:**
  kernel tree not modified, not built, not run — per task permissions the QEMU
  harness below is assessed on paper, to be executed by the harness stage.
- Scratch only in `artifacts/tmp-ipcfix/` (LF copies `a/` pristine, `b/` edited;
  patch assembled from `git diff --no-index` there).

## 1. Mechanism, re-verified in tree (2026-12-15)

### 1.1 `struct sem_undo` has no namespace and no size

`linux/ipc/sem.c:146-157` (pre-patch):

```c
struct sem_undo {
	struct list_head	list_proc;	/* per-process list: rcu protected */
	struct rcu_head		rcu;
	struct sem_undo_list	*ulp;
	struct list_head	list_id;	/* per semaphore array list */
	int			semid;
	short			semadj[];	/* one per semaphore */
};
```

No `ipc_ns` field, no `nsems` field, no `id` field beyond `semid`.
The undo is sized once, at allocation, from the array it was created
for (`sem.c:1930,1939` pre-patch: `nsems = sma->sem_nsems` →
`kvzalloc_flex(*new, semadj, nsems, ...)`), and linked both into the
per-task `ulp->list_proc` and that array's `list_id` (`sem.c:1970-1972`).

### 1.2 Lookup paths match `semid` alone

- `__lookup_undo(ulp, semid)` (`sem.c:1867-1877`): `if (un->semid == semid) return un;`
- `lookup_undo()` (`sem.c:1879-1891`): same match + move-to-front.
- `find_alloc_undo(ns, semid)` (`sem.c:1904-1979`): fast path returns the
  lookup hit immediately (`sem.c:1917-1920`) **without using its `ns`
  argument**; the step-4 race recheck (`sem.c:1960`) is identical. `ns`
  is only consulted on a miss, to size the new undo from that
  namespace's array. Callers of `__lookup_undo`/`lookup_undo` are only
  these three sites (grep over whole tree: all in `sem.c`).
- `__do_semtimedop()` (`sem.c:2033-2090`): validates `max >= sma->sem_nsems`
  against the **current** namespace's array (so a large `sem_num`
  passes in B) and only rechecks the same-namespace RMID sentinel
  `un->semid == -1`. `perform_atomic_semop[_slow]` then indexes the
  foreign undo: read `sem.c:758`/`675`, write `sem.c:771-773`/`679,712`.
- `exit_sem()` (`sem.c:2333-2444`): looks the array up in
  `tsk->nsproxy->ipc_ns` (`sem.c:2378`), re-finds the undo by `semid`
  alone (`sem.c:2392`), `list_del(&un->list_id)` under the **wrong**
  array's lock (`sem.c:2404`, entry is linked in the other namespace's
  `list_id`), and applies `un->semadj[i]` for `i < sma->sem_nsems`
  of the wrong array (`sem.c:2411-2414`). Extra failure mode found on
  re-read: if the current namespace has **no** set with that semid,
  `sem_obtain_object_check` fails, the loop `continue`s without
  unlinking anything, and re-reads the same list head forever
  (`cond_resched()` only) — the exiting task spins in `exit_sem`.
  (Called from `kernel/exit.c:972`, before `exit_nsproxy_namespaces`.)

### 1.3 Why semids collide deterministically across fresh namespaces

Per-namespace id allocation (`linux/ipc/util.c`):

- `ipc_init_ids()` (`util.c:115-127`): `ids->seq = 0; ids->last_idx = -1;`
  (called per namespace from `sem_init_ns`, `sem.c:256`, via
  `create_ipc_ns`, `ipc/namespace.c:87`).
- `ipc_idr_alloc()` (`util.c:202-261`): `idr_alloc_cyclic(&ids->ipcs_idr,
  NULL, 0, max_idx)` on a fresh IDR → `idx = 0`;
  `if (idx <= ids->last_idx)` is `0 <= -1` = false, so `seq` stays 0;
  `new->id = (new->seq << ipcmni_seq_shift()) + idx` (`util.c:259`) → **0**.
- `newary()` gates through `ipc_addid(&sem_ids(ns), ...)` (`sem.c:574`).

So the first semaphore set created in namespace A and the first in
namespace B both get **semid 0**, config-independently (0 << shift = 0;
`CONFIG_CHECKPOINT_RESTORE` `next_id` defaults to -1, `util.c:124-126`).
The `seq` component only advances on idx wraparound, so it does not
separate fresh namespaces. This is the collision the harness relies on
(§4.3 for the failure/inconclusive handling).

### 1.4 Comparison with msg/shm namespace handling

- **shm** already solves the analogous problem: `struct shmid_kernel`
  stores `struct ipc_namespace *ns` (`ipc/shm.c:77`), set at creation
  (`shm.c:784`), and `exit_shm()` uses `shp->ns` (`shm.c:468,483`),
  with a `WARN_ON(ns != shp->ns)` in `do_shm_rmid` (`shm.c:128`).
  Additionally `struct shm_file_data` holds a **refcounted** ns:
  `get_ipc_ns()` at attach (`shm.c:1624`), `put_ipc_ns()` at release
  (`shm.c:624`). Binderfs follows the same get/put pattern
  (`drivers/android/binder/rust_binderfs.c:680,778`); `mqueue.c`
  likewise holds `info->ipc_ns` (`mqueue.c:46,569-570`).
- **msg** has no per-task undo structure at all (grep `undo` in
  `ipc/msg.c`: no matches); every msg operation resolves the queue in
  the caller's current namespace (`msg.c:310,609,741,863,1113`), so
  there is no cross-older-namespace state to key. No msg change needed.
- **sem** is the odd one out: it is the only SysV IPC object whose
  per-task state (`sem_undo_list`, possibly shared via
  `CLONE_SYSVSEM`, `sem.c:2304-2319`) survives `unshare(CLONE_NEWIPC)`
  with no namespace recorded.

## 2. The fix (in `patches/ipc-sem-undo-ns-fix.patch`)

Minimal, single-file (`ipc/sem.c`, +25/-8), key = `(ns, semid)`:

1. `struct sem_undo`: add `struct ipc_namespace *ns;` (before `semadj[]`).
2. `__lookup_undo()` / `lookup_undo()`: take `ns`, match
   `un->semid == semid && un->ns == ns`. The scan **continues past** a
   same-semid/different-ns entry, so two undos with equal semid in
   different namespaces coexist in one `sem_undo_list`.
3. `find_alloc_undo()`: both lookups (fast path + step-4 race recheck)
   pass `ns`; at link time (step 5) `new->ns = get_ipc_ns(ns);` is set
   **before** `list_add_rcu`, under `ulp->lock` — same publication
   pattern as the existing `ulp`/`semid` writes. On a cross-namespace
   "hit" it now correctly falls through, sizes a fresh undo from the
   current namespace's array, and links it alongside the old one.
4. `exit_sem()`: read `ns = un->ns` under `ulp->lock` next to `semid`;
   `sem_obtain_object_check(ns, semid)` (not `tsk->nsproxy->ipc_ns`);
   `__lookup_undo(ulp, ns, semid)`; adjustments and
   `list_del(&un->list_id)` now operate on the array in the undo's own
   namespace, under that array's lock. This also removes the
   spin-forever path in §1.2: lookup in the owning namespace succeeds
   while the set exists, and the RMID race is still funnelled through
   the pre-existing `semid == -1` handling.
5. Refs dropped at the two unlink+free sites (§2.2).
   `__do_semtimedop()`, `semctl` SETVAL/SETALL (iterate `sma->list_id`,
   whose entries are by construction from that array/namespace),
   `copy_semundo()` and `get_undo_list()` are unchanged.

### 2.1 Why this fix, and not the alternatives

- **nsems bound check only** (store size, validate at apply): stops the
  OOB but not hunt variant A — equal-sized sets in A and B would still
  cross-apply (B sem0 5→4, A never undone) and `list_id` would still be
  deleted under the wrong lock. Insufficient alone; with `(ns, semid)`
  keying a size check is also unnecessary: the undo's size is exactly
  `sma->sem_nsems` for the (ns, semid) array, and `sem_nsems` is
  immutable after creation.
- **Borrowed `ns` pointer (no ref)**: `un->ns` would be dereferenced by
  `exit_sem` after the owning task has unshared away; if A has no other
  holder its refcount can hit 0 and `free_ipc_work` (`namespace.c:169-183`)
  can free the `ipc_namespace` while a not-yet-unlinked undo still
  references it. Taking a ref (shm_file_data precedent) makes the
  pointer provably live for the undo's lifetime.
- **Drop the ref in an RCU callback** (custom `call_rcu` free replacing
  `kvfree_rcu`): `put_ipc_ns()` takes `mq_lock` (spin), a
  `write_seqlock` in `ns_tree_remove` and calls `schedule_work`
  (`namespace.c:201-211`, `kernel/nstree.c:233-259`) — needlessly risky
  in softirq/rcuc callback context. Dropping at unlink time in process
  context (both sites are syscall/exit paths) avoids that; see §2.2 for
  why RCU readers are still safe at that point.

### 2.2 Lifetime / refcount audit — every allocation and free site

`sem_undo` allocation sites (all in `find_alloc_undo`):

| Site | Ref taken? | Disposition |
|---|---|---|
| `kvzalloc_flex` fails (`sem.c:1939-1943` pre-patch) | no | return `-ENOMEM` |
| `!ipc_valid_object` after `sem_lock_and_putref` | no (`new->ns` not yet set) | `kvfree(new)`, correct |
| Step-4 race: matching undo appeared | no | `kvfree(new)`; existing undo keeps its own ref |
| Step 5: linked to `sma->list_id` + `list_proc` | **yes `get_ipc_ns(ns)`** | the one owning ref |

Free sites (exactly two `kvfree_rcu(un, rcu)` in the file):

| Site | Action in patch |
|---|---|
| `freeary()` (`sem.c:1153-1160` pre-patch, IPC_RMID) | capture `undo_ns = un->ns`, unlink both lists, `kvfree_rcu`, then `put_ipc_ns(undo_ns)` |
| `exit_sem()` (`sem.c:2441` pre-patch) | capture `undo_ns` from the re-looked-up undo, unlink, apply, `kvfree_rcu`, then `put_ipc_ns(undo_ns)` (after `rcu_read_unlock`, no locks held) |

No other free paths exist (grep `kvfree.*un|kvfree_rcu` over `sem.c`:
only the two above; `new` is separate). No double-put:

- `semid == -1` entries were already unlinked + ref-dropped by
  `freeary`; `exit_sem`'s `-1` and `__lookup_undo == NULL` race branches
  `continue` without touching the ref.
- `un->ns` is written once before publication and never mutated
  (`freeary` only writes `semid`), so concurrent RCU readers of the
  field are race-free.
- RCU readers still in flight when the ref is dropped only
  *compare* `un->ns` pointer values (memory valid until the RCU free
  completes); any reader that goes on to dereference that namespace
  does so via its own `nsproxy` (for `sem_obtain_object_check(ns=current)`)
  or is `exit_sem` itself before the put. Dropping the ref can trigger
  `free_ipc_work`, which `synchronize_rcu()`s before freeing the ns
  struct (`namespace.c:178-179`) — and `put_ipc_ns` never frees
  synchronously (only `llist_add` + `schedule_work`), so the
  `freeary()` call under the array lock + `sem_ids.rwsem` (writer)
  cannot synchronously re-enter `freeary()` for the same namespace.
- Lock ordering of that in-lock put: `put_ipc_ns` takes `mq_lock`
  briefly, then (mq_lock released) the ns-tree seqlock. Grep of
  `ipc/mqueue.c` shows `mq_lock` is held only for ucounts/count
  updates — mqueue code explicitly drops it before `put_ipc_ns`
  (`mqueue.c:557-570`) and never takes any sem lock or ids rwsem under
  it — so no `mq_lock -> sem` order exists to invert against
  `sem -> mq_lock`. This is the main point a reviewer may want to
  eyeball; the alternative (batch-collect and put after `sem_unlock`
  in `freeary`) was rejected as needless complexity for +8/-8.

Consequence, stated plainly: a linked undo keeps its namespace alive
until `IPC_RMID` or the owning task's exit. If a long-lived task
unshares away and never exits, A (and its sets) persist that long —
bounded by the undo owner's lifetime, same trade-off as
`shm_file_data`. The alternative is the §2.1 use-after-free window.

`!CONFIG_IPC_NS`: `get_ipc_ns`/`put_ipc_ns` are identity/no-op stubs
(`include/linux/ipc_namespace.h:168-181`), `ns` is always
`init_ipc_ns`, comparisons always match — behaviour unchanged.

## 3. Patch form

- Subject (prescribed): `ipc/sem: key sem_undo by IPC namespace, not just semid`.
  File-scoped `ipc/sem:` prefix (vs broad `ipc:`) matches the
  IPC maintainer section's `F: ipc/` scope (`MAINTAINERS:14080-14086`,
  Andrew Morton; reviewers Manfred Spraul, Davidlohr Bueso) narrowed
  to the one touched file; the tree's git history is a single squashed
  commit (`36727e33d`), so no earlier `ipc/...:` titles are checkable
  locally — title taken as prescribed.
- Body ≤75 cols (verified by script, §5); `Signed-off-by:` only.
  No `Fixes:` tag: the squashed snapshot has no identifiable
  introducing commit to cite honestly.
- Header: `From: Vaibhav Agarwal <contectforbusiness@proton.me>`,
  `Date: Tue, 15 Dec 2026 12:00:00 +0000`.

## 4. Harness feasibility (guest C program, for the harness stage)

Config: `CONFIG_SYSVIPC=y CONFIG_IPC_NS=y CONFIG_USER_NS=y`
(+ `CONFIG_KASAN=y` for variant B). Static binary run as guest root in
QEMU. Actor tree keeps pipe fds across `unshare`; a parent in the
initial namespace writes the child's userns maps (standard pattern:
child does `unshare(CLONE_NEWUSER)`, signals, parent writes
`/proc/<pid>/setgroups=deny`, `uid_map`, `gid_map`, child proceeds).

Common actor sequence:

```c
/* actor child: userns maps written by parent, then: */
unshare(CLONE_NEWUSER);            /* [parent writes maps] */
unshare(CLONE_NEWIPC);             /* -> namespace A */
pid_t holder = fork();             /* stays in A, pause()s: keeps A alive */
if (holder == 0) pause();
/* variant A: int a = semget(IPC_PRIVATE, 250, IPC_CREAT|0600);  a==0
 * variant B: int a = semget(IPC_PRIVATE,   1, IPC_CREAT|0600);  a==0 */
semctl(a, 0, SETVAL, 0);
semop(a, &(struct sembuf){0, +1, SEM_UNDO});   /* A sem0=1, adj[0]=-1 */
write(pipe_ready, &a, sizeof a);
unshare(CLONE_NEWIPC);             /* -> empty namespace B */
pid_t obs = fork();                /* in B: waits for "actor dead" on pipe,
                                      then reports semctl(b,0,GETVAL)     */
int b = semget(IPC_PRIVATE, 250, IPC_CREAT|0600);   /* MUST assert b == a */
semctl(b, 0, SETVAL, 5);           /* variant A */
_exit(0);                          /* triggers exit_sem in B */
```

Then:

- **Variant B (KASAN oracle, do the B semop before exiting):**
  `semctl(b, 249, SETVAL, 1); semop(b, {{249,-1,SEM_UNDO|IPC_NOWAIT}})`.
  Baseline: `find_alloc_undo(B,0)` returns A's 1-short undo,
  `max=249 < 250` passes, `perform_atomic_semop` touches
  `semadj[249]` (~500 B past the allocation) →
  `BUG: slab-out-of-bounds in perform_atomic_semop` (`sem.c:758` read /
  `:773` write pre-patch; slow path `:675/:679`). KASAN poisons past
  the requested `kvzalloc_flex` size, so this fires despite slab-bucket
  rounding; without KASAN the outcome is garbage-dependent (`-ERANGE`
  from `:761-762` or silent corruption) — KASAN build required here.
  Patched: fresh 250-slot undo for B allocated, op returns 0,
  sem249 1→0; at exit A adj applied in A (A sem0 1→0), B adj applied
  in B (sem249 0→1), no report.
- **Exit-only B:** skip the B semop, just `_exit` in B. Baseline: OOB
  read at `exit_sem` `sem.c:2413` for i=1..249 (KASAN) in addition to
  the wrong-namespace apply. Patched: clean, A sem0 becomes 0.
- **Variant A (semantic oracle, no KASAN):** as coded above, with the
  observer in B and the holder in A reporting `GETVAL`s after the actor
  dies (actor reaped first, holder still in A). Expected — correct:
  A sem0 = **0**, B sem0 = **5**. Baseline buggy: A sem0 = **1**
  (never undone), B sem0 = **4** (A's -1 applied in B). Clean PASS
  criterion on patched kernel: `{A:0, B:5}` and no KASAN report in
  dmesg for variant B.

### 4.3 Semid-collision determinism

Assert `a == 0 && b == a` (§1.3). If it fails (something else created a
semaphore in A or B first — holder/observer/main must create none),
the run is **INCONCLUSIVE, reboot fresh and retry**; do not try to
"search" for a colliding b by create/RMID looping: the next collision
needs an idx wraparound (`seq` only increments then, `util.c:239-243`),
i.e. up to `ipcmni` allocations. First-allocation-in-fresh-ns ⇒ 0/0 is
deterministic barring a kernel patch to `ipc_init_ids`/`idr` cursors.

## 5. Validation actually run (2026-12-15, this host)

All from `linux/` unless noted; kernel working tree untouched
(`git status --porcelain -- ipc/sem.c` empty; pre-existing unrelated
dirty files in the tree were not touched).

```
$ git apply --check -v patches/ipc-sem-undo-ns-fix.patch
Checking patch ipc/sem.c...
apply-check exit: 0

$ git apply --check --whitespace=error patches/ipc-sem-undo-ns-fix.patch
exit: 0            (no output)

$ D:\MSYS2\usr\bin\perl.exe scripts/checkpatch.pl --strict patches/ipc-sem-undo-ns-fix.patch
Use of uninitialized value $maintained_status{"ipc/sem.c"} in pattern match (m//) at scripts/checkpatch.pl line 1183.
total: 0 errors, 0 warnings, 0 checks, 126 lines checked
patches/ipc-sem-undo-ns-fix.patch has no obvious style problems and is ready for submission.
checkpatch exit: 0
        (the "uninitialized value" line is checkpatch's own warning on
         this squashed tree, present independent of the patch)

$ git apply --stat patches/ipc-sem-undo-ns-fix.patch
 ipc/sem.c |   33 +++++++++++++++++++++++++--------
 1 file changed, 25 insertions(+), 8 deletions(-)

$ git send-email --dry-run --to="Andrew Morton <akpm@linux-foundation.org>" \
    --cc="Manfred Spraul <manfred@colorfullife.com>,Davidlohr Bueso <dave@stgolabs.net>,Vaibhav Agarwal <contectforbusiness@proton.me>" \
    patches/ipc-sem-undo-ns-fix.patch
... Subject: ipc/sem: key sem_undo by IPC namespace, not just semid ...
Dry-OK. ... Result: OK
send-email exit: 0
        (dry-run rewrites From/Date from local git config, as
         git-send-email always does; patch header itself carries the
         prescribed From/Date. Real send via user's email-git per AGENTS.md.)

LF check: 0 CRLF in patch; body and added lines <= 75 cols (perl check: "done", no LONG lines).
```

Not done (per permissions): build, boot, run — the §4 harness is the
assessed proof path for the harness stage.

## 6. Residual risks / reviewer bait (honest list)

1. `put_ipc_ns()` inside `freeary()` while holding the array lock and
   `sem_ids.rwsem` — argued safe in §2.2 (async-only destruction, no
   reverse lock order in-tree), but this is the likeliest review
   question; fallback if challenged: collect the ns pointers and put
   after `sem_unlock` at the end of `freeary` (same count, locks dropped).
2. Namespace lifetime extension until undo owner exits/RMID (§2.2) —
   deliberate, mirrors `shm_file_data`; a maintainer could prefer
   borrowed-pointer + `list_id`-linkage argument, at the cost of the
   §2.1 race. Flagged rather than hidden.
3. The pre-existing `exit_sem` peek/re-lookup race (RMID+recreate
   between peek and `__lookup_undo`, `sem.c:2392-2400` comments) is
   unchanged in shape; the patch only narrows the lookup key. It does
   not introduce any new put: the put uses the re-looked-up undo's own
   `ns`, freed exactly once by whichever side unlinks it.
