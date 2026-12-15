# kproof wave7 — SysV IPC hunt (ipc/msg.c, sem.c, shm.c, util.c)

- Date: 2026-12-15. Kernel: `linux/` 7.4-rc6 (top Makefile), snapshot commit `36727e33d`.
- Scope audited in full: `linux/ipc/msg.c`, `linux/ipc/sem.c`, `linux/ipc/shm.c`, `linux/ipc/util.c`
  (util.h / UAPI struct defs used only to confirm field types). Read-only; nothing built/run.
- Method: full read of the four files, then targeted re-reads of every cited range to confirm.

## HARD GATE — duplicate search: UNVERIFIED (blocked)

Attempted 2026-12-15, all blocked, so **no dupe was found and none can be ruled out**:

- `websearch` (4 queries: sem_undo namespace/semadj; syzbot semtimedop heap-overflow;
  msgctl `msg_qbytes` truncation; lore patch for `msgctl_down`) → all `HTTP 402`.
- `https://lore.kernel.org/linux-kernel/?q=sem_undo+namespace+semadj` → Anubis bot challenge page.
- `https://patchwork.kernel.org/project/linux-kernel/list/?q=msg_qbytes` → Anubis bot challenge page.
- Local `git log --grep=...` over `ipc/` is useless: tree is a single squashed commit.

Per instructions: treat both findings below as **UNVERIFIED duplicates** until the
lore/PatchWork/syzbot gate can be re-run from an unblocked network before submission.

---

## F1 — `sem_undo` is keyed by semid only, not by IPC namespace: cross-namespace heap OOB + wrong-set undo corruption

**Score: 4/5** (impact high; QEMU proof excellent with plain syscalls; −1 for UNVERIFIED gate and for the ns-refcounted fix being non-trivial)

### Root cause (sem.c)

`struct sem_undo` stores no namespace and no size — only the integer `semid`
(`linux/ipc/sem.c:146-157`):

```c
struct sem_undo {
	struct list_head	list_proc;
	struct rcu_head		rcu;
	struct sem_undo_list	*ulp;
	struct list_head	list_id;
	int			semid;
	short			semadj[];
};
```

1. `__lookup_undo()` matches on `semid` alone (`sem.c:1867-1877`), and
   `find_alloc_undo()` returns a hit immediately without consulting the `ns`
   argument it was passed (`sem.c:1915-1920`):

   ```c
   rcu_read_lock(); spin_lock(&ulp->lock);
   un = lookup_undo(ulp, semid);
   spin_unlock(&ulp->lock);
   if (likely(un != NULL)) goto out;      /* ns and nsems never checked */
   ```

   Only on a miss is the undo sized from the (correct) namespace's array:
   `nsems = sma->sem_nsems` then `kvzalloc_flex(*new, semadj, nsems, ...)`
   (`sem.c:1930,1939`), and linked into that array's `list_id` (`sem.c:1972`).

2. `__do_semtimedop()` validates the *operation* against the current namespace's
   array (`max >= sma->sem_nsems` → `-EFBIG`, `sem.c:2052-2056`) and afterwards only
   checks the known RMID-reuse sentinel `un->semid == -1` (`sem.c:2089-2090`).
   Nothing checks that `un` belongs to this namespace or was sized for this array.

3. `perform_atomic_semop()` then indexes the foreign undo with the new array's
   `sem_num` — read `sem.c:758`, write `sem.c:771-773` (slow path `675/679/712`):

   ```c
   int undo = un->semadj[sop->sem_num] - sem_op;   /* :758 */
   ...
   un->semadj[sop->sem_num] = undo;                /* :773 */
   ```

4. `exit_sem()` has the same flaw, plus a list corruption: it looks the semaphore
   up in the *exiting task's current* namespace (`sem.c:2378`,
   `tsk->nsproxy->ipc_ns`), re-finds the undo by semid alone (`sem.c:2392`),
   `list_del(&un->list_id)` while holding the *wrong* array's lock (`sem.c:2404`
   — the entry is linked in the other namespace's `list_id`), and applies
   `un->semadj[i]` for `i < sma->sem_nsems` of the wrong array (`sem.c:2411-2414`).

The comments at `sem.c:2082-2088` and `2393-2396` handle RMID+recreate in the
*same* namespace (undo invalidated via `semid = -1` in `freeary`, `sem.c:1153-1160`),
but a namespace switch leaves the old undo valid (`semid != -1`) and still linked
in the old array — nothing in this file is ever notified of an `unshare()/setns()`
IPC-namespace change. Contrast `shm.c`, which is namespace-safe here: `shp` stores
`ns` (`shm.c:77,784`) and `exit_shm()` uses `shp->ns` (`shm.c:468,483`).

Semids collide deterministically across fresh namespaces: first allocation in a
fresh namespace is idx 0 / seq 0 (`ipc_idr_alloc`, `util.c:239-259`, gated at
`sem.c:574`), i.e. semid 0 in both namespaces.

### Trigger (unprivileged; `unshare(CLONE_NEWUSER)` gives the needed CAP_SYS_ADMIN over own new namespaces)

All in one actor process (child of the harness root), plus a holder process that
stays in namespace A so A (and its undo) survives the actor leaving:

**Variant A — wrong-set corruption, deterministic semantic oracle, no KASAN needed**
(same-size namespaces, `nsems=250` = default `SEMMSL`):

1. `unshare(CLONE_NEWUSER)` (+ write `setgroups=deny`, `uid_map`, `gid_map`);
   `unshare(CLONE_NEWIPC)` → namespace A.
2. Fork a holder that stays in A and `pause()`s (keeps A alive).
3. `a = semget(IPC_PRIVATE, 250, IPC_CREAT|0600)` → semid 0 in A;
   `semctl(a,0,SETVAL,0)`; `semop(a, {{0,+1,SEM_UNDO}})` → A sem0=1, undo adj[0]=−1.
4. `unshare(CLONE_NEWIPC)` → empty namespace B. Fork an observer in B that waits
   (pipe/poll) for the actor to die, then reports `semctl(b,0,GETVAL)`.
5. `b = semget(IPC_PRIVATE, 250, IPC_CREAT|0600)` → semid 0 in B;
   `semctl(b,0,SETVAL,5)`. Actor `_exit(0)` → `exit_sem()` runs with nsproxy=B.
6. Expected (correct): B sem0 stays **5**; A sem0 becomes 0 (undo applied in A).
   Buggy: B sem0 = **4** (`sem.c:2411-2414` applies A's −1 to B), A sem0 stays 1,
   and A's `list_id` lost its entry via `list_del` under B's lock (`sem.c:2404`).

**Variant B — heap-buffer-overflow (KASAN oracle):** A with `nsems=1`
(undo allocation = 1 short), B with `nsems=250`, B sem0…249 `SETVAL` sem249=1,
then `semop(b, {{249,-1,SEM_UNDO|IPC_NOWAIT}})`:
`find_alloc_undo(B,0)` returns the A undo (`sem.c:1917-1920`), `max=249 < 250`
passes (`sem.c:2053`), and `perform_atomic_semop` reads/writes
`un->semadj[249]` ~500 bytes past the 1-element allocation
(`sem.c:758`/`773`; slow path `675/679`). KASAN: heap-buffer-overflow in
`perform_atomic_semop`. Without KASAN the write lands in adjacent slab (first
loop's range check at `761-762` may instead return `-ERANGE` if the OOB short
read is garbage — KASAN build is the reliable oracle). Exit-only variant:
skip step "B semop", just exit in B → OOB read at `sem.c:2413` for i=1..249.

Notes: holder/observer via pipes inherited across `unshare` keeps the harness
single-binary. `semget` with mode `0600` and owner equality keeps all
`ipcperms` checks (`sem.c:2059`) satisfied for the owner-actor.

### Fix sketch (for the eventual patch, not applied here)

Key `sem_undo` by `(ipc_ns, semid)`: add `struct ipc_namespace *ns` set at
allocation (`sem.c:1967-1968` site) with `get_ipc_ns()` there and `put_ipc_ns()`
in the RCU-free path used by both `freeary` (`sem.c:1159`) and `exit_sem`
(`sem.c:2441`); make `__lookup_undo()` match `ns` too; make `exit_sem()` look
the array up in `un->ns`, not `tsk->nsproxy->ipc_ns` (`sem.c:2378`).
A size-only check (`un` sized for `sma->sem_nsems`) would stop the OOB but
**not** variant A (equal-size namespaces still cross-apply), so it is insufficient alone.

---

## F2 — `msgctl(IPC_SET)` truncates `msg_qbytes` to `int`: negative value bypasses the `msgmnb` limit and becomes a ~2^64 queue quota

**Score: 3/5** (real limit-bypass/DoS, trivially mergeable fix, clean plain-syscall oracle; no memory corruption)

### Root cause (msg.c)

`msqid64_ds.msg_qbytes` is `unsigned long` (UAPI `asm/msgbuf.h:26` /
`asm-generic/msgbuf.h:42`), copied verbatim by `copy_msqid_from_user`
(`linux/ipc/msg.c:372-375`). But the value is funnelled through an `int`:

- `ksys_msgctl` IPC_SET: `msgctl_down(..., msqid64.msg_qbytes)` (`msg.c:631-635`)
  — implicit `unsigned long → int` truncation.
- `msgctl_down(struct ipc_namespace *ns, int msqid, int cmd, struct ipc64_perm *perm, int msg_qbytes)`
  (`msg.c:404-405`).
- The only guard is `if (msg_qbytes > ns->msg_ctlmnb && !capable(CAP_SYS_RESOURCE))`
  (`msg.c:437-441`). A user value of `0x80000000` becomes a negative `int`,
  the comparison is false, no capability is required.
- `msq->q_qbytes = msg_qbytes;` (`msg.c:448`) — `q_qbytes` is `unsigned long`
  (`msg.c:56`), so negative `-1` sign-extends to `ULONG_MAX`.
- `msg_fits_inqueue()` (`msg.c:188-192`) then admits messages essentially
  without bound (`msgsz + q_cbytes <= ULONG_MAX`), defeating the per-queue
  `MSGMNB` (16384) quota for unprivileged owners. Memory is bounded only by
  RAM/OOM: each `msgsnd` is capped at `msg_ctlmax` (8192) by `msg.c:865`, but
  the *number* of queued messages/bytes is no longer capped (the legitimate
  ceiling of 32000 queues × 16 KiB is bypassed in a single queue).

The same funnel exists on the compat path: `copy_compat_msqid_from_user`
(`msg.c:680-698`, 32-bit `compat_ulong_t` zero-extended to `unsigned long`)
→ `compat_ksys_msgctl(..., int)` caller at `msg.c:766-769`, and the audit
`extra_perm` parameter of `ipcctl_obtain_check` is also `int` (`util.c:719-736`).

Owner permission is not a barrier to the trigger: `IPC_SET` requires
uid/cuid equality or `CAP_SYS_ADMIN` (`util.c:738-741`), which the queue
*creator* satisfies trivially.

### Trigger (unprivileged, raw syscall)

```c
int q = msgget(IPC_PRIVATE, IPC_CREAT|0600);
struct msqid64_ds ds;
msgctl(q, IPC_STAT, &ds);              /* fill uid/gid/mode from real stat */
ds.msg_qbytes = 0x80000000UL;          /* 2147483648 */
r = syscall(SYS_msgctl, q, IPC_SET, &ds);
```

- Correct kernel: `r == -1/EPERM` (2147483648 > `msg_ctlmnb`=16384, no `CAP_SYS_RESOURCE`).
- Buggy kernel: `r == 0`; subsequent `IPC_STAT` shows
  `msg_qbytes == 0xffffffff80000000`; `msgsnd(...,8192,IPC_NOWAIT)` keeps
  succeeding past 16384 queued bytes instead of `-EAGAIN`.

### Fix sketch

Widen `msgctl_down`'s `msg_qbytes` to `unsigned long` (and handle the
`int extra_perm` audit argument in `util.c:721` by widening or clamping for
audit), so the `> ns->msg_ctlmnb` check at `msg.c:437` runs on the untruncated
value before `msg.c:448`. Alternatively reject `> INT_MAX` in `ksys_msgctl`
(`msg.c:631-635`) if the intended range is `int` (UAPI comment: `MSGMNB <= INT_MAX`).

---

## Investigated and NOT claimed

- **shm `do_shmat` error path lacks an `IS_ERR` check** — `shp = shm_lock(...)`
  then unconditional `shp->shm_nattch--` (`linux/ipc/shm.c:1661-1671`), unlike
  `__shm_close` (`shm.c:382-383`). On analysis this is **unreachable** today:
  the manual `shm_nattch++` at `shm.c:1600` (taken under the object lock) keeps
  the count ≥1 until this decrement, and every destroy path is gated on
  `shm_nattch == 0` (`do_shm_rmid` `shm.c:130`, `__shm_close` `shm.c:388`,
  `exit_shm` `shm.c:522`, `shm_try_destroy_orphaned` `shm.c:426`), so
  `shm_lock()` cannot return an error here barring an invariant break elsewhere.
  Hardening only; **score 1/5, do not submit standalone.**
- **msg lockless receiver** (`msg.c:1206-1250`): re-checked signal-spurious-wakeup
  vs `expunge_all`/`freeque` (`msg.c:250-299`) — RCU + object-lock pairing and the
  `-EAGAIN` sentinel (`msg.c:455,1197,1228-1245`) are sound; the sender side
  correctly takes `ipc_rcu_getref` before sleeping (`msg.c:915-927`).
- **sem `SETVAL`/`SETALL` zeroing `semadj`** (`sem.c:1391-1392`, `1517-1520`):
  iterates only the target array's own `list_id`, whose undos were sized for
  that array at `sem.c:1939` under its lock — sound within one namespace
  (the cross-namespace hole is F1's lookup, not these loops).
- **sem `GETALL`/`SETALL` lock-drop reacquire** (`sem.c:1443-1462`, `1504-1509`):
  holds `ipc_rcu_getref` across the drop and revalidates `ipc_valid_object`;
  `sem_nsems` is immutable after creation — sound.
- **shm `newseg` page-count overflow** (`shm.c:709` computed before the size
  check at `715`): `numpages` is only *used* after `size > shm_ctlmax` is
  rejected and the `numpages << PAGE_SHIFT < size` guard at `shm.c:718` —
  sound under default limits (needs an admin-raised `shmmax` near `SIZE_MAX` to matter).
- **Lengths elsewhere**: `msgsnd` (`msg.c:865`), `msgrcv` (`msg.c:1115`),
  `semtimedop` nsops (`sem.c:1996-1999`, `2229-2232`) all bound-check before
  allocation/copy; `*_STAT` and `/proc/sysvipc/*` paths hold the object lock
  and revalidate (`msg.c:557-563`, `sem.c:1271-1277`, `shm.c:1109-1115`) — sound.

## Bottom line

Two real, unprivileged, plain-syscall bugs in scope: **F1** (`sem.c` cross-namespace
`sem_undo` reuse → heap OOB short R/W + cross-namespace semaphore corruption,
score 4/5) and **F2** (`msg.c` `msg_qbytes` int truncation → IPC queue-size limit
bypass, score 3/5). Both are **UNVERIFIED against lore/PatchWork/syzbot** (gate
blocked, see top) and must pass that gate before any submission. Suggested
QEMU order: F1 variant A (semantic oracle, no KASAN needed), then F1 variant B
on a KASAN build, then F2's `EPERM`-vs-`0` oracle.
