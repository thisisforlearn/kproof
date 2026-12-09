# cgroup + perf hunt (2026-12-10)

Tree: `D:\bugs-in-linux\linux`, VERSION 7.4-rc6 (`Makefile:2-6`), single squashed
commit `36727e33d`. Scope read in full for relevant functions:
`kernel/cgroup/cgroup.c`, `kernel/events/{core,ring_buffer,callchain}.c`,
`include/linux/perf_event.h` (via includes), plus `fs/kernfs/{dir,inode,file,mount}.c`
and `fs/sysfs/dir.c` / `lib/kobject.c` only where the tasked
`kernfs_link_sibling`/`kernfs_remove_by_name_ns`/`kernfs_rename_ns` paths lead.

Web: `websearch` returned HTTP 402; used syzbot dashboard directly
(2026-12-10 fetch: upstream HEAD `b83b037f934e`, 1512 open bugs) for
subsystems `perf`, `kernfs`, `cgroups`, and individual bug pages cited below.
Every syzbot hint was re-verified against *this* tree; already-patched ones
are listed under "Cleared" and must not be re-reported.

## Summary

| ID | Title | Status in this tree | Syzbot / lore duplicate | Mergeability (1-5) |
|----|-------|---------------------|--------------------------|--------------------|
| PERF-1 | `put_ctx()` UAF after dropping ref | **OPEN, verified** | extid `56ad4cdaff8716472033`; lore patch 2026-11-16 pending | 2 (fix right, duplicate pending) |
| PERF-2 | `get_callchain_entry()` RCU lifetime | **OPEN, verified** | extid `72a43cdb78469f7fbad1` (14523 crashes); patches 2024/2026-01/2026-10 pending | 2 |
| KERNFS-1 | `kernfs_rename_ns(NULL)` via sysfs move/rename | **OPEN, verified** | extid `80df2191816d8486bc51`; lore patch 2026-04-16 pending | 3 |
| KERNFS-2 | `kernfs_iattr_rwsem` alloc-under-lock lockdep family | **OPEN as lockdep splat; real deadlock unproven** | extids `dd764a45`, `b50eba6b`, `98b54002`, `a0ec0dbf`, `2d7d0fbb`, cgroup `90c39e70`; hdanton patches testing 2026-08 | 2 |
| CGROUP-1 | `cpuset_can_attach` / `cgroup_kn_lock_live` long-chain | Investigated, likely spurious | extids `e0faf217`, `6dc923fb` | 1 (do not submit) |

No candidate in this report is novel-and-unposted: the three verified bugs
all have pending lore patches. The value is (a) confirmation they are still
present in 7.4-rc6, (b) exact guest sequences, (c) clearing the
already-fixed/spurious hints so effort is not duplicated.

---

## PERF-1: `put_ctx()` dereferences `ctx` after dropping its reference (UAF)

**Code (verified):** `kernel/events/core.c:1402-1415`

```c
static void put_ctx(struct perf_event_context *ctx)
{
	if (refcount_dec_and_test(&ctx->refcount)) {
		...
		call_rcu(&ctx->rcu_head, free_ctx);
	} else {
		smp_mb__after_atomic(); /* pairs with wait_var_event() */
		if (ctx->task == TASK_TOMBSTONE)   // <-- ctx may already be freed
			wake_up_var(&ctx->refcount);
	}
}
```

`free_ctx()` is `kernel/events/core.c:1394-1400` (`kfree(ctx)` via RCU).
The waiter this branch exists for is `perf_event_exit_task_context()`
(`core.c:14883-14884`, `wait_var_event(&ctx->refcount, refcount == 1)`),
run on exec (non-exit) with the pinned ref from `perf_pin_task_context()`
dropped only at `core.c:14846`/`14886`.

Race: closer thread decrements 2->1 (returns false), is preempted before
`core.c:1412`; exiting-task thread drops the last ref (1->0), tombstone
already written at `core.c:14847`, `call_rcu` frees after a grace period;
closer resumes and reads freed `ctx->task`.

**Guest syscall sequence** (syzbot sample: alloc in `find_get_context`,
free via `perf_event_exit_task_context:14819` in that build):

```c
// root in guest, PREEMPT(full), KASAN+lockdep
for (;;) {
    pid_t child = fork();
    if (!child) pause();                       // target task
    struct perf_event_attr a = { .type = PERF_TYPE_SOFTWARE,
        .config = PERF_COUNT_SW_TASK_CLOCK, .disabled = 1,
        .inherit = 1, .exclude_kernel = 1 };
    int fd = perf_event_open(&a, child, -1, -1, 0);   // task ctx, 2 refs
    // thread A: close(fd)  -> perf_release -> __free_event:5835 put_ctx
    // thread B: kill(child, SIGKILL) / child _exit()
    //           -> perf_event_exit_task -> exit_task_context put_ctx (last)
    close(fd); kill(child, SIGKILL); waitpid(child, NULL, 0);
}
```

**Expected signature:**
`BUG: KASAN: slab-use-after-free in put_ctx+0xb4/0x1d0 kernel/events/core.c:1412`
Read of size 8, `ctx->task` offset 296 in freed kmalloc-512, freed by
`rcu_do_batch -> free_ctx`, allocated by `alloc_perf_context`.

**Fix sketch:** hold an RCU read section across decrement+check so the
loser can never observe a freed `ctx`, or snapshot tombstone under a ref
and re-check with a wakeup protocol that cannot miss:

```c
static void put_ctx(struct perf_event_context *ctx)
{
	rcu_read_lock();
	if (refcount_dec_and_test(&ctx->refcount)) {
		... /* existing last-put path, must not also rely on rcu here */
	} else {
		smp_mb__after_atomic();
		if (READ_ONCE(ctx->task) == TASK_TOMBSTONE)
			wake_up_var(&ctx->refcount);
	}
	rcu_read_unlock();
}
```
Care: last-put path calls `call_rcu` while holding the read lock (fine —
grace period waits for us) but must not `put_task_struct` deadlock;
simpler variant used by the pending patch title is to protect only the
else-branch. Pre-reading tombstone before the dec is *not* sufficient
(tombstone can be set between pre-read and dec, losing the wakeup).

**Duplicate check:** syzbot extid `56ad4cdaff8716472033` (open, 1 crash,
reported 2026-11-16, cause commit `59f3aa4a` "perf: Simplify
perf_event_free_task() wait"); lore `[PATCH] perf/core: Protect ctx after
dropping its reference` (2026-11-16, stu.xidian.edu.cn) is referenced from
the bug page and is **not in this tree**. Do not resubmit identical work;
test/review that patch. **Mergeability 2/5** (duplicate), correctness 4/5.

---

## PERF-2: `get_callchain_entry()` uses RCU pointer under wrong RCU flavour

**Code (verified):** `kernel/events/callchain.c:154-173`, esp. `:163`
`entries = rcu_dereference(callchain_cpus_entries);`
Buffers are freed with plain `call_rcu()` in `release_callchain_buffers()`
(`callchain.c:63-70`) when the last callchain event is put
(`put_callchain_buffers:146-152`, called from `__free_event:5797`).
`get_perf_callchain()` (`callchain.c:219-278`, called at `:231`) returns a
pointer into those buffers that the caller then fills.

The BPF path (`bpf_prog_test_run_syscall -> bpf_get_stack_raw_tp ->
__bpf_get_stack -> get_perf_callchain`, syzbot sample) holds only
*synchronous/tasks-trace* RCU (`rcu_read_lock_trace` in
`bpf_prog_test_run_syscall`), not normal `rcu_read_lock()`. Two problems:
(1) lockdep `rcu_dereference_check` splat at `callchain.c:163`;
(2) worse, a trace-only reader is not protected by the plain `call_rcu`
grace period, so entries can be freed and reused under a preempted reader
— a real UAF window, not just annotation noise. In-tree perf-context
callers (`perf_callchain:8775` from `perf_prepare_sample`) may run in
PMI/NMI where taking `rcu_read_lock()` is also constrained, which is why
blanket fixes kept failing review.

**Guest syscall sequence** (syzbot C repro, abstracted):

```c
// load a raw_tp BPF program whose body calls bpf_get_stack_flags()
// (PERF_BPF_GET_STACK_RAW / sample_flags with callchain), then:
bpf(BPF_PROG_TEST_RUN, &(union bpf_attr){
    .test.prog_fd = prog_fd, .test.ctx_size_in = ..., .repeat = 1 });
```

**Expected signature:**
`WARNING: suspicious RCU usage ... kernel/events/callchain.c:163
suspicious rcu_dereference_check() usage! locks held:
rcu_tasks_trace_srcu_struct ... bpf_prog_test_run_syscall`

**Fix sketch:** make the *caller* contract explicit and enforced:
hold normal `rcu_read_lock()` around `get_perf_callchain()` in
`__bpf_get_stack()` (including its sleepable variant), keep the perf
PMI path lock-free/per-cpu as today, and add
`lockdep_assert_preemption_enabled()`/RCU annotation at
`get_callchain_entry()` documenting which flavour each caller holds.
Do **not** merely widen `rcu_dereference_check()` to accept trace RCU —
that silences lockdep while leaving the `call_rcu` lifetime hole.

**Duplicate check:** extid `72a43cdb78469f7fbad1`, open since 2024-04-30,
14,523 crashes, still firing 12h before fetch. Failed/pending attempts:
2024-07-15 (zielonek), 2026-01-28 (wangqing, tested OK on syzbot but not
merged), 2026-10-28 bpf patch "Always hold RCU read lock around perf
callchain in __bpf_get_stack()" (2 replies, open). **Mergeability 2/5**
until a variant survives perf+bpf maintainer review on both call paths.

---

## KERNFS-1: `kernfs_rename_ns()` NULL-derefs when `kobj->sd` is NULL

**Code (verified):**

```c
// fs/kernfs/dir.c:1818-1831
int kernfs_rename_ns(struct kernfs_node *kn, ...)
{
	...
	if (!rcu_access_pointer(kn->__parent))   // kn == NULL -> fault
		return -EINVAL;
```
Callers pass possibly-NULL `sd` unchecked:
`fs/sysfs/dir.c:105-115` (`sysfs_rename_dir_ns`: `kernfs_rename_ns(kobj->sd, ...)`)
and `:117-127` (`sysfs_move_dir_ns`), reached from
`kobject_move()` (`lib/kobject.c:538-584`, `:569`) and
`kobject_rename()`. A kobject that was never added, or already removed,
has `sd == NULL`. `kernfs_rename_ns` also derefs `new_parent` later
(`kernfs_active(new_parent)`, `dir.c:1840`) with no check.

**Guest syscall sequence** (syzbot sample trace):
open `/dev/vhci`, create/connect an HCI device, then close the vhci fd so
exit path runs `vhci_release -> hci_unregister_dev -> hci_conn_cleanup ->
hci_conn_del_sysfs -> device_move -> kobject_move(kobj with sd==NULL)`.
Note: **not reachable from cgroup2** (cgroup has no rename syscall op via
this path); relevance is kernfs/sysfs generally.

**Expected signature:** `Oops: stack segment fault in kernfs_rename_ns
fs/kernfs/dir.c:1828` (this tree: `:1830`), `RDI=0`.

**Fix sketch:** guard at the sysfs layer (preferred, matches pending
patch) **and** defensively in kernfs:

```c
/* fs/sysfs/dir.c sysfs_move_dir_ns / sysfs_rename_dir_ns */
if (!kobj->sd)
	return -ENOENT;
/* fs/kernfs/dir.c kernfs_rename_ns */
if (!kn || !new_parent)
	return -EINVAL;
```

**Duplicate check:** extid `80df2191816d8486bc51` (open, last crash 93d
before fetch, dormant); lore `[PATCH] sysfs: return -ENOENT from
move/rename when kobj->sd is NULL` (2026-04-16, 5 replies) — not in this
tree. **Mergeability 3/5**: one-line guard is obviously correct; open
question for maintainers is kernfs-vs-sysfs placement.

---

## KERNFS-2: allocation under `kernfs_iattr_rwsem` creates lockdep cycle family

**Code (verified):**

- `kernfs_link_sibling()` (`fs/kernfs/dir.c:384-420`) takes
  `down_write(&root->kernfs_iattr_rwsem)` at `:413` while callers hold
  `kernfs_rwsem` write — e.g. `kernfs_add_one():833` (down_write rwsem)
  -> `:852` link_sibling. `kernfs_unlink_sibling():435-452` same pattern
  at `:443`; `kernfs_rename_ns():1902` re-links under rwsem.
- Opposite edge: `kernfs_iop_setattr()` (`fs/kernfs/inode.c:110-137`)
  holds iattr write (`:122`) across `__kernfs_setattr()`, which calls
  `kernfs_iattrs()` -> `kmem_cache_zalloc(..., GFP_KERNEL)` at
  `inode.c:36`. Same in `kernfs_setattr():99-108`.
- `kernfs_iop_permission():286-289` takes iattr *read* — reachable under
  `cgroup_mutex`+`cpu_hotplug_lock` from cgroup procs/threads writes
  (`cgroup_attach_lock:2546`, `cgroup_may_write` path in syzbot sample).

Syzbot lockdep graph therefore contains `kernfs_rwsem -> kernfs_iattr_rwsem`
(link) and `kernfs_iattr_rwsem -> fs_reclaim -> ... -> cpu_hotplug_lock ->
kernfs_rwsem`, reported against many entry points: `kernfs_link_sibling`
(extid `dd764a45`, 10668 crashes), `kernfs_remove_by_name_ns`
(`b50eba6b`, 7282 — note its own direct order `supers_rwsem -> rwsem` at
`dir.c:1790-1791` is consistent everywhere, see Cleared),
`kernfs_iop_setattr` (`98b54002`), `kernfs_unlink_sibling` (`a0ec0dbf`),
`kernfs_remove` (`2d7d0fbb`), `kernfs_iop_permission` via cgroup
(`90c39e70`, 192 crashes, still firing).

**Guest syscall sequence** (pure cgroup2/sysfs, lockdep kernel):
mount cgroup2; `mkdir` child cgroups in a loop (link_sibling leg);
concurrently `chmod`/`truncate -s0`/`open(O_TRUNC)` a kernfs file
(setattr leg, allocates iattrs under iattr_rwsem) and write pids to
`/sys/fs/cgroup/<child>/cgroup.procs` or `cgroup.threads`
(permission leg under cgroup_attach_lock). Build the lockdep graph until
the splat prints from whichever leg acquires second.

**Expected signature:** `WARNING: possible circular locking dependency
detected ... trying to acquire &root->kernfs_iattr_rwsem at
kernfs_link_sibling+... fs/kernfs/dir.c:413 but task already holding
&root->kernfs_rwsem ... Chain exists of: &root->kernfs_iattr_rwsem -->
cpuhp_state_mutex --> &root->kernfs_rwsem`.

**Honesty note:** a *real* deadlock was **not** proven. The cycle closes
transitively through `fs_reclaim` and a long nbd/cpuhp/static-key history
chain shared by all these reports, i.e. a thread holding iattr and
allocating does not obviously acquire `cpu_hotplug_lock` while holding it.
Treat as lockdep-graph defect until someone demonstrates nested holding.

**Fix sketch (breaks the concrete edge):** pre-allocate `kernfs_iattrs`
*before* taking `kernfs_iattr_rwsem` in `kernfs_iop_setattr()` /
`kernfs_setattr()` (split `__kernfs_iattrs(kn, alloc)` call out, pass
`attrs` into a no-alloc `__kernfs_setattr`), leaving only the
try_cmpxchg publish under the lock. Audit other GFP_KERNEL allocations
under iattr_rwsem the same way. This removes `iattr -> fs_reclaim`
without reordering rwsem/iattr.

**Duplicate check:** hdanton submitted link_sibling patches tested by
syzbot 2026-08-27 (2 jobs on the `dd764a45` bug); bug still open, patch
not in this tree. Check that lore thread before posting a variant.
**Mergeability 2/5** — maintainers may prefer an annotation over the
refactor given the transitive-chain caveat.

---

## CGROUP-1: `cpuset_can_attach` / `cgroup_kn_lock_live` — investigated, do not submit

Extids `e0faf217` (cpuset_can_attach, 1 crash) and `6dc923fb`
(cgroup_kn_lock_live, 8 crashes). Direct orders in this tree are
consistent: attach path `cpu_hotplug_lock (cgroup.c:2546) ->
cgroup_threadgroup_rwsem (:2552) -> cpuset_mutex` (cpuset `can_attach`),
and `cpuset_mutex -> fs_reclaim` only via GFP_KERNEL allocation in sched
domain rebuild under a cpuhp callback. The reported cycle again closes
through `fs_reclaim -> nbd elevator/srcu/socket -> static_key_slow_inc ->
cpu_hotplug_lock` — transitive lockdep history, not a demonstrated nested
ABBA with cgroup locks. The rmdir leg (`vfs_rmdir` i_mutex_dir ->
`cgroup_rmdir:6442` -> `cgroup_mutex`) needs a 4-party pile-up involving
module-param store, netprio `css_online` taking rtnl under cgroup_mutex,
and l2tp/nbd socket paths — all outside a pure cgroup2 guest.
No direct opposite-order nesting was found in `kernel/cgroup/**`.
**Mergeability 1/5.** Revisit only with a reproducer showing simultaneous
holding, not just the lockdep graph.

---

## Cleared (verified fixed / not a bug in this tree — do not re-report)

1. **PERF pending_work race (extid `a480b581`) — FIXED here.**
   `perf_pending_task()` (`core.c:7775-7801`) now calls `perf_sigtrap()`
   *before* `barrier(); event->pending_work = 0;` (`:7787-7795`, with the
   comment that pending_work "acts as a lock" for `pending_addr`), while
   the writer claims it with `cmpxchg_local(&event->pending_work,0,1)`
   (`:10981`) before writing `pending_addr` (`:10987-10989`). The syzbot
   sample (2026-11-17) shows the old clear-first code. Residual nit only:
   plain (non-atomic) accesses to `pending_work` itself may still trip
   KCSAN, and the `WARN_ON_ONCE(event->pending_work != pending_id)` at
   `:11006` can fire for the documented hrtimer re-overflow cases.
2. **`cgroup_file_open` dangling `of->priv` — harmless.**
   `cgroup.c:4384-4388` frees `ctx` on `cft->open` failure without NULLing
   `of->priv`, but `kernfs_fop_open` (`fs/kernfs/file.c:735-752`) goes to
   `err_put_node -> kernfs_unlink_open_file(open_failed=true)`, which
   cancels `->release` (`WARN_ON_ONCE(of->released == open_failed)`,
   `file.c:606`) and frees `of` without dereferencing `priv`. Hygiene only.
3. **`pressure_write` ctx recheck — no UAF proven.**
   `cgroup.c:4093-4136` drops `cgroup_mutex` for the rtpoll worker fork
   and rechecks `!of->priv` after relocking before publishing
   `ctx->psi.trigger`. The concurrent drain (`rmdir ->
   cgroup_destroy_locked:6402 kernfs_remove -> drain -> cgroup_file_release`)
   itself requires `cgroup_mutex` (via `cgroup_rmdir:6442`), and a VFS
   close cannot release while the write syscall holds the file ref.
   A theoretical umount/`kernfs_kill_sb` drain not holding cgroup_mutex
   was not established in this tree. Monitor, don't patch.
4. **css lifetime / release workqueues — no defect found.**
   Four-stage teardown (`css_release:5830-5837` -> `css_release_work_fn:5763`
   -> RCU work -> `css_free_rwork_fn:5712`), `percpu_ref_kill_and_confirm`
   (`kill_css_finish:6297-6326`), and the extra `kernfs_get(cgrp->kn)` in
   `cgroup_mkdir:6184` (put in `css_free_rwork_fn:5749`) are balanced;
   `cgroup_create` error exits (`:6120-6130`) and `cgroup_mkdir`
   `out_destroy` (`:6202-6206`) were read end-to-end with matching
   percpu_ref/kernfs releases.
5. **`perf_mmap_close` unchecked `ring_buffer_get()` — invariant holds.**
   `core.c:7071-7072` (and `perf_mmap_open:7047`) deref `event->rb`
   unchecked, but `perf_event_set_output` refuses when
   `event->mmap_count != 0` under `mmap_mutex` (`:13980-13984`),
   `_free_event` detaches under `mmap_mutex` (`:5868-5870`), and a live
   VMA holds the file ref preventing event release. No reachable NULL
   path found in `ring_buffer.c`/`core.c` mmap paths read.
6. **PERF soft lockup (extid `e0480126`) — obsolete/stale.**
   Sample is an RCU-stall dump with the thread in `mutex_lock` inside
   `perf_event_open`; no spin loop in the current code, last crash 52d
   before fetch. Not actionable.
7. **`kernfs_unlink_sibling` NULL deref (extid `07d9bca3`) — cleared.**
   Single ARM32 moderation report with `rb_left == 0x21` (non-pointer
   corruption) in a live node; a sibling report was closed invalid
   2026-11-13. All `dir.children` mutations in this tree are under
   `kernfs_rwsem` write (`link:413`, `unlink:443`, `rename:1878/1902`).
   Points to external slab corruption, not kernfs logic.
8. **`kernfs_remove_by_name_ns` direct ABBA — none.**
   `supers_rwsem -> kernfs_rwsem` ordering is uniform
   (`dir.c:1621`, `:1716`, `:1790`); `kernfs_drain:529-552` drops both
   before waiting and re-takes in the same order. Its syzbot splat is the
   KERNFS-2 transitive family, not a direct cycle.

## Method note

Syzbot AI cause-bisections on several bugs above point at unrelated
nbd/socket-lock commits (e.g. `9280e6ed`) — these were treated as noise
and every claim above is anchored to a line in this tree instead. No
kernel was built or run; guest sequences are syzbot-repro-derived and
code-verified, ready for QEMU/KASAN+lockdep confirmation.
