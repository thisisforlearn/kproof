# procfs hunt — findings (2026-12-14)

Scope audited (read-only): `linux/fs/proc/` only (kernel tree HEAD
`36727e33dc6a7655d52370afb22696a0b418d70c`, 2026-12-07). Outside files were
consulted only to verify callee invariants (LSM `getprocattr` hooks, KSM
writers, `prctl` auxv writers, sigevent validation). No kernel files were
modified; no build/run was performed. Scratch dir: `artifacts/tmp-w6-proc/`
(empty).

Score = overall merger/confidence score out of 5, including proof
feasibility in QEMU (deterministic `/proc` trigger preferred).

## Duplicate-search gate (HARD GATE) — status for every finalist

All finalists below are **UNVERIFIED** for duplicates; no duplicate was
confirmed, but the search services were unreachable from this environment:

- `websearch` tool — 7 queries (oom_score_adj write/ptrace/setuid,
  proc_pid_attr, KCSAN ksm_stat, proc_readdir_de truncation, sysctl
  allocation) all failed `HTTP 402`.
- `lore.kernel.org/all/?q=...` (oom_score_adj+ptrace, proc_pid_attr,
  proc_readdir_de) and `patchwork.kernel.org/search/` +
  `patchwork.kernel.org/api/patches/?q=oom_score_adj` — all returned an
  Anubis bot-wall ("Making sure you're not a bot!").
- Bing `site:lore.kernel.org ...` queries — returned only irrelevant
  generic results, no patch titles for any finalist.
- syzbot dashboard (`syzkaller.appspot.com`) was reachable: the subsystems
  page has no procfs subsystem (bugs bucket under `fs`/`kernel`/`lsm`),
  and `/upstream/s/procfs` returned HTTP 400, so no targeted syzbot query
  could be extracted per finalist.

Per instructions, unreachable => UNVERIFIED (not dropped). **Re-run
lore/PatchWork/syzbot searches for each title below before submitting any
of them.**

---

## F1. Write handlers re-resolve the task at write time with no ptrace recheck — stale fd survives victim setuid exec (oom_score_adj, clear_refs, coredump_filter)

Score: **4/5** (impact 3, confidence 4, proof 5) — Duplicate: UNVERIFIED

Locations:

- `fs/proc/base.c:1106-1158` (`__set_oom_adj()`, used by both
  `oom_adj_write` at `base.c:1199-1234` and `oom_score_adj_write` at
  `base.c:1258-1284`): resolves the task from the inode *at write time*
  (`get_proc_task`, line 1112) and stores `task->signal->oom_score_adj`
  (line 1155). The only authorization checks are the lowering restrictions
  at lines 1117-1135 (`oom_adj < current` legacy, or
  `(short)oom_adj < oom_score_adj_min` non-legacy, both waived by
  `CAP_SYS_RESOURCE`). There is no `ptrace_may_access()` check anywhere in
  the handler.
- `fs/proc/task_mmu.c:1748-1821` (`clear_refs_write()`): same pattern —
  `get_task_mm(task)` at line 1773, then walks and clears soft-dirty /
  referenced bits (line 1807) with no ptrace check. File mode is
  `S_IWUSR` only (`base.c:3328`).
- `fs/proc/base.c:2958-2998` (`proc_coredump_filter_write()`):
  `get_task_mm(task)` at line 2979, then `mm_flags_set/clear` on the
  dump-filter bits at lines 2984-2989, no ptrace check.

Analysis: the file's own header comment (`base.c:108-116`) states the
rule: permission checks for procfs entries must happen per-syscall,
not at open, because "opening file descriptors in /proc for a task
before it execs a suid executable" is the classic problem. These three
handlers violate it: VFS checks inode permission (owner, `S_IWUSR`)
only at open; the write handlers then re-derive the *current* task/mm
from the inode. If the opener held a valid fd before the target exec'd
a setuid binary (entering the exec clears dumpable and installs new
creds/mm ownership), a later write still lands on the now-privileged
task, even though `ptrace_may_access()` would now deny the opener
(e.g. `lock_trace()`-gated readers such as `syscall`/`wchan` in the
same file do recheck — `base.c:440-455`). For `oom_score_adj` the
effect is directly observable and security-relevant: an unprivileged
parent/sibling can raise a setuid-root victim's score to `1000`
(preferred OOM target); the lowering-only capability checks do not
block raising. Contrast with handlers in the same file that do
recheck per write: `comm_write` (`base.c:1719` same-thread-group),
`timerslack_ns_write` (`base.c:2589-2602`), `loginuid` (`base.c:1323-1328`
self-only), `make-it-fail` (`base.c:1409` CAP_SYS_RESOURCE).

Trigger (deterministic, QEMU): guest has uid 1000 and a root-owned
setuid-root helper that sleeps. Parent (uid 1000) forks child;
parent opens `/proc/<child>/oom_score_adj` (owner match, succeeds);
signals child; child `execve`s the setuid helper and signals ready;
parent writes `"1000\n"` to the retained fd. Baseline: write succeeds
and a fresh read of `/proc/<child>/oom_score_adj` shows `1000`,
although the parent can no longer ptrace the child (e.g. opening
`/proc/<child>/mem` or `maps` now fails). Patched: write fails
`-EACCES`, value unchanged. Same skeleton demonstrates
`clear_refs` (write `4` resets soft-dirty state of the new mm,
observable via the child's own pagemap output) and
`coredump_filter` (bits flip in `MMF_DUMP_FILTER_MASK`).

Proof feasibility (5/5): pure userspace, two pipes for
synchronization, no races/timing windows, no modules. Config needed:
`CONFIG_PROC_PAGE_MONITOR` only for the clear_refs leg; the
oom_score_adj leg works in a default QEMU kernel. The setuid helper
must be a real file in the guest rootfs (not a shell script).

Suggested fix direction: recheck at write time in `__set_oom_adj()`
(and the two siblings), e.g. allow if the writer is the task itself,
has `CAP_SYS_RESOURCE` (existing lowering checks), or passes
`ptrace_may_access(task, PTRACE_MODE_ATTACH_FSCREDS)` — mirroring
`lock_trace()` at `base.c:440-455`. Maintainer discussion may pick
the exact mode/capability carve-out for legitimate same-uid service
managers; the recheck itself is the bug fix.

## F2. `proc_pid_attr_open()` discards the `__mem_open()` ptrace result; `proc_pid_attr_read()` never rechecks

Score: **3/5** (impact 2, confidence 4, proof 4) — Duplicate: UNVERIFIED

Location: `fs/proc/base.c:2744-2770`.

```c
2744 static int proc_pid_attr_open(struct inode *inode, struct file *file)
2745 {
2746     file->private_data = NULL;
2747     __mem_open(inode, file, PTRACE_MODE_READ_FSCREDS);
2748     return 0;
2749 }
```

`__mem_open()` (`base.c:840-849`) returns `-EACCES` when
`mm_access()`'s ptrace check fails, but the return value is thrown
away and open always succeeds. `proc_pid_attr_read()` (lines
2751-2770) then calls `security_getprocattr(task, ...)` with no
permission check of its own. The entries are mode `0666`
(`base.c:2883-2896`, `attr_dir_stuff`), so VFS permission passes for
any uid. The open-time `__mem_open` call exists to stash the mm in
`file->private_data` for the write-side check
(`proc_pid_attr_write()` compares `file->private_data != current->mm`,
line 2781) — which is why failures must not be conflated with the
kthread/no-mm case (`-ESRCH`), but a ptrace denial is silently
converted into a successful open.

Impact is LSM-dependent (verified in-tree): SELinux's
`selinux_lsm_getattr()` does its own `PROCESS__GETATTR` avc check
(`security/selinux/hooks.c:6831-6835`), so SELinux victims are
protected downstream. AppArmor's `apparmor_getprocattr()` and
Smack's `smack_getprocattr()` perform **no** ptrace/policy check —
they return the target task's `current`/`prev`/`exec` label to any
reader. So for AppArmor/Smack systems, any unprivileged user can read
the LSM label of a non-ptraceable (dumpable=0 or other-uid) process
that the ptrace gate in `__mem_open` was clearly intended to deny,
with no race required (immediate open+read). The same stale-fd
concern as F1 applies a fortiori because there is not even a
functioning check at open.

Trigger (QEMU): kernel with `CONFIG_SECURITY_APPARMOR=y` (or Smack)
and an enforcing profile; victim process sets `PR_SET_DUMPABLE, 0`
and transitions to a named profile; attacker (different uid, or same
uid sibling against the dumpable=0 victim) opens
`/proc/<victim>/attr/current` and reads a label. Baseline: label
returned. Patched: `-EACCES` at open (or read).

Proof feasibility (4/5): deterministic; needs an AppArmor/Smack guest
config and a profiled victim (SELinux guest would not reproduce due
to the downstream avc check — worth stating in the report). No race.

Suggested fix direction: propagate the error except the no-mm case,
i.e. return `__mem_open()`'s result unless it is `-ESRCH`
(kthread/no-mm, where reads of kernel-thread labels remain
possible), and/or add the per-read `ptrace_may_access()` recheck in
`proc_pid_attr_read()` per the `base.c:108-116` rule.

## F3. `ksm_stat`/`ksm_merging_pages` print plain `mm->ksm_*` counters with no lock (KCSAN data race)

Score: **2/5** (impact 1, confidence 5 in the race, proof 3) —
Duplicate: UNVERIFIED

Location: `fs/proc/base.c:3225-3264`.

```c
3246     seq_printf(m, "ksm_rmap_items %lu\n", mm->ksm_rmap_items);
3247     seq_printf(m, "ksm_zero_pages %ld\n", mm_ksm_zero_pages(mm));
3248     seq_printf(m, "ksm_merging_pages %lu\n", mm->ksm_merging_pages);
3249     seq_printf(m, "ksm_process_profit %ld\n", ksm_process_profit(mm));
...
3252     ret = mmap_read_lock_killable(mm);
```

`ksm_zero_pages` is safe (`atomic_long_read`, `include/linux/ksm.h:51-54`),
but `ksm_rmap_items` and `ksm_merging_pages` are plain
`unsigned long` (`include/linux/mm_types.h:1429,1434`) incremented /
decremented in KSM paths that run under the mm's mmap lock
(e.g. `mm/ksm.c:583` `free_rmap_item`, `:916/:1069` unmerge,
`:2277` merge, `:2451` rmap-item accounting — callee contexts
verified). The reader in `proc_pid_ksm_stat()` reads both plains
(lines 3246, 3248) and inside `ksm_process_profit()`
(`mm/ksm.c:3524`) *before* taking `mmap_read_lock_killable()` at line
3252 — which it demonstrably knows it needs, since the very next
field (`ksm_mergeable`, line 3258) is read under that lock. Same
defect in the standalone `proc_pid_ksm_merging_pages()` (line 3232,
no lock at all). On 32-bit the 64-bit-width `unsigned long` reads can
also tear. Result: KCSAN splats and momentarily inconsistent
counters (`rmap_items` from before a merge, `merging_pages` after).

Trigger (QEMU): `CONFIG_KSM=y`, `CONFIG_KCSAN=y`. Victim maps several
hundred MB of identical anonymous pages, `madvise(MADV_MERGEABLE)`;
another thread toggles `/sys/kernel/mm/ksm/run` and/or madvises
`MADV_UNMERGEABLE` in a churn loop while a reader loops over
`/proc/<victim>/ksm_stat` (owner read, `S_IRUSR` at `base.c:3397-3398`).
KCSAN reports the race at `base.c:3246/3248` against the KSM writers.

Proof feasibility (3/5): KCSAN splat is the oracle (baseline splats,
patched silent); churn makes it reproduce within seconds-to-minutes
on SMP, but it is a race, not a single deterministic syscall —
hence 3, not 5.

Suggested fix direction: take `mmap_read_lock_killable()` before
reading all fields in both handlers (merge the existing lock
acquisition at line 3252 to the top), or use `READ_ONCE()` snapshots
if maintainers prefer not to couple sysfs-style stats to the mmap
lock. Data-race-only impact, so this is a small KCSAN-cleanup-class
patch.

## F4. Directory positions truncated to `int`/`unsigned int` in proc readdir (`proc_readdir_de`, fd iteration)

Score: **2/5** (impact 1, confidence 5, proof 5) — Duplicate: UNVERIFIED

Locations:

- `fs/proc/generic.c:293,298` — `int i; ... i = ctx->pos - 2;` in
  `proc_readdir_de()`. `ctx->pos` is a `loff_t` supplied via
  `generic_file_llseek` (the proc dir ops at `generic.c:347-351`),
  which accepts offsets ≥ 2^31. The conversion to `int` wraps:
  `lseek(dirfd, 2+2^32, SEEK_SET)` converts to `i == 0` and the loop
  emits entries from the first PDE instead of returning EOF.
  Mid-range values (≥2^31) make `i` negative, which happens to walk
  to NULL and EOF — only the exact wrap points misbehave.
- `fs/proc/fd.c:247,255,262` — `unsigned int fd; ... for (fd =
  ctx->pos - 2; ...)` and `ctx->pos = fd + 2LL` in
  `proc_readfd_common()`. Seeking a `/proc/<pid>/fd` (or `fdinfo`)
  dir to `2+2^32+k` wraps `fd` to `k` and re-emits fd entries that
  EOF should have suppressed.

Analysis: purely functional — no memory unsafety (loops are bounded
by the PDE list / `fget_task_next`). But it is a deterministic
overflow of a userspace-controlled position, the exact class in the
hunt brief ("seq_file/show overflow"), and inconsistent with the
sibling readdir implementations in the same directory that keep
`loff_t` positions end-to-end (e.g. `proc_pid_readdir`
`base.c:3563-3602`, `proc_sys_readdir`'s `unsigned long pos` at
`proc_sysctl.c:771`). A scanner that seeks to a saved cookie >4G
(e.g. restored from another mount's cookies) silently restarts the
listing instead of seeing EOF.

Trigger (QEMU): C reproducer — `fd=open("/proc/tty/driver", O_RDONLY);
lseek(fd, (off_t)4294967298ULL, SEEK_SET); getdents64(fd, ...)` returns
entries on baseline; likewise `lseek` on `/proc/self/fd` to
`2^32+2+3` yields fd 3's entry. After the fix both return 0.

Proof feasibility (5/5): single-threaded, no config dependencies
(plain `CONFIG_PROC_FS=y`), no race.

Suggested fix direction: widen the skip counter to `loff_t`/
`unsigned long` in both functions (`generic.c:293`, `fd.c:247`),
mirroring `proc_sys_readdir`. Two-line class of change.

## F5. `proc_sys_call_handler()` allocates the full userspace-supplied count (`kvzalloc(count+1)`) even for reads

Score: **2/5** (impact 2, confidence 4, proof 4, acceptance 2) —
Duplicate: UNVERIFIED

Location: `fs/proc/proc_sysctl.c:553-620`, allocation at lines
581-587:

```c
581  /* don't even try if the size is too large */
582  error = -ENOMEM;
583  if (count >= KMALLOC_MAX_SIZE)
584      goto out;
585  kbuf = kvzalloc(count + 1, GFP_KERNEL);
```

`count` is `iov_iter_count(iter)` — fully user-controlled on both
read and write. On the read path nothing is copied *from* userspace
before the allocation (lines 589-594 are write-only), and the
handler's output is then copied out with the handler-adjusted
`count` (line 608). So an unprivileged reader of any world-readable
sysctl (e.g. `/proc/sys/kernel/hostname`) can issue
`read(fd, small_mapped_buf, 256MB)` and force a 256 MB zeroed
`kvzalloc` in kernel context per call, repeatedly — CPU/memory DoS
disproportionate to the ~10 bytes returned. The only bound is
`KMALLOC_MAX_SIZE` (gigabytes on 64-bit). Write path is less
interesting: `copy_from_iter_full` (line 591) requires the pages to
exist, self-limiting the attacker to buffers they actually fault in.

Trigger (QEMU): small-RAM guest (e.g. 256 MB), unprivileged loop:
`fd=open("/proc/sys/kernel/hostname"); pread(fd, buf, 1<<28, 0)` with
`buf` a few mapped pages. Baseline: kernel allocates + zeroes
256 MB per call (visible as memory pressure / allocation stalls /
latency; with a memcg limit on the calling cgroup the allocation can
be made to fail/warn). Patched (count capped, see below): read
returns the hostname immediately with a page-sized bounce buffer.

Proof feasibility (4/5): deterministic measurement (latency /
`/proc/meminfo` delta / memcg `memory.events`); no crash oracle,
which caps the score. Acceptance risk: maintainers must agree no
legit sysctl handler needs >PAGE_SIZE single-call buffers — the
usual handlers iterate via `*ppos`, and proc_simple_write already
caps writes at `PAGE_SIZE-1` (`generic.c:839-840`), which supports
the argument, but a BPF sysctl program could in principle expect
more.

Suggested fix direction: cap the bounce buffer at `PAGE_SIZE` (copy
in/out in chunks is not possible without handler changes, so
prefer: `if (count > PAGE_SIZE) count = PAGE_SIZE;` before the
allocation, relying on handlers' `*ppos` iteration on subsequent
reads — verify against `proc_dostring`/`proc_dointvec` semantics),
or at minimum a much lower hard cap than `KMALLOC_MAX_SIZE`.

---

## Areas examined and NOT promoted (with reasons)

- **auxv scan** (`base.c:1062-1075`): the `do { nwords += 2; } while
  (saved_auxv[nwords-2] != 0)` loop looks unbounded, but every writer
  forces `AT_NULL` at `[AT_VECTOR_SIZE-2]`
  (`kernel/sys.c:2102` PR_SET_MM_MAP, `:2189` PR_SET_MM_AUXV —
  out-of-scope callees verified), binfmt zeroes the tail, and a fresh
  mm is zeroed, so the terminator search is bounded even against the
  lockless `prctl` memcpy race (a mix of two valid arrays is still
  terminated). Not reachable as an OOB.
- **environ/cmdline early `mm->env_end` reads** (`base.c:997`,
  `base.c:291`): read before `mmget_not_zero()`/`arg_lock`, but the mm
  is pinned by the `mmgrab` from `proc_mem_open` at open, the value is
  re-read under `arg_lock` (lines 1008-1011, 294-299), and a stale
  0/non-0 only causes a spurious empty read. KCSAN noise at most.
- **`/proc/<pid>/timers` notify-string index** (`base.c:2536`,
  `nstr[notify & ~SIGEV_THREAD_ID]`): looks like an OOB index into a
  3-entry array, but `good_sigevent()` (`kernel/time/posix-timers.c:399-421`)
  rejects any `sigev_notify` outside `{SIGEV_SIGNAL, SIGEV_SIGNAL|
  SIGEV_THREAD_ID, SIGEV_THREAD, SIGEV_NONE}` before it is stored, so
  the masked index is always 0, 1, or 2. `posixtimer_valid()` checks
  only pointer lowness, but the creation-side invariant holds.
- **task_mmu RCU VMA iteration** (`task_mmu.c:133-323` maps,
  `:1395-1495` smaps_rollup, `:512-596` procmap query) and
  **pagemap/smaps walkers**: the new per-VMA lock ctx transitions
  (`fallback_to_mmap_lock` drops RCU before taking `mmap_read_lock`,
  `m_stop` balances via `priv->task == NULL`, gate-VMA sentinel
  `-2` handled in both `m_start` and `m_next`, rollup contention
  release/reacquire at `:1456-1470`) were traced for RCU/lock
  imbalance and `locked_vma` derefs in `reacquire_rcu` (`:196-204`);
  no imbalance verified — `reacquire_rcu` is only reached from
  `smap_gather_stats_range`/`show_numa_map` with the current vma
  still locked and non-gate. `do_procmap_query` unlocks before
  `build_id_parse_file` but holds a `get_file()` ref (lines 703-711).
- **consoles show** (`consoles.c:53-63`): `con->flags/read/write/
  unblank` are read without `console_lock` while `c_start` holds
  `console_list_lock` for the whole traversal — no UAF (unregister
  needs the list lock), only inconsistent flag snapshots / KCSAN.
  A proper fix must respect the console_lock→list_lock ordering in
  `register_console`, so not promoted as a clean finding.
- **Other unlocked counters**: `do_io_accounting` non-whole struct
  copy (`base.c:3034`, vs the seqlock-protected whole path at
  3027-3031), `schedstat` (`base.c:514-517`), `patch_state`
  (`base.c:3219`), `stack_depth` (`base.c:3271-3274`), `oom_score`
  inputs (`array.c`/`base.c:589` — `task_mem`'s own comment at
  `task_mmu.c:46-51` already accepts racy snapshots there). Same
  KCSAN-only class as F3; not promoted individually.
- **kcore `kcore_need_update`** (`kcore.c:651` unlocked read vs
  `:280` xchg under the percpu write lock and `:682` notifier write):
  plain-int race, but the read path revalidates pages
  (`pfn_to_online_page`/`PageOffline` checks, `:560-575`) and holds
  `kclist_lock` read-side, so impact is at most a stale RAM list.
  KCSAN-only.
- **vmcore note parsing** (`vmcore.c:741-1112`): bounds-checked
  against `p_memsz`; input is the previous kernel's elfcorehdr
  (trusted boot-time data, not a userspace trigger in QEMU).
  `mmap_vmcore` range-checks against `vmcore_size` (`:601`).
- **page.c kpage\* reads** (`page.c:60-120`): `src >= max_dump_pfn *
  KPMSIZE` clamp and alignment checks are correct on 64-bit;
  entries are `S_IRUSR` (root-only). `mem_lseek` allows arbitrary
  `f_pos`, but the clamp makes it return 0/EOF, not an overflow.
- **bootconfig snprintf advance** (`bootconfig.c:38-71`): `dst += ret`
  can walk past `end` on the sizing pass, but the buffer is sized by
  an identical first pass over immutable init-time data and the
  second pass is what gets exposed; no userspace influence.
- **children/timers iterators** (`array.c:718-822`,
  `base.c:2481-2570`): pid/task refs are held across RCU iteration
  (`get_pid` in `get_children_pid`, `tp->task` + `it_lock` guard in
  `show_timer`); timer freeing is RCU-deferred. No lifetime bug
  verified.
- **proc_tty ranges** (`proc_tty.c:93-99`): `to = from + p->num`
  could wrap `dev_t` for a driver-supplied huge `num`, but `num` is
  kernel-driver-controlled, not userspace-reachable.
- **hidepid / pidns mount** (`root.c:114-249`): `pidns=` param checks
  `ns_capable(target->user_ns, CAP_SYS_ADMIN)` and
  `pidns_is_ancestor()` before swapping `fc->user_ns`; reconfigure
  of hidepid/gid mutates `fs_info` fields in place (word-sized,
  benign under the superblock-active lifetime), and `pidns` itself
  is rejected on reconfigure (`root.c:205-208`). The
  `filp_open()`-on-string form could block on a FIFO path, but only
  the (already privileged) mounter's own thread hangs. Not promoted.
