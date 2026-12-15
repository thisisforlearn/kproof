# seccomp/ptrace hunt — kernel/seccomp.c, kernel/ptrace.c only

Date: 2026-12-15. Kernel tree read-only (`linux/`, HEAD
`36727e33dc6a7655d52370afb22696a0b418d70c`, shallow snapshot). Scope audited
line by line: `kernel/seccomp.c` (2579 lines) and `kernel/ptrace.c`
(1587 lines). Definitions in wait/exec-state/capability/filter/compat
headers were read only to judge reachability and semantics; no finding is
located outside the two scoped files. No kernel files modified, no
build/run performed.

Bottom line: **no confirmed exploitable privilege-escalation bug found.**
One concrete user-notifications state-machine race survives re-read
(3/5). Two lower-confidence semantic/latency issues follow (2.5/5, 2/5).
Several attractive leads collapse on lock/freeze invariants and are
recorded in §3 so they are not re-reported.

Scores are overall mergeability /5, folding in QEMU proof feasibility.

## 1. Duplicate gate (HARD GATE)

Attempted 2026-12-15 for each candidate (function names + symptom):

| Source | Result |
|---|---|
| websearch tool | **Blocked**: HTTP 402 on every query. |
| lore.kernel.org (`/all/?q=seccomp_notify_recv+fault` etc.) | **Blocked**: Anubis bot-wall proof-of-work page. |
| PatchWork (`/api/search/?q=seccomp_notify_recv`) | **Blocked**: same Anubis wall. |
| syzbot dashboard | Fetched `https://syzkaller.appspot.com/upstream` and `/upstream/subsystems`: there is no `seccomp` or `ptrace` subsystem label (empty subsystems are hidden from that list). `/upstream/s/seccomp` and `/upstream/s/ptrace` return 400; the guessed title-search path `/upstream/search?q=...` returns 404, so no title-level clearance was obtained. |
| — | **Duplicate status: UNVERIFIED for all candidates below.** Blocked is recorded as blocked, not as "no dupe". Nothing here is cleared for submission until lore/PatchWork/syzbot can actually be searched. |

## 2. Candidates

### S1 — `seccomp_notify_recv()` copy-fault reset clobbers a concurrent REPLIED notification — 3/5

`kernel/seccomp.c:1558-1629` (`seccomp_notify_recv`):

```c
mutex_lock(&filter->notify_lock);                       // 1578
...
knotif->state = SECCOMP_NOTIFY_SENT;                    // 1600
...
mutex_unlock(&filter->notify_lock);                     // 1604
if (ret == 0 && copy_to_user(buf, &unotif, sizeof(unotif))) {  // 1606
    ...
    mutex_lock(&filter->notify_lock);                   // 1615
    knotif = find_notification(filter, unotif.id);      // 1616
    if (knotif) {
        if (should_sleep_killable(filter, knotif))      // 1619
            complete(&knotif->ready);
        knotif->state = SECCOMP_NOTIFY_INIT;            // 1621  <-- unconditional
        atomic_inc(&filter->notif->requests);           // 1622
        wake_up_poll(&filter->wqh, EPOLLIN | EPOLLRDNORM); // 1623
```

The reset path assumes the notification is still `SENT` when it re-acquires
`notify_lock`. It is not guaranteed: the lock is dropped at line 1604 while
`copy_to_user` runs (and faults). In that window another thread holding the
(same, legitimately shared) listener fd can reply — `seccomp_notify_send`
(line 1648 lock, lines 1664-1672 set `SECCOMP_NOTIFY_REPLIED` and complete
`knotif->ready`) or `SECCOMP_IOCTL_NOTIF_ADDFD` with `SEND` (line 1791 sets
`REPLIED`). Notification IDs are sequential after a random start
(`init_listener`, line 1910; `seccomp_next_notify_id`, line 1125), so a
second listener thread does not need the leaked buffer contents: after one
sacrificial notification it can predict the next id and spin on
`SECCOMP_IOCTL_NOTIF_SEND`, which returns `-EINPROGRESS` while `INIT` and
succeeds the instant line 1600 flips the state to `SENT`.

If the send wins the window, line 1621 rewrites `REPLIED -> INIT`. The
notifying task's loop (`seccomp_do_user_notification`) only exits on
`SECCOMP_NOTIFY_REPLIED` (line 1229) and reads the reply from
`n.error/n.val/n.flags` (lines 1231-1233); the clobbered reply is lost, the
task re-waits (indefinitely under `WAIT_KILLABLE_RECV`), `requests` is
re-incremented (line 1622), and the same notification can be delivered a
second time by a later `RECV` — duplicate handling of one syscall in the
supervisor.

Exact trigger (all in the supervisor, which is the point: multi-threaded
supervisors sharing one listener fd are the normal deployment):

1. Victim installs a filter returning `SECCOMP_RET_USER_NOTIF` for e.g.
   `openat`, with a listener fd shared by the supervisor's threads.
2. Thread A calls `ioctl(listener, SECCOMP_IOCTL_NOTIF_RECV, buf)` with a
   zeroed 80-byte `struct seccomp_notif` buffer whose last page(s) are
   `PROT_NONE` part-way through (e.g. buffer ending 16 bytes into a page
   followed by a guard page): `check_zeroed_user` passes, line 1600 sets
   `SENT`, `copy_to_user` at line 1606 faults part-way and returns `-EFAULT`.
3. Thread B, spinning on `SECCOMP_IOCTL_NOTIF_SEND` with the predicted id
   (learned from a prior notification; ids are `next_id++`, line 1125),
   lands its send in the line-1604..1615 window: state becomes `REPLIED`,
   `complete()` fires, SEND returns 0 to thread B.
4. Thread A re-acquires the lock first (it is already running; the victim
   must still be woken and scheduled), finds the knotif, and unconditionally
   resets it to `INIT` (line 1621).
5. Observable: victim syscall never returns (until signal/listener death);
   a fresh `RECV` returns the *same* notification id a second time.

Fix direction (one guard): only reset when the state is still the one this
call created, i.e. wrap lines 1619-1623 in
`if (knotif->state == SECCOMP_NOTIFY_SENT)`. If already `REPLIED`, the reply
must stand and the `EFAULT` should just be returned.

Caveats: the actors are all in the supervisor's trust domain, and a
malicious supervisor can hang a victim trivially. The bug is therefore a
correctness/state-machine defect (lost reply + duplicate delivery under an
*unintentional* race — a faulting `RECV` racing a pool of reply threads),
not a sandbox escape. QEMU proof feasibility: 4/5 — SMP guest (≥3 vCPUs so
the three threads are not serialised on one CPU), pin victim/receiver/sender
to different CPUs, loop victim triggers until the duplicate-RECV/hang is
observed. Needs no special config beyond `CONFIG_SECCOMP_FILTER`.

### S2 — `ptracer_access_allowed()` checks the attach-time saved cred, not current creds — 2.5/5

`kernel/ptrace.c:52-62`:

```c
bool ptracer_access_allowed(struct task_struct *tsk)
{
    ...
    if (ptrace_parent(tsk) != current)
        return false;
    es = task_exec_state_rcu(tsk);
    return READ_ONCE(es->dumpable) == TASK_DUMPABLE_OWNER ||
           ptracer_capable(tsk, es->user_ns);
}
```

The header comment (lines 40-50) says this "re-validates only dumpability
and capability on every access". But `ptracer_capable()` (verified in
`kernel/capability.c:508-519`) does not look at `current`'s creds at all —
it dereferences `tsk->ptracer_cred`, the cred snapshot taken in
`__ptrace_link()` at attach time (`kernel/ptrace.c:87-94`), and even returns
true when that pointer is NULL ("an absent tracer adds no restrictions").

Consequence: `ptrace_access_vm()` (lines 69-84, line 79) — used by
`PTRACE_PEEKDATA/POKE` via `generic_ptrace_peekdata/pokedata`
(lines 1453-1473) — keeps granting VM access to a *non-dumpable* tracee
after the tracer has permanently dropped `CAP_SYS_PTRACE`, because the
capability test is against the frozen attach-time cred.

Trigger sketch (QEMU rootfs as root):

1. Privileged tracer (has `CAP_SYS_PTRACE`) `PTRACE_SEIZE`s a child running
   as uid 1000.
2. Tracer permanently drops all caps (`capset` clearing effective/permitted,
   `PR_SET_KEEPCAPS` off) but stays the ptrace parent.
3. Child `execve`s a setuid-root helper (mode 4755, root-owned): creds
   become root, dumpable becomes `TASK_DUMPABLE_OFF`, tracer receives the
   exec stop.
4. Tracer issues `PTRACE_PEEKDATA` on a known address. Re-validating
   *current* creds would deny (no cap in the exec user namespace, dumpable
   off) and `generic_ptrace_peekdata` would return `-EIO`
   (lines 1459-1462). By the code above, access is granted: parent matches,
   dumpable is not OWNER, but the *saved* cred still carries
   `CAP_SYS_PTRACE`.

Why only 2.5/5: using the saved ptracer cred is `ptracer_capable()`'s
documented purpose for other callers, and ptrace operations generally do
not re-check creds after attach (parent+frozen is the check), so a
maintainer may call this intentional continuity rather than a regression.
It needs the lore/PatchWork check (blocked, §1) plus an explicit decision
on whether the comment's "re-validates capability on every access" means
current creds. QEMU proof feasibility: 3/5 — deterministic once the
cap-drop/setuid-exec harness exists; observing peek success vs a fresh
unprivileged tracer being denied is a clean differential.

### S3 — seccomp allow-cache preparation runs under `sighand->siglock` with attacker-controlled length — 2/5

`kernel/seccomp.c:2027` takes `spin_lock_irq(&current->sighand->siglock)`,
then `seccomp_attach_filter()` (line 2037) calls
`seccomp_cache_prepare(filter)` at line 966 — still under the spinlock.
`seccomp_cache_prepare_bitmap()` (lines 849-883) loops over every syscall
number in the bitmap (line 865) and, for each cached bit, runs
`seccomp_is_const_allow()` (lines 772-847), which emulates the new filter
instruction by instruction (line 786 loop) until an unsupported insn or a
`RET` is reached. Supported insns include the worst case:
`BPF_LD|BPF_W|BPF_ABS` (nr) + thousands of `BPF_ALU|BPF_AND|BPF_K` (lines
792-804, 835-837) + `RET ALLOW`, with the program length bounded only by
`BPF_MAXINSNS` = 4096 (`seccomp_prepare_filter`, line 682;
`include/uapi/linux/bpf_common.h:54`).

So one unprivileged `seccomp(SECCOMP_SET_MODE_FILTER, ...)` call (needs
`no_new_privs` or `CAP_SYS_ADMIN`, lines 693-695 — the normal sandbox case)
performs ~450 × 4096 ≈ 1.8M emulator steps per bitmap, ~3.7M total on
x86-64 with both native and compat bitmaps (lines 897-907), all with IRQs
off and `sighand->siglock` held, blocking signal delivery/handling for the
whole thread group for that window. The `total_insns` chain walk in
`seccomp_attach_filter` (lines 932-936) adds O(chain) under the same lock
on every subsequent install. This is a latency/DoS nuisance, not a
correctness or isolation break — hence 2/5 — but a trivially bounded fix
exists: cap the emulator steps in `seccomp_is_const_allow()` and return
"not cacheable" (`false`) past the budget, which is correctness-preserving
(cache misses just run the BPF). QEMU proof feasibility: 4/5 for measuring
the install latency/IRQ-off window; low value beyond that.

## 3. Examined and dropped (re-read confirmed)

- **Cache emulator semantics** (`seccomp_is_const_allow`, lines 772-847):
  only `LD ABS` of `nr`/`arch`, `RET K`, `JA`, K-conditional jumps and
  `AND K` are emulated; everything else returns "not cacheable". Jump
  targets are validated by `bpf_check_classic` before this code ever sees
  the program, and `pc` strictly increases, so no run-off-end or
  mis-computed allow was found. `orig_prog` is a kernel-side dup of the
  validated insns (no double-fetch from user).
- **`uretprobe`/`uprobe` cache exemption** (lines 746-784, used at line
  874, consumed at lines 418-419): a filter explicitly returning `ERRNO`
  for `__NR_uretprobe` is indeed bypassed by the cache. The code comment
  ("Our single exception to filtering") and the strict-mode allowlist
  (lines 1062-1067) mark this as deliberate kernel policy for uretprobe
  trampolines, not an oversight. Dropped as likely-intentional.
- **TSYNC races** (`seccomp_can_sync_threads`/`seccomp_sync_threads`,
  lines 490-663): everything runs under `sighand->siglock` +
  `cred_guard_mutex` (lines 2023-2027). Clone-time `copy_seccomp` also
  asserts that siglock, `exec` is excluded by `cred_guard_mutex`, and the
  put-before-store window in `seccomp_sync_threads` (lines 629-640) is
  safe because eligibility (line 511) guarantees the old filter is an
  ancestor of the caller's filter, i.e. still referenced by the caller's
  chain when the thread's own reference is dropped. No escape found.
- **addfd SEND/interrupt resets** (lines 1143-1153, 1791, 1824-1825): a
  `SEND` addfd sets `REPLIED` at queue time, and `NOTIF_SEND` requires
  `SENT` (line 1659), so no normal send can interleave and be clobbered by
  the interrupt reset at line 1825; both paths hold `notify_lock`. The S1
  recv-fault reset is the exception because the state can change during
  the unlocked `copy_to_user`.
- **`ptrace_getsiginfo`/`ptrace_peek_siginfo` lifetime**
  (lines 703-733, 735-815): `getsiginfo` copies under `lock_task_sighand`;
  `ptrace_get_syscall_info_op` (lines 993-1017) relies on
  `ptrace_freeze_traced` (lines 202-219), and a frozen (`JOBCTL_PTRACE_FROZEN`)
  tracee cannot be woken to clear `last_siginfo` — fatal-signal wakeup is
  explicitly suppressed for frozen tasks and `ptrace_signal_wake_up` only
  resumes `LISTENING` tasks, which freeze rejects. `peek_siginfo`'s direct
  `child->sighand->siglock` (line 769) is safe for the same freeze reason
  in the syscall path. No reachable NULL-sighand/free window found.
- **`ptrace_attach` `task->signal` deref** (line 473): the caller's
  `find_get_task_by_vpid` reference keeps `task_struct` (and hence its
  `sigcnt` reference to `signal_struct`) alive until its final put;
  `sighand` is `SLAB_TYPESAFE_BY_RCU` and nulled under the tasklist lock
  before release. `exit_state` is checked at line 482 before linking.
- **Compat `PTRACE_PEEKSIGINFO` stride** (line 802): `data +=
  sizeof(siginfo_t)` looks wrong for compat until `compat_siginfo` is
  checked — it is padded to 128 bytes, same as native (`compat.h:160-171`
  `_pad[128/sizeof(int)-3]`). No bug.
- **`get_nth_filter` NULL-orig** (lines 2189-2195): `__get_seccomp_filter`
  would deref NULL if mode is `FILTER` but `filter == NULL`, which only
  `seccomp_filter_release` produces (exiting task). An exiting tracee
  cannot simultaneously pass `ptrace_check_attach`'s freeze (fatal/exiting
  state fails lines 211-212), so the deref is unreachable from the
  `PTRACE_SECCOMP_GET_FILTER` path. Dropped.
- **`recv_wait_event` wait-entry leak** (lines 1530-1556): on the
  `prepare_to_wait_event` error return (line 1550, no `finish_wait`), the
  entry is not dangling — `prepare_to_wait_event` itself does
  `list_del_init` before returning `-ERESTARTSYS`. Verified in
  `kernel/sched/wait.c:284-317`. Dropped.

## 4. Recommendation

Fix S1 first (one-line state guard + selftest with a faulting RECV buffer
and two sender threads). For S2, get an explicit maintainer ruling on
saved-vs-current creds before writing code. S3 is optional hardening.
Re-run the §1 duplicate gate (lore/PatchWork/syzbot title search) before
submitting any of this — status is UNVERIFIED, not cleared.
