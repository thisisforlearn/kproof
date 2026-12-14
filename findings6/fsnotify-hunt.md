# fsnotify / inotify / fanotify hunt — findings6/fsnotify-hunt.md

- Date: 2026-12-14. Scope (exclusive): `linux/fs/notify/` only, i.e.
  `mark.c`, `group.c`, `notification.c`, `fsnotify.c`, `fdinfo.c`,
  `dnotify/dnotify.c`, `inotify/inotify_user.c`,
  `inotify/inotify_fsnotify.c`, `fanotify/fanotify_user.c`,
  `fanotify/fanotify.c` (+ headers). The prompt's `fs/inotify_user.c` /
  `fs/fanotify/` paths are the same files at their modern locations under
  `fs/notify/`. Kernel tree: VERSION=7 PATCHLEVEL=4 SUBLEVEL=0
  EXTRAVERSION=-rc6 (`linux/Makefile:1-5`, re-read). Kernel was READ-ONLY;
  no build/run/commit performed, no files outside this report written.
  Every line number below was re-read and confirmed in the final pass.
- Duplicate-search HARD GATE: **UNVERIFIED for every finalist** — web
  search returned HTTP 402 and lore/Patchwork/syzbot returned an Anubis
  bot-wall / 404 (exact attempts per finding). Do not submit any of these
  without a fresh lore/Patchwork/syzbot check by a human with working web
  access. No finding below is claimed to be novel.
- Scores are confidence/mergeability as a small fix patch, /5, including
  proof feasibility. None rates >2.5: this tree's fsnotify core
  (SRCU + refcounted marks, recently reworked for sb/mntns marks,
  evictable marks and pre-content) held up under audit; no
  unprivileged-UAF or permission-bypass was found.

---

## F1. Failed `FAN_FS_ERROR` fanotify add leaves a phantom mask-0 mark attached — partial success on ENOMEM — 2.5/5

- Site: `linux/fs/notify/fanotify/fanotify_user.c:1510-1546` (re-read
  confirm). `fanotify_add_mark()` creates the mark first and only then
  initializes the per-group error-event pool:
  ```c
  fsnotify_group_lock(group);                                  /* :1510 */
  fsn_mark = fsnotify_find_mark(obj, obj_type, group);
  if (!fsn_mark) {
      fsn_mark = fanotify_add_new_mark(group, obj, obj_type,
                                   fan_flags, fsid);          /* :1513-1514 */
      ...
  }
  ret = fanotify_may_update_existing_mark(fsn_mark, mask, fan_flags);
  if (ret) goto out;                                            /* :1524-1526 */
  if (!(fan_flags & FANOTIFY_MARK_IGNORE_BITS) &&
      (mask & FAN_FS_ERROR)) {
      ret = fanotify_group_init_error_pool(group);              /* :1534 */
      if (ret) goto out;                                        /* :1535-1536 */
  }
  recalc = fanotify_mark_add_to_mask(fsn_mark, mask, fan_flags);/* :1539 */
  ```
  `fanotify_add_new_mark()` (`:1400-1453`) has already incremented the
  per-user mark ucount (`:1417-1419`), allocated/initialized the mark,
  and called `fsnotify_add_mark_locked()` (`:1441`), which puts the mark
  on the group list and the object connector and recalcs the object mask
  with mask still 0 (`linux/fs/notify/mark.c:1002-1010`). On pool-init
  failure the `out:` path (`fanotify_user.c:1543-1546`) only drops the
  caller's one reference; the g_list reference remains, so the mask-0
  mark stays attached, counts against `UCOUNT_FANOTIFY_MARKS`, and keeps
  the sb connector "watched" (`fsnotify_update_sb_watchers`,
  `mark.c:201-203`) until group teardown or a successful retry finds it
  via `fsnotify_find_mark()` and adds the mask. The syscall returns
  `-ENOMEM` yet leaves a live, attached, empty mark — contrast the
  inotify path, which fully unwinds on failure
  (`inotify/inotify_user.c:607-613`: remove from idr + dec watches).
- Trigger: privileged fanotify group with a fid mode
  (`fanotify_init(FAN_REPORT_FID|FAN_CLASS_NOTIF)`; root in guest),
  `fanotify_mark(fd, FAN_MARK_FILESYSTEM|FAN_MARK_ADD, FAN_FS_ERROR, AT_FDCWD, <path>)`
  (FS_ERROR on a FILESYSTEM mark is the only legal form,
  `fanotify_user.c:1983-1985`) while allocation of the 32-element pool
  in `fanotify_group_init_error_pool()` (`:1455-1463` ->
  `mempool_init_kmalloc_pool`) fails (memory pressure or fault
  injection).
- Impact: leaked mark accounting and a pinned watched object contrary to
  the failed syscall; the phantom is visible as an `sdev:... mask:0`
  line in `/proc/self/fdinfo/<fanotify-fd>` (`fanotify_fdinfo()`,
  `linux/fs/notify/fdinfo.c:125-129`). Self-heals on retry (the retry
  finds the phantom and completes it), and dies with the group, so this
  is a correctness/robustness bug, not a security one.
- Likely fix: initialize the error pool before creating a new mark
  (move the `:1532-1537` block above the `find/new` split, still under
  `group->mark_mutex`), or destroy the just-created mark on pool-init
  failure instead of the bare `put_mark`. Small, self-contained.
- Proof feasibility: **QEMU-feasible with fault injection**: boot a
  small guest with `CONFIG_FAILSLAB`, calibrate `fail_nth` around the
  `fanotify_mark(FAN_FS_ERROR)` syscall on the marking thread, assert
  the syscall returns `-ENOMEM` and `fdinfo` shows the phantom
  `mask:0` sdev line. Calibration of the injection point (pool array +
  32 element kmallocs) is fiddly but doable; no injection needed to see
  the flaw by inspection.
- Duplicate search: **UNVERIFIED**. Attempts:
  `websearch("syzbot fanotify error pool mempool_alloc GFP_NOFS blocked")`
  -> HTTP 402; `webfetch(https://lore.kernel.org/all/?q=%22fanotify%22+%22FAN_FS_ERROR%22+error+pool+mempool)`
  -> Anubis bot-wall.

## F2. `watched_objects[prio]` keeps counting a detached high-priority mark until its last reference drops — 2/5

- Site: `linux/fs/notify/mark.c:172-208` (re-read confirm),
  `fsnotify_update_sb_watchers()`:
  ```c
  if (conn->obj)
      first_mark = hlist_entry_safe(conn->list.first,
                    struct fsnotify_mark, obj_list);   /* :180-182 */
  if (first_mark)
      highest_prio = first_mark->group->priority;      /* :183-184 */
  ```
  The head mark is used regardless of `FSNOTIFY_MARK_FLAG_ATTACHED`,
  unlike `__fsnotify_recalc_mask()` in the same file which explicitly
  skips detached marks (`mark.c:256-263`). `fsnotify_detach_mark()`
  (`mark.c:611-630`) itself does no recalc and no watcher update, so
  after a detach the sb priority counters (`watched_objects[1]`,
  `[2]`, `include/linux/fsnotify_backend.h:593-597`) stay pinned at
  the detached mark's priority until that mark's final
  `fsnotify_put_mark()` removes it from `obj_list` and recomputes
  (`mark.c:471-486`). A mark detached while pinned by an in-flight
  permission event (`fsnotify_get_mark_safe()`, `mark.c:520-534`;
  pin lasts until userspace answers, potentially indefinitely) can
  therefore keep `fsnotify_sb_has_priority_watchers(sb,
  FSNOTIFY_PRIO_CONTENT/FANOTIFY_PRIO_PRE_CONTENT)` true long after
  the watch is gone.
- Trigger: fanotify CONTENT/PRE_CONTENT mark A on an inode (priority
  1/2, head of the connector list) plus a lower-priority mark B on the
  same inode; a concurrent open/read blocks in A's permission event
  (A pinned); another thread removes A
  (`fanotify_mark(FAN_MARK_REMOVE)` or group close —
  `fsnotify_destroy_group` clears marks before waiting user_waits,
  `group.c:61-68`). A is detached but counted until the permission
  response arrives and the final put runs.
- Impact: accounting only (no fail-open found). Consumers of the stale
  counters keep taking slow paths: `fsnotify_open_perm_and_set_mode()`
  does not take its no-watchers fast path (`fsnotify.c:635-639`), and
  `fsnotify_truncate_perm()` keeps sending pre-content events that
  `fanotify_handle_event()` then drops in `fsnotify_prepare_user_wait`
  (`fanotify.c:975-982`). Events for other attached groups on the same
  connector are not lost: iteration correctly advances past the
  detached mark (see Investigated). The `[0]` total is deliberately
  lifetime-based (sb_delete waits for outstanding connector object
  references, `fsnotify.c:49-51`) and is not part of this finding.
- Likely fix: split the two notions in
  `fsnotify_update_sb_watchers()`: keep `is_watched`/total `[0]` based
  on any mark remaining in `obj_list`, but compute `highest_prio`
  from the first *attached* mark only (mirroring
  `__fsnotify_recalc_mask`). A few lines.
- Proof feasibility: **weak observability in QEMU** — the counters are
  not exposed in sysfs/procfs; demonstrating needs either a debug
  printk/tracepoint in a prover's build, or timing of the
  `fsnotify_open_perm_and_set_mode` fast path. The race choreography
  itself (blocked perm event + concurrent remove) is reproducible in
  a guest with two threads.
- Duplicate search: **UNVERIFIED**. Attempts:
  `websearch("lore patchwork fsnotify watched_objects detached mark priority accounting")`
  -> HTTP 402; `webfetch(https://lore.kernel.org/all/?q=fsnotify+%22watched_objects%22+detached+mark)`
  -> Anubis bot-wall.

## F3. Fanotify FS_ERROR allocation ignores the computed gfp and can sleep in the mempool instead of dropping to overflow — 2/5

- Site: `linux/fs/notify/fanotify/fanotify.c:724` (re-read confirm)
  ```c
  fee = mempool_alloc(&group->fanotify_data.error_events_pool, GFP_NOFS);
  ```
  This hard-coded `GFP_NOFS` ignores the `gfp` computed in
  `fanotify_alloc_event()` (`:838-841`, `__GFP_NOFAIL` for unlimited
  queues, `__GFP_RETRY_MAYFAIL` otherwise) because
  `fanotify_alloc_error_event()` (`:857-859`) does not receive it.
  Allocation also happens before the merge lookup in
  `fsnotify_insert_event` (`fanotify.c:1001-1007`,
  `fanotify_merge` at `:180-213`), so every filesystem error report
  allocates even when it will merge into a queued error event.
  `mempool_alloc` first tries a fresh kmalloc; only when that fails
  under memory pressure *and* the 32-element reserve
  (`fanotify_user.c:1455-1463`) is exhausted does it sleep in
  `mempool_alloc_from_pool` (`mm/mempool.c:583-591`, context) waiting
  for a queued error event to be read and freed — instead of returning
  NULL and taking the existing overflow path
  (`fanotify.c:990-997`). The caller is `fserror_worker`
  (`fs/fserror.c:48-71`, context): process context on the shared
  system workqueue holding one `fserror_events_pool` element, so a
  stopped fanotify reader plus OOM pressure stalls error-report
  workers rather than dropping reports.
- Trigger: privileged fid-mode fanotify group with a
  `FAN_FS_ERROR` FILESYSTEM mark whose fd is not being read; induce
  filesystem errors (e.g. a failing xfs/btrfs volume under fault
  injection) from many distinct worker pids (merge key includes pid,
  `fanotify.c:132-134`) until >32 error events are queued, then apply
  memory pressure so the kmalloc in `mempool_alloc` fails.
- Impact: bounded workqueue stall / delayed error reporting under OOM;
  error events are lossy by design (overflow exists), so sleeping for
  a guaranteed allocation buys nothing. This is the weakest finalist:
  mempool semantics normally *intend* guaranteed-progress sleeping, and
  the pre-2025 direct-callers of FS_ERROR made the pool necessary;
  since FS_ERROR now only arrives via the deferred
  `fserror_worker`, a non-sleeping allocation is defensible.
- Likely fix: in `fanotify_alloc_error_event()`, use
  `mempool_alloc_preallocated()` (non-blocking, mm/mempool.c context)
  or pass `gfp | __GFP_NOWAIT` and fall through to the overflow path
  on NULL; alternatively drop the mempool and kmalloc like every
  other fanotify event type.
- Proof feasibility: **hard in QEMU**: needs a real FS_ERROR source
  that can be triggered on demand (dm-error / xfs error injection),
  >32 distinct-pid queued error events with an unread fanotify fd,
  plus cgroup/global OOM pressure targeted at the worker's kmalloc.
  Observable as a stuck `fserror_worker` in `/proc/*/stack` or wchan.
  Honest rating reflects this.
- Duplicate search: **UNVERIFIED**. Attempts:
  `websearch("syzbot fanotify error pool mempool_alloc GFP_NOFS blocked")`
  -> HTTP 402; `webfetch(https://lore.kernel.org/all/?q=%22fanotify%22+%22FAN_FS_ERROR%22+error+pool+mempool)`
  -> Anubis bot-wall; `webfetch(https://syzbot-dashboard.appspot.com/s/bug?query=fanotify+error+pool+mempool)`
  -> HTTP 404.

---

## Investigated and NOT claimed

- **SRCU iteration past a finally-removed mark (perm fail-open
  hypothesis).** `fsnotify_prepare_user_wait()` skips detached marks
  via `fsnotify_next_mark(mark)` after `fsnotify_get_mark_safe()` may
  have put the last reference (`mark.c:556-589`, `:520-534`).
  `fsnotify_put_mark()` removes the mark with
  `hlist_del_init_rcu()` (`mark.c:474`), which looks like it would
  truncate iteration (and, for a permission event, fail open for a
  later group). Verified NOT a bug: `hlist_del_init_rcu()` only
  zeroes `pprev`; `__hlist_del()` preserves `n->next`
  (`include/linux/list.h:1040-1048`, `include/linux/rculist.h:235-241`),
  so `fsnotify_next_mark()` (`fsnotify.c:394-403`) still reaches the
  successor, whose memory is SRCU-pinned.
- **Fanotify merge-hash dangling entries on flush.** `fsnotify_flush_notify()`
  (`notification.c:181-193`) and the `fanotify_release()` drain
  (`fanotify_user.c:1123-1134`) free queued hashed events without
  unhashing them from `merge_hash`. Not exploitable: both run only
  after `group->shutdown` is set (`group.c:37-42`,
  `fanotify_user.c:1099`), `fsnotify_insert_event()` checks shutdown
  before calling merge under the same lock (`notification.c:93-117`),
  and group destruction synchronizes SRCU before flushing
  (`group.c:76-91`). Fragile but unreachable; not claimed.
- **`fdinfo` dereferences mount/sb/mntns objects without taking a
  reference** (`fdinfo.c:120-135`). Not claimed: `show_fdinfo()` holds
  `group->mark_mutex` (`fdinfo.c:33-39`), and every path that frees
  these objects (`cleanup_mnt`, `free_mnt_ns`, `fsnotify_sb_delete`)
  must first detach this group's marks, which blocks on the same
  mutex in `fsnotify_destroy_mark()` (`mark.c:662-670`). Inode cases
  additionally `igrab()` (`fdinfo.c:85`, `:111`).
- **UNPRIV fanotify groups setting mount marks from a child user
  namespace.** `FANOTIFY_UNPRIV` is set when the creator lacks
  CAP_SYS_ADMIN in init userns (`fanotify_user.c:1611-1618`), and the
  comment says it "prevents setting mount/filesystem marks". A
  userns-root creator *can* set mount/sb marks, but only on mounts
  whose `s_user_ns` it is capable in (`fanotify_user.c:1968-1970`,
  `:2080-2082`), still gets fid-only events with pids hidden and no
  event fds (`fanotify_user.c:861-871`), and cannot touch init-userns
  mounts. That is privilege over its own mounts, not a bypass.
- **Uninitialized permission-event fields.** `fanotify_alloc_perm_event()`
  does not initialize `fd`/`recv_pid` (`fanotify.c:592-609`, kmem_cache
  allocation). No unguarded read found: `fd` is written on every
  `copy_event_to_user()` success path before return
  (`fanotify_user.c:946-949`) and before the event joins `access_list`;
  the error path in `fanotify_read()` short-circuits on `ret <= 0`
  before reading `fd` (`fanotify_user.c:1032`); watchdog and response
  matching only see `access_list` events (`fanotify_user.c:123-171`,
  `:497-511`). `FAN_AUDIT` without `FAN_INFO` reads only the
  initialized `hdr.type == FAN_RESPONSE_INFO_NONE` slot
  (`kernel/auditsc.c:2831-2836`, context).
- **Mark refcount / ucount balance.** Inotify watches
  (inc at `inotify_user.c:600`, dec at `:533` via `freeing_mark`, plus
  explicit dec on add failure at `:611`) and fanotify marks (inc at
  `fanotify_user.c:1417-1419`, dec in `fanotify_freeing_mark` at
  `fanotify.c:1106-1111`, explicit dec on create failure at
  `fanotify_user.c:1449-1452`) balance on all paths traced, including
  the `fsnotify_add_mark_locked()` error path that clears ALIVE
  without calling `freeing_mark` (`mark.c:1013-1021`) — that is
  exactly what F1's explicit decs rely on. No double-dec or leak
  found besides F1's phantom.
- **Queue-length accounting.** `q_len` inc/dec pairing across
  insert/merge/overflow/remove-first/access_list is consistent
  (`notification.c:81-142`, `fanotify_user.c:319-354`,
  `fanotify.c:222-289`); overflow events are counted once and ignored
  by `fsnotify_destroy_event` only after dequeue decremented
  (`notification.c:50-68`). `read(...,0)` returning `-EINVAL` when an
  event is queued (buffer-too-small semantics, both readers) and
  `-EFAULT` masking partial copies are long-standing documented-ish
  behaviours; not claimed.
- **Mount/SB/mntns eviction vs connector access.**
  `fsnotify_get_living_inode()` (`mark.c:735-765`) is correctly
  serialized by `sbinfo->list_lock` against untrack and checks
  `I_FREEING|I_WILL_FREE` under `i_lock` before `__iget`;
  `fsnotify_sb_delete()` waits `watched_objects[0]` to zero before
  `sbinfo` can be freed (`fsnotify.c:39-63`). Mark-add syscalls hold
  path/mount/nsfs references throughout, so the empty-connector
  destroy race in `fsnotify_destroy_marks()` (`mark.c:1113-1156`) is
  not reachable from userspace. No UAF found.

## Method / scope reminder

Manual audit of `mark.c`, `group.c`, `notification.c`, `fsnotify.c`,
`fdinfo.c`, `dnotify.c`, `inotify_user.c`, `inotify_fsnotify.c`,
`fanotify_user.c`, `fanotify.c` and the in-scope headers, with
confirming reads in `include/linux/fsnotify.h`,
`include/linux/fsnotify_backend.h`, `include/linux/fanotify.h`,
`fs/fserror.c`, `mm/mempool.c` and `fs/namespace.c` eviction paths
(context only). All duplicate checks are UNVERIFIED (see header) —
re-run lore/Patchwork/syzbot searches before acting on any item.
