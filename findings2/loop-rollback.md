# Loop: failed `LOOP_CONFIGURE` leaves tainted unbound device — re-verification (2026-12-10)

Tree: `36727e33dc6a7655d52370afb22696a0b418d70c` (2026-12-07), read-only re-audit.
Prior claim: `findings/fresh-block.md` Candidate 3. **Verdict: confirmed, with two
corrections** — (a) the dangling pointer is latent (every current reader is
bound-gated, re-verified below), (b) the stuck `uevent_suppress` does *not* eat the
next successful configure's uevent (success clears it first, `loop.c:1012`), but it
*does* deterministically eat synthetic/remove uevents in the window between the
failure and the next success — that is a crisp, instrumentation-free observable and
is the strongest reason to merge the rollback fix.

## 1. Re-verification in current code

### 1.1 Assignment order and the missing rollback (`drivers/block/loop.c:902-1034`)

`loop_configure()` order, current lines:

| Step | Lines | Side effect |
|---|---|---|
| validate flags / `loop_set_status_from_info()` | 949, 954 | `lo_offset`, `lo_sizelimit`, `lo_file_name` written (838-842) |
| `lo->lo_flags = config->info.lo_flags` (+ RO fixup) | 957, 959-961 | flags tainted |
| `dev_set_uevent_suppress(..., 1)` | 974 | suppress on |
| `disk_force_media_change()`, `set_disk_ro()` | 976-977 | disk state |
| `lo->lo_device = bdev` | 979 | pointer |
| `loop_assign_backing_file(lo, file)` | 980 → 518-527 | `lo_backing_file = file`; `old_gfp_mask = mapping_gfp_mask(...)`; mapping mask stripped of `__GFP_IO\|__GFP_FS` (522-523); `DIRECT_IO` flag if `O_DIRECT` (524-525); dio alignment cached (526) |
| `queue_limits_commit_update()` | 982-987 | **only remaining failure point** |
| success: fsync, dio, sysfs init, size, `Lo_bound`, unsuppress + `KOBJ_CHANGE` | 994-1013 | |

Error exits after assignment go `out_unlock` (1024-1025, `loop_global_unlock`) →
`out_bdev` (1026-1028) → `out_putf` (1029-1033: `fput(file)`, `module_put`). Nothing
on that path clears `lo_backing_file`, `lo_device`, `lo_flags`, restores the mapping
mask, or clears `uevent_suppress`. Confirmed.

The failure is expected API behaviour, not an exotic path: `block_size=1000` →
`blk_validate_limits()` rejects non-power-of-two logical block size
(`block/blk-settings.c:359-362`), called from `queue_limits_commit_update()`
(`blk-settings.c:553-562`). Same pattern is handled in `loop_set_block_size()` on a
bound device (`loop.c:1397-1403`), where there is no backing-file assignment to undo.

Regression context (new): commit `9423c653fe61` ("loop: Don't bother validating
blocksize", John Garry, 2024-07-08, in 6.11) *removed* the early
`blk_validate_block_size(config->block_size)` check in `loop_configure()` and changed
the post-assign `WARN_ON_ONCE(error)` to plain `goto out_unlock`, on the grounds that
queue-limits validation now covers it. Before that commit, a bad `block_size` was
rejected *before* any assignment side effects; after it, the common invalid-input
case deterministically reaches the commit after `loop_assign_backing_file()`. This
gives the fix a clean `Fixes:` anchor: `9423c653fe61`.

### 1.2 Only restore point is unreachable for a never-bound device

`__loop_clr_fd()` snapshots `lo->old_gfp_mask` (1040), nulls `lo_backing_file`/`lo_device`
(1044-1048), and restores via `mapping_set_gfp_mask(filp->f_mapping, gfp)` (1069),
`fput(filp)` (1106). Callers: `loop_clr_fd()` requires `Lo_bound` (1124-1127, else
`-ENXIO`); `lo_release()` requires `Lo_bound && AUTOCLEAR` → `Lo_rundown` (1666-1673).
A device tainted by a failed configure is `Lo_unbound` (state is only written at
1005, after the commit), so neither caller ever runs `__loop_clr_fd()` for it.
Confirmed unreachable.

### 1.3 Second-configure corruption chain (confirmed)

1. Failed configure #1 (same backing file, user fd still open): pointer stored,
   mapping mask stripped (`orig & ~(IO|FS)`), `old_gfp_mask = orig`, `fput` drops the
   `fget` ref (906/1030). `lo_backing_file` now dangles to the file's remaining ref
   (the user's fd); closing that fd frees the `struct file`.
2. Configure #2 on the same inode succeeds: `loop_assign_backing_file()` records
   `old_gfp_mask` from the **already-stripped** mapping (521) — the saved mask is now
   permanently missing `__GFP_IO|__GFP_FS` — and re-strips (idempotent).
3. `LOOP_CLR_FD` → `__loop_clr_fd()` "restores" the corrupted mask (1069). The
   inode's `address_space.gfp_mask` (per-inode, shared by every open of that file)
   stays stripped until the inode is evicted.

### 1.4 Every current `lo_backing_file` reader is gated — pointer is latent, not crashing

Full re-audit of the 20 uses (grep `lo_backing_file`, `loop.c`):

| Reader | Gate |
|---|---|
| workers `lo_fallocate` (254), `lo_req_flush` (278), `lo_rw_aio` (347), `loop_update_dio_alignment` (453 via assign) | reached only from `loop_queue_rq` which rejects non-`Lo_bound` with `BLK_STS_IOERR` (1782-1783), or from commit/success paths while the local `fget` ref is held |
| `loop_validate_file` follow (511) | returns `-EINVAL` if the other device is not `Lo_bound` (507-508) *before* dereferencing; `rmb()` pairs with `wmb()` at 1002 |
| sysfs `backing_file` show (561-568) | takes `lo_lock`, NULL-checks only — but the `loop` attribute group is created only at `loop_sysfs_init()` (997, success path after commit) and removed at clr (1066); absent on a tainted unbound device. (In the success window 997→1005 the pointer is still valid: ref held, no `fput`.) |
| `loop_get_status` deref (1220) | **exact gate rechecked: `lo_state != Lo_bound → -ENXIO` at 1207-1210**, under `lo_mutex`. Prior audit's `:1220` was the deref line, not the gate. Tainted device returns `-ENXIO`, never stale filename/inode. |
| `loop_set_status` (1186), `loop_set_capacity` (1329), `loop_set_dio` (1350), `loop_set_block_size` (1394-1395) | all `-ENXIO` unless `Lo_bound` (1153, 1326, 1341, 1386) |
| `loop_get_discard_config` (652) / `loop_update_limits` (870) | called from configure at 983 while `fget` ref held, and from bound-gated `loop_set_block_size` |
| `lo_can_use_dio` (184) via `loop_update_dio` (207) | configure success path + bound-gated callers only |
| `loop_remove` (2039-2050) | requires `Lo_unbound && openers==0` (2092); `del_gendisk` path never derefs backing file; `lo_free_disk` (1676) likewise just frees the struct |

Also note the fields tainted *before* assignment (`lo_flags` 957, offset/sizelimit/
name 838-842) are unobservable while unbound: `GET_STATUS` is gated, sysfs group
absent, and any later successful bind overwrites all of them before `Lo_bound` is
published (954-957 run before 1005 on every attempt, including the zeroed-info
`LOOP_SET_FD` shim at 1449-1454). The dangling pointer's danger is purely as a
landmine for a future reader — do not oversell it as a current UAF.

## 2. Observable harm hunt, ranked (no new instrumentation)

### O1 (crisp, deterministic): stuck `uevent_suppress` eats uevents until next success

`dev_set_uevent_suppress(dev,1)` at 974 is cleared only at 1012. After a failed
configure the flag stays 1 (`include/linux/device.h:1014-1017` writes
`kobj.uevent_suppress`; `lib/kobject_uevent.c:514-520` drops the event and returns 0).
Correction to the naive worry: a later *successful* configure is unaffected — it sets
suppress at 974 and clears at 1012 *before* emitting `KOBJ_CHANGE` (1013). The loss
window is [failed configure, next success], plus the device-removal event if removed
first. Two deterministic guest tests, root in QEMU:

- **Synthetic uevent:** `echo change > /sys/devices/virtual/block/loop0/uevent`
  (`uevent_store`, `drivers/base/core.c:2842-2857` → `kobject_synth_uevent`,
  `lib/kobject_uevent.c:191-232` → `kobject_uevent_env`). Clean unbound device:
  `ACTION=change` appears on the uevent netlink socket / `udevadm monitor -k`.
  After failed `LOOP_CONFIGURE`: write succeeds (returns count) but **no uevent
  arrives**. Clean A/B, repeatable, device survives.
- **Removal event:** close loop0, `LOOP_CTL_REMOVE` → `del_gendisk`
  (`block/genhd.c:757`) → `device_del` emits `KOBJ_REMOVE` (`core.c:3985`) — dropped
  when tainted. (In-kernel `devtmpfs_delete_node`, `core.c:3946`, runs regardless,
  so claim only the netlink/udev event loss, not a stale `/dev` node.)

Impact: minor (root-triggered, self-inflicted device), but it is a real
user-visible correctness bug of a *failed* ioctl — a failed call must be a no-op.

### O2 (real, indirect): inode GFP-mask corruption via the second-configure chain

As in §1.3. The stripped mask persists on the shared inode `address_space`;
`mapping_gfp_mask()` feeds page-cache folio allocation (`include/linux/pagemap.h:347-366`,
callers e.g. 785/840/930). Without `__GFP_IO|__GFP_FS`, reclaim cannot use I/O- or
fs-backed reclaim for those allocations, so under memory pressure allocations for
that file (by any process, not just loop) may fail with `-ENOMEM` instead of
reclaiming. No `/proc` or sysfs exposes `gfp_mask` (checked: nothing in
`drivers/block/loop.c` sysfs group 614-634 shows it; `/proc/<pid>/` has no per-mapping
mask). Rank: genuine persistent corruption, but manifestation needs reclaim pressure
+ reuse of the same inode — a reviewer will (correctly) call this low-severity.
The direct-I/O angle is weaker still: after the chain completes the mask applies to
buffered page-cache paths, not to the loop DIO path itself.

### O3 (trivial): `set_disk_ro` state at 977

A failed configure with `LO_FLAGS_READ_ONLY` leaves `GD_READ_ONLY` set on the unbound
disk (observable as `/sys/block/loopX/ro`). Harmless (next configure re-sets it at
977; `__loop_clr_fd` also never resets it), and a rollback call to `set_disk_ro()`
would emit a `DISK_RO` uevent (`block/genhd.c:1561-1590`) for a device that never
bound unless ordered under the still-active suppression. Recommendation: leave it
alone (see §3) — out of scope, mirrors existing clr behaviour.

### O4 (not observable): stale `LOOP_GET_STATUS` / sysfs backing filename

Refuted above: `GET_STATUS{,64}` returns `-ENXIO` (1207-1210); sysfs group absent.
No information leak, no stale-data read today.

**Net:** one crisp observable (O1), one real-but-indirect corruption (O2), latent
dangling pointer. That is enough to justify the fix on correctness alone; the
commit message should lead with O1+`9423c653` regression, not with a UAF claim.

## 3. Fix design: rollback-on-error (chosen) vs validate-before-assign

### Why not validate-before-assign alone

- `loop_update_limits()` (867-900) and `loop_get_discard_config()` (649+) dereference
  `lo->lo_backing_file`, and `loop_default_blocksize()`/DMA-limit logic needs the dio
  alignment cached by `loop_assign_backing_file()` (526). Building a scratch `lim`
  pre-assignment means plumbing `file`+flags+dio-align through both helpers — a
  larger refactor than the bug warrants.
- Pre-validating with `blk_validate_limits()` does not cover all commit failures:
  `queue_limits_commit_update()` also fails post-validation on
  `crypto_profile && integrity.tag_size` (`blk-settings.c:564-569`). A rollback label
  is needed regardless; validate-first would then be redundant belt-and-braces.
- `9423c653fe61` deliberately removed loop-local block-size validation (it also
  dropped a user-triggerable `WARN_ON_ONCE`); re-adding an early check invites
  pushback even if commit remains authoritative.

### Chosen: rollback on the commit-error path (sketch, not applied)

```diff
 	error = queue_limits_commit_update(lo->lo_queue, &lim);
 	if (error)
-		goto out_unlock;
+		goto out_rollback;
 ...
+out_rollback:
+	/* device was never bound; undo loop_assign_backing_file() */
+	mapping_set_gfp_mask(file->f_mapping, lo->old_gfp_mask);
+	spin_lock_irq(&lo->lo_lock);
+	lo->lo_backing_file = NULL;
+	spin_unlock_irq(&lo->lo_lock);
+	lo->lo_device = NULL;
+	lo->lo_offset = lo->lo_sizelimit = 0;
+	memset(lo->lo_file_name, 0, LO_NAME_SIZE);
+	lo->lo_flags = 0;
+	dev_set_uevent_suppress(disk_to_dev(lo->lo_disk), 0);
+	/* fall through: no fput/module_put here, out_putf does both once */
 out_unlock:
 	loop_global_unlock(lo, is_loop);
```

(Mirroring `__loop_clr_fd:1043-1051,1094` for the pointer/offset/name/flags reset.
Deliberately *not* resetting disk RO — see O3 — and not emitting any uevent.)

### Refcount / lifetime proof (no double-put, no UAF)

- **Who owns the file ref:** `file = fget(config->fd)` (906) takes exactly one ref.
  On success it is *transferred* to `lo_backing_file` (no extra get) and finally put
  by `__loop_clr_fd:1106`. On error, `out_putf:1030` `fput(file)` drops that one ref.
  The rollback above performs **no `fput`** of its own — it only NULLs the pointer —
  so the fallthrough to `out_putf` remains the single put. No double-put.
- **Module ref:** `__module_get` (925) pairs with `module_put` at `out_putf:1032`
  (error) or `__loop_clr_fd:1071` (success). Rollback touches neither. No double-put.
- **File/mapping alive during rollback:** rollback executes before
  `loop_global_unlock` (1025) and before `fput` (1030), i.e. while `lo_mutex`
  (+`loop_validate_mutex` for loop-on-loop) is held and the local `fget` ref is live.
  `file->f_mapping` cannot be freed underneath. `queue_limits_commit_update` has
  already released `limits_lock` on its error path (`blk-settings.c:575-576`), and
  `mapping_set_gfp_mask` is a plain store (`pagemap.h:363-366`) — but it is still
  done before the ref drop, which is the ordering that matters.
- **NULLing under `lo_lock`:** mirrors `__loop_clr_fd:1043-1046`; the sysfs reader
  takes the same lock (566). Concurrent `loop_validate_file` on another device sees
  `Lo_unbound` and bails at 507 before following the (still-valid, then NULL) pointer;
  no reader can observe a dangling pointer after unlock because the pointer is NULL
  before unlock — the exact window the current code leaves open forever is closed.
- **`lo_device = NULL`:** no ref is held on it (it is the ioctl's own `bdev`;
  claiming is undone by `bd_abort_claiming` at 1027-1028); `__loop_clr_fd:1048` does
  the same without a put.

Scope note: errors *before* assignment (949-971) also taint `lo_flags`/offset/name,
but those are overwritten by any successful bind and are unreachable while unbound
(§1.4); fixing only the post-assignment commit path keeps the patch minimal and
reviewable. A purist could zero them in `out_unlock`, but that widens the diff for
no observable gain.

## 4. Duplicate check

- **Merged history (GitHub commit search over `torvalds/linux`):** queries
  `loop_configure block_size`, `loop uevent_suppress`, `"lo_backing_file" rollback`,
  `loop old_gfp_mask` — the block-size hits are `473516b36193`-era fixes
  (`8e604cac4992` type fix; `9423c653fe61` validation removal analysed above); the
  specific rollback/uevent/mask queries return **0**. No upstream fix for this
  rollback exists in HEAD history.
- **lore / patchwork:** both `lore.kernel.org` search and
  `patchwork.kernel.org` (web + API) are behind an Anubis bot wall from this
  environment (JS challenge, no content returned) — so a *pending, unmerged* patch
  cannot be ruled out from here; re-check on lore before posting. Nothing in merged
  history duplicates it.
- **Same-class precedents accepted without a crash:** `c4f4c0fc551c` ("loop: remove
  manually added partitions on detach", 2026-07 — latent state left by a previous
  operation breaking a *later* configure, accepted with a blktest), `8e604cac4992`
  ("loop: fix type of block size", LTP-driven). Jens Axboe's loop queue routinely
  takes obviously-correct state-cleanup fixes in this class; a rollback mirroring
  `__loop_clr_fd` is squarely in that pattern. (The `9423c653` history also means
  the author should expect the question "why not just re-add early validation?" —
  §3 pre-empts it: commit can fail for reasons validation doesn't cover.)

## 5. Mergeability score: **4 / 5**

Against the bar for latent-no-crash fixes ("obviously correct, minimal, explains
the invariant"):

- **For (strong):** deterministic trigger (`block_size=1000` → `-EINVAL`); crisp
  user-visible observable O1 (synthetic/remove uevent silently dropped after a
  *failed* ioctl — "failed ioctl is a no-op" is a kernel invariant reviewers accept
  without a crash); identifiable regressing commit (`9423c653fe61`) enabling a
  proper `Fixes:` tag and plausible `Cc: stable`; fix is ~10 lines mirroring the
  existing teardown in `__loop_clr_fd`, with a clean refcount proof (§3).
- **Against (why not 5):** the headline dangling-pointer/UAF angle is latent-only
  and must not be oversold (a reviewer who audits §1.4 will discount a UAF-led
  pitch); GFP-mask harm (O2) is pressure-dependent; the patch as sketched is
  untested — it needs at minimum a guest reproducer showing O1 fixed (synthetic
  uevent delivered after failed configure), ideally a blktest/selftest alongside
  (cf. `loop/013` precedent in `c4f4c0fc551c`). With that test in the series this
  is a 5; without it, expect one review round asking for it.
- Severity framing for the cover letter: privileged/root-triggered self-harm on a
  loop device the caller owns; no unprivileged escalation claimed. Stable-worthy
  via the uevent correctness regression, but present it as a correctness fix, not
  a security fix.
