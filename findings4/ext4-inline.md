# ext4 inline-data DIO — WARNING in ext4_iomap_begin (3)

Status-check + verification, 2026-12-11. Bug extid `626aa13bf52efc3aa86e`.
Kernel tree read-only: `36727e33dc6a` (7.4.0-rc6, 2026-12-07). No code modified.

## 1. STATUS: OPEN-unpatched

Syzbot bug page (fetched 2026-12-11,
https://syzkaller.appspot.com/bug?extid=626aa13bf52efc3aa86e):

- Status: `upstream: reported C repro on 2024/10/31 12:34`; subsystem `ext4`;
  label `prio:high`. Not fixed/invalid.
- Crashes: **361**, first crash 775d ago, **last 13d ago** (page header);
  newest rows in the crash table are 2026-10-28 (upstream + linux-next).
  Most crashes: `ci2-upstream-fs`, "mounted in repro (corrupt fs)".
- Cause bisection: oldest tested release (inconclusive). Fix bisection: failed.
- Discussions (6, all listed on the page): five `[syzbot] Monthly ext4 report`
  threads (Jul–Nov 2026, 0 replies each) + the original report thread
  (2024-11-01, 0 replies). **No human patch thread, no PATCH discussion.**
- Last patch-testing requests are `retest repro` only (latest 2026-07-23,
  upstream `4539944e5151`) — i.e. retests of unpatched upstream, still crashing.

### AI patching job — exists, failed, no fetchable diff (duplication risk: none shown)

The page lists 2 AI jobs:

| ID | Workflow | Created | Result | Correct |
|---|---|---|---|---|
| `661fa805` | assessment-security | 2026-05-25 | DenialOfService ✅, FilesystemTrigger ✅, Unprivileged ✅, Exploitable ❌ | ❓ |
| `3e1b45d4` | patching | 2026-05-21 20:54 | *(blank)* | 💥 |

Fetched the patching job page
(https://syzkaller.appspot.com/ai_job?id=3e1b45d4-5df8-4056-8e9b-671cfdef9bc4):
ran 21:36–21:43, trajectory is a single `base-commit-picker` action (6m),
**no Outputs/diff, no patch text**; Error field is "log-in to see details".
Assessment: stale (>6 months), failed (💥, empty result), unmerged, and absent
from the lore discussions enumerated above. Our fix would not duplicate any
visible AI diff; if a login-gated diff exists it belongs to a failed job.

### Lore

Direct fetches of lore.kernel.org and git.kernel.org on 2026-12-11 both hit the
Anubis bot-wall ("Making sure you're not a bot! … Anubis could not load its
JavaScript"), so no independent lore search result is claimed. Mitigations:
(i) the syzbot Discussions list above enumerates the lore threads for this bug
and contains no patch thread; (ii) the local 7.4.0-rc6 snapshot (2026-12-07)
still carries the `WARN_ON_ONCE` at `fs/ext4/inode.c:4027` (§2), proving no
fix had merged as of the snapshot. Sibling watch-item: the linux-6.6 variant
`WARNING in ext4_iomap_begin` (extid `374b2823c721a4f21fec`) is also still open
(reported 2025-08-27); the fixed `(2)` variant (extid `307da6ca5cb0d01d581a`,
fixed 2023-12-21) is a different signature, not this bug.

**Verdict: OPEN-unpatched — do not DROP.**

## 2. Current code re-verification

### The WARN site (unchanged)

`fs/ext4/inode.c:4016-4028` (`ext4_iomap_begin`):

```c
if ((offset >> blkbits) > EXT4_MAX_LOGICAL_BLOCK)
    return -EINVAL;

if (WARN_ON_ONCE(ext4_has_inline_data(inode)))
    return -ERANGE;
```

Sample crash (bug page): `WARNING: fs/ext4/inode.c:3785 at ext4_iomap_begin`
(line drift only) via `iomap_iter ← __iomap_dio_rw (fs/iomap/direct-io.c:808)
← iomap_dio_rw ← ext4_dio_write_iter (fs/ext4/file.c:592) ←
ext4_file_write_iter ← iter_file_splice_write ← do_sendfile`. Same idiom at
the two buffered-iomap siblings: `ext4_iomap_buffered_read_begin`
(`inode.c:4186-4188`, comment "Inline data support is not yet available.") and
`ext4_iomap_buffered_do_write_begin` (`inode.c:4212-4214`).

### The DIO gate already exists — steady-state inline inodes never reach the WARN

`ext4_dio_write_iter` (`fs/ext4/file.c:603`) checks before calling
`iomap_dio_rw` (`file.c:676`, which enters `__iomap_dio_rw`
`fs/iomap/direct-io.c:697` → `iomap_iter` → `ext4_iomap_begin`):

```c
/* Fallback to buffered I/O if the inode does not support direct I/O. */
if (!ext4_should_use_dio(iocb, from)) {   /* file.c:638 */
    ... unlock ...
    return ext4_buffered_write_iter(iocb, from);
}
```

`ext4_should_use_dio` (`file.c:55-67`) consults `ext4_dio_alignment`
(`inode.c:7305-7316`), which returns 0 for inline inodes:

```c
if (ext4_has_inline_data(inode))   /* inode.c:7311 */
    return 0;
```

So a plain "create small inline file, `pwrite(O_DIRECT)`" on the current tree
takes the buffered fallback and should **not** warn (code-reading conclusion;
no run was permitted). This corrects the naive form of the prior mechanism.

### Bypass hypothesis (consistent with code + traces, not proven)

`ext4_should_use_dio` is evaluated **once**, at `file.c:638`, before
`ext4_dio_write_checks` (`file.c:655`). That helper's restart loop
(`file.c:532`, upgrade at `560-563`: drop shared `i_rwsem`, take exclusive,
`goto restart`) re-runs write checks but **never re-runs
`ext4_should_use_dio`/`ext4_dio_alignment`**. The code itself flags this
window (`file.c:646-653`): "we have to clear the state flag before the write
checks because a lock cycle could introduce races with other writers" —
mitigated only by clearing `EXT4_STATE_MAY_INLINE_DATA`, which blocks *new*
inline creation (`ext4_prepare_inline_data`, `inline.c:423-424`) but does not
re-validate `ext4_has_inline_data()` at iomap time. Combined with the syzbot
repro's corrupt mounted image (inode state not necessarily obeying the
steady-state invariant), an inode can reach `ext4_iomap_begin` inline.
Which of these the syzbot repro exercises is **not** pinned by static reading.

### Precedents for correct behavior

- **Buffered fallback is the designed path** for feature-unsupported DIO:
  `file.c:39-53` ("in cases where DIO is unsupported due to ext4 features,
  ext4 traditionally falls back to buffered I/O"), implemented at `file.c:638`.
- Buffered writes handle inline natively: `ext4_da_write_begin`
  (`inode.c:3363-3372`) routes `EXT4_STATE_MAY_INLINE_DATA` inodes through
  `ext4_generic_write_inline_data()` (`EXT4_WRITE_DATA_INLINE` on success);
  `ext4_buffered_write_iter` (`file.c:350-388`) takes the exclusive lock and
  uses `generic_perform_write` for non-buffered-iomap (i.e. inline) inodes
  (`file.c:379-382`), rejecting `IOCB_ATOMIC` with `-EOPNOTSUPP` (`file.c:364`)
  — atomic+inline is already excluded by the alignment gate
  (`ext4.h:4391-4403`), so fallback changes nothing there.
- The iomap *report* path handles inline explicitly and warn-free:
  `ext4_iomap_begin_report` calls `ext4_inline_data_iomap()`
  (`inode.c:4110-4117`). Inline is a handled case elsewhere in the iomap layer.
- User-reachable inline checks elsewhere return errors **without** WARN, e.g.
  `ext4_bmap` (`inode.c:3606-3607`, plain goto) and the offset guard directly
  above the WARN (`inode.c:4024-4025`, plain `-EINVAL`).

### Minimal mergeable fix shape (decision)

1. **Primary:** in `ext4_dio_write_iter`, after `ext4_dio_write_checks`
   returns (lock settled, `file.c:655-661`), re-check
   `ext4_has_inline_data(inode)`; if inline, drop the held lock exactly as in
   the `file.c:639-643` block and `return ext4_buffered_write_iter(iocb, from);`
   (that helper takes `inode_lock` itself, `file.c:367`). This mirrors the
   existing fallback and the `da_write_begin` inline handling.
2. **Defence in depth:** downgrade `WARN_ON_ONCE` → plain check at
   `inode.c:4027` (and siblings `4187`/`4213` if touched), keeping the
   `-ERANGE` return. The condition is reachable from unprivileged userspace
   (syzbot assessment: FilesystemTrigger ✅, Unprivileged ✅), so WARN is a
   splat class, not an invariant assertion. Do **not** delete the check:
   returning a real block mapping for inode-stored data would corrupt data.

Expected patched behavior: O_DIRECT write to an inline inode **succeeds via
buffered fallback** (bytes written, data inline or converted by
`da_write_begin`), no WARNING; any residual path reaching `ext4_iomap_begin`
inline returns clean `-ERANGE` with no splat.

## 3. CI design

Configs (asserted `=y` after `olddefconfig`, per `ci/README.md` harness style):
`EXT4_FS`, `BLK_DEV_LOOP`; generic splice/sendfile defaults from defconfig.

⚠ **Discriminator warning:** the naive tier-B trigger below does **not**
discriminate on the current kernel (§2 gate) — a baseline leg showing no
WARNING there is expected, not a pass. The checker must not accept it as the
baseline signal.

- **Tier A — discriminator (vendored repro):** vendor the syzbot ReproC
  verbatim as `ci/repro/ext4-inline-repro.c` (precedent: `ci/repro/jffs2-repro.c`),
  compiled `gcc -static`. It self-drives the sendfile/splice DIO path in the
  guest trace. Guest: loop-mount the image rw, run repro, record rc, `sync`.
  - Baseline (`expect-ext4-warn`): serial log contains co-located
    `WARNING: fs/ext4/inode.c:<n> at ext4_iomap_begin` and
    `ext4_has_inline_data(inode)` (30-line window, BAR-style checker), plus
    guest `done` marker (WARN is non-fatal). No WARNING ⇒ INCONCLUSIVE (re-run),
    never PASS.
  - Patched (`expect-ext4-clean`): `done` marker, repro write rc > 0
    (buffered fallback succeeded) or a clean `-ERANGE` with no splat, and
    **zero** `ext4_iomap_begin` WARNINGs.
- **Tier B — regression guard (both legs, non-discriminating):** host builds
  the image (`truncate -s 64M ext4.img && mkfs.ext4 -q -O inline_data ext4.img`),
  guest loop-mounts rw, creates a small file via buffered write (stays
  inline), then `pwrite(O_DIRECT)` 4096-aligned. Assert: write returns full
  count, re-read verifies data, no WARNING. Passes pre- and post-fix; its job
  is to catch a fix that breaks the steady-state fallback (e.g. hard `-EINVAL`).

Manual shape (Linux host, mirroring the gfs2/jffs2 legs in `ci/README.md`):
`KPROOF_DRIVER=ext4`, baseline `APPLY_PATCH=false PATCH_FILES=""` →
`expect-ext4-warn`; patched `APPLY_PATCH=true PATCH_FILES="ext4-inline-fix.patch"`
→ `expect-ext4-clean`; `EXTRA_REQUIRED_APPLETS` needs at least
`mount umount losetup mknod mkdir sync cat grep` for the guest driver.
