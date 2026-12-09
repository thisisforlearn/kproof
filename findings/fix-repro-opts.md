# fix-repro-opts — arm f2fs fault injection in the vendored syzbot repro (kproof, 2026-12-09)

READ-ONLY design. The diff below was applied **only** to the scratch copy
`artifacts/repro-opts-scratch/f2fs-repro.c` (git-ignored). Repo file
`ci/repro/f2fs-repro.c` is untouched (`git status --porcelain` for it is
empty). Kernel tree was only read. No build/QEMU run was performed.

Diagnosis relied on: `findings/fix-guest.md` — the vendored opts blob in
`ci/repro/f2fs-repro.c` is truncated at its first NUL (offset 42, after
`nobarrier`), so the kernel only ever sees
`lazytime,noinline_xattr,lazytime,nobarrier`; there is no
`fault_injection`/`fault_type` anywhere in the file, and CI run
48353648512 printed no `build fault injection` lines.

## 1. Syzbot evidence (fetched today, read-only)

CrashLog `tag=CrashLog&x=17ed847e580000`, CrashReport
`tag=CrashReport&x=123a63d5580000`, extid `5c81eb8c0a380fa578b5`,
master `a881f0a8` (2026-12-09). Kernel config referenced for this crash
family (`findings/fresh-f2fs.md`): `tag=KernelConfig&x=d4caaca205c5490b`
— verified today by fetch+grep: `CONFIG_F2FS_FS=y`,
`CONFIG_F2FS_CHECK_FS=y`, `CONFIG_F2FS_FAULT_INJECTION=y`,
`CONFIG_OVERLAY_FS=y`.

### 1a. Console: mount arming + trigger sequence (verbatim lines)

```
[  104.688666][ T5355] loop0: detected capacity change from 0 to 40427
[  104.810681][ T5355] F2FS-fs (loop0): build fault injection rate: 174
[  104.810702][ T5355] F2FS-fs (loop0): build fault injection type: 0x3bfe8c
[  104.830960][ T5355] F2FS-fs (loop0): invalid crc value
[  105.010587][ T5355] F2FS-fs (loop0): f2fs_recover_fsync_data: recovery fsync data, check_only: 0
[  105.042616][ T5355] F2FS-fs (loop0): Mounted with checkpoint version = 48b305e5
[  105.149859][ T5355] F2FS-fs (loop0): inject inconsistent footer in f2fs_sanity_check_node_footer of __get_node_cache+0x4ef/0x8f0
[  105.158615][ T5355] F2FS-fs (loop0): inconsistent node block, node_type:1, nid:29, node_footer[nid:29,ino:29,ofs:0,cpver:0,blkaddr:0]
[  105.210601][ T5355] overlayfs: cleanup of 'work/#1' failed (-2)
[  105.350475][   T86] ------------[ cut here ]------------
[  105.350489][   T86] kernel BUG at fs/f2fs/inode.c:988!
```

Program in the same CrashLog (syz form, decoded first opts segment):
`syz_mount_image$f2fs(..., flags=0x8, ANY=[...], chdir=0x8, size=0x5505, img)`,
then `mkdirat lower/upper/work/mnt/my_configfs/sys`, `lsetxattr
trusted.overlay.opaque ./file1`, `stat ./sys/file0`,
`lsetxattr security.capability ./file0`, `openat
./cgroup.cpu/test/memory.limit_in_bytes`, and finally
`mount(NULL,'./mnt','overlay',0,'lowerdir=lower,upperdir=upper,workdir=work,index=on,nfs_export=on,uuid=off')`.
So the proven sequence is: **f2fs mount with fault opts → footer
injection on nid 29 (`__get_node_cache`) → overlay mounted over the
f2fs lower → overlay cleanup failure → kswapd prune evict → BUG.**
Note the vendored C repro is a *minimized* variant: only
mount + `chmod` + bind remount-ro (`ci/repro/f2fs-repro.c:2209-2235`),
no overlay. Arming fault injection (this design) does not restore the
overlay ops; the guest teardown (drop_caches/umount, `fix-guest.md`)
approximates the prune-evict route.

BUG stack (CrashReport, abridged):

```
kernel BUG at fs/f2fs/inode.c:988!
RIP: 0010:f2fs_post_evict_inode fs/f2fs/inode.c:988 [inline]
RIP: 0010:f2fs_evict_inode+0x2025/0x2070 fs/f2fs/inode.c:1049
 evict fs/inode.c:829 -> dispose_list -> prune_icache_sb
 -> super_cache_scan -> shrink_slab -> shrink_node -> kswapd+0x1ff4/0x3a20
```

### 1b. Rate/type values and the prog-vs-console discrepancy

Console ground truth for the crashing mount: **rate 174, type
`0x3bfe8c` = 3931788** (computed and verified by script). The decoded
program blob in the same CrashLog instead carries
`fault_injection=00000000000000000256` and
`fault_type=00000000000016777214` (= 256 / 0x00FFFFFE, bits 1–23; the
222-char first segment fits the executor helper's 224-char `strncpy`
limit exactly). These do not match the console, so the stored prog and
the console instance were not perfectly paired (minimization/mutation
between fuzz execution and stored prog). **Design choice: use the
console pair 174 / 3931788** — it is the pair proven armed in the
crashing boot. Both pairs include the footer bit (below).

`0x3bfe8c` bits set (enum in `linux/fs/f2fs/f2fs.h:43-71`, index:
name): 2 PAGE_ALLOC, 3 PAGE_GET, 7 BLOCK, 9 EVICT_INODE, 10 TRUNCATE,
11 READ_IO, 12 CHECKPOINT, 13 DISCARD, 14 WRITE_IO, 15 SLAB_ALLOC,
16 DQUOT_INIT, 17 LOCK_OP, 19 BLKADDR_CONSISTENCE, 20 NO_SEGMENT,
**21 INCONSISTENT_FOOTER**.

## 2. Kernel trace (current tree, `D:\bugs-in-linux\linux`)

### (a) Mount-opt parsing into `sbi->fault_info`

- Token spec: `fs/f2fs/super.c:334-335`
  `fsparam_s32("fault_injection", …)` / `fsparam_u32("fault_type", …)`.
- Parse: `super.c:958-970` — `Opt_fault_injection` stores
  `F2FS_CTX_INFO(ctx).fault_info.inject_rate` + sets
  `F2FS_SPEC_fault_injection` (`super.c:390`); `Opt_fault_type`
  validates `result.uint_32 > BIT(FAULT_MAX)` → `-EINVAL`
  (`super.c:965-966`; 3931788 and 16777214 both pass) and stores
  `inject_type` + `F2FS_SPEC_fault_type` (`:391`). Without
  `CONFIG_F2FS_FAULT_INJECTION` both cases fall to
  `super.c:971-975` ("options not supported", ignored).
- Apply: `f2fs_apply_options()` `super.c:1774-1779` calls
  `f2fs_build_fault_attr(…, FAULT_RATE)` / `(…, FAULT_TYPE)`, which
  sets `F2FS_OPTION(sbi).fault_info.{inject_rate,inject_type}`
  (`super.c:77-100`; struct at `f2fs.h:81-92`) and prints
  `build fault injection rate: %lu` (`super.c:92`) /
  `build fault injection type: 0x%lx` (`super.c:99`). These print at
  mount, before `Mounted with checkpoint version` — exactly the
  console order in §1a.

### (b) `FAULT_INCONSISTENT_FOOTER` bit

Enum `f2fs.h:43-71`: footer is index **21** (`f2fs.h:65`), so the bit
is `1<<21 = 2097152 = 0x200000`. `IS_FAULT_SET(fi,type)` is
`fi->inject_type & BIT(type)` (`f2fs.h:92`). `0x3bfe8c` has bit 21 set
(and 0x00FFFFFE does too); `2097152` alone would be a footer-only mask.

### (c) `time_to_inject` in `__get_node_cache` → error and callers

`f2fs_sanity_check_node_footer()` (`fs/f2fs/node.c:1545-1596`): on
`time_to_inject(sbi, FAULT_INCONSISTENT_FOOTER)` (`node.c:1581-1582`)
it goes to `out_err:` — `set_sbi_flag(SBI_NEED_FSCK)` (`node.c:1585`,
**only** NEED_FSCK), warn, `f2fs_handle_error(ERROR_INCONSISTENT_FOOTER)`
(`node.c:1592`; `super.c:4866-4877` only saves/schedules error report,
sets **no** CP flag), returns `-EFSCORRUPTED` (`node.c:1595`).
`__get_node_cache()` (`node.c:1598-1650`) calls it at `node.c:1639`;
on error it `f2fs_drop_cache_dirty(entry)` (`node.c:1643`;
`fs/f2fs/cache.c:91-106` clears uptodate+dirty tag only — transient,
does not truncate NAT) and returns `ERR_PTR(-EFSCORRUPTED)`
(`node.c:1649`). `time_to_inject` itself (`f2fs.h:2149-2169`):
deterministic shared counter — increments only if rate≠0 and the
type bit is set; fires exactly when the counter reaches `inject_rate`
then resets to 0. Callers of the cache getters include read paths
(`do_read_inode` `fs/f2fs/inode.c:437-439` returns the error to
`f2fs_iget`→`bad_inode`; dir/inline/xattr/get_dnode paths return it to
the VFS op) and `f2fs_update_inode_cache()` (next section).

### (d) `f2fs_update_inode_cache()` error switch — the critical distinction

`fs/f2fs/inode.c:755-781` (`node_entry = f2fs_get_inode_cache(...)`):

| err from `__get_node_cache` | handling | `FI_DIRTY_INODE` | CP-error guard at evict |
|---|---|---|---|
| `-ENOENT` (NAT `NULL_ADDR`/`NEW_ADDR`, `node.c:1505-1507` via `read_node_cache` at `node.c:1613`) | **silent `return`** (`inode.c:766-767`, "node block was truncated") | stranded (clear only in `f2fs_update_inode` `inode.c:665`, not reached) | **CLEAR → BUG reachable** |
| `-EFSCORRUPTED` (footer injection hit) | `goto stop_checkpoint` (`inode.c:769-770`) → `f2fs_stop_checkpoint(STOP_CP_REASON_UPDATE_INODE)` (`inode.c:775-776`) | stranded, but `f2fs_stop_checkpoint` (`super.c:4949-4958`) memsets all fault info (`FAULT_ALL`, `super.c:82-85` — injection disarmed) and `f2fs_handle_critical_error` sets `CP_ERROR_FLAG` (`super.c:4893`; `f2fs_cp_error()` `f2fs.h:3847-3850`) | **SET → guard `inode.c:986-988` suppresses BUG** |
| `-ENOMEM` / other | retry ≤ `DEFAULT_RETRY_IO_COUNT`, then stop_checkpoint (`inode.c:772-776`) | stranded | SET → suppressed |
| success | `f2fs_update_inode()` → `f2fs_inode_synced()` clears FI (`inode.c:665`, `super.c:1959`) | cleared | — |

`f2fs_write_inode()` (`inode.c:783-813`) always returns 0 after
`f2fs_update_inode_cache()` (`inode.c:810-813`), so VFS clears its dirty
state while FI may remain set. Two more stranded routes with guard
clear: checkpoint-not-ready returns `-ENOSPC` and re-dirties sync
(`inode.c:801-804`, no CP flag set), and prune-before-writeback —
`evict()` only calls `sync_inode_metadata` if `I_METADATA_WRITEBACK`
(`fs/inode.c:824-826`) before `->evict_inode` (`fs/inode.c:828-829`),
so a lazytime-dirtied inode (`f2fs_inode_dirtied` sets FI,
`super.c:1925-1928`) can reach `f2fs_post_evict_inode` (guard
`inode.c:986-988`, delete-path bypass only when `i_nlink==0`,
`inode.c:1046-1049`) without any successful writeback.
The delete path self-heals FI (`inode.c:958-964`), so the BUG inode is
a live (`i_nlink>0`) inode.

**Verdict on mechanism (precise, and narrower than the naive story):**
footer injection *in the writeback path* does **not** strand FI with
the guard clear in this tree — it stops the checkpoint, sets CP error,
disarms injection, and suppresses the BUG. The BUG therefore requires
the combination: (i) inode dirtied on the corrupted image, (ii)
writeback fails silently (`-ENOENT` from truncated NAT — proven
present in this image family, `fresh-f2fs.md` fsck log) or never runs
before prune eviction, (iii) CP flags clear. Footer injection on
*read* paths contributes by failing the ops that would heal/sync the
inode (only NEED_FSCK set, §2c) and by dropping the dirty node-cache
entry (`node.c:1643`), but it is not by itself the stranding event.
Consistent with the §1a console: footer injection at 105.149, **no**
`Stopped filesystem due to reason: 5` (`STOP_CP_REASON_UPDATE_INODE=5`,
`include/linux/f2fs_fs.h:78-93`; warn at `super.c:4928`, plus
`dump_stack()` at `super.c:4920`) before the BUG at 105.350 — i.e. no
stop-checkpoint had fired on that sbi. **Runtime evidence that would
distinguish routes in our guest:** presence/absence of
`Stopped filesystem due to reason:` + dump_stack before the BUG
(writeback-footer route, BUG-suppressed), subsequent `inject
inconsistent footer` lines after a first hit (fault still armed ⇒ no
stop_checkpoint fired), and the evicted ino (only visible with extra
instrumentation — not in this design).

## 3. Minimal vendored-repro modification (primary design)

Insertion point: inside `syz_mount_image()` (`f2fs-repro.c:559-627`),
in the existing per-fs `else if` chain, immediately after the gfs2
branch (`f2fs-repro.c:601-604`) and before `res = mount(...)`
(`f2fs-repro.c:605`). The helper already discriminates on
`char *fs = (char*)fsarg` (`:568`) with `strcmp(fs,"iso9660")` etc.
This repro has exactly one mount call site (`f2fs-repro.c:2209-2211`,
`fs="f2fs"`, `flags=0`, `chdir=1`), so the new branch fires only for
the f2fs mount.

Exact diff (as applied to the scratch copy only):

```diff
   } else if (strncmp(fs, "gfs2", 4) == 0 &&
              (strstr(opts, "errors=panic") || strstr(opts, "debug"))) {
     strcat(opts, ",errors=withdraw");
+  } else if (strcmp(fs, "f2fs") == 0) {
+    /* Arm syzbot fault injection (rate 174, type 0x3bfe8c = 3931788).
+     * The vendored opts blob is truncated at its first NUL by strncpy
+     * above, so append to the resulting C string. Bounded: the literal
+     * is 39 chars, longer than the 32-byte reserve for a max-length
+     * input, so append only if it fits whole (never truncate a value). */
+    const char *fault_opts = ",fault_injection=174,fault_type=3931788";
+    size_t cur_len = strlen(opts);
+    if (cur_len + strlen(fault_opts) < sizeof(opts))
+      strcat(opts, fault_opts);
+  }
   res = mount(source, target, fs, flags, opts);
```

Buffer safety (why not the plain `strcat` used by sibling branches):
`opts[256]` is zeroed (`:581-582`), then `strncpy(opts, mount_opts,
256-32=224)` (`:585`). The appended literal is **39** chars — longer
than the 32-byte reserve, so for a generic max-length input
(`strlen(opts)==224`, no NUL in range) a plain `strcat` would write
past `opts[255]` (224+39=263). The length check appends only if the
whole literal fits; truncation-by-`strncat` is rejected because a
cut-off number (e.g. `fault_type=393`) would silently parse to the
wrong mask. For this repro: `strlen(opts)==42` (blob's first segment,
`lazytime,noinline_xattr,lazytime,nobarrier`), 42+39=81 < 256, append
always taken.

NUL-clean proof: `strncpy` stops at the blob's first NUL (offset 42)
and zero-pads to 224; `strcat` overwrites that NUL with `,` and writes
the literal plus its terminating NUL at offset 81; all bytes ≥82
remain zero from the initial `memset`. The kernel receives exactly
`lazytime,noinline_xattr,lazytime,nobarrier,fault_injection=174,fault_type=3931788`
— the garbage tail after the original NUL is never copied, which is
fine because it was never reachable by `mount(2)` anyway.

Scratch validation: the edited scratch copy is at
`artifacts/repro-opts-scratch/f2fs-repro.c:604-614`. A full-file
MSYS2 `gcc -fsyntax-only` fails honestly at the *pre-existing* host
header `#include <endian.h>` (`f2fs-repro.c:16`, Linux-only header
absent on this Windows host) — unrelated to the diff, and it means the
edited hunk itself was not compiler-checked in context. A standalone
logic test replicating the exact opts handling compiled clean
(`gcc -Wall -Wextra`, MSYS2 ucrt64) and prints: before-append
`strlen=42`, after-append
`strlen=81 str=[lazytime,noinline_xattr,lazytime,nobarrier,fault_injection=174,fault_type=3931788]`,
`NUL-clean=1`, and max-input case correctly skips the append.

## 4. Alternative: guest-side remount arming — viable but secondary

`__f2fs_remount()` (`super.c:2837`) re-parses the remount data through
the same `f2fs_parse_param` and calls `f2fs_apply_options(fc, sb)`
(`super.c:2904`), which applies fault opts identically
(`super.c:1774-1779`, including the `build fault injection …` prints).
`default_options(sbi, true)` (`super.c:2898`, `:2594-2633`) does not
reset `fault_info`, and apply only overwrites fields whose spec bit
was supplied — so a remount can arm, and can **re-arm after a
stop_checkpoint cleared `FAULT_ALL`** (`super.c:4955`). Example guest
command per f2fs mountpoint, before teardown sync/umount:
`mount -o remount,fault_injection=174,fault_type=3931788 <mp>`
(busybox `mount` passes unknown-to-busybox opts through to the
kernel for f2fs via the fs helper — must be verified in the real
initramfs; a failed remount is loud in the guest log).

Weaknesses vs mount-time arming: (1) timing — in `__f2fs_remount` a
remount-to-RO syncs inodes *after* apply (`super.c:3017-3022`), so
arming in the same call that becomes RO arms exactly the writeback
that can hit the suppressing `-EFSCORRUPTED`→stop-checkpoint route
(§2d); read-path ops between the repro's mount and a later guest
remount (chmod, its own remount-ro at `f2fs-repro.c:2234-2235`) run
unarmed, unlike syzbot; (2) busybox remount of a mount the repro left
RO may need a prior RW remount, adding failure modes on a corrupted
fs; (3) it cannot reproduce mount-time effects (recovery-path
injections during `f2fs_recover_fsync_data`). **Recommendation:
primary = §3 mount-time append; fallback = remount re-arm in guest
teardown** (useful if serial shows injection disarmed by an early
stop-checkpoint), not a substitute.

## 5. Risks

- **Rate semantics:** deterministic, not probabilistic per call
  (`f2fs.h:2160-2167`): one shared counter per sbi, incremented only
  on type-enabled `time_to_inject` calls, fires on the 174th, resets
  on fire, on rate rebuild (`super.c:90`), and on `FAULT_ALL` clear.
  Expect `inject inconsistent footer …` (`f2fs.h:2164`, ratelimited)
  only if enough eligible calls occur before eviction; hundreds of
  repro mounts make this likely but not certain per mount.
- **Mask side effects:** bits 2,3,7,9–17,19,20,21 can each fire
  (alloc→NULL+ENOMEM retries, `FAULT_EVICT_INODE`→`-EIO` in delete
  path `inode.c:909-910` (self-heals FI, §2d), `FAULT_CHECKPOINT`→
  stop-checkpoint suppressing the target BUG, IO/truncate errors).
  A collateral BUG elsewhere (e.g. pre-evict dirty-pages at
  `inode.c:877`) could panic first and mask the target. Bounded by
  the checker: expect-crash requires `kernel BUG at
  fs/f2fs/inode.c:988` co-located with `f2fs_post_evict_inode+0x`
  within 30 lines (`check-log.sh`, per `fix-guest.md`), so collateral
  BUGs false-fail loudly rather than false-pass. `errors=` is unset
  in the vendored opts ⇒ default `MOUNT_ERRORS_CONTINUE`
  (`super.c:2632`), so stop-checkpoint will not panic
  (`super.c:4911-4915`) by default.
- **Config:** verified `CONFIG_F2FS_FAULT_INJECTION=y` in both the
  syzbot config (§1) and our build (`ci/scripts/build-kernel.sh:69`
  forces `-e F2FS_FAULT_INJECTION`, asserted `=y` after olddefconfig
  at `:92-99`). With the config off, the kernel prints
  `fault_injection options not supported` (`super.c:974`) and nothing
  arms — the §5 serial check catches this.
- **Expected positive arming evidence in serial** (per mount):
  `F2FS-fs (loopN): build fault injection rate: 174` and
  `F2FS-fs (loopN): build fault injection type: 0x3bfe8c`.
  Optional checker strengthening (not applied): in expect-crash mode,
  additionally require ≥1 `build fault injection rate: 174` line
  before the BUG line; absence should fail attribution even if a BUG
  appears, since §2d shows the BUG is not proof of arming.

## Recommendation: GO (conditional)

**GO** for the §3 bounded mount-time append with the console pair
`fault_injection=174,fault_type=3931788`, applied to
`ci/repro/f2fs-repro.c` by whoever owns that file (not done here).
**NO-GO** for a plain unbounded `strcat` (39 > 32 reserve), and
**NO-GO** for relying on guest remount arming alone (§4 timing).
Run gates: (1) serial shows both `build fault injection` lines with
exactly 174 / 0x3bfe8c; (2) at least one `inject inconsistent footer`
line; (3) BUG signature via the existing checker. If (1)–(2) hold but
no BUG and serial shows an early `Stopped filesystem due to reason: 5`,
fall back to a footer-only mask (`fault_type=2097152`) as a diagnostic
— it removes stop-checkpoint-capable bits (e.g. CHECKPOINT) while
keeping the read-path footer effect. If arming evidence is present,
footer injections fire, and still no BUG across iterations, the
remaining gap is eviction timing/ino routing (§2d), not opts — next
step would be ino/CP-flag instrumentation, out of scope here.
Honest limit: this arms injection faithfully; it does not guarantee
the BUG, because the exact stranding route (§2d) is inferred from
static trace + one console, not proven for the evicted ino.

## Files

- Written: `findings/fix-repro-opts.md` (this file)
- Scratch only: `artifacts/repro-opts-scratch/f2fs-repro.c` (edited copy),
  `artifacts/repro-opts-scratch/opts_logic_test.c` (+ built `.exe`)
- Untouched: `ci/repro/f2fs-repro.c`, all kernel sources, checker, guest driver.
