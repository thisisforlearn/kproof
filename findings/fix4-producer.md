# fix4-producer — guest producer v4: own-mount + overlay sequence (kproof, 2026-12-10)

Scope: rewrite of the guest reproducer from "run vendored syz C binary"
to a deterministic busybox-sh own-mount producer that recreates the
syzbot CrashLog sequence. Files changed in this tree (all uncommitted,
verified by `git diff --stat` at write time): `ci/scripts/repro-f2fs.sh`
(full rewrite), `ci/scripts/make-initramfs.sh`, `ci/scripts/build-kernel.sh`,
`.github/workflows/kproof-verify.yml`, new `ci/repro/f2fs-image.gz`,
this file. `ci/scripts/check-log.sh` is **unchanged** (`git diff` empty
for it — the one exception to "producer satisfies checker" is stated
loudly in §5). Kernel tree, `patches/`, and other docs untouched.
Nothing built or booted by this task; validation is syntax/YAML/hash
only (§6).

## 1. CrashLog ground truth (fetched read-only today)

`https://syzkaller.appspot.com/text?tag=CrashLog&x=17ed847e580000`
(extid `5c81eb8c0a380fa578b5`, master `a881f0a8`, 2026-12-09 — same
fetch as `fix-repro-opts.md` §1a; re-fetched for this task, program +
console agree with that summary).

Program (syz form, image blob elided):

```
r0 = syz_mount_image$f2fs(..., './file0', 0x8, ANY=[...], 0x8, 0x5505, img)
mkdirat(r0, './lower', 0x1e5)
mkdirat(-100, './upper', 0x1ff)
lsetxattr$trusted_overlay_opaque('./file1', ..., 0x0, 0x1)
mkdirat(-100, './work', 0x1ff)
mkdirat(-100, './mnt', 0x1ff)
mkdirat(-100, './my_configfs', 0x1ff)
mkdirat(-100, './sys', 0x1ff)
stat('./sys/file0', 0x0)
lsetxattr$security_capability('./file0', ..., 0x0, 0x1)
openat(-100, './cgroup.cpu/test/memory.limit_in_bytes', 0x2, 0x0)
mount(NULL, './mnt', 'overlay', 0,
      'lowerdir=lower,upperdir=upper,workdir=work,index=on,nfs_export=on,uuid=off')
```

Console (verbatim key lines):

```
loop0: detected capacity change from 0 to 40427
F2FS-fs (loop0): build fault injection rate: 174
F2FS-fs (loop0): build fault injection type: 0x3bfe8c
F2FS-fs (loop0): invalid crc value
F2FS-fs (loop0): f2fs_recover_fsync_data: recovery fsync data, check_only: 0
F2FS-fs (loop0): Mounted with checkpoint version = 48b305e5
F2FS-fs (loop0): inject inconsistent footer in f2fs_sanity_check_node_footer of __get_node_cache+0x4ef/0x8f0
F2FS-fs (loop0): inconsistent node block, node_type:1, nid:29, node_footer[nid:29,ino:29,ofs:0,cpver:0,blkaddr:0]
overlayfs: cleanup of 'work/#1' failed (-2)
kernel BUG at fs/f2fs/inode.c:988!   (T86 kswapd0; stack: evict -> prune_icache_sb -> super_cache_scan -> shrink_slab -> shrink_node -> kswapd)
```

Discrepancy carried over from `fix-repro-opts.md` §1b and kept as-is:
the stored program blob decodes to `fault_injection=256` /
`fault_type=16777214 (0x00FFFFFE)`, while the console — the instance
that actually crashed — armed **174 / 0x3bfe8c (3931788)**. v4 uses the
console pair (brief-mandated; also the only pair the unchanged
checker can ever attribute, since `check-log.sh:63`
`ARMING_RE='build fault injection rate: 174'`).

## 2. Op-by-op mapping (syzbot op -> guest command -> logged evidence)

All guest lines carry the `F2FS-REPRO:` marker; kernel prints (arming,
footer injection, overlay cleanup, BUG/warn) stay on serial untouched.

| # | syzbot op | guest v4 (`repro-f2fs.sh`) | serial evidence / rc logging |
|---|---|---|---|
| 1 | `syz_mount_image$f2fs` (loop image, fault opts) | `mount -t f2fs -o loop,fault_injection=174,fault_type=3931788,lazytime /tmp/img$i /mnt$i`; ladder B: `losetup -f` + `losetup $dev img` + mount without `loop` | `f2fs mount OK via loop-opt/losetup: /mnt$i` or `FAILED rc=$?`; kernel must print `build fault injection rate: 174` / `type: 0x3bfe8c` per mount (arming proof). Fresh gunzipped image per iteration (`cp /f2fs-image.gz /tmp/img$i.gz; gunzip`) |
| 2 | `mkdirat lower/upper/work/mnt/my_configfs/sys` | `mkdir /mnt$i/{lower,upper,work,mnt,my_configfs,sys}` (program order) | per-dir `mkdir ... rc=0/FAILED rc=$?` (best-effort; see §5 risk R1) |
| 3 | `lsetxattr trusted.overlay.opaque ./file1` | **skipped deliberately** — busybox has no lsetxattr applet and `setfattr` is not in the guest; churn (row 7) dirties instead. Overlayfs itself sets `trusted.overlay.*` xattrs during mount/copy-up | one loud `xattr recreation: ... SKIPPED (documented divergence)` line |
| 4 | `stat ./sys/file0` | `stat /mnt$i/sys/file0` | `stat ... rc=$?` logged (name absent in image; expected failure, non-fatal) |
| 5 | `lsetxattr security.capability ./file0` | skipped, same reason as #3 | same SKIPPED line |
| 6 | `openat ./cgroup.cpu/test/memory.limit_in_bytes O_RDWR` | `mkdir -p /mnt$i/cgroup.cpu/test`, create + `cat` the same relative path on f2fs | rc logged per step, best-effort (path string recreated; not a real cgroupfs file) |
| 7 | `mount overlay lowerdir=lower,upperdir=upper,workdir=work,index=on,nfs_export=on,uuid=off` on `./mnt` | `mount -t overlay -o lowerdir=/mnt$i/lower,upperdir=/mnt$i/upper,workdir=/mnt$i/work,index=on,nfs_export=on,uuid=off overlay /mnt$i/mnt` with fallback ladder (§3) | distinct `OVERLAY MOUNT OK ladder=N-...` line + `/proc/mounts` grep for the target. Crash-class evidence if it occurs: `overlayfs: cleanup of 'work/#1' failed (-2)` |
| 8 | (implicit in crash: footer injection fires on nid 29 read path; overlay workdir temps created/cleaned on upper f2fs) | churn `OPS_CYCLES=20`: append+chmod600+stat `upper/probeN` (direct upper, fresh nids 10+ per `fix4-image.md` §5), append+chmod+stat `mnt/fileA` through overlay (copy-up), 5× overlay `mkdir dirA` / file / rm / `rmdir` cycles (workdir/index cleanup path) | per-op rc lines; kernel `inject inconsistent footer ... nid:29`-class lines if the 174th eligible call lands in this long-lived mount |
| 9 | kswapd prune evict -> BUG `inode.c:988` | memory pressure first: `timeout 20 dd if=/dev/zero of=/tmp/hog bs=1M count=300` (rc 124 = partial hog, kept), then `echo 3 > /proc/sys/vm/drop_caches`. **No sync anywhere before this prune.** | `pressure: dd ... rc=...`, `prune: drop_caches (post-pressure, pre-sync) done`; crash route itself is kernel-side (`kswapd` in stack on baseline, `f2fs_post_evict_inode: inode is dirty, ino:` warn on patched) |
| 10 | (teardown; crash guest dies here on baseline) | umount overlay -> `sync` -> umount f2fs (one retry after sync) -> `losetup -d` if ladder B -> second `drop_caches`; assert `/mnt$i` absent from `/proc/mounts` | per-step rc lines; leaked mount = `mark_fail` + stop loop |

Also recreated as best-effort trace ops (not in the syzbot program,
present because `fix4-image.md` §4 identifies them as the only
pathname-reachable dirtying on this image): `stat /mnt$i` (root ino 3)
and `touch -a /mnt$i/.` (explicit atime; `fix4-atime-trace.md` §1.4:
sets FI_DIRTY_INODE + I_DIRTY_SYNC on f2fs — trace evidence only,
§5 R3).

## 3. Design decisions

- **Own-mount, no Syz binary.** The v3 driver (`setsid /f2fs-repro`
  + producer scanning other people's mounts) is gone entirely: no
  background producer, no session/group kill machinery, no `rc=137`
  watcher. Each iteration is synchronous in PID 1's shell, so
  `fail_flag` propagation needs no /proc rescans. The `timeout`
  applet, banned in v3 (it would orphan repro workers), is now safe
  and used exactly once: to cap the pressure `dd`.
- **Fresh image per iteration** (`/tmp/img$i`, i=0..2): the fault
  counter is per-sbi (`fix4-atime-trace.md` §5), so a fresh copy +
  fresh mount resets rate/type state exactly like syzbot's per-boot
  mount, and a mangled image from iteration i cannot poison i+1.
- **Preflight (all loud, all set `fail_flag`):** applet presence for
  every external command the script uses (setsid is checked per
  brief/category, though v4 never launches a session — kept as a
  cheap initramfs sanity probe); `/dev/loop0` present;
  `/f2fs-image.gz` readable; `/tmp` writable; `f2fs` and `overlay`
  in `/proc/filesystems` (the `/proc/filesystems` grep output itself
  is printed); `panic_on_oops=1` write failure fails the run
  (audit3 M2 hygiene).
- **Fail-flag policy (decided):** f2fs mount failure (both ladder
  steps), overlay mount failure (all ladder steps), gunzip/cp
  failure, and a mount left behind after teardown **fail the run**.
  `F2FS-REPRO: done` prints only if `fail_flag==0` after the last
  iteration. Best-effort recreations (xattrs, cgroup path, stat of
  absent names, individual churn ops, mkdirs in row 2) are logged
  with rc but non-fatal — they are recreations, not the designed
  producer spine.
- **Overlay fallback ladder (documented in script comments):**
  1. full syzbot opts `index=on,nfs_export=on,uuid=off`;
  2. drop `uuid=off`;
  3. plain `lowerdir/upperdir/workdir` only.
  Kernel side needs no ladder: in this tree `index`/`nfs_export`/
  `uuid` are unconditional runtime mount enums
  (`fs/overlayfs/params.c:180-199`, `fsparam_enum`), so the ladder
  exists purely for a busybox `mount` that mangles unknown `-o`
  options — which rung succeeded is logged distinctly either way.
- **Budget (watchdog 480 s, host QEMU_TIMEOUT=900 covers TCG
  inflation).** Per-iteration worst case allowance
  `PER_ITER_BUDGET_SECS=120` = gunzip 15 + f2fs mount 10 +
  mkdir/stat/cgroup recreations 10 + overlay ladder 15 + churn 20 +
  pressure dd capped 20 (hard `timeout`) + prune/umount/drop_caches
  teardowns 30. ×3 iterations = 360 s < 480 s watchdog; the script
  computes this from `F2FS_ITERATIONS` and `mark_fail`s if it would
  not fit. (No kill_session/poll loops exist in v4, so the audit3
  M3 unbounded-cleanup term is gone; the remaining uncountable term
  is a mount/umount stuck in D-state, which the watchdog bounds
  loudly.)

## 4. Kernel config (checked against tree Kconfig first)

`linux/fs/overlayfs/Kconfig` (this tree): `OVERLAY_FS_INDEX` is a
bool default-off depending on `OVERLAY_FS`; `OVERLAY_FS_NFS_EXPORT`
bool depending on `OVERLAY_FS`, `OVERLAY_FS_INDEX`,
`!OVERLAY_FS_METACOPY`. **There is no `OVERLAY_FS_UUID` symbol** —
`uuid=` is a runtime-only enum (`params.c:73-76,189`), so nothing to
enable for it. `build-kernel.sh` now forces `-e OVERLAY_FS_INDEX`
`-e OVERLAY_FS_NFS_EXPORT`, explicitly `-d OVERLAY_FS_METACOPY`
(the NFS_EXPORT dep), and asserts all three `OVERLAY_FS*` symbols
`=y` after olddefconfig alongside the unchanged
`F2FS_FAULT_INJECTION`/`F2FS_CHECK_FS` asserts. Honest scope note
(kernel trace, not a gate): the Kconfig symbols only set kernel
*defaults* (`params.c:31,36` `IS_ENABLED(...)` defaults); parsing
`index=on`/`nfs_export=on` at mount time works regardless. Enabling
them makes the defaults match syzbot intent even if busybox mount
mangles an option — belt and braces, documented as such in the
script comment.

## 5. Assumptions needing runtime proof (ranked; each falsifiable in serial)

- **R1 (highest risk) — mkdir/create in the f2fs root may simply
  fail.** `fix4-image.md` §3/§4: root's dentry block (5633) lies
  beyond the truncated 20 MB image / 40427-sector loop device, so
  pathname ops on root children fail at lookup before any inode is
  dirtied; and run-4 serial forensics
  (`fix4-serial-forensics.md` §2/§5) show guest file creation in a
  mounted root failing 4/4 with `Argument list too long`.
  Counter-evidence: the syzbot program's own `mkdirat lower/...`
  sequence evidently got far enough to reach the overlay mount
  (`cleanup of 'work/#1' failed` printed), and `fix4-image.md` §5
  proves guest-created nids (10+) are valid *if* creation succeeds.
  v4 does not paper over this: every mkdir/create/churn op logs its
  own rc, so one run settles R1 definitively (mkdir rc=0 ×6 vs
  uniform failure). If R1 fails, no shell producer on this image
  can create lower/upper/work — that becomes a kernel/image finding,
  not a script bug.
- **R2 — busybox mount option passthrough.** `mount -o loop,...`
  (busybox loop setup) and unknown f2fs options
  (`fault_injection`/`fault_type`) reaching the kernel unmolested
  is unverified for this busybox build (`fix4-atime-trace.md` §4a).
  Mitigations in-script: losetup ladder rung for the loop half;
  arming proof is unambiguous — if `build fault injection rate:
  174` / `type: 0x3bfe8c` do not print for a mount, the options
  never arrived and the run must not be trusted.
- **R3 — determinism of the strand itself is unproven, by code
  trace.** `fix4-atime-trace.md` verdict: implicit atime sets no
  FI; explicit touch sets FI+`I_DIRTY_SYNC`, and a VFS-dirty inode
  is deterministically excluded from prune eviction
  (`fs/inode.c:966-974`); the only prune-evictable state is
  VFS-clean/FI-dirty via a silent `-ENOENT` writeback strand,
  which `fix4-image.md` §3 shows no static inode in this image
  provides. v4 therefore recreates the *proven syzbot sequence*
  (full 0x3bfe8c mask, overlay index/nfs_export/uuid=off, pressure
  prune before any sync) rather than the v3 minimized cycle, but
  whether that sequence strands an inode in our kernel/image is
  exactly what the run must show: positive evidence = the post-evict
  warn naming an evicted ino (patched) / BUG at `inode.c:988`
  (baseline), preceded by an `inject inconsistent footer` line and
  no prior `Stopped filesystem due to reason:` on that sbi
  (`fix-repro-opts.md` §2d). Absence across 3 iterations with R1/R2
  proven good refutes the shell-level route and points at
  ino-level instrumentation — stated now so a negative run is
  interpretable, not ambiguous.
- **R4 (checker coupling, known mismatch) — the unchanged checker
  cannot pass the patched leg as-is.** `check-log.sh` (untouched
  by this task, per brief) in `expect-clean` mode requires ≥2
  `finished rc=137` lines (`check-log.sh:110-111`) — a v3 artifact
  of the setsid group-kill of a never-exiting C binary. v4 has no
  such binary and logs `iteration N finished rc=0` honestly rather
  than faking a kill status. Consequences: baseline leg unaffected
  (expect-crash needs BUG+frame+arming only); patched leg will
  FAIL at the rc=137 gate even on a perfect run (warn fired, done
  printed) until the checker owner updates that one gate (e.g.
  count v4 `finished rc=0` iterations ≥2, or drop the count given
  `done`+warn+arming already gate). This is flagged here and in
  the `repro-f2fs.sh` header so the parent can route it; faking
  `rc=137` was rejected as dishonest telemetry.

## 6. Validation performed (no build, no boot — per permissions)

- `bash -n` (MSYS2 `D:\MSYS2\usr\bin\bash.exe`) rc=0 for
  `repro-f2fs.sh`, `make-initramfs.sh`, `build-kernel.sh`, and
  (untouched) `check-log.sh`. (`sh -n` not runnable in this MSYS2 —
  no `sh` binary on PATH; the script is POSIX-sh ash dialect as
  before, `set -u` only.)
- Workflow YAML parses (`yaml.safe_load` on
  `.github/workflows/kproof-verify.yml`: OK). The Checkpatch step
  is byte-unchanged in the diff (only header comment, Prepare-paths
  `REPRO_BINARY` line, the removed Compile step, and the initramfs
  env line changed).
- Image: `ci/repro/f2fs-image.gz` decompresses to 20,699,119 bytes
  with sha256
  `e359d0b6446f31c60f8b060b7e77ba9e880aab20c8a0b2b9908096f57852f530`
  == `artifacts/fix4-image/image.img`, byte-identical to the source;
  gzip header mtime field is 0 and a python `gzip` (mtime=0,
  level 9) recompression of the .img is byte-identical to the
  committed `.gz` (21,693 bytes) — deterministic roundtrip.
- Applet alignment: every external command used by
  `repro-f2fs.sh` (mount/umount/mkdir/rmdir/cp/rm/gunzip/losetup/
  chmod/stat/touch/cat/dd/timeout/grep/awk/sed/ls/sync/sleep/
  poweroff, plus preflight-only setsid) is in make-initramfs'
  `required_applets` verify list and symlink list; `gunzip` and
  `losetup` are newly required (previously only symlinked extras /
  absent). make-initramfs packs `ci/repro/f2fs-image.gz` ->
  `/f2fs-image.gz` (hard error if missing) and keeps `REPRO_BINARY`
  as legacy-only (packed unused if set; workflow no longer sets
  it).
- Checker: `git diff -- ci/scripts/check-log.sh` empty.
- Not done (out of permissions): kernel build, QEMU boot, commit,
  push. First runtime proof points to collect: per-mkdir rc table
  (R1), arming lines per mount (R2), ladder rung that mounted,
  churn rc table, footer-injection lines, warn/BUG with ino.

## 7. Workflow change summary

`kproof-verify.yml`: removed the "Compile guest reproducer" step
and the `REPRO_BINARY` env wiring (Prepare-paths + initramfs step
now exports only `BUSYBOX`); header/config comments updated to
the v4 own-mount producer (overlayfs now load-bearing, matching
`build-kernel.sh`). Checkpatch step untouched. The vendored
`ci/repro/f2fs-repro.c` is left in-tree unbuilt (historical syzbot
program; make-initramfs can still pack it via legacy
`REPRO_BINARY` for manual debugging, but CI no longer does).
