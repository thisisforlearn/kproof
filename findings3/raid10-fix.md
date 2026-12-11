# Finalization: raid10 mempool WARNING — DUPLICATE FOUND, DROP / re-scope residual

- Syzbot: `WARNING in mempool_init_node (2)`, extid `0b6aa84041fda6dffa9d`
  https://syzkaller.appspot.com/bug?extid=0b6aa84041fda6dffa9d (fetched 2026-12-11)
- Prior candidate: `findings2/raid10-bound.md` (read first; trigger `raid_disks=131075`,
  `MD_SB_DISKS=27`, proposed hunks in `SET_ARRAY_INFO` / `raid_disks_store` / raid10 size guard).
- Kernel tree read-only: `D:\bugs-in-linux\linux`, HEAD `36727e33dc6a` (2026-12-07).
  Nothing built or run. Web fetched read-only 2026-12-11.
- **Verdict: DROP the candidate as a new patch (duplicate already posted and
  maintainer-endorsed). Score 1/5 for submitting it anew.** Re-scoped residual
  follow-ups (in-thread amendment + separate generic hardening) are scored in §5.

## 1. Duplicate check (decisive): posted bound patch exists

### 1.1 The duplicate patch

Shuai Liu, `[PATCH] md/raid10: don't create an r10bio pool whose elements kmalloc
can't serve`, **2026-12-09**, Message-ID
`tencent_BDECC9A73581E10E88354FB4BBA748E7B00A@qq.com`:

- Full text (fetched): https://marc.info/?l=linux-raid&m=179677742983710&w=2
- It is explicitly `Reported-by: syzbot+0b6aa84041fda6dffa9d@...`,
  `Closes: https://syzkaller.appspot.com/bug?extid=0b6aa84041fda6dffa9d`,
  `Fixes: c2968285925a ("md/raid10: extend r10bio devs to raid disks")` — the exact
  bug and the exact cause-bisect commit on the syzbot page.
- Diff (whole patch, 1 file):

```c
 static mempool_t *create_r10bio_pool(unsigned int raid_disks)
 {
-	int size = calc_r10bio_size(raid_disks);
+	size_t size = offsetof(struct r10bio, devs[raid_disks]);
+
+	if (size > KMALLOC_MAX_SIZE)
+		return NULL;
 
 	return mempool_create_kmalloc_pool(NR_RAID_BIOS, size);
 }
```

  Verified by the author on QEMU x86_64: baseline WARNs, patched `RUN_ARRAY`
  fails `-ENOMEM` with no warning.

Thread state (both replies fetched from MARC):

- sashiko-bot, 2026-12-09 (https://marc.info/?l=linux-raid&m=179677841850659&w=2):
  low-severity nit — reuse `calc_r10bio_size()` instead of duplicating the formula;
  update it to return `size_t` (also fixes truncation for its other caller
  `alloc_r10bio()`).
- **Yu Kuai (md maintainer), 2026-12-11** (https://marc.info/?l=linux-raid&m=179696532139576&w=2):
  *"Changes looks fine, but please update `calc_r10bio_size()` to return `size_t`."*
  I.e. the approach is accepted in principle; a v2 with that nit is pending.
  As of 2026-12-11 it has **not landed**: GitHub `torvalds/linux` commit search
  (`"don't create an r10bio pool"`, `r10bio KMALLOC_MAX_SIZE`,
  `raid_disks` committer-date 2026-12-01..12-12, extid) returns 0 hits.

### 1.2 How the indexes answered (and the syzbot-page trap)

- `lore.kernel.org/all/?q=raid_disks+mempool`, `lore.kernel.org/linux-raid/?q=...`,
  `patchwork.kernel.org/project/linux-md/list/?q=raid_disks` and the Patchwork API:
  all return the Anubis bot-wall (HTTP 200 challenge page, tried via `webfetch`
  and raw fetch). `websearch` returned HTTP 402. Lore/Patchwork could not be read
  directly from this environment — stated, not claimed away. The same mail is
  readable via the MARC `linux-raid` mirror, used above.
- MARC body search `linux-raid`, `s=0b6aa84041fda6dffa9d`: newest hits are exactly
  (1) Yu Kuai reply 2026-12-11, (2) Shuai Liu patch 2026-12-09,
  (3) the syzbot report 2026-12-06. `s=mempool_init_node` likewise: newest is the
  2026-12-06 syzbot report, no other Dec patch.
- **Trap:** the syzbot bug page (fetched 2026-12-11) still shows
  "Discussions (1), 0 replies" and no patch/AI-patch job — syzbot has not linked
  the separate lore thread. Relying on the syzbot page alone (as the prior
  candidate's §3 effectively did, correctly caveated at the time) misses the patch.
- Landed-history corroboration: GitHub commit search `repo:torvalds/linux
  raid_disks mempool` (8 hits, none a bound patch; newest relevant is the
  2025-12-27 sysfs suspend fix `2cc583653bbe`) and `raid_disks` in 2026 (23 hits:
  `1a33a379` super_90 load bound, `cf5963d6781d` raid0 devlist count check,
  `abaf47838228` skip redundant update, suspend/reshape plumbing — no
  `md_set_array_info`/`raid_disks_store` bound; `md_set_array_info` last touched
  in 2022). Nothing equivalent has landed in this tree either (§2).

**Consequence per instructions: DROP the prior candidate's raid10 hunk as a
duplicate submission. Do not resend it.** What remains is (a) an in-thread
amendment for gaps the posted patch does not cover (§3), and (b) the generic
`md.c` hardening as a separate, clearly-labelled follow-up series (§2.3, §4).

## 2. Fix-design analysis (what is necessary, what the posted patch covers)

Entry paths to the sink, all verified in this tree:

| Path | Site | Bound today |
|---|---|---|
| `SET_ARRAY_INFO` (not running) | `md_set_array_info()` `drivers/md/md.c:7962` → `__md_set_array_info` `md.c:8361` | none; `max_disks=MD_SB_DISKS` set at `md.c:7980` only if persistent, never checked here |
| `SET_ARRAY_INFO` (running) | `update_array_info()` `md.c:8183-8184` → `update_raid_disks()` `md.c:8068-8070` | `-EINVAL` if `<=0` or (`max_disks && >= max_disks`); unbounded if `max_disks==0` |
| sysfs `raid_disks_store`, `pers!=NULL` | `md.c:4445-4447` → same `update_raid_disks` | same as above |
| sysfs store, reshape pending | `md.c:4448-4464` (`raid_disks = n` at 4463) | none |
| sysfs store, inactive other | `md.c:4465-4466` (`raid_disks = n`) | none; `n` is `unsigned int` (`md.c:4437`) → `int` field (`md.h`), >`INT_MAX` wraps |
| crafted 1.x superblock | `super_1_validate()` `md.c:2032` | `raid_disks` unchecked; `max_dev > 1920` rejected at load `md.c:1860`, `max_disks=1920` set at `md.c:2047` after the copy |
| crafted 0.90 superblock | `super_90_load()` `md.c:1410-1411` | **bound already**: `raid_disks <=0 \|\| > MD_SB_DISKS(27)` → abort (commit `1a33a379`) |

Sink: `setup_conf()` `drivers/md/raid10.c:3831` and `raid10_start_reshape()`
`raid10.c:4374` both call `create_r10bio_pool()` (`raid10.c:111-116`), element
`72 + 32*raid_disks` (`offsetof(struct r10bio, devs[N])`, `raid10.h:114-151`;
`syzbot register x19=0x4000a8` at N=131075 ✓). WARN at `mm/slub.c:5459`
(verified in this tree) once element `> KMALLOC_MAX_SIZE` (4 MiB, 4K pages,
`include/linux/slab.h:673`), first at N=131070 (computed).

### 2.1 Is a `SET_ARRAY_INFO`-only check sufficient? No.

It kills the proven repro variant (persistent, `not_persistent=0`) but is bypassed by:
sysfs store inactive/reshape branches (`md.c:4463/4466`), non-persistent
`SET_ARRAY_INFO` (`max_disks` stays 0, `md.c:7979-7980` only sets it when
persistent), `update_raid_disks` with `max_disks==0`, and crafted 1.x/external
superblocks (`md.c:2032`). Correct as format hardening (see §2.3), insufficient
as the sole guard for this WARN.

### 2.2 Is the `raid_disks_store` check needed (sysfs-only path)? Yes, for completeness.

Variant: `SET_ARRAY_INFO` sane → `echo 131075 > .../md/raid_disks` while inactive
(`pers==NULL`, `reshape_position==MaxSector` set at `md.c:7990`) → branch
`md.c:4466` → `RUN_ARRAY`. A store check `max_disks && n >= max_disks → -EINVAL`
(mirroring `update_raid_disks` `md.c:8069`, applied to unsigned `n` before the
`int` assignment, closing the >`INT_MAX` wrap) covers the metadata-bearing cases.
It deliberately does **not** invent a cap for `max_disks==0` (external /
non-persistent arrays legitimately exceed 27) — that gap is exactly why the
sink guard is needed.

### 2.3 Is the raid10 `struct_size`/`KMALLOC_MAX_SIZE` guard needed? Yes — and it is the posted patch.

Only a sink-side guard closes every entry above, including crafted superblocks
and `max_disks==0`. Shuai's placement inside `create_r10bio_pool()` is better
than the prior candidate's `setup_conf`-local version: one check covers both
callers (`setup_conf` `raid10.c:3831`, `raid10_start_reshape` `raid10.c:4374`),
returns NULL into existing `-ENOMEM` paths (`setup_conf` err preset
`-ENOMEM` at `raid10.c:3814`, pool check at 3832-3833; reshape explicit
`-ENOMEM` at `raid10.c:4375-4376`), and computes in `size_t` (no `int`
truncation). Yu Kuai accepted it modulo making `calc_r10bio_size()` return
`size_t` for its remaining caller `alloc_r10bio()` (`raid10.c:118-124`) —
already requested in-thread; do not duplicate that nit as a new patch.

Errno note: prior candidate proposed `-EINVAL` (geometry). The posted patch's
`-ENOMEM` ("pool element cannot be served by kmalloc") is the semantics the
maintainer waved through; don't relitigate it on-thread. Generic `md.c`
validation hunks, if pursued as follow-up, keep `-EINVAL` (precedents
`md.c:7942`, `md.c:8070`, `md.c:4452`) and align bounds with each existing site:
`SET_ARRAY_INFO` persistent `> MD_SB_DISKS` (load-side `md.c:1410` allows 27),
store/reshape `>= max_disks` (existing `md.c:8069` semantics, allows 26 for
0.90 — pre-existing inconsistency, don't silently change it in the same patch).

### 2.4 raid1 / raid5 same-shape exposure

- **raid1 — same class, not the same one-line hunk → follow-up.** `setup_conf`
  (`drivers/md/raid1.c:3015`): `mirrors = kzalloc(array3_size(24? , raid_disks, 2))`
  at `raid1.c:3044-3046` (48·N bytes; `struct raid1_info` = 24 B, `raid1.h:41-50`)
  runs **before** the pool at `raid1.c:3054-3055` (element `72+16N`,
  `offsetof(struct r1bio, bios[2N])`, `raid1.h:126-160`). Mirrors exceed 4 MiB
  first (N≥87382, computed) → slub WARN via plain `kzalloc`, pool never reached.
  In `raid1_reshape` the order flips: pool first (`raid1.c:3331`), mirrors at
  `raid1.c:3335`, so element >4 MiB (N≥262140) WARNs via `mempool_init_node`
  there. A transplanted "check element > KMALLOC_MAX_SIZE" guard would miss the
  stricter mirrors bound in `setup_conf`. Correct raid1 follow-up: check both
  sizes (`array3_size` for mirrors, `offsetof` for pool) before the first
  allocation at each site — or rely on generic `md.c` bounds for the
  metadata cases plus a pool-local guard for `max_disks==0`. Either way it is a
  separate patch/series, not part of this extid's fix.
- **raid5 — no mempool WARN; different (mirrors-style) exposure → note only.**
  `ctx_pool` element (`raid5.c:7950-7964`) scales with queue sectors, **not**
  `raid_disks`. But `conf->disks = kzalloc_objs(struct disk_info, max_disks)`
  (`raid5.c:7768`; `disk_info` = 3 ptrs = 24 B, `raid5.h:471-475`) exceeds 4 MiB
  at N≥174763 → slub WARN on the `kzalloc_objs` path, before the per-disk
  `alloc_page` loop (`raid5.c:7773-7777`) fails gracefully. Same guard pattern
  (check `24*N` before allocating) would fix it; out of scope here (different
  syzbot signature), worth one line in the generic-series cover letter.

## 3. Residual gaps in the posted patch (the re-scoped contribution)

Submit these as a **reply on Shuai's thread** (offer to fold into v2), not as a
competing patch:

1. **Mirrors allocation precedes the pool guard in `setup_conf`.**
   `conf->mirrors = kzalloc_objs(struct raid10_info, raid_disks + ...)`
   (`raid10.c:3820-3821`) runs before `create_r10bio_pool` (`raid10.c:3831`).
   24·N > 4 MiB at **N≥174763** (computed; 24·174763 = 4,194,312) →
   `kzalloc_objs` (`__alloc_objs`, `slab.h:1087-1091`, `size_mul` overflow-safe
   to `SIZE_MAX`, still > limit) hits the same `mm/slub.c:5459` WARN with a
   `setup_conf`-direct stack. Shuai's guard (inside the pool creator) is never
   reached for N≥174763. Same defect in `raid10_check_reshape`:
   `mirrors_new` alloc at `raid10.c:4246-4248` precedes the guarded pool
   creation in `raid10_start_reshape` (`raid10.c:4374`).
   Fix (one pre-check, either site): evaluate the pool element size
   (`> KMALLOC_MAX_SIZE`, using the `size_t` helper Yu Kuai already asked for)
   **before** the mirrors allocations in `setup_conf` (after `err=-ENOMEM` at
   `raid10.c:3814`, so `goto out` yields `-ENOMEM`) and in
   `raid10_check_reshape` (return `-ENOMEM`, matching `raid10.c:4250`).
   Soundness: element ≤4 MiB ⇒ N≤131069 ⇒ mirrors ≤24·131070 < 4 MiB, so the
   single early check bounds both allocations. CI value: `raid_disks=174763`
   (or 200000) with the *posted* patch applied must still WARN today and must
   WARN-free `-ENOMEM` after the amendment (§4, variant R).
2. **`calc_r10bio_size()` still returns `int`** (`raid10.c:106-109`) for
   `alloc_r10bio()` (`raid10.c:118-124`). Practically unreachable at huge N once
   a pool exists (geo N≤131069 ⇒ size ≤4 MiB fits `int`), but the maintainer
   has already requested the `size_t` change — fold into v2, no new thread.
3. **Generic `md.c` format bounds remain absent** (§2 table): persistent
   `SET_ARRAY_INFO > 27` (`md.c:7962`, vs load-side precedent `1a33a379` at
   `md.c:1410` — note that commit's bug was `super_90_sync()` walking
   `disks[27]` out of bounds; a >27 persistent array created via
   `SET_ARRAY_INFO`+`ADD_NEW_DISK` for a *non-raid10* level is the same class
   and is **not** protected by Shuai's raid10-local guard), store `max_disks`
   enforcement, and `super_1_validate` `raid_disks` vs `max_dev`/`max_disks`
   (`md.c:2032`/`2047`). Frame as a separate hardening series (`-EINVAL`,
   per-site bounds per §2.3), explicitly not required to close this extid.

## 4. CI sequence (exact, busybox guest, no mdadm)

Configs (`=y`, not `=m` — a busybox initramfs has no module loader for
`request_module("md-level-10")`, `md.c:6706-6709`):

```
CONFIG_MD=y                 drivers/md/Kconfig:6-13 (menuconfig MD)
CONFIG_BLK_DEV_MD=y         drivers/md/Kconfig:15
CONFIG_MD_RAID10=y          drivers/md/Kconfig:146-148
CONFIG_BLK_DEV_LOOP=y       drivers/block/Kconfig:144-152 (major 7)
# optional exact-repro alternative: CONFIG_BLK_DEV_RAM=y (major 1, minor 1)
```

Fresh boot per run (`WARN_ON_ONCE_GFP`, `mm/slub.c:5459`). Assert guest
`PAGE_SIZE==4096` (4K pages ⇒ `KMALLOC_MAX_SIZE` = 4 MiB, `slab.h:667-673`;
16K/64K-page arm64 raises the threshold and 131075 would not WARN).

Device node: unpartitioned md0 is fixed major **9** (`MD_MAJOR`,
`include/uapi/linux/major.h:25`), minor 0 — syzbot repro does
`mknodat(AT_FDCWD,"./md0",0x6180 /*S_IFBLK|0600*/, 0x900 /*makedev(9,0)*/)`.
`mdp_major` (`md.c:6216`, dynamically allocated `md.c:10801`) is **not** needed:
it is only for partitioned `mdp` devices (`md.c:7324`, minor<<6,
`MdpMinorShift` `md_u.h:65`). It is not a module parameter; no
`/sys/module/md_mod/parameters/*` read is required.
(Alternative creation path if preferred: `echo md0 > /sys/module/md_mod/parameters/new_array`,
`module_param_call(new_array,...)` `md.c:11139` — unused below.)

Loop backing (helper does it; or rely on ramdisk if built):

```sh
mount -t proc proc /proc; mount -t sysfs sysfs /sys; mount -t tmpfs tmpfs /dev
mknod /dev/loop0 b 7 0
truncate -s 32M /backing.img        # busybox: dd if=/dev/zero of=/backing.img bs=1M count=32
```

Guest C helper sketch (structs/ioctls from `include/uapi/linux/raid/md_u.h`:
`mdu_array_info_t` 18×int = 72 B `:73-104`, `mdu_disk_info_t` 5×int = 20 B
`:114-124`; numbers `_IOW(9,0x23)` `:46`, `_IOW(9,0x21)` `:44`, `_IOW(9,0x30)` `:57`):

```c
#include <sys/stat.h> <fcntl.h> <sys/ioctl.h> <linux/raid/md_u.h> /* or copy structs */
int fd = open("/dev/md0", O_RDWR);
struct mdu_array_info_t info = {
  .major_version=1,.minor_version=1,.patch_version=0,.ctime=9,
  .level=10,.size=0x2803,.nr_disks=0,.raid_disks=0x20003 /*131075*/,
  .md_minor=0,.not_persistent=0,.state=2,
  .layout=0x10301,.chunk_size=0x1000};
ioctl(fd, 0x40480923 /*SET_ARRAY_INFO*/, &info);          /* stores only: md.c:7962 */
/* loop0 as member (exact syzbot repro uses ramdisk: .major=1,.minor=1) */
int lfd = open("/dev/loop0", O_RDWR);
ioctl(lfd, 0x4C00 /*LOOP_SET_FD*/, open("/backing.img", O_RDWR));
struct mdu_disk_info_t disk = {.number=3,.major=7,.minor=0,.raid_disk=0,.state=6};
ioctl(fd, 0x40140921 /*ADD_NEW_DISK*/, &disk);            /* number 3 < 27 passes bind check */
ioctl(fd, 0x400c0930 /*RUN_ARRAY*/, 0);                   /* <-- trigger point */
```

Trigger point confirmed: nothing allocates at `SET_ARRAY_INFO`/`ADD_NEW_DISK`;
`RUN_ARRAY` (`md.c:8540-8541`) → `do_md_run` `md.c:6909` → `md_run`
`pers->run` `md.c:6808` → `raid10_run` → `setup_conf` pool `raid10.c:3831`.
`md_run` needs only a non-empty disk list (`md.c:6685-6687`) — one member suffices.

Sysfs variant B (for the §2.2 follow-up): same helper with sane
`raid_disks=2`, then `echo 131075 > /sys/class/block/md0/md/raid_disks`
(file mode `S_IRUGO|S_IWUSR` = 0200, `md.c:4472-4473`; hits `md.c:4466`),
then `ADD_NEW_DISK` + `RUN_ARRAY`.

Variant R (residual §3.1): `raid_disks=174763` in the primary helper.

Expected serial signature, unfixed kernel (verbatim strings/line numbers from
the fetched 2026-12-06 sample crash; `mm/slub.c:5459` re-verified in this tree,
x86_64 offsets differ):

```
WARNING: mm/slub.c:5459 at ___kmalloc_large_node+0x15c/0x194 mm/slub.c:5459
 mempool_kmalloc (mm/mempool.c:746)
 mempool_init_node (mm/mempool.c:272)
 mempool_create_node_noprof (mm/mempool.c:336)
 create_r10bio_pool (drivers/md/raid10.c:115)
 setup_conf (drivers/md/raid10.c:3831)
 raid10_run ... md_run (drivers/md/md.c:6808)
 do_md_run (drivers/md/md.c:6909) ... md_ioctl RUN_ARRAY (md.c:8541)
md: pers->run() failed ...
```

`RUN_ARRAY` returns `-ENOMEM`; guest stays alive. With the posted patch:
`-ENOMEM`, **no** WARNING line. Variant R with the posted patch: WARNING at
`mm/slub.c:5459` via `setup_conf`→`kzalloc_objs` (`raid10.c:3820`) instead of
the mempool stack — that is the regression test for §3.1. Avoid N=131069
(pool would attempt 256×~4 MiB successful allocations) and, pre-amendment,
N>174762 except deliberately for variant R.

## 5. Benefit / attacker model (honest) and score

- Privilege gates: `SET_ARRAY_INFO`, `ADD_NEW_DISK`, `RUN_ARRAY` all require
  `capable(CAP_SYS_ADMIN)` — `md_ioctl_valid()` `md.c:8311-8312` (`-EACCES`
  otherwise). Sysfs `raid_disks` has no explicit `capable()` in the store
  (`md.c:4431ff`); the gate is DAC mode 0200 owner-write (`md.c:4473`).
  The crafted-superblock path additionally requires a privileged actor to run
  the assemble (`mdadm --incremental --run`, cf. `1a33a379` commit message).
- Syzbot's own security assessment on the bug page: `Unprivileged: ❌`,
  `VMGuestTrigger: ❌`, `DenialOfService: ❌` (AI job `b083ec64`). Keep that.
- Real benefit is robustness/noise, not a security boundary: root tooling or a
  corrupt/crafted superblock currently produces a kernel WARNING (taint;
  fatal under `panic_on_warn`) for what is simply an unservable size, and —
  for the generic `md.c` gaps — can store geometry that later personalities
  or `super_*_sync()` walk out of bounds. That is the class `1a33a379`
  (2026-09-17, same maintainer) already accepted fixing at load time.

Score:

- Submitting the prior candidate anew: **1/5 — do not.** Exact duplicate of
  Shuai Liu's 2026-12-09 patch for this extid, already maintainer-accepted
  modulo a `size_t` nit (Yu Kuai, 2026-12-11).
- §3.1 mirrors-before-pool amendment offered on that thread (with variant-R
  CI evidence): **3/5** — small, closes a same-line WARN the posted patch
  leaves open at N≥174763; risk is maintainer preferring to land v1 as-is.
- §3.3/§2.4 generic `md.c` bounds + raid1 guard as a follow-up series: **3/5** —
  format-correct with in-tree precedent, but maintainer taste on where bounds
  live and on `max_disks==0` policy is the open question, and it is not needed
  to close this syzbot bug.

## Summary

Duplicate decided: Shuai Liu's 2026-12-09 `[PATCH] md/raid10: don't create an
r10bio pool whose elements kmalloc can't serve` (MARC
`m=179677742983710`, `Closes:` this extid) is the correct minimal fix — one
`size_t`/`KMALLOC_MAX_SIZE` guard in `create_r10bio_pool()` covering
`setup_conf` and `raid10_start_reshape` — and Yu Kuai accepted it on
2026-12-11 pending `calc_r10bio_size()` → `size_t`. It has not landed as of
2026-12-11. DROP the prior candidate as a submission; re-scope to an
in-thread amendment (pre-check before the mirrors allocations at
`raid10.c:3820`/`4246`, variant `raid_disks=174763`) plus a separate generic
`md.c`/raid1 hardening series. CI (busybox, loop0, exact syzbot ioctl values)
triggers at `RUN_ARRAY` with the `mm/slub.c:5459` mempool signature above;
attacker model is CAP_SYS_ADMIN/root-tooling only — robustness, not unpriv.
