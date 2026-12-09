# Verification: WARNING in mempool_init_node (2) — unbounded raid_disks / raid10 pool

- Syzbot: `WARNING in mempool_init_node (2)`, extid `0b6aa84041fda6dffa9d`,
  https://syzkaller.appspot.com/bug?extid=0b6aa84041fda6dffa9d (fetched 2026-12-10)
- Kernel tree read: `D:\bugs-in-linux\linux` (mainline, HEAD per prior triage 2026-12-07).
  Read-only verification only; nothing built or run.
- **Mergeability score: 4/5** (see §2.3).

## Corrections to prior triage (`findings/fresh-syzbot.md` rank 2)

1. `MD_SB_DISKS` is **27, not 128**: `include/uapi/linux/raid/md_p.h:66` `#define MD_SB_DISKS 27`.
2. The syzbot C repro is **persistent**, not non-persistent: it sets `not_persistent=0`,
   so `md_set_array_info()` *does* set `mddev->max_disks = MD_SB_DISKS` (27) at `drivers/md/md.c:7980`.
   The bug is that `md_set_array_info()` itself never checks `raid_disks` against anything.
   The `max_disks && raid_disks >= max_disks` check at `md.c:8069` is in
   `update_raid_disks()` (reshape of a running array), not in `md_set_array_info()`.
   `md.c:7033` (`max_disks = 0`) is in `md_clean()`, i.e. the state after stop / for
   genuinely non-persistent arrays created fresh — a second variant path, not this repro.

## 1. Verified unbounded path

### 1.1 Entry: `SET_ARRAY_INFO` → `md_set_array_info()` (the repro path)

`drivers/md/md.c:7932-8004`, non-zero `raid_disks` branch assigns with no bound at all:

```c
mddev->level         = info->level;
mddev->dev_sectors   = 2 * (sector_t)info->size;
mddev->raid_disks    = info->raid_disks;          // md.c:7962, unchecked, int from user
...
if (mddev->persistent) {
    mddev->max_disks = MD_SB_DISKS;               // md.c:7979-7980, set but never used here
}
```

`info->raid_disks` is a user `int` (`include/uapi/linux/raid/md_u.h:84`); negative values
also fall through this branch (only `==0` is special-cased at `md.c:7934`).

Reached via `md_ioctl` `SET_ARRAY_INFO` (`md.c:8435`) → `__md_set_array_info()` (`md.c:8334-8366`),
which for a not-running array calls `md_set_array_info()` directly (`md.c:8361`).

The later `max_disks` checks do **not** save this case, because they bound the device
*slot number* (`desc_nr`), not the `raid_disks` count:

- `bind_rdev()`: `mddev->max_disks && rdev->desc_nr >= mddev->max_disks` → `-EBUSY` (`md.c:2624-2627`)
- superblock import loop: same `desc_nr` check (`md.c:3942-3948`)

Repro uses `number=3` (`desc_nr=3 < 27`) while `raid_disks=131075`, so both pass.

### 1.2 Entry: sysfs `raid_disks_store()` (equivalent variant)

`drivers/md/md.c:4431-4471`:

```c
} else if (mddev->reshape_position != MaxSector) {
    ...
    mddev->raid_disks = n;              // md.c:4463, no bound
} else
    mddev->raid_disks = n;              // md.c:4466, no bound
```

Only the `mddev->pers` branch is bounded, indirectly via `update_raid_disks()`
(`md.c:4447`, check at `md.c:8068-8070`: `raid_disks <= 0 || (max_disks && raid_disks >= max_disks)` → `-EINVAL`).
Note `n` is `unsigned int` from `kstrtouint` (`md.c:4437`) assigned to `int mddev->raid_disks`
(`drivers/md/md.h:444`), so values > `INT_MAX` also wrap — any store-side fix must check
before assignment. When `max_disks==0` (non-persistent/external), even
`update_raid_disks()` is unbounded.

### 1.3 Sink: raid10 pool sizing

`drivers/md/raid10.c:106-116`:

```c
static inline int calc_r10bio_size(unsigned int raid_disks) {
    return offsetof(struct r10bio, devs[raid_disks]);
}
static mempool_t *create_r10bio_pool(unsigned int raid_disks) {
    int size = calc_r10bio_size(raid_disks);
    return mempool_create_kmalloc_pool(NR_RAID_BIOS, size);   // raid10.c:115
}
```

`struct r10bio` (`drivers/md/raid10.h:114-151`): `devs[]` at offset **72**;
`struct r10dev` = 8 (bio*) + 8 (union ptr) + 8 (sector_t) + 4 (int devnum) + 4 pad = **32 bytes**.
So element size = `72 + 32 * raid_disks`. `NR_RAID_BIOS=256` (`drivers/md/md.h:28`);
the pool pre-allocates 256 elements (`mm/mempool.c:269-278` loop calling
`mempool_kmalloc` → `kmalloc_noprof`, `mm/mempool.c:743-747`).

Call site `setup_conf()` (`raid10.c:3793-3876`): copies check only
(`copies < 2 || copies > mddev->raid_disks`, `raid10.c:3808` — passes for any large
`raid_disks`), then `conf->mirrors = kzalloc_objs(struct raid10_info, mddev->raid_disks + ...)`
(24 B/disk, `raid10.c:3820-3821`), then the pool at `raid10.c:3831`.
Second sink: `raid10_start_reshape()` `create_r10bio_pool(new.raid_disks)` at `raid10.c:4374`.

### 1.4 WARN site and exact trigger window

`mm/slub.c:5453-5460` (current tree):

```c
if (WARN_ON_ONCE_GFP(size > KMALLOC_MAX_SIZE, flags))   // mm/slub.c:5459
    return NULL;
```

`KMALLOC_MAX_SIZE = 1UL << (MAX_PAGE_ORDER + PAGE_SHIFT)` (`include/linux/slab.h:667-673`);
default `MAX_PAGE_ORDER=10` (`include/linux/mmzone.h:31`), `PAGE_SHIFT=12` (x86_64 and
arm64-4K) → **4 MiB** (`0x400000`). Crucially the function **returns NULL immediately**:
the pool never attempts 256 large allocations; `mempool_init_node()` fails on the first
element with `-ENOMEM` (`mm/mempool.c:272-276`). So "just over the limit" WARNs safely,
with no guest OOM from the pool itself.

Computed thresholds (verified by calculation; cross-checked against syzbot register
`x19=0x4000a8` in the sample crash):

| raid_disks | r10bio element `72+32N` | >4 MiB? | mirrors `24N` | note |
|---|---|---|---|---|
| 131069 | 4,194,280 | no | 3,145,656 | **avoid**: pool would pre-allocate 256×~4 MiB ≈ 1.07 GiB |
| **131070** | 4,194,312 | **yes (min)** | 3,145,680 | first WARN value |
| **131075 (syzbot repro, `0x20003`)** | **4,194,472 = 0x4000a8** | yes | 3,145,800 | matches crash register |
| 174762 | 5,592,456 | yes | 4,194,288 | last value with mempool stack |
| 174763 | 5,592,488 | yes | 4,194,312 | mirrors `kzalloc_objs` WARNs first (different stack, `raid10.c:3820`) — avoid |

Trigger window for the exact syzbot signature: **131070 ≤ raid_disks ≤ 174762**;
use **131075** (proven repro value). Above ~67M disks `calc_r10bio_size`'s `int`
return would overflow, but unreachable here because the mirrors allocation fails first.

Full chain (all line numbers current tree): `RUN_ARRAY` (`md.c:8540-8541`) →
`do_md_run`/`md_run` → `pers->run` (`md.c:6808`) → `raid10_run` → `setup_conf`
(`raid10.c:3920`, pool at `raid10.c:3831`) → `create_r10bio_pool` (`raid10.c:115`) →
`mempool_create_node_noprof` (`mm/mempool.c:336`) → `mempool_init_node`
(`mm/mempool.c:272`) → `mempool_kmalloc` (`mm/mempool.c:746`) → WARN `mm/slub.c:5459`,
then `md: pers->run() failed ...` (`md.c:6810`). This matches the syzbot sample stack
frame-for-frame. `md_run` only requires a non-empty device list (`md.c:6685-6687`),
so **one** added disk suffices — no need for `raid_disks` real devices.

### 1.5 Residual entry paths (same sink)

- `raid_disks_store()` non-pers branches (`md.c:4463`, `4466`) then `RUN_ARRAY`.
- `update_raid_disks()` when `max_disks==0` (non-persistent/external reshape).
- `super_1_validate()`: `mddev->raid_disks = le32_to_cpu(sb->raid_disks)` unchecked
  (`md.c:2032`); only `max_dev > 1920` is rejected at load (`md.c:1860`). A crafted 1.x
  superblock reaches the same sink on assemble — covered by the raid10-side guard in §2,
  worth a follow-up bound in `super_1_validate()` itself.
- `raid10_start_reshape()` pool creation (`raid10.c:4374`).

## 2. Precedent bounds and proposed fix

### 2.1 What exists today (`mddev->max_disks` assignments — grep of drivers/md)

| Site | `max_disks` | Meaning |
|---|---|---|
| `super_90_validate()` `md.c:1558` | `MD_SB_DISKS` = **27** | 0.90 sb descriptor limit |
| `super_1_validate()` `md.c:2047` | `(4096-256)/2` = **1920** | 1.x sb `max_dev` limit (also enforced `md.c:1860`) |
| `md_set_array_info()` persistent `md.c:7980` | 27 | creates a 0.90 sb (comment `md.c:7925`) |
| `md_clean()` `md.c:7033` | 0 | after stop; also 0 for fresh non-persistent/external |
| `md-cluster.c` | — | no `raid_disks`/`max_disks` references; inherits the above |

Recent precedent (GitHub mirror of torvalds/linux, `drivers/md/md.c` history):
commit `1a33a379` (2026-09-17, Jérémy Jean, applied by Yu Kuai)
*"md: reject v0.90 arrays with too many devices"* added
`sb->raid_disks > MD_SB_DISKS` rejection in `super_90_load()` (`md.c:1410`).
Same author/maintainer pattern: format-derived cap, reject at load/set time.
This bug is the same class on the `SET_ARRAY_INFO` path.

Personality precedents:

- **raid5/6** (`setup_conf`, `raid5.c:7666`): only a *minimum* (`min_raid_disks` 2, or 4
  for level 6, `raid5.c:7661-7664`, `7693-7699` → `ERR_PTR(-EINVAL)`); no maximum.
  Its ctx mempool size does not scale with `raid_disks` (`raid5.c:7950-7964`), so no
  equivalent WARN from `run()` (stripe allocations scale instead). PPL sub-feature caps
  at 64 disks (`raid5-ppl.c:1350-1355`, pr_warn + `-EINVAL`) — personality-local cap precedent.
- **raid1** (`raid1.c:3015`): no bound; `mirrors` is 64 B/disk single allocation
  (`raid1.c:3044-3046`) and r1bio pool scales with `2*raid_disks` (`raid1.c:3054-3055`) —
  same bug class, would WARN via mirrors at ~65k disks. A generic md.c bound protects it too.
- **raid10**: only the `copies` range check (`raid10.c:3808`), no disk-count bound.
- **update_raid_disks()** (`md.c:8068-8070`): the one existing generic bound,
  `raid_disks <= 0 || (mddev->max_disks && raid_disks >= mddev->max_disks)` → `-EINVAL`
  (note `>=`: effective max is `max_disks-1` on the reshape path).

### 2.2 Proposed minimal fix (in order of acceptability)

**Hunk 1 — `md_set_array_info()` (`drivers/md/md.c`, top of non-zero branch, before `md.c:7954`):**
reject `info->raid_disks < 0`, and for persistent arrays `info->raid_disks > MD_SB_DISKS`,
with `-EINVAL` (precedent: `md.c:7942` same function; `md.c:8070` `update_raid_disks`).
Rationale: this path *creates* a 0.90 superblock (`md.c:7925`), whose format limit is
exactly `MD_SB_DISKS=27` — already enforced on the load path by `1a33a379` (`md.c:1410`).
Kills the syzbot repro at the source (repro is persistent). No legitimate array is affected:
a >27-disk persistent 0.90 array cannot be represented on disk anyway.

**Hunk 2 — `raid_disks_store()` (`drivers/md/md.c`, after lock at `md.c:4444`, before branch):**
if `mddev->max_disks && n >= (unsigned int)mddev->max_disks` → `-EINVAL`
(mirrors `update_raid_disks()` semantics at `md.c:8069`; check the unsigned `n` before
assignment to `int`, also closing the >`INT_MAX` wrap). Covers both non-pers branches
(`md.c:4463`/`4466`) when metadata is persistent/1.x. Deliberately no new magic cap when
`max_disks==0` — see hunk 3 — to avoid breaking external/non-persistent arrays >27 disks,
which the `max_disks &&` guard in `update_raid_disks()` intentionally allows.

**Hunk 3 (defense in depth, closes `max_disks==0`/external/super_1/reshape paths) —
raid10 `setup_conf()` (`drivers/md/raid10.c`, after copies check `raid10.c:3808-3812`,
before mirrors alloc) and `raid10_start_reshape()` (`raid10.c:4373`):**
compute the r10bio size with `struct_size()` in `size_t` and reject
`> KMALLOC_MAX_SIZE` (or overflow) with pr_warn + `-EINVAL`
(precedent: PPL cap `raid5-ppl.c:1352-1355`; geometry errors in `setup_conf` already
use preset `-EINVAL` at `raid10.c:3796`, and `raid10_start_reshape` returns `-EINVAL`
for geometry at `raid10.c:4342/4367/4370`). Checking the pool element first also
bounds the 24 B/disk mirrors allocation (131070 disks ⇒ mirrors ≤3.2 MiB < 4 MiB),
so no earlier WARN can fire. If only one hunk is wanted, this is the one that closes
every entry path for this exact stack; hunks 1–2 are the format-correct generic fixes
maintainers already accepted in `1a33a379` style.

Errno choice: `-EINVAL` for all three (invalid user-supplied geometry), matching
`md_set_array_info` (`md.c:7942`), `update_raid_disks` (`md.c:8070`),
`raid_disks_store` reshape branch (`md.c:4452`), and raid5 `setup_conf` (`raid5.c:7698`).
(Pool-allocation failure remains `-ENOMEM` at `raid10.c:3832` — unchanged.)

### 2.3 Mergeability: 4/5

Plus: deterministic syzbot repro (5 crashes, C repro), format-derived bound with a
September-2026 in-tree precedent by the same active md maintainer, no ABI/format break
for any representable array, `-EINVAL` consistent everywhere. Minus one point: where
to put the bound (generic md.c vs raid10-local) is maintainer taste; Yu Kuai may ask to
drop either hunk 1 or hunk 3 as redundant, and `-EINVAL` vs `-ENOMEM` on the pool path
may be bikeshedded. raid1 has the same class bug via a different allocation — a generic
cap for `max_disks==0` non-persistent arrays remains an open design question (intentionally
not proposed here beyond personality guards).

## 3. Duplicate check

- **Syzbot page (fetched 2026-12-10):** Discussions = 1 (the original 2026-12-06 report,
  0 replies); labels: `prio:low` only; no PATCH/AI-patch job listed (only AI cause-bisect
  `c9985a58` → `c2968285` "md/raid10: extend r10bio devs to raid disks", 2021, and a
  security assessment). 5 crashes, all 2026-12-06 on `ci-upstream-gce-arm64`, last seen
  ~3 days before fetch. No fix bisect.
- **Lore/Patchwork:** direct `webfetch` to lore.kernel.org and patchwork.kernel.org was
  blocked by an Anubis bot-wall (and websearch returned HTTP 402), so those indexes could
  not be queried exhaustively from this environment — stated plainly rather than claimed.
  Corroboration via the GitHub mirror commit history for `drivers/md/md.c` (through
  Oct 2026): the only recent `raid_disks`-bound commit is `1a33a379` (super_90 *load*
  path, §2.1) — different entry point, not a duplicate of this fix. Nothing in the local
  tree bounds `md_set_array_info`/`raid_disks_store` (§1), so no equivalent fix has landed.

## 4. CI reproduction (mdadm-less, deterministic)

Config: `CONFIG_BLK_DEV_MD=y` (`drivers/md/Kconfig:15`), `CONFIG_MD_RAID10=y`
(`drivers/md/Kconfig:146`), `CONFIG_BLK_DEV_LOOP=y`; 4K pages / no
`CONFIG_ARCH_FORCE_MAX_ORDER` (verify in guest `.config` — see arch note). Fresh boot
per run (WARN is `WARN_ON_ONCE_GFP`).

Exact sequence (primary = syzbot C repro, values from the fetched repro):

```c
mknod("./md0", S_IFBLK|0600, makedev(9,0));
fd = open("./md0", O_RDWR);
/* SET_ARRAY_INFO 0x40480923, mdu_array_info_t (18 ints, 72 B) */
info = { .major_version=1, .minor_version=1, .patch_version=0, .ctime=9,
         .level=10, .size=0x2803, .nr_disks=0, .raid_disks=0x20003 /*131075*/,
         .md_minor=0, .not_persistent=0, .state=2,
         .layout=0x10301 /*near=1,far=3,far_offset*/, .chunk_size=0x1000 /*4096*/ };
ioctl(fd, SET_ARRAY_INFO, &info);
/* ADD_NEW_DISK 0x40140921 — one real block device (loop0: major 7 minor 0,
   or ramdisk 1:1 as in the repro); must succeed so md_run's list check passes */
disk = { .number=3, .major=7, .minor=0, .raid_disk=0, .state=6 /*SYNC|ACTIVE*/ };
ioctl(fd, ADD_NEW_DISK, &disk);
ioctl(fd, RUN_ARRAY, 0);   /* 0x400c0930 → triggers/would trigger setup_conf */
```

Loop setup: create a ≥16 MiB backing file, `open("/dev/loop0")` + `LOOP_SET_FD`.
Variant B (sysfs): `SET_ARRAY_INFO` with a sane `raid_disks` first, then
`echo 131075 > /sys/class/block/md0/md/raid_disks` while inactive (hits `md.c:4466`),
then ADD_NEW_DISK + RUN_ARRAY — equivalent, but variant A is the proven repro path.

Expected signature on an unfixed kernel (current tree):

```
WARNING: mm/slub.c:5459 at ___kmalloc_large_node+0x... mm/slub.c:5459
 mempool_kmalloc (mm/mempool.c:746)
 mempool_init_node (mm/mempool.c:272)
 mempool_create_node_noprof (mm/mempool.c:336)
 create_r10bio_pool (drivers/md/raid10.c:115)
 setup_conf (drivers/md/raid10.c:3831)
 raid10_run ... md_run (drivers/md/md.c:6808) ... md_ioctl RUN_ARRAY (md.c:8541)
md: pers->run() failed ...
```

(RUN_ARRAY returns `-ENOMEM`; guest stays alive.)

**Determinism: HIGH (5/5).** Single-threaded ioctl path, no races/timing; allocation
sizes are exact functions of `raid_disks`; WARN fires on the first pool element and
returns NULL immediately, so guest RAM ≥512 MiB is ample (mirrors alloc ≈3.1 MiB).
Caveats: (i) `WARN_ON_ONCE_GFP` — must be a fresh boot with no prior >4 MiB kmalloc WARN;
(ii) do **not** use 131069 (pool would attempt ~1.07 GiB of successful order-10 allocs —
slow/OOM) or >174762 (mirrors alloc WARNs first, wrong signature).

**arm64 vs x86:** the WARN condition is arch-generic (`mm/slub.c:5459`,
`include/linux/slab.h:673`), and both x86_64 and arm64-4K use `PAGE_SHIFT=12`,
`MAX_PAGE_ORDER=10` → 4 MiB (the arm64 sample register `0x4000a8` confirms its guest
is 4K-page). On x86_64 the offsets/addresses differ but the `mm/slub.c:5459` line and
stack are identical. An arm64 16K/64K-page kernel would raise the threshold to
16/64 MiB — 131075 would then not WARN and would attempt a ~1 GiB pool; CI should
pin x86_64 (or arm64-4K) and assert `PAGE_SIZE==4096` in the guest.

## Summary

Unbounded `raid_disks` via `SET_ARRAY_INFO` (`md.c:7962`) reaches raid10's per-element
pool allocation; at 131075 disks the element is 4,194,472 B > `KMALLOC_MAX_SIZE`,
slub WARNs at `mm/slub.c:5459` and returns NULL safely. Fix: bound persistent
`SET_ARRAY_INFO` to `MD_SB_DISKS=27` (`-EINVAL`, per `1a33a379` precedent), enforce
existing `max_disks` in `raid_disks_store`, and guard r10bio size in raid10
`setup_conf`/`raid10_start_reshape`. No duplicate patch found (syzbot: report only).
CI repro is deterministic on x86_64 with the exact syzbot values.
