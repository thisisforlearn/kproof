# Verification: residual raid_disks sinks after Chandradhar v5 + Aibing raid1 + Shuai raid10 v2

- Date: 2026-12-11. Kernel read-only: `D:\bugs-in-linux\linux`
  (HEAD `36727e33dc6a`, 2026-12-07 per `findings3/raid10-fix.md:7` — predates
  all three patches below; every sink re-read in-tree for this file).
- Priors read first: `findings3/md-hunt.md` (Candidates 1–6),
  `findings3/raid10-fix.md` (Shuai v1 duplicate analysis),
  `findings2/raid10-bound.md` (syzbot repro arithmetic).
- Method: lore.kernel.org is Anubis-walled from here (tried direct + raw,
  HTTP 200 challenge page); websearch returns HTTP 402 (as in priors).
  The same mail is fetchable read-only via the MARC `linux-raid` mirror;
  all diffs below were read there in full. `git.kernel.org` (md for-next
  branch check) is also Anubis-walled, so "Applied" status rests on the
  maintainer's MARC replies, stated plainly where it matters.
- **Verdict: NOT a total DROP.** Raid1 (Candidates 1, 3, 6) and the raid10
  pool sink are covered by patches Applied/accepted today. Two sinks
  remain genuinely uncovered: **raid5 `disks` kzalloc** and **raid10
  `mirrors`/`mirrors_new` kzalloc_objs** (the latter already flagged by
  sashiko-bot on Shuai v2 today, unfixed). Re-scoped score in §6.

## 1. Duplicate check (decisive): what landed / is pending, and its exact scope

### 1.1 Chandradhar Kumar v5 (2026-11-17) — Yu Kuai "Applied" 2026-12-11

Series: `[PATCH v5 0/3] md: enforce MD_SB_DISKS bounds across v0.90
superblock paths`, Message-IDs `20261117092053.10884-1..4-…@gmail.com`.
Yu Kuai replied **"Applied"** on the cover letter 2026-12-11 09:32
(MARC `m=179698156752916`). "Applied" = queued in the md maintainer tree;
not in torvalds/linux as of this fetch (local Dec-07 tree still has every
sink below unbounded, re-verified §3). Diffs read in full:

- **1/3** (`m=179491066807520`): `super_90_load/validate/sync` only —
  `this_disk.number`, pre-reshape count `(s64)raid_disks-(s32)delta_disks`
  ∈ [1,27], active/sync `raid_disk < 27`, `desc_nr` bounds in
  `super_90_sync`. (The `sb->raid_disks > MD_SB_DISKS` load reject itself
  is already in-tree, commit `1a33a379`, `md.c:1410`.)
- **2/3** (`m=179491068507547`): `metadata_store()` + `md_set_array_info()`.
  Non-zero branch: reject `raid_disks < 0 || (!not_persistent &&
  raid_disks > MD_SB_DISKS)`; `max_disks = persistent ? 27 : 0` explicit
  in both branches. `raid_disks==0` (assemble) branch: validates only the
  *existing* `mddev->raid_disks`/pre-reshape count when
  `!not_persistent && major_version==0`; sets
  `max_disks = persistent && major==0 ? 27 : 0`.
- **3/3** (`m=179491069307560`): `raid_disks_store()` rejects `n > INT_MAX`
  (closes the unsigned→int wrap at `md.c:4466`), then pre-branch:
  `(max_disks && n > max_disks) || (persistent && major_version==0 &&
  n > MD_SB_DISKS)` → `-EINVAL`. `slot_store()` analogous (`-ENOSPC`).

Scope limits that matter for §2: everything is conditioned on
`persistent`/`major_version==0`/`max_disks!=0`. A **non-persistent**
array (`not_persistent=1`, `max_disks` forced to 0 by 2/3 itself) passes
2/3 and 3/3 with any positive `raid_disks`; a crafted **1.x** superblock
never passes through these stores at all (§3.5). Deliberate: the series
never invents a cap for `max_disks==0` — that is the gap the
personality guards exist to fill. Note also `n > max_disks` (3/3) vs the
pre-existing `>= max_disks` in `update_raid_disks()` (`md.c:8069`):
inactive stores of exactly `max_disks` are now admitted, running ones
still rejected — pre-existing inconsistency, personalities must not
rely on the store alone.

URLs: cover https://marc.info/?l=linux-raid&m=179491065707508&w=2 ·
1/3 https://marc.info/?l=linux-raid&m=179491066807520&w=2 ·
2/3 https://marc.info/?l=linux-raid&m=179491068507547&w=2 ·
3/3 https://marc.info/?l=linux-raid&m=179491069307560&w=2 ·
Yu "Applied" https://marc.info/?l=linux-raid&m=179698156752916&w=2

### 1.2 Aibing Chen raid1 v2 (2026-11-18) — Yu Kuai "Applied" 2026-12-11

`[PATCH v2] md/raid1: reject oversized raid_disks values`
(`m=179499318214785`, diff read in full). One file, `raid1.c`, +18:

```c
static int raid1_max_disks(void)
{
	return KMALLOC_MAX_SIZE /
		(2 * max(sizeof(struct resync_pages), sizeof(struct raid1_info)));
}
/* raid1_run(): */  if (raid_disks <= 0 || raid_disks > raid1_max_disks())
			return -EINVAL;
/* raid1_reshape(): */ raid_disks = mddev->raid_disks + mddev->delta_disks;
			if (raid_disks <= 0 || raid_disks > raid1_max_disks())
				return -EINVAL;
```

Yu Kuai replied **"Applied"** 2026-12-11 09:33
(`m=179698162852959`). This is the personality-local, sink-derived-cap
placement: checked at `raid1_run` (covers `setup_conf`, its only
production caller — `raid1_takeover` calls `setup_conf` directly but
only at `raid_disks==2`, `raid1.c:3396`) and at `raid1_reshape` (covers
the running-array path that never re-enters `raid1_run`). It supersedes
Gowtham Bhushan's `RAID1_MAX_DISKS=1920` in `setup_conf` only
(`m=179333502677272`), on which Yu himself noted 2026-11-06
(`m=179392931915972`): *"There is still the same kmalloc in
raid1_reshape()"* — no Applied reply to Gowtham's patch was found.

URL: https://marc.info/?l=linux-raid&m=179499318214785&w=2 ·
Applied: https://marc.info/?l=linux-raid&m=179698162852959&w=2

### 1.3 Shuai Liu raid10 v2 (2026-12-11) — pool covered, mirrors not

v1 (2026-12-09, `m=179677742983710`) was accepted by Yu Kuai 2026-12-11
(`m=179696532139576`: *"Changes looks fine, but please update
`calc_r10bio_size()` to return `size_t`"*). **v2 posted today**
2026-12-11 10:29 (`m=179698501255870`, diff read in full): exactly that
nit — `calc_r10bio_size()` → `size_t`, reused in `create_r10bio_pool()`
and `alloc_r10bio()`; guard unchanged:

```c
if (size > KMALLOC_MAX_SIZE)
	return NULL;
```

No Yu reply to v2 found as of fetch. Critically, sashiko-bot reviewed
v2 **today** 11:03 (`m=179698698757768`, [Medium]): *"setup_conf()
allocates conf->mirrors via kzalloc_objs() … before calling
create_r10bio_pool(). … Checking the limits before both mirror
allocations would fix it"* — i.e. the `findings3/raid10-fix.md` §3.1
residual, independently re-derived by the bot, explicitly includes
`raid10_check_reshape()`'s `mirrors_new`. No v3/amendment fetched.

URLs: v1 https://marc.info/?l=linux-raid&m=179677742983710&w=2 ·
Yu accept https://marc.info/?l=linux-raid&m=179696532139576&w=2 ·
v2 https://marc.info/?l=linux-raid&m=179698501255870&w=2 ·
sashiko https://marc.info/?l=linux-raid&m=179698698757768&w=2

### 1.4 Considered and not applied: Ran Hongyun `md_run` 253-cap

`[PATCH] md: validate raid_disks range before loading personality`
(2026-11-09, `m=179419352297445`): single choke point in `md_run()`,
`raid_disks > MAX_RAID_DEVICES (253)` → `-EINVAL`. sashiko [High]
(`m=179419433297941`, read in full): breaks valid native arrays >253
(sb1 supports 1920, `md.c:2047`), breaks `raid6_takeover` at 254
(`raid5.c:9140-9141` allows 253→254), misses online reshape
(`update_raid_disks` never re-enters `md_run`) and unchecked
`delta_disks`. No Yu "Applied" reply found; today's Applied replies
went to the per-personality/store placements instead. **Do not propose
a bare common-entry `md_run` cap** — it is both incomplete (reshape,
delta) and ABI-breaking (>253 legit arrays).

### 1.5 Coverage matrix (landed/pending patches × prior candidates)

| Prior sink (md-hunt) | Chandradhar v5 | Aibing raid1 | Shuai v2 | Verdict |
|---|---|---|---|---|
| C1 raid1 mirrors `raid1.c:3044`, N=65537 | persistent SET only | **run-gate, all entries** | — | **DROP** |
| C3 raid1 reshape pool `raid1.c:3331`, N=262140 | `max_disks!=0`/persistent stores only | **reshape-gate, all entries** | — | **DROP** |
| C6 raid1 resync `raid1.c:181`, N=15421 | — | **cap sized by this alloc** | — | **DROP** |
| raid10 pool `raid10.c:3831/4374`, N≥131070 | persistent SET only | — | **helper guard** | **DROP** (pool) |
| C2 raid5 disks `raid5.c:7768`, N=174763 | persistent SET / bounded stores only | — | — | **RESIDUAL (§3.1)** |
| C4 raid10 `mirrors_new` `raid10.c:4247`, N=174763 | `max_disks!=0` stores only | — | pool only, runs *after* | **RESIDUAL (§3.2)** |
| raid10 setup mirrors `raid10.c:3820`, N=174763 | persistent SET only | — | pool only, runs *after* | **RESIDUAL (§3.2)** |
| C5 sb1 `raid_disks` `md.c:2032` | **no sb1 check** | raid1 sinks gated | raid10 pool gated | **RESIDUAL entry (§3.3)** |

## 2. Corrections to prior findings (evidence over transcription)

1. `struct raid1_info` is **32 B** (ptr + 3×`sector_t`,
   `raid1.h:41-50`) — `md-hunt` correct, `raid10-fix.md` §2.4's
   "24 B / 48·N / N≥87382" is wrong. Mirrors = 64·N, first >4 MiB at
   N=65537 (64·65537 = 4,194,368; N=65536 is exactly 4 MiB, passes).
2. `offsetof(struct r1bio, bios[])` is **80**, not 72 (layout
   `raid1.h:126-158`: …`retry_list` ends at 72, `behind_master_bio`
   72–79, `bios` at 80). Element = 80+16N; threshold unchanged by
   coincidence: N=262139 → exactly 4,194,304 (passes), N=**262140** →
   4,194,320 (WARNs). `md-hunt`'s 4,194,312 used the wrong offset.
3. `md-hunt` C1/C2 sketches used `not_persistent=0` — post-Chandradhar
   2/3 those exact variants die at `SET_ARRAY_INFO` with `-EINVAL`
   (>27). Residual repros must flip to `not_persistent=1` (or sb1 /
   inactive-store-on-`max_disks==0`). The sinks are uncovered; the
   original sketch text is not.
4. `raid10_check_reshape` count semantics: at check time
   `mddev->raid_disks` is still the *old* count and
   `delta_disks = new − old` (`md.c:8085`), so
   `raid_disks + delta_disks` at `raid10.c:4247` = **new N**. Trigger
   new N=174763 is correct as claimed.
5. Raid5 `resize_stripes` disks alloc (`raid5.c:2626`) is **shadowed**
   in reshape: Step 1 `kmem_cache_create(struct_size_t(stripe_head,
   dev, newsize))` (`raid5.c:2557-2559`) runs first and fails cleanly
   (`-ENOMEM`, no `WARN_ON_ONCE_GFP` signature) for huge `newsize`.
   Not claimed as an independent WARN sink below; guarded anyway in §4.

## 3. Residual sinks re-verified in current tree

Common WARN site (all cases): `mm/slub.c:5459`
`WARN_ON_ONCE_GFP(size > KMALLOC_MAX_SIZE, flags)` in
`___kmalloc_large_node()` (`mm/slub.c:5453-5460`), returns NULL
immediately. `KMALLOC_MAX_SIZE = 1UL << (MAX_PAGE_ORDER + PAGE_SHIFT)`
(`include/linux/slab.h:667-673`) = **4 MiB** on 4K-page x86_64
(default `MAX_PAGE_ORDER=10`). All thresholds below pin 4K pages;
16K/64K-page kernels scale them ×4/×16 (Aibing's cap formula is
page-size-derived and survives this; fixed numbers do not).

Entry gates today (complete `max_disks` assignments: `md.c:1558`=27
super_90, `md.c:2047`=1920 super_1, `md.c:7033`=0 `md_clean`,
`md.c:7980`=27 persistent SET): `md_set_array_info()` assigns
`mddev->raid_disks = info->raid_disks` unchecked (`md.c:7962`, user
`int`, `md_u.h:84`); `raid_disks_store` inactive/reshape branches
assign unchecked (`md.c:4463`, `md.c:4466`, `unsigned int n` →
wrap >INT_MAX); running path goes through `update_raid_disks()`
whose bound `(max_disks && raid_disks >= max_disks)` (`md.c:8068-8070`)
is inert when `max_disks==0`. Chandradhar v5 narrows but, per §1.5,
does not close the `max_disks==0` / sb1 routes.

### 3.1 RESIDUAL-1 — raid5 `setup_conf` disks kzalloc (`raid5.c:7768`)

Arithmetic: `struct disk_info` = 3 pointers = **24 B** (`raid5.h:471-475`).
`conf->disks = kzalloc_objs(struct disk_info, max_disks)` at
`raid5.c:7768`, where `max_disks = max(raid_disks, previous_raid_disks)`
(`raid5.c:7761-7766`; plain start: previous = raid_disks). Only
validation is a *minimum* (`raid5.c:7693-7699`, 2 or 4 for level 6).
First >4 MiB: **N=174763** (24·174763 = 4,194,312; N=174762 =
4,194,288 passes the alloc then enters the per-disk `alloc_page`
loop at `raid5.c:7773-7777` — ~700 MiB of page allocs, wrong
signature, avoid in CI). At 174763: WARN `mm/slub.c:5459`, NULL,
`goto abort` with preset `-ENOMEM` (`raid5.c:7676`).

Reachability post-Chandradhar (all synchronous, one loop device):
(a) `SET_ARRAY_INFO` with **`not_persistent=1`**, level 5, layout 0,
chunk 4096, `raid_disks=174763` → `RUN_ARRAY` → `raid5_run` →
`setup_conf` (`raid5.c:8177`). Chandradhar 2/3 rejects only `<0` here
and forces `max_disks=0`.
(b) Inactive sysfs store on a `max_disks==0` non-persistent array
(`md.c:4466`; 3/3 pre-check inert: `max_disks==0`, `persistent==0`),
then RUN — same sink.
(c) Crafted sb1 (§3.3) → assemble → RUN — same sink.
No raid5 personality patch exists (MARC body search
`disk_info KMALLOC_MAX_SIZE` / `raid5 oversized raid_disks`: newest
hits are Ran's generic patch and syzbot reports; no raid5 cap patch).

Not residual: `raid5_check_reshape`→`resize_stripes` disks alloc
(`raid5.c:2626`) — shadowed per §2.5; `ctx_pool`/`scribble` scale with
chunk×disks, not raid_disks alone (`md-hunt` checked-negatives stand).

### 3.2 RESIDUAL-2 — raid10 mirrors allocations (`raid10.c:3820`, `4247`)

Arithmetic: `struct raid10_info` = **24 B** (`raid10.h:18-21`).
Pool element (Shuai's guard) = `72 + 32N` (`raid10.h:114-151`,
`raid10.c:106-116`), first >4 MiB at **N=131070**. Mirrors = 24·count,
first >4 MiB at **count=174763** (4,194,312 B) — *after* the pool
threshold, so Shuai v2 covers the window 131070 ≤ N ≤ 174762
(mirrors ≤4,194,288 there) and is unreachable-by-design above it
because mirrors allocate **first**:

- **Setup** (`raid10.c:3820-3821`): `kzalloc_objs(raid10_info,
  mddev->raid_disks + max(0, -mddev->delta_disks))` precedes
  `create_r10bio_pool()` (`raid10.c:3831`). Plain trigger:
  `raid_disks=174763`, `delta_disks=0`, via non-persistent
  `SET_ARRAY_INFO` (Chandradhar-inert) or sb1: WARN at `mm/slub.c:5459`
  with a `setup_conf`-direct stack, never reaching Shuai's guard.
  Delta variant: sb1 `delta_disks` ≪ 0 inflates the count above
  `raid_disks` itself (`raid10.c:3729` geo_old likewise) — a
  pool-size-only pre-check does **not** bound this count; the fix in
  §4 checks the count explicitly.
- **Reshape check** (`raid10.c:4246-4248`): `mirrors_new =
  kzalloc_objs(raid10_info, mddev->raid_disks + mddev->delta_disks)`
  (= new N, §2.4), inside `raid10_check_reshape()` (`.check_reshape`,
  `raid10.c:5078`), called from
  `update_raid_disks()` (`md.c:8091`) *before* `raid10_start_reshape()`
  ever creates the (guarded) pool (`raid10.c:4374`). Trigger: new
  **N=174763** on a running non-persistent raid10 (`max_disks==0`:
  Chandradhar 3/3 and `update_raid_disks` both inert). Gates before
  the alloc that a sane start satisfies: far-mode reject
  (`raid10.c:4221`), copies unchanged (`4228-4230`),
  `array_sectors & chunk_mask == 0` (`4235`), `enough()` (`4239`).
  No spares needed — fires before the `spares >= delta_disks` check
  (`raid10.c:4369`), unlike the pool sink it precedes.

### 3.3 RESIDUAL-3 — crafted 1.x superblock entry (`md.c:2032`, `2073`)

`super_1_load()` rejects only `max_dev > 1920` (`md.c:1860`);
`super_1_validate()` then copies `mddev->raid_disks =
le32_to_cpu(sb->raid_disks)` unchecked (`md.c:2032`) and sets
`max_disks=1920` (`md.c:2047`) — the cap is applied to device *slots*,
never compared against `raid_disks`. With `MD_FEATURE_RESHAPE_ACTIVE`,
`mddev->delta_disks = le32_to_cpu(sb->delta_disks)` unchecked
(`md.c:2073`). Checksum is a plain sum (`calc_sb_1_csum`,
`md.c:1795-1815`), forgeable in a guest harness. Contrast 0.90:
load-side bound since `1a33a379` (`md.c:1410`), extended by
Chandradhar 1/3 — **no equivalent sb1 patch exists** in any series §1.

Sink coverage via sb1 today: raid1 → gated by Aibing (run/reshape);
raid10 pool → gated by Shuai (131070…174762 window); raid10 mirrors
(≥174763) → **open**; raid5 → **open** (§3.1c). Negative/huge
`raid_disks` (>INT_MAX wraps to negative) is mostly caught downstream
(raid5 min check `raid5.c:7694`, raid10 copies check
`raid10.c:3808`, Aibing `<=0`), so state the residual precisely:
*positive* `raid_disks ∈ [174763, INT_MAX]` (raid5/raid10-mirrors) and
negative-`delta_disks` count inflation (raid10 setup mirrors;
raid5 previous-count is partly pre-gated by the inconsistent-reshape
abort at `raid5.c:8155-8165` when `reshape_position==MaxSector`).
External-metadata re-read (`md.c:10899-10903` → `update_raid_disks` at `md.c:10900`
`update_raid_disks(mddev, sb->raid_disks)`, `max_disks==0`) inherits
§3.2's reshape sink; needs mdmon/cluster harness, not a primary CI case.

### 3.4 Dropped sinks — verification notes (why DROP is justified)

- **Raid1 mirrors/pool/resync (C1/C3/C6):** Aibing cap on 4K =
  4194304/(2·max(136,32)) = **15420**. At cap: mirrors 64·15420 =
  986,880 B; r1bio element 80+16·15420 = 246,800 B; resync alloc
  272·15420 = 4,194,240 B ≤ 4 MiB — every sink bounded with margin,
  on all page sizes (64K: `resync_pages`=16 B, `raid1_info`=32 B,
  cap=1,048,576, mirrors exactly ≤64 MiB — sashiko's v1 [Medium] on
  the 64K mirrors hole is precisely what v2's `max()` fixes).
  Entry-independent: run-gate precedes `setup_conf` (`raid1.c:3177`),
  reshape-gate precedes the pool (`raid1.c:3330`); sb1, non-persistent
  SET, and inactive-store-then-RUN all funnel through one of them.
  Tradeoff accepted by maintainer: legal non-persistent raid1 >
  15420 disks (4K) now `-EINVAL` at RUN instead of running degraded
  until resync WARNs — no representable sb1 array is affected (≤1920).
- **Raid10 pool (syzbot extid):** Shuai v2 guard in
  `create_r10bio_pool()` covers both callers (`setup_conf:3831`,
  `raid10_start_reshape:4374`); `size_t` fixes `alloc_r10bio`
  truncation (`raid10.c:118-124`). Covered for every entry incl. sb1,
  in the window where mirrors don't fire first (§3.2).

## 4. Fix design: minimal complete coverage

Placement philosophy actually applied by the maintainer this week:
format/store bounds in `md.c` for v0.90 (Chandradhar, `-EINVAL`,
self-contained splits, no invented cap for `max_disks==0`);
sink-derived dynamic caps in the personality at its entry points
(Aibing, `-EINVAL`, page-size-relative); sink-helper guard returning
NULL into existing `-ENOMEM` paths (Shuai). A single common-entry cap
was proposed (Ran, `md_run` 253) and drew a [High] review break +
no Applied. **Minimal complete residual fix = 2 personality hunks +
1 optional format hunk**, mirroring those placements exactly:

1. **raid5 (new patch, Aibing-shaped).** In `setup_conf()`, after the
   min-disks check (`raid5.c:7693-7699`), compute
   `prev = (s64)mddev->raid_disks - mddev->delta_disks` (only when
   `reshape_position != MaxSector`, mirroring `raid5.c:7762-7765`)
   and reject `-EINVAL` (pr_warn like the min check) if
   `prev < min_disks || prev > KMALLOC_MAX_SIZE/sizeof(struct disk_info)
   || mddev->raid_disks > KMALLOC_MAX_SIZE/sizeof(struct disk_info)`.
   On 4K the bound is 174762 — every representable array (≤1920 sb1,
   ≤27 sb90) is far below it; takeover callers (2…254 disks) unaffected.
   Using `s64` also closes the `delta_disks==INT_MIN` overflow in the
   existing int subtraction. Defense-in-depth, same patch or follow-up:
   entry check in `resize_stripes()` (`newsize` vs the same bound →
   `-EINVAL`) before `kmem_cache_create` — cheap, protects the
   shadowed `raid5.c:2626` alloc if step ordering ever changes.
2. **raid10 mirrors (amendment on Shuai's thread, not a competing
   patch — sashiko already raised it on v2).** Pre-checks before both
   mirror allocs, returning the paths' existing `-ENOMEM`:
   `setup_conf`: after `err = -ENOMEM` (`raid10.c:3814`), before
   `raid10.c:3820`, reject if `calc_r10bio_size(geo.raid_disks) >
   KMALLOC_MAX_SIZE` **or** the mirrors count
   (`raid_disks + max(0,-delta_disks)`, computed in `s64`) exceeds
   `KMALLOC_MAX_SIZE/sizeof(struct raid10_info)`. Pool-check alone
   suffices for the plain case (element ≤4 MiB ⇒ N≤131069 ⇒ mirrors
   ≤3.1 MiB); the count check covers sb1 negative-delta inflation
   where pool uses the new (small) geometry but mirrors use prev.
   `raid10_check_reshape`: when `delta_disks > 0`, before
   `raid10.c:4246`, reject if `calc_r10bio_size(old+delta) >
   KMALLOC_MAX_SIZE` → `-ENOMEM` (matching `raid10.c:4250`).
3. **(Optional, separate Chandradhar-style patch) sb1 format bound.**
   In `super_1_validate()` before `md.c:2032`: reject
   `sb->raid_disks` ∉ [1, 1920], and under `MD_FEATURE_RESHAPE_ACTIVE`
   reject `(s64)raid_disks - (s32)delta_disks` ∉ [1, 1920] — verbatim
   adaptation of Chandradhar 1/3's super90 logic and the in-tree
   `max_dev` precedent (`md.c:1860`, `2047`; `4096-256)/2` is the
   physical sb1 descriptor limit, so no legit array is affected).
   Not a substitute for hunks 1–2: non-persistent SET/sysfs-inflated
   counts legitimately bypass on-disk format limits, which is exactly
   why the applied patches put sink guards in personalities.

Explicitly not proposed: any new magic cap in `md_set_array_info` /
`raid_disks_store` for `max_disks==0` (Chandradhar deliberately
declined; Ran's 253 shows the review cost), and any change to
Shuai's `-ENOMEM` semantics.

## 5. CI: mdadm-less guest sequences per residual sink

Common: x86_64, 4K pages (assert `PAGE_SIZE==4096`; fresh boot per
run — `WARN_ON_ONCE_GFP` is once-per-boot), `CONFIG_BLK_DEV_MD=y`,
`CONFIG_MD_RAID5=y`, `CONFIG_MD_RAID10=y`, `CONFIG_BLK_DEV_LOOP=y`
(built-in: busybox initramfs has no module loader). Loop backing:
32 MiB file, `LOOP_SET_FD` on `/dev/loop0` (7:0); `/dev/md0` = makedev(9,0).
Structs/ioctls per `md_u.h` (`mdu_array_info_t` 72 B `:73-104`,
`SET_ARRAY_INFO` `0x40480923` `:46`, `ADD_NEW_DISK` `0x40140921` `:44`,
`RUN_ARRAY` `0x400c0930` `:57`). Nothing allocates at SET/ADD —
`RUN_ARRAY` (`md.c:8540-8541` → `md_run` → `pers->run`) is the trigger
for setup sinks; sysfs write is the trigger for reshape sinks.
Avoid just-below-threshold values (174762/131069/15420/65536) —
successful multi-MiB/pool-prealloc attempts, wrong signature, slow OOM.

**R5-A (raid5 setup, §3.1a) — determinism 5/5.**
```c
info = {level=5, layout=0, chunk_size=4096, size=0x2800,
        raid_disks=174763, not_persistent=1, state=1};
ioctl(fd, SET_ARRAY_INFO, &info);
disk = {number=0, major=7, minor=0, raid_disk=0, state=6};
ioctl(fd, ADD_NEW_DISK, &disk);
ioctl(fd, RUN_ARRAY, 0);
```
Expected (current tree; also with Chandradhar+Shuai applied):
`WARNING: mm/slub.c:5459 at ___kmalloc_large_node … setup_conf
(drivers/md/raid5.c:7768) ← raid5_run ← md_run (md.c:6808)`,
`RUN_ARRAY` → `-ENOMEM`, guest alive. With §4.1: `-EINVAL` at RUN, no
WARNING. Negative control: same with `not_persistent=0` must die at
SET_ARRAY_INFO `-EINVAL` post-Chandradhar (proves the flip was needed).

**R5-B (raid5 via sb1, §3.1c/§3.3) — determinism 4/5** (sb crafting).
Prefill loop backing sector 0 with a 4 KiB sb1 (minor_version 0 ⇒
`sb_start=0`, `md.c:1839-1841`): `magic=0xa92b4efc`, `major=1`,
`max_dev=64`, `super_offset=0`, `level=5`, `chunksize=8`,
`raid_disks=174763`, `size`/`data_size` ≥10 within backing,
`data_offset` past sb, `dev_number=0`, `dev_roles[0]=0` (active),
`sb_csum` = sum per `md.c:1795-1815` (csum field zeroed). Then
`SET_ARRAY_INFO{raid_disks=0, major_version=1}`, `ADD_NEW_DISK(loop0)`,
`RUN_ARRAY`. Same `mm/slub.c:5459` signature via `raid5.c:7768`
(keep `delta_disks=0`, no `RESHAPE_ACTIVE`, so the
`raid5.c:8155` inconsistency abort stays out of the way).
Post-§4.3: assemble rejects `-EINVAL`; post-§4.1 alone: RUN `-EINVAL`.

**R10-A (raid10 setup mirrors, §3.2) — determinism 5/5.**
```c
info = {level=10, layout=0x10301, chunk_size=4096, size=0x2803,
        raid_disks=174763, not_persistent=1, state=2};
ioctl(fd, SET_ARRAY_INFO, &info);
disk = {number=3, major=7, minor=0, raid_disk=0, state=6};
ioctl(fd, ADD_NEW_DISK, &disk);
ioctl(fd, RUN_ARRAY, 0);
```
Expected (current tree **and with Shuai v2 applied** — the regression
this sink exists to catch): `WARNING: mm/slub.c:5459 …
setup_conf (drivers/md/raid10.c:3820)` direct `kzalloc_objs` stack
(**not** the `mempool_init_node`/`create_r10bio_pool:3831` stack —
that stack at N=131075 is the covered pool sink, use as a
negative control: no WARNING post-Shuai). RUN → `-ENOMEM`.
Post-§4.2: `-ENOMEM`, no WARNING.

**R10-B (raid10 mirrors_new reshape, §3.2) — determinism 3/5**
(running-array setup; clean state, no IO ⇒ effectively synchronous).
Create sane non-persistent raid10 first: level 10, `raid_disks=2`,
layout near=2/far=1 (`0x102`, encoding `raid10.c:3749-3751`),
chunk 4096, `not_persistent=1`, clean state; add loop0+loop1 both
`state=6` in-sync; `RUN_ARRAY`. Then:
```sh
echo 174763 > /sys/class/block/md0/md/raid_disks
```
Path: `raid_disks_store` (`md.c:4447`) → `update_raid_disks`
(`max_disks==0`, inert) → `raid10_check_reshape` gates
(`raid10.c:4221-4240`, satisfied by the sane start) →
`kzalloc_objs` at `raid10.c:4247`. Expected: `WARNING mm/slub.c:5459`
via `raid10_check_reshape ← update_raid_disks (md.c:8091) ←
raid_disks_store`, store returns `-ENOMEM`, array stays up at old
geometry. Post-§4.2: store `-ENOMEM`, no WARNING. (With Shuai v2
alone: still WARNs — pool creation at `raid10.c:4374` is never reached.)

**Dropped-sink negative controls (cheap, assert no WARNING):**
raid1 `raid_disks=65537` non-persistent SET+RUN → post-Aibing
`-EINVAL` at `raid1_run`; raid1 reshape `echo 262140` on running
non-persistent raid1 → `-EINVAL` at `raid1_reshape`; raid1 resync
attempt at 15421 never RUNs (cap). Raid10 pool at 131075 → `-ENOMEM`
no WARNING post-Shuai (above). Persistent SETs (>27) → `-EINVAL` at
SET post-Chandradhar. If any control WARNs, the corresponding Applied
patch is not in the tested kernel — that is the test.

## 6. Ranking / score

| # | residual | trigger | entry | determinism | mergeability |
|---|---|---|---|---|---|
| 1 | raid5 disks `raid5.c:7768` | 174763 | non-per SET / sb1 | 5/5 (4/5 sb1) | 4/5 |
| 2 | raid10 mirrors_new `raid10.c:4247` | new N=174763 | sysfs reshape, max=0 | 3/5 | 3/5 |
| 3 | raid10 setup mirrors `raid10.c:3820` | 174763 | non-per SET / sb1 | 5/5 | 3/5 (amend Shuai) |
| 4 | sb1 entry `md.c:2032/2073` | as above | crafted sb1 | 4/5 (2/5 delta) | 3/5 (optional) |

Benefit class unchanged and honestly low: deterministic
`WARN_ON_ONCE_GFP` noise (panic_on_warn / syzbot noise) from a
`CAP_SYS_ADMIN` caller or crafted on-disk metadata; no memory
corruption — every oversized alloc returns NULL at `mm/slub.c:5459`.
Mergeability is nevertheless real: Aibing (Applied today) proves the
exact raid5-shaped pattern is maintainer-acceptable, sashiko has
already (today) blessed the raid10-mirrors diagnosis on Shuai's own
thread, and Chandradhar-shows the sb1 hunk is a verbatim format-cap
adaptation. Scores: raid5 patch **4/5** as a standalone new patch;
raid10 amendment **3/5** offered in-thread on Shuai v2 (not a rival
submission); sb1 format patch **3/5** as a separate follow-up.
Resubmitting raid1 or raid10-pool fixes anew: **1/5 — duplicates of
Applied/accepted patches, do not.**

## Summary

Duplicate check decisive: Chandradhar v5 (Applied today) bounds only
persistent v0.90 config/store paths; Aibing raid1 v2 (Applied today)
closes all raid1 sinks via a `KMALLOC_MAX_SIZE`-derived cap in
`raid1_run`/`raid1_reshape`; Shuai raid10 v2 (pending Yu reply)
closes the r10bio pool via a sink-helper guard. Dropped with URLs:
raid1 mirrors/reshape/resync and the raid10 pool. Residual and
re-verified in-tree: raid5 `disks` kzalloc at N=174763
(`raid5.c:7768`, non-persistent SET or crafted sb1) and raid10
mirrors/mirrors_new WARNs at count 174763 (`raid10.c:3820`/`4247`,
before Shuai's pool guard — sashiko-flagged on v2 today), plus the
unchecked sb1 `raid_disks`/`delta_disks` entry (`md.c:2032`/`2073`).
Minimal fix mirrors the applied placements: Aibing-shaped raid5 cap,
in-thread raid10 pre-checks, optional sb1 format bound — no new
common-entry magic cap (Ran 253 precedent). CI triggers are
synchronous ioctls/sysfs writes with the exact `mm/slub.c:5459`
signature per sink above.
