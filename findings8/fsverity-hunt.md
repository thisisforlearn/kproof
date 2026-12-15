# fsverity hunt — fs/verity/ only

Date: 2026-12-15. Kernel tree read-only at `linux/`; no build/run, no patch
submitted. Scope audited line-by-line: `enable.c`, `measure.c`,
`read_metadata.c`, `open.c`, `verify.c`, `pagecache.c`, `hash_algs.c`,
`signature.c`, `init.c`, `fsverity_private.h`. Filesystem callers
(ext4/f2fs/btrfs/iomap) were read only to judge reachability, not as findings.

Bottom line: **no confirmed mergeable, unsubmitted bug found.** Four
candidates survived first read; all four collapse on reachability or are a
documented upstream trade-off. Top score is 2/5. Nothing below should be
sent without re-running the duplicate gate (see §1).

## 1. Duplicate gate (HARD GATE)

| Source | Result |
|---|---|
| syzbot dashboard, subsystem page `https://syzkaller.appspot.com/upstream/s/fsverity` (fetched 2026-12-15) | **0 open** fsverity-subsystem bugs; 1 fixed: "WARNING in __kernel_read (2)", extid `51177e4144d764827c45`, fixed 2023-06-08 by commit `04839139213cf60d4c5fc792214a08830e294ff8` ("fsverity: reject FS_IOC_ENABLE_VERITY on mode 3 fds"). That fix is present in-tree (`enable.c:374-375`, plus the `FMODE_READ` checks in `measure.c:41-42` / `read_metadata.c:176-177`). Any mode-3-fd variant is a dupe — dropped. |
| lore.kernel.org (`/all/?q=fsverity`) | **Blocked**: Anubis bot-wall (curl and webfetch both get the proof-of-work page). |
| PatchWork (kernel.org API/web) | **Blocked**: same Anubis wall. |
| websearch tool | **Blocked**: HTTP 402. |

**Duplicate status: UNVERIFIED** (lore/PatchWork unreachable; syzbot verified
clean). Per instructions this is recorded, not treated as "no dupe".

## 2. Candidates examined (all dropped)

Scores are overall mergeability /5, folding in QEMU proof feasibility.

### C1 — `fsverity_readahead()` nr_pages==0 underflow — 1.5/5, DROP (unreachable)

`fs/verity/verify.c:52-75`:

```c
void fsverity_readahead(struct fsverity_info *vi, pgoff_t index,
			unsigned long nr_pages)
{
	...
	u64 end_hidx =
		(((u64)index + nr_pages) << params->log_blocks_per_page) - 1;
	...
	inode->i_sb->s_vop->readahead_merkle_tree(
		inode, start_idx, end_idx - start_idx + 1);
```

With `nr_pages==0 && index==0`, `end_hidx` wraps to `U64_MAX`, the level
loop computes a bogus huge `end_idx`, and
`end_idx - start_idx + 1` (line 75) can wrap to a small/huge unsigned count
handed to `->readahead_merkle_tree` (generic impl:
`pagecache.c:42-58`, `page_cache_ra_unbounded`).

Why dropped — no ioctl/userspace trigger exists:

- `fsverity_readahead` is not an ioctl; it is called from FS readpage paths.
  Reachability spot-check of all in-tree callers: ext4 `readpage.c:338,354`
  passes `folio_nr_pages(folio)` (>=1) or `readahead_count(rac)` guarded by
  `readahead_index(rac) < DIV_ROUND_UP(i_size, PAGE_SIZE)`; f2fs mirrors this;
  iomap `buffered-io.c:748-749` guards `iter.pos < i_size_read()` and passes
  `readahead_count(rac)` for a non-empty window. A zero-page readahead at
  index 0 is not producible from `read(2)`/`mmap` fault paths.
- A defensive `if (!nr_pages) return;` would be a one-liner, but with no
  reachable caller Eric Biggers would (rightly) ask for the reproducer.
- QEMU proof feasibility: 1/5. Proving it needs an artificial in-kernel
  caller (new test module/KUnit calling the exported symbol with `nr_pages=0`
  on a verity inode) — effort high, and it would prove only the hypothetical.

### C2 — BPF kfunc `bpf_get_fsverity_digest` lacks the `FMODE_READ` check — 2/5, DROP (privileged-only, likely intentional)

`fs/verity/measure.c:41-42` (ioctl) rejects `!(filp->f_mode & FMODE_READ)`
with `-EBADF`, explicitly to keep mode-3/write-only fds from obtaining a
digest without LSM read checks. The BPF kfunc at `measure.c:131-173` has no
equivalent check: it validates dynptr size/alignment (141-149), fetches
`vi` (151-153), bounds-checks `out_digest_sz` (157-159), then copies the
digest (165-170).

Hypothetical trigger: an LSM BPF program attached at `lsm/file_open`
receives a write-only or mode-3 `struct file` for a verity file and calls
`bpf_get_fsverity_digest()`, harvesting the digest into a map/global.

Why dropped:

- `bpf_get_fsverity_digest_filter()` (`measure.c:181-188`) only allows
  attachment from `BPF_PROG_TYPE_LSM` programs, which require
  `CAP_BPF`/root to load. The digest would go to the already-privileged
  program author, not to the unprivileged opener — no privilege boundary is
  crossed. Contrast the ioctl check, whose fd is supplied by the unprivileged
  caller themselves.
- Adding `FMODE_READ` parity might actually break legitimate LSM use (an
  LSM file_open hook may legitimately want the digest on a write-open
  attempt in order to deny it), so this is plausibly a deliberate difference.
- QEMU proof feasibility: 2/5. Needs `CONFIG_BPF_SYSCALL` + LSM enabled,
  a libbpf loader in the guest (model: `tools/testing/selftests/bpf/progs/test_fsverity.c:23-36`),
  a verity-enabled ext4 file, then `open(O_WRONLY)` and observing whether the
  hook fires before fsverity denies the open. Hours of harness work to prove
  a non-boundary.

### C3 — `fsverity_pagecache_read()` possible zero-progress loop — 1/5, DROP (cannot return 0)

`fs/verity/pagecache.c:92-112`: the loop advances by
`n = memcpy_from_file_folio(buf, folio, pos, count)` (line 104) with no
`n==0` break; if `n` were ever 0 with `count>0`, this spins in-kernel.

Why dropped — `n==0` is unreachable given how the folio is obtained:

- Line 99 fetches `read_mapping_folio(mapping, pos >> PAGE_SHIFT)`, i.e. the
  folio *containing* `pos`, so `offset_in_folio(folio, pos) < folio_size(folio)`.
- `memcpy_from_file_folio` (`include/linux/highmem.h:714-730`) returns
  `min(len, folio_size - offset)` (or the page-remainder for partial-kmap
  folios) — both terms are >= 1 when `count > 0` and the offset is in-range.
- Callers pass descriptor-derived `pos` (ext4/f2fs `get_verity_descriptor`),
  bounded by their own checks; a crafted on-disk descriptor can pick a wild
  `pos`, but line 99 then either errors or returns the folio containing that
  page — still `n >= 1` per iteration, and `pos` strictly increases.

A `WARN_ON_ONCE(!n)` would be harmless hardening, not a mergeable bug fix.
QEMU feasibility 1/5: needs a crafted ext4 descriptor image and still cannot
make `n==0`; no observable hang.

### C4 — Enable-time pagecache race (unverified pages served after enable) — 2/5, DROP-KNOWN (documented upstream trade-off)

`fs/verity/enable.c:396-410` comments that the pagecache is **no longer
dropped** after enabling verity, acknowledging: pages used during Merkle
construction can be evicted, re-instantiated by a concurrent read (with
attacker/storage-controlled content), and then — once `S_VERITY` is set —
served from pagecache without ever going through verify (data pages carry no
`PG_checked` equivalent; only hash pages do, `verify.c:102-103`).

Trigger sketch: thread A runs `FS_IOC_ENABLE_VERITY` on a large file;
thread B concurrently `pread`s it to churn/evict pages; the backing store
is flipped between hashing and re-instantiation; after enable completes,
reads hit the poisoned uptodate pages. This is a genuine integrity-window
issue in the abstract.

Why dropped:

- It is **explicitly documented and accepted upstream in the code itself**
  (`enable.c:404-409`: perf cost of invalidation, invalidation didn't fully
  close the race anyway, small files make the window tiny). Re-submitting is
  a likely dupe/wontfix; lore could not be checked (UNVERIFIED, §1) — there
  may well be list discussion of exactly this revert.
- A correct fix is not a one-liner: invalidation must happen after
  `S_VERITY` is set (inside/just after `->end_enable_verity`,
  `enable.c:292-294`) yet readers don't take `inode_lock`, so closing the
  residual race needs real design + maintainer buy-in.
- QEMU proof feasibility: 2/5. Needs a big (hundreds of MB) verity file on
  ext4, concurrent enable + pread loop + memory pressure, and a controlled
  backing-store flip mid-enable (raw block-device write to the data extent,
  or dm-flakey), repeated until the flaky race hits. Doable but timing-flaky;
  the oracle (post-enable read returns flipped bytes instead of `-EIO`)
  is clear when it hits.

## 3. Areas audited and cleared (no bug)

- **ENABLE ioctl parameter validation** (`enable.c:334-394`, `181-226`):
  version/reserved/`is_power_of_2(block_size)`/salt (<=32)/sig
  (<= `FS_VERITY_MAX_SIGNATURE_SIZE`) checked at 343-357 *before* the
  `struct_size()` allocation at 188 (bounded to 16 KiB total). `ilog2`
  truncation of `hash_algorithm` into the `u8` descriptor field (197) is
  harmless: the full `__u32` is validated first via
  `fsverity_init_merkle_tree_params(..., arg->hash_algorithm, ...)` (221-224)
  → `fsverity_get_hash_alg` bounds (`open.c:53-55`, table has only slots
  1-2). `log_blocksize` is range-checked in `open.c:83-89` (>=10,
  <= PAGE_SHIFT, <= `i_blkbits`) and `block_size >= 2*digest_size` at
  `open.c:99-105`. Salt/sig `copy_from_user` lengths are the already-bounded
  sizes; user-pointer TOCTOU only changes bytes, not lengths. `deny_write_access`
  (390) indirectly rejects O_RDWR fds (`-ETXTBSY` when `i_writecount > 0`),
  and existing writers likewise block enable — so `i_size` is stable for
  `build_merkle_tree` (`enable.c:70-179`); the root-hash overflow guard at
  `enable.c:32-33,170-173` covers the FS-bug case.
- **READ_METADATA overflow** (`read_metadata.c:161-209`): `offset + length`
  wrap checked (190-191), `length` clamped to `INT_MAX` (194);
  `fsverity_read_merkle_tree` clamps `end_offset` to `tree_size` (27-29) and
  `retval` cannot exceed the clamped length; `fsverity_read_buffer`
  (91-105) clamps to `src_length`. Descriptor/signature reads go through
  `fsverity_get_descriptor`, which re-validates (see below).
- **MEASURE overflow** (`measure.c:26-72`): user `digest_size` read once via
  `get_user` (55), `-EOVERFLOW` if < actual (57-58), then a fixed-size
  header copy (64) + fixed `digest_size` copy (67). No kernel-side length is
  derived from the user value beyond that check.
- **Crafted-descriptor Merkle OOB** (`open.c`, `verify.c`): descriptor
  validation (`open.c:268-301`) enforces version, reserved-zero, `salt_size`
  <=32, `data_size == i_size`, and `sig_size <= desc_size - sizeof(desc)`
  (no underflow: size pre-checked `sizeof(desc) <= size <= 16384` at
  319-324, and the two-pass read re-checks `res == size` at 334-339).
  Tree topology is fully recomputed from the validated fields
  (`open.c:118-160`): level count capped at `FS_VERITY_MAX_LEVELS` (120-124),
  total blocks capped (149-154), `tree_size`/`tree_pages` derived (159-160),
  verified-bitmap sized from `tree_pages` (235-240) and only reachable when
  `offset <= 1<<23` for sub-page blocks. In `verify_data_block`
  (`verify.c:159-325`), `data_pos >= i_size` short-circuits to the
  past-EOF zero check (197-214); otherwise `hblock_idx`/`hoffset`
  (234-248) are bounded by the topology and the hash copy stays inside the
  mapped block (258-272, 288-303). No crafted `log_blocksize`/
  `hash_algorithm`/`salt_size`/`data_size` combination reaches an
  out-of-page or out-of-bitmap index.
- **Enable/measure lifetime races**: `fsverity_get_info()` gates on
  `S_VERITY` before the rhashtable lookup (so the impl
  `fsverity_info` inserted pre-`S_VERITY` at `enable.c:282` is invisible —
  comment at 274-281 is accurate); removal is RCU-delayed
  (`open.c:437-448`) and only happens at inode cleanup (450-456), while
  ioctl/read callers hold the file (hence inode) reference, anchoring
  `vi` lifetime; the duplicate-insert race in
  `fsverity_ensure_verity_info` is handled at `open.c:402-409`.
  Concurrent enables are serialized by `inode_lock` around
  `begin/end_enable_verity` (`enable.c:234-239,292-320`) plus each FS's
  in-progress flag → `-EBUSY` (spot-checked ext4/f2fs/btrfs). The
  "LSM sig reported after `S_VERITY`" window (`enable.c:303-311`) is
  explicitly tolerated upstream (comment, 304-308) — known, not new.
- **Pending-block kmap hygiene** (`verify.c:327-433`): `num_pending==2`
  implies the salted SHA-256 2x path with the shared initial state passed
  correctly (361-366, cf. lib's salted `sha256_finup_2x` test); failure
  paths leave mappings that both callers (`verify_blocks`:428-432,
  `verify_bio`:469-472) clear LIFO, matching ascend/descend kunmap order in
  `verify_data_block` (error loop 320-323 includes the in-flight level).

## 4. QEMU proof feasibility (for any future attempt)

Verity setup effort is **moderate** and is the main cost for every candidate
above: x86_64 guest, `CONFIG_FS_VERITY=y` (+`EXT4_FS=y` suffices;
`FS_VERITY_BUILTIN_SIGNATURES` only for the signature path), an ext4 image
mounted rw (loop), write file → reopen `O_RDONLY` → `FS_IOC_ENABLE_VERITY`
with a small C/python helper defining `struct fsverity_enable_arg` from
`include/uapi/linux/fsverity.h:19-29`, then `FS_IOC_MEASURE_VERITY` /
`FS_IOC_READ_VERITY_METADATA` as oracles. Estimated: ~1 hour harness for
C2/C3-style checks; C4 additionally needs a large file, memory-pressure
churn and a mid-enable backing-store flip (flaky, multi-run). None of the
candidates justifies that spend: C1/C3 are unreachable, C2 is
privileged-only, C4 is a documented trade-off.

## 5. Verdict

| ID | Site | Score /5 | Disposition |
|---|---|---|---|
| C1 | `verify.c:58-75` readahead `nr_pages==0` | 1.5 | DROP — unreachable from any caller |
| C2 | `measure.c:131-173` BPF kfunc mode check | 2 | DROP — LSM-privileged only, likely intentional |
| C3 | `pagecache.c:95-110` zero-progress loop | 1 | DROP — `n==0` provably unreachable |
| C4 | `enable.c:396-410` enable pagecache race | 2 | DROP-KNOWN — documented upstream trade-off |

No patch recommended for fs/verity at this time. Duplicate status for
lore/PatchWork remains **UNVERIFIED** (Anubis-blocked); syzbot shows no open
fsverity bug and the one historical fix (mode-3 fds) is already in-tree.
