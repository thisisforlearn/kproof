# x86 MM hunt — findings8 (2026-12-15)

Kernel snapshot: `D:\bugs-in-linux\linux` @ `36727e33dc6a` (2026-12-07, single-commit tree).
Scope audited (read-only, exclusive): `arch/x86/mm/ioremap.c`, `arch/x86/mm/pat/memtype.c`,
`arch/x86/mm/pat/memtype_interval.c` (the PAT implementation; no `pat.c` exists in-tree),
`arch/x86/mm/tlb.c`, `arch/x86/mm/pgtable.c`, `arch/x86/mm/pgtable_32.c`,
`arch/x86/mm/init.c`, `arch/x86/mm/init_64.c`, `arch/x86/mm/init_32.c`.
Out-of-scope files were read only to verify caller invariants (marked "reference").
No kernel build/run, no kernel modification. Arithmetic claims below were re-checked with a
userspace simulation (scratch `artifacts/tmp-w8-x86mm/`); no runtime reproducer was executed.

## Duplicate gate (HARD GATE) — status: UNVERIFIED for every finding

Attempted 2026-12-15:

- `websearch` (lore/PatchWork/syzbot queries): failed, HTTP 402 (payment/quota block).
- `lore.kernel.org` search and `patchwork.kernel.org` search/API via webfetch: blocked by
  Anubis bot check ("Making sure you're not a bot!"), no results returned.
- `syzkaller.appspot.com`: dashboard loads, but title query parameters were ignored
  (returned the generic dashboard); a direct subsystem-list fetch
  (`/list?subsystem=mm`) timed out. No targeted title search was obtainable.

Therefore **no finding below is cleared as non-duplicate**. Per instructions they are marked
UNVERIFIED rather than dropped for duplication (no duplicate was confirmed either). Do not
submit any of these without re-running the lore/PatchWork/syzbot search first.

## Score legend

Overall /5 = correctness confidence weighed with proof feasibility (hardware/config
preconditions + how hard a reproducer is). 5 = trivial userspace-triggerable, patch-ready.

---

## F1. TLB broadcast flush mishandles stride > PMD_SHIFT (PUD/P4D): 1GB/512GB range flushes only its first 4K page

- **File:** `arch/x86/mm/tlb.c:508-537` (`broadcast_tlb_flush`), esp. lines 510, 527-532, 536.
- **Score: 3/5** (impact if hit: stale TLB entries = wrong-physical aliasing; proof needs
  INVLPGB hardware + global-ASID assignment + 1G hugetlb, so feasibility is low).
- **Duplicate status: UNVERIFIED** (see gate above).

Code:

```c
bool pmd = info->stride_shift == PMD_SHIFT;              // :510
...
} else do {
    unsigned long nr = 1;                                  // :525
    if (info->stride_shift <= PMD_SHIFT) {                 // :527
        nr = (info->end - addr) >> info->stride_shift;
        nr = clamp_val(nr, 1, invlpgb_count_max);
    }
    invlpgb_flush_user_nr_nosync(kern_pcid(asid), addr, nr, pmd);   // :532
    ...
    addr += nr << info->stride_shift;                      // :536
} while (addr < info->end);
```

For `stride_shift == PUD_SHIFT` (30, from `tlb_get_unmap_shift()` returning `PUD_SHIFT` when
`cleared_puds`, or `flush_tlb_range()` with a 1G hugetlb VMA) and likewise `P4D_SHIFT` (39):

- `pmd` is false, so INVLPGB is issued with `PTE_STRIDE` and `nr = 1` → flushes **one 4K page**
  at `addr`.
- `addr` then advances by the full `1UL << stride_shift` (1GiB / 512GiB), exiting the loop.

Simulated coverage (verified by script): PAGE→4K/4K ✓, PMD→2M/2M ✓, **PUD→4K flushed per
1073741824-byte step ✗, P4D→4K per 549755813888-byte step ✗**.

Why it is not converted to a full flush first: `init_flush_tlb_info()` (`tlb.c:1392-1395`)
only widens to `TLB_FLUSH_ALL` when `(end-start) >> stride_shift > 33`. A single/few-GiB
hugetlb unmap is 1-33 PUD units, so it stays a partial broadcast flush — exactly the broken
case. The non-broadcast path (`flush_tlb_func`, `tlb.c:1242-1259`) is correct because
`INVLPG` on the base address invalidates the whole huge translation.

Precondition chain (all needed): CPU with `X86_FEATURE_INVLPGB` (AMD Zen 5 class),
`CONFIG_BROADCAST_TLB_FLUSH`, mm assigned a global ASID (`consider_global_asid`,
`tlb.c:452-467`, multithreaded mm active on ≥4 CPUs), then a partial unmap/flush of a
1G-hugetlb (or PUD-cleared) range ≤33 units. Result: remote CPUs keep stale translations
for all but the first 4K of that range under that PCID → subsequent access can hit a freed/
repurposed physical page. Same defect applies to the PTI user-PCID flush at `tlb.c:533-534`.

Fix sketch (in `broadcast_tlb_flush`): decompose any `stride_shift > PMD_SHIFT` range into
PMD strides — i.e. iterate with PMD units (`nr = (end-addr) >> PMD_SHIFT`, `pmd = true`,
step `nr << PMD_SHIFT`), or conservatively fall back to the existing full-PCID flush
(`invlpgb_flush_single_pcid_nosync`) whenever `stride_shift > PMD_SHIFT`.

Proof feasibility: code-trace is conclusive; runtime proof needs INVLPGB-capable host/VM,
a process pinned across ≥4 CPUs until `consider_global_asid` fires, a 1G hugetlb mapping,
munmap, remap of the backing with different contents, and a remote-CPU access to a
non-first page of the range. Deterministic observation is racy; a KUnit-style trace test
(counting INVLPGB coverage) is easier than a functional stale-TLB demo.

## F2. `__ioremap_caller` page-align overflow: wrap check misses `PAGE_ALIGN(last_addr+1)`

- **File:** `arch/x86/mm/ioremap.c:198-201,224-226,232-235,292,318`.
- **Score: 3/5** (clear validation hole vs the stated "Don't allow wraparound" intent;
  runtime impact is a leaked PAT reservation on 64-bit / silent truncation on 32-bit,
  both need a driver passing a near-max size).
- **Duplicate status: UNVERIFIED.**

```c
last_addr = phys_addr + size - 1;                    // :199
if (!size || last_addr < phys_addr) return NULL;     // :200-201  (catches phys+size wrap)
...
size = PAGE_ALIGN(last_addr+1) - phys_addr;          // :226  (NOT checked)
...
retval = memtype_reserve(phys_addr, (u64)phys_addr + size, ...);   // :234
```

The check at :200 verifies `phys+size-1` does not wrap, but :226 recomputes the size from
`PAGE_ALIGN(last_addr+1)`, which wraps to 0 whenever `last_addr` is in the final page below
2^64 (including `last_addr == ~0UL`, which passes :200). Verified cases:

- 64-bit, e.g. `phys=0xfee00000`, `size=0xffffffff01200000` → `last_addr=0xffffffffffffffff`
  passes :200; `PAGE_ALIGN(last+1)=0`; new `size=0xffffffff01200000` (huge);
  `phys_addr+size` at :234 wraps to 0. `memtype_reserve` sanitises that exclusive end
  (`pat/memtype.c:535`) to `2^52`, i.e. it reserves `[phys, 2^52)`; `get_vm_area_caller`
  (:292) then fails and the error path calls `memtype_free(phys, phys+size)` (:318) with a
  wrapped end of 0, which `memtype_erase` (`pat/memtype_interval.c:105-117`,
  `entry->start < end` never true) cannot match → **PAT entry leaked** (range stays
  reserved until reboot; see also F3).
- 32-bit: `size` is `unsigned long` while the :226 computation is 64-bit; assigning back
  truncates. Verified: `phys=0xf0000fff, size=0xffffffff` → aligned size `0x100001000`
  truncates to `0x1000`. `memtype_reserve`/`get_vm_area_caller` then succeed on a 4K
  mapping and ioremap returns a silently **truncated** mapping instead of NULL.

Reachable inputs are driver-controlled sizes (PCI BAR/resource sizes, firmware-table
lengths fed to `memremap`/`ioremap_*`); a buggy or malicious-device-derived size near the
wrap boundary should be rejected, not reserved/truncated.

Fix sketch: after computing the inclusive end, reject if aligning overflows, e.g. compute
with `check_add_overflow(last_addr, 1, &end)` / reject `last_addr > ULLONG_MAX - PAGE_SIZE`,
and verify the resulting exclusive end (`phys_addr_aligned + size_new`) does not wrap and
(`resource_size_t`)-fits before :234. On 32-bit, do the size computation in
`resource_size_t` and reject if it exceeds `ULONG_MAX`.

Proof feasibility: userspace arithmetic reproduced above; runtime proof is a small test
module/builtin test calling `ioremap(non-RAM phys, crafted size)` in a VM and checking
(a) NULL return and (b) no new entry in `/sys/kernel/debug/x86/pat_memtype_list`
(debugfs list exists at `pat/memtype.c:1039-1047`) — not executed here (no-build/run rule).

## F3. PAT `memtype_free()` sanitises the exclusive end asymmetrically vs `memtype_reserve()` → exact-match erase fails at mask-boundary ends

- **File:** `arch/x86/mm/pat/memtype.c:529-540` (reserve) vs `:607-630` (free);
  `arch/x86/mm/pat/memtype_interval.c:105-117` (`memtype_erase` exact `start/end` match).
- **Score: 2/5** (logic error is unambiguous, but the triggering end values are narrow;
  impact is a leaked/conflicting PAT interval entry).
- **Duplicate status: UNVERIFIED.**

Reserve (correctly handles exclusive end):

```c
end = sanitize_phys(end - 1) + 1;                    // memtype.c:535
```

Free (masks the exclusive end directly):

```c
start = sanitize_phys(start);                        // memtype.c:615
end   = sanitize_phys(end);                          // memtype.c:616
```

`sanitize_phys` masks with `__PHYSICAL_MASK` (`pat/memtype.c:492-506`; 52-bit mask on
x86-64, `arch/x86/include/asm/page_64_types.h:50`). The two forms differ exactly when the
exclusive end ≡ 0 (mod 2^52) (verified by script): e.g. `end = 1<<52` →
reserve stores `end = 1<<52`, free computes `end = 0`; `end = 1<<63` (decoy-bit form) →
reserve stores `1<<52`, free computes `0`. Free then computes
`pat_pagerange_is_ram(start, 0) == 0` and `memtype_erase(start, 0)` whose
`interval_iter_first(start, end-1=~0UL)` finds the entry but the
`entry->start < end /* 0 */` guard (`memtype_interval.c:109`) rejects it →
`-EINVAL`, entry (and its cache-type reservation) leaked; any later reserve of the same
range conflicts. A legitimate trigger is an ioremap whose aligned end is exactly the top
of the physical mask (device BAR ending at 2^52 on a 52-bit-mask kernel), plus the F2
error path. Free also lacks reserve's `start >= end` validation (memtype.c:536-540 has no
free-side counterpart), so a zero/aliased end flows into the interval tree unchecked.

Fix sketch: mirror reserve in free — `if (!end) return -EINVAL; end = sanitize_phys(end-1)+1;`
then `if (start >= end) return -EINVAL;` — and apply the same pair in
`memtype_free_io` callers' contract documentation.

Proof feasibility: arithmetic verified; runtime proof needs an in-kernel test (the
functions are not exported for modules) reserving/freeing a range ending at
`(1ULL<<52)` and checking the interval tree/debugfs list — feasible as a temporary
builtin test in a dev tree, not executed here.

## F4. (candidate, reachability unverified) `pud_free_pmd_page()` / `pmd_free_pte_page()` free PMD-huge leaves as if they were PTE-table pages

- **File:** `arch/x86/mm/pgtable.c:714-742` (`pud_free_pmd_page`), `:752-765`
  (`pmd_free_pte_page`).
- **Score: 2/5** — missing `pmd_leaf()` guard is plain in the code, but whether a leaf can
  reach these helpers depends on vmalloc's table-retention invariants, which I could not
  prove either way from the in-scope files. Needs maintainer confirmation before submitting.
- **Duplicate status: UNVERIFIED.**

```c
for (i = 0; i < PTRS_PER_PMD; i++) {
    if (!pmd_none(pmd[i])) {                          // pgtable.c:733 — leaf passes too
        pt = page_ptdesc(pmd_page(pmd[i]));           // pgtable.c:734
        pagetable_dtor_free(pt);                      // pgtable.c:735
    }
}
```

For a PMD-huge **leaf**, `pmd_page()` is the data page, not a page-table page;
`pagetable_dtor_free()` (`include/linux/mm.h:4147-4151`, reference) unconditionally runs
`pagetable_dtor()` + `pagetable_free()` on it, i.e. it would clear PGtable state,
unbalance `NR_PAGETABLE` accounting, and return a live data page (the head of a 2MiB
compound allocation) to the buddy allocator while the eventual 1GiB mapping still points
at it. The only in-tree caller is `vmap_try_huge_pud()`/`vmap_try_huge_pmd()`
(reference: `mm/vmalloc.c:173-177,230-234`), whose contract comment at `pgtable.c:707-713`
says the range "must not have any valid translations" — yet the caller invokes it precisely
to *replace* an existing smaller mapping, and nothing at the x86 site asserts
`!pmd_leaf()`. If vmalloc guarantees leaves are cleared before this point, this is a
missing `VM_WARN_ON_ONCE(pmd_leaf(...))` hardening; if not, it is page-allocator corruption.

Fix sketch: skip (clear-only) leaf entries — `if (pmd_leaf(pmd[i])) { /* data page: do not free */ continue; }`
— or `VM_WARN_ON_ONCE` + return 0 to abort the upgrade. Arm64's `pmd_free_pte_page` makes
the same assumption, so align semantics cross-arch if changed.

Proof feasibility: a builtin test can hand-craft a `pud_t` whose PMD table contains one
leaf to a sacrificial compound page and call `pud_free_pmd_page`, watching refcount/buddy
state; production reachability via vmalloc remains the open question.

## F5. (candidate, reachability unverified) `cleanup_highmap()` walks `level2_kernel_pgt` without a table-size bound when Xen sets `max_pfn_mapped`

- **File:** `arch/x86/mm/init_64.c:443-464`.
- **Score: 2/5** — unbounded `pmd++` walk is plain; triggering needs a Xen PV layout whose
  `max_pfn_mapped` exceeds the static PMD table (~1GiB), which is loader-dependent.
- **Duplicate status: UNVERIFIED.**

```c
if (max_pfn_mapped)
    vaddr_end = __START_KERNEL_map + (max_pfn_mapped << PAGE_SHIFT);   // :455-456
for (; vaddr + PMD_SIZE - 1 < vaddr_end; pmd++, vaddr += PMD_SIZE) {   // :458
    if (pmd_none(*pmd)) continue;                                       // :459 OOB read
    if (vaddr < (unsigned long)_text || vaddr > end)
        set_pmd(pmd, __pmd(0));                                         // :462 OOB write
}
```

`level2_kernel_pgt` has at most `PTRS_PER_PMD` (512) entries / `KERNEL_IMAGE_SIZE` worth
(reference: `arch/x86/kernel/head_64.S:638-654`, next object is `level2_fixmap_pgt`).
The Xen-specific twin `xen_cleanhighmap()` (reference: `arch/x86/xen/mmu_pv.c:1083`)
explicitly clamps with `pmd < level2_kernel_pgt + PTRS_PER_PMD`; the generic function —
which Xen PV also reaches via `setup_arch()` with `max_pfn_mapped` already set from
`xen_start_info->first_p2m_pfn`/`mfn_list` (see the comment at init_64.c:450-454) — does
not. If that pfn exceeds ~1GiB (e.g. very large initrd/p2m placement), the loop reads and
conditionally zeroes beyond the array, eventually reaching the non-zero entries of the
adjacent fixmap PMD page and clearing them.

Fix sketch: clamp `vaddr_end` to `__START_KERNEL_map + PTRS_PER_PMD * PMD_SIZE`
(and to `KERNEL_IMAGE_SIZE` entries), mirroring `xen_cleanhighmap`.

Proof feasibility: boot a Xen PV guest with `first_p2m_pfn`/mfn_list beyond 1GiB and
watch for fixmap corruption — heavy and loader-dependent; a static assertion/clamp patch
is the realistic deliverable if maintainers confirm the loader can produce such layouts.

---

## Investigated and dropped (with reasons)

- **`invlpgb_count_max` u16 wrap → `clamp_val(nr,1,0)` hang.** Root cause would be in
  out-of-scope `arch/x86/kernel/cpu/amd.c:1257` (`(cpuid & 0xffff)+1` assigned to `u16`
  wraps to 0 only if hardware reports `0xffff`); no shipping CPU is known to report that,
  and `tlb.c:529,1478` merely assume `>= 1`. Out of scope + implausible precondition → dropped
  (worth a one-line `max(1,...)` guard in tlb.c only if F1 is touched anyway).
- **`sync_global_pgds_l4` lacks the l5 overflow check** (`init_64.c:169-173` vs `:136-142`).
  All callers bound `end` by kernel VA layout (`VMALLOC_END`/`__va(paddr_end)`), far from
  `ALIGN` wraparound. No reachable wrap found → dropped.
- **`__memremap_is_setup_data` length overflows** (`ioremap.c:669-670,679`):
  `paddr + setup_data_sz + len` and `size += len` can wrap for firmware-supplied
  `len ≈ 2^32`, but fixmap/memremap mappings are page-granular, so the header reads stay
  in-page, and a false positive needs `phys_addr` near 2^64. No concrete impact → dropped.
- **`pat_pagerange_is_ram` ISA adjustment leaves `state.cur_pfn` stale**
  (`pat/memtype.c:405,414-415`): the first RAM callback therefore also sets `not_ram`,
  but the ISA region is defined non-RAM anyway, so mixed/all-RAM classification outcomes
  are unchanged. Dropped.
- **`memtype_kernel_map_sync` `base + size` overflow** (`pat/memtype.c:821-822`):
  reaching the huge-`id_sz` branch needs the first page to be RAM (`page_is_ram`,
  :818) while the range classified non-RAM; the ioremap RAM check and
  `reserve_pfn_range`'s is_ram/-1 handling block the paths I could construct. Dropped.
- **Global-ASID accounting** (`tlb.c:285-427`): alloc decrements, free (under lock,
  clears `mm->context.global_asid` first) increments, reset reuses only bitmap-freed
  slots after a system-wide non-global flush. Counts looked balanced; a double-free needs
  concurrent `mm_free_global_asid` on one mm, which mm lifetime rules out. Dropped.
- **Broadcast/kernel flush small-range overshoots** (extra page flushed when range end is
  unaligned, `tlb.c:524-537,1471-1482`): harmless extra invalidation. Dropped.

## Recommended order

1. **F1** (tlb.c) — real stale-TLB correctness bug on INVLPGB systems; smallest, most
   defensible fix.
2. **F2 + F3** (ioremap.c + pat/memtype.c) — same PAT-leak surface; fix together with the
   boundary tests described.
3. **F4/F5** — only after a maintainer confirms the vmalloc/Xen-loader invariants; otherwise
   submit as hardening (`VM_WARN_ON_ONCE` + clamp) with the invariant question stated.

All five remain **UNVERIFIED against lore/PatchWork/syzbot** until the blocked duplicate
search can be re-run.
