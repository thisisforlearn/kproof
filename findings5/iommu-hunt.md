# IOMMU hunt — findings5/iommu-hunt.md

- Date: 2026-12-14. Scope (exclusive): `linux/drivers/iommu/` only. Kernel tree:
  VERSION=7 PATCHLEVEL=4 SUBLEVEL=0 EXTRAVERSION=-rc6 (`linux/Makefile:1-5`, re-read).
  Kernel was READ-ONLY; no build/run/commit performed. All line numbers below were
  re-read and confirmed in the final pass (see "Re-read confirm" per finding).
- Method: manual audit of core `iommu.c`, `iova.c`, `dma-iommu.c`, `iommu-sva.c`,
  `io-pgfault.c`, `iommu-debug-pagealloc.c`, `iommu-pages.c`, `iommufd/*`,
  `generic_pt/*`, `intel/*`, `amd/nested.c`, `arm/arm-smmu-v3/*iommufd*`,
  `bcm2712-iommu*.c`. Hypotheses that were investigated and *rejected* are listed
  at the end, with the reason each is not claimed.
- Duplicate-search HARD GATE: **UNVERIFIED for every finalist** — the web was
  unreachable from this environment (details in each finding). Do not submit any
  of these without a fresh lore/Patchwork/syzbot check by a human with working
  web access. No finding below is claimed to be novel.
- Scores are confidence/mergeability as a small fix patch, /5. None is rated
  4-5: no memory-corruption bug reachable by an unprivileged user was proven.

---

## F1. Unchecked `page_ext_get()` NULL deref in IOMMU debug pagealloc — 3/5

- Site: `linux/drivers/iommu/iommu-debug-pagealloc.c:77-86`
  ```c
  static bool iommu_debug_page_count(const struct page *page)
  {
      unsigned int ref;
      struct page_ext *page_ext = page_ext_get(page);
      struct iommu_debug_metadata *d = get_iommu_data(page_ext);
      ref = atomic_read(&d->ref);
      ...
  ```
  Re-read confirm: lines 77-86 as above. Sibling helpers in the same file
  (`iommu_debug_inc_page` :38-49, `iommu_debug_dec_page` :51-62) both check
  `if (!page_ext) return;` after `page_ext_from_phys()` (:43-44, :56-57);
  `iommu_debug_page_count` does not.
- Why NULL is a documented possibility: `page_ext_get()` returns NULL if no
  page_ext exists for the page (`linux/mm/page_ext.c:518-530`), and
  `lookup_page_ext()` explicitly returns NULL "before the page_ext arrays are
  allocated when feeding a range of pages to the allocator for the first time
  during bootup or memory hotplug" (`page_ext.c:176-182` flatmem,
  `:254-262` sparsemem). `page_ext_data(NULL, ops)` is `NULL + ops->offset`
  (`include/linux/page_ext.h:99-103`), so `atomic_read(&d->ref)` derefs a
  near-NULL pointer.
- Trigger: boot with `CONFIG_DEBUG_PAGEALLOC=y` and boot param
  `iommu.debug_pagealloc=1` (enables `iommu_debug_initialized`,
  `iommu-debug-pagealloc.c:151-158`, called from `iommu_subsys_init`,
  `iommu.c:262`), then exercise `debug_pagealloc_map_pages()` /
  `debug_pagealloc_unmap_pages()` (`include/linux/mm.h:5250-5264`, both call
  `iommu_debug_check_unmapped()` -> `__iommu_debug_check_unmapped()` ->
  `iommu_debug_page_count()`) on a page whose section has no page_ext yet —
  the documented boot/hotplug window above. A hotplug add of a new memory
  section in QEMU is the most plausible runtime reproducer.
- Impact: kernel NULL-deref oops in a debug feature. No security boundary is
  crossed (both options are admin/opt-in debug), hence 3/5 not higher.
- Likely fix (1-3 lines, mirrors siblings):
  `if (!page_ext) return false;` before `get_iommu_data(page_ext)`.
- Proof feasibility: **unit/code-level proof only in this hunt** (no build/run
  permitted). Runtime proof is feasible on generic x86 QEMU (intel-iommu not
  required) with both debug options + memory hotplug, but the exact hotplug
  ordering window was not demonstrated. Honest status: code bug certain,
  reachable-window timing not proven.
- Duplicate search: **UNVERIFIED**. Queries attempted:
  `websearch("lore iommu_debug_page_count page_ext_get NULL
  iommu-debug-pagealloc patch")` -> HTTP 402 failure;
  `webfetch(https://lore.kernel.org/all/?q=iommu_debug_page_count+page_ext_get)`
  -> Anubis bot-wall page; same for patchwork/kernel.org git log URLs.

## F2. Dirty-bitmap `page_size` never checked for power-of-two — 2/5

- Sites: `linux/drivers/iommu/iommufd/io_pagetable.c:621-626`
  (`iommufd_check_iova_range`: only `!page_size` and `(page_size-1)` mask
  alignment checks) and `linux/drivers/iommu/iommufd/iova_bitmap.c:258`
  (`mapped->pgshift = __ffs(page_size);`). Re-read confirm: both as quoted.
  Caller chain: `IOMMU_HWPT_GET_DIRTY_BITMAP` ioctl ->
  `iopt_read_and_clear_dirty_data()` (`io_pagetable.c:631-647`) ->
  `iommufd_check_iova_range()` -> `iommu_read_and_clear_dirty()` (:580-582)
  -> `iova_bitmap_alloc(bitmap->iova, bitmap->length, bitmap->page_size, ...)`.
- Trigger: `IOMMU_HWPT_GET_DIRTY_BITMAP` with a non-power-of-two
  `page_size`, e.g. 12288 (3*PAGE_SIZE), with `iova`/`length` chosen so the
  `(page_size-1)` mask tests pass (mask tests on a non-PoT value reject/accept
  the wrong alignments). `__ffs(12288)=12`, so bits are recorded at 4K
  granularity in `iova_bitmap_set()` while userspace interprets them at
  12288-byte granularity (`iova_bitmap.c:133-149,406-467` use `pgshift`).
  `page_size=4097` is worse: `__ffs=0` (1-byte granule).
- Impact: silently wrong dirty bitmap returned to the VMM (wrong bits set /
  wrong positions) — for live migration that means lost or spurious dirty
  tracking for the *caller's own* VM. No out-of-bounds write was found:
  pinning and `page_idx` bounds in `iova_bitmap_set()` (`iova_bitmap.c:453`)
  are driven by the same `pgshift`, so the failure mode is data corruption of
  the bitmap semantics, not memory safety. Hence 2/5.
- Likely fix: reject `!is_power_of_two(bitmap->page_size)` in
  `iommufd_check_iova_range()` (and arguably `page_size >= iova_alignment`
  is already implied by the low bits of the two alignment checks only for
  PoT values). One-line guard.
- Proof feasibility: **unit-only** via the iommufd selftest/mock dirty path
  (`CONFIG_IOMMUFD_TEST`, `drivers/iommu/iommufd/selftest.c`) or a small KUnit
  around `iova_bitmap_alloc()`; QEMU proof needs a dirty-tracking-capable
  IOMMU/device (intel-iommu dirty tracking depends on the QEMU model and
  guest device, not verified here). Not demonstrated by execution.
- Duplicate search: **UNVERIFIED**. Query attempted:
  `websearch("lore iommufd_check_iova_range is_power_of_two page_size dirty
  bitmap patch")` -> HTTP 402; lore/patchwork `webfetch` -> Anubis bot-wall.

## F3. VFIO-compat unmap cuts areas before validating the range (failed ioctl mutates state; overflow wraps the cut point) — 2/5

- Site: `linux/drivers/iommu/iommufd/vfio_compat.c:229-245` (re-read confirm):
  when `disable_large_pages` is set (VFIO_TYPE1 mode), it computes
  `iovas[] = { unmap.iova + unmap.size - 1, unmap.iova - 1 }` (:236-237) and
  calls `iopt_cut_iova()` (:239-240) **before** `iopt_unmap_iova()` (:244)
  validates the range. `iopt_unmap_iova()` is where overflow is rejected
  (`io_pagetable.c:856-862`: `!length -> -EINVAL`, `check_add_overflow ->
  -EOVERFLOW`), i.e. after the cut side effect.
- Triggers (both need TYPE1 mode, a compat IOAS with an existing mapping,
  `disable_large_pages` true):
  1. `size=0, iova=<aligned offset inside a mapping>`: cut splits the area at
     `iova` (`iopt_area_split` accepts aligned `new_start`, `io_pagetable.c:1402-1404`),
     then unmap fails `-EINVAL`. Failed ioctl, persistent split.
  2. `iova` near `ULONG_MAX` with `iova+size-1` wrapping to a small value:
     `iova+size-1` at `vfio_compat.c:236` wraps (unsigned), so the cut point
     lands inside an unrelated earlier mapping (if page-aligned after +1),
     splitting it, then unmap fails `-EOVERFLOW`.
- Impact: failed `VFIO_IOMMU_UNMAP_DMA` is not atomic — it permanently splits
  `iopt_area` bookkeeping in the caller's own IOAS, after which partial
  unmaps of the split pieces succeed (`iopt_unmap_iova_range` requires the
  request to be a superset of existing areas, `io_pagetable.c:848-849`).
  TYPE1 large-page-disable semantics are undermined for that range. Own-IOAS
  only, no cross-tenant effect; 2/5.
- Likely fix: validate first in `iommufd_vfio_unmap_dma()` — `!unmap.size`
  and `check_add_overflow(unmap.iova, unmap.size-1)` -> return error before
  `iopt_cut_iova()` (mirrors `iopt_unmap_iova()` :856-862).
- Proof feasibility: **QEMU intel-iommu feasible in principle** (VFIO compat
  container `/dev/vfio/vfio`, `VFIO_SET_IOMMU(VFIO_TYPE1_IOMMU)`, map a page,
  unmap with size=0 / wrapping range, then probe area state via a follow-up
  partial unmap), but not executed here (no build/run permitted in this hunt).
  Code-path proof is direct from the re-read sources.
- Duplicate search: **UNVERIFIED**. No successful web query was possible
  (websearch HTTP 402; lore/patchwork Anubis wall) for queries of the form
  `lore iommufd_vfio_unmap_dma iopt_cut_iova overflow size 0`.

## F4. `__iommu_probe_device()` ignores direct-mapping failure for hotplugged devices — 2/5

- Site: `linux/drivers/iommu/iommu.c:670-671` (re-read confirm):
  ```c
  if (group->default_domain)
      iommu_create_device_direct_mappings(group->default_domain, dev);
  ```
  Return value discarded. Contrast the deferred-probe path in
  `iommu_setup_default_domain()` (`iommu.c:3184-3192,3219-3225`), which
  checks the same call, warns, retries after attach, and fails the whole
  setup (restoring the old domain at :3232-3241).
- Trigger: a device hotplugged (or probed late) into an existing group that
  already has a `default_domain`, where `iommu_create_device_direct_mappings()`
  fails — its only failure is `iommu_map()` failing inside the region loop
  (`iommu.c:1249-1253`, e.g. ENOMEM allocating page-table pages), or the
  `WARN_ON_ONCE` DMA-domain/no-pgsize case (:1210-1211). Probe then continues:
  device is attached (:672-676) and DMA ops installed (:691-692) with no
  `IOMMU_RESV_DIRECT` mapping for firmware regions.
- Impact: device loses firmware-required direct mappings silently; if the
  group later falls back to the default domain, DMA to those regions faults
  or is blocked instead of identity-mapped. Requires memory pressure/fault
  injection or a broken driver pgsize bitmap; hence 2/5.
- Likely fix: `ret = iommu_create_device_direct_mappings(...); if (ret)
  goto err_remove_gdev;` mirroring the adjacent attach error handling
  (:673-680) — note this needs care: at :670 the gdev is already on
  `group->devices` (:668), so the existing `err_remove_gdev` path (:698-700)
  is the right teardown.
- Proof feasibility: **unit/fault-injection only** realistically —
  `CONFIG_FAILSLAB` failing the `iommu_map()` allocation during a hotplug
  probe under QEMU intel-iommu, with a device exposing `IOMMU_RESV_DIRECT`
  regions. Natural (non-injected) trigger is ENOMEM-only. Not executed.
- Duplicate search: **UNVERIFIED**. Query attempted:
  `websearch("lore iommu_create_device_direct_mappings __iommu_probe_device
  error ignored patch")` -> HTTP 402; lore webfetch -> Anubis wall.

## F5. `dev_iommu_get_max_pasids()`: unchecked `1UL << bits` from DT property — 2/5

- Site: `linux/drivers/iommu/iommu.c:447-453` (re-read confirm):
  ```c
  ret = device_property_read_u32(dev, "pasid-num-bits", &bits);
  if (!ret)
      max_pasids = 1UL << bits;
  ...
  return min_t(u32, max_pasids, dev->iommu->iommu_dev->max_pasids);
  ```
  `bits` is a raw firmware/DT `u32`. `bits >= BITS_PER_LONG` is UB shift;
  `bits >= 32` truncates through `u32 max_pasids` (e.g. bits=32 -> 0).
- Downstream effect that makes this more than cosmetic: core PASID-path
  validation is skipped when the result is 0 —
  `iommu_attach_device_pasid()` only range-checks devices with
  `max_pasids > 0` (`iommu.c:3666-3670`), and `__iommu_set_group_pasid()`
  only calls `set_dev_pasid` for such devices (`iommu.c:3564,3579`). So a
  bogus DT value silently disables the core's PASID range gate and leaves
  validation entirely to the IOMMU driver. (SVA fails safe:
  `iommu_alloc_global_pasid()` returns INVALID for `max_pasids==0`,
  `iommu.c:3832-3833`.)
- Trigger: DT/firmware-supplied `pasid-num-bits >= 32` (or >=64 for UB) on a
  non-PCI device. Firmware is trusted, which caps severity at 2/5; still, the
  clamp is the kind of one-line hardening routinely accepted (`bits` should
  be clamped to the PCI PASID width or rejected above, say, 20, mirroring
  `pci_max_pasids()` behaviour at :443-446).
- Proof feasibility: **unit-only** (call the helper via a mock device with a
  crafted property, or simply compile-time reasoning: shift is UB by C rules
  for `bits>=64` on a 64-bit `unsigned long`). Runtime proof needs a platform
  with such a DT node; QEMU virt DT overlay could supply it, not attempted.
- Duplicate search: **UNVERIFIED**. Query attempted:
  `websearch("lore dev_iommu_get_max_pasids pasid-num-bits overflow patch")`
  -> HTTP 402; lore webfetch -> Anubis wall.

---

## Investigated and NOT claimed (rejected hypotheses)

- `iommu_replace_device_pasid()` xarray corruption (`iommu.c:3753-3797`):
  initially suspected `xa_cmpxchg(...,NULL,XA_ZERO_ENTRY)` clobbers the old
  entry on error paths. Disproved by xarray semantics: with `old=NULL` the
  cmpxchg only stores when the slot is empty (`lib/xarray.c:1785-1791`
  `__xa_cmpxchg_raw`); when occupied it is a no-op and error paths leave the
  old entry intact. `iommu_replace_group_handle()` (:3988-4003) is likewise
  safe (`xa_reserve` no-ops when occupied, `xa_release` only clears a zero
  entry, `include/linux/xarray.h:1073-1139`).
- `iommufd_device_is_attached()` NULL `attach` deref (`iommufd/device.c:506-513`)
  and `iommufd_group_remove_reserved_iova()` unchecked `xa_load` (:818-820):
  both are fragile, but every current caller guards under the igroup lock
  (`device.c:873-886` checks `!attach` before the former; the latter is only
  reached with `pasid==IOMMU_NO_PASID` attached, :862-866,894-897,904-906).
  Latent hardening only, not a reachable bug today.
- `intel_iommu_domain_free()` early-return leak (`intel/iommu.c:3139-3144`):
  `WARN_ON(...); return;` without freeing when s1 domains/devices remain.
  This is a deliberate fail-safe against driver bugs and is unreachable under
  iommufd refcounting (nested hwpts hold parent refs). Not claimed.
- AMD nested `gdom_info` lifetime (`amd/nested.c:142-189,263-294`): the
  alloc/free paths correctly serialize on `gdomid_array` xa_lock; removal and
  `pdom_id` free happen after unlinking (:284-293) with the domain's own
  users-ref held by the caller. No UAF found.
- vIOMMU/hw-queue alloc error paths (`iommufd/viommu.c:77-117,418-448`):
  `_iommufd_object_alloc_ucmd()` failures are cleaned by the ioctl core
  abort path (`iommufd/main.c:558-563` -> `iommufd_object_abort_and_destroy`),
  and destroy ops tolerate the not-yet-set fields (`viommu.c:6-15,283-297`).
  Balanced; not claimed.
- `iova_bitmap_alloc(length=0)` underflow (`iova_bitmap.c:261` `length-1`):
  sole caller validates first (`iommu_read_and_clear_dirty_data` ->
  `iommufd_check_iova_range`, `io_pagetable.c:608-609` rejects length 0).
  Not reachable.
- `iopt_alloc_dmabuf_pages()` range check (`iommufd/pages.c:1552`
  `start+length-1`): sole caller pre-validates with `check_add_overflow`
  (`io_pagetable.c:492-495`). Not reachable.
- `bus_iommu_probe()` early returns (`iommu.c:1960-1962,1977-1981`) leave
  deferred groups linked to the stack `group_list` via `group->entry`:
  real sloppiness, but both callers (`iommu_device_register` :306-309,
  selftest register :370-374) immediately unregister, which removes every
  device and frees the groups without dereferencing `entry`. No deref of the
  dangling pointers was found, so this is not claimed as a finalist; worth a
  cleanup patch (`list_del_init` remaining entries before return) only if a
  reviewer wants the hygiene fix.
- `pci_dev_reset_iommu_prepare/done` recovery accounting (`iommu.c:4034-4223`):
  nested-depth handling and `recovery_cnt` are paired on all paths checked,
  including the `!group->blocking_domain` WARN return (:4168-4169, which is
  unreachable while reset_depth was incremented under the same lock and the
  blocking domain is allocated in prepare :4054). Not claimed.

## Bottom line

Five finalists, best score 3/5 (F1). All need the duplicate search re-run
with working web access before submission (currently UNVERIFIED), and all
need runtime proof work beyond this no-build/no-run hunt. F1 and F3 have the
cleanest one-guard fixes and should be sent first if the lore check is clean.
