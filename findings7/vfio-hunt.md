# VFIO core hunt — findings7 (2026-12-15)

Scope (exclusive): `linux/drivers/vfio/vfio_main.c`, `group.c`, `container.c`
(+ `device_cdev.c`/`vfio.h` only where they are the same core call path;
`vfio_iommu_type1.c` cited only as impact evidence for container findings).
Kernel read-only at `D:\bugs-in-linux\linux`. No build/run/modify performed;
all findings are code-proven by re-read, none runtime-verified.

## Duplicate gate (HARD GATE) — UNVERIFIED for every finding

Attempted 2026-12-15: websearch tool (HTTP 402 on all queries);
`lore.kernel.org` and `patchwork.kernel.org` (incl. PatchWork API) return an
Anubis bot-check page to webfetch; Bing `site:`/quoted queries returned no
relevant lore/PatchWork/syzbot hits (generic results only); syzbot dashboard
`?q=vfio` did not filter. GitHub `torvalds/linux` commit search (merged
upstream only — not pending submissions) found: for F1 the related 2022
commit `e0e29bd` "vfio: Fully lock struct vfio_group::container" (locks
`group->container` pointer, does **not** fix the passthrough below);
for F2 `bab6fab` "Move vfio_device_assign_container() into
vfio_device_first_open()"; for F3 zero results. No merged fix found, but a
pending lore/PatchWork patch or syzbot report **cannot be excluded**.
Re-check lore/PatchWork/syzbot before submitting any of these.

## Summary

| # | Finding | Score/5 | Dup status |
|---|---------|---------|------------|
| F1 | Container passthrough ioctl races detach/`release()` (UAF + module unload) | 3 | UNVERIFIED |
| F2 | iommufd-compat group close/unset while device open → mixed-mode reopen corrupts paired use/unuse accounting | 3 | UNVERIFIED |
| F3 | DMA-logging START accepts zero-length ranges and `page_size=0`/non-power-of-2 | 3 | UNVERIFIED |
| F4 | `__vfio_register_dev` ignores singleton `vfio_assign_device_set()` failure → NULL `dev_set` deref on open | 2 | UNVERIFIED |

Scores include honest proof feasibility: F1–F3 each need a VFIO device in a
guest (real passthrough, or emulated/no-iommu device) — none available or
run here; F4 needs fault injection.

---

## F1 — Container passthrough ioctl is unlocked vs detach/release — 3/5

`drivers/vfio/container.c:348-353` (`vfio_fops_unl_ioctl` default case):

```c
driver = container->iommu_driver;
data = container->iommu_data;
if (driver) /* passthrough all unrecognized ioctls */
	ret = driver->ops->ioctl(data, cmd, arg);
```

No lock is held. Every other touch of `container->iommu_driver/iommu_data`
is under `container->group_lock`: `vfio_ioctl_set_iommu` takes `down_write`
(container.c:266), `vfio_container_ioctl_check_extension` takes `down_read`
(container.c:191, released :229) around the same driver call, and
`vfio_group_detach_container` takes `down_write` (container.c:476) then, on
last-group detach, calls `driver->ops->release(container->iommu_data)` and
`module_put(driver->ops->owner)` while clearing both fields
(container.c:491-496).

Race: thread A issues a passthrough ioctl on the container fd
(e.g. `VFIO_IOMMU_MAP_DMA`/`VFIO_IOMMU_GET_INFO`); thread B issues
`VFIO_GROUP_UNSET_CONTAINER` on the group fd. Unset only requires
`container_users == 1` (group.c:90-95) — i.e. no device fd open; a container
ioctl in flight does not count as a user. B detaches the last group,
`release()` frees `iommu_data` (type1: `vfio_iommu_type1_release` frees the
`vfio_iommu` and its lists without holding `iommu->lock` —
`vfio_iommu_type1.c:2674-2698`, impact evidence only) and drops the module
reference. A, having snapshotted `driver`/`data` at container.c:349-350,
then calls `driver->ops->ioctl(data, …)` on freed data and possibly into an
unloaded module; at minimum this is a KCSAN data race on
`iommu_driver`/`iommu_data`. The container struct itself stays alive via
its kref (container.c:146-162), so the bug is specifically the
driver/data lifetime, which `group_lock` exists to protect.

Fix direction: hold `down_read(&container->group_lock)` around the snapshot
and passthrough call in the default case, mirroring
`vfio_container_ioctl_check_extension`. Check lock ordering/deadlock:
type1/spapr `ioctl` implementations do not take `group_lock`.

Proof feasibility: needs a group + `SET_IOMMU` (any passthrough PCI or
emulated mdev in a guest), two threads sharing the fds hammering
MAP_DMA/GET_INFO vs UNSET/SET cycles. Race window is small; a
KCSAN guest build is the realistic detector, KASAN may catch the
`mutex_lock` on freed `iommu->lock`. Not run here.

## F2 — iommufd-compat mode: group can be closed/unset under an open device fd; mixed-mode reopen breaks pairing — 3/5

The container path keeps the group file alive while a device is open:
`vfio_group_use_container` does `get_file(group->opened_file)`
(container.c:517), and `vfio_group_fops_release` relies on it —
"Device FDs hold a group file reference, therefore the group release is
only called when there are no open devices" (group.c:460-463). The
iommufd-compat path never takes that reference: first-open branches on
`df->iommufd` to `vfio_df_iommufd_bind` instead of
`vfio_device_group_use_iommu` (`vfio_main.c:529-532`).

Consequences, all under `group_lock` but with no device-open check:

- `vfio_group_ioctl_unset_container`: the container branch rejects with
  `-EBUSY` when `container_users != 1` (group.c:91-94); the iommufd branch
  (group.c:97-100) unconditionally `iommufd_ctx_put`s and NULLs
  `group->iommufd` even while device fds are open/bound.
  `vfio_df_group_open` stores only a borrowed `df->iommufd =
  group->iommufd` (group.c:192) and grants access to subsequent opens
  unconditionally at group.c:220.
- Group-fd release likewise clears `group->iommufd` (group.c:466-469),
  after which the group can be reopened and re-`SET_CONTAINER` with a
  **different backend** (a container fd instead of iommufd). SET_CONTAINER
  (group.c:122-130) only checks `vfio_group_has_iommu()`, never whether a
  device in the group is still open.

For real `VFIO_IOMMU` groups the container attach then fails on
`iommu_group_claim_dma_owner` (container.c:436-439, already claimed by the
iommufd binding), which masks the bug. For `VFIO_EMULATED_IOMMU` /
`VFIO_NO_IOMMU` fake groups the claim is skipped, and the sequence
completes: open device via iommufd (df1) → close/unset group → reopen,
attach container, open same device again (df2; `open_count` 1→2, so no
first-open pairing at group.c:206-214, yet access granted) → close df1,
then df2 last. Last-close pairing is chosen from the *closing* df
(`vfio_main.c:562-565`): df2 has `iommufd == NULL`, so it calls
`vfio_device_group_unuse_iommu` → container `unregister_device` +
`vfio_group_unuse_container` (container.c:522-529) for a device whose
first (and only) open took the iommufd path and was never
container-registered. Effects: type1 `unregister_device` does an
unconditional `list_del(&vdev->iommu_entry)` on a never-added (zeroed)
entry when the driver sets `dma_unmap` (`vfio_iommu_type1.c:3135-3139`,
impact evidence); and `vfio_group_unuse_container` hits
`WARN_ON(container_users <= 1)` (container.c:526), decrements to 0 and
`fput(group->opened_file)` drops a group-file reference it never took —
premature group release under the still-open group fd.

Fix direction (author's choice, preserving the legitimate
close-group/reopen/same-iommufd multi-device pattern is the tricky part):
either reject a backend switch in `VFIO_GROUP_SET_CONTAINER` while any
device in the group has `open_count > 0`, or record the first-open mode on
the device and pair last-close (`vfio_df_device_last_close`,
vfio_main.c:553-568) with the first-open mode rather than the closing df.
A shared `vfio_group_has_open_device()` check in unset/set under
`group_lock` is the minimal guard for the unset path.

Proof feasibility: narrowest of the three — needs an emulated/no-iommu
device in a guest (in-tree emulated drivers are s390 `vfio_ccw`/`vfio_ap`
or i915 GVT; on x86 a `vfio-noiommu` PCI device lacks `dma_unmap`, so the
`list_del` facet is absent but the `container_users`/`fput` imbalance
remains; a small out-of-tree test mdev driver in the guest is the easiest
route). Deterministic once reachable; not run here.

## F3 — DMA logging START accepts zero-length ranges and bogus `page_size` — 3/5

`vfio_ioctl_device_feature_logging_start` (`vfio_main.c:1071-1153`) copies
each user range and checks only alignment and u64 overflow
(vfio_main.c:1117-1127), then builds interval nodes at vfio_main.c:1129-1130:

```c
nodes[i].start = range.iova;
nodes[i].last = range.iova + range.length - 1;
```

- **Zero-length range passes**: `length=0` is trivially "aligned", no
  overflow. `last = iova - 1` — for `iova=0` that is `ULONG_MAX` (a
  range covering all IOVA handed to the driver), for `iova>0` an inverted
  `start > last` node inserted into the interval tree (vfio_main.c:1137),
  violating the tree invariant the overlap check at :1131-1136 assumes.
  Drivers compute `node->last - node->start + 1`, which wraps to 0 or a
  huge length.
- **`control.page_size` is never validated** before use as the alignment
  modulus at vfio_main.c:1117-1118. `page_size=0` makes
  `IS_ALIGNED(x, 0)` true exactly for `x=0`, so `{iova=0, length=0,
  page_size=0}` passes core checks wholesale and reaches
  `device->log_ops->log_start` (vfio_main.c:1140) — e.g. the pds driver's
  `DIV_ROUND_UP(region_size, region_page_size)` divides by zero
  (`drivers/vfio/pci/pds/dirty.c:304`, impact evidence only).
  Non-power-of-2 hints similarly make the mask arithmetic meaningless.
  Contrast the REPORT path, which does validate
  `page_size < SZ_4K || !is_power_of_2(...)` (vfio_main.c:1207).

Fix direction: before the loop reject
`!control.page_size || !is_power_of_2(control.page_size)`, and inside the
loop reject `!range.length` with `-EINVAL` (keep the existing
overflow/alignment checks). Whether to also require `>= PAGE_SIZE` is a
ABI choice for the author (mlx5 clamps small hints; REPORT already
requires ≥4K).

Proof feasibility: acceptance of `{0,0}` is code-certain, but observing a
crash needs a `log_ops` device (in-tree: mlx5/pds SR-IOV VFs) passed into
a QEMU guest — host passthrough required, unavailable here. A guest test
driver stub would demonstrate the core acceptance directly.

## F4 — Ignored `vfio_assign_device_set` failure leaves NULL `dev_set` — 2/5

`__vfio_register_dev` (vfio_main.c:358-359):

```c
if (!device->dev_set)
	vfio_assign_device_set(device, device);
```

Return value ignored (all in-driver callers check it). On allocation
failure inside `vfio_assign_device_set` (vfio_main.c:94-96 kzalloc, or the
`__xa_cmpxchg` at :102-112), `device->dev_set` stays NULL and registration
proceeds. First device open then dereferences it:
`mutex_lock(&device->dev_set->lock)` in `vfio_df_group_open`
(group.c:181), `vfio_df_ioctl_bind_iommufd` (device_cdev.c:126) and the
`lockdep_assert_held(&device->dev_set->lock)` in `vfio_df_open`
(vfio_main.c:575) — NULL-deref panic from userspace-openable paths.

Fix: `ret = vfio_assign_device_set(device, device); if (ret) return ret;`
at vfio_main.c:358-359 (before name/group setup). ENOMEM-only; proof
needs slab fault injection in a guest — hence 2/5 despite the trivial fix.

## Investigated and rejected (not submitted)

- `__vfio_container_attach_groups` unwind (container.c:251-255) is
  correct: `list_for_each_entry_continue_reverse` starts at the previous
  entry (include/linux/list.h:884-887), excluding the failed group.
- `vfio_pin_pages` iommufd path missing `VFIO_PIN_PAGES_MAX_ENTRIES` check
  (vfio_main.c:1704-1721): argument is from in-kernel drivers only, and
  `iommufd_access_pin_pages` does its own overflow checks; container path
  already enforces the cap (container.c:539-540). Hardening at most.
- `vfio_set_irqs_validate_and_prepare` (vfio_main.c:1631-1677): the
  `count >= U32_MAX - start` guard plus `start+count <= num_irqs` (checked
  before the `count * size` computation) prevents the overflow.
- Second cdev bind clobbering token/KVM state is already guarded
  (device_cdev.c:140-143, `-EBUSY` before token/KVM updates).
- Group object lifetime on driver removal is handled by the
  `drivers` refcount + cdev parent reference design
  (group.c:411-451, 697-741); no UAF found there beyond F2's accounting.
