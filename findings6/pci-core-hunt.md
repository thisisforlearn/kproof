# PCI core hunt — findings6 (2026-12-14)

Scope audited (read-only): `linux/drivers/pci/{probe.c,pci.c,remove.c,pci-sysfs.c,rom.c,pcie/aer.c,pcie/,hotplug/}`.
Kernel: 7.4.0 (`linux/Makefile`), HEAD `36727e33dc6a` (2026-12-07, shallow clone).
BAR-iomap validation in individual drivers excluded per instructions.

Method: manual re-read of probe/remove/sysfs/ROM/AER/hotplug paths, refcount
accounting against `drivers/base/core.c` (`device_add`/`device_del`), then
duplicate search per finalist (see “Duplicate-search log”). No kernel files
modified, nothing built or run.

## Verdict summary

| # | Bug | Score /5 | Dup verdict |
|---|-----|----------|-------------|
| 1 | Empty SR-IOV virtual bus rescan → NULL `bus->self` deref | 3 | No duplicate found (MARC mirror); lore/PatchWork/syzbot UNVERIFIED |
| 2 | bwctrl `__fls(0)` when supported∩desired is empty → writes `0xffff` to LNKCTL2 | 3 | Adjacent merged fix exists but does not cover this case; direct lore/PatchWork/syzbot UNVERIFIED |
| 3 | Host-bridge window resources leaked on `device_add`/`device_register` failure | 2 | Double-put half is a submitted duplicate (dropped, below); leak half not addressed in read diffs; direct lore/PatchWork UNVERIFIED |
| 4 | `reset_method` sysfs store races reset/show (no device lock) | 2 | No duplicate found (MARC mirror); direct lore/PatchWork/syzbot UNVERIFIED |

Two further candidates were confirmed in-tree and then **dropped as exact
duplicates of already-submitted patches** — see “Dropped duplicates”.

---

## 1. Empty SR-IOV virtual bus: sysfs `rescan` dereferences NULL `bus->self`

**Where:** `drivers/pci/pci-sysfs.c:530-549` (`bus_rescan_store`),
`drivers/pci/probe.c:3481-3493` (`pci_rescan_bus_bridge_resize`).

```c
/* pci-sysfs.c:540-546 */
if (val) {
    pci_lock_rescan_remove();
    if (!pci_is_root_bus(bus) && list_empty(&bus->devices))
        pci_rescan_bus_bridge_resize(bus->self);   /* bus->self may be NULL */
    else
        pci_rescan_bus(bus);
```

```c
/* probe.c:3481-3486 */
unsigned int pci_rescan_bus_bridge_resize(struct pci_dev *bridge)
{
    unsigned int max;
    struct pci_bus *bus = bridge->subordinate;    /* NULL deref if bridge==NULL */
```

`pci_rescan_bus_bridge_resize()` has exactly one caller (the sysfs store
above; verified by grep over `drivers/` + `include/`).

**Why `bus->self` can be NULL for a non-root bus:** SR-IOV virtual buses are
created with a NULL bridge — `drivers/pci/iov.c:138`
(`pci_add_new_bus(bus, NULL, busnr)` in `virtfn_add_bus()`, iov.c:127-145),
so `child->self` is never set (`probe.c:1242-1268` only sets it when
`bridge != NULL`). The PCI header even documents this trap,
`include/linux/pci.h:761-764`: “virtual buses added for SR-IOV (via
virtfn_add_bus()) have bus->self == NULL but are not root buses.”
`pci_is_root_bus()` only tests `parent`, so a virtual bus passes the
`!pci_is_root_bus(bus)` test.

**Why the list can be empty while the sysfs file exists:** the virtual bus
is registered (`device_register`, probe.c:1272) before any VF is added to
its `devices` list (VF is linked later in `pci_device_add`, iov.c:359), and
it is unregistered by `virtfn_remove_bus()` (iov.c:147-151,400) only after
the last VF is removed. Between “last VF list_del” and
`device_unregister(&bus->dev)`, and between bus creation and first VF add,
the bus is empty, `self == NULL`, and its `rescan` bin attr (mode 0200,
pcibus class group, pci-sysfs.c:550-551) is live. A concurrent root write
to that `rescan` file (another thread toggling `sriov_numvfs`, or a write
that entered `bus_rescan_store()` and blocked on `pci_rescan_remove_lock`
while VF teardown proceeded under the same lock) then takes the
`list_empty` branch and crashes at `bridge->subordinate` (offset ~0x… of
NULL). Synchronous variant: a test module that calls the exported
`pci_add_new_bus(parent, NULL, nr)` and leaves the bus empty makes this
deterministic without any race.

**Trigger:** root-only (`rescan` is 0200). Needs an SR-IOV PF (or the test
module above) plus a concurrent empty-virtual-bus window; two root threads
looping `echo 0/1 > …/sriov_numvfs` on the PF and `echo 1 > …/<vf-bus>/rescan`
hit it. Impact: NULL-pointer deref panic.

**Fix sketch:** in `bus_rescan_store()`, only use the resize path when
`bus->self` is non-NULL (virtual buses have no bridge to resize; plain
`pci_rescan_bus(bus)` / no-op is correct), and/or guard
`pci_rescan_bus_bridge_resize()` against a NULL bridge.

**Score: 3/5.** Mechanism is code-certain and the fix is one condition;
proof needs SR-IOV hardware or a small test module creating a NULL-self bus
(deterministic), no KUnit access to the static store handler. Root-only +
race-narrow on real hardware keeps it from 4.

---

## 2. bwctrl: empty supported∩desired speed set → `__fls(0)` → LNKCTL2 := 0xffff

**Where:** `drivers/pci/pcie/bwctrl.c:51-54,66-87,89-99`.

```c
static inline u16 pcie_supported_speeds2target_speed(u8 supported_speeds)
{
    return __fls(supported_speeds);                 /* bwctrl.c:53 */
}
...
supported_speeds = port->supported_speeds;          /* :75 */
if (bus) { ... supported_speeds &= dev->supported_speeds; }  /* :76-82, first child */
if (!supported_speeds)
    supported_speeds = PCI_EXP_LNKCAP2_SLS_2_5GB;   /* :83-84 */
return pcie_supported_speeds2target_speed(supported_speeds & desired_speeds); /* :86 */
```

The `!supported_speeds` fallback (added by merged commit `026e4bff`, see
dup log) only covers a zero vector. If the (ANDed) supported vector is
non-zero but **disjoint from `desired_speeds`** — e.g. port+first-child
claim only 16 GT/s (SLS bit 4) and the request is 2.5 GT/s
(`desired_speeds = GENMASK(1,1)=0x02`, bwctrl.c:72-73) — the AND at :86 is
0 and `__fls(0)` is UB (kernel `__fls(x) == fls(x)-1`, `fls(0)==0`, so the
`u16` result is `0xffff`).

That value flows unmasked into
`pcie_capability_clear_and_set_word(port, PCI_EXP_LNKCTL2, PCI_EXP_LNKCTL2_TLS, target_speed)`
(bwctrl.c:93-94) → `drivers/pci/access.c:514-525`
(`val &= ~clear; val |= set;`), i.e. **every bit of LNKCTL2 is written as 1**,
corrupting fields other than TLS (e.g. Enter Compliance, Autonomous Width
Disable), not just selecting a wrong speed. `pcie_retrain_link()` is then
called on the corrupted register.

**Trigger:** `pcie_set_target_speed()` (bwctrl.c:118) with a request below
every speed in the port∩first-child SLS vector. Reachable from the PCIe
cooling device (`drivers/thermal/pcie_cooling.c:40-49`, root thermal
`cur_state` write → 2.5 GT/s request) and from
`pcie_failed_link_retrain()` (quirks.c, out of scope). Requires a
spec-violating SLS vector (2.5 GT/s bit clear — 2.5 GT/s is mandatory for
training fallback), i.e. broken/emulated hardware; the kernel still must
not UB or scribble the whole control register on device-supplied data
(same rationale as the merged `026e4bff` fix and the recent ROM hardening
in `rom.c:99-182`, which I verified is otherwise sound).

**Fix sketch:** compute the intersection once; if 0, return `-EAGAIN`
(or clamp to the lowest supported speed) from
`pcie_bwctrl_select_speed()`/`pcie_set_target_speed()` instead of calling
`__fls()`.

**Score: 3/5.** Small, reviewable follow-up to `026e4bff` by the same
maintainer area; proof needs a device/QEMU model with a crafted LNKCAP2
SLS vector (or a unit-level shim), and the disjoint case is spec-violating
input, which caps it at 3.

---

## 3. Host bridge: root-bus window resources leaked on registration failure

**Where:** `drivers/pci/probe.c:997-1166` (`pci_register_host_bridge()`),
specifically :1045-1049 and :1068-1071 → `free:` at :1155-1165.

```c
list_splice_init(&bridge->windows, &resources);     /* :1046 */
err = device_add(&bridge->dev);                     /* :1047 */
if (err)
    goto free;                                      /* :1048-1049: local `resources` never freed */
...
err = device_register(&bus->dev);                   /* :1068 */
bus_registered = true;
if (err)
    goto unregister;                                /* :1070-1071: same local list leaked */
```

`free:` only optionally releases a domain number and puts/frees the bus;
it never splices `resources` back or calls `pci_free_resource_list()`.
Once the host bridge is released by the caller (`pci_create_root_bus()`
err_out put, probe.c:3264-3266, or the devm action), 
`pci_release_host_bridge_dev()` frees `bridge->windows` (:638) — which is
empty after the splice — so every `resource_entry` + `struct resource`
created for the root windows (via `pci_add_resource()` by the host driver)
is leaked. Same leak on the `device_register(&bus->dev)` failure path:
the entries are still only on the stack-local list when `unregister:`
runs. Trigger is the same class as the dropped double-put below
(duplicate sysfs name / fault-injected `device_add`), demonstrable with
kmemleak in QEMU (the technique used in the submitted double-put patch:
a test module occupying the `pci_bus` sysfs name makes registration fail
with `-EEXIST`).

Note: the double-put on this same path is **not** claimed here — it is a
submitted duplicate (below). This entry only claims the allocation leak,
which neither read diff addresses.

**Fix sketch:** on both error exits after the splice, free the local list
(`pci_free_resource_list(&resources)`) before returning the error (entries
are not yet linked into the bus at those points).

**Score: 2/5.** Real but leak-only on a rare error path, in the same
function as a pending patch; a reviewer will likely want it folded into
that patch rather than a separate submission.

---

## 4. `reset_method` sysfs store mutates `reset_methods[]` without the device lock

**Where:** `drivers/pci/pci-sysfs.c:1637-1701` (`reset_method_store`),
reader at `drivers/pci/pci.c:5239-5244` (`__pci_reset_function_locked`,
called under `pci_dev_lock` from `pci_reset_function`, pci.c:5323-5332).

The “” (disable-all) path writes `pdev->reset_methods[0] = 0`
(pci-sysfs.c:1646-1649) with no lock at all — it returns before the
`PM_RUNTIME_ACQUIRE` at :1652. The “default” and explicit-list paths run
`pci_init_reset_methods()` / per-method `PCI_RESET_PROBE` calls
(pci.c:5280-5288, pci-sysfs.c:1680-1699) and `memcpy` a new method list
(:1699) holding only a PM-runtime reference, **not** `device_lock(dev)`.
`reset_store` (`echo 1 > …/reset`, pci-sysfs.c:1559-1579) concurrently
executes `pci_reset_function()` → `__pci_reset_function_locked()` reading
the same byte array under the device lock. Result: KCSAN data race on
`dev->reset_methods[]`, and semantically a reset can proceed on a method
the user just disabled (or probe a method mid-reset, pci.c:5281), giving
spurious “supported” results written back into the list. Values written
are always valid indices (0..7), so this is a race/correctness bug, not
an OOB index. Root-only (0644 attr), two threads.

**Fix sketch:** take `device_lock(dev)` in `reset_method_store()` (move
the “” early-return under it — it currently also skips the PM reference
the other paths take) and in `reset_method_show()`.

**Score: 2/5.** KCSAN in QEMU with two root threads is a feasible proof,
and the fix is trivial, but sysfs-store locking races are often
deprioritised by PCI maintainers; included for completeness, lowest rank.

---

## Dropped duplicates (confirmed in-tree, already submitted — NOT claimed)

1. **Host-bridge double-put/UAF on root-bus `device_register()` failure**
   (`probe.c:1152-1153` `unregister: put_device(&bridge->dev)` plus bus
   release dropping `bus->bridge` again). Exact duplicate of
   “[PATCH] PCI: Fix host bridge double put in pci_register_host_bridge()”,
   Nirmoy Das, 2026-10-19 (Message-ID
   `20261019161636.2540334-1-nirmoyd@nvidia.com`; removes the stray
   `put_device`, with a KASAN QEMU repro occupying the `pci_bus` sysfs
   name). The same fix was also proposed by Yang Yingliang on 2022-10-18.
   **Dropped per hard gate.** (Finding 3 above is only the separate
   resource-leak half, which that diff does not touch.)
2. **`pciehp_configure_device()` NULL `pci_get_dsn()`**
   (`drivers/pci/hotplug/pciehp_pci.c:75-77`). Exact duplicate of
   “[PATCH] PCI: pciehp: Fix NULL pointer dereference in
   pciehp_configure_device()”, Priyank Rathod, 2026-10-12 (guards
   `dev ? pci_get_dsn(dev) : 0`; hypervisor-isolated-functions trigger;
   discussed by Wunner/Schnelle 2026-11-10). **Dropped.**

## Areas checked and found sound (no claim)

- `rom.c` — header/data-structure bounds, alignment, overflow checks
  (:99-226) are correct; `pci_read_rom` truncation (pci-sysfs.c:1514-1521)
  is safe. Recently hardened; no residual found.
- `pci-sysfs.c` config read/write (:707-867) — offset/count rechecked
  against `cfg_size` inside the handlers; no overrun into the kernfs buffer.
- Capability walks (`PCI_FIND_NEXT_CAP`/`EXT_CAP`, pci.h:148-180,199+)
  are TTL-bounded; EA entry parsing (pci.c:3344-3494) is bounded by
  `num_ent ≤ 63` and `A-R-R-A` checks, `pci_resource_name` is bounds-safe
  (pci.c:856-863).
- AER error-device refcounting (`add_error_device`/`aer_process_err_devices`,
  aer.c:1124-1147,1542-1556) and the GHES recover ring (:1361-1456) balance
  gets/puts correctly on all paths I traced.
- `remove.c` stop/destroy ordering and the `PCI_DEV_ADDED`/`PCI_DEV_REMOVED`
  bit guards (:20-59) are consistent; no double-remove found outside the
  documented caller-serialisation contract.

## Duplicate-search log (hard gate)

Direct `lore.kernel.org` and `patchwork.kernel.org` are behind an Anubis
bot wall from this environment (webfetch returns “Making sure you’re not a
bot!”), and the `websearch` tool failed HTTP 402 on all queries. Searches
were therefore run against the MARC mirror (`marc.info`, q=t subject
search over linux-pci/linux-kernel/git-commits-head) and full diffs read
where a hit was relevant. **lore.kernel.org/PatchWork/syzbot-direct are
UNVERIFIED for every entry** — no “clean” claim is made for them. Syzbot
dashboard was reachable but its title/text query parameters were ignored
(returned the generic dashboard), so syzbot is UNVERIFIED throughout.

Exact queries and verdicts:

1. VF-bus rescan (Finding 1)
   - `site:lore.kernel.org "pci_rescan_bus_bridge_resize" "bus->self" NULL virtfn rescan sysfs` — websearch HTTP 402; lore direct Anubis-blocked.
   - MARC `q=t&s=pci_rescan_bus_bridge_resize` — only refactor/rename commits, no fix.
   - MARC `q=t&s=bus_rescan_store` — *No hits found*.
   - MARC `q=t&s=virtfn+bus+self+rescan` — *No hits found*.
   - MARC `q=t&s=PCI+rescan+virtual+bus+SR-IOV+NULL` — *No hits found*.
   - Verdict: no duplicate found on the mirror; UNVERIFIED on lore/PatchWork/syzbot-direct.
2. bwctrl `__fls(0)` (Finding 2)
   - `site:lore.kernel.org pcie_bwctrl_select_speed __fls…` — HTTP 402 / Anubis.
   - MARC `q=t&s=pcie_bwctrl_select_speed` — merged commit `026e4bff` “PCI/bwctrl: Fix pcie_bwctrl_select_speed() return type” (2025-03-21, read in full): changes only the `!supported_speeds` fallback to share the `__fls` path; does **not** handle a non-zero-but-disjoint intersection. Residual case stands.
   - MARC `q=t&s=bwctrl+select+speed+zero` — *No hits found*.
   - Verdict: adjacent merged fix, disjoint case unaddressed; UNVERIFIED direct.
3. Host-bridge leak (Finding 3) / double-put (dropped)
   - MARC `q=t&s=pci_register_host_bridge` — hits incl. Nirmoy Das 2026-10-19 double-put patch and Yang Yingliang 2022-10-18 equivalent; both read in full (via MARC message pages): each only removes the stray `put_device`, neither frees the spliced `resources` list.
   - MARC `q=t&s=pci_register_host_bridge+memory+leak+windows` — *No hits found*.
   - Verdict: double-put = DUPLICATE (dropped); windows-leak not addressed in read diffs; PatchWork/lore-direct UNVERIFIED.
4. `reset_method` race (Finding 4)
   - MARC `q=t&s=reset+method+store+race` — *No hits found*.
   - Verdict: no duplicate found on the mirror; UNVERIFIED direct.
5. pciehp DSN (dropped)
   - MARC `q=t&s=pciehp_configure_device` — Priyank Rathod 2026-10-12 NULL-deref patch found and read in full; exact duplicate. Dropped.
