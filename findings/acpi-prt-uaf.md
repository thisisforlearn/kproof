# KASAN slab-use-after-free in `acpi_ut_update_object_reference` (`_PRT` reference-count walk)

- syzbot: <https://syzkaller.appspot.com/bug?extid=c6c92a97a9907f92fa1c>
- Subsystem: acpica; labels: actionable, prio:high
- Local tree: mainline `36727e33dc6a` (2026-12-07), shallow clone

## Status

**Root cause identified. Not a two-thread race.** It is a single-threaded error-path
reference-count imbalance in ACPICA: `acpi_ut_update_object_reference()` abandons its
walk when an update-state allocation fails, leaving the object graph half-updated, and
every caller ignores the error. The following `acpi_ut_remove_reference()` then fully
decrements the graph and frees objects that are still reachable from the `_PRT`
namespace node. The next `_PRT` evaluation dereferences them.

The bug is still present in the local mainline tree. Upstream ACPICA issue
[#1263](https://github.com/open-acpica/acpica/issues/1263) is open; no fix is merged in
either ACPICA or Linux as of 2026-12-08.

## Correcting the initial hypothesis

The task hypothesis was an SMP race between `acpi_pci_irq_enable()` and
`acpi_pci_irq_disable()`. That is not what this report is:

- The repro runs with `"procs":1`, and KASAN shows the **same task (PID 6000,
  `syz.0.17`) both freeing and reading** the object. The free happens in the `remove`
  syscall, the read in the later `rescan` syscall.
- The trigger is **fault injection**: `write('/proc/thread-self/fail-nth', '3')` with
  `failslab` armed, i.e. the 3rd slab allocation is forced to fail.

There is a secondary, latent concurrency problem: `acpi_rs_get_prt_method_data()` drops
the returned reference at `rsutils.c:460` *after* `acpi_ns_evaluate()` released the
interpreter/namespace mutex (`nseval.c:204-206` and `nseval.c:230-241` hold it only
around the evaluation). But no locking change is needed for, or would fix, the reported
crash: the corruption happens entirely within one thread.

## The object and its owner

`_PRT` is a namespace object (on QEMU q35 the method returns a named package such as
`PRTA`/`PRTP`, per the upstream patch analysis; the boot-time allocation stack below is
consistent with a package built by module-level code at table load). The namespace node
owns the package `P`; `P` owns its entry sub-packages/elements `E_i`, each of which has
its own refcount.

- `acpi_ns_attach_object()` takes the namespace reference (`nsobject.c:132`,
  `acpi_ut_add_reference(obj_desc)`).
- Each evaluation takes a temporary reference through
  `acpi_ex_resolve_node_to_value()` -> `acpi_ut_add_reference()` (`exresnte.c:117` for
  packages, call-site line in the report shows as `exresnte.c:135`).
- `acpi_rs_get_prt_method_data()` returns it with `acpi_ut_remove_reference(obj_desc)`
  (`rsutils.c:460`).
- Nobody else frees `_PRT` objects. There are no `_PRT` references in
  `drivers/acpi/pci_root.c`; the only consumer is `drivers/acpi/pci_irq.c`.

## The bug, step by step (local file:line)

1. `remove` of `0000:00:04.0` -> `pci_device_remove` -> `pci_disable_device` ->
   `pcibios_disable_device` -> `acpi_pci_irq_disable()` (`pci_irq.c:481`) ->
   `acpi_pci_irq_lookup()` (`pci_irq.c:299`) -> `acpi_pci_irq_find_prt_entry()`
   (`pci_irq.c:215`) -> `acpi_get_irq_routing_table()` (`rsxface.c:137`) ->
   `acpi_rs_get_prt_method_data()` (`rsutils.c:446`) -> `acpi_ut_evaluate_object()` ->
   `acpi_ns_evaluate()` executes `_PRT` under the interpreter lock.
2. AML name resolution reaches the named package and calls
   `acpi_ut_add_reference(P)` (`utdelete.c:677`) ->
   `acpi_ut_update_object_reference(P, REF_INCREMENT)` (`utdelete.c:482`).
3. In the package case (`utdelete.c:529-573`) each complex element is deferred with
   `acpi_ut_create_update_state_and_push()` (`utdelete.c:563`). The state comes from
   the global state cache (`utstate.c:156-176`; `utmisc.c:157-179`). Under
   `fail-nth=3`, `acpi_ut_create_update_state()` returns NULL -> `AE_NO_MEMORY`.
4. `goto error_exit` (`utdelete.c:565-567` -> `utdelete.c:649-661`) returns the error
   **without rolling back**. Deferred sub-objects were never incremented, and the main
   object is only updated last, at `utdelete.c:632` - which was not reached.
5. `acpi_ut_add_reference()` discards the status (`utdelete.c:694`), so method execution
   and `acpi_ut_evaluate_object()` report success. The log only shows:
   `ACPI Error: AE_NO_MEMORY, Could not update object reference count (20260408/utdelete-651)`.
6. `acpi_rs_get_prt_method_data()` now calls `acpi_ut_remove_reference(obj_desc)`
   (`rsutils.c:460`) -> a **complete** decrement walk: elements are queued, the parent's
   count is decremented at `utdelete.c:632` (`acpi_ut_update_ref_count`,
   `utdelete.c:364-458`), and when a count reaches 0
   `acpi_ut_delete_internal_obj()` frees it (`utdelete.c:435-437` ->
   `utdelete.c:316` -> `utobject.c:402` -> `acpi_os_release_object`, `osl.c:1661`).
   Sub-objects whose increment was skipped are decremented from 1 to 0 and freed while
   their parent package still stores pointers to them. `acpi_ut_remove_reference()`
   also ignores the status (`utdelete.c:740`).
7. The same task then does `rescan` -> `pci_bus_add_devices` -> `pcie_portdrv_probe` ->
   `pci_enable_device` -> `acpi_pci_irq_enable()` (`pci_irq.c:384`, lookup at 414) ->
   `_PRT` is evaluated again -> `acpi_ut_add_reference(P)` -> package loop reads
   `next_object->common.type` at `utdelete.c:544` from the already-freed element `E_i`
   -> KASAN UAF.

`Acpi-Operand` layout (`acobject.h:46-51`): `next_object` 0-7, `descriptor_type` 8,
`type` 9. The report's "9 bytes inside of 72-byte region" is exactly `common.type`,
matching the `switch (next_object->common.type)` at `utdelete.c:544`.

The mirror-image failure is equally bad: an aborted **decrement** walk leaves objects
over-referenced and leaks them, and can leave a package whose element was already freed
still holding the pointer.

## Evidence

- syz repro (`x=103a8c81580000`), abbreviated:
  - `write(/proc/thread-self/fail-nth, "3")` (failslab)
  - `write(/sys/bus/pci/devices/0000:00:04.0/remove, "1")`
  - `write(/sys/bus/pci/rescan, "1")`
- crash log (`x=1340e469580000`):
  - `FAULT_INJECTION: forcing a failure` with
    `acpi_ut_create_update_state_and_push -> acpi_ut_update_object_reference -> acpi_ut_add_reference -> acpi_ex_resolve_node_to_value -> ... -> acpi_rs_get_prt_method_data -> ... -> acpi_pci_irq_disable`
  - `ACPI Error: AE_NO_MEMORY, Could not update object reference count (20260408/utdelete-651)`
  - then, after the rescan, KASAN:
    - read: `acpi_ut_update_object_reference+0x701` `utdelete.c:544` <-
      `acpi_ut_add_reference` `utdelete.c:694` <- `acpi_ex_resolve_node_to_value`
      `exresnte.c` <- ... <- `acpi_pci_irq_enable` `pci_irq.c:414`
    - free: `acpi_ut_update_ref_count.part.0` `utdelete.c:436` <-
      `acpi_ut_update_object_reference` `utdelete.c:632` <- `acpi_ut_remove_reference`
      `utdelete.c:740` <- `acpi_rs_get_prt_method_data` `rsutils.c:460` <-
      ... <- `acpi_pci_irq_disable` `pci_irq.c:499`
    - alloc: task 1 at boot, `acpi_ds_build_internal_package_obj` (`dspkginit.c:92`)
      during `acpi_load_tables` / `acpi_init`.

## Existing patches / discussion

- linux-acpi, 2026-10-23, Rahul Rao: `[PATCH] ACPI: ACPICA: Fall back to inline
  recursion if update state allocation fails`
  (`20261023074502.103681-1-shreeramrahul94@gmail.com`), for duplicate report
  extid `e1268acad3c273b12120`.
- linux-acpi, 2026-11-04, Rafael J. Wysocki: asked that this be submitted upstream to
  ACPICA GitHub, since Linux receives ACPICA changes from there.
- linux-acpi, 2026-10-27, Jeff Bindel: `[PATCH] ACPICA: Do not abandon reference count
  update on allocation failure`, for duplicate report extid `5725792ce6a9938d1b24`;
  syzbot tested the Linux form and the repro no longer triggered.
- ACPICA GitHub PR #1247 (the Bindel change): closed **not merged** on 2026-11-16.
- ACPICA GitHub issue #1263, "Reference count update is abandoned if an allocation
  failure happens" (open, 2026-11-16): maintainers acknowledge the bug and state the
  preferred solution is to update the object directly instead of pushing it on the
  stack, bounded to a reasonable recursion depth.

No patch has been merged into ACPICA or Linux; the local tree still has the vulnerable
code.

## Fix sketch (not applied)

Fix belongs in ACPICA reference handling, `drivers/acpi/acpica/utdelete.c` - not in
`pci_irq.c` locking.

```c
/* package case, utdelete.c:562 */
status = acpi_ut_create_update_state_and_push(next_object, action, &state_list);
if (ACPI_FAILURE(status)) {
        /* OOM: do not abandon the walk; update this sub-object right away */
        (void)acpi_ut_update_object_reference_depth(next_object, action, depth + 1);
}
/* same for bank_field (utdelete.c:584) and index_field (utdelete.c:598) */
```

- Turn `acpi_ut_update_object_reference()` into a thin wrapper around
  `acpi_ut_update_object_reference_depth(object, action, depth)`; cap `depth` (e.g.
  16-64) so a self-referencing package cannot exhaust the kernel stack (ACPICA can
  build self-referencing objects, per the PR #1247 review).
- The recursion only happens after an allocation has just failed, so it is rare and,
  for real firmware, shallow; normal operation keeps using the state stack.
- Remove `error_exit` (or keep it only for an unreachable depth-limit error), so the
  function can never return with counts half-updated.
- Why not other approaches: callers cannot handle an error (void returns at
  `utdelete.c:694`/`740`), and rollback is unreliable because a decrement walk may
  already have freed objects. Preallocating states is not possible without knowing the
  graph size. Serializing `_PRT` evaluation in `pci_irq.c` would not help, since the
  corruption is single-threaded.
- Optional hardening, not a fix: move `acpi_ut_remove_reference()` (`rsutils.c:460`)
  under the interpreter lock to avoid add/remove interleaving between concurrent `_PRT`
  evaluations of different PCI devices.

## Confidence

**High (~0.9)** for the root cause: the fault-injection stack, the ACPI `AE_NO_MEMORY`
message, the same-task free/read, the exact `common.type` offset, and independent
upstream analysis/patches all agree. Confidence that the fix location is ACPICA rather
than `pci_irq.c`: high. Open uncertainty is only which object in the graph is freed
first in each variant (the parent package vs. an element); the invariant violation is
the same.

## Repro next step

Boot a QEMU q35 kernel with `CONFIG_KASAN`, `CONFIG_FAILSLAB`,
`CONFIG_FAULT_INJECTION` (as in the syzbot config), then replay:

```
echo 3 > /proc/thread-self/fail-nth
echo 1 > /sys/bus/pci/devices/0000:00:04.0/remove
echo 1 > /sys/bus/pci/rescan
```

Expect `ACPI Error: AE_NO_MEMORY, Could not update object reference count` followed by
the KASAN UAF. Then apply the bounded-recursion fallback and re-run to confirm it no
longer triggers (syzbot already did this for one form on a duplicate report).
