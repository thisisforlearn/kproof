# ACPI core hunt — findings8 (2026-12-15)

Scope (exclusive, read-only kernel at `D:\bugs-in-linux\linux`, single-commit
snapshot `36727e33d`): `drivers/acpi/{bus.c,scan.c,tables.c,osl.c,sysfs.c,
device_sysfs.c,ac.c,battery.c}` only. Platform drivers not audited.
No kernel files modified, no build/run performed (per task constraints);
all line numbers re-read and confirmed in the tree as-is. Proof recipes are
static/QEMU-`-acpitable` designs, not executed results.

## HARD GATE — duplicate search (lore / PatchWork / syzbot)

Status for **every** candidate below: **UNVERIFIED — search blocked.**

Tried 2026-12-15:
- `websearch` (lore/PatchWork/syzbot queries per candidate): HTTP 402.
- `https://lore.kernel.org/linux-acpi/?q=acpi_bus_get_ejd` and
  `https://patchwork.kernel.org/project/linux-acpi/list/?q=...`:
  Anubis bot wall ("Making sure you're not a bot").
- syzbot search URL: 404; DuckDuckGo HTML: bot challenge; Bing: locale junk.
- Local `git log` in the snapshot tree: single commit, no history to search.

No duplicate was found by any available channel, but none can be ruled out.
Before submitting any of these, re-run the gate on lore.kernel.org /
PatchWork / syzbot dashboard with the function names below and drop dupes.
Do not submit on the basis of this file alone.

## Summary ranking

| # | Bug | File:line | Score/5 | QEMU proof |
|---|-----|-----------|---------|------------|
| 1 | `_EJD` result used as string without type check → bogus pointer deref at boot scan | `scan.c:983-988` | 4.5 | Easy: crafted SSDT, crash during scan, no trigger needed |
| 2 | Empty `_CID` package → `count-1` u32 underflow in `cid` sysfs show → OOB slab read | `device_sysfs.c:421-424` | 4 | Easy: SSDT + `cat .../cid`, KASAN catches |
| 3 | `_PRW` result used as package without outer type check → type-confused `elements[]` deref | `scan.c:1014-1027` | 4 | Easy-medium: SSDT `_PRW` returns crafted Buffer |
| 4 | `acpi_map_lookup()` `phys+size` overflow matches wrong (low) mapping for phys ≈ 2^64 | `osl.c:234-236` (+359-360) | 3.5 | Medium: patched FADT GAS `xgpe0_block` near 2^64, faults on GPE access |
| 5 | ACPI table validation-ref leaks in sysfs init (×2 sites) | `sysfs.c:368-374`, `sysfs.c:533-551` | 3 | Hard guest-visible proof; code-obvious, trivial fix |
| 6 | `acpi_table_initrd_scan()` NULL-deref if `acpi_os_map_memory()` fails | `tables.c:619-621` | 2.5 | Hard: needs map failure injection; sibling fn checks |
| 7 | STAO/SPCR fields read without minimum-length check | `scan.c:2888`, `scan.c:2922-2925` | 2 | Truncated `-acpitable` STAO/SPCR; OOB stays in page → no reliable crash |

---

## 1. `_EJD` type confusion — `scan.c:971-991` (4.5/5)

Re-read confirmed:

```c
983:  status = acpi_evaluate_object(handle, "_EJD", NULL, &buffer);
984:  if (ACPI_SUCCESS(status)) {
985:      obj = buffer.pointer;
986:      status = acpi_get_handle(ACPI_ROOT_OBJECT, obj->string.pointer, ejd);
987:      kfree(buffer.pointer);
988:  }
```

`acpi_evaluate_object()` is untyped. `union acpi_object` (`actypes.h:908-951`)
overlays `integer.value` and `string.pointer` at the same offset 8. A `_EJD`
method returning an Integer/Package/Buffer makes `obj->string.pointer` the
raw integer value / buffer pointer / package elements pointer, and
`acpi_get_handle()` then walks it as a pathname string → kernel fault on a
bogus address (e.g. `Return(1)` → pointer `0x1`; `Return(0x4141414141414141)`).

Trigger path is unconditional during enumeration: `acpi_bus_attach()`
(`scan.c:2421-2422`) calls `acpi_bus_get_ejd()` for every device.
No userspace action needed.

QEMU proof (not run): SSDT (iasl) with a present device, e.g.

```
Device (DEV0) { Name (_HID, "INT0001")
  Method (_EJD, 0) { Return (0x4141414141414141) } }
```
`-acpitable sig=SSDT,rev=2,oemid=...,file=ejd.aml` → expect oops in
`acpi_get_handle`/`acpi_ns_get_node` path during `acpi_bus_scan`.
Even `Return(1)` suffices.

Fix (1 line, mirrors typed checks elsewhere in this file):

```c
if (ACPI_SUCCESS(status)) {
    obj = buffer.pointer;
    if (!obj || obj->type != ACPI_TYPE_STRING)
        status = AE_TYPE;
    else
        status = acpi_get_handle(ACPI_ROOT_OBJECT, obj->string.pointer, ejd);
    kfree(buffer.pointer);
}
```

Mergeability: high. `_EJD` is specified to return a string path; malformed
firmware AML must not be trusted (kernel already type-checks `_PRx` results
at `scan.c:1140` and battery packages at `battery.c:531`).

## 2. Empty `_CID` → underflow in `cid_show` — `device_sysfs.c:406-430` (4/5)

Re-read confirmed:

```c
417:  if (info->valid & ACPI_VALID_CID) {
418:      struct acpi_pnp_device_id_list *cid_list = &info->compatible_id_list;
419:      int i;
420:
421:      for (i = 0; i < cid_list->count - 1; i++)
422:          len += sysfs_emit_at(buf, len, "%s,", cid_list->ids[i].string);
423:
424:      len += sysfs_emit_at(buf, len, "%s\n", cid_list->ids[i].string);
425:  }
```

`count` is `u32` (`actypes.h:1170-1174`). ACPICA accepts an empty `_CID`
package: `acpi_ut_execute_CID()` (`acpica/utids.c:227-234,303`) sets
`count = package.count` (0) and succeeds; `acpi_get_object_info()` then sets
`ACPI_VALID_CID` with `count == 0` (`acpica/nsxfname.c:304-312,410`).
`cid_show` then computes `count - 1 == 0xFFFFFFFF`; `i` (int) converts to
unsigned in the comparison, so the loop walks `ids[]` far past the kmalloc'd
`info` allocation, interpreting string-area bytes as `ids[i].string`
pointers and dereferencing them via `%s`. Even without the loop, line 424
reads `ids[0]` which does not exist when count is 0. KASAN (slab-out-of-bounds)
or a wild-pointer fault is expected.

Trigger: device is enumerated normally (scan loops `i < count`, fine); the
`cid` attribute is visible whenever `_CID` exists (`device_sysfs.c:593-594`).

QEMU proof (not run): SSDT device with `_HID` + `Method(_CID,0){Return(Package(){})}`,
boot, then `cat /sys/bus/acpi/devices/<hid>:00/cid` → oops/KASAN splat in
`cid_show`. Unprivileged read (0444).

Fix: guard `count == 0` (or loop `i + 1 < count` and skip the trailing emit
when empty), then a single trailing emit only when count > 0.

## 3. `_PRW` outer package type not checked — `scan.c:994-1047` (4/5)

Re-read confirmed `scan.c:1014-1028`:

```c
1014:  package = (union acpi_object *)buffer.pointer;
1016:  if (!package || package->package.count < 2)
1017:      goto out;
1019:  element = &(package->package.elements[0]);
1023:  if (element->type == ACPI_TYPE_PACKAGE) {
1024:      if ((element->package.count < 2) ||
1025:          (element->package.elements[0].type != ACPI_TYPE_LOCAL_REFERENCE) || ...
```

No check that the outer object is `ACPI_TYPE_PACKAGE` before reading
`package.count`/`package.elements`. For a Buffer return, `count` aliases
`buffer.length` (offset 4) and `elements` aliases `buffer.pointer`
(offset 8, `actypes.h:921-931`). Crafted Buffer contents become a fake
`acpi_object` array: bytes `[0..3]=4` (PACKAGE), `[4..7]=2`,
`[8..15]=0x4141414141414141` pass the count test and the nested
`elements[0].type` read faults at the controlled address. For a String
return the same aliasing holds via `string.length`/`string.pointer`.
If the early checks pass, `acpi_extract_power_resources()` (`power.c:156`)
also iterates the forged `count`.

Contrast with the correct pattern in the same file: `acpi_bus_init_power_state`
checks `package->type == ACPI_TYPE_PACKAGE` (`scan.c:1140`), and battery
`extract_package()` checks it (`battery.c:531`). Called for every device
with `_PRW` during `acpi_init_device_object()` (`scan.c:1879-1905` via
`acpi_bus_get_wakeup_device_flags`), i.e. at boot scan.

QEMU proof (not run): any SSDT device with a `_PRW` method returning
`Buffer(0x20){0x04,0,0,0, 0x02,0,0,0, 0x41,...}` → fault in
`acpi_bus_extract_wakeup_device_power_package` during scan.

Fix: add `package->type != ACPI_TYPE_PACKAGE` to the line-1016 guard.
(Also covers the dead `if (!element)` at 1020.)

## 4. `acpi_map_lookup()` phys+size overflow — `osl.c:228-283,359-360` (3.5/5)

Re-read confirmed:

```c
234:  list_for_each_entry_rcu(map, &acpi_ioremaps, list, ...)
235:      if (map->phys <= phys &&
236:          phys + size <= map->phys + map->size)
237:          return map;
```

With `phys = 0xFFFFFFFFFFFFFFFC, size = 8`, `phys + size` wraps to 4, which
satisfies `<= map_end` for essentially any existing low mapping, so a high
crafted address falsely matches the first low map. Callers then compute
`map->virt + (phys - map->phys)` (`osl.c:250,263,378`), which wraps to a
wild pointer before the real mapping; `acpi_os_read_memory/write_memory`
(`osl.c:745-818`) then read/write through it. Same pattern in
`acpi_map_lookup_virt()` (277-279), and `round_up(phys + size, ...)` at
359-360 wraps when creating a new mapping.

Reachable inputs in scope: crafted FADT GAS addresses — e.g. patching
`xgpe0_block` (SystemMemory, width 64) to `0xFFFFFFFFFFFFFFFC` in a
`-acpitable` FADT makes `acpi_os_map_generic_address()` (`osl.c:458-471`,
called from `acpi_os_initialize` at 1691-1694, after tables are already
mapped low) return the wrapped pointer, stored in
`acpi_gbl_xgpe0_block_logical_address` and dereferenced by later GPE code.
BERT/CCEL sysfs data (`sysfs.c:416-450`) already overflow-checks
`addr+size` — showing the intended pattern — but the OSL lookup itself,
used by GAS/table/OpRegion paths, does not.

Fix: subtraction-form range test (no addition):
`phys >= map->phys && phys - map->phys <= map->size && size <= map->size - (phys - map->phys)`,
and `check_add_overflow(phys, size, ...)` (or `phys > U64_MAX - size` bail)
at `acpi_os_map_iomem` entry; apply the same to `acpi_map_lookup_virt`.

Note ACPICA's own `exregion.c:99-116` has an analogous addition-check; the
OSL-layer fix in scope protects all callers regardless. QEMU proof is more
work here (needs FADT GAS patch + GPE access to fault), hence 3.5.

## 5. Table validation-ref leaks in sysfs init — `sysfs.c:344-382,513-551` (3/5)

Re-read confirmed two sites; `acpi_tb_get_table()` increments
`validation_count` (`acpica/tbutils.c:379-391`) and callers must
`acpi_put_table()`:

(a) Probe leak, `sysfs.c:368-370`: `!acpi_get_table(sig, 2, &header)` on
success is used only as a boolean; `header` is never put.

(b) Loop leak, `sysfs.c:532-551`: every successful
`acpi_get_table_by_index()` result is overwritten next iteration (or dropped
on the `break` paths at 542-548) without `acpi_put_table(table_header)`.
Contrast `acpi_table_show()` in the same file (333-341) which puts correctly.

Effect is a permanent validation/mapping ref per boot table (and per
dynamically installed table via `acpi_sysfs_table_handler`, 384-414, which
reaches site (a)): tables are pinned, never invalidated/unmapped after
uninstall. Not a crash; proof in-guest is indirect (dynamic-table unload
leak), so score 3 despite trivial, obviously-correct fix: put `header` in
(a) after capturing the boolean; put `table_header` at loop tail and on
both `break` paths in (b).

## 6. `acpi_table_initrd_scan()` NULL deref — `tables.c:618-621` (2.5/5)

Re-read confirmed:

```c
619:  table = acpi_os_map_memory(acpi_tables_addr + table_offset, ACPI_HEADER_SIZE);
620:  if (table_offset + table->length > all_tables_size) {   /* no NULL check */
```

The sibling `acpi_table_initrd_override()` in the same file checks exactly
this (`tables.c:561-564`: `if (!table) return AE_NO_MEMORY;`).
`acpi_os_map_memory()` returns NULL on ioremap/kmap failure
(`osl.c:353-366`). Requires `CONFIG_ACPI_TABLE_UPGRADE` + initrd/cpio table
override (`-initrd` with `kernel/firmware/acpi/` entries), and a mapping
failure that is hard to force from QEMU (tables sit in memblock-reserved RAM;
early `__acpi_map_table` rarely fails) — hence 2.5. Fix is the missing
3-line NULL check mirroring the sibling, with `WARN_ON(1)`/return.

## 7. STAO/SPCR truncated-length reads — `scan.c:2876-2929` (2/5)

Re-read confirmed: `acpi_get_spcr_uart_addr()` reads
`spcr_ptr->serial_port.address` (offset 44 in `actbl3.h:102-106`) with no
`header.length >= offsetof(...)` check; `acpi_scan_init()` reads
`stao_ptr->ignore_uart` (offset 36, `actbl3.h:330-333`) checking only
`length > sizeof(struct acpi_table_stao)` for a log message (2922-2923)
before the unguarded read at 2925. A `-acpitable` STAO with
`length == 36` (header only) or truncated SPCR is installed by ACPICA
(basic header validation only) and read past its declared length. In
practice the byte lies within the same ioremap'd page, so a reliable crash
is unlikely — this is a defensive-validation fix (pattern already applied
to BERT at `sysfs.c:456-457`), scored 2. Fix: require
`length >= sizeof(struct acpi_table_stao)` / `>= sizeof(struct acpi_table_spcr)`
before dereferencing those fields (still put the table).

---

## Checked and not counted

- `battery.c extract_package()` (524-565): type-checks package and element
  types; string `strscpy` bounded by `MAX_STRING_LENGTH`. No bug found in
  the `_BIF/_BIX/_BST` paths audited (`_BST` negative-capacity handling
  degrades to `-ENODEV`/nonsense values, no OOB). ThinkPad-quirk int
  multiplications (`battery.c:608-617,1082`) are signed-overflow-prone with
  adversarial `_BIF` values but only under DMI vendor matches and wrap
  benignly in practice; not scored as mergeable.
- `ac.c`: probe error paths correctly avoid registering `battery_nb`
  before the point of failure; `acpi_ac_remove()` assumes registration,
  which probe guarantees on success. No leak/UAF found.
- `device_sysfs.c description_show()` (464-497): `utf16s_to_utf8s()` never
  returns negative (`fs/nls/nls_base.c:189-244`, returns `op - s >= 0`),
  so `buf[result++]` cannot write at -1. Not a bug.
- `sysfs.c acpi_data_show()` (416-450): already `check_add_overflow`s
  `addr+size` and clamps count. BERT/CCEL minimum lengths checked
  (456-457, 471-472) — though region address/length themselves are
  firmware-trusted (root-only 0400), same trust class as #7, not scored.
- `bus.c _OSC` (224-235): return validated (`type == BUFFER` and
  `length == cap->length`, cap ≥ 2 dwords enforced at 296-299/342) before
  `retbuf[]` indexing. No bug.
- Hotplug lifetime (`scan.c:506-563`, `osl.c:1189-1224`, `bus.c:576-629`):
  schedule transfers the `acpi_get_acpi_dev` ref to the work item and
  `acpi_device_hotplug()` drops it (560); `acpi_scan_drop_device` work
  ordering re-checked — no UAF found in scope. `acpi_device_del_work_fn`
  list handling (632-660) is mutex-correct on re-read.

## Method note

Files read in full: `tables.c`, `sysfs.c`, `osl.c`, `device_sysfs.c`,
`ac.c`, `bus.c`; `scan.c`/`battery.c` read in full except long DMI tables
skimmed. Cross-checked `union acpi_object` layout, ACPICA `_CID` handling
(`utids.c`, `nsxfname.c`), table refcount semantics (`tbutils.c`,
`tbxface.c`), and in-file correct-pattern counterparts for each finding.
Scratch dir `artifacts\tmp-w8-acpi\` created, unused (no scripts needed).
