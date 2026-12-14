# EFI firmware core hunt — findings6/efi-hunt.md

- Date: 2026-12-14. Scope (exclusive): `linux/drivers/firmware/efi/` only —
  `vars.c`, runtime services (`runtime-wrappers.c`, capsule paths), memmap
  parsing (`memmap.c`, `efi.c` config-table/memreserve parsing, `efi-init.c`),
  `esrt.c`, plus same-directory variable backends (`stmm/`, `efi-pstore.c`)
  where they implement the efivars operations. Kernel tree:
  VERSION=7 PATCHLEVEL=4 SUBLEVEL=0 EXTRAVERSION=-rc6 (`linux/Makefile:1-5`,
  re-read). Kernel was READ-ONLY; no build/run/commit performed. Every line
  number below was re-read and confirmed in the final pass (noted per finding).
- Context-only note: `fs/efivarfs/` is outside the exclusive scope; it is
  cited only as the in-tree caller/proof route for `vars.c` findings.
- Duplicate-search HARD GATE: **UNVERIFIED for every finalist** — web search
  returned HTTP 402 and lore/Patchwork returned an Anubis bot-wall (exact
  attempts per finding). Do not submit any of these without a fresh
  lore/Patchwork/syzbot check by a human with working web access. No finding
  below is claimed to be novel.
- Scores are confidence/mergeability as a small fix patch, /5, including
  proof feasibility. None is rated 4-5: no bug was proven reachable by an
  unprivileged user on stock OVMF, and no execution proof was permitted.

---

## F1. `efivar_query_variable_info()` dereferences `__efivars` unlocked and unchecked — NULL-deref/UAF on unregister — 3.5/5

- Site: `linux/drivers/firmware/efi/vars.c:257-266` (re-read confirm):
  ```c
  efi_status_t efivar_query_variable_info(u32 attr, ...)
  {
      if (!__efivars->ops->query_variable_info)
          return EFI_UNSUPPORTED;
      return __efivars->ops->query_variable_info(...);
  }
  ```
  There is no `efivar_lock()` and no `!__efivars || !__efivars->ops` check,
  unlike its siblings: `efivar_lock()`/`efivar_trylock()` check both under
  `efivars_lock` (`vars.c:146`, `:162`), `efivar_supports_writes()` checks
  `__efivars &&` (:134), and `efivar_set_variable()` goes through
  `efivar_lock()` (:247). `efivars_unregister()` sets `__efivars = NULL`
  under the same lock (`vars.c:108`, `:123`) but sends no notifier event.
- Reachable path: the sole in-tree caller is efivarfs `statfs`
  (`fs/efivarfs/super.c:111-113`, context only), guarded only by
  `efi_rt_services_supported(EFI_RT_SUPPORTED_QUERY_VARIABLE_INFO)` (:98) —
  not by `efivar_is_available()`. Mount-time availability is checked
  (`super.c:537`), but a mounted efivarfs survives provider removal.
  Providers that unregister at runtime: `tee_stmm_efi_remove()` ->
  `efivars_unregister()` then re-register generic ops
  (`stmm/tee_stmm_efi.c:516-520`, `:576-579`) — a statfs in the gap sees
  `__efivars == NULL`; `gsmi_exit()` unregisters and never re-registers
  (`drivers/firmware/coreboot/gsmi.c:1075`, outside scope, cited as the
  unregister route). After `efivars_unregister()` module text for a
  provider such as `tee_efivar_ops` can also be freed, so even a
  check-then-deref race can call an unloaded function pointer.
- Trigger: mount efivarfs, loop `statfs` (e.g. `df`) while unloading the
  tee-stmm-efi client (ARM) or gsmi module. On x86/OVMF with the generic
  ops there is no runtime unregister path, so stock-OVMF proof is unlikely.
- Impact: NULL-deref oops in `efivar_query_variable_info()` (process
  context, statfs) or call into unloaded module text. Admin-triggered
  (unload/mount), hence not higher.
- Likely fix: mirror `efivar_set_variable()`: take `efivar_lock()`, return
  `EFI_ABORTED`/`EFI_NOT_FOUND` on `-ENODEV`, call, then `efivar_unlock()`.
  A bare `if (!__efivars)` check would fix the NULL case but not the
  provider-swap/module-unload race.
- Proof feasibility: **code-level proof only in this hunt** (no build/run).
  QEMU proof needs an unloadable efivars provider: ARM64 QEMU + OP-TEE +
  StMM (tee-stmm remove racing `df`), or coreboot/QEMU gsmi. Not x86 OVMF
  generic-ops. Honest status: bug certain by inspection, timing window not
  demonstrated.
- Duplicate search: **UNVERIFIED**. Attempts:
  `websearch("lore patch efivar_query_variable_info NULL __efivars vars.c")`
  -> HTTP 402; `webfetch(https://lore.kernel.org/all/?q=efivar_query_variable_info+NULL)`
  -> Anubis bot-wall.

## F2. `efivar_ssdt_load()` conflates byte/char counts: uninitialised compare, `name_size==0` underflow to stack overflow, unbounded `krealloc` — 3.5/5

- Site: `linux/drivers/firmware/efi/efi.c:268-306` (re-read confirm):
  ```c
  unsigned long name_size = 256;              /* :270 */
  ...
  status = efi.get_next_variable(&name_size, name, &guid);   /* :289 */
  } else if (status == EFI_BUFFER_TOO_SMALL) {
      name_tmp = krealloc(name, name_size, GFP_KERNEL);      /* :293-294 */
  ...
  limit = min(EFIVAR_SSDT_NAME_MAX, name_size);              /* :303 */
  ucs2_as_utf8(utf8_name, name, limit - 1);                  /* :304 */
  if (strncmp(utf8_name, efivar_ssdt, limit) != 0)           /* :305 */
  ```
  `EFIVAR_SSDT_NAME_MAX` is 16 (`efi.c:251`), `utf8_name[16]` (:284), and
  the cmdline target is at most 15 chars (`efivar_ssdt_setup()`, :253-266).
  `name_size` is a **byte** count from `GetNextVariableName`, but
  `limit - 1` is passed as the **character/byte budget** to
  `ucs2_as_utf8()` (`include/linux/ucs2_string.h:21-27`) and as the
  `strncmp()` length.
- Consequences, in increasing severity:
  1. Normal firmware, max-length name: a 15-char variable name has
     `name_size = 32` bytes, so `limit = 16`, conversion budget 15 fills
     `utf8_name[0..14]` and `ucs2_as_utf8_l()` writes **no NUL** when the
     budget is exhausted (`lib/ucs2_string.c:161-162`). `strncmp(...,16)`
     then reads uninitialised `utf8_name[15]` against `efivar_ssdt[15]==0`
     — a KMSAN-style uninit read, and in practice the 15-char SSDT name
     fails to match, so the overlay silently never loads.
  2. Crafted firmware returning success with `name_size == 0`: `limit==0`,
     `limit - 1` (int) becomes -1, passed as a huge `unsigned long` budget
     to `ucs2_as_utf8()` — conversion writes past the 16-byte stack buffer
     until a UCS2 NUL in the (larger) name buffer: stack smash. Similarly
     `name_size==1` gives budget 0 and an all-uninitialised compare.
  3. Crafted firmware returning ever-growing `EFI_BUFFER_TOO_SMALL` sizes:
     `krealloc()` at :294 is uncapped (contrast the kernel-wide
     `EFI_VAR_NAME_LEN` = 1024, `include/linux/efi.h:1084`, used by the
     efivarfs/STMM paths). The scan runs at `subsys_initcall` (:484-486,
     caller), so this is unbounded allocation/boot hang during init.
     `krealloc(name, 0)` returning `ZERO_SIZE_PTR` on a `name_size==0`
     BUFFER_TOO_SMALL reply is the same class: the next
     `get_next_variable()` at :289 would write through `ZERO_SIZE_PTR`.
- Trigger: (1) needs no crafted firmware at all — boot OVMF with
  `efivar_ssdt=<15-char name>` and a variable of exactly that name in
  NVRAM. (2)/(3) need a misbehaving `GetNextVariableName` implementation.
- Likely fix: capture the return value of `ucs2_as_utf8()`, NUL-terminate
  explicitly, compare with `strlen(efivar_ssdt)`/`!=` on the converted
  length; treat `name_size==0/odd` as an error and skip; cap growth at
  `EFI_VAR_NAME_LEN` and fail the scan above it.
- Proof feasibility: **OVMF-feasible for (1)**: build with
  `CONFIG_EFI_CUSTOM_SSDT_OVERLAYS` (default `ACPI_TABLE_UPGRADE`,
  `Kconfig:225-228`), create a 15-char EFI variable holding a valid SSDT
  via efivarfs on a first boot (persisted in the QEMU pflash vars copy),
  reboot with `efivar_ssdt=<that name>`, observe the overlay is not loaded
  (`acpi` table list / `dmesg`). Deterministic enough to demonstrate
  (uninit byte is usually non-zero; KMSAN build makes it explicit).
  (2)/(3) need a patched OVMF variable driver — not stock QEMU.
- Duplicate search: **UNVERIFIED**. Attempt:
  `websearch("lore patch efivar_ssdt_load limit name_size ucs2_as_utf8")`
  -> HTTP 402; lore fetch -> Anubis bot-wall (as F1).

## F3. STMM get-variable/get-next-variable trust firmware-returned sizes before `memcpy` — OOB read/write from shared comm buffer — 3/5

- Sites: `linux/drivers/firmware/efi/stmm/tee_stmm_efi.c:341-342` and
  `:391`, `:397` (re-read confirm):
  ```c
  /* tee_get_variable(), after SUCCESS + property check */
  memcpy(data, (u8 *)var_acc->name + var_acc->name_size,
         var_acc->data_size);                                   /* :341-342 */
  ...
  /* tee_get_next_variable() */
  *name_size = var_getnext->name_size;                          /* :391 */
  ...
  memcpy(name, var_getnext->name, var_getnext->name_size);      /* :397 */
  ```
  `var_acc->data_size/name_size` and `var_getnext->name_size` are `size_t`
  fields in the shared memory buffer filled by StandaloneMM
  (`stmm/mm_communication.h:139-145`, `:169-173`). Nothing validates them
  against the allocated payload or the caller's buffer:
  - `tee_get_variable()` allocated `tmp_dsize` bytes of data space and
    trimmed to `max_payload_size` (:303-310), yet copies
    `var_acc->data_size` bytes from `name + var_acc->name_size` (offset
    also unchecked, so even a "matching" size can shift the source).
    Inflated `data_size` => heap overflow of the caller's `data` buffer
    (efivarfs allocates a page-sized buffer for this) plus OOB read past
    the `alloc_pages_exact()` comm buffer (:344 frees exactly
    `COMM_BUF_SIZE(payload_size)`).
  - `tee_get_next_variable()` trimmed the output to `out_name_size` when
    the caller's `*name_size` exceeded `max_payload_size` (:371-375), yet
    copies `var_getnext->name_size` bytes into the caller's `name` buffer
    (:397) — overflow if the returned size exceeds the original
    `*name_size`, source OOB if it only exceeds the trimmed size.
  - The `EFI_BUFFER_TOO_SMALL` replies (:324-326, :389-391) also publish
    the unchecked size to the caller as the required size; the retry then
    trusts it in the size arithmetic at :299-310 / :371-375. (A related
    wrap: `name_size + tmp_dsize` at :304 can wrap for a near-`SIZE_MAX`
    `*data_size`, defeating the trim; callers are kernel-internal with
    sane sizes, so this is a hardening note, not the headline.)
- Trust model: StMM runs in the secure world and is expected to be
  correct, but the normal-world kernel copies from a shared buffer whose
  length fields it never checks — the same validation reviewers normally
  require for TEE response buffers. A buggy or compromised StMM (or a
  future EDK2 change) turns a variable read into normal-world memory
  corruption.
- Likely fix: before copying, require `var_acc->name_size == name_size`
  (input) and `var_acc->data_size <= tmp_dsize` (and
  `name_size + data_size <= payload_size - header`); for get-next require
  `var_getnext->name_size <= out_name_size` and `<= *name_size` (original).
  On violation return `EFI_DEVICE_ERROR`. Bound the BUFFER_TOO_SMALL
  reported size by `max_payload_size` before publishing it.
- Proof feasibility: **not OVMF/x86** — needs ARM64 QEMU + OP-TEE +
  StandaloneMM with a deliberately lying StMM build (return inflated
  sizes). Static proof is clear; runtime proof is heavyweight. Hence 3/5
  despite the clean code flaw.
- Duplicate search: **UNVERIFIED**. Attempts:
  `websearch("lore patch tee_stmm_efi get_variable name_size data_size validation")`
  -> HTTP 402; `webfetch(https://patchwork.kernel.org/api/1.2/patches/?q=tee_stmm_efi+name_size)`
  -> Anubis bot-wall.

## F4. MEMRESERVE config-table walk is unvalidated: `count`/`size`/`next` from firmware walk off the single mapped page, cycle = hang — 2.5/5

- Site: `linux/drivers/firmware/efi/efi.c:799-831` (re-read confirm):
  ```c
  p = early_memremap(ALIGN_DOWN(prsv, PAGE_SIZE), PAGE_SIZE);   /* :811-812 */
  rsv = (void *)(p + prsv % PAGE_SIZE);                          /* :818 */
  memblock_reserve(prsv, struct_size(rsv, entry, rsv->size));   /* :821-822 */
  for (i = 0; i < atomic_read(&rsv->count); i++)                 /* :824 */
      memblock_reserve(rsv->entry[i].base, rsv->entry[i].size);  /* :825-826 */
  prsv = rsv->next;                                              /* :829 */
  ```
  `struct linux_efi_memreserve` is `{int size; atomic_t count;
  phys_addr_t next; entry[]}` (`include/linux/efi.h:1295-1303`). The loop
  maps **one page** yet: (a) uses `rsv->size` unchecked — negative makes
  `struct_size()` yield `SIZE_MAX`, a huge `memblock_reserve`; (b) loops
  `atomic_read(&rsv->count)` times with no `count <= size` check and no
  fit-within-the-page check, reading `entry[i]` past the early mapping
  into unmapped fixmap space (early-boot page fault); (c) follows
  `rsv->next` with no monotonicity/cycle bound — a self-referential node
  loops forever in `efi_config_parse_tables()` during boot. The header
  itself is read at `prsv % PAGE_SIZE` without checking the header fits
  in the remainder of the page.
- Provenance/trust: the table is normally created by the EFI stub
  (`libstub/efi-stub.c:80-109`, size 0) and appended to by a previous
  kernel via `efi_mem_reserve_persistent()` (`efi.c:1127-1187`), which has
  the same trusting shape at runtime (`index < rsv->size` at :1148 gates a
  write to `entry[index]` after remapping only `sizeof(*rsv)` at :1144 —
  a crafted large `size` writes past the page). But the config-table GUID
  can equally be installed by any boot-stage EFI application before the
  kernel runs, and other EFI tables in this directory *are* validated
  (memattr `desc_size`/`num_entries` checks, `memattr.c:54-75`; ESRT
  count/size checks, `esrt.c:287-316`; MOKvar walk, `mokvar-table.c:135`).
  The memreserve walk is the outlier.
- Impact: early-boot panic (fault/huge reservation) or hang from a
  corrupted/malicious table. Bootloader/firmware is semi-trusted, hence
  2.5/5.
- Likely fix: validate `size >= 0`, `count` in `[0, size]`,
  `struct_size(rsv, entry, size) <= PAGE_SIZE - (prsv % PAGE_SIZE)`,
  header fits the page, and require `next == 0 || next > prsv` (plus a
  sane iteration cap); bail with `pr_err` instead of reserving. Apply the
  same `size` bound in `efi_mem_reserve_persistent()`.
- Proof feasibility: **not stock OVMF** (OVMF installs no such table; the
  stub creates an empty one). Needs a crafted memreserve table installed
  by a pre-kernel EFI app (unsigned app under QEMU with secure boot off —
  feasible but requires building a small UEFI binary) or a kexec payload
  carrying a doctored table. Honest rating: demonstrated by inspection.
- Duplicate search: **UNVERIFIED**. Attempt:
  `websearch("lore patch efi_config_parse_tables memreserve count size validation")`
  -> HTTP 402.

## F5. efi-pstore stores a non-NUL-terminated truncated variable name in `record->priv` — erase reads/writes the wrong variable past the allocation — 2.5/5

- Sites: `linux/drivers/firmware/efi/efi-pstore.c:122-123` (re-read
  confirm) and `:208-213`:
  ```c
  wlen = (ucs2_strnlen(varname, DUMP_NAME_LEN) + 1) * sizeof(efi_char16_t);
  record->priv = kmemdup(varname, wlen, GFP_KERNEL);            /* :122-123 */
  ...
  status = efivar_set_variable(record->priv, &LINUX_EFI_CRASH_GUID,
                               PSTORE_EFI_ATTRIBUTES, 0, NULL); /* :212-213 */
  ```
  `DUMP_NAME_LEN` is 66 (:11). `efi_pstore_read()` enumerates names into a
  512-byte buffer (`varname_size = 512`, :148; `psi->data` is
  `record_size` >= 1024 after the clamp at :245-246), so a real variable
  name can be up to ~255 UCS2 chars. But `read_func()` caps the stored
  copy at 66 chars: for any name longer than 66 chars,
  `ucs2_strnlen(varname, 66) == 66`, `wlen == 134`, and `kmemdup` copies
  67 chars with **no terminating NUL** (the `+1` only helps when a NUL
  exists within the cap). The name still parses if it starts with a
  valid `dump-type%u-%u-%d-%llu-%c` prefix (`:68-69`, conversions finish
  well before char 66), so such a record is presented in pstore.
  On erase, `efivar_set_variable()` with `data_size == 0` skips
  `check_var_size()` entirely (`vars.c:216`) and the runtime service
  reads the UCS2 name until a NUL — past the 134-byte heap allocation
  until it hits `0000` in adjacent heap. Result: OOB heap read by
  firmware in kernel context, and potentially deleting a *different*
  variable than the truncated name denotes. (The companion stack issue:
  `ucs2_as_utf8(name, varname, DUMP_NAME_LEN)` at :66 likewise leaves
  `name[66]` unterminated for >65-char names; `sscanf` only reads as far
  as its conversions, so this is secondary.)
- Trigger (root, but no crafted firmware): create an EFI variable under
  `LINUX_EFI_CRASH_GUID` (`include/linux/efi.h:369`) named e.g.
  `dump-type0-0-0-1-D` + padding to >66 chars via efivarfs (filename
  limit 255 bytes allows it), let efi-pstore (`CONFIG_EFI_VARS_PSTORE`,
  default y when `PSTORE=y`, `Kconfig:10-14`) enumerate it, then
  `rm` the pstore file. `CONFIG_EFI_VARS_PSTORE_DEFAULT_DISABLE` defaults
  to n (`Kconfig:20-23`).
- Likely fix: reject/skip names with `ucs2_strnlen(varname,
  DUMP_NAME_LEN) >= DUMP_NAME_LEN` in `read_func()` (or pass the real
  `varname_size` length from `efi_pstore_read()` and `kmemdup` the full
  name). One-line guard mirrors the existing fixed-size design.
- Proof feasibility: **OVMF-feasible**: x86 QEMU + OVMF, mount efivarfs,
  create the long-named variable, reboot/read `/sys/fs/pstore`, delete
  the dump file; under KASAN the kernel-side `ucs2_strsize` is skipped
  (data_size 0) so observe instead via a heap-redzone/KMSAN build or by
  the wrong-variable deletion. No crafted firmware needed. Impact is
  low (privileged trigger, adjacent-heap read usually terminates), hence
  2.5/5.
- Duplicate search: **UNVERIFIED**. Attempt:
  `websearch("syzbot efi_pstore_read_func DUMP_NAME_LEN priv truncated")`
  -> HTTP 402.

## F6. Capsule loader re-parses the header on every write when `headersize==0`; after the first page it reads `kbuff - count` before the mapped page — 2.5/5

- Sites: `linux/drivers/firmware/efi/capsule-loader.c:212-217` (re-read
  confirm), with the copy at `:98` (`__weak efi_capsule_setup_info()`) and
  the page logic at `:185-201`:
  ```c
  if (cap_info->header.headersize == 0) {
      ret = efi_capsule_setup_info(cap_info, kbuff - cap_info->count,
                                   cap_info->count + write_byte);
  ```
  `headersize == 0` is used both as "header not yet parsed" and as a
  property of the uploaded bytes. A crafted-but-supported capsule whose
  header has `headersize == 0` (and valid GUID/imagesize) therefore
  re-enters setup on **every** write: while still within the first page
  `kbuff - count` correctly points at the page start but `QueryCapsule-
  Capabilities` + two `krealloc`s run per chunk. Once the first page is
  full, the next write allocates a new page (`page_bytes_remain` reset,
  :194), `kbuff` is the new page start, and `kbuff - cap_info->count`
  (count == 4096) is 4096 bytes **before** the `kmap_local_page()` mapping
  — `memcpy(&cap_info->header, ...)` (`:98`) reads 28 bytes from an
  unmapped/incidental address: page fault in process context, or garbage
  header fields driving the allocation sizes at `:38-78`. Submission is
  never reached because the submit test requires `headersize > 0` (:223).
- Trigger: root opens `/dev/efi_capsule_loader` (mode 0600 via misc),
  writes a header with a firmware-supported GUID (e.g. the `fw_class`
  GUID of an ESRT entry, `/sys/firmware/efi/esrt/entry*/fw_class`),
  `headersize=0`, `imagesize` > 4096 and <= firmware max, fills one page,
  writes one more byte. Root can already brick firmware with a *valid*
  capsule, which caps the severity — but a root *crash* (vs. a clean
  `-EINVAL`) is still a kernel bug.
- Likely fix: track "header parsed" separately from the uploaded
  `headersize` (e.g. a bool in `struct capsule_info` set once
  `hdr_bytes >= sizeof(efi_capsule_header_t)`), and/or reject
  `headersize < sizeof(efi_capsule_header_t)` in
  `__efi_capsule_setup_info()` instead of using it as the sentinel. Small,
  self-contained.
- Proof feasibility: **OVMF-conditional**: QEMU/OVMF must expose an ESRT
  entry whose `fw_class` GUID passes `QueryCapsuleCapabilities`
  (`efi_capsule_supported()`, `capsule.c:86-108`) — true on capsule-
  capable EDK2 builds, not guaranteed on every OVMF. Needs
  `CONFIG_EFI_CAPSULE_LOADER`. Rated 2.5/5.
- Duplicate search: **UNVERIFIED**. Attempt:
  `websearch("patchwork efi_capsule_write headersize setup_info reparse")`
  -> HTTP 402.

## F7. `__efi_memmap_init()` divides by `desc_size` unchecked — `desc_size==0` panics, `< sizeof(desc)` makes every descriptor read overlap/OOB — 2.5/5

- Site: `linux/drivers/firmware/efi/memmap.c:52` (re-read confirm):
  ```c
  map.map = memremap(...) / early_memremap(...);      /* :40-43 */
  ...
  map.nr_map = data->size / data->desc_size;          /* :52 */
  ```
  No validation of `data->desc_size` before the division or before it is
  published into `efi.memmap` (:56). `desc_size` originates from the
  firmware's `GetMemoryMap` response via the stub (x86:
  `arch/x86/platform/efi/efi.c:209-215` copies `boot_params.efi_info`
  filled by `libstub`; ARM/RISC-V via FDT params,
  `fdtparams.c:96`). Two failure shapes:
  - `desc_size == 0` (firmware returns success/`BUFFER_TOO_SMALL` with a
    zero descriptor size): integer divide-by-zero panic in
    `__efi_memmap_init()`, after the map is already remapped (also a leak
    if this ever becomes an error return without unmapping).
  - `0 < desc_size < sizeof(efi_memory_desc_t)` (40 bytes,
    `include/linux/efi.h:139-146`): the iterator
    `for_each_efi_memory_desc_in_map()` (`efi.h:812-815`) only requires
    `(md + desc_size) <= map_end`, then callers read full 40-byte fields
    (`type/phys_addr/num_pages/attribute/...`) — descriptors overlap each
    other and the last one reads past `map_end`. Firmware descriptor
    version 1 is 40 bytes and may only grow (spec errata note at
    `efi.h:800-803`), so `< sizeof` is always bogus.
  The neighbouring parser already encodes this policy:
  `efi_memattr_init()` rejects `desc_size < sizeof(efi_memory_desc_t)`
  (`memattr.c:54-55`). The central memmap init — the one path every
  descriptor consumer depends on — does not. (Unbounded *large*
  `desc_size` also feeds the `int tbl_size` multiplication in
  `memattr.c:77` — `num_entries <= SZ_64K` times a huge `desc_size`
  overflows `int`; fixing the central sanity bound plus using `size_t`
  there are complementary hardening steps, noted but not claimed as a
  separate finalist.)
- Likely fix: at the top of `__efi_memmap_init()`, before remapping,
  reject `desc_size < sizeof(efi_memory_desc_t)` (and align to 8, per the
  struct layout) with `-EINVAL`; the x86 caller already panics on failure
  with a clear message (`efi.c:244-251` in `efi-init.c`) which is strictly
  better than a divide-by-zero.
- Proof feasibility: **not stock OVMF** — EDK2 returns a sane descriptor
  size (48). Demonstrating needs a patched OVMF `GetMemoryMap` or a fake
  stub hand-off (e.g. booting with crafted `efi` boot params via a custom
  EFI app). Hence 2.5/5: certain-by-inspection, crafted-firmware-only.
- Duplicate search: **UNVERIFIED**. Attempt:
  `websearch("lore efi __efi_memmap_init desc_size divide error zero patch")`
  -> HTTP 402.

---

## Investigated and NOT claimed

- **Runtime-services timeout abandonment** (`runtime-wrappers.c:121-421`;
  `EFI_RTS_TIMEOUT` 120s, `efi_rts_abandoned`): the interesting reuse
  scenario does **not** materialise — after a timeout, `runtime_disabled`
  (the sysfs re-enable key, `:727-746`) is still false, so
  `efi_runtime_set_enable_flag(true)` cannot re-set `EFI_RUNTIME_SERVICES`
  while the wedged worker still references the caller's stack
  `efi_rts_args` compound literal (`:145-147`) or heap buffers; new queued
  calls bail at `:386-389` and nonblocking paths re-check the flag under
  the lock (`:523`, `:567`). What remains is inherent to abandoning a
  synchronous firmware call: firmware that returns *after* the caller
  timed out and freed its output buffers can still write through the
  pointers it was given. That needs a >120s-late-returning firmware
  (patched OVMF runtime service) to demonstrate and has no clean small
  fix distinct from "don't time out", so it is recorded as a design risk,
  not a finalist. Score if pursued: 2/5.
- **ESRT sysfs error path** (`esrt.c:163-187`, `:359-422`): the early
  `list_del()` in `esre_release()` on a never-listed entry looked like a
  NULL deref, but `list_del()` now validates via
  `__list_del_entry_valid()` (`include/linux/list.h:259-265`) and bails on
  the zeroed list head — no crash. The table itself is well validated at
  init (`esrt.c:262-318`: single-region fit, version 1, count <= 128); the
  residual "firmware mutates count between `efi_esrt_init()` and
  `register_entries()`" requires hostile firmware rewriting its own
  read-only table — rejected.
- **`vars.c` `check_var_size()` addition** (`:218`,
  `data_size + ucs2_strsize(...)`): wraps only for `data_size` within
  ~2 KiB of `ULONG_MAX`, which no legitimate caller's buffer can be —
  rejected as unreachable hardening noise.
- **`efibc.c`, `reboot.c`, `arm-runtime.c`, `riscv-runtime.c`** (same
  directory, read for completeness): no in-scope defect found that meets
  the bar above; e.g. reboot flag handling is plain-limbed and the
  runtime-map `mapsize = desc_size * nr_map` recomputation
  (`arm-runtime.c:99`) inherits F7's `desc_size` question rather than
  adding a new one.

## Method / scope reminder

Manual audit of `vars.c`, `runtime-wrappers.c`, `memmap.c`, `memattr.c`,
`esrt.c`, `efi.c`, `efi-init.c`, `efi-pstore.c`, `capsule.c`,
`capsule-loader.c`, `efibc.c`, `reboot.c`, `arm-runtime.c`,
`riscv-runtime.c`, `stmm/tee_stmm_efi.c` (all under
`linux/drivers/firmware/efi/`), with confirming reads in `lib/kobject.c`,
`lib/list` headers, `lib/ucs2_string.c`, `include/linux/efi.h`, and the
single efivarfs caller in `fs/efivarfs/super.c` (context only). No files
outside this scope are claimed as findings. All duplicate checks are
UNVERIFIED (see header) — re-run lore/Patchwork/syzbot searches before
acting on any item.
