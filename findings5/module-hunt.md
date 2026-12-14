# module/kexec hunt — findings5/module-hunt.md

Kernel: `D:\bugs-in-linux\linux` (shallow, HEAD `36727e33d`). READ-ONLY audit,
no build/run. All line numbers re-read from the tree on 2026-12-11.
Scope audited: `kernel/module/{main,sysfs,signing,decompress,dups,tracking,
kallsyms}.c`, `kernel/kexec_file.c`, `kernel/kexec.c`, `kernel/crash_core.c`
(+ `kernel/module_signature.c` only as signing.c's callee; two out-of-scope
files cited as *context* for the kexec candidate and marked as such).

## Privilege / threat-model honesty (applies to candidates 1–4)

All four module candidates need `CAP_SYS_MODULE`: `may_init_module()`
(`kernel/module/main.c:3242-3248`) gates `init_module` (:3676) and
`finit_module` (:3837). Additionally, if `CONFIG_MODULE_SIG_FORCE` or
`LOCKDOWN_MODULE_SIGNATURE` is active, `module_sig_check()` runs *before* ELF
parsing (`load_module`, `main.c:3472` vs ELF validity at :3481), so an
unsigned crafted ELF is rejected before reaching these bugs. These are
therefore **crafted-input robustness bugs reachable by a privileged loader
on a non-sig-forced kernel**, not unprivileged exploits — the same class as
the recent `elf_validity_*` hardening series (whose whole premise is that
the ELF parser must never crash on hostile input regardless of caller
privilege) and the class syzkaller "root crasher" reports are routinely
fixed for. No unprivileged path to the module loader was found (candidates
in §Rejected). Candidate 5 needs `CAP_SYS_KEXEC_LOAD`
(`kexec_load_permitted()`, `kernel/kexec_file.c:376-378`).

Duplicate check: web search returned HTTP 402 and lore.kernel.org presented
a bot-wall (Anubis) during this hunt, so lore/PatchWork/syzbot could not be
queried live; the local tree is a single-commit shallow clone (no history to
grep). **Re-run the lore/syzbot check before submitting any of these.**

---

## Candidate 1 — SHT_NULL section `sh_name` escapes validation, then `strcmp` OOB — 4/5

**Where:** `kernel/module/main.c:2073-2083` (validation) vs `:273-293`
(use).

`elf_validity_cache_secstrings()` validates every section name offset:

```c
for (i = 0; i < info->hdr->e_shnum; i++) {
        shdr = &info->sechdrs[i];
        /* SHT_NULL means sh_name has an undefined value */
        if (shdr->sh_type == SHT_NULL)
                continue;                      /* :2076-2077 */
        if (shdr->sh_name >= strhdr->sh_size)  /* :2078 */
                return -ENOEXEC;
}
```

The skip is correct for section 0 only (the ELF spec leaves its `sh_name`
undefined, and :1987-1993 already pins section 0's type/size/addr). But a
crafted ELF may add *further* `SHT_NULL` sections (i ≥ 1) with arbitrary
`sh_name` — the loop above never bounds-checks those, and
`elf_validity_cache_sechdrs()` also skips them (:1999-2002). Downstream,
`find_any_unique_sec()` dereferences the unchecked offset unconditionally:

```c
if (strcmp(info->secstrings + info->sechdrs[i].sh_name,   /* :280-281 */
           name) == 0) {
```

reached immediately from `elf_validity_cache_index_info(".modinfo")`
(:2104). `find_any_sec()` (:316-326) and `__layout_sections()` (:1726,
`info->secstrings + s->sh_name` for every section incl. NULL ones) have the
same pattern.

**Trigger:** minimal ET_REL ELF (valid ehdr/shdrs/shstrtab), section 1 with
`sh_type=SHT_NULL`, `sh_name=0x7fffffff`. `finit_module()` → crash in
`strcmp` at vmalloc-base + ~2 GiB. Deterministic, no page-alignment games.

**Fix:** in `elf_validity_cache_secstrings()`, only skip `i == 0`:
`if (i && shdr->sh_type == SHT_NULL) continue;` still bounds-checks NULL
sections at i≥1 (or reject non-zero sections of type SHT_NULL outright).
Defence-in-depth: skip `SHT_NULL` in `find_any_unique_sec()`/`find_any_sec()`.

**QEMU proof:** trivial — hand-built ~200-byte ELF, `finit_module` as root,
expect `BUG`/fault in `find_any_unique_sec` vs clean `-ENOEXEC` after fix.

## Candidate 2 — unchecked `sh_addralign` ≥ 2³² truncates module layout → OOB `memcpy` — 4/5

**Where:** `kernel/module/main.c:1668-1679` (`module_get_offset_and_type`),
`include/linux/module.h:356-359`, `main.c:1353-1359`, `:2862-2880`.

No validation of `sh_addralign` exists anywhere in `kernel/module/`
(grep-verified: only *uses* at `main.c:470,1675,2851`, `kallsyms.c:147`).
Layout keeps the running total in an `unsigned int` but the per-section
offset in a `long`, and the two silently diverge:

```c
offset = ALIGN(mod->mem[type].size, sechdr->sh_addralign ?: 1);  /* :1675 */
mod->mem[type].size = offset + sechdr->sh_size;   /* :1676, truncates to u32 */
return offset | mask;                             /* full 64-bit offset kept */
```

`module_memory_alloc()` then allocates `PAGE_ALIGN((unsigned int)size)`
(:1355), but `move_module()` reconstructs each destination from the
*untruncated* offset: `dest = mod->mem[type].base + offset` (:2865, offset
masked to 60 bits at :2863) and `memcpy(dest, …, shdr->sh_size)` (:2880).

**Trigger:** take a valid `.ko`; pick a non-first `SHF_ALLOC` PROGBITS
section in a layout bucket (e.g. a later `WRITE|ALLOC` section) with
`sh_size > 0`, set `sh_addralign = 1UL << 32` (Elf64_Shdr field at +48):
prior bucket size is a few KiB, so its offset becomes 0x1_0000_0000 while
the recorded total wraps to just that section's size; allocation is a few
pages and the section `memcpy` lands at `base + 4 GiB` → kernel fault.
(First-in-bucket must be avoided — `ALIGN(0, 2^32) == 0`; a patcher that
simulates the `__layout_sections` mask order, or first converting the
earlier `.data` to `SHT_NOBITS` with `sh_size=0x1000`, makes this robust.)
Same root cause, second sink: `layout_symtab()` computes
`info->symoffs = ALIGN(size, symtab->sh_addralign)` (`kallsyms.c:147`,
`unsigned long` fields, `internal.h:70`) and `add_kallsyms()` writes core
symbols at `data_base + info->symoffs` (`kallsyms.c:199-213`) — a huge
symtab alignment gives an OOB write there even if `move_module` were fixed.
Non-power-of-two alignments are likewise accepted (`ALIGN` with a
non-power-of-2 mask yields overlapping sections).

**Fix:** validate in `elf_validity_cache_sechdrs()` for `SHF_ALLOC`
sections: `sh_addralign` must be 0/1 or a power of two, and reject absurd
values (e.g. `> PAGE_SIZE`, mirroring the existing percpu cap at
`main.c:475-479`); and/or make `module_get_offset_and_type()` overflow-
checked (`check_add_overflow` on offset+size vs `UINT_MAX`), which requires
propagating an error out of the currently-void `layout_sections()`.

**QEMU proof:** build any small `.ko`, patch one field with a Python ELF
patcher, `finit_module` as root; expect fault in `move_module` `memcpy`.
High feasibility; needs `CONFIG_MODULES=y`, sig not forced.

## Candidate 3 — `.modinfo` section type/offset never validated before `get_modinfo` reads file image — 3/5

**Where:** `kernel/module/main.c:1999-2002`, `:2100-2119`, `:1150-1174`,
`:1132-1148`.

Section-content bounds validation skips `SHT_NOBITS` entirely (:2000-2002,
"offset/size don't mean anything"), which is right for `.bss` but wrong for
sections later read *from the file image*. `.modinfo` is found by name only
(`find_any_unique_sec`, no type check) and `elf_validity_cache_index_info()`
immediately calls `get_modinfo(info, "name")` (:2117), which reads at
`(char *)info->hdr + infosec->sh_offset` (:1162) with `infosec->sh_size` as
the only bound (:1156, :1169-1171, via `module_next_tag_pair` :1132-1148 —
which itself dereferences `string[0]` at :1135/:1142 *before* checking
`*secsize`, and `strncmp(p, tag, taglen)` at :1170 reads 4 bytes regardless).

**Trigger A (NOBITS):** `.modinfo` with `sh_type=SHT_NOBITS`,
`sh_offset` near EOF, `sh_size` huge → `module_next_tag_pair` walks past
the vmalloc copy looking for NULs until it hits the guard/unmapped page.
**Trigger B (empty):** `.modinfo` `sh_size=0`, `sh_offset=len` (passes
`validate_section_offset`: end == len is allowed, :1886-1888) → reads at
`hdr[len]`; with page-aligned `len` that is the vmalloc guard page.
All other file-backed sections used this way (symtab/strtab/secstrings)
are protected by their required `sh_type`; `.modinfo` (and symmetrically
the `__versions` family consulted later) is the exception.

**Fix:** in `elf_validity_cache_index_info()`, require
`sh_type != SHT_NOBITS` and run `validate_section_offset()` on the modinfo
section before `get_modinfo`; and/or make `module_next_tag_pair()` test
`*secsize` before dereferencing `string[0]`.

**QEMU proof:** patched `.ko` (flip `.modinfo` type to NOBITS, move
offset/size), page-align the file; Medium-High feasibility — the fault is
one byte past a page-aligned vmalloc allocation, so confirm the guard page
in the harness kernel config.

## Candidate 4 — `e_shnum == 0` passes the section-header bound check, then `sechdrs[0]` is read OOB — 3/5

**Where:** `kernel/module/main.c:1974-1993`, rejected only later at
`:2043-2049`.

```c
if (info->hdr->e_shoff >= info->len
    || (info->hdr->e_shnum * sizeof(Elf_Shdr) >
        info->len - info->hdr->e_shoff)) { ... }
sechdrs = (void *)info->hdr + info->hdr->e_shoff;
if (sechdrs[0].sh_type != SHT_NULL || sechdrs[0].sh_size != 0
    || sechdrs[0].sh_addr != 0) { ... }
```

With `e_shnum == 0` the product is 0, so the check passes for any
`e_shoff < len` — including `e_shoff = len-1`, where `sechdrs[0]` needs 64
bytes (Elf64_Shdr) past a 1-byte tail. Extended section numbering
(`e_shnum==0` + real count in `sechdrs[0].sh_size`, `e_shstrndx==
SHN_XINDEX`) is not implemented, and the eventual rejection in
`elf_validity_cache_secstrings()` (:2043-2044) happens *after* the OOB
read above. The comment at :1969-1973 assumes `e_shnum ≥ 1` without
enforcing it.

**Trigger:** valid ehdr, `e_shnum=0`, `e_shoff=len-4`, file length
page-aligned → the `sh_type` load in :1987 crosses into the guard page.

**Fix:** reject `e_shnum == 0` explicitly in
`elf_validity_cache_sechdrs()` (kernel does not support extended numbering),
or bound-check `sizeof(Elf_Shdr) <= len - e_shoff` before touching
`sechdrs[0]`.

**QEMU proof:** trivial ELF crafter; page-aligned length needed for a
deterministic fault vs. benign slack read — Medium feasibility.

## Candidate 5 — `kexec_file_load` setup error paths leak CMA segment pages (and partial control pages) — 3/5

**Where:** `kernel/kexec_file.c:307-365` (`kimage_file_alloc_init`),
`:300-304`, `:110-146`.

Once a loader has placed segments (possibly CMA-backed via
`kexec_locate_mem_hole()` → `kexec_alloc_contig()`, :756, in
`kexec_add_buffer()` :777-819), *every* failure release path in
`kimage_file_alloc_init()` ends in plain `kfree(image)` (:363) after
`kimage_file_post_load_cleanup()` (:361), which frees the staging buffers
but neither CMA segment pages nor the `control_pages` list. The normal
teardown that releases both is `kimage_free()` → `kimage_free_cma()` /
`kimage_free_page_list()` (context: `kernel/kexec_core.c:574-631`), which
this path never calls. Affected exits: prepare-segments failure (:333),
segment-list sanity failure (:338), control-code alloc failure (:346),
swap-page alloc failure (:352, frees control list but not CMA).

**Trigger (x86, context `arch/x86/kernel/kexec-bzimage64.c`):** with
`CONFIG_CMA` + a CMA area configured, load a bzImage whose header claims a
huge `init_size`: the loader first places purgatory (:543) and bootparams
(:602) segments — CMA-backed if available — then the kernel
`kexec_add_buffer()` (:619) fails `-EADDRNOTAVAIL`; the CMA allocations are
never `dma_release_from_contiguous()`d. Repeating the syscall drains the
CMA pool permanently (until reboot).

**Fix:** release via `kimage_free_cma()`/`kimage_free_page_list()` (or
`kimage_free(image)` with double-cleanup made safe — the post-load cleanup
already NULLs its pointers, `kexec_file.c:114-143`) on these exits instead
of bare `kfree`.

**QEMU proof:** Medium — needs `CONFIG_CMA=y`, `cma=…` on cmdline, a
patched bzImage header, and an observer for CMA free space (debugfs CMA
stats / subsequent allocation failure loop). Leak-only, no crash.

---

## Rejected / checked-clean (would-be candidates, with reasons)

- **Signing `sig_len` underflow** (`kernel/module/signing.c:43-68`): safe —
  `mod_check_sig()` (`kernel/module_signature.c:24`) rejects
  `sig_len >= file_len - sizeof(ms)` before the subtraction at signing.c:61.
- **`kexec_purgatory_find_symbol` unbounded `strcmp`** (`kexec_file.c:969`):
  operates on the built-in, trusted `kexec_purgatory` ELF, not user input.
- **Sysfs notes/sect indexing** (`kernel/module/sysfs.c:182-196` vs :92-109):
  both walks use the same `sect_empty` predicate and `add_notes_attrs` runs
  only after `add_sect_attrs` succeeded, so `mod->sect_attrs` and the
  `loaded` index stay in sync.
- **`show_initstate` `BUG()` on UNFORMED** (`main.c:1004-1023`): state is
  COMING before sysfs setup (`complete_formation` :3568 precedes :3593),
  and `free_module()` tears sysfs down (:1435) before setting UNFORMED (:1442).
- **kmod dup-suppressor** (`kernel/module/dups.c`): refcount/lifecycle
  checks out; entries are owned by the list until the delayed delete work.
- **Crash-hotplug segment scan** (`kernel/crash_core.c:689-703`): reads the
  first page of each segment; file-mode segments are page-aligned by
  `kexec_add_buffer` (:802), so no offset bug reachable there.
- **`sys_reboot` path**: no anomaly found in scope-relevant checks;
  not pursued further.

## Ranking

| # | Bug | Class | Priv | Score |
|---|-----|-------|------|-------|
| 1 | SHT_NULL `sh_name` → `strcmp` OOB | crash, trivial craft | CAP_SYS_MODULE | **4/5** |
| 2 | `sh_addralign` ≥2³² truncation → `memcpy` OOB | crash/write, patcher craft | CAP_SYS_MODULE | **4/5** |
| 3 | `.modinfo` NOBITS/empty → `get_modinfo` OOB read | crash (guard-page dependent) | CAP_SYS_MODULE | 3/5 |
| 4 | `e_shnum==0` → `sechdrs[0]` OOB read | crash (guard-page dependent) | CAP_SYS_MODULE | 3/5 |
| 5 | kexec_file setup-error CMA/control leak | persistent memory leak | CAP_SYS_KEXEC_LOAD | 3/5 |

Recommended order: 1 (one-line validator fix), 2 (needs the layout
overflow design), then 3+4 (validator hardening, same series), 5 separate.
