# module SHT_NULL sh_name — patch implementation (2026-12-14)

Deliverable: `patches/module-shtnull-fix.patch` (3 deletions,
`kernel/module/main.c` only). Kernel tree was not modified; validation
was via an edited copy in scratch (`artifacts\tmp-modfix\`, removed
after validation) plus `git apply --check` / checkpatch / send-email
dry-run. No build/run, commit, or push.

This is `findings5/module-hunt.md` F1 (4/5), clean on lore per
`findings5/TRIAGE.md`. It is distinct from the adjacent Nov-2026
"[BUG] module: non-power-of-two sh_addralign" report (module-hunt F2);
`sh_addralign` is not touched.

## 1. Mechanism, re-verified in `kernel/module/main.c`

Validation loop, `elf_validity_cache_secstrings()` (lines 2073–2083
before the fix):

```c
for (i = 0; i < info->hdr->e_shnum; i++) {
        shdr = &info->sechdrs[i];
        /* SHT_NULL means sh_name has an undefined value */
        if (shdr->sh_type == SHT_NULL)
                continue;                      /* 2076-2077 */
        if (shdr->sh_name >= strhdr->sh_size)  /* 2078 */
                return -ENOEXEC;
}
```

The skip was written for section 0, whose `sh_name` the ELF spec
leaves undefined and whose type/size/addr are separately pinned at
lines 1987–1993 (`elf_validity_cache_sechdrs()`). But the condition is
on type alone, so *every* `SHT_NULL` section — including crafted
sections at `i >= 1` — escapes the bounds check. (Separately,
`elf_validity_cache_sechdrs()` lines 1999–2002 skip `SHT_NULL`/
`SHT_NOBITS` in the section-*contents* offset validation; that is
correct for file contents and is unchanged — `sh_name` is consumed as
a string-table offset regardless of section type.)

Exact check already applied to non-NULL sections, and mirrored for
all sections by this fix: `shdr->sh_name >= strhdr->sh_size` →
`pr_err("Invalid ELF section name in module (section %u type %u)\n",
i, shdr->sh_type)` + `return -ENOEXEC` (lines 2078–2082). Error style
(`-ENOEXEC`) matches the rest of the file's ELF-validity failures
(e.g. lines 1964–1967, 1987–1993, 2053–2071).

The strtab bound itself is validated before the loop:
`e_shstrndx != SHN_UNDEF && < e_shnum` (2043–2049), type must be
`SHT_STRTAB` (2053–2056), size non-zero (2064–2067), last byte NUL
(2068–2071); and `elf_validity_cache_sechdrs()` has already run
`validate_section_offset()` (offset+size ≤ `info->len`, overflow
checked, lines 1874–1891, 1996–2011) on the strtab. So
`sh_name < sh_size` guarantees any string starting there terminates
at or before the final NUL. Call order is
`elf_validity_cache_copy()`: sechdrs (2447) → secstrings (2450) →
index info (2453), i.e. the fixed loop is the last gate before any
consumer.

## 2. Every later `sh_name` consumer (grep over `kernel/`)

The first consumer is immediate: `find_any_unique_sec()` (line 280,
`strcmp(info->secstrings + info->sechdrs[i].sh_name, name)` over
`i >= 1`, unconditional) called by `elf_validity_cache_index_info()`
for `.modinfo` at line 2104. Others, all dereferencing
`secstrings + sh_name` with no per-site bounds check:

| Consumer | Site | Reachability of a crafted SHT_NULL section |
|---|---|---|
| `find_any_unique_sec()` | `main.c:280` | unconditional, `i>=1` |
| `find_sec()` | `main.c:257` | `SHF_ALLOC`-gated only; attacker sets the flag |
| `find_any_sec()` | `main.c:322` | unconditional, `i>=1` |
| `__layout_sections()` | `main.c:1726` | `i>=0`; pointer formed unconditionally, then `module_init_layout_section()`/`strstarts` (1864–1872), codetag and `pr_debug` uses |
| `move_module()` | `main.c:2844, 2890` | `i>=0`, `SHF_ALLOC`-gated; passed to codetag helpers / `pr_debug` |
| `module_enforce_rwx_sections()` | `strict_rwx.c:103` | `i>=0`, WRITE\|EXEC-gated `pr_err("%s")` |
| `module_mark_ro_after_init()` | `strict_rwx.c:144` | unconditional `strcmp`, `i>=1` |
| `add_sect_attrs()` (sysfs) | `sysfs.c:99` | `i>=0`, `!sect_empty()` (ALLOC && size≠0) → `kstrdup` |
| `symbol_type()` / `layout_symtab()` | `kallsyms.c:71, 132, 158` | `strstarts` on `sechdrs[sym->st_shndx].sh_name` (symtab-controlled index), `pr_debug` on sym/str sections |
| `module_cfi_finalize()` | `kernel/cfi.c:77` | unconditional `strcmp`, `i>=1` |
| `klp_find_section_by_name()`, `klp_write_section_relocs()` | `kernel/livepatch/core.c:1387, 312, 316` | `strcmp`/`sscanf`/`pr_err` on `shdr/sec->sh_name` |

Trigger: a crafted ET_REL ELF (valid ehdr/shdrs/shstrtab) with a
section 1 of `sh_type=SHT_NULL, sh_name=0x7fffffff`, passed to
`finit_module()`. Requires `CAP_SYS_MODULE` (`may_init_module()`,
`main.c:3242-3248`) and a kernel without `CONFIG_MODULE_SIG_FORCE`/
lockdown signature enforcement (signature check at `load_module`
runs before ELF parsing) — a privileged-loader robustness bug in the
same class as the `elf_validity_*` hardening series, not an
unprivileged exploit.

## 3. Fix and placement justification

Delete the `SHT_NULL` skip (3 lines) in
`elf_validity_cache_secstrings()`, so the existing
`sh_name >= strhdr->sh_size → -ENOEXEC` check applies to *all*
sections. Notes:

- The loop already starts at `i = 0`, so this also validates section
  0. That is deliberate: `__layout_sections()` (1726),
  `move_module()` (2844) and `module_enforce_rwx_sections()`
  (strict_rwx.c:103) iterate from `i = 0` and can dereference
  section 0's name if its (unpinned) flags are crafted to match.
  Spec-compliant ELFs have section-0 `sh_name = 0 < sh_size`
  (size ≥ 1 enforced at 2064), so valid modules are unaffected.
- The function's own docblock (line 2028) already promises "All
  section name offsets are inbounds of the section" — the fix makes
  that true for SHT_NULL too.
- Why not fix only `find_any_unique_sec()` (the hunt's named OOB
  site)? Inferior: the table above shows ~10 other consumers in
  `main.c`, `kallsyms.c`, `strict_rwx.c`, `sysfs.c`, `cfi.c` and
  `livepatch/core.c`, each needing its own guard, and future
  consumers would silently reintroduce the bug. The validator is
  the single point that runs before all of them and already
  enforces this invariant for non-NULL sections.
- Discrepancy with the hunt note: `module-hunt.md` suggested
  `if (i && shdr->sh_type == SHT_NULL) continue;` as the literal
  snippet, but as written that still skips `i >= 1` SHT_NULL
  sections (the bounds check would then apply only to section 0).
  This patch implements the hunt's stated intent — validate NULL
  sections at `i >= 1` — by removing the skip entirely.

No `Fixes:` tag: the local tree is a single-commit shallow clone
(`git rev-parse --is-shallow-repository` = `true`, HEAD
`36727e33dc6a…` "myri10ge: fix arm64 build error"), so the
introducing commit is not identifiable locally and none was invented.
PatchWork/syzbot recheck remains owed at send time (per `TRIAGE.md`).

Subject `module: validate sh_name for SHT_NULL sections too` is the
prescribed title; local `git log` has only the one unrelated commit,
so no recent `module:` titles were available to check against — the
`module:` prefix matches the `kernel/module/` subsystem.

## 4. Patch validation (cwd `linux/` unless noted)

- `git apply --check ..\patches\module-shtnull-fix.patch` → exit 0.
- Diffstat (exact, `git apply --stat`):

  ```
   kernel/module/main.c |    3 ---
   1 file changed, 3 deletions(-)
  ```

- `D:\MSYS2\usr\bin\perl.exe scripts/checkpatch.pl --strict
  ..\patches\module-shtnull-fix.patch` → exit 0, verbatim total:

  ```
  total: 0 errors, 0 warnings, 0 checks, 9 lines checked
  ```

  followed by "has no obvious style problems and is ready for
  submission." (checkpatch also prints two harmless
  uninitialized-value perl notices about `$maintained_status` from
  the shallow tree; they do not affect the 0/0/0 total.)
- `git send-email --dry-run ..\patches\module-shtnull-fix.patch` →
  exit 0, `Dry-OK` / `Result: OK`, subject parsed as expected.
- Format: mbox header, From `Vaibhav Agarwal
  <contectforbusiness@proton.me>`, Date `Mon, 14 Dec 2026 12:00:00
  +0000`, Signed-off-by only, no Fixes. Body (pre-`---`, excl.
  headers) max line 61 chars (limit 75); subject line 59 chars
  including `Subject: `. CR count 0, no BOM, final newline present,
  56 lines; 0 trailing-whitespace added lines (patch is
  deletion-only; no `+` content lines besides `+++`).
- Kernel target unchanged: `git status --porcelain --
  kernel/module/main.c` in `linux/` is empty (other pre-existing
  unrelated modifications in the shallow tree were left untouched).
