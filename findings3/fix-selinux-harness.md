# SELinux `policydb_read()` leak — CI harness implementation (Harness Implementer 3)

**Date:** 2026-12-11. **Design source:** `findings3/selinux-leak-ci.md` (65-byte payload §1, single-write §2, kmemleak/slabinfo detection §3, guest config §4, checker rules §5); **patch under test:** `patches/selinux-policydb-leak-fix.patch` (`goto out` → `goto bad` ×3 at `policydb.c:3024,3028,3033`, per `findings3/fix-selinux-patch.md`). Tree HEAD verified `36727e33dc6a7655d52370afb22696a0b418d70c`. No kernel build, QEMU run, commit, or push performed (per assignment); nothing written outside `D:\bugs-in-linux`.

**Verdict: GO — config survivability analysis closes (see §2), all local validations pass (§5). One honest caveat: `olddefconfig` itself could not be executed on this host (no `make` in the MSYS2 environment), so survival is proven by closed Kconfig dependency chains + the in-script exact-`=y` asserts that will fail loud in CI, not by a local config run. YAML likewise could not be machine-parsed locally (no parser in any installed toolchain); tab-scan clean + full eyeball review, first CI run is the parser proof.**

---

## 1. Deliverables

Created:

| File | Role |
|---|---|
| `ci/guest/selinux_trigger.c` | Static C trigger. Embeds the exact 65-byte payload (§3), 100× { fresh `open("/sys/fs/selinux/load", O_WRONLY)`, **one** `write(fd, payload, 65)`, close }, prints `LOAD_ATTEMPT <k> WRITE_RC=<rc>` per attempt, `PAYLOAD-LEN=65` / `PAYLOAD-SUM16=0661` / `PAYLOAD-HEX16=…` header lines, and `WRITE_RC=-22 count=100` iff all 100 returned `-EINVAL`; exit 0 iff all 100 did. Single-purpose (trigger only) per assignment. |
| `ci/scripts/repro-selinux-leak.sh` | Guest driver (`#!/bin/sh`, busybox ash, `set -u` only, 240 s watchdog). Mounts proc/sysfs/selinuxfs/debugfs/securityfs (failures logged; missing load node or kmemleak file ⇒ `SETUP_FAIL`, no done marker, poweroff), guarded `echo clear`, `SLAB-BEFORE:` snapshot, runs `/selinux_trigger`, `sync`+sleep, **two** `echo scan`+sleep rounds (§3.3/§4.2 protocol), `KMEMLEAK-REPORT-LINES: N` (`wc -l`), filtered smoke-grep section, full report between `KMEMLEAK-BEGIN`/`END`, `SLAB-AFTER:`, and `KPROOF-REPRO: done` **only** if trigger rc == 0. |
| `findings3/fix-selinux-harness.md` | This file. |

Edited (all within the permitted set): `ci/scripts/build-kernel.sh` (§2), `ci/scripts/check-log.sh` (`expect-leak`/`expect-noleak`, §4; BAR/KUnit modes untouched except usage strings), `ci/scripts/make-initramfs.sh` (`REPRO_BINARY`/`REPRO_BINARY_DEST`/`EXTRA_REQUIRED_APPLETS`, guest-script basename generalization), `ci/scripts/run-qemu.sh` (`KPROOF_APPEND_EXTRA` validated `key=value` tokens), `.github/workflows/kproof-verify.yml` (selinux matrix legs + helper compile + initramfs/QEMU/evaluate branching, §4), `ci/README.md` (SELinux section + Pieces/legs updates).

`git status` confirms only the six permitted files modified plus the two created files above (scratch validation only under `artifacts\tmp-selinux-harness\`, gitignored). `patches/`, kernel tree, other guest scripts, top README untouched.

## 2. Kernel config: `KPROOF_DRIVER=selinux` in `build-kernel.sh`

Forced (`scripts/config -e …`, plus `-d SLUB_TINY -d SECURITY_SELINUX_BOOTPARAM`, `--set-val DEBUG_KMEMLEAK_MEM_POOL_SIZE 100000`):

```
SECURITY SECURITY_NETWORK AUDIT NET INET SECURITY_SELINUX
SECURITY_SELINUX_DEVELOP SECURITYFS DEBUG_KERNEL DEBUG_KMEMLEAK
DEBUG_FS DEBUG_KMEMLEAK_AUTO_SCAN SLUB SLUB_DEBUG SYSFS PROC_FS
```

Asserted exact `=y` after `olddefconfig` (the task's six plus chain proofs):
`CONFIG_SECURITY CONFIG_SECURITY_NETWORK CONFIG_SECURITY_SELINUX CONFIG_SECURITY_SELINUX_DEVELOP CONFIG_SECURITYFS CONFIG_DEBUG_KERNEL CONFIG_DEBUG_KMEMLEAK CONFIG_DEBUG_FS CONFIG_SLUB_DEBUG`.

### Survivability analysis (verified against current tree sources today)

| Symbol | Depends on (source) | Defconfig base (`arch/x86/configs/x86_64_defconfig`) | Verdict |
|---|---|---|---|
| `SECURITY` | `SYSFS && MULTIUSER` (`security/Kconfig:73-76`) | `CONFIG_SECURITY=y` present; `SYSFS`/`MULTIUSER` default-y | survives |
| `SECURITY_NETWORK` | `SECURITY` (`security/Kconfig:99-102`) | `CONFIG_SECURITY_NETWORK=y` present | survives |
| `SECURITY_SELINUX` | `SECURITY_NETWORK && AUDIT && NET && INET` (`security/selinux/Kconfig:2-4`) | `CONFIG_SECURITY_SELINUX=y`, `CONFIG_AUDIT=y`, `CONFIG_NET=y` present; `INET` (`net/Kconfig:113-115`, inside `if NET`) forced explicitly by us | survives (chain fully forced) |
| `SECURITY_SELINUX_DEVELOP` | `SECURITY_SELINUX` (`selinux/Kconfig:26-29`), default y | n/a (forced) | survives; required for `enforcing=0` |
| `SECURITY_SELINUX_BOOTPARAM` | `SECURITY_SELINUX` (`:12-14`) | **`CONFIG_SECURITY_SELINUX_BOOTPARAM=y` in defconfig** — we **disable** it (`-d`), so no `selinux=0` kill switch exists on this kernel (report §4.1 fragment) | deliberately off; not asserted |
| `DEBUG_KERNEL` | root debug menu (`lib/Kconfig.debug`) | `CONFIG_DEBUG_KERNEL=y` present | survives |
| `DEBUG_KMEMLEAK` | `DEBUG_KERNEL && HAVE_DEBUG_KMEMLEAK` (`mm/Kconfig.debug:201-204`); selects `DEBUG_FS`, `KALLSYMS`, `CRC32`, `STACKDEPOT` (`:204-209`) | `HAVE_DEBUG_KMEMLEAK` is `def_bool y` arch-selected on x86_64; `DEBUG_KERNEL=y` | survives |
| `DEBUG_FS` | arch/debugfs conditions (`lib/Kconfig.debug:713ff`) | forced + selected by kmemleak | survives |
| `SLUB_DEBUG` | `SYSFS && !SLUB_TINY` (`mm/Kconfig.debug:48-53`, default y) | `SLUB` is the defconfig allocator default; `SLUB_TINY` disabled by us, `SYSFS=y` forced | survives |
| `SECURITYFS` | none (`security/Kconfig:91-97`) | forced per report fragment | survives |
| `DEBUG_KMEMLEAK_MEM_POOL_SIZE=100000` | `DEBUG_KMEMLEAK`, range 200–1000000 (`mm/Kconfig.debug:226-230`) | set from default 16000 | in range |
| `DEBUG_KMEMLEAK_AUTO_SCAN` | `DEBUG_KMEMLEAK`, default y (`:246-249`) | forced `=y` (guest still drives manual scans) | survives |

**No blocker:** every asserted symbol's dependency chain is closed by defconfig `=y`s plus our explicit forcing. This is precisely why the task's bare six (`-e SECURITY -e SECURITY_SELINUX …`) needed the dep symbols (`SECURITY_NETWORK`, `AUDIT`, `NET`, `INET`, `DEBUG_KERNEL`, `SLUB`, `SYSFS`, `PROC_FS`) added — on this defconfig base they are already `=y`/default-y, but forcing them makes the asserts meaningful instead of accidental. Local limitation (documented, §6): `make olddefconfig` could not be run here — MSYS2 on this host has no `make`/`gcc` in `/usr/bin` (gcc exists only as ucrt64 mingw, used for the helper check). The CI asserts are the enforcement: any surprise fails loud at build time with the symbol named, never silently `=m`/dropped.

### Kernel command line (`run-qemu.sh`, selinux legs only)

`KPROOF_APPEND_EXTRA="enforcing=0 kmemleak=on"` (validated plain `key=value` tokens; unset ⇒ nothing emitted, sbitmap legs unaffected). Both params verified in-tree today:

- `enforcing=0` — honored only with `CONFIG_SECURITY_SELINUX_DEVELOP=y` (asserted above); belt-and-braces, the real gate pass is the policy-less boot.
- `kmemleak=on` — **exists**: `early_param("kmemleak", kmemleak_boot_config)` at `mm/kmemleak.c:2545-2559` (`on` ⇒ `kmemleak_skip_disable=1`; `off` ⇒ disable). Harmless-but-correct here since `DEBUG_KMEMLEAK_DEFAULT_OFF` is not set.

`selinux=0` appears nowhere in cmdline or config (BOOTPARAM off, §2 table).

## 3. Payload integrity (65 bytes, verified three ways)

- Host Python `struct` regeneration (report §1.3 generator) ⇒ len 65, sha256 `1d02ed683ae652976f1c110f5942be7b467eb5ae7338c7390e355ff17e4b865c` — matches the report exactly.
- Extracting the C array from `ci/guest/selinux_trigger.c` and hashing ⇒ identical sha256 (after the fix below).
- Compiled helper host-run prints `PAYLOAD-HEX16=8c:ff:7c:f9:08:00:00:00:53:45:20:4c:69:6e:75:78` and `PAYLOAD-SUM16=0661` (sum of all 65 bytes mod 65536); the workflow's compile step greps all three header lines before packing.

**Bug caught during validation (fixed):** the first draft of the C array had 64 initializers — one missing trailing `0x00` — silently zero-filled by the sized `[65]` declaration (compile-clean, sha mismatch). Found by the extract-and-hash check above; fixed, and the `PAYLOAD-SUM16` whole-array guard + workflow grep added so the class of error cannot recur undetected. This is also why the checker treats `WRITE_RC=-22 ×100` + summary as the payload-correctness proof in-guest (no libcrypto for a guest sha256), with HEX16/SUM16 as the host-side cross-checks.

## 4. Workflow & checker wiring

**Matrix** (`kproof-verify.yml`): existing sbitmap legs gain `build_apply_patch: "true"`; new selinux legs:

- `selinux baseline`: `apply_patch=false`, `build_apply_patch="false"`, `patch_files=""` → Build step `APPLY_PATCH=false`, `PATCH_FILES=""`. Verified against current `build-kernel.sh` semantics: the zero-patch guard fires only when `APPLY_PATCH=true` with an empty list (build-kernel.sh:71 pre-edit numbering), and the apply loop is skipped for an empty list — so the baseline leg applies **nothing** without tripping the guard. `apply_patch` remains the naming/checkpatch/checker discriminator.
- `selinux patched`: `apply_patch=true`, `build_apply_patch="true"`, `patch_files="selinux-policydb-leak-fix.patch"` (fix alone; checkpatch step already runs on patched legs over all top-level patches).

**Steps (selinux-gated):** compile helper (`gcc -static -O2 -Wall -Wextra`, then host smoke-run greps) → initramfs with `REPRO_SCRIPT=repro-selinux-leak.sh`, `REPRO_BINARY=…/selinux_trigger`, `EXTRA_REQUIRED_APPLETS="mkdir grep cat wc sync"` (exactly the guest driver's external commands beyond builtins; all already in make-initramfs's symlink superset, now asserted for this leg) → QEMU with `enforcing=0 kmemleak=on` → evaluate dispatch by driver.

**`make-initramfs.sh` generalizations (sbitmap behavior preserved):** guest script packed under its own basename (`repro-sbitmap-kunit.sh` by default — identical result for the sbitmap leg) and `/init` runs that name; optional `REPRO_BINARY` packed as `/$REPRO_BINARY_DEST` (default `selinux_trigger`, bare-basename validated, ldd-static-checked like busybox).

**Checker (`check-log.sh`, new `expect-leak`/`expect-noleak`; BAR/KUnit untouched):** shared gates — done marker; `WRITE_RC=-22 count=100` summary **and** exactly 100 `LOAD_ATTEMPT … WRITE_RC=-22` lines with **no** deviating attempt (`65`/`-13`/other ⇒ specific INCONCLUSIVE-style fail); `SLAB-BEFORE`/`SLAB-AFTER` `hashtab_node` active_objs parsed for delta; kmemleak hits counted **block-wise** over `KMEMLEAK-BEGIN..END` (block counts iff `common_read|str_read|hashtab_init|__hashtab_insert|hashtab_insert` **and** `policydb_read` in the same `unreferenced object` block — report §5.1; missing markers ⇒ setup fail). Verdicts per report §5.2: `expect-leak` requires hits ≥ 1 **and** delta ≥ 50 (0 hits ⇒ INCONCLUSIVE-invalid-run message, slab alone never passes); `expect-noleak` requires hits == 0 **and** delta == **0 exactly** (report §5.2 has no tolerance: any nonzero delta fails even with 0 hits — that combination means the conservative scan missed live leaks).

## 5. Validation (all run 2026-12-11, scratch under `artifacts\tmp-selinux-harness\`)

| Check | Result |
|---|---|
| `bash -n` build-kernel / check-log / make-initramfs / run-qemu (MSYS2 bash, `PATH=/usr/bin:/bin`) | **all OK** |
| `sh -n` repro-selinux-leak.sh | **OK** |
| Helper `-fsyntax-only -Wall -Wextra` + full compile | **rc 0, no warnings shown** (ucrt64 `gcc.exe` invoked from PowerShell; the MSYS2-bash environment has no gcc and silently rc=1s — toolchain-env artifact, see §6) |
| Helper host run (Windows: opens fail ENOENT by design) | header lines exact: `PAYLOAD-LEN=65`, `PAYLOAD-SUM16=0661`, `PAYLOAD-HEX16=8c:ff:…:78`; per-attempt `WRITE_RC=-2 OPEN_FAIL` |
| Payload extract-and-hash from C source | len 65, sha256 `1d02ed68…865c` **match** (caught + fixed the 64-byte draft bug, §3) |
| Synthetic checker tests (13 cases, generated logs) | **all as expected**: leak-pass PASS / noleak FAIL; noleak-pass PASS / leak FAIL (inconclusive msg); small-delta baseline FAIL; noleak-hit FAIL (hits gate); noleak-delta FAIL (exact-0 gate); missing summary FAIL both; deviating `WRITE_RC=65` FAIL both; missing done FAIL; 40-attempts FAIL |
| Regression smoke: KUnit pass/fail modes, unknown-mode message | unchanged correct (pass→PASS, all-ok→fail-mode FAIL, bogus mode rejected with new usage) |
| `run-qemu.sh` token validation | invalid token `enforcing=0;rm` rejected loud; valid `enforcing=0 kmemleak=on` passes validation (then stops at host `qemu-system-x86_64 not found`, expected here) |
| YAML parse | **not machine-verified** — no pyyaml/ruby/yq/node-yaml/perl-YAML in any local toolchain (checked all); tab-scan clean, full eyeball review of edited regions. First CI run's parser is the proof. |
| `git status` scope | only the 6 permitted edits + 2 creates (+ this file); kernel/patches/top-README clean |

## 6. Limitations & first-CI-run watchpoints

1. **`olddefconfig` not executed locally** (no `make` on this host). Survivability rests on the closed dependency analysis in §2; the build's exact-`=y` asserts convert any error into a loud build failure naming the symbol. Do not weaken asserts to accept `=m`.
2. **YAML not machine-parsed locally** (§5). Structure follows the pre-existing workflow's patterns exactly (comments between `env:` keys, matrix `include` entries, `${{ … }}` expressions); if GitHub rejects it, the failure will be at workflow load, i.e. immediately visible.
3. **Kmemleak catch-up is probabilistic** (report §3.3): guest does the report's two scan rounds; if the baseline leg ever shows slab delta ≥ 50 with 0 hits, checker declares INCONCLUSIVE (by design) — re-run, or extend guest rounds, rather than passing on slab evidence.
4. **Busybox applet assumption:** `grep -E` (extended regex) in the guest filtered dump and `wc -l < file` stdin form are standard busybox; asserted applets cover presence, not flavor semantics. Ubuntu's `busybox-static` supports both.
5. Helper host smoke-run in CI prints 100 `OPEN_FAIL` lines ×4 runs (~400 lines of step log) — intentional, harmless, and the greps are the actual check.

## 7. Summary

SELinux two-leg kmemleak/slabinfo harness implemented exactly per `findings3/selinux-leak-ci.md`: `KPROOF_DRIVER=selinux` config case with exact-`=y` asserts (chain verified closed — **config GO**), `enforcing=0 kmemleak=on` cmdline (both verified in-tree; `selinux=0` nowhere, BOOTPARAM disabled), static 65-byte single-write trigger with HEX16/SUM16 payload guards (sha256 verified; a real 64-byte draft bug was caught and fixed during validation), guest clear→snapshot→trigger→2×scan→dump protocol at 240 s watchdog, block-wise checker with report-§5.2 rules (baseline ≥1 hit + delta ≥50; patched 0 hits + delta exactly 0), and a 4-leg workflow preserving all sbitmap semantics. Local validation: syntax clean, helper compiles/runs, 13/13 synthetic checker cases + regressions correct; `olddefconfig` execution and YAML machine-parse remain first-CI-run confirmations for the reasons documented in §5–§6.
