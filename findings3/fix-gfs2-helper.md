# GFS2 Phase-B leaf locate via C helper (2026-12-11)

Implementer 4B record. Replaces the broken busybox-grep Phase-B
locate in `ci/scripts/repro-gfs2.sh` (CI run 48768468619:
`GREP_F000_RC=2` — busybox `grep -aob` lacks working `-aob` there)
with a static C helper, `ci/guest/gfs2_patch_leaf.c`. No kernel
build, QEMU run, commit, or push (per permissions); validation is
host syntax/unit tests below. Design inputs:
`findings3/fix-gfs2-harness.md` (esp. §4 Phase B, §5 leaf-locate
risks), `ci/scripts/check-log.sh` GFS2 gates,
`linux/include/uapi/linux/gfs2_ondisk.h` (read-only; note the
tree keeps the header under `include/uapi/linux/`, there is no
`include/linux/gfs2_ondisk.h`).

## 1. On-disk constants verified from the header

From `linux/include/uapi/linux/gfs2_ondisk.h`:

| Constant | Value | Line |
|---|---|---|
| `GFS2_MAGIC` | `0x01161970` | 16 |
| `GFS2_FORMAT_LF` | `600` (0x258) | 37 |
| `GFS2_METATYPE_LF` | `6` | 73 |

`struct gfs2_meta_header` (lines 82–92), all big-endian:
`__be32 mh_magic` @+0, `__be32 mh_type` @+4, `__be64 __pad0` @+8,
`__be32 mh_format` @+16, union member `__be32 mh_jid` @+20 →
**24 bytes**.

`struct gfs2_leaf` (lines 339–357): `struct gfs2_meta_header
lf_header` @+0 (24 bytes), then `__be16 lf_depth` @+24,
`__be16 lf_entries` @+26, `__be32 lf_dirent_format` @+28,
`__be64 lf_next` @+32. So **`offsetof(struct gfs2_leaf, lf_depth)
== 24` is verified** (24-byte header + 0), and for any depth < 256
the low byte of the big-endian `__be16` is at **block+25** (the
`00` high byte at +24). The helper reads/writes exactly those
offsets; it does not hard-code a guessed struct size beyond the
verified field offsets (magic/type/format parsed from bytes
0/4/16, depth from bytes 24–25).

## 2. Helper (`ci/guest/gfs2_patch_leaf.c`, argv: image_path)

Plain libc file I/O, portable (custom substring search instead of
`memmem`, absent on mingw). Scans the image in 4096-byte blocks:

- **Candidate:** header-valid block (magic `0x01161970`, type 6,
  format 600, all BE32) whose 4096 bytes contain `"f000"`.
  Per candidate it prints `CANDIDATE block=<n> lf_depth=%04x`
  (extra lines are ignored by the checker — see §3).
- **Choice: LAST candidate (largest offset).** Rationale (prior
  design, `fix-gfs2-harness.md` §5.1): `f000` also appears in
  journal copies of the leaf written during Phase A; header
  checks cannot distinguish a journal copy from the live leaf,
  but mkfs lays the journal out before allocator data blocks,
  so the live leaf has the largest offset. If wrong, the patch
  lands in a stale journal block and both checker legs fail loud
  (baseline: no UBSAN; patched: `LS_RC=0`) — never a false pass.
- Prints `LEAF_BLOCK=<block_index> LEAF_OFFSET=<byte_offset>` and
  `LF_BEFORE=%04x`, then validates **`lf_depth == 8`** (i_depth
  for the 4096-block exhash dir; Phase A proves stat size 2048 =
  `BIT(8)*8`). If != 8: error, exit nonzero, **no patch**.
  - **Documented discrepancy / first-CI watch item:** the earlier
    harness deliberately accepted any sane `0000..0008`
    (`fix-gfs2-harness.md` §4), arguing slot 0's split leaf could
    carry depth 0–2. This implementation follows the 4B spec's
    strict `== 8` gate. If the real live leaf is < 8, Phase B now
    fails loud (helper error, no `LF_AFTER=`, Phase C skipped) on
    both legs rather than false-passing; relaxing to `<= 8` would
    be a one-line change in `EXPECTED_LF_DEPTH` validation if the
    first CI run shows that. Flagged here so it is not rediscovered
    as a surprise.
- Patches one byte `0x09` at `block*4096 + 25` (`pwrite(2)` on
  POSIX; `lseek`+`write` fallback under mingw/Windows where there
  is no `pwrite`), re-reads the `__be16` at +24, prints
  `LF_AFTER=%04x` and verifies `== 0009`. Exit 0 only on
  patch+verify success; every error path prints
  `GFS2-HELPER-ERROR: ...` (stderr) and exits nonzero.

## 3. Checker alignment (check-log.sh untouched)

`gfs2_common_checks()` (`ci/scripts/check-log.sh:355-363`) greps
the substrings `LF_BEFORE=` and `LF_AFTER=0009` (plus
`MOUNT_RO_RC=0`). The helper emits exactly `LF_BEFORE=%04x` and
`LF_AFTER=%04x` (lowercase hex, so the after-marker is literally
`LF_AFTER=0009`). Extra `CANDIDATE`/`LEAF_BLOCK=` lines do not
match any gate negatively. Verified end-to-end with synthetic
logs built from real helper output (§5).

## 4. Integration changes

- `ci/scripts/repro-gfs2.sh` (Phase B only): deleted the entire
  grep/`read_hex`(dd+od)/`printf|dd` locate; Phase B now runs
  `/gfs2_patch_leaf "$IMG" 2>&1`, logs `GFS2_HELPER_RC=<rc>`, and
  `note_fail`s on nonzero rc (fail-flag ⇒ Phase C skipped, same
  semantics as before); missing helper also fails loud. Phase C
  `drop_caches` path fixed: `/proc/drop_caches` →
  `/proc/sys/vm/drop_caches` (rc still logged as
  `DROP_CACHES_RC=`).
- `ci/scripts/make-initramfs.sh`: new optional
  `GFS2_HELPER_BINARY` env (mirrors `REPRO_BINARY`): existence +
  static-link (`ldd`) checks, packed as `/gfs2_patch_leaf` (fixed
  guest name, 0755) when set; unset ⇒ packs nothing (non-gfs2
  legs byte-identical behaviour).
- `.github/workflows/kproof-verify.yml`: new step
  `Compile GFS2 leaf-patch helper`, `if: matrix.driver == 'gfs2'`,
  `gcc -static -O2 -Wall -Wextra -o "$RUNNER_TEMP/gfs2_patch_leaf"
  ci/guest/gfs2_patch_leaf.c`; the gfs2 initramfs branch passes
  `GFS2_HELPER_BINARY="$RUNNER_TEMP/gfs2_patch_leaf"` and drops
  now-unused `grep cat dd od tr` from `EXTRA_REQUIRED_APPLETS`
  (helper needs no shell-visible tools; applet list otherwise
  unchanged).
- `ci/README.md`: GFS2 section Phase B / assumptions / manual-run
  updated to the helper-scan mechanism.

## 5. Host validation (no QEMU; MSYS2 toolchain)

- **Compile:** `D:\MSYS2\ucrt64\bin\gcc.exe -Wall -Wextra
  -fsyntax-only ci/guest/gfs2_patch_leaf.c` → rc 0, no warnings;
  full mingw compile `-Wall -Wextra -O2 -o
  artifacts/gfs2-helper-scratch/gfs2_patch_leaf.exe` → rc 0.
- **Unit logic** (`artifacts/gfs2-helper-scratch/test_helper.py`,
  python-crafted 3-block images, mingw exe):
  - Positive: block 0 = journal-copy leaf (`f000`, valid header,
    depth 8), block 1 = invalid-magic `f000` decoy, block 2 =
    live leaf (`f000`, depth 8) → prints both CANDIDATE lines,
    chooses `LEAF_BLOCK=2 LEAF_OFFSET=8192`,
    `LF_BEFORE=0008`, `LF_AFTER=0009`, rc 0; block 2 bytes become
    `0009`, block 0 untouched. **PASS**
  - Negative: last candidate depth `0002` → `LF_BEFORE=0002`,
    `GFS2-HELPER-ERROR: ... expected 0008 ... not patching`,
    rc 1, no `LF_AFTER=`, image byte-identical. **PASS**
  - No candidate → `GFS2-HELPER-ERROR: no header-valid leaf...`,
    rc 1. **PASS**
- **Checker compat:** synthetic serial logs containing the
  helper's actual output lines pass both
  `check-log.sh ... expect-gfs2-clean` and `expect-gfs2-crash`
  (MSYS2 bash), rc 0 each.
- **Script/YAML syntax:** `bash -n` and `sh -n` clean on
  `repro-gfs2.sh` and `make-initramfs.sh`; workflow YAML parses
  (`yaml.safe_load` OK).
- Not run (per permissions): kernel build, QEMU/CI legs, any
  commit/push. First CI run must confirm (a) the strict
  `lf_depth == 8` gate (§2 discrepancy) and (b) the
  last-candidate heuristic on a real mkfs image — both fail loud
  if wrong.
