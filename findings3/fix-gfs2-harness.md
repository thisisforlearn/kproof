# GFS2 `lf_depth` harness implementation (2026-12-11)

Implementer 4 record for the CI proof of
`patches/gfs2-lfdepth-fix.patch` (validate `lf_depth <= i_depth`
in `get_leaf()`, `fs/gfs2/dir.c:765`). Design inputs:
`findings3/gfs2-fix.md` (fix shape, image plan, checker),
`findings2/gfs2-lfdepth.md` (bug verification). Tree verified
read-only at `linux/` 7.4.0-rc6; no kernel build/QEMU run in
this workspace (per permissions) — validation is syntax, YAML,
and synthetic-log checker tests (below).

## 1. Mount-protocol verification (the load-bearing question)

**Verdict: GO — certain, from source.**

- **No `CONFIG_GFS2_FS_LOCKING_NOLOCK` symbol exists.**
  `fs/gfs2/Kconfig:24-25`: "The 'nolock' lock module is now
  built in to GFS2 by default." The only locking symbol is
  `GFS2_FS_LOCKING_DLM` (bool, `fs/gfs2/Kconfig:27-30`, depends
  on NET/INET/CONFIGFS/DLM). Selecting/asserting a
  `..._NOLOCK` symbol would be a harness bug — `build-kernel.sh`
  therefore does `-e GFS2_FS` and `-d GFS2_FS_LOCKING_DLM` only.
- **nolock selection is unconditional for proto `lock_nolock`:**
  `gfs2_lm_mount()` (`fs/gfs2/ops_fstype.c:969-971`) picks
  `nolock_ops` (`.lm_proto_name = "lock_nolock"`, `:945-949`)
  when `sd_proto_name == "lock_nolock"`, with **no ifdef**;
  only the `lock_dlm` arm is `#ifdef CONFIG_GFS2_FS_LOCKING_DLM`
  (`:972-975`).
- **How the protocol name reaches `sd_proto_name`:**
  `init_names()` (`ops_fstype.c:328-362`) takes the mount
  option `ar_lockproto` first; if empty it autodetects from
  the on-disk superblock (`sb_lockproto`, `:338-346`); if the
  table is still empty it falls back to `s_id` (`:349-350`).
- **The mount option is `lockproto=<name>`**, declared as
  `fsparam_string ("lockproto", Opt_lockproto)`
  (`ops_fstype.c:1411`) and parsed at `:1452-1453`. A bare
  `-o lock_nolock` (used in the §4.2 sketch of
  `findings3/gfs2-fix.md`) is **not** a defined gfs2 fsconfig
  parameter and would fail parsing — the guest driver never
  uses it.
- **`mkfs.gfs2 -p lock_nolock`** writes `lock_nolock` into the
  superblock's `sb_lockproto` (manpage: "-p: Specify the
  locking protocol to use when no locking protocol is
  specified at mount time"). So the on-disk fallback alone
  would mount nolock; the guest additionally passes
  `lockproto=lock_nolock` explicitly (belt and braces, either
  path alone suffices). Mount rc and a `dmesg` tail are logged
  guest-side in both mount phases.

## 2. Kernel config (`build-kernel.sh`, `KPROOF_DRIVER=gfs2`)

Asserted `=y` after `olddefconfig` (guest loads no modules):

| Symbol | Source/dep note |
|---|---|
| `GFS2_FS` | `fs/gfs2/Kconfig:2-8` tristate; nolock built in (above); DLM arm compiled out |
| `BLK_DEV_LOOP` | `drivers/block/Kconfig:144-145` tristate; min-count default 8 (`:179-182`) pre-creates `/dev/loop0..7` in devtmpfs |
| `UBSAN` | `lib/Kconfig.ubsan:5` menuconfig, depends on `ARCH_HAS_UBSAN` (x86_64 has it) |
| `UBSAN_SHIFT` | `lib/Kconfig.ubsan:89-91`, depends on `cc-option,-fsanitize=shift` — exists as a separate symbol in this tree, asserted `=y` |

Disabled explicitly: `UBSAN_TRAP` (would replace the verbose
runtime-error report the checker greps with a bare trap) and
`GFS2_FS_LOCKING_DLM`. Generic asserts (PCI, INITRD, serial,
etc.) unchanged. No `run-qemu.sh` change was needed:
`KPROOF_DRIVER=gfs2` passes its `[a-z0-9_-]` validation and is
forwarded as `kproof_driver=gfs2` automatically; the guest
needs no other cmdline tokens.

## 3. Image creation (workflow, gfs2 legs only)

```sh
sudo apt-get install -y --no-install-recommends gfs2-utils
dd if=/dev/zero of=$RUNNER_TEMP/gfs2.img bs=1M count=64
mkfs.gfs2 -p lock_nolock -b 4096 -j 1 -J 8 -O $RUNNER_TEMP/gfs2.img
gzip -9 -c $RUNNER_TEMP/gfs2.img > $RUNNER_TEMP/gfs2.img.gz
```

Flags verified against the Ubuntu `mkfs.gfs2(8)` manpage
(gfs2-utils 3.5.1): `-b` block size (default 4096, pinned so
the guest's 4096-byte block arithmetic holds); `-p lock_nolock`
single-node protocol written to the superblock; `-j journals`
(number of journals, default 1 — `-j 1` valid and pinned).
Two additions vs. the task sketch, both justified:

- **`-J 8`** (journal size, MiB): manpage minimum is 8 MiB;
  unspecified means mkfs picks a proportion of the device.
  Pinning the minimum makes a 64 MiB image deterministically
  valid instead of depending on that heuristic.
- **`-O`**: prevents the overwrite-confirmation prompt (the
  file was just created by `dd`; an interactive prompt would
  hang/fail a non-interactive CI step).

Packed via the generalized `IMAGE_GZ` env in
`make-initramfs.sh` (copied verbatim to `/gfs2-image.gz`;
unset ⇒ previous behavior byte-for-byte, sbitmap/selinux legs
untouched). `od` was added to the initramfs symlink superset
and is asserted for the gfs2 leg via `EXTRA_REQUIRED_APPLETS`
alongside exactly the other applets `repro-gfs2.sh` invokes.

## 4. Guest driver (`ci/scripts/repro-gfs2.sh`)

Busybox ash, `set -u` only (selinux-driver pattern), fail-flag
gating, `GFS2-REPRO:` markers, 240 s watchdog subshell.

- **Phase A:** `gunzip -c /gfs2-image.gz`, loop-mount rw
  (`losetup /dev/loop0` first — `BLK_DEV_LOOP` min-count makes
  the node under devtmpfs; `mknod` fallback — then
  `mount -t gfs2 -o lockproto=lock_nolock`; busybox
  `mount -o loop,...` as second fallback), create
  `/mnt/d/f000..f119` via a `printf %03d` loop (no `seq`),
  verify `FILE_COUNT=120` and dir size 2048 both via
  `stat -c %s` (`STAT_FMT_RC/SIZE`) and plain `stat`
  (`STAT_RC/OUT`; busybox `stat -c` support is not assumed —
  either form showing 2048 passes, logged either way), sync,
  umount.
- **Phase B (only if A passed):** `grep -aob f000` hits →
  block-align down (`off/4096*4096`) → verify header per
  candidate with `dd`+`od -An -tx1` reads: magic at +0
  (`01161970`), type at +4 (`00000006` = LF), format at +16
  (`00000258` = 600; `findings3/gfs2-fix.md` §4.3 locator),
  and `lf_depth` bytes at +24 sane (`0000..0008`). Logs every
  `CANDIDATE ... valid=0/1` line. **Last valid candidate
  wins** (see §5). Patch: `printf '\011' | dd of=$IMG bs=1
  seek=$((block+25)) count=1 conv=notrunc` — offset 25 is the
  low byte of the big-endian `__be16 lf_depth` at offsetof 24
  (`gfs2_ondisk.h:339-343` per findings3 §4.3); `\011` is
  octal 9, portable coreutils/busybox `printf`. Re-read logs
  `LF_AFTER=` and fails loud unless exactly `0009`.
  - **Deliberate deviation from the task sketch:** the sketch
    required pre-patch bytes to be exactly `0008`. That is
    wrong for this image: slot 0's leaf after ~120 inserts is
    a split leaf of depth 0–2, not 8 (8 would need a full leaf
    at depth 7; the findings3 host locator asserts
    `old <= 8`, not `old == 8`). Requiring `0008` would fail
    every run at Phase B. The driver accepts any sane
    `0000..0008`, logs `LF_BEFORE=`, and patches to 9 =
    `i_depth(8)+1` regardless — the deterministic underflow
    case. If the coordinator wants the strict `0008` gate
    back, it is a one-line change in the `case` below the
    header check, but expect Phase B to fail loud on CI.
- **Phase C (only if A+B passed):** loop-mount ro
  (`MOUNT_RO_RC=0` + `MOUNT_RO_OK`), `drop_caches` attempt,
  `timeout 20 ls -f /mnt/d > /tmp/ls.out 2>&1; LS_RC=$?` →
  logs `LS_RC=` and the captured output, prints
  `GFS2-REPRO: done` **before** the guarded
  `timeout 10 umount` (a withdrawn FS may stall umount; done
  must not gate on it), detaches the loop device, powers off.
  Baseline: ls spins in `getdents64`, guest `timeout` cannot
  reap it (findings3 §5.1), neither `LS_RC` nor done prints,
  watchdog powers off at 240 s — accepted baseline
  termination, UBSAN already on serial.

## 5. Leaf-locate risks (first-CI-run watch list)

1. **Journal copies (mitigated, not eliminated).** `f000`
   also appears in journal copies of leaf blocks written
   during Phase A. Header checks alone cannot distinguish a
   journal copy from the live leaf (same magic/type/format/
   depth). Mitigation: last-valid-candidate heuristic —
   mkfs lays the journal out before allocator data blocks, so
   the live leaf has the largest offset. If wrong, the patch
   lands in a stale journal block: baseline shows no UBSAN
   (checker FAIL), patched shows `LS_RC=0` (checker FAIL) —
   loud on both legs, never a false pass. Fix if seen: the
   findings3 §4.3 dinode parser (find exhash dinode, read
   hash slot 0 at dinode+232, patch `leaf_no*4096+25`)
   ported guest-side with `dd`/`od`.
2. **busybox `grep -b` semantics.** Task design assumes
   `-aob` prints the byte offset of the *match*. If this
   busybox build prints line-start offsets instead, aligned
   blocks will fail header verification and Phase B fails
   loud (no valid candidate) — again no false pass, but the
   harness would need the magic-scan fallback.
3. **`od -An -tx1` form.** Assumed supported by Ubuntu
   busybox-static `od` (applet existence is host-asserted;
   option support is not). Wrong form ⇒ empty reads ⇒
   candidates invalid ⇒ Phase B fails loud.
4. **`stat -c %s` support.** Not assumed: plain-stat fallback
   covers it (§4 Phase A).
5. **Exhash conversion threshold.** 120 files vs. ~80 stuffed
   capacity for 4-char names (findings3 §4.2); if a future
   kernel raises stuffed capacity past 120, Phase A's size
   check (2048) fails loud before any patching. Fallback per
   findings3 §4.5: raise the count (e.g. 300) in lockstep in
   the guest loop only — the patch logic is count-agnostic.

## 6. Checker (`check-log.sh`: `expect-gfs2-crash` / `expect-gfs2-clean`)

All pre-existing modes (kunit, leak/noleak, BAR
crash/clean) untouched. New modes share setup gates:
`LF_BEFORE=` present, `LF_AFTER=0009`, `MOUNT_RO_RC=0`.

- **crash (baseline):** requires `shift-out-of-bounds` AND
  (`dir\.c:1569` OR `dir_e_read`). Done marker not required
  and not vetoing (wedged guest is the expected baseline
  termination).
- **clean (patched):** requires the gates, `LS_RC=` present
  and nonzero, `GFS2-REPRO: done`, no `GFS2-REPRO: FAIL:`,
  and no UBSAN shift tied to `dir.c`/`dir_e_read`/`gfs2`
  (the `dir.c:1569` location alone also fails it). The
  expected `fatal: filesystem consistency error ...
  function = get_leaf` withdraw line is explicitly allowed.

Validated with synthetic logs in `artifacts/gfs2-scratch/`
(runner script `run-checks.sh`, MSYS2 bash): crash-log⇒crash
PASS, clean-log⇒clean PASS, and correctly FAIL for
clean-on-crash, crash-on-clean, `LS_RC=0`, crash-without-UBSAN,
clean-with-UBSAN, and missing `LF_AFTER=0009` — 8/8 as
expected. `bash -n`/`sh -n` clean on all edited/created
scripts; workflow parses as YAML.

## 7. Budget

Single pass, no retries. Guest: 64 MiB gunzip + 120 journaled
touches + one grep over 64 MiB + (patched) instant EIO —
seconds of guest work under TCG; baseline leg is bounded by
the 240 s guest watchdog (UBSAN prints within seconds of the
ro `ls`), well inside the unchanged host `QEMU_TIMEOUT=900`
and job `timeout-minutes: 150` (kernel build dominates, as on
the other legs). Image artifact cost: ~64 MiB mostly-zero
file gzips to a few MiB inside the initramfs.

## 8. GO/NO-GO

**Mount protocol: GO (certain).** `lockproto=lock_nolock`
mount option + nolock unconditional in `ops_fstype.c:969`,
superblock fallback from `mkfs.gfs2 -p lock_nolock`, no
`GFS2_FS_LOCKING_NOLOCK` symbol to assert. Residual risks are
the guest-side leaf-locate heuristics in §5 — all fail loud
on both legs rather than false-passing, and the first CI run
will confirm or refute them from the `CANDIDATE`/`LF_BEFORE`
serial lines.
