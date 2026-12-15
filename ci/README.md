# kproof CI harness

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2026 Vaibhav (kproof)

End-to-end proof for the lib/sbitmap batch/shallow fixes
(`patches/sbitmap-batch-fix.patch` [1/2], see `findings3/sbitmap-batch.md`
and `findings3/fix-sbitmap-patch.md`) using the new KUnit suite in
`patches/sbitmap-kunit-test.patch` [2/2]. GitHub Actions builds a pinned
mainline kernel per leg, boots it in QEMU with a busybox initramfs, and
checks the KTAP output in the serial console. Because the test is built
in (`CONFIG_SBITMAP_KUNIT_TEST=y`), its cases run during boot initcalls
**before** `/init` starts; the guest only has to reach `/init` and
power off (the minimal finisher in `ci/scripts/repro-sbitmap-kunit.sh`).

The same workflow also proves the SELinux `policydb_read()` leak fix
(`patches/selinux-policydb-leak-fix.patch`, the 3-line
`goto out` → `goto bad` cleanup fix; design in
`findings3/selinux-leak-ci.md`, harness record in
`findings3/fix-selinux-harness.md`) with a kmemleak/slabinfo
two-leg discriminator — see **SELinux policydb leak harness** below.

## Legs (matrix `driver=sbitmap`)

| Leg | Matrix `apply_patch` | `patch_files` (applied in this order) | Checker | Expected serial log |
|---|---|---|---|---|
| `sbitmap baseline` | `false` | `sbitmap-kunit-test.patch` (test patch **only**) | `expect-kunit-fail` | At least one sbitmap `not ok` line (the tests bite on unfixed code); guest still reaches `/init` and finishes |
| `sbitmap patched` | `true` | `sbitmap-batch-fix.patch sbitmap-kunit-test.patch` (fix [1/2] **then** tests [2/2] — order matters) | `expect-kunit-pass` | Every sbitmap case `ok`, no sbitmap `not ok` line anywhere; guest reaches `/init` and finishes |
| `selinux baseline` | `false` | *(none — empty `patch_files`, `build_apply_patch=false`)* | `expect-leak` | 100× `WRITE_RC=-22`, kmemleak predicted-site hits ≥ 1 **and** `hashtab_node` slab delta ≥ 50 (expect +100); guest finishes |
| `selinux patched` | `true` | `selinux-policydb-leak-fix.patch` (fix alone) | `expect-noleak` | 100× `WRITE_RC=-22` preserved, kmemleak hits == 0 **and** slab delta == 0; guest finishes |
| `gfs2 baseline` | `false` | *(none — empty `patch_files`, `build_apply_patch=false`)* | `expect-gfs2-crash` | Guest patches `lf_depth` to 9 on its own image (`LF_AFTER=0009`), mounts ro, UBSAN `shift-out-of-bounds` at `dir.c:1569`; `ls` spins in-kernel until the guest watchdog powers off (no done marker) |
| `gfs2 patched` | `true` | `gfs2-lfdepth-fix.patch` (fix alone) | `expect-gfs2-clean` | Same patch lands (`LF_AFTER=0009`, `MOUNT_RO_RC=0`), `ls` fails fast with EIO (`LS_RC` nonzero), guest done marker, no UBSAN shift for `dir.c` |
| `jffs2 baseline` | `false` | *(none — empty `patch_files`, `build_apply_patch=false`)* | `expect-jffs2-crash` | Vendored syzbot reproducer races `open_by_handle_at` against the failed-iget CLEARING window; `kernel BUG at fs/jffs2/readinode.c:1365` with RIP `jffs2_do_read_inode` panics the guest mid-iteration (no done marker) |
| `jffs2 patched` | `true` | `jffs2-clearing-fix.patch` (fix alone) | `expect-jffs2-clean` | Same race ×8 iterations, each group-killed after 20 s (`iteration N finished rc=137`), guest done marker, no jffs2 BUG, no panic |
| `plx_dma baseline` | `false` | *(none — empty `patch_files`, `build_apply_patch=false`)* | `expect-crash` (rip_re below) | Guest force-binds `plx_dma` to the ne2k I/O BAR0 (bind succeeds: probe stores the PIO cookie, never touches the BAR), then root sysfs **unbind** faults: `readl(bar+0x238)` in `__plx_dma_stop` via `plx_dma_remove`; BUG header + co-located RIP + CR2 = port+0x10000+0x238 panics the guest (no done marker) |
| `plx_dma patched` | `true` | `plx-dma-bar-fix.patch` (fix alone) | `expect-clean` (rip_re below) | Probe rejects the non-MEM BAR0 with `-ENODEV` before `pcim_iomap_regions()`: bind write rc != 0, guest logs `patched-bind-rejected`, skips the unbind trigger, prints done; no BUG/oops/panic |
| `gpio-merrifield baseline` | `false` | *(none — empty `patch_files`, `build_apply_patch=false`)* | `expect-crash` (rip_re below) | Guest force-binds `gpio-merrifield` to the piix3-ide I/O BAR1 (primary IDE cmd port 0x1f0); probe iomaps BAR1 first and its first raw access `readl(base+0)` faults on the PIO cookie; BUG header + co-located RIP `mrfld_gpio_probe` + CR2 = port+0x10000+0x00 panics the guest (no done marker) |
| `gpio-merrifield patched` | `true` | `gpio-merrifield-bar-fix.patch` (fix alone) | `expect-clean` (rip_re below) | Probe rejects the non-MEM BAR1 with `-ENODEV` before `pcim_iomap_region(pdev, 1, …)`: bind write rc != 0, guest prints done; no BUG/oops/panic |
| `bitmap baseline` | `false` | `lib-bitmap-shift-test.patch` (test patch **only**) | `expect-bitmap-crash` | Oversized-shift case (runtime `nbits=64`, `shift=128`) faults in the wild `memset` in `__bitmap_shift_right` and panics mid-KUnit: KTAP header + BUG + co-located RIP + `Kernel panic`, no suite-ok line, no done marker |
| `bitmap patched` | `true` | `lib-bitmap-shift-fix.patch lib-bitmap-shift-test.patch` (fix **then** tests) | `expect-bitmap-pass` | Every `bitmap_shift` case `ok`, no `not ok`, no BUG/panic; guest reaches `/init` and finishes |
| `rslib baseline` | `false` | `lib-rslib-prim-test.patch` (test patch **only**) | `expect-rslib-hang` | `init_rs_gfp(8, 0x11d, 0, 5, 2)` in a kthread spins forever in `codec_init()` under `rslistlock`; the 3 s completion timeout reports `hang detected` + KUnit FAIL, the coprime case is `ok`, and the guest still finishes on the other vCPU (worker leaked) |
| `rslib patched` | `true` | `lib-rslib-prim-fix.patch lib-rslib-prim-test.patch` (fix **then** tests) | `expect-rslib-pass` | `init_rs_gfp(…prim=5…)` returns `NULL` promptly; every `rslib_prim` case `ok`, no hang line, no panic; guest finishes |
| `ehci baseline` | `false` | *(none — empty `patch_files`, `build_apply_patch=false`)* | `expect-ehci-crash` | Guest writes `-2147483648` to the EHCI controller's `companion` sysfs attribute; negating `INT_MIN` in `companion_store()` is signed-overflow UB: kernel UBSAN `negation-overflow` report for `ehci-sysfs.c`, then `-ENOENT` from the range check; guest still finishes (recover mode) and prints done. **NO-GO if the attr is absent** (`companion-attr-absent` marker; both modes fail) |
| `ehci patched` | `true` | `usb-ehci-companion-fix.patch` (fix alone) | `expect-ehci-clean` | Same write rejected with `-EINVAL` before the negation: write rc != 0, guest done, no `ehci-sysfs` UBSAN report (unrelated UBSAN reports are not vetoed) |
| `clk baseline` | `false` | `clk-rate-range-test.patch` (test patch **only**) | `expect-clk-fail` | `clk_range_test_disjoint_rollback` EXPECT-fails: the rejected disjoint `[3000, 4000]` range stays registered, the aggregate boundaries invert to `[3000, 2000]`, `clk_set_rate(user1, 1500)` fails and `clk_round_rate(user1, 1500)` returns `3000`; guest still reaches `/init` and finishes |
| `clk patched` | `true` | `clk-rate-range-fix.patch clk-rate-range-test.patch` (fix **then** tests) | `expect-clk-pass` | Every `clk-range-test` case `ok`, including the rollback case; guest reaches `/init` and finishes |
| `led baseline` | `false` | `led-null-parent-test.patch` (test patch **only**) | `expect-led-crash` | The two pre-existing `led` cases pass, then `led_test_class_null_parent_get` dereferences `dev->parent->driver` in `led_module_get()` for a NULL-parent LED and panics mid-KUnit: KTAP header + BUG + co-located RIP + `Kernel panic`, no suite-ok line, no done marker |
| `led patched` | `true` | `led-null-parent-fix.patch led-null-parent-test.patch` (fix **then** tests) | `expect-led-pass` | Every `led` case `ok`, including `led_test_class_null_parent_get`; guest reaches `/init` and finishes |
| `ipc baseline` | `false` | *(none — empty `patch_files`, `build_apply_patch=false`)* | `expect-ipc-crash` | Static trigger's variant A leaves A sem0=1, B sem0=4 (A's `adj[0]=-1` applied in B, A never undone), and/or variant B hits a KASAN `slab-out-of-bounds` in `perform_atomic_semop`/`exit_sem`; guest may still finish (done not required) |
| `ipc patched` | `true` | `ipc-sem-undo-ns-fix.patch` (fix alone) | `expect-ipc-clean` | Variant A correct `{A=0, B=5}`, variant B clean `{A=0, B249=1, rc=0}`, guest done, no KASAN report |
| `acpi baseline` | `false` | *(none — empty `patch_files`, `build_apply_patch=false`)* | `expect-acpi-crash` | Crafted SSDT attached (`-acpitable`): its `\_SB.DEV0` `_EJD` returns Integer `0x4141414141414141`; baseline `acpi_bus_get_ejd()` uses it as a pathname string and faults during boot-time ACPI scan — page-fault BUG + co-located RIP `acpi_get_handle`/`acpi_bus_attach`/… + `Kernel panic`, pre-`/init` (no done marker) |
| `acpi patched` | `true` | `acpi-ejd-typecheck-fix.patch` (fix alone) | `expect-acpi-clean` | Same SSDT: `_EJD` type check returns `AE_TYPE`, the bogus value is ignored, `INT0001` device present in sysfs, guest done, no BUG/oops/panic |

`matrix.apply_patch` is the workflow-local patched/baseline
discriminator (job naming, checkpatch gating, checker mode). The Build
step passes `APPLY_PATCH` from the matrix `build_apply_patch` string
and the ordered `patch_files` list as `PATCH_FILES` to
`build-kernel.sh` — sbitmap legs always apply (baseline = test patch
alone); the selinux baseline leg sets `APPLY_PATCH=false` with an
empty list and applies **nothing** (the zero-patch guard in
`build-kernel.sh` only fires when `APPLY_PATCH=true`).

The patched leg additionally runs checkpatch `--strict` (from the
kernel top-level; no `ERROR`s allowed) over **all** top-level
`patches/*.patch` files (not `patches/archive/`). All are validated
0-error and the loop takes seconds. The baseline leg skips checkpatch.

## KTAP markers

Suite name: **`sbitmap`** (`.name = "sbitmap"` in
`lib/tests/sbitmap_kunit.c`, created by
`patches/sbitmap-kunit-test.patch`). Test symbol:
**`CONFIG_SBITMAP_KUNIT_TEST`** (`lib/Kconfig.debug` hunk of the same
patch; `depends on KUNIT`, `select SBITMAP`). Cases (from the test
patch, in order):

- `sbitmap_get_batch_depth1_last_bit`
- `sbitmap_get_batch_last_bit_full_word`
- `sbitmap_get_batch_last_bit_each_word`
- `sbitmap_get_batch_full_word`
- `sbitmap_get_batch_invalid_nr_tags` (regression guard; already
  passes on x86-64 pre-fix)
- `sbitmap_get_shallow_uneven_words`
- `sbitmap_get_shallow_uneven_words_large` (64-bit only,
  `#if BITS_PER_LONG == 64`)

Output format (verified in `lib/kunit/test.c`:
`kunit_print_suite_start()` / `kunit_print_ok_not_ok()`):

```
    KTAP version 1
    # Subtest: sbitmap
    1..7
        ok 1 - sbitmap_get_batch_depth1_last_bit
        ...
    ok 1 - sbitmap
```

(Case-line indentation follows `KUNIT_SUBTEST_INDENT`; the checker
accepts any prefix before the result token — bare KTAP lines,
indented lines, or kernel-timestamp-prefixed serial lines.)

Checker contract (`check-log.sh`, both modes require a KTAP header —
a `KTAP version` line or a `# Subtest: sbitmap` line — and the guest
finisher marker, `KPROOF-REPRO: done` / `KPROOF-REPRO: guest reached
init`):

- **`expect-kunit-pass`**: at least one sbitmap `ok` line (suite or
  case) and **zero** sbitmap `not ok` lines.
- **`expect-kunit-fail`**: at least one sbitmap `not ok` line, and
  the suite must not be all-ok (an `ok <n> - sbitmap` suite line with
  no failing case fails this mode — the tests would not be biting).

The finisher marker is required in **both** modes: on the
baseline-with-test-only leg the `EXPECT` failures must not stop the
boot — a missing marker means the guest never reached `/init` (panic,
hang, test not built-in), not that the tests failed.

## Pieces

| File | Role |
|---|---|
| `.github/workflows/kproof-verify.yml` | orchestration: `{sbitmap,selinux,gfs2,jffs2,plx_dma,gpio-merrifield,bitmap,rslib,ehci,clk,led,ipc,acpi} × {baseline, patched}` = 26 jobs (names `"<driver> baseline\|patched"`, `fail-fast: false`) → clone pinned kernel → checkpatch (patched legs only, all top-level `patches/*.patch`) → build kernel (`PATCH_FILES`/`APPLY_PATCH` from the matrix) → compile SELinux trigger (selinux legs, `gcc -static`) → compile IPC sem_undo trigger (ipc legs, `gcc -static`) → generate crafted ACPI SSDT (`python3 ci/guest/make_acpi_ssdt.py`, acpi legs only) → create GFS2 image (`mkfs.gfs2 -p lock_nolock`, gfs2 legs only) → compile JFFS2 reproducer (`gcc -static -pthread`, jffs2 legs only) → initramfs (plx_dma legs pack `repro-plx.sh`, gpio-merrifield legs pack `repro-gpio-merrifield.sh`, ehci legs pack `repro-ehci.sh`, ipc legs pack `repro-ipc.sh` + `/ipc_semundo_trigger` via `REPRO_BINARY`, acpi legs pack `repro-acpi.sh`) → QEMU (`enforcing=0 kmemleak=on` on selinux legs, `QEMU_SMP=4` on jffs2 legs, `kproof_bar=0 kproof_off=0x238 kproof_devhint=ne2k` on plx_dma legs, `kproof_bar=1 kproof_off=0x00 kproof_devhint=piix3-ide` on gpio-merrifield legs, `-device usb-ehci` on ehci legs only and `-acpitable file=$ACPI_SSDT` on acpi legs only via `run-qemu.sh`) → evaluate (plx_dma and gpio-merrifield legs reuse the BAR `expect-crash`/`expect-clean` modes with the matrix `rip_re`; ehci legs use `expect-ehci-crash`/`expect-ehci-clean`; clk legs use `expect-clk-fail`/`expect-clk-pass`; led legs use `expect-led-crash`/`expect-led-pass`; ipc legs use `expect-ipc-crash`/`expect-ipc-clean`; acpi legs use `expect-acpi-crash`/`expect-acpi-clean`) → upload logs |
| `ci/scripts/build-kernel.sh` | defconfig + built-in (asserted `=y` after `olddefconfig`): for `sbitmap`, `KUNIT` + `SBITMAP` + `SBITMAP_KUNIT_TEST`; for `selinux`, `SECURITY` + `SECURITY_NETWORK` + `SECURITY_SELINUX` + `SECURITY_SELINUX_DEVELOP` + `SECURITYFS` + `DEBUG_KERNEL` + `DEBUG_KMEMLEAK` + `DEBUG_FS` + `SLUB_DEBUG` (deps `AUDIT`/`NET`/`INET`/`SLUB`/`SYSFS`/`PROC_FS` forced too, `SLUB_TINY` + `SECURITY_SELINUX_BOOTPARAM` disabled, kmemleak pool 100000); for `gfs2`, `GFS2_FS` + `BLK_DEV_LOOP` + `UBSAN` + `UBSAN_SHIFT` (`UBSAN_TRAP` + `GFS2_FS_LOCKING_DLM` disabled; lock_nolock is built into GFS2 — no separate symbol); for `jffs2`, `MTD` + `JFFS2_FS` + `MTD_BLOCK2MTD` + `MTD_BLOCK` + `BLK_DEV_LOOP` + `FHANDLE` (all built-in: the reproducer writes the block2mtd sysfs parameter itself, which the built-in driver accepts after init — no module to pack); for `plx_dma`, `PLX_DMA` (depends on `PCI` only, `drivers/dma/Kconfig:552-555`) + `DMA_ENGINE` asserted (auto-selected by `PLX_DMA`; the assert proves the select survived `olddefconfig`); for `gpio-merrifield`, `GPIOLIB` + `X86_EXTENDED_PLATFORM` + `X86_PLATFORM_DEVICES` + `X86_INTEL_MID` + `GPIO_MERRIFIELD` forced and asserted `=y`, plus `GPIO_TANGIER` asserted (auto-selected by `GPIO_MERRIFIELD`; the chain is satisfiable on the x86_64 defconfig base — `X86_64` satisfies `X86_64 || (EXPERT && PCI_GOANY)`, no `EXPERT`/`COMPILE_TEST` needed; see the chain comment in `build-kernel.sh`); for `ehci`, `USB` + `USB_PCI` + `USB_EHCI_HCD` + `USB_EHCI_PCI` asserted `=y` (`USB_EHCI_ROOT_HUB_TT` **disabled**, so `ehci_is_TDI` is the constant 0 and the companion attr is always created) plus `UBSAN` + `UBSAN_SHIFT` with `UBSAN_TRAP` disabled (mirroring gfs2) **and** `UBSAN_INTEGER_WRAP` (+ its `BROKEN` gate, asserted) — the only `-fsanitize=signed-integer-overflow` source in this tree; `UBSAN_SHIFT` alone cannot instrument the negation (see **EHCI companion harness** below); for `clk`, `COMMON_CLK` + `KUNIT` + `CLK_KUNIT_TEST` asserted `=y` (see **clk rate-range rollback harness** below); for `led`, `NEW_LEDS` + `LEDS_CLASS` + `KUNIT` + `LEDS_KUNIT_TEST` asserted `=y` (see **LED NULL-parent harness** below); for `ipc`, `SYSVIPC` + `IPC_NS` + `USER_NS` + `SYSFS` + `KASAN` + `KASAN_GENERIC` forced with `SLUB_TINY` disabled, all asserted `=y` (see **IPC sem_undo namespace harness** below); for `acpi`, `ACPI` asserted `=y` (already in x86_64 defconfig; `scan.o` is unconditional in the ACPI core — see **ACPI _EJD type confusion harness** below); plus the generic `PCI`, `DEBUG_INFO_NONE`, `BLK_DEV_INITRD`, `RD_GZIP`, `SERIAL_8250`, `SERIAL_8250_CONSOLE`, `BINFMT_SCRIPT`, `DEVTMPFS`; builds `bzImage` only (no `modules_install`); applies `$PATCH_FILES` (space-separated basenames under `patches/`, in order, no glob-all fallback; `APPLY_PATCH=true` with an empty list or a listed-but-missing file fails loud, naming the file; `APPLY_PATCH=false` with an empty list applies nothing — the selinux/gfs2/jffs2/plx_dma/gpio-merrifield baseline legs) |
| `ci/scripts/repro-sbitmap-kunit.sh` | minimal guest finisher `/init` runs: arms a 180 s watchdog subshell, mounts proc/sys/devtmpfs, logs `KPROOF-REPRO: guest reached init` and `KPROOF-REPRO: done`, powers off. No cmdline parameters, no `setsid` (nothing in the guest can oops — the cases already ran before `/init`) |
| `ci/scripts/repro-selinux-leak.sh` | SELinux guest driver `/init` runs on selinux legs: 240 s watchdog, mounts proc/sysfs/selinuxfs/debugfs, clears kmemleak, `SLAB-BEFORE`, runs `/selinux_trigger`, two scan rounds, kmemleak dump between markers, `SLAB-AFTER`, done marker only if the trigger completed |
| `ci/guest/selinux_trigger.c` | static C trigger (compiled `gcc -static` in the workflow, packed as `/selinux_trigger`): embeds the exact 65-byte payload, 100× single `write()` per fresh open to `/sys/fs/selinux/load`, prints `LOAD_ATTEMPT`/`WRITE_RC=-22 count=100` markers, exits 0 iff all 100 are `-22` |
| `ci/scripts/repro-gfs2.sh` | GFS2 guest driver `/init` runs on gfs2 legs: 240 s watchdog, gunzips `/gfs2-image.gz`, creates a 120-file exhash dir, runs `/gfs2_patch_leaf` (static C helper, `ci/guest/gfs2_patch_leaf.c`) to locate the `f000` leaf, verify `lf_depth == 8` and patch one byte to 9, mounts ro and runs `timeout 20 ls -f /mnt/d`; done marker only if Phases A+B passed and ls returned (see **GFS2 lf_depth harness** below) |
| `ci/scripts/make-initramfs.sh` | packs busybox + the guest driver (`$REPRO_SCRIPT` under its basename, run by `/init`; default `/repro-sbitmap-kunit.sh`) into `initramfs.cpio.gz` (no kernel modules; the KUnit test is built into the kernel) and asserts the busybox applets the guest actually uses exist (default `sh mount sleep poweroff printf`, plus `$EXTRA_REQUIRED_APPLETS`). On the selinux leg it also packs `$REPRO_BINARY` as `/$REPRO_BINARY_DEST` (default `/selinux_trigger`; must be static, ldd-checked). On the gfs2 leg `$IMAGE_GZ` is packed verbatim as `/gfs2-image.gz` (plain data, no static check; unset packs nothing, unchanged behavior). On the jffs2 leg `$REPRO_BINARY` is the compiled `ci/repro/jffs2-repro.c` packed as `/jffs2-repro` (`REPRO_BINARY_DEST=jffs2-repro`). On the plx_dma leg only `$REPRO_SCRIPT` is set (`repro-plx.sh` → `/repro-plx.sh`, no binary/image — the generic mechanism is the whole packing story; `/init` dispatches on the packed script name, not on `/proc/cmdline`). On the gpio-merrifield leg likewise only `$REPRO_SCRIPT` is set (`repro-gpio-merrifield.sh` → `/repro-gpio-merrifield.sh`, no binary/image). On the ehci leg likewise only `$REPRO_SCRIPT` is set (`repro-ehci.sh` → `/repro-ehci.sh`, no binary/image) |
| `ci/scripts/repro-jffs2.sh` | JFFS2 guest driver `/init` runs on jffs2 legs: 480 s watchdog, mounts proc/sys/devtmpfs, preflights the block2mtd sysfs parameter + applets, runs `/jffs2-repro` under `setsid` ×8 iterations, group-kills (SIGKILL) each after 20 s, tears down leftover mount/loop state between iterations, done marker only if all iterations completed (see **JFFS2 CLEARING harness** below) |
| `ci/repro/jffs2-repro.c` | vendored syzbot C reproducer (ReproC `x=16cb5e6d580000`, extid `40179a6b1f86287d2848`): self-builds a 384 KiB jffs2 image (ino 2 with 50 frags + oversized symlink), binds loop→block2mtd (erase 65536), mounts at `/tmp/jffs2_mnt`, races 10 dentry readers vs 10 `open_by_handle_at` readers + 2 writers + GC kicker for 20 s (optional HW-breakpoint delay on `jffs2_kill_fragtree`, degrades gracefully) |
| `ci/scripts/repro-plx.sh` | PLX DMA guest driver `/init` runs on plx_dma legs: 180 s watchdog, mounts proc/sys/devtmpfs, `panic_on_oops=1`, preflights the built-in `plx_dma` driver + `setsid`, scans for an INTx-capable I/O-BAR0 device (`ne2k` devhint tiers, same as `repro-bar-bind.sh`), logs the target marker with `expected_cr2` = port+0x10000+0x238, unbinds the native driver, sets `driver_override=plx_dma`, binds from a `setsid` child. Patched (bind rc != 0): logs `patched-bind-rejected`, skips the unbind trigger, prints done. Baseline (bind rc == 0): triggers the fault with a root sysfs unbind from a `setsid` child — the guest panics mid-unbind and never reaches done (see **PLX DMA fault-on-unbind harness** below) |
| `ci/scripts/repro-gpio-merrifield.sh` | Merrifield GPIO guest driver `/init` runs on gpio-merrifield legs: 180 s watchdog, mounts proc/sys/devtmpfs, `panic_on_oops=1`, preflights the built-in `gpio-merrifield` driver + `setsid`, scans for an I/O-BAR1 device preferring piix3-ide (`8086:7010`, BAR1 = primary IDE cmd port 0x1f0; no INTx requirement — `pci_alloc_irq_vectors` is after the fault), logs the target marker with `expected_cr2` = port+0x10000+0x00, unbinds the native driver, sets `driver_override=gpio-merrifield`, binds from a `setsid` child. Baseline: the probe's first BAR1 `readl` faults and panics the guest mid-bind (no done). Patched (bind rc != 0): prints done (see **gpio-merrifield BAR1 probe harness** below) |
| `ci/scripts/repro-ehci.sh` | EHCI guest driver `/init` runs on ehci legs: 180 s watchdog, mounts proc/sys/devtmpfs, `panic_on_oops=1`, preflights the built-in `ehci-pci` driver + `setsid`, locates the `companion` attribute (primary: `/sys/bus/pci/devices/<bdf>/companion`; absent → `companion-attr-absent` marker, **no done**, poweroff — a harness NO-GO both checker modes fail on), logs `companion-attr-found path=…` + the current value, writes `-2147483648` from a `setsid` child, logs `companion write attempt returned rc=…`, re-reads the attr, prints done (see **EHCI companion INT_MIN harness** below) |
| `ci/scripts/repro-ipc.sh` | IPC sem_undo guest driver `/init` runs on ipc legs: 180 s watchdog, mounts proc/sysfs/devtmpfs, `panic_on_oops=1`, preflights `/ipc_semundo_trigger` + `setsid`, runs the helper under `setsid` (its `IPC-VARIANT-A/B` lines go straight to the serial console), logs `TRIGGER_RC=`, prints done only on helper rc 0 (see **IPC sem_undo namespace harness** below) |
| `ci/guest/ipc_semundo_trigger.c` | static C trigger (compiled `gcc -static` in the workflow, packed as `/ipc_semundo_trigger` via `REPRO_BINARY`): variant A semantic sequence (250/250 namespaces, `{A=0,B=5}` correct vs `{A=1,B=4}` baseline) then variant B KASAN sequence (1/250 namespaces, `semadj[249]` op) as a second independent actor phase; actor does `unshare(CLONE_NEWUSER)` + parent-written maps, holder/observer report `GETVAL` after the actor is reaped; semid mismatch prints the INCONCLUSIVE marker and exits 2 |
| `ci/scripts/repro-acpi.sh` | ACPI guest finisher `/init` runs on acpi legs: 180 s watchdog, mounts proc/sys/devtmpfs, scans `/sys/bus/acpi/devices/*/hid` for `INT0001`, logs `acpi-device-present path=… hid=INT0001` + `done` only when found (absent → `acpi-device-absent` marker, **no done** — both checker modes fail on it; see **ACPI _EJD type confusion harness** below) |
| `ci/guest/make_acpi_ssdt.py` | crafted-SSDT generator (host, acpi legs; `python3`, stdlib only): hand-encodes the complete 81-byte SSDT (rev 2, fixed OEM ids, valid checksum, generator self-checks header length/checksum + all three AML PkgLengths) whose `\_SB.DEV0` `_EJD` returns Integer `0x4141414141414141`; attached by QEMU `-acpitable file=…` via `ACPI_SSDT` |
| `ci/scripts/run-qemu.sh` | QEMU: `-machine pc`, `-cpu max`, 512M RAM, `-device ne2k_pci,romfile=` (plus `-device usb-ehci` **only** when `KPROOF_DRIVER=ehci`, and `-acpitable file=$ACPI_SSDT` **only** when `KPROOF_DRIVER=acpi` — `ACPI_SSDT` required/existence-checked on those legs, ignored otherwise — both appended after the shared argv so other legs are unchanged), `-nic none`, serial → log, `-d int,guest_errors` debug log (extra `-d` flags only via the opt-in `QEMU_EXTRA_D`). Forwards `KPROOF_DRIVER/KPROOF_BAR/KPROOF_OFF/KPROOF_DEVHINT` env to the guest as validated `kproof_*=` cmdline tokens **only when the env var is set and non-empty** — the sbitmap legs omit BAR/OFF/DEVHINT, so no empty tokens are emitted and the finisher needs no parameters (the plx_dma legs set BAR=0/OFF=0x238/DEVHINT=ne2k from the matrix; the gpio-merrifield legs set BAR=1/OFF=0x00/DEVHINT=piix3-ide). `KPROOF_APPEND_EXTRA` (validated plain `key=value` tokens, e.g. `enforcing=0 kmemleak=on` on selinux legs, **never** `selinux=0`) is appended the same guarded way |
| `ci/scripts/check-log.sh` | `check-log.sh <log> <expect-kunit-pass\|expect-kunit-fail\|expect-leak\|expect-noleak\|expect-gfs2-crash\|expect-gfs2-clean\|expect-jffs2-crash\|expect-jffs2-clean\|expect-bitmap-pass\|expect-bitmap-crash\|expect-rslib-pass\|expect-rslib-hang\|expect-ehci-crash\|expect-ehci-clean\|expect-clk-pass\|expect-clk-fail\|expect-led-pass\|expect-led-crash>` — the KTAP signatures above, the SELinux leak gates below, the GFS2 UBSAN/EIO gates, the JFFS2 BUG-header/RIP-window + rc=137-iteration gates, and the lib bitmap/rslib gates (see **lib bitmap shift + rslib prim harness** below), the EHCI `expect-ehci-crash`/`expect-ehci-clean` gates (see **EHCI companion INT_MIN harness** below), the clk `expect-clk-fail`/`expect-clk-pass` gates (see **clk rate-range rollback harness** below), and the led `expect-led-crash`/`expect-led-pass` gates (see **LED NULL-parent harness** below), and the ipc `expect-ipc-crash`/`expect-ipc-clean` gates (see **IPC sem_undo namespace harness** below), and the acpi `expect-acpi-crash`/`expect-acpi-clean` gates (see **ACPI _EJD type confusion harness** below). (The historical BAR modes `expect-crash`/`expect-clean` with a `<rip_regex>` third argument are retained intact and reused verbatim by the plx_dma and gpio-merrifield legs — see **PLX DMA fault-on-unbind harness** and **gpio-merrifield BAR1 probe harness** below.) |

Kernel is pinned to the analyzed snapshot `36727e33dc6a` (7.4.0-rc6) by
default; dispatch with `kernel_ref=master` to test current mainline.

## Run it manually on GitHub

Actions → **kproof kernel verify** → Run workflow. Typical wall time
is dominated by the kernel build and QEMU boot under emulation and
varies with runner load, so no fixed duration is promised. The
bounds that cap a run are: workflow job timeout 150 min, kernel-build
step timeout 120 min, QEMU host timeout 900 s in the workflow
(`QEMU_TIMEOUT` env) / 600 s script default, and the guest watchdog
180 s. Artifacts per job: required —
`serial-sbitmap-baseline|patched` with `serial.log`, `bzImage`,
`initramfs.cpio.gz`, `.config`; best-effort debug —
`debug-sbitmap-baseline|patched` with `qemu-debug.log`, `vmlinux`,
`checkpatch.log` (patched leg only).

## Run it locally (Linux host)

```sh
# from a Linux checkout of this repo, with qemu-system-x86 + busybox-static:
export LINUX_DIR=$PWD/linux BUILD_DIR=$PWD/build INITRAMFS_DIR=$PWD/initramfs
export SERIAL_LOG=$PWD/serial.log KERNEL_IMAGE=$BUILD_DIR/arch/x86/boot/bzImage
export INITRAMFS_IMAGE=$PWD/initramfs.cpio.gz
export KPROOF_DRIVER=sbitmap
# baseline leg (test patch only; must FAIL the KUnit cases):
APPLY_PATCH=true PATCH_FILES="sbitmap-kunit-test.patch" \
  bash ci/scripts/build-kernel.sh
bash ci/scripts/make-initramfs.sh
bash ci/scripts/run-qemu.sh || true
bash ci/scripts/check-log.sh serial.log expect-kunit-fail
# patched leg (fix first, then tests; must PASS all cases):
APPLY_PATCH=true \
PATCH_FILES="sbitmap-batch-fix.patch sbitmap-kunit-test.patch" \
  bash ci/scripts/build-kernel.sh
# ... rebuild initramfs, re-run QEMU ...
bash ci/scripts/check-log.sh serial.log expect-kunit-pass
```

Notes:

- `QEMU_TIMEOUT` defaults to 600 s in `run-qemu.sh`; set
  `QEMU_TIMEOUT=900` locally to match the workflow bound.
- No `KPROOF_BAR`/`KPROOF_OFF`/`KPROOF_DEVHINT` env is needed (or
  wanted) for sbitmap: `run-qemu.sh` forwards only non-empty env
  vars, and the finisher reads no `kproof_*` parameters.

## Assumptions to validate on first CI run

1. **KUnit built-in runs at boot, before `/init`.** With
   `CONFIG_KUNIT=y` + `CONFIG_SBITMAP_KUNIT_TEST=y` the suite executes
   as a boot initcall and KTAP reaches the serial console before the
   initramfs `/init` starts, so the log contains the KTAP block
   followed by the finisher's `guest reached init` / `done` markers.
   `=m` would break this twice over: the guest loads no modules and
   would never load the test, and `__sbitmap_queue_get_batch()` is not
   exported, so a modular test could not link. `build-kernel.sh`
   therefore asserts exact `=y` for `KUNIT`, `SBITMAP` and
   `SBITMAP_KUNIT_TEST` after `olddefconfig`.
2. **Patch order on the patched leg matters**: fix
   (`sbitmap-batch-fix.patch`, series [1/2]) first, tests
   (`sbitmap-kunit-test.patch`, [2/2]) second, via the ordered
   `PATCH_FILES` list. The baseline leg applies the test patch alone
   (the two patches touch disjoint files; both orders were validated
   with `git apply --check`, see `findings3/fix-sbitmap-patch.md`).
3. **Baseline failures are plain `EXPECT` failures, not panics**:
   the unfixed code returns wrong masks/counts, the cases report
   `not ok`, and the guest continues to `/init`. If a future change
   made a case assert/panic instead, the finisher marker would go
   missing and *both* legs fail loudly rather than the baseline leg
   passing for the wrong reason.
4. **KTAP spelling**: suite header `KTAP version 1` +
   `# Subtest: sbitmap`, case lines `ok|not ok <n> -
   sbitmap_<case>`, suite line `ok|not ok <n> - sbitmap` — as printed
   by `lib/kunit/test.c`. The first CI run confirms the in-tree
   printer still matches these greps.
5. **Patch filenames in the matrix are the actual files in
   `patches/`** (`sbitmap-batch-fix.patch`,
   `sbitmap-kunit-test.patch`). `build-kernel.sh` consumes the matrix
   `patch_files` value verbatim and fails loud (naming the file) if
   one is missing; if a patch is renamed, update the matrix value
   (and only that) to match.
6. The patched leg's checkpatch step checks **all** top-level
   `patches/*.patch` with `--strict` and allows no `ERROR`s. All are
   currently validated 0-error; a new top-level patch must stay that
   way or move to `patches/archive/`.

## SELinux policydb leak harness

Proof for `patches/selinux-policydb-leak-fix.patch` (3 lines:
`goto out` → `goto bad` at `security/selinux/ss/policydb.c:3024,3028,3033`;
design record `findings3/selinux-leak-ci.md`, patch record
`findings3/fix-selinux-patch.md`, harness record
`findings3/fix-selinux-harness.md`). The patch is cleanup-only, so
**both legs return `-EINVAL` from the load** — the discriminator is
leak presence/absence (kmemleak + slabinfo), not the return code.

**Payload (exact 65 bytes, sha256
`1d02ed683ae652976f1c110f5942be7b467eb5ae7338c7390e355ff17e4b865c`):**
embedded verbatim in the static trigger `ci/guest/selinux_trigger.c`
(compiled in the workflow with `gcc -static`, packed as
`/selinux_trigger`). Layout (little-endian `u32`s): `POLICYDB_MAGIC`,
length 8, `"SE Linux"`, version 15, config 0, `sym_num` 5, `ocon_num` 6,
one valid commons entry (`nprim=1, nel=1`, key `"c"`, 0 perms), then
classes `nprim=0, nel=0x10000000` with 0 bytes left — the classes
`size_check(16, 0x10000000, fp)` fails `-EINVAL` *after* the commons
symtab was allocated. On the baseline kernel the buggy `goto out`
skips `policydb_destroy()` and leaks that symtab (≈66 B, 4 objects,
exactly one `hashtab_node` per attempt); the fix destroys it.

**Single-write requirement:** `sel_write_load()` parses each
`write()` count as a complete policy (no reassembly; a second write
on the same fd hits `*ppos != 0`). The trigger therefore does
**one `write(fd, payload, 65)` per fresh `open("/sys/fs/selinux/load")`,
100 times**, asserting each returns `-22` (`-13` would mean the
permission gate, not the parser, rejected it; the guest boots
**policy-less**, so the gate allows and `-22` proves the parser
reached the intended check). Splitting the blob across writes would
fail at an earlier `goto bad` and mask the baseline leak (false
pass) — never "fix" the trigger to chunk or `cat` a file in a loop
without the per-write errno record. No `selinux=0` anywhere: it
disables SELinux and the load node. The boot adds `enforcing=0`
(honored only with `CONFIG_SECURITY_SELINUX_DEVELOP=y`, asserted)
and `kmemleak=on` (the `early_param` in `mm/kmemleak.c`) via
`KPROOF_APPEND_EXTRA`; `CONFIG_SECURITY_SELINUX_BOOTPARAM` is
disabled in the build so no `selinux=0` kill switch exists.

**Guest protocol (`ci/scripts/repro-selinux-leak.sh`, watchdog
240 s, identical on both legs):** mount proc/sysfs/selinuxfs/
debugfs (+securityfs, failures logged; missing load node or
kmemleak file = setup failure, no pass) → `echo clear >
/sys/kernel/debug/kmemleak` (guarded; drops boot noise) →
`SLAB-BEFORE:` snapshot → `/selinux_trigger` → `sync`, sleep,
**two** `echo scan` rounds each followed by a sleep (kmemleak's
conservative scan can miss orphans while the just-freed
`newpolicy` slot still looks like a pointer; repeated scans after
the 100 reallocations are the mitigation) →
`KMEMLEAK-REPORT-LINES: N`, a filtered smoke-grep section, and the
full report between `KMEMLEAK-BEGIN`/`KMEMLEAK-END` markers →
`SLAB-AFTER:`. The `KPROOF-REPRO: done` marker is printed **only**
if the trigger completed all 100 writes (helper rc 0).

**Checker rules (`check-log.sh`, both modes):** done marker
required; helper summary `WRITE_RC=-22 count=100` **and** exactly
100 `LOAD_ATTEMPT <k> WRITE_RC=-22` lines with no deviating attempt;
`SLAB-BEFORE:`/`SLAB-AFTER:` `hashtab_node` active_objs parsed for
the delta; kmemleak hits counted **block-wise** over the
`KMEMLEAK-BEGIN..END` dump (a block counts iff it contains
`common_read|str_read|hashtab_init|__hashtab_insert|hashtab_insert`
**and** `policydb_read` — report §5.1).

- **`expect-leak` (baseline) PASS:** hits ≥ 1 **and** slab
  delta ≥ 50 (100 attempts leak exactly +100; 50 tolerates
  unrelated guest activity). Zero hits is **INCONCLUSIVE** (invalid
  run, re-run) — slab evidence alone never passes the baseline,
  because only the kmemleak backtrace attributes the leak to
  `policydb_read`.
- **`expect-noleak` (patched) PASS:** hits == 0 **and** slab delta
  **== 0 exactly** (no tolerance; any nonzero delta fails even with
  0 hits — that combination means the conservative scan missed
  live leaks, and `hashtab_node` objects cannot vanish unfreed).

**Assumptions to validate on first CI run:** (1) the config symbol
set survives `olddefconfig` on the x86_64 defconfig base — the
build asserts exact `=y` for each (deps verified against current
Kconfig: `SECURITY_SELINUX` needs `SECURITY_NETWORK && AUDIT && NET
&& INET`, `DEBUG_KMEMLEAK` needs `DEBUG_KERNEL`, `SLUB_DEBUG` needs
`SYSFS && !SLUB_TINY`; defconfig already ships most of them `=y`).
If an assert fails, the leg is a harness bug — do not weaken to
`=m`. (2) Kmemleak catches the orphans within the two scan rounds
(the slab guards make a miss loud, not silent, on both legs).
(3) The guest stays policy-less (nothing loads a real policy before
the trigger), so `-22` cannot come from the permission gate.
(4) `hashtab_node` objsize is 24 on 64-bit (checker compares only
active_objs, so a different size would not break it, but a missing
cache line means `CONFIG_SECURITY_SELINUX` did not survive).

Manual local run (selinux legs, Linux host with QEMU):

```sh
export KPROOF_DRIVER=selinux
gcc -static -O2 -o /tmp/selinux_trigger ci/guest/selinux_trigger.c
# baseline leg (no patch; MUST leak):
APPLY_PATCH=false PATCH_FILES="" bash ci/scripts/build-kernel.sh
REPRO_SCRIPT=$PWD/ci/scripts/repro-selinux-leak.sh \
REPRO_BINARY=/tmp/selinux_trigger REPRO_BINARY_DEST=selinux_trigger \
EXTRA_REQUIRED_APPLETS="mkdir grep cat wc sync" \
  bash ci/scripts/make-initramfs.sh
KPROOF_APPEND_EXTRA="enforcing=0 kmemleak=on" \
  bash ci/scripts/run-qemu.sh || true
bash ci/scripts/check-log.sh serial.log expect-leak
# patched leg: APPLY_PATCH=true PATCH_FILES="selinux-policydb-leak-fix.patch",
# ... rebuild, then check with expect-noleak.
```

## GFS2 lf_depth harness

Proof for `patches/gfs2-lfdepth-fix.patch` (validate `lf_depth <=
i_depth` in `get_leaf()`, `fs/gfs2/dir.c:765`; design record
`findings3/gfs2-fix.md`, harness record
`findings3/fix-gfs2-harness.md`). A leaf carrying
`lf_depth = i_depth + 1` makes `BIT(i_depth - lf_depth)` at
`dir.c:1569` shift by `0xFFFFFFFF`: UBSAN `shift-out-of-bounds`,
`len` truncates to 0, and readdir spins in-kernel. The fix rejects
such leaves centrally with `gfs2_consist_inode()` + `-EIO`, so
`ls` fails fast instead.

**Image (host, gfs2 legs only):** `gfs2-utils` provides
`mkfs.gfs2`; the workflow creates a pristine 64 MiB image with
`mkfs.gfs2 -p lock_nolock -b 4096 -j 1 -J 8 -O`, gzips it, and
packs it as `/gfs2-image.gz` via `IMAGE_GZ`. `-J 8` is the
manpage-minimum journal size, pinned so the journal
deterministically fits 64 MiB; `-O` suppresses the overwrite
prompt. No host-side byte patching: the guest does everything.

**Guest protocol (`ci/scripts/repro-gfs2.sh`, watchdog 240 s,
identical on both legs; markers `GFS2-REPRO:`):**

- **Phase A:** gunzip to `/tmp/gfs2.img`, loop-mount rw
  (`lockproto=lock_nolock`, see below), `mkdir /mnt/d`, touch
  `f000`..`f119` (120 > ~80 stuffed capacity ⇒ exhash,
  `i_depth = 8`, dir size 2048 — verified via file count plus
  `stat` size, formatted and plain), sync, umount.
- **Phase B:** the static C helper `/gfs2_patch_leaf`
  (`ci/guest/gfs2_patch_leaf.c`, compiled `-static` in the
  workflow and packed via `GFS2_HELPER_BINARY`) scans the image
  in 4096-byte blocks for header-valid leaf blocks containing
  `f000` (magic `01161970`, type 6, format 600), logs a
  `CANDIDATE block=<n> lf_depth=<hex>` line per candidate, and
  picks the **last** one — GFS2 lays the journal before the data
  blocks, so the live leaf is the last copy (journal copies are
  also candidates); if this heuristic is ever wrong the run
  fails loud on both legs (baseline: no UBSAN; patched:
  `LS_RC=0`), never a false pass. It requires `lf_depth == 8`
  (= `i_depth` for the 4096-block exhash dir, Phase A stat 2048;
  otherwise it errors `GFS2-HELPER-ERROR: ...` and does not
  patch), then patches one byte at block+25 to 9 = `i_depth+1`
  (`lf_depth` is a big-endian `__be16` at offset 24 in
  `gfs2_ondisk.h`, so +25 is its low byte) and re-reads to log
  `LF_AFTER=0009`. This replaced the earlier busybox
  `grep -aob f000` + `dd`/`od` locate, which broke on CI run
  48768468619 (`GREP_F000_RC=2`; see
  `findings3/fix-gfs2-helper.md`).
- **Phase C:** mount ro (`MOUNT_RO_RC=0`), drop_caches attempt,
  `timeout 20 ls -f /mnt/d` → `LS_RC=`; done marker only if
  Phases A+B passed and ls returned, then a guarded umount.
  On baseline ls never returns (the timeout cannot reap a task
  spinning in-kernel) and the guest watchdog powers off — the
  serial UBSAN report is the baseline signature.

**Mount protocol (verified in `fs/gfs2/ops_fstype.c`):** there
is **no** `CONFIG_GFS2_FS_LOCKING_NOLOCK` symbol — nolock is
built into GFS2 unconditionally (`fs/gfs2/Kconfig:24-25`,
`ops_fstype.c:969-971`). The protocol is selected by the
`lockproto=` mount option (`ops_fstype.c:1411,1452`), falling
back to the on-disk `sb_lockproto` that `mkfs.gfs2 -p
lock_nolock` wrote (`init_names()`, `ops_fstype.c:338-346`).
The guest passes `lockproto=lock_nolock` explicitly; a bare
`-o lock_nolock` token is not a defined gfs2 parameter and is
never used. The guest loop-mounts via `losetup /dev/loop0`
(`CONFIG_BLK_DEV_LOOP=y`, asserted), falling back to busybox
`mount -o loop,...`.

**Checker rules (`check-log.sh`):** both modes require
`LF_BEFORE=` (sane pre-patch depth verified), `LF_AFTER=0009`,
and `MOUNT_RO_RC=0` — a missing gate is a setup failure on
either leg.

- **`expect-gfs2-crash` (baseline) PASS:** UBSAN
  `shift-out-of-bounds` **and** `dir.c:1569` (or a `dir_e_read`
  frame, for line drift). Done marker not required.
- **`expect-gfs2-clean` (patched) PASS:** `LS_RC=` present and
  **nonzero** (fast EIO), `GFS2-REPRO: done`, no
  `GFS2-REPRO: FAIL:` line, and no UBSAN shift report for
  `dir.c`/`dir_e_read`. The expected `fatal: filesystem
  consistency error ... function = get_leaf` withdraw line is
  allowed — it is the fix working.

Kernel config (asserted `=y`): `GFS2_FS`, `BLK_DEV_LOOP`,
`UBSAN`, `UBSAN_SHIFT` (both exist in this tree,
`lib/Kconfig.ubsan:5,89`); `UBSAN_TRAP` and
`GFS2_FS_LOCKING_DLM` disabled. No cmdline tokens are needed
(`run-qemu.sh` unchanged: `kproof_driver=gfs2` is emitted
automatically for a non-empty `KPROOF_DRIVER`).

Manual local run (gfs2 legs, Linux host with QEMU):

```sh
export KPROOF_DRIVER=gfs2
dd if=/dev/zero of=/tmp/gfs2.img bs=1M count=64
mkfs.gfs2 -p lock_nolock -b 4096 -j 1 -J 8 -O /tmp/gfs2.img
gzip -9 -c /tmp/gfs2.img > /tmp/gfs2.img.gz
# baseline leg (no patch; MUST trigger UBSAN + spin):
APPLY_PATCH=false PATCH_FILES="" bash ci/scripts/build-kernel.sh
gcc -static -O2 -o /tmp/gfs2_patch_leaf ci/guest/gfs2_patch_leaf.c
REPRO_SCRIPT=$PWD/ci/scripts/repro-gfs2.sh IMAGE_GZ=/tmp/gfs2.img.gz \
GFS2_HELPER_BINARY=/tmp/gfs2_patch_leaf \
EXTRA_REQUIRED_APPLETS="gunzip mount umount losetup mknod mkdir wc sync stat ls timeout touch tail dmesg" \
  bash ci/scripts/make-initramfs.sh
bash ci/scripts/run-qemu.sh || true
bash ci/scripts/check-log.sh serial.log expect-gfs2-crash
# patched leg: APPLY_PATCH=true PATCH_FILES="gfs2-lfdepth-fix.patch",
# ... rebuild, then check with expect-gfs2-clean.
```

**Assumptions to validate on first CI run:** (1) ~~busybox
`grep -aob` offset semantics / `od -An -tx1` form~~ — retired:
Phase B no longer uses grep/dd/od at all (C helper scan; the old
approach failed loud with `GREP_F000_RC=2` on run 48768468619).
Remaining Phase-B risk is the helper's strict `lf_depth == 8`
gate: if the live slot-0 leaf carries a smaller split depth, the
helper errors without patching and both legs fail loud rather
than false-pass (see `findings3/fix-gfs2-helper.md`).
(2) The last-valid-candidate leaf heuristic (journal layout).
(3) `mkfs.gfs2 -j 1 -J 8` on 64 MiB (manpage: `-j` default 1,
`-J` minimum 8 MiB). (4) `UBSAN_SHIFT=y` survives
`olddefconfig` (depends on `cc-option -fsanitize=shift`).

## JFFS2 CLEARING harness

Proof for `patches/jffs2-clearing-fix.patch` (treat
`INO_STATE_CLEARING` like `INO_STATE_CHECKING`/`GC` — wait and retry
— in `jffs2_do_read_inode`, plus CLEARING beside READING in both
`gc.c` switches; mechanism in `findings2/jffs2-bug.md`, patch record
in `findings3/fix-jffs2-patch.md`, this harness in
`findings3/fix-jffs2-harness.md`). A failed `iget` leaves the shared
inocache stuck in `INO_STATE_READING`; `iget_failed()` unhashes
before eviction, so `jffs2_do_clear_inode` runs unhashed and sets
`INO_STATE_CLEARING` without any concurrent `iget_locked()` waiting
in `__wait_on_freeing_inode`. A racing `open_by_handle_at` (or GC
fetch) then lands in the switch `default: BUG()` at
`fs/jffs2/readinode.c:1365`.

**Reproducer (`ci/repro/jffs2-repro.c`, vendored syzbot ReproC
`x=16cb5e6d580000`, compiled `gcc -static -O2 -pthread` in the
workflow, packed as `/jffs2-repro`):** self-contained — builds a
384 KiB image (6×64 KiB blocks; ino 2 with 32 `badlink_*` dirents,
50 disjoint REG frags "to widen clear_inode window", and a latest
symlink node with `csize=500 > 254` so reads fail with
`-ENAMETOOLONG` leaving state READING), writes it to `/tmp/jffs2.img`,
binds a loop device, writes `"<loop>,65536"` to
`/sys/module/block2mtd/parameters/block2mtd`, mounts jffs2 at
`/tmp/jffs2_mnt`, then races for 20 s: 10 dentry readers, 10
`open_by_handle_at(ino=2)` readers, 2 writers, 1 GC kicker
(`SIGHUP` to `jffs2_gcd_mtd0` every 100 µs), plus an optional
hardware-breakpoint delay injector on `jffs2_kill_fragtree`
(~500 µs/hit; the repro continues without it if unavailable). It
does not need a pre-existing `/dev/mtd0` and creates no image in the
host/caller cwd — everything is generated in-guest under `/tmp`.

**Kernel config (asserted `=y`):** `MTD`, `JFFS2_FS` (depends on
`MTD`, `fs/jffs2/Kconfig:2-6`), `MTD_BLOCK2MTD` (**built-in, not
`=m`**: the sysfs parameter write is serviced after init by the
built-in driver — `block2mtd_setup()`; a module would only add
insmod/packing for no benefit), `MTD_BLOCK` (the `/dev/mtdblockN`
mount fallback), `BLK_DEV_LOOP`, `FHANDLE` (`init/Kconfig:1597`,
`open_by_handle_at`). QEMU runs with `QEMU_SMP=4` on jffs2 legs only
(the race is cross-CPU; YES-MED on SMP≥2, best with KVM — CI uses
TCG, hence the repetition below).

**Guest protocol (`ci/scripts/repro-jffs2.sh`, watchdog 480 s,
identical on both legs; markers `JFFS2-REPRO:`):** mount
proc/sysfs/devtmpfs, `panic_on_oops=1`, preflight (applets,
`/jffs2-repro`, block2mtd sysfs parameter, jffs2 in
`/proc/filesystems`, `/tmp` writable). Then 8 iterations: tear down
any leftover mount/loop state, start `/jffs2-repro` under `setsid`,
group-kill (SIGKILL) its session after 20 s — measured from launch,
i.e. before the reproducer's own 20 s timer (started after setup)
lets it exit 0 — log `iteration N finished rc=<repro rc>` (137
expected), tear down leftovers again (umount with a 5 s timeout,
`losetup -d`, remove image/mountpoint). Budget 8×(20+5) ≈ 200 s <
480 s watchdog; host `QEMU_TIMEOUT=900` covers TCG inflation. Done
marker (`JFFS2-REPRO: done`) only if every iteration completed
(rc 137, or 0 if the reproducer finished first, and no cleanup
failure).

**Checker rules (`check-log.sh`):**

- **`expect-jffs2-crash` (baseline) PASS:** a
  `kernel BUG at fs/jffs2/readinode.c:<n>` header with a
  co-located (30-line window, BAR construction)
  `RIP: 0010:jffs2_do_read_inode` line (`jffs2_iget` accepted as the
  inlined form). Done marker not required — the BUG panics the guest
  mid-iteration, which is the correct baseline termination.
- **`expect-jffs2-clean` (patched) PASS:** no jffs2 BUG header, no
  `Kernel panic`, ≥2 `iteration N finished rc=137` lines, and
  `JFFS2-REPRO: done`.

**Determinism (honest):** this is a pure race — MED per single run
without the HW-breakpoint injector under TCG, HIGH-ish with KVM +
≥4 vCPUs + the injector. The 50-frag `kill_fragtree` window × 10
spinning handle readers make hits frequent, and 8 iterations per leg
amplify exposure within budget. Treat a baseline leg with no BUG in
the window as *inconclusive* (re-run), not as a pass; the patched
leg's pass signal is no-BUG plus the full rc=137 repetition.

Manual local run (jffs2 legs, Linux host with QEMU):

```sh
export KPROOF_DRIVER=jffs2
# baseline leg (no patch; MUST trigger the readinode BUG):
APPLY_PATCH=false PATCH_FILES="" bash ci/scripts/build-kernel.sh
gcc -static -O2 -pthread -o /tmp/jffs2-repro ci/repro/jffs2-repro.c
REPRO_SCRIPT=$PWD/ci/scripts/repro-jffs2.sh \
REPRO_BINARY=/tmp/jffs2-repro REPRO_BINARY_DEST=jffs2-repro \
EXTRA_REQUIRED_APPLETS="setsid kill umount losetup mkdir rm sync cat grep awk timeout" \
  bash ci/scripts/make-initramfs.sh
QEMU_SMP=4 bash ci/scripts/run-qemu.sh || true
bash ci/scripts/check-log.sh serial.log expect-jffs2-crash
# patched leg: APPLY_PATCH=true PATCH_FILES="jffs2-clearing-fix.patch",
# ... rebuild, then check with expect-jffs2-clean.
```

## PLX DMA fault-on-unbind harness

Proof for `patches/plx-dma-bar-fix.patch` (reject a non-`IORESOURCE_MEM`
BAR0 in `plx_dma_probe()` with `-ENODEV`, immediately before
`pcim_iomap_regions(pdev, 1, ...)`; design record
`findings4/plx-dma.md`, harness record
`findings4/fix-plx-harness.md`). `plx_dma_probe()` maps BAR0 and stores
the cookie (`plxdev->bar = pcim_iomap_table(pdev)[0]`, `plx_dma.c:511`)
without ever checking the BAR type or touching it, then registers the
dmaengine device. For an I/O-port BAR0 the cookie is a PIO port
address, not an `ioremap()` — and the first raw dereference is deferred
to first use (findings4/plx-dma.md §1-§2 catalogues the alloc/ISR/stop
sites). The harness drives the simplest, unconditional one:

```
echo <bdf> > /sys/bus/pci/drivers/plx_dma/unbind   (guest root, setsid child)
  → plx_dma_remove()          plx_dma.c:593-613 (free_irq, RCU-null pdev)
    → __plx_dma_stop(plxdev)  plx_dma.c:606  (unguarded: bypasses the
                                              RCU check in plx_dma_stop :231)
      → readl(bar + PLX_REG_CTRL)   plx_dma.c:203, PLX_REG_CTRL=0x238 (:29)
```

The secondary `dmatest` channel-alloc path
(`writel(bar+0x238)` at `plx_dma.c:429`, findings4/plx-dma.md §2b) is
**not** used: it would need `CONFIG_DMATEST` and an in-kernel client,
while the unbind fault needs neither (and no PLX hardware).

**Guest protocol (`ci/scripts/repro-plx.sh`, watchdog 180 s, markers
`KPROOF-REPRO:`; adapted from `repro-bar-bind.sh` — same `0x`-strip
resource parsing, same `ne2k` preference tiers, same `setsid` child
pattern; `repro-bar-bind.sh` itself is untouched):** parameters from
`/proc/cmdline` (`kproof_driver=plx_dma`, `kproof_bar=0` — enforced,
probe maps BAR0 only — `kproof_off=0x238` — enforced, it is
`PLX_REG_CTRL` — `kproof_devhint=ne2k`). Preflight the built-in
`/sys/bus/pci/drivers/plx_dma` + `setsid`; scan `/sys/bus/pci/devices/*`
for an I/O BAR0 (`IORESOURCE_IO`, start != 0), preferring a
ne2k/8139-class INTx device (tier 1) then the first INTx candidate
(tier 2), logging every candidate; log the target marker with
`expected_cr2` = BAR port + 0x10000 (PIO_OFFSET) + 0x238; unbind the
native driver; `driver_override=plx_dma`; bind from a `setsid` child
and log `bind attempt returned rc=`:

- **Patched path (bind rc != 0):** the fixed probe rejected the I/O
  BAR0 (`-ENODEV`), the device was never bound, so the guest logs
  `patched-bind-rejected`, **skips the unbind trigger**, prints
  `done`, powers off.
- **Baseline path (bind rc == 0):** probe stored the PIO cookie. The
  guest logs an `unbind attempt` line and writes the BDF to
  `/sys/bus/pci/drivers/plx_dma/unbind` from a second `setsid` child;
  the `readl` in `__plx_dma_stop` faults and `panic_on_oops=1` +
  `oops=panic` panic the guest mid-write, so `done` is never printed.
  If a future remove-path change made the unbind return without
  faulting, the guest logs a `WARN:` line plus a `dmesg` tail
  (remove-path evidence) and *does* print `done` — and the crash-mode
  checker then fails loudly for lack of the signature. A no-fault
  baseline proving nothing must fail, not pass.

**Checker rules (`check-log.sh` — the BAR modes `expect-crash` /
`expect-clean` are reused verbatim, no plx-specific modes; the only
checker change is the documented `rip_re` in the header):** the matrix
passes `rip_re=plx_dma_remove|__plx_dma_stop|plx_dma_stop|plx_dma_probe`
(verified against `drivers/dma/plx_dma.c`: the static `__plx_dma_stop`
at `:198` may inline into the `plx_dma_remove` RIP line at `:606`; its
RCU-guarded wrapper is `plx_dma_stop` at `:231`; `plx_dma_probe` covers
the create-path inlining).

- **`expect-crash` (baseline) PASS:** a `BUG: unable to handle page
  fault for address:` header with a co-located (30-line window)
  `RIP: 0010:<rip_re>` line, **and** the oops `CR2` exactly equals the
  guest's `expected_cr2` marker (port + 0x10000 + 0x238). Done marker
  not required — the panic mid-unbind is the correct termination.
- **`expect-clean` (patched) PASS:** no page-fault BUG, no `Oops: [#1]`,
  no `Kernel panic`, the guest target marker present, `bind attempt
  returned rc=` present and **nonzero** (the fix working), and the
  guest `done` marker. A silent skip cannot pass.

**Kernel config (asserted `=y`):** `PLX_DMA` (`tristate`, depends on
`PCI` only, `drivers/dma/Kconfig:552-555`) plus `DMA_ENGINE` (bool,
selected by `PLX_DMA` — asserted to prove the select survived
`olddefconfig`). QEMU runs with the default `QEMU_SMP=2` and the
standard `-device ne2k_pci,romfile=` (BAR0 = I/O ports + INTx).

**Assumptions to validate on first CI run:** (1) the ne2k BAR0 is an
I/O BAR with INTx (`Region 0: I/O ports at ...`, guest candidate/chosen
lines) — probe's `pci_alloc_irq_vectors(PCI_IRQ_ALL_TYPES)` gate
(`plx_dma.c:574`) must pass or the baseline bind fails before the
cookie is stored and could masquerade as a clean reject (hence the
INTx-only tiers). (2) The unbind fault is reachable as analyzed:
`plx_dma_remove` calls `__plx_dma_stop` unconditionally before
`plxdev->bar` is nulled (`:606` vs `:609`), and the faulting read is
the function's first BAR access — no timing, client state, or hardware
response (findings4/plx-dma.md §2a). (3) `panic_on_oops=1` + the
`oops=panic` cmdline token turn the oops into a guest panic before the
`setsid` child returns, so no `done` marker survives on the baseline.

Manual local run (plx_dma legs, Linux host with QEMU):

```sh
export KPROOF_DRIVER=plx_dma
# baseline leg (no patch; MUST fault on unbind):
APPLY_PATCH=false PATCH_FILES="" bash ci/scripts/build-kernel.sh
REPRO_SCRIPT=$PWD/ci/scripts/repro-plx.sh \
EXTRA_REQUIRED_APPLETS="setsid cat ls readlink basename dmesg tail" \
  bash ci/scripts/make-initramfs.sh
KPROOF_BAR=0 KPROOF_OFF=0x238 KPROOF_DEVHINT=ne2k \
  bash ci/scripts/run-qemu.sh || true
bash ci/scripts/check-log.sh serial.log expect-crash \
  'plx_dma_remove|__plx_dma_stop|plx_dma_stop|plx_dma_probe'
# patched leg: APPLY_PATCH=true PATCH_FILES="plx-dma-bar-fix.patch",
# ... rebuild, then check with expect-clean (same rip_re).
```

## gpio-merrifield BAR1 probe harness

Proof for `patches/gpio-merrifield-bar-fix.patch` (reject a
non-`IORESOURCE_MEM` BAR1/BAR0 in `mrfld_gpio_probe()` with
`-ENODEV`, each immediately before its `pcim_iomap_region()`; design
record `findings4/gpio-merrifield.md`, patch record
`findings4/fix-gpio-patch.md`, harness record
`findings4/fix-gpio-harness.md`). The decisive path is BAR1:

```
echo <bdf> > /sys/bus/pci/devices/<bdf>/driver_override  (gpio-merrifield)
echo <bdf> > /sys/bus/pci/drivers/gpio-merrifield/bind    (guest root, setsid child)
  → mrfld_gpio_probe()          gpio-merrifield.c:69-127
    → pcim_enable_device()      :77-79 (no BAR-type check)
    → pcim_iomap_region(pdev, 1, ...)   :81  BAR1 iomapped FIRST
    → readl(base + 0 * sizeof(u32))     :85  first raw access → faults
```

For an I/O-port BAR1 `pci_iomap()` returns a PIO port cookie
(port + PIO_OFFSET 0x10000), not an `ioremap()`, and the `:85` `readl`
dereferences it. Nothing preempts the fault: the ACPI pinctrl-name
lookup (`:103`) and `pci_alloc_irq_vectors(..., PCI_IRQ_ALL_TYPES)`
(`:111`) are both after `:85`, and the probe never uses the device
`id`/`driver_data`, so the dummy `driver_override` id is harmless.
BAR0 is the secondary path: it is iomapped at `:96` into
`priv->reg_base` and dereferenced later by the tangier helpers
(`devm_tng_gpio_probe` at `:121`), so the patch checks BAR0 before
`:96` as well — but this harness triggers BAR1, the first fault.

**Guest protocol (`ci/scripts/repro-gpio-merrifield.sh`, watchdog
180 s, markers `KPROOF-REPRO:`; adapted from `repro-bar-bind.sh`'s
piix3-ide branch — same `0x`-strip resource parsing, same `setsid`
child-shell bind pattern; `repro-bar-bind.sh` itself is untouched):**
parameters from `/proc/cmdline` (`kproof_driver=gpio-merrifield`,
`kproof_bar=1` — enforced, BAR1 is the decisive path —
`kproof_off=0x00` — enforced, it is `0 * sizeof(u32)` at `:85` —
`kproof_devhint=piix3-ide`). The sysfs driver name is the literal
`.name = "gpio-merrifield"` (`gpio-merrifield.c:136`); preflight
`/sys/bus/pci/drivers/gpio-merrifield` + `setsid`; scan
`/sys/bus/pci/devices/*` for an I/O BAR1 (`IORESOURCE_IO`, start
!= 0), preferring piix3-ide (`8086:7010`; BAR1 = primary IDE command
port, 0x1f0 in the pc machine) then the first I/O-BAR1 candidate —
**no INTx requirement** (unlike the ne2k tiers: there is no IRQ gate
before `:85`, and no fallback restriction is needed) — logging every
candidate; log the target marker with `expected_cr2` = BAR1 port +
0x10000 (PIO_OFFSET) + 0x00; unbind the native driver;
`driver_override=gpio-merrifield`; bind from a `setsid` child and log
`bind attempt returned rc=`:

- **Baseline:** the `:85` `readl` page-faults and `panic_on_oops=1` +
  `oops=panic` panic the guest mid-bind, so `done` is never printed.
  If a future probe change made the bind return without faulting, the
  guest still prints `done` — and the crash-mode checker then fails
  loudly for lack of the signature. A no-fault baseline proving
  nothing must fail, not pass.
- **Patched:** the fixed probe rejects the I/O BAR1 (`-ENODEV`)
  before `pcim_iomap_region(pdev, 1, …)`, the bind write returns
  rc != 0, and the guest prints `done` and powers off.

**Checker rules (`check-log.sh` — the BAR modes `expect-crash` /
`expect-clean` are reused verbatim, no gpio-specific modes; the only
checker change is the documented `rip_re` in the header):** the
matrix passes `rip_re=mrfld_gpio_probe` (verified against
`drivers/gpio/gpio-merrifield.c`: the faulting `readl(base + 0)` at
`:85` is directly in `mrfld_gpio_probe` (`:69-127`); `readl` inlines
on x86 so there is no helper symbol to alternate with, and the probe
is reached only as a callback, never inlined into a caller).

- **`expect-crash` (baseline) PASS:** a `BUG: unable to handle page
  fault for address:` header with a co-located (30-line window)
  `RIP: 0010:mrfld_gpio_probe` line, **and** the oops `CR2` exactly
  equals the guest's `expected_cr2` marker (port + 0x10000 + 0x00).
  Done marker not required — the panic mid-bind is the correct
  termination.
- **`expect-clean` (patched) PASS:** no page-fault BUG, no
  `Oops: [#1]`, no `Kernel panic`, the guest target marker present,
  `bind attempt returned rc=` present and **nonzero** (the fix
  working), and the guest `done` marker. A silent skip cannot pass.

**Kernel config (asserted `=y`):** `GPIOLIB` (menuconfig bool, no
default y — gates the whole gpio menu, `drivers/gpio/Kconfig:12-21`),
`X86_EXTENDED_PLATFORM` (default y, `arch/x86/Kconfig:561-563`),
`X86_PLATFORM_DEVICES` (default y, depends on `X86`,
`drivers/platform/x86/Kconfig:6-9`), `X86_INTEL_MID`
(`arch/x86/Kconfig:629-638`: depends on the two defaults above, on
`PCI`, on `X86_64 || (EXPERT && PCI_GOANY)` — satisfied by `X86_64`
on the defconfig base, so **no `EXPERT` and no `COMPILE_TEST`** —
and on `X86_IO_APIC`, `def_bool y` via `X86_LOCAL_APIC`),
`GPIO_MERRIFIELD` (tristate, depends on `X86_INTEL_MID`, selects
`GPIO_TANGIER`, `drivers/gpio/Kconfig:1922-1925`), with
`GPIO_TANGIER` asserted too (proving the select survived
`olddefconfig`). QEMU runs with the default `QEMU_SMP=2`; the target
device is the pc machine's integrated piix3-ide function (no
`-device` needed; do not add one).

**Assumptions to validate on first CI run:** (1) the config chain
above survives `olddefconfig` on the x86_64 defconfig base — the
build asserts exact `=y` for each symbol; if an assert fails, the leg
is a harness bug (do not weaken to `=m`: the guest loads no modules
and force-binds the built-in driver). (2) piix3-ide BAR1 is an I/O
BAR (`Region 1: I/O ports at ...`, guest candidate/chosen lines show
`bar1=0x1f0`). (3) The registered sysfs name is the literal
`gpio-merrifield` (`.name`, `gpio-merrifield.c:136`); the guest's
underscore fallback (`gpio_merrifield`) fires only if the literal
name is missing. (4) `panic_on_oops=1` + the `oops=panic` cmdline
token turn the oops into a guest panic before the `setsid` child
returns, so no `done` marker survives on the baseline.

Manual local run (gpio-merrifield legs, Linux host with QEMU):

```sh
export KPROOF_DRIVER=gpio-merrifield
# baseline leg (no patch; MUST fault at the BAR1 readl during bind):
APPLY_PATCH=false PATCH_FILES="" bash ci/scripts/build-kernel.sh
REPRO_SCRIPT=$PWD/ci/scripts/repro-gpio-merrifield.sh \
EXTRA_REQUIRED_APPLETS="setsid cat ls readlink basename" \
  bash ci/scripts/make-initramfs.sh
KPROOF_BAR=1 KPROOF_OFF=0x00 KPROOF_DEVHINT=piix3-ide \
  bash ci/scripts/run-qemu.sh || true
bash ci/scripts/check-log.sh serial.log expect-crash \
  'mrfld_gpio_probe'
# patched leg: APPLY_PATCH=true PATCH_FILES="gpio-merrifield-bar-fix.patch",
# ... rebuild, then check with expect-clean (same rip_re).
```

## lib bitmap shift + rslib prim harness

Proof for `patches/lib-bitmap-shift-fix.patch` (guard
`shift >= nbits` → `bitmap_zero()` at the top of
`__bitmap_shift_right()`, `lib/bitmap.c`; design/record in
`findings5/fix-bitmap-patch.md`) and
`patches/lib-rslib-prim-fix.patch` (reject `gcd(prim, nn) != 1`
with `NULL` in `init_rs_internal()` before taking `rslistlock`,
`lib/reed_solomon/reed_solomon.c`; record in
`findings5/fix-rslib-patch.md`). Harness record:
`findings5/fix-lib-harness.md`.

**Bitmap test (`patches/lib-bitmap-shift-test.patch`, new KUnit
suite `bitmap_shift` in `lib/tests/bitmap_shift_kunit.c`):**
`lib/test_bitmap.c` (`CONFIG_TEST_BITMAP`) is a kselftest module
in this tree, not KUnit, so — mirroring the sbitmap wiring — the
patch adds `CONFIG_BITMAP_SHIFT_KUNIT_TEST` (`lib/Kconfig.debug`)
plus a `lib/tests/Makefile` entry. The oversized case (first in
the suite) calls `bitmap_shift_right()`/`__bitmap_shift_right()`
with **runtime** `nbits=64, shift=128` on a filled source and
expects an all-zero dst (documented `*dst = *src >> n`
semantics). Runtime matters: `bitmap_shift_right()` is
`__always_inline` with a `small_const_nbits()` fast path
(`include/linux/bitmap.h:583`), so the values reach the code
through a `__noinline` helper — a compile-time-constant `nbits`
would take the inline `>> shift` path and never exercise the
bug. On baseline the wild `memset(&dst[2^32-1], …)` faults and
panics mid-case (KTAP incomplete).

**Rslib test (`patches/lib-rslib-prim-test.patch`, new KUnit
suite `rslib_prim` in `lib/reed_solomon/rslib_prim_kunit.c`):**
the existing `lib/reed_solomon/test_rslib.c`
(`CONFIG_REED_SOLOMON_TEST`) is a boot selftest module running
heavy random trials from `module_init()` — a hang there cannot
be reported per-case — so the patch adds
`CONFIG_REED_SOLOMON_PRIM_KUNIT_TEST` (selects `REED_SOLOMON`)
wired in `lib/reed_solomon/Makefile`. The hang case runs
`init_rs_gfp(8, 0x11d, 0, 5, 2, GFP_KERNEL)` (exact params from
the fix report; `gcd(5, 255) = 5`) in a kthread with a 3 s
`wait_for_completion_timeout()`. Baseline: the kthread spins in
`codec_init()` holding `rslistlock` (`reed_solomon.c:241,266`
vs unlock `:272`); the case emits `hang detected`, `KUNIT_FAIL`s,
and deliberately leaks the worker + thread (freeing the worker
or `kthread_stop()` could never complete — the thread never
exits). The guest finishes on the other vCPU: the legs run the
default `QEMU_SMP=2`, which is essential — on a single CPU a
voluntary-preemption kernel schedule might never run the
timeout path. A coprime case (`prim=11`, `gcd(11,255)=1`) runs
**first** and must return a codec: it catches an always-`NULL`
regression, and it must run first because the leaked thread
would block it forever on baseline. Patched: `NULL` promptly,
case passes.

**Guest/checker:** both drivers use the default minimal
finisher (`repro-sbitmap-kunit.sh` via the `make-initramfs.sh`
default — no helper, image, or cmdline tokens; no
`make-initramfs.sh` change was needed). New `check-log.sh`
modes: `expect-bitmap-crash` (baseline: `# Subtest: bitmap_shift`
+ BUG header + co-located RIP `__bitmap_shift_right|memset…`
within 30 lines + `Kernel panic`, and no suite-ok line — a
clean kernel fails this mode), `expect-bitmap-pass` /
`expect-rslib-pass` (full all-ok KTAP for the suite + done, no
BUG/panic/hang line), and `expect-rslib-hang` (baseline:
`hang detected` + ≥1 `rslib_prim` `not ok` + ≥1 `ok` + done).

**Kernel config (asserted `=y`):** bitmap — `KUNIT`,
`BITMAP_SHIFT_KUNIT_TEST` (bitmap core is `obj-y` always);
rslib — `KUNIT`, `REED_SOLOMON`, `REED_SOLOMON_PRIM_KUNIT_TEST`.
`CONFIG_TEST_BITMAP` and `CONFIG_REED_SOLOMON_TEST` are
deliberately not enabled.

Manual local run (Linux host with QEMU):

```sh
export KPROOF_DRIVER=bitmap
# baseline leg (test only; MUST panic mid-KUnit):
APPLY_PATCH=true PATCH_FILES="lib-bitmap-shift-test.patch" \
  bash ci/scripts/build-kernel.sh
bash ci/scripts/make-initramfs.sh
bash ci/scripts/run-qemu.sh || true
bash ci/scripts/check-log.sh serial.log expect-bitmap-crash
# patched leg: PATCH_FILES="lib-bitmap-shift-fix.patch lib-bitmap-shift-test.patch",
# ... then check with expect-bitmap-pass. rslib likewise with
# KPROOF_DRIVER=rslib and expect-rslib-hang / expect-rslib-pass.
```

## EHCI companion INT_MIN harness

Proof for `patches/usb-ehci-companion-fix.patch` (reject `INT_MIN`
with `-EINVAL` in `companion_store()` before the negation;
`drivers/usb/host/ehci-sysfs.c:42-45`; patch record
`findings5/fix-ehci-patch.md`, harness record
`findings5/fix-ehci-harness.md`). Note the file: the store lives in
`ehci-sysfs.c` (both files are `#include`d into `ehci-hcd.c`).

**`!TDI` companion attribute — GO.** `create_sysfs_files()`
(`ehci-sysfs.c:143-157`, called from `ehci_run`, `ehci-hcd.c:677`)
creates `companion` on `ehci_to_hcd(ehci)->self.controller` only
when `!ehci_is_TDI(ehci)`. Two independent facts make that true for
every stock QEMU EHCI on this harness kernel: (1) the harness
**disables** `CONFIG_USB_EHCI_ROOT_HUB_TT`, making `ehci_is_TDI(e)`
the constant `0` (`ehci.h:687`); (2) even with it enabled,
`ehci_is_TDI(e)` is `hcd->has_tt` (`ehci.h:683`), and the PCI glue
sets `has_tt = 1` only for Intel CE4100 (`0x2e70`) and a TDI-vendor
EHCI (`ehci-pci.c:145,149`) — QEMU's `usb-ehci` (Intel 82801D) and
`ich9-usb-ehci1/2` (Intel 82801I) are neither. The pc machine's
integrated PIIX3 function is UHCI-only, so `run-qemu.sh` adds
`-device usb-ehci` on ehci legs only (all other legs' argv is
unchanged).

**Sysfs path (traced):** `hcd->self.controller` is the PCI device
(`drivers/usb/core/hcd.c:2600`, set at `usb_create_hcd` from the
PCI probe), so the attribute is
`/sys/bus/pci/devices/<bdf>/companion` (symlink to
`/sys/devices/pciXXXX:XX/<bdf>/companion`) — **not** under the
root-hub `usbN` device. The guest searches the PCI devices first
and logs the chosen path; it also falls back to scanning other
`/sys` locations diagnostically.

**Guest protocol (`ci/scripts/repro-ehci.sh`, watchdog 180 s,
markers `KPROOF-REPRO:`; identical on both legs):** parameters from
`/proc/cmdline` (`kproof_driver=ehci` only — no bar/off/devhint);
preflight `/sys/bus/pci/drivers/ehci-pci` (built-in) + `setsid`;
locate the attribute, log `companion-attr-found path=…`, read and
log the current value; write `-2147483648` from a `setsid` child and
log `companion write attempt returned rc=…`; re-read, log
`still alive …`, print `done`. If the attribute is **absent** the
guest logs `companion-attr-absent` (+ a PCI inventory), powers off
**without `done`** — a harness NO-GO that fails both checker modes
loudly, never a silent pass.

**Return codes do not discriminate:** baseline negates `INT_MIN`
(wrap → `INT_MIN`) and returns `-ENOENT`; patched returns
`-EINVAL` before the negation. Both writes fail, so busybox sees a
generic non-zero rc on both legs. The discriminator is the UBSAN
report: **baseline must show it, patched must not.**

**Kernel config (asserted `=y`):** `USB`, `USB_PCI`,
`USB_EHCI_HCD`, `USB_EHCI_PCI`; `USB_EHCI_ROOT_HUB_TT` disabled;
`UBSAN` + `UBSAN_SHIFT` with `UBSAN_TRAP` disabled (recover mode,
mirroring gfs2) **plus `UBSAN_INTEGER_WRAP`** (with its `BROKEN`
gate forced/asserted). ⚠ This addition is load-bearing and is a
documented deviation from a literal "mirror gfs2 exactly": in this
tree `CONFIG_UBSAN_SIGNED_OVERFLOW` (named in the hunt/patch
reports) **does not exist**, and `-fsanitize=shift` does not
instrument a negation — `scripts/Makefile.ubsan:20-27` adds
`-fsanitize=signed-integer-overflow` only under
`CONFIG_UBSAN_INTEGER_WRAP`. Without it the baseline leg can never
produce the signature and this harness is NO-GO at the detector,
not the device. Whole-kernel integer-wrap instrumentation may log
unrelated reports; the checker is scoped to `ehci-sysfs` so they
cannot veto the patched leg (see the harness record for risks).

**Checker rules (`check-log.sh`):** shared gates on both legs —
no `companion-attr-absent` (explicit NO-GO failure), a
`companion-attr-found path=` marker, a `companion write attempt
returned rc=` line, and `KPROOF-REPRO: done`.

- **`expect-ehci-crash` (baseline) PASS:** the kernel UBSAN form
  `UBSAN: negation-overflow in …/ehci-sysfs.c:<line>:<col>`
  (`lib/ubsan.c` prologue + negate handler; the
  `signed-integer-overflow` reason and the sanitizer
  `runtime error:` form for the same file:line are also accepted —
  the pattern is anchored so the guest's own prose cannot match).
  No such report **fails** (a no-UBSAN baseline proves nothing).
- **`expect-ehci-clean` (patched) PASS:** write rc present and
  **nonzero**, `done`, and **no** `ehci-sysfs` UBSAN report.

Manual local run (ehci legs, Linux host with QEMU):

```sh
export KPROOF_DRIVER=ehci
# baseline leg (no patch; MUST report the UBSAN negation):
APPLY_PATCH=false PATCH_FILES="" bash ci/scripts/build-kernel.sh
REPRO_SCRIPT=$PWD/ci/scripts/repro-ehci.sh \
EXTRA_REQUIRED_APPLETS="setsid cat ls basename" \
  bash ci/scripts/make-initramfs.sh
bash ci/scripts/run-qemu.sh || true
bash ci/scripts/check-log.sh serial.log expect-ehci-crash
# patched leg: APPLY_PATCH=true PATCH_FILES="usb-ehci-companion-fix.patch",
# ... rebuild, then check with expect-ehci-clean.
```

**Assumptions to validate on first CI run:** (1) `-device usb-ehci`
probes as `ehci-pci` on the pc machine and the guest logs
`companion-attr-found` with a `0000:00:…` PCI path (NO-GO if
`companion-attr-absent` appears). (2) `CONFIG_UBSAN_INTEGER_WRAP=y`
survives `olddefconfig` (its `cc-option` gates plus the forced
`BROKEN` dependency) and the resulting boot noise/time still fits
the 900 s QEMU timeout under TCG. (3) The kernel prints the
`lib/ubsan.c` negation form exactly as grepped (first-run logs
confirm; the accepted alternates cover toolchain spellings).

## clk rate-range rollback harness

Proof for `patches/clk-rate-range-fix.patch` (restore
`old_min`/`old_max` in `clk_set_rate_range_nolock()` when
`clk_core_check_boundaries()` rejects the new range,
`drivers/clk/clk.c:2748-2751`; record in
`findings6/fix-clk.md`). The function stored the new range in the
consumer's `struct clk` *before* the boundary check and returned
`-EINVAL` without rolling back, so a rejected disjoint range
stayed linked in `core->clks` and inverted the aggregate
boundaries for every later rate operation on the core.

**Test (`patches/clk-rate-range-test.patch`, existing
`clk-range-test` suite in `drivers/clk/clk_test.c`):** a new case,
`clk_range_test_disjoint_rollback`, beside the existing
`clk_range_test_multiple_disjoints_range` (which asserts the same
`-EINVAL` but then `clk_put()`s both clocks, unlinking the
rejected consumer and masking the bug). The new case sets user1
to `[1000, 2000]`, expects user2's disjoint `[3000, 4000]` to fail
with `-EINVAL`, and — with both consumers still alive — expects
`clk_set_rate(user1, 1500)` to succeed and
`clk_round_rate(user1, 1500)` to stay within `[1000, 2000]`. On
unfixed code the aggregate boundaries are `[3000, 2000]`:
`clk_set_rate` always fails and `clk_round_rate` returns `3000`,
so the case EXPECT-fails (no panic). No new config symbol: the
existing `CONFIG_CLK_KUNIT_TEST` builds the file.

**Guest/checker:** both clk legs use the default minimal finisher
(`repro-sbitmap-kunit.sh` via the `make-initramfs.sh` default —
no helper, image, or cmdline tokens; no
`make-initramfs.sh` change was needed). New `check-log.sh` modes:
`expect-clk-fail` (baseline: a `not ok` line for
`clk_range_test_disjoint_rollback` specifically, KTAP header for
`clk-range-test`, guest done marker; an all-ok suite line fails
this mode) and `expect-clk-pass` (patched: `ok … -
clk-range-test` suite line + rollback-case `ok`, zero
clk-range-test `not ok`, no panic, done). The patterns are
narrow (suite line + rollback case) because the sibling suites
`clk-range-maximize-test`/`clk-range-minimize-test` share the
`clk_range_test_` case prefix; the suite line aggregates all
cases in the suite, so suite-ok proves the whole suite passed.

**Kernel config (asserted `=y`):** `COMMON_CLK` (menuconfig bool,
`drivers/clk/Kconfig:21-34`; not in x86_64 defconfig, so forced
explicitly), `KUNIT`, `CLK_KUNIT_TEST` (tristate,
`drivers/clk/Kconfig:560-566`, inside `if COMMON_CLK`, depends on
`KUNIT`, selects `DTC`). The OF-dependent cases in the same
`clk_test` binary skip without `CONFIG_OF`; `clk-range-test`
does not need OF.

Manual local run (Linux host with QEMU):

```sh
export KPROOF_DRIVER=clk
# baseline leg (test only; rollback case MUST fail):
APPLY_PATCH=true PATCH_FILES="clk-rate-range-test.patch" \
  bash ci/scripts/build-kernel.sh
bash ci/scripts/make-initramfs.sh
bash ci/scripts/run-qemu.sh || true
bash ci/scripts/check-log.sh serial.log expect-clk-fail
# patched leg: PATCH_FILES="clk-rate-range-fix.patch clk-rate-range-test.patch",
# ... then check with expect-clk-pass.
```

**Assumptions to validate on first CI run:** (1) the
`COMMON_CLK`/`KUNIT`/`CLK_KUNIT_TEST` chain survives
`olddefconfig` on the x86_64 defconfig base — the build asserts
exact `=y` for each. (2) The whole `clk_test` binary runs at
boot (it also contains the maximize/minimize and OF suites);
the OF cases skip without `CONFIG_OF` and take no part in the
clk-range-test verdict, but any boot-time failure there would
show in the serial log. (3) KTAP spelling as grepped (case lines
`clk_range_test_*` with no dash, suite line `clk-range-test`
with hyphens, per `lib/kunit/test.c`).

## LED NULL-parent harness

Proof for `patches/led-null-parent-fix.patch` (derive the owner
module safely in `led_module_get()`/`led_put()` instead of
dereferencing `dev->parent->driver->owner` unconditionally,
`drivers/leds/led-class.c:232,285`; record in
`findings7/fix-led.md`). LEDs registered with a NULL parent are a
supported in-tree mode (`via-pmu-led`, `hp_accel`, `dell-wmi-led`
all call `led_classdev_register(NULL, ...)`), so any
`led_get()` consumer of such an LED oopsed instead of obtaining
it. A NULL owner is safe to pass to `try_module_get()` (returns
true) and `module_put()` (no-op) — the same as a built-in
provider whose `driver->owner` is `THIS_MODULE` (NULL) — while a
dying owner module still fails the get with `-ENODEV`.

**Test (`patches/led-null-parent-test.patch`, existing `led`
suite in `drivers/leds/led-test.c`):** a new case,
`led_test_class_null_parent_get`, added last (after the two
pre-existing cases). It registers an LED with
`led_classdev_register(NULL, ...)` — there is no devm form for a
NULL parent, so the case registers/unregisters directly —
publishes it with `led_add_lookup()`, and looks it up by name
with `led_get()` as an orthogonal driver would, then releases it
with `led_put()` (exercising both fixed dereference sites; the
devm getters funnel through the same pair). On unfixed code the
case oopses in `led_module_get()` and, with `oops=panic` on the
QEMU cmdline, panics the guest mid-KUnit. No new config symbol:
the existing `CONFIG_LEDS_KUNIT_TEST`
(`drivers/leds/Kconfig:58-61`, `depends on KUNIT && LEDS_CLASS`)
builds the file.

**Guest/checker:** both led legs use the default minimal
finisher (`repro-sbitmap-kunit.sh` via the `make-initramfs.sh`
default — no helper, image, or cmdline tokens; no
`make-initramfs.sh` change was needed). New `check-log.sh`
modes, mirroring the bitmap crash construction (baseline
panics, so there is no clk-style EXPECT-fail mode):
`expect-led-crash` (baseline: `# Subtest: led` header + an ok
line for the pre-existing `led_test_class_add_lookup_and_get`
case + page-fault BUG with a co-located RIP naming
`led_module_get|led_get|led_put` within 30 lines + `Kernel
panic`, and no suite-ok line — a clean kernel fails this mode)
and `expect-led-pass` (patched: `ok … led` suite line +
`led_test_class_null_parent_get` ok, zero led `not ok`, no
BUG/panic, done). The patterns are narrow (suite line anchored
at end-of-line plus the two lookup cases by full name) because
the suite name `led` prefixes its own case names.

**Kernel config (asserted `=y`):** `NEW_LEDS` (menuconfig bool,
`drivers/leds/Kconfig:15-21`; gates the whole leds menu),
`LEDS_CLASS` (tristate, `:23-27`, inside `if NEW_LEDS`; not in
x86_64 defconfig, so both are forced explicitly), `KUNIT`,
`LEDS_KUNIT_TEST` (tristate, `:58-61`). `drivers/leds/.kunitconfig`
sets exactly this set.

Manual local run (Linux host with QEMU):

```sh
export KPROOF_DRIVER=led
# baseline leg (test only; null-parent case MUST panic mid-KUnit):
APPLY_PATCH=true PATCH_FILES="led-null-parent-test.patch" \
  bash ci/scripts/build-kernel.sh
bash ci/scripts/make-initramfs.sh
bash ci/scripts/run-qemu.sh || true
bash ci/scripts/check-log.sh serial.log expect-led-crash
# patched leg: PATCH_FILES="led-null-parent-fix.patch led-null-parent-test.patch",
# ... then check with expect-led-pass.
```

**Assumptions to validate on first CI run:** (1) the
`NEW_LEDS`/`LEDS_CLASS`/`KUNIT`/`LEDS_KUNIT_TEST` chain survives
`olddefconfig` on the x86_64 defconfig base — the build asserts
exact `=y` for each. (2) The baseline oops is a panic, not a
survivable KUnit-thread kill: `run-qemu.sh` puts `oops=panic`
(and `panic=-1`) on the cmdline for every leg, the same
assumption the bitmap baseline legs already rely on. (3) KTAP
spelling as grepped (suite line `ok|not ok <n> - led`, case
lines `led_test_class_*`), per `lib/kunit/test.c`.

## IPC sem_undo namespace harness

Proof for `patches/ipc-sem-undo-ns-fix.patch` (key `sem_undo` by
`(ipc_namespace, semid)` in `ipc/sem.c`; design/patch record
`findings7/fix-ipc-patch.md`, hunt `findings7/ipc-hunt.md` F1,
harness record `findings7/fix-ipc-harness.md`). `semid`s are only
unique within an IPC namespace, and the first set created in any
fresh namespace gets semid 0 (`ipc/util.c`: `ipc_init_ids`
seq=0/last_idx=-1, `idr_alloc_cyclic` idx 0) — so an actor that
unshares `CLONE_NEWIPC` and creates a set there collides with its
own old-namespace undo on baseline.

**Trigger (`ci/guest/ipc_semundo_trigger.c`, static, two phases in
one run; the main process never creates a semaphore):** the actor
child unshares `CLONE_NEWUSER`, signals main, main writes
`setgroups=deny`/`uid_map`/`gid_map`, the actor unshares
`CLONE_NEWIPC` (namespace A), forks a holder that stays in A,
creates A (`semget(IPC_PRIVATE,250,IPC_CREAT|0600)` → 0), `SETVAL`
sem0=0, `semop(+1,SEM_UNDO)` (A sem0=1, adj[0]=-1), unshares to
empty namespace B, forks an observer in B, creates B (250 → 0),
`SETVAL` sem0=5, `_exit(0)` (so `exit_sem` runs in B). Main reaps
the actor, then holder/observer report `GETVAL`:
`IPC-VARIANT-A: A=<v> B=<v> SEMID_A=.. SEMID_B=..`. Correct:
`{A=0,B=5}`; baseline buggy: `{A=1,B=4}`. **Variant B** then runs
as a fresh second actor phase (A2 nsems=1, B2 nsems=250, `SETVAL`
sem249=1, `semop(249,-1,SEM_UNDO|IPC_NOWAIT)`): baseline indexes
the size-1 undo at 249 (KASAN report in `perform_atomic_semop` /
`exit_sem`); patched allocates a fresh 250-slot undo and reads
`{A=0,B249=1,rc=0}`. Variant B runs only after every variant A
marker is emitted, with its own actor/`sem_undo_list`, so baseline
variant B fallout cannot mask the variant A verdict. If `a != b`
or `a < 0` the helper prints `IPC-TRIGGER: INCONCLUSIVE ...` and
exits 2 — both checker modes FAIL on that marker (reboot fresh and
re-run; never auto-pass).

**Guest protocol (`ci/scripts/repro-ipc.sh`, watchdog 180 s,
markers `KPROOF-REPRO:`; identical on both legs):** mount
proc/sysfs/devtmpfs, `panic_on_oops=1` (subshell-guarded), require
`kproof_driver=ipc`, preflight `/ipc_semundo_trigger` + `setsid`,
`setsid /ipc_semundo_trigger` (helper stdout straight to serial),
log `TRIGGER_RC=`, print `done` only on helper rc 0, power off.

**Checker rules (`check-log.sh`):** shared gates — INCONCLUSIVE
marker fails both modes; a parseable `IPC-VARIANT-A:` line (last
wins) is required.

- **`expect-ipc-crash` (baseline) PASS:** variant A exactly
  `{A=1,B=4}` **or** the anchored KASAN header `BUG:
  slab-out-of-bounds in perform_atomic_semop…|exit_sem`. Done not
  required (baseline variant B corruption may wedge the guest
  after variant A reported).
- **`expect-ipc-clean` (patched) PASS:** `{A=0,B=5}` + guest
  `done` + variant B `{A=0,B249=1,B_SEMOP_RC=0}` + no IPC KASAN
  report + no panic.

**Kernel config (asserted `=y`):** `SYSVIPC` (`init/Kconfig:275`;
already in x86_64 defconfig), `IPC_NS` (`init/Kconfig:1235`,
default y — without it the keying is a no-op), `USER_NS`
(`init/Kconfig:1243`, default n — the actor's userns pattern),
`SYSFS`, `KASAN` + `KASAN_GENERIC` (`lib/Kconfig.kasan:46,89`;
`SLUB_TINY` disabled). There is no `CONFIG_COMMON_IPC` in this
tree. No cmdline tokens beyond the automatic `kproof_driver=ipc`;
the generic `REPRO_BINARY` packing path is reused (no
`make-initramfs.sh` change).

Manual local run (ipc legs, Linux host with QEMU):

```sh
export KPROOF_DRIVER=ipc
# baseline leg (no patch; MUST show {A=1,B=4} and/or the KASAN report):
APPLY_PATCH=false PATCH_FILES="" bash ci/scripts/build-kernel.sh
gcc -static -O2 -o /tmp/ipc_semundo_trigger ci/guest/ipc_semundo_trigger.c
REPRO_SCRIPT=$PWD/ci/scripts/repro-ipc.sh \
REPRO_BINARY=/tmp/ipc_semundo_trigger REPRO_BINARY_DEST=ipc_semundo_trigger \
EXTRA_REQUIRED_APPLETS="setsid cat" \
  bash ci/scripts/make-initramfs.sh
bash ci/scripts/run-qemu.sh || true
bash ci/scripts/check-log.sh serial.log expect-ipc-crash
# patched leg: APPLY_PATCH=true PATCH_FILES="ipc-sem-undo-ns-fix.patch",
# ... rebuild, then check with expect-ipc-clean.
```

**Assumptions to validate on first CI run:** (1) the config symbol
set survives `olddefconfig` (asserts prove `SYSVIPC`/`IPC_NS`/
`USER_NS`/`KASAN`/`KASAN_GENERIC` `=y`). (2) First-set semid 0 in
both namespaces (the INCONCLUSIVE marker makes any violation loud;
holder/observer/main create no semaphore before the actor's). (3)
Generic KASAN poisons past the `kvzalloc_flex` requested size, so
`semadj[249]` on the size-1 undo reports even with slab-bucket
rounding. (4) The helper's value markers precede any variant B
fallout on the serial console (pipe-synchronised, flushed).

## ACPI _EJD type confusion harness

Proof for `patches/acpi-ejd-typecheck-fix.patch` (check
`obj->type == ACPI_TYPE_STRING` on the `_EJD` result in
`acpi_bus_get_ejd()` before passing `obj->string.pointer` to
`acpi_get_handle()`, `drivers/acpi/scan.c:986`; record in
`findings8/fix-acpi.md`, hunt `findings8/acpi-hunt.md` §1).
`acpi_evaluate_object()` is untyped and in `union acpi_object`
`string.pointer` aliases `integer.value`, so an `_EJD` returning
an Integer turned the integer value itself into a pathname
pointer, dereferenced at `pathname[0]` in `acpi_get_handle()`
(`drivers/acpi/acpica/nsxfname.c:77`) during boot-time scan —
`acpi_bus_attach()` (`scan.c:2421`) evaluates `_EJD` for **every**
device, before the readiness gate, so no guest action is needed
and the crash is pre-`/init`.

**Trigger (host, acpi legs only):** `ci/guest/make_acpi_ssdt.py`
hand-encodes the exact hunt-recipe SSDT (no iasl needed): a
complete 81-byte SSDT (36-byte header, revision 2, fixed OEM
ids `KPROOF`/`EJDSSDT`, valid byte-9 checksum, fully
deterministic) carrying `Scope (\_SB) { Device (DEV0) { Name
(_HID, "INT0001") Method (_EJD, 0) { Return
(0x4141414141414141) } } }`. The generator self-checks the header
Length/checksum and decodes all three AML PkgLengths (Scope/
Device/Method) against the constructed boundaries. No `_STA` is
emitted: a missing `_STA` defaults to
present|enabled|UI|functioning (`acpi_bus_get_status_handle()`,
`drivers/acpi/bus.c:86-89`), and `_EJD` is evaluated before that
gate anyway. `run-qemu.sh` attaches it as `-acpitable
file=$ACPI_SSDT` only when `KPROOF_DRIVER=acpi` (required +
existence-checked there; ignored on all other legs).

**Guest protocol (`ci/scripts/repro-acpi.sh`, watchdog 180 s,
markers `KPROOF-REPRO:`; identical on both legs):** mount
proc/sysfs/devtmpfs, scan `/sys/bus/acpi/devices/*/hid` for
`INT0001`, log `acpi-device-present path=… hid=INT0001` and
`done` only when found; absent → `acpi-device-absent` marker, no
`done` (a harness setup failure both modes reject). On the
baseline kernel this script never runs — the panic is during
boot scan, before `/init`.

**Checker rules (`check-log.sh`):**

- **`expect-acpi-crash` (baseline) PASS:** a `BUG: unable to
  handle page fault for address:` header with a co-located
  (30-line window, BAR construction) `RIP:
  0010:acpi_get_handle|acpi_ns_get_node|acpi_bus_get_ejd|
  acpi_bus_attach|acpi_bus_scan|acpi_walk_namespace` line **and**
  a `Kernel panic`. CR2 arithmetic is deliberately not used: the
  fault is pre-`/init` (no guest `expected_cr2` marker exists)
  and the bogus pointer is the firmware constant itself, carried
  in the BUG header. A clean boot fails this mode — the SSDT did
  not bite (not attached) or the fix leaked in.
- **`expect-acpi-clean` (patched) PASS:** no page-fault BUG, no
  `Oops: [#1]`, no `Kernel panic`, no `acpi-device-absent`, the
  `acpi-device-present … hid=INT0001` marker (DEV0 enumerated,
  bogus `_EJD` ignored via `AE_TYPE` — `acpi_bus_attach()` only
  registers a dock dependent device on success), and the guest
  `done` marker. A clean boot without the device fails: it
  proves nothing about `_EJD` handling.

**Kernel config (asserted `=y`):** `ACPI` (menuconfig bool,
`drivers/acpi/Kconfig:9-17`, default y on x86 — forced anyway so
a defconfig drift fails loud). `scan.o` is unconditional in the
ACPI core (`drivers/acpi/Makefile:43`), so no sub-option is
needed. No test patch exists: the QEMU-attached crafted SSDT is
the test vehicle, since the bug fires during boot scan before
any in-kernel test could run.

Manual local run (acpi legs, Linux host with QEMU):

```sh
export KPROOF_DRIVER=acpi
python3 ci/guest/make_acpi_ssdt.py /tmp/ejd-ssdt.aml
# baseline leg (no patch; MUST fault during boot scan):
APPLY_PATCH=false PATCH_FILES="" bash ci/scripts/build-kernel.sh
REPRO_SCRIPT=$PWD/ci/scripts/repro-acpi.sh \
EXTRA_REQUIRED_APPLETS="cat ls" \
  bash ci/scripts/make-initramfs.sh
ACPI_SSDT=/tmp/ejd-ssdt.aml bash ci/scripts/run-qemu.sh || true
bash ci/scripts/check-log.sh serial.log expect-acpi-crash
# patched leg: APPLY_PATCH=true PATCH_FILES="acpi-ejd-typecheck-fix.patch",
# ... rebuild, then check with expect-acpi-clean.
```

**Assumptions to validate on first CI run:** (1) QEMU installs
the `-acpitable file=…` SSDT alongside the machine DSDT and the
kernel loads/scans it (the guest `acpi-device-present` marker on
the patched leg, and the scan-path RIP on the baseline leg, are
the confirmations — both fail loud if the table is rejected).
(2) ACPICA accepts the hand-encoded AML (`Scope (\_SB)` +
`Device`/`Name`/`Method` with single-byte PkgLengths; encoded
and self-checked against the in-tree parser's PkgLength
semantics in `acpica/psargs.c`). (3) The baseline fault RIP names
one of the scan-path symbols alternated in the checker (the
first dereference is `pathname[0]` inside `acpi_get_handle()`);
if a future toolchain inlines differently and the RIP names an
unlisted frame, the crash mode fails loud for re-anchoring —
never a silent pass. (4) `oops=panic` on the QEMU cmdline turns
the pre-`/init` scan fault into the `Kernel panic` the crash
mode also requires.

## History: generic PCI BAR-bind harness

The previous matrix (PCI drivers `m_can_pci` / `intel-ish` /
`dw_mmc_pci` × {baseline, patched}, proven via `driver_override`
force-bind to a QEMU device with an I/O-port BAR) is retired from
`.github/workflows/kproof-verify.yml` and superseded by the sbitmap
KUnit matrix above. Retained in the tree, unreferenced by the current
workflow: the guest driver `ci/scripts/repro-bar-bind.sh` (the plx_dma
guest `ci/scripts/repro-plx.sh` is its fault-on-unbind descendant; the
gpio-merrifield guest `ci/scripts/repro-gpio-merrifield.sh` is its
piix3-ide probe-fault descendant). The
`expect-crash` / `expect-clean` modes
in `ci/scripts/check-log.sh` (30-line BUG/RIP co-location window + CR2
arithmetic; no-BUG/oops/panic + target marker + non-zero bind rc +
`done`) are retained intact and now reused by the plx_dma and
gpio-merrifield legs (see **PLX DMA fault-on-unbind harness** and
**gpio-merrifield BAR1 probe harness** above). Also retained: the
`m_can_pci` /
`dw_mmc_pci` cases in `ci/scripts/build-kernel.sh`, and the historical
patches (`patches/intel-qep-bar-fix.patch`,
`patches/intel-ish-bar-fix.patch`, `patches/archive/`). Its design
record is `findings3/fix-bar-harness.md`.
