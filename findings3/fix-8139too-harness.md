# 8139too Config1 harness — NO-GO on stock QEMU (kproof, 2026-12-11)

Implementer: HARNESS IMPLEMENTER 1. Kernel tree read-only at
`D:\bugs-in-linux\linux` @ `36727e33d`. Patch file
`patches/8139too-config1-fix.patch` is owned by the parallel patch
implementer and was only referenced, never touched. Nothing built,
no QEMU run, nothing committed (per task constraints).

## Verdict: NO-GO for stock QEMU `-device rtl8139`

The harness is implemented completely (below) and fails **loud** —
there is no false pass — but on unmodified QEMU the `>= CH_8139B`
PM-enable branch in `rtl8139_init_board` is **never entered**, for
two independent reasons. Baseline and patched kernels therefore
behave identically (Config1 stays at the QEMU reset default
`0x0c`, `pm_bit=0`), so the patched leg cannot pass
`expect-pm-set`, and the baseline leg cannot produce the
probe-success line the checker requires. **Do not expect this
workflow green, and do not weaken the checker to make it pass.**
The harness becomes green unchanged only on a device whose
`TxConfig` HW_REVID matches a `rtl_chip_info[]` entry at index
`>= CH_8139B` **and** whose PCI revision is `< 0x20` (real
RTL-8139B/C-class hardware, or a future QEMU model change).

### Barrier 1 — PCI revision gate rejects 8139too before init_board

- Kernel `drivers/net/ethernet/realtek/8139too.c:953-959`
  (`rtl8139_init_one`): if vendor/device are Realtek 8139 **and
  `pdev->revision >= 0x20`**, print "…is an enhanced 8139C+ chip,
  use 8139cp" and `return -ENODEV` — before `rtl8139_init_board`
  (`:969`) is ever called. Driver-vs-device binding method does
  not matter: `driver_override` force-bind still runs this probe.
- QEMU `hw/net/rtl8139.c` (master, fetched 2026-12-11):
  `#define RTL8139_PCI_REVID_8139CPLUS 0x20` and
  `#define RTL8139_PCI_REVID RTL8139_PCI_REVID_8139CPLUS`
  (`:365-368`); class init `k->revision = RTL8139_PCI_REVID;
  /* >=0x20 is for 8139C+ */` (`:3461`). The only `rtl8139`
  properties are the NIC conf (`:3447-3449`) — there is no user
  property to select an older revision/model.
- Mirror side: `8139cp.c` `cp_init_one` (`:1899`) rejects
  `revision < 0x20`. So on QEMU the device belongs to 8139cp, not
  to the driver under test; enabling 8139CP in the kernel would
  only mask this (helper would still read `pm_bit=0`, and the
  `RealTek RTL8139 at …` 8139too probe line would never appear).

### Barrier 2 — QEMU TxConfig HW_REVID matches no rtl_chip_info entry

Even if barrier 1 were bypassed, chipset selection
(`8139too.c:840-851`) masks `TxConfig` with `HW_REVID_MASK`
(bits 30–26, 23, 22; `:500-502`) and looks for an exact match in
`rtl_chip_info[]` (`:510-560`); no match ⇒ `tp->chipset = 0`
(`CH_8139`), and the `else` "Old chip wakeup" branch (`:877-882`,
clears `SLEEP|PWRDN`) runs instead of the PM branch (`:857-868`).

QEMU reset (`hw/net/rtl8139.c:1259,1267`):

```c
s->TxConfig |= HW_REVID(1, 1, 1, 0, 1, 1, 0); // RTL-8139C+ HasLWake
s->Config1 = 0xC; /* IO mapped and MEM mapped registers available */
```

i.e. masked TxConfig = `0x74800000`. Kernel entries at index
`>= CH_8139B` (4): RTL-8139B `0x78000000`, RTL-8130 `0x7c000000`,
RTL-8139C `0x74000000`, RTL-8100 `0x78800000`,
RTL-8100B/8139D `0x74400000`, RTL-8101 `0x74c00000`. **None is
`0x74800000`** (QEMU's value differs from RTL-8139C in bit 23 and
from RTL-8101 in bit 22). The older-chip branch then clears bits
1:0 of `0x0c`, leaving `pm_bit=0` — identical on baseline and
patched kernels. (This confirms the caveat already in
`findings3/nic-hunt.md` F1: "QEMU's rtl8139 TxConfig revision may
land in the else branch"; it also resolves it definitively, and
adds barrier 1, which alone is sufficient.)

Register facts verified in `8139too.c` regardless:
`Config1 = 0x52` (`:308`); `Cfg1_PM_Enable = 0x01` bit 0 (`:408`);
`LWAKE = 0x10` (`:412`); `new_tmp8` = old Config1 with LWAKE
cleared (if `HasLWake`) and `Cfg1_PM_Enable` set (`:858-863`);
buggy write `RTL_W8(Config1, tmp8)` at `:866` (adjacent Config4
fixup at `:873` correctly writes the modified value); probe
success line `netdev_info(dev, "%s at 0x%p, %pM, IRQ %d", …)` with
`board_info[].name = "RealTek RTL8139"` (`:1030-1032`, `:231-234`)
— that string is the checker's probe-evidence pattern.
Config symbol: `8139TOO` (tristate, depends on PCI, selects
CRC32/MII; `drivers/net/ethernet/realtek/Kconfig:32-36`, inside
`if NET_VENDOR_REALTEK`, `:6-18`).

Alternatives considered and rejected (guest-side workarounds):
force-bind (probe revision gate runs first); guest writes to
`TxConfig` version bits (QEMU `rtl8139_TxConfig_write` preserves
`TxVersionMask` bits from current state); guest writes to the PCI
revision config byte (class-fixed, read-only header byte in
QEMU); enabling 8139CP (binds a different driver, bug not
exercised); pre-setting Config1 from the helper (destroys the
A/B — the helper must only read). None is legitimate within this
harness's scope.

## What was implemented (ready to enable when the model changes)

All changes are additive/fail-loud; the old BAR modes and scripts
are untouched in behaviour.

- **`ci/scripts/build-kernel.sh`** — new `KPROOF_DRIVER=8139too`
  case: `-e NET_VENDOR_REALTEK -e 8139TOO`, asserted
  `CONFIG_NET_VENDOR_REALTEK=y` + `CONFIG_8139TOO=y` after
  `olddefconfig` (exact config symbol/deps verified above).
  8139CP deliberately not enabled. Other cases unchanged.
- **`ci/scripts/run-qemu.sh`** — explicit NIC device now
  `QEMU_NETDEV_DEVICE` (default `rtl8139`), still
  `-device <dev>,romfile=` + `-nic none`; `QEMU_PCI_DEVICE` kept
  as a precedence alias so legacy BAR local runs
  (`QEMU_PCI_DEVICE=ne2k_pci`) keep working.
- **`ci/guest/8139too_config1.c`** (new) — static helper:
  `iopl(3)` with checked return (`CONFIG1-ERROR:` + nonzero exit
  on failure), `inb(base + 0x52)`, prints
  `CONFIG1-READ: port=0x… value=0x… pm_bit=<0|1>` (bit 0 =
  `Cfg1_PM_Enable`). Port from argv (decimal/0x-hex).
- **`ci/scripts/repro-8139too.sh`** (new) — guest driver in the
  `repro-bar-bind.sh` pattern (`set -u`, 180 s watchdog,
  `${var#0x}` stripping): preflights built-in `8139too` + helper,
  scans sysfs for `10ec:8139`, parses BAR0 I/O start from
  `resource` line 1, reads Config1 twice 1 s apart (stability),
  logs `KPROOF-REPRO: config1=0x.. pm=<0|1>`, prints `done`,
  powers off. No `driver_override`/bind (own-device probe).
- **`ci/scripts/make-initramfs.sh`** — `$REPRO_SCRIPT` is packed
  to `/repro-guest.sh` (run by `/init`; default still
  `repro-bar-bind.sh`); new `REPRO_BINARY` env packs the compiled
  helper to `/8139too_config1` and refuses a missing or
  dynamically linked binary.
- **`ci/scripts/check-log.sh`** — new modes
  `expect-pm-clear|expect-pm-set` (third arg/RIP_RE not required;
  old `expect-crash|expect-clean` paths byte-preserved in
  behaviour): require probe success line
  (`RealTek RTL8139 at 0x…, <mac>, IRQ <n>`), ≥1 `CONFIG1-READ`
  with **every** read's `pm_bit` equal to expected (0/1), no
  `CONFIG1-ERROR:`/BUG/oops/panic, and `KPROOF-REPRO: done`.
- **`.github/workflows/kproof-verify.yml`** — matrix reduced to
  `8139too × {baseline, patched}` with
  `patch_file: 8139too-config1-fix.patch`; `bar`/`offset`/
  `devhint`/`rip_re` matrix fields removed; new
  `gcc -static` helper-compile step; initramfs step passes
  `REPRO_SCRIPT`/`REPRO_BINARY`; QEMU step sets
  `QEMU_NETDEV_DEVICE=rtl8139`; evaluate step calls
  `expect-pm-clear`/`expect-pm-set`. Checkpatch step unchanged.
  A NO-GO warning comment is in the workflow header. **Landing
  this matrix switch as-is makes both legs red on stock QEMU** —
  that is the honest signal; revert/hold this one file if a green
  main matrix is required until the QEMU model changes.
- **`ci/README.md`** — rewritten for the 8139too job (register/
  bit table, A/B markers, pieces, local run, assumptions with the
  blocking NO-GO first, historical BAR-harness section retained).

## Validation performed (no kernel build, no QEMU run)

MSYS2 (`D:\MSYS2\usr\bin\bash.exe`, `PATH=/usr/bin:/bin`):

- `bash -n` OK: `build-kernel.sh`, `run-qemu.sh`,
  `make-initramfs.sh`, `check-log.sh`, `repro-8139too.sh`
  (also `sh -n` OK for `repro-8139too.sh`).
- YAML parse (Python `yaml.safe_load`): OK; matrix =
  `[{'driver': '8139too', 'apply_patch': False,
  'patch_file': '8139too-config1-fix.patch'}, … True …]`,
  and no `matrix.bar/offset/devhint/rip_re` references remain.
- `gcc -fsyntax-only ci/guest/8139too_config1.c` (MSYS2 mingw gcc):
  fails only with `fatal error: sys/io.h: No such file or
  directory` — expected: mingw has no Linux `<sys/io.h>`
  (`iopl`/`inb` are Linux/glibc; CI's Ubuntu `gcc -static`
  provides it). With a 3-line stub `sys/io.h` on the include
  path the helper compiles clean (`-Wall -Wextra`, syntax-only
  and full compile), and the stubbed binary prints
  `CONFIG1-READ: port=0xc952 value=0x00 pm_bit=0` for arg
  `0xc900` and exits 2 with `CONFIG1-ERROR:` usage on no args.
- Synthetic checker tests (scratch dir, removed afterwards):
  `pm0.log` + `expect-pm-clear` → PASS rc=0;
  `pm1.log` + `expect-pm-set` → PASS rc=0;
  `pm1.log` + `expect-pm-clear` → FAIL (pm_bit mismatch);
  `pm0.log` + `expect-pm-set` → FAIL (pm_bit mismatch);
  stock-QEMU-shaped log (8139cp redirect line, `pm_bit=0`, no
  probe line) + `expect-pm-clear` → FAIL (no probe success line,
  with the NO-GO explanation) — i.e. the expected stock-QEMU
  outcome is a loud evaluate failure, never a false pass;
  legacy `expect-clean` BAR synthetic (`target=` + bind rc=19 +
  `done`) still PASSes, confirming old modes intact.

## Recommendation

Keep the patch (it is correct by inspection at `8139too.c:866`)
and keep this harness, but do not present the QEMU CI legs as a
passing proof until QEMU's `rtl8139` model reports a matching
HW_REVID with PCI revision `< 0x20` (or the kernel's
`rtl_chip_info[]`/revision gate changes). Options for the parent:
(a) land everything except the workflow matrix switch (keep
intel-ish matrix green, 8139too harness dormant-but-ready);
(b) land the switch knowingly-red as NO-GO evidence;
(c) pursue a QEMU-side model fix upstream (TxConfig
`HW_REVID(1,1,1,0,1,0,0)` + revision `0x10`) — out of scope here;
(d) verify on real RTL-8139B/C hardware per the markers above.
