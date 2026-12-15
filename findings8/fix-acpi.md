# kproof wave8 — ACPI `_EJD` type-confusion fix + crafted-SSDT harness

- Date: 2026-12-15. Kernel: `linux/` snapshot `36727e33d` (read-only;
  `git diff -- drivers/acpi/scan.c` verified empty after this work —
  the unrelated pre-existing dirty files elsewhere in that tree were
  not touched). No build, QEMU run, commit, or push performed.

## Verdict first — SSDT trigger is deterministic

**Deterministic: YES (single-shot, no race, no guest action).**
QEMU installs the crafted SSDT before the kernel starts; boot-time
`acpi_bus_scan()` walks `\_SB.DEV0`, `acpi_bus_attach()` evaluates
its `_EJD` **unconditionally for every device that defines one**
(`scan.c:2421-2422`, before the readiness gate at `:2441`), and the
method always returns the same Integer constant
`0x4141414141414141`. Baseline code passes that constant —
`integer.value`, aliasing `string.pointer` in `union acpi_object`
(`actypes.h:910-919`) — to `acpi_get_handle()` as a pathname, whose
first access is `pathname[0]` (`acpica/nsxfname.c:77`): a kernel
direct dereference of a bogus canonical address, faulting on the
first boot scan, every boot, before `/init` exists. There is no
timing window, no userspace trigger, and no second condition to
satisfy. The patched kernel rejects the non-string result with
`AE_TYPE`, `_EJD` is ignored (the caller only registers a dock
dependent device on success), and DEV0 enumerates normally.

## 1. Re-verification in-tree (this session, read-only)

`acpi_bus_get_ejd()` (`drivers/acpi/scan.c:971-992`), confirmed:

```c
979:  status = acpi_get_handle(handle, "_EJD", &tmp);
980:  if (ACPI_FAILURE(status))
981:      return status;
982:
983:  status = acpi_evaluate_object(handle, "_EJD", NULL, &buffer);
984:  if (ACPI_SUCCESS(status)) {
985:      obj = buffer.pointer;
986:      status = acpi_get_handle(ACPI_ROOT_OBJECT, obj->string.pointer,
987:                      ejd);
988:      kfree(buffer.pointer);
989:  }
```

- **Result handling:** `acpi_evaluate_object()` is untyped; the
  result `union acpi_object` is consumed as `obj->string.pointer`
  at line 986 with **no `obj->type` check** (and no NULL check on
  `obj` itself). For an Integer return, `string.pointer` reads back
  `integer.value` (same offset 8, `actypes.h:910-919`).
- **Faulting consumer:** `acpi_get_handle(ACPI_ROOT_OBJECT, <bogus>, …)`
  (`acpica/nsxfname.c:46-104`) validates `pathname != NULL` only,
  then dereferences `pathname[0]` at line 77 — with
  `pathname == (char *)0x4141414141414141` that is the faulting
  instruction, so the oops RIP names `acpi_get_handle` (with
  `acpi_bus_get_ejd`/`acpi_bus_attach`/`acpi_bus_scan` in the trace).
- **Which devices:** every device reached by the scan walk that
  defines `_EJD` (line 979 returns early otherwise).
  `acpi_bus_attach()` (`scan.c:2409-2474`) is entered from
  `acpi_bus_scan()` (`:2818`, recursive over children at
  `:2468`) and from the deferred-dependency path (`:2507`);
  `acpi_bus_check_add()` creates the device object for any
  non-hidden `ACPI_TYPE_DEVICE` (`:2197-2246`). The `_EJD` call at
  `:2421` precedes `acpi_bus_get_status()` and the
  `acpi_dev_ready_for_enumeration()` gate (`:2441`), so even a
  not-present device faults there first. A device with `_HID`
  only (missing `_STA` defaults to present|enabled|UI|functioning
  at `bus.c:86-89`) is therefore sufficient — exactly the hunt
  recipe in `findings8/acpi-hunt.md` §1.
- **Sibling patterns justifying the fix shape:** the identical
  consume-an-`acpi_evaluate_object()`-result idiom type-checks in
  this tree at `acpi_get_subsystem_id()` (`utils.c:354`
  `obj->type == ACPI_TYPE_STRING` before `strlen`/`kstrdup`) and
  for `_PRx` packages in the same file (`scan.c:1139-1141`
  `package->type == ACPI_TYPE_PACKAGE` before use). `_EJD` is
  specified to return a pathname string, so the string check is
  the mirror image. (There is no direct `_HID` string check in
  `scan.c` to mirror — `acpi_get_object_info()` handles `_HID`
  inside ACPICA — the `_SUB`/`_PRx` checks are the operative
  pattern.)

`findings8/TRIAGE.md` lists this bug #1 and lore-clean; no
duplicate was re-checked in this session (send-time gate still
owed, as recorded there).

## 2. The fix — `patches/acpi-ejd-typecheck-fix.patch`

```c
		obj = buffer.pointer;
-		status = acpi_get_handle(ACPI_ROOT_OBJECT, obj->string.pointer,
-					 ejd);
+		if (!obj || obj->type != ACPI_TYPE_STRING)
+			status = AE_TYPE;
+		else
+			status = acpi_get_handle(ACPI_ROOT_OBJECT, obj->string.pointer,
+						 ejd);
		kfree(buffer.pointer);
```

On a type mismatch the function returns `AE_TYPE`
(`include/acpi/acexcep.h:78`); the sole
in-tree caller, `acpi_bus_attach()`, already ignores failures
(`if (ACPI_SUCCESS(...)) register_dock_dependent_device(...)`),
so malformed firmware degrades to "no EJD dependency" and
enumeration continues. Legitimate string `_EJD` results take the
identical path as before. Scope is this one guard only.

### `_CID` sibling — deliberately NOT in this patch (follow-up)

The same hunt report's candidate #2 (`device_sysfs.c:421`,
empty `_CID` package → `count - 1` u32 underflow in `cid_show`)
was re-read: it is a **different mechanism** (a count/underflow
bug in a sysfs show loop, triggered by `cat .../cid` on an
enumerated device), not an identical result-type guard, in a
different file and function with a different trigger path.
Folding it in would widen the patch beyond the assigned scope,
so it is left as a follow-up: guard the empty case in
`cid_show()` (skip both the comma loop and the trailing emit
when `count == 0`, or iterate `i + 1 < count`), with its own
SSDT (`_CID` returning `Package(){}`) + `cat cid` proof. The
same applies to hunt candidate #3 (`_PRW` outer-package check,
`scan.c:1016`) — same shape, separate bug, separate patch.

### No test patch

`patches/acpi-ejd-test.patch` was **not** created: there is no
in-kernel test vehicle for this bug. It fires inside
`acpi_bus_scan()` during early initcalls, before any KUnit
suite or guest code runs, and reproducing it needs a crafted
namespace (a firmware table), not a C call. The QEMU-attached
crafted SSDT generated by `ci/guest/make_acpi_ssdt.py` *is* the
test, exercised identically on both legs.

## 3. Crafted SSDT — `ci/guest/make_acpi_ssdt.py`

Hand-encoded in pure stdlib Python (no iasl needed), the exact
hunt-recipe ASL (§1):

```asl
Scope (\_SB) { Device (DEV0) {
  Name (_HID, "INT0001")
  Method (_EJD, 0) { Return (0x4141414141414141) } } }
```

- Opcodes: `ScopeOp 0x10` + `\` + `_SB_`; `DeviceOp 0x5B 0x82` +
  `DEV0`; `NameOp 0x08` + `_HID` + `StringOp 0x0D` + `INT0001\0`;
  `MethodOp 0x14` + `_EJD` + flags `0x00` (0 args) + `ReturnOp
  0xA0` + `QWordConstOp 0x0E` + the 8-byte little-endian constant.
- `PkgLength` semantics taken from the in-tree parser
  (`acpica/psargs.c:113-125`: measured from the first PkgLength
  byte to package end, including its own bytes); all three
  packages (Scope/Device/Method) fit the single-byte form, and
  the generator re-decodes all three against the constructed
  boundaries as a self-check, alongside header Length, revision
  2, signature, and the zero-sum checksum (byte 9).
- Header: 36 bytes, `SSDT`, Length 81, Rev 2, OEMID `KPROOF`,
  OEM Table ID `EJDSSDT `, OEM Rev 1, Creator `KPRF` Rev 1 — no
  timestamps anywhere, so output is byte-identical across runs
  (verified: two generations, same sha256
  `2372f1bf…aa91dd0`, 81 bytes, `sum(bytes) % 256 == 0`).

## 4. Harness wiring

| File | Change |
|---|---|
| `patches/acpi-ejd-typecheck-fix.patch` (new) | §2 above. |
| `ci/guest/make_acpi_ssdt.py` (new) | §3 generator + self-check; deterministic output. |
| `ci/scripts/repro-acpi.sh` (new) | Tiny guest finisher. The default sbitmap finisher can prove "reached `/init`" but **cannot** prove the §checker requirement "device present, `_EJD` ignored" — hence this script: mounts, scans `/sys/bus/acpi/devices/*/hid` for `INT0001`, prints `acpi-device-present … hid=INT0001` + `done` only when found (absent → `acpi-device-absent`, no `done`). On baseline it never runs (panic is pre-`/init`). |
| `ci/scripts/build-kernel.sh` | `acpi` driver added to the enum + chain comment + case: `CONFIG_ACPI=y` forced and asserted (bool menuconfig, `drivers/acpi/Kconfig:9-17`, already `=y` in x86_64 defconfig; `scan.o` unconditional in the ACPI core, `drivers/acpi/Makefile:43`). |
| `ci/scripts/run-qemu.sh` | `ACPI_SSDT` env (documented); `-acpitable file=$ACPI_SSDT` appended **only** when `KPROOF_DRIVER=acpi` (required + existence-checked there after serial-log truncation; ignored on every other leg, argv elsewhere byte-identical). |
| `ci/scripts/check-log.sh` | New modes `expect-acpi-crash` / `expect-acpi-clean` (+ 30-line BUG/RIP-window signature block, header/usage docs). All existing modes untouched. |
| `.github/workflows/kproof-verify.yml` | Header docs; two `acpi` matrix legs after `ipc` (baseline: nothing applied → `expect-acpi-crash`; patched: fix alone → `expect-acpi-clean`); "Generate crafted ACPI SSDT" step (`if: driver=='acpi'`, `python3 ci/guest/make_acpi_ssdt.py`, header/checksum re-assert); initramfs `elif acpi` (`REPRO_SCRIPT=repro-acpi.sh`, `EXTRA_REQUIRED_APPLETS="cat ls"`); QEMU step `ACPI_SSDT` env (acpi legs only); evaluate `elif acpi` dispatch. Matrix now **26 legs** (13 drivers × 2), all 24 existing legs unchanged. |
| `ci/README.md` | Legs-table rows, Pieces rows (`make_acpi_ssdt.py`, `repro-acpi.sh`, run-qemu/build/checker mentions, 26-job count), new **ACPI _EJD type confusion harness** section with manual-run recipe. |
| `ci/scripts/make-initramfs.sh` | **Not edited** — the generic `REPRO_SCRIPT` packing path covers the acpi leg (measured deviation from the permitted file list: none — see §6 note on `repro-acpi.sh`). |

Checker contract (CR2 deliberately **not** used — the fault is
pre-`/init`, so no guest `expected_cr2` marker can exist; the
bogus pointer is the firmware constant itself, carried in the
BUG header):

- **`expect-acpi-crash` (baseline) PASS:** `BUG: unable to handle
  page fault for address:` header + co-located (30-line window)
  `RIP: 0010:acpi_get_handle|acpi_ns_get_node|acpi_bus_get_ejd|
  acpi_bus_attach|acpi_bus_scan|acpi_walk_namespace` + `Kernel
  panic`. A clean boot fails (SSDT not attached, or fix leaked).
  No `done` required.
- **`expect-acpi-clean` (patched) PASS:** no page-fault BUG, no
  `Oops: [#1]`, no panic, no `acpi-device-absent`,
  `acpi-device-present … hid=INT0001` present (DEV0 enumerated
  with the bogus `_EJD` ignored), guest `done`. A clean boot
  without the device fails — it proves nothing about `_EJD`.

## 5. Validation (executed this session, Windows host)

```
python -m py_compile ci/guest/make_acpi_ssdt.py        -> rc=0 (no warnings)
python ci/guest/make_acpi_ssdt.py artifacts/tmp-acpifix/ejd-ssdt.aml
  -> "wrote …ejd-ssdt.aml (81 bytes, SSDT rev 2, checksum ok,
      _EJD returns 0x4141414141414141)", rc=0
  second generation byte-identical; sha256
  2372f1bfab48880ba3f308b943cda7b4b79d1522c87885a44e4db017eaa91dd0
  len 81, sum256 0, sig SSDT, rev 2

git -C linux apply --check patches/acpi-ejd-typecheck-fix.patch -> rc=0
git apply --stat -> drivers/acpi/scan.c | 7 +++++--
                     1 file changed, 5 insertions(+), 2 deletions(-)

D:\MSYS2\usr\bin\bash.exe -n on build-kernel.sh / run-qemu.sh /
  check-log.sh / repro-acpi.sh -> rc=0 each

(cd linux && D:\MSYS2\usr\bin\perl.exe scripts/checkpatch.pl --strict \
    D:\bugs-in-linux\patches\acpi-ejd-typecheck-fix.patch)
  total: 0 errors, 0 warnings, 0 checks, 15 lines checked   (rc=0;
  the two "uninitialized value $maintained_status" lines are
  checkpatch's own on this squashed tree, present independent of
  the patch — same note as findings7/fix-ipc-patch.md)

git send-email --dry-run --to="Rafael J. Wysocki <rafael@kernel.org>" \
  --cc="linux-acpi@vger.kernel.org,Vaibhav Agarwal <contectforbusiness@proton.me>" \
  patches/acpi-ejd-typecheck-fix.patch
  -> Dry-OK … Result: OK (rc=0; dry-run rewrites From to the local
     git-config identity as git-send-email always does — the patch
     header itself carries the prescribed From/Date; real send via
     the user's email-git per AGENTS.md)

python yaml.safe_load(kproof-verify.yml) matrix include -> legs 26,
  Counter: 2 each of sbitmap/selinux/gfs2/jffs2/plx_dma/
  gpio-merrifield/bitmap/rslib/ehci/clk/led/ipc/acpi

Synthetic checker logs (artifacts/tmp-acpifix/, MSYS bash):
  baseline-panic.log  + expect-acpi-crash -> PASS (rc=0)
  patched-clean.log   + expect-acpi-clean -> PASS (rc=0)
  patched-clean.log   + expect-acpi-crash -> FAIL (rc=1)  [clean-as-baseline]
  baseline-panic.log  + expect-acpi-clean -> FAIL (rc=1)  [crash-as-patched]
```

Scratch lived only in `artifacts/tmp-acpifix/` (generated SSDTs +
synthetic logs); the `__pycache__` from `py_compile` was removed.
Nothing written outside `D:\bugs-in-linux`; kernel tree unmodified.

## 6. Residual risks / first-CI assumptions (honest list)

1. **QEMU `-acpitable file=…` acceptance:** assumed to install a
   complete, self-describing SSDT (sig/rev/length/checksum in the
   file header) alongside the machine DSDT without needing the
   `sig=/rev=` override spelling. First patched leg confirms via
   the guest `acpi-device-present` marker; first baseline leg via
   the scan-path RIP. Either failure is loud (both modes fail),
   never a silent pass.
2. **Hand-encoded AML vs ACPICA load:** Scope/Device/Name/Method
   encodings and single-byte PkgLengths were derived from the
   in-tree parser (`psargs.c`); the generator self-checks the
   three package boundaries. A load failure would surface as
   "device absent" (patched) / "no signature" (baseline) — loud.
3. **Fault RIP anchoring:** the first dereference is
   `pathname[0]` inside `acpi_get_handle()` (`nsxfname.c:77`), so
   that symbol should name the RIP; the alternation additionally
   covers `acpi_ns_get_node` and the `acpi_bus_*` frames for
   inlining variation. If a future toolchain names an unlisted
   frame, `expect-acpi-crash` fails loud for re-anchoring.
4. **`Kernel panic` requirement:** every leg boots with
   `oops=panic` (`run-qemu.sh` cmdline), so the pre-`/init` scan
   fault panics — the same assumption the bitmap/led crash modes
   already rely on. If the fault were somehow survivable, the
   crash mode fails loud rather than passing.
5. **Guest finisher:** the default sbitmap finisher was *not*
   sufficient (it cannot evidence device presence, which the
   patched-mode contract requires), so `ci/scripts/repro-acpi.sh`
   was created under the task's conditional allowance ("else tiny
   repro-acpi.sh"); it scans by `hid` file content rather than
   assuming the `INT0001:00` sysfs name. `make-initramfs.sh`
   itself is unedited.
6. **`_CID` follow-up** (§2): out of scope here by design — a
   separate one-guard patch in `device_sysfs.c` with its own
   SSDT + `cat cid` proof, if pursued.

Not done (per permissions): kernel build, QEMU boot, commit,
push. The §3–§4 harness + this record are the assessed proof
path until the first CI run.
