# HID `hid_array_value_is_valid()` signed-overflow fix — 2026-12-15

## Deliverables

- Patch: `patches/hid-value-range-fix.patch`
  (SHA256 `BA49743FC569550C649C8219AF88E39F8987235454EFA235C14DFD1692ADC26D`)
- Subject: `HID: fix signed overflow in hid_array_value_is_valid()`
- Kernel tree modified: none. No build/run performed (per permissions).
- Duplicate gate: `findings8/TRIAGE.md` records this as lore-clean
  (browser lore, 2026-12-15, main-agent run) and Patchwork/linux-input
  returned 0 hits for the exact symbols (`findings8/hid-hunt.md:15-27`).
  lore/syzbot direct queries were bot-blocked in the hunt, so a
  lore/syzbot recheck is still owed before sending. The
  resolution-multiplier sibling (submitted Patchwork 14815995) is a
  separate known duplicate and is untouched by this patch (see below).

## Re-verification (in-tree, HEAD `36727e33d`)

### Function and types

`drivers/hid/hid-core.c:1590-1603`:

```c
static inline int hid_array_value_is_valid(struct hid_field *field,
					   __s32 value)
{
	__s32 min = field->logical_minimum;

	return value >= min &&
	       value <= field->logical_maximum &&
	       value - min < field->maxusage;
}
```

- `value` param: `__s32`; `min`: local `__s32` (:1593).
- `field->logical_minimum` / `field->logical_maximum`: `__s32`
  (`include/linux/hid.h:539-540`).
- `field->value` / `field->new_value`: `__s32 *` (`hid.h:534-535`) —
  the sources of the `value[n]` arguments at the call sites.
- `field->maxusage`: `unsigned` (`hid.h:528`).

### Overflow arithmetic

With `logical_minimum == INT_MIN`, `logical_maximum == INT_MAX` and
an array-field report value of `INT_MAX`, the first two operands
pass and short-circuit evaluation reaches `value - min` =
`INT_MAX - INT_MIN` = 4294967295, which is not representable in
`__s32`: signed integer overflow, i.e. undefined behaviour. Under
wrap semantics it becomes -1, converted to a huge unsigned in the
`< field->maxusage` comparison, so the value is rejected either
way — the impact is the UB/UBSAN splat itself (and the latent
miscompile hazard of relying on wrap), not a demonstrated OOB
index. Descriptor-pass is confirmed: `hid_add_field()` (:310-320)
only rejects `logical_maximum < logical_minimum` (signed case),
`INT_MAX < INT_MIN` is false; `report_size` 32 ≤ 256 cap (:480-484)
and `report_count` 1 ≤ `HID_MAX_USAGES` cap (:487-494) also pass.
Minimum must be parsed before maximum for the signed parse of the
maximum (:444-449: maximum is `item_sdata()` iff minimum < 0).

### Callers (exhaustive; grep over `linux/` finds only these)

All in `hid-core.c`; there is no `hid-input.c` caller (hid-input
receives an already-selected `&field->usage[...]` via
`hid_process_event()`):

| Site | Context | Guarded index |
|---|---|---|
| `:1633-1634` `hid_input_fetch_field()` | non-variable field, ErrorRollOver probe | `field->usage[value[n] - min].hid` |
| `:1684-1688` `hid_input_array_field()` | previously-reported value released | `&field->usage[field->value[n] - min]` |
| `:1692-1696` `hid_input_array_field()` | new value pressed | `&field->usage[value[n] - min]` |

Each index expression is evaluated only after the helper returned
true (`&&` RHS / the guarded block). When the helper is true, the
mathematical `value - min` is `< field->maxusage`, and
`maxusage` ≤ `HID_MAX_USAGES` (12288): `usages = max(usage_index,
report_count)` (:337-338) with both capped (:265, :489). So the
call-site signed subtractions yield a value in [0, 12287] in that
case and cannot overflow; they need no change. Conversely, the
overflow in the helper is reached on every non-variable fetch
(:1632) regardless of the eventual index.

Input path: `uhid_dev_input2()` (`uhid.c:604-613`) →
`hid_safe_input_report()` → `__hid_input_report()` (:2180) →
`hid_report_raw_event()` (:2108, fetch runs when
`claimed != HID_CLAIMED_HIDRAW`) → `hid_process_report()` (:1720)
→ `hid_input_fetch_field()` (:1609) → helper (:1633). The same
helper also guards real transports (USB/Bluetooth), where both
descriptor and report bytes are device-controlled; uhid is just
the deterministic in-guest trigger.

### Fix form

```c
	       (u32)value - (u32)min < field->maxusage;
```

- Short-circuit guarantees `value >= min` when the third operand
  runs, so the exact difference lies in [0, 2^32−1] and fits `u32`
  losslessly; comparing it against the already-unsigned
  `field->maxusage` reproduces the mathematical comparison for
  every input, with no behaviour change (in-range offsets still
  pass, offsets ≥ `maxusage` still rejected).
- Mirrors sibling style in the same file: the `(__u32)` range
  handling in `hid_add_field()` (:313-315) and the `u32` mask
  arithmetic `(1U << n) - 1` in `__extract()` (:1419),
  `__implement()` (:1473) and `implement()` (:1487).
- Alternatives rejected: `(s64)value - min` is equivalent but
  oversized for an unsigned bound; a range-check-first spelling
  such as `value < min + maxusage` reintroduces the overflow when
  computing the bound; casting only one operand works via the
  usual conversions but is less explicit than casting both.

### Scope audit: `s32ton()` `1 << n` (hunt candidate #2) — LEFT OUT

Re-verified at `hid-core.c:67-81`. The hunt's analysis is correct:
`n >= 32` returns early (:74-75) and `n == 0` returns 0 (:71-72),
but `n == 31` reaching line 80 computes `(1 << 31) - 1` in signed
`int` — UB, caught by the UBSAN shift checker. Callers are
`hid_output_field()` (:1872) and `hid_set_field()` (:1951). The
fix form `return value & ((1U << n) - 1);` is verified correct
(mirrors :1419/:1473/:1487; at n=31 the mask is `0x7fffffff`, the
return type is `u32`, and line 79's `1 << (n-1)` is safe since
n−1 ≤ 30 after the early return).

It is deliberately **not** in this patch: it is a different
function ~1500 lines away (not the same function area), reached
via a different path (signed 31-bit output/feature fields through
`hid_set_field()`/`hid_output_field()`, e.g. an LED write), proven
under a different sanitizer (UBSAN_SHIFT, not
signed-integer-overflow), and was filed as separate candidate
#2 (2/5). The mandated subject names only
`hid_array_value_is_valid()`; kernel convention is one fix per
patch. It merits its own follow-up patch with the one-liner above
and its own evdev-LED harness. The resolution-multiplier code
(`hid_calculate_multiplier()`, :1106/:1112) is likewise untouched.

## QEMU + UBSAN harness spec (not built/run here)

### Kernel config (new `hid` leg, mirroring the `ehci` case)

Add a `hid` case to `ci/scripts/build-kernel.sh` following the
ehci UBSAN block (:476-557): force built-in and assert `=y` after
olddefconfig —

```
CONFIG_INPUT=y CONFIG_HID=y CONFIG_HIDRAW=y CONFIG_UHID=y
CONFIG_HID_GENERIC=y CONFIG_INPUT_EVDEV=y        (evdev node = claimed-input anchor)
CONFIG_UBSAN=y CONFIG_UBSAN_INTEGER_WRAP=y CONFIG_BROKEN=y   (BROKEN = INTEGER_WRAP gate, lib/Kconfig.ubsan:119-129)
CONFIG_UBSAN_TRAP=n                               (recover mode: verbose splat, not trap)
LLVM=1                                            (clang, as ehci)
```

Notes carried over from ehci: `UBSAN_INTEGER_WRAP` needs
`-fsanitize=signed-integer-overflow` (`scripts/Makefile.ubsan:20-27`,
added only under `CONFIG_UBSAN_INTEGER_WRAP`), whose cc-option
probes fail under GCC on the implicit-truncation flags, so build
with clang (`LLVM=1`); in the CI clone only (never the submission
tree), probe-and-drop any rejected flag lines in
`lib/Kconfig.ubsan`/`scripts/Makefile.ubsan`, delete the promptless
`depends on BROKEN` line, and delete the
`-fsanitize-undefined-ignore-overflow-pattern=all` line so the
pattern suppressor cannot hide the overflow report (ehci precedent,
`build-kernel.sh:527-535`). Assert `CONFIG_UBSAN_INTEGER_WRAP=y`
survived olddefconfig; if it drops, the leg must fail loud, not
silently pass. `CONFIG_UBSAN_SHIFT` is not needed for this leg
(that is the `s32ton` oracle). Guest needs no extra QEMU devices:
uhid is purely virtual (`bus = BUS_USB` in CREATE2 is just a
descriptor field); boot the bzImage + initramfs through the
existing QEMU flow with the static harness as `/init` or a shell
payload, serial console captured host-side.

### Harness (static C, root in guest)

1. Mount devtmpfs/proc; `open("/dev/uhid", O_RDWR)`.
2. `UHID_CREATE2` (type 11): zeroed `struct uhid_event`,
   `create2.name = "kproof-hid-overflow"`, `bus = BUS_USB`,
   vendor/product arbitrary, `rd_size = 27`, `rd_data` = keyboard
   application collection with one 32-bit array field,
   `logical_min = INT_MIN`, `logical_max = INT_MAX` (minimum item
   first so the maximum parses signed, :444-449):

   ```
   05 01                Usage Page (Generic Desktop)
   09 06                Usage (Keyboard)
   A1 01                Collection (Application)
   05 07                Usage Page (Keyboard)
   09 04                Usage (A)
   17 00 00 00 80       Logical Minimum  INT_MIN
   27 FF FF FF 7F       Logical Maximum  INT_MAX
   75 20                Report Size 32
   95 01                Report Count 1
   81 00                Input (Data, Array, Absolute)
   C0                   End Collection
   ```
3. Drain uhid events with poll (reply `UHID_GET_REPORT_REPLY`
   err=0 if one arrives) until `UHID_START`, then poll for the
   created `/dev/input/eventN` node (proof `HID_CLAIMED_INPUT`
   was claimed, so fetch runs; `hid-generic` must be built in).
   Timeout/missing node ⇒ harness FAIL-INCONCLUSIVE, not a pass.
   Print `KPROOF_HID_CREATE2_OK` only after CREATE2 write returns
   full length and START/input-node anchors are seen.
4. `UHID_INPUT2` (type 12): `input2.size = 4`,
   `data = FF FF FF 7F` (little-endian `INT_MAX`). One write of
   the full `struct uhid_event`. Print `KPROOF_HID_INPUT2_OK`,
   then `KPROOF_HID_DONE`; `UHID_DESTROY`, power off.
   Trigger-value table:

   | Value | Bytes (LE) | Expected both legs |
   |---|---|---|
   | `INT_MAX` | `FF FF FF 7F` | baseline: UBSAN splat below; patched: silently rejected, no splat |
   | `INT_MIN` | `00 00 00 80` | control: offset 0, valid in both legs, must never splat |
   | `INT_MIN+1` | `01 00 00 80` | offset 1 ≥ `maxusage` 1, rejected, no splat in either leg |

### Checker anchors (host-side, over captured serial/dmesg)

Kernel UBSAN prologue (`lib/ubsan.c:219-265`) renders **two**
lines; anchor on both, scoped to file:line so INTEGER_WRAP boot
noise elsewhere cannot false-pass:

```
UBSAN: signed-integer-overflow in drivers/hid/hid-core.c:1602:<col>
2147483647 - -2147483648 cannot be represented in type 'int'
```

(regex: `signed-integer-overflow in drivers/hid/hid-core\.c:1602:`
and `2147483647 - -2147483648 cannot be represented`; do not anchor
the column.) Baseline leg passes iff `KPROOF_HID_CREATE2_OK` +
`KPROOF_HID_INPUT2_OK` + both UBSAN lines are present. Patched leg
passes iff all three `KPROOF_HID_*` markers are present **and**
neither UBSAN line appears. Any leg missing the CREATE2 marker is
inconclusive (trigger never ran), regardless of splat absence.

## Validation (all run 2026-12-15; patch LF-only)

All from `D:\bugs-in-linux\linux` unless noted; MSYS2 perl
`D:\MSYS2\usr\bin\perl.exe`.

- `git apply --check --verbose ../patches/hid-value-range-fix.patch`
  → rc 0 (`Checking patch drivers/hid/hid-core.c...`).
- checkpatch: `perl scripts/checkpatch.pl --strict ../patches/hid-value-range-fix.patch`
  → rc 0, verbatim total:

  ```
  total: 0 errors, 0 warnings, 0 checks, 8 lines checked

  ../patches/hid-value-range-fix.patch has no obvious style problems and is ready for submission.
  ```

  (Two perl "uninitialized value $maintained_status{...}" notices
  from `checkpatch.pl:1183` while resolving maintainers against
  the shallow tree are tool noise, as in the ehci patch; they do
  not affect the 0/0/0 total.)
- `git send-email --dry-run --confirm=never ../patches/hid-value-range-fix.patch`
  → rc 0, `Result: OK`, subject rendered as
  `[PATCH] HID: fix signed overflow in hid_array_value_is_valid()`.
  (Dry-run only; no mail sent. The local git config rewrites the
  envelope sender in the dry-run log and no recipient was named,
  so at send time use `email-git` per `AGENTS.md` with the
  maintainer/linux-input recipients.)
- `git apply --stat` (rc 0), exact — matches the in-patch diffstat:

  ```
   drivers/hid/hid-core.c |    2 +-
   1 file changed, 1 insertion(+), 1 deletion(-)
  ```

  `git apply --numstat`: `1	1	drivers/hid/hid-core.c`
- Length/whitespace scan (scratch perl): `lines=53 maxlen=89
  over75=1 trailing_ws=1 crlf=0`. The single >75 line is the
  git-generated hunk header (`@@ -1599,7 +1599,7 @@ static inline
  int hid_array_value_is_valid(struct hid_field *field,`, 89
  chars, not authored text) and the single trailing-whitespace
  line is the unified-diff blank-context line (a lone space) —
  every authored header/body/code line is ≤75, LF-only.
- Kernel untouched: `git status --porcelain -- drivers/hid/hid-core.c
  drivers/hid/uhid.c` is empty.
- Prefix convention: the tree is shallow (single commit
  `36727e33d`; `git rev-parse --is-shallow-repository` → true),
  so recent-title history cannot be checked in-tree. The mandated
  `HID:` prefix is kept verbatim.

## Method / scratch

Edited copy built under `artifacts/tmp-hidfix/` (`a/` = pristine
LF copy of `drivers/hid/hid-core.c`, `b/` = same with the one line
changed; single-occurrence replacement asserted by script) and
the diff produced with
`git diff --no-index --src-prefix= --dst-prefix= a/drivers/hid/hid-core.c b/drivers/hid/hid-core.c`
(git rc 1 = differences found, expected), then assembled with the
mandated mbox headers (`From: Vaibhav Agarwal
<contectforbusiness@proton.me>`, `Date: Tue, 15 Dec 2026 12:00:00
+0000`, `Signed-off-by` only, no other trailers, no `Fixes:` —
introducing commit not identifiable from the shallow history).
Scratch is removed after validation; the only deliverables are
this file and `patches/hid-value-range-fix.patch`.
