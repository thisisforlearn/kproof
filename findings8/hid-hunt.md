# kproof — HID core / uhid hunt (2026-12-15)

Scope audited (exclusive): `linux/drivers/hid/hid-core.c` (3292 lines, read
in full) and `linux/drivers/hid/uhid.c` (819 lines, read in full), kernel
HEAD `36727e33d` (2026-12-07), read-only. Note: `drivers/hid/hid-parser.c`
and `drivers/hid/hid-report.c` do not exist in this tree — descriptor
parsing lives in `hid-core.c` (`fetch_item()` :787,
`hid_parse_collections()` :1254), so that is where parser candidates are
filed. Local `hid-core.c` is byte-identical to torvalds/linux master
(verified against `git.kernel.org/.../plain/drivers/hid/hid-core.c`,
diff = 0 ignoring CRLF). Nothing in the kernel tree modified; no
kernel build/run performed (proof feasibility assessed only; arithmetic
below checked by hand / scratch enumeration in `artifacts/tmp-w8-hid/`).

## Duplicate gate — status: Patchwork checked (clean for kept candidates), lore/syzbot UNVERIFIED

Attempted 2026-12-15:

- Patchwork API (`patchwork.kernel.org/api/patches/?project=17`, linux-input)
  via `curl.exe` — WORKED. Queries incl. `hid_array_value_is_valid`,
  `array_value_is_valid overflow`, `hid_input_fetch_field overflow`,
  `s32ton 31`, `s32ton left shift`, `hid_set_field s32ton`,
  `hid_input_array_field`, `signed integer overflow hid-core`, plus broad
  `uhid overflow/UAF`, `USAGE_MAXIMUM overflow`, `open_collection` terms:
  **0 hits for candidates 1–2** (except the already-mainlined s32ton
  shift-by-32 series, see Rejected). One real duplicate found and dropped
  (multiplier overflow, below).
- lore.kernel.org: Anubis PoW bot page on both `webfetch` and `curl.exe`
  ("Making sure you're not a bot!") — blocked.
- websearch tool: HTTP 402 for all queries.
- DuckDuckGo HTML: bot challenge ("select all squares containing a duck").
- syzbot dashboard (`syzkaller.appspot.com`): `webfetch` HTTP 400;
  `curl.exe` returned a 19-byte response — no filtered result obtainable.

Per gate rules both kept candidates are **UNVERIFIED (duplicate search
blocked for lore/syzbot)**: Patchwork/linux-input is clean for the exact
symbols, but lore + syzbot must be re-checked before submission. The one
Patchwork-confirmed duplicate was dropped, not kept.

Scoring: /5 = severity × reachability (uhid CREATE2/INPUT are the trigger
surface) × QEMU proof feasibility × fix clarity.

---

## 1. Signed overflow in `hid_array_value_is_valid()` (`value - min`) — 3/5

`drivers/hid/hid-core.c:1600-1602`:

```c
return value >= min &&
       value <= field->logical_maximum &&
       value - min < field->maxusage;
```

`value` and `min` are `__s32`, both descriptor/device controlled. With
`logical_minimum == INT_MIN` and a report value of `INT_MAX` (both pass
the two preceding range checks when `logical_maximum == INT_MAX`), the
third operand computes `INT_MAX - INT_MIN` = 4294967295, which overflows
signed 32-bit: undefined behaviour, reported as
`signed integer overflow` by UBSAN (the exact class syzbot files for HID;
cf. the recent `s32ton`/`snto32` UBSAN series already in-tree). In
practice on gcc/x86/arm64 the subtraction wraps to -1, which converts to
a huge unsigned value in the `< field->maxusage` comparison, so the
indexing at the call sites (`field->usage[value[n] - min]`,
:1634/:1688/:1696) is not directly corrupted — impact is UB/UBSAN splat
(and a latent miscompile hazard that relies on wrap semantics), not a
demonstrated OOB. That is also exactly the shape of HID fixes accepted
upstream in 2025–2026 (e.g. `69c02ffd` clamp report_size in s32ton).

Reachability (deterministic, no hardware): anyone who can open
`/dev/uhid` and write `UHID_CREATE2` + `UHID_INPUT2` controls both the
descriptor and the report bytes. Call chain:
`uhid_dev_input2()` (uhid.c:604-613) → `hid_safe_input_report()` →
`hid_report_raw_event()` → `hid_process_report()` →
`hid_input_fetch_field()` (:1609) → non-variable field →
`hid_array_value_is_valid(field, value[n])` (:1633). Input only needs
`HID_CLAIMED_INPUT` (or any claim ≠ HIDRAW-only) so fetch runs.

Minimal triggering descriptor (keyboard application so hid-input claims
the device; single 32-bit array field; note Logical Maximum must come
after Logical Minimum so it is parsed as signed, hid-core.c:444-449):

```
05 01                Usage Page (Generic Desktop)
09 06                Usage (Keyboard)
A1 01                Collection (Application)
05 07                Usage Page (Keyboard)
09 04                Usage (A)
17 00 00 00 80       Logical Minimum  INT_MIN   (0x80000000)
27 FF FF FF 7F       Logical Maximum  INT_MAX   (0x7fffffff)
75 20                Report Size 32
95 01                Report Count 1
81 00                Input (Data, Array, Absolute)
C0                   End Collection
```

Descriptor passes `hid_add_field()` validation (:310-320: signed range,
`INT_MAX < INT_MIN` is false) and the report-size cap. Then write
`UHID_INPUT2` (type 12) with `size=4`, `data = FF FF FF 7F`
(little-endian `INT_MAX`). Pre-fix expectation on a UBSAN kernel:
`signed integer overflow` at hid-core.c:1602 in the fetch path;
post-fix: value correctly rejected as `> maxusage`, no splat.

Fix (mergeable, 1 line; `value >= min` is already established by the
time the third operand runs, so the mathematical difference lies in
[0, 2^32-1] and fits `u32` exactly):

```c
return value >= min &&
       value <= field->logical_maximum &&
       (u32)value - (u32)min < field->maxusage;
```

(`(s64)value - min` is an equivalent, if slower, spelling.) The three
index sites that reuse `value[n] - min` are safe once the helper
returns true (difference < `maxusage` ≤ 12288 there), but casting them
the same way is optional defence-in-depth.

Proof feasibility: **4/5**. QEMU x86_64, `CONFIG_HID=y CONFIG_HIDRAW=y
CONFIG_UHID=y CONFIG_UBSAN=y`, C harness: open `/dev/uhid`,
`UHID_CREATE2` with the bytes above (bus = `BUS_USB`), drain the
`UHID_START` event, reply / ignore feature requests, then
`UHID_INPUT2` once. Oracle is the UBSAN splat in dmesg pre-fix and its
absence post-fix. Only uncertainty: confirming `HID_CLAIMED_INPUT` in
the `hid_info` line (if the single array field does not claim input,
move the same field into a mouse application / add a conventional
keyboard input field first, keeping the 32-bit array field last).

## 2. Signed left-shift overflow in `s32ton()` at n=31 (`1 << n`) — 2/5

`drivers/hid/hid-core.c:80`:

```c
a = value >> (n - 1);                    // :77
if (a && a != -1)
    return value < 0 ? 1 << (n - 1) : (1 << (n - 1)) - 1;   // :79, n<=31 so <= 1<<30, OK
return value & ((1 << n) - 1);           // :80  <-- 1<<31 for n=31: signed overflow UB
```

Lines 71-75 already handle `n==0` (2025 fix `a6b87bfc`) and `n>=32`
(2026 fix `5fe63b41`, in-tree). The remaining hole is `n==31` reaching
line 80, which needs `a == 0 || a == -1`, i.e. a small-magnitude value
(e.g. `value == 1` gives `a == 0`). For n=31, `1 << 31` is not
representable in a signed 32-bit `int` — UB, and UBSAN's shift checker
reports "left shift of 1 by 31 places cannot be represented in type
'int'". In practice gcc wraps to `INT_MIN`, `-1` gives the intended
`0x7fffffff` mask, and results stay correct, so impact is UBSAN-only
(no crash, no corruption) — hence the lower score. It is distinct from
the mainlined shift-by-32 patch (`5fe63b41` only changed the `n>=32`
early return; Patchwork queries for `s32ton 31` / `s32ton left shift`
return only that patch, id 14879755).

Reachability: `s32ton()` is called from `hid_output_field()` (:1871,
signed fields when building any output/feature report) and from
`hid_set_field()` (:1951, range validation). Both need a signed field
with `report_size == 31` — descriptor-controlled (`report_size` is
accepted up to 256, :478-484). Deterministic uhid chain: create a
keyboard device whose NumLock LED **output** field is 31-bit signed
(logical min -1), open its evdev node, write `EV_LED/LED_NUML=1` →
`hidinput_input_event()` (hid-input.c:1933) → `hid_set_field(field,0,1)`
→ `s32ton(1, 31)` → line 80. (The subsequent `led_work` →
`hid_output_report()` → `hid_output_field()` hits it again.)

Fix (mergeable, 1 line, mirrors the unsigned idiom already used in
`implement()` :1487 and `__extract()` :1419):

```c
return value & ((1U << n) - 1);
```

Optionally spell line 79 with `1U` too for uniformity (not required:
n-1 ≤ 30 there).

Proof feasibility: **3/5**. Same QEMU/UBSAN setup as candidate 1, plus
an evdev `EV_LED` write from the harness (root in-guest, so node
permissions are not an obstacle; the uhid creator owns both nodes in
the proof). Descriptor sketch: keyboard application, a conventional
keyboard input field (to guarantee the input device), then
`05 08 09 01 15 FF 25 01 75 1F 95 01 91 02` (LEDs page, NumLock,
logical min -1 / max 1, report size 31, count 1, Output) and `C0`.
Oracle: UBSAN shift splat at hid-core.c:80 pre-fix, clean post-fix.
Needs one verification step in-guest (LED usage mapped to EV_LED on
the created input device); if a given kernel config declines the LED
mapping, any other in-tree `hid_set_field` caller (picolcd, sensor-hub,
appletb) with a 31-bit signed field is an equivalent trigger.

---

## Dropped as duplicate (hard gate)

**Resolution-multiplier signed overflow — real bug, already submitted.**
`hid_calculate_multiplier()` (:1106 `lmax - lmin`, :1112
`(v-lmin)/(lmax-lmin) * (pmax-pmin) + pmin`) overflows s32 for extreme
descriptor logical/physical ranges supplied via `UHID_CREATE2`
(reachable at parse time with `v=0`, `hid_setup_resolution_multiplier`
:1328; on x86 the `INT_MIN / -1` instance can `#DE`). **Dropped:**
Patchwork 14815995, "HID: core: avoid signed overflow in multiplier
calculation" (Aldo Ariel Panzardo, 2026-09-15, state `new`,
`Fixes: 5a4abb36f312`) covers exactly these lines and this fix
direction (promote to s64, `div_s64`, overflow-check multiply/add,
fall back to 1). Confirmed not in-tree and not in torvalds master
(fetched plain file still has the vulnerable lines) — i.e. submitted
but unmerged. Per gate rules it is not re-claimed here; whoever
picks this wave up should instead nudge/revive 14815995.

## Rejected leads (audited, not claimed)

- **`s32ton` n=0 / n≥32 shifts** — already fixed in-tree (:71-75;
  commits `a6b87bfc`, `69c02ffd`, `5fe63b41`). Only n=31 remains (cand. 2).
- **`hid_report_raw_event()` padding `memset`** (:2097) — reintroduced
  with the bufsize API but guarded: `bsize < csize` rejected at :2066
  and `bsize < rsize` rejected at :2088 before the memset, and uhid
  passes a truthful `UHID_DATA_MAX` buffer (uhid.c:598/609,
  `input_buf` is a full `struct uhid_event`). Legacy
  `hid_input_report()` sets `bufsize == size`, making the padding
  branch unreachable. No OOB under the API contract.
- **`USAGE_MAXIMUM` wrap** (hid_parser_local :575-597) — `count`
  wraps u32 for max<min etc.; enumerated the wrap cases by script:
  every path either loops empty, or is bounded by `hid_add_usage()`'s
  `HID_MAX_USAGES` cap (:265) which aborts on overflow. Semantically
  odd (max<min expands the range) but memory-safe.
- **uhid `rd_data` dangling pointer** — `uhid_dev_destroy()` kfrees
  `rd_data` without NULLing (:588; `rd_size` also stale). No reachable
  double-free/use found: second destroy is rejected by `!uhid->hid`
  (:578), release goes through the same guard, and the only other
  touches either overwrite both fields in `uhid_dev_create2()`
  (:508-509) before any use or NULL them on the error path (:545-547).
  Latent hygiene issue only.
- **uhid output callbacks lack a `running` check**
  (`uhid_hid_output_raw` uhid.c:346-382) — no concrete post-free caller
  found: hidraw callers are serialised by `minors_rwsem` against
  `hidraw_disconnect()` (hidraw.c:660), the add-worker is
  `cancel_work_sync()`'d in destroy (uhid.c:584), and device removal
  is synchronous in the destroy thread. `report_running` (:206) is
  written unlocked vs locked in `uhid_report_wake_up()` — KCSAN-class
  race at most (same-value bool, serialised by `report_lock` for all
  memory accesses to `report_buf`); not claimed without a splat.
- **Collection-array growth with size 0** (open_collection :177-195) —
  `collection_size` is preset to `HID_DEFAULT_NUM_COLLECTIONS` in
  `hid_parse_collections()` (:1279) before any `open_collection()`;
  the scan pass never opens collections. Unreachable.
- **Descriptor fetch / report-id / field-array indexing** — `fetch_item`
  bounds-checked (:791-841, incl. long items; `item_udata/sdata` now
  reject long format per `28abce95`), report_id < 256 enforced
  (:498-503, :94), `HID_MAX_FIELDS` enforced (:128), multiplier
  collection walks terminate (parent indices strictly decrease).
  No OOB found. `report_descriptor_read()` is serialised by
  `guard(device)` (`c3cc505d`, in-tree).

## Method note

Files read in full; every array-index, shift, division and
userspace-controlled (`UHID_CREATE2` rd_size ≤ 4096 enforced
uhid.c:501, compat CREATE pointer path uhid.c:419-477 with cred check
at :749) site checked against its guards. Recent upstream fixes in
this file (long-item confusion, `hid_set_field` OOB usage read,
numbered-report OOB read, `hid_safe_input_report` bufsize plumbing)
were diffed via git.kernel.org/GitHub patches to look for adjacent
residuals — candidates above are the residuals that survived that
check; the rest are listed under Rejected.
