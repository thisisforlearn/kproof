# kproof — pinctrl_copy_args stack-overflow fix (PATCH IMPLEMENTER)

- Date: 2026-12-14. Kernel (read-only, unmodified): `D:\bugs-in-linux\linux`,
  HEAD `36727e33dc6a7655d52370afb22696a0b418d70c` (shallow, 1 commit).
- Patch created: `patches/pinctrl-copy-args-fix.patch` (only deliverable patch).
  Scratch (edited copies, helpers) confined to `artifacts/tmp-pinctrlfix/`.
  No kernel/other files modified, nothing committed/pushed/built/run.
- Source finding: `findings6/pinctrl-hunt.md` F1/DTREE-1 (4/5), re-verified below.

## 1. Re-verification (drivers/pinctrl/devicetree.c)

- `pinctrl_find_cells_size()` (:301-315) reads `#pinctrl-cells` (parent, else
  grandparent) into an `int` via `of_property_read_u32()`; no upper bound.
  Values >INT_MAX reinterpret negative and are caught by the existing `< 0`
  check in the caller; `INT_MAX` itself stays positive.
- `pinctrl_get_list_and_count()` (:327-350): `*nr_elements = (size /
  sizeof(**list)) / (*cells_size + 1)` (:347) — at `INT_MAX` the `+1` is
  signed-overflow UB **before** any copy helper runs. Only `< 0` is rejected.
- `pinctrl_parse_index_with_args()` (:420-438, `EXPORT_SYMBOL_GPL`): rejects
  only `error || !nr_cells`; no upper bound, then calls the copy helper.
- `pinctrl_copy_args()` (:387-407, `static`): sets
  `out_args->args_count = nr_cells + 1` (:396), rejects only
  `index >= nr_elem` (:398, so a negative `index` also slips through and
  walks `list` backwards), then copies `nr_cells + 1` u32s into
  `out_args->args[i]` (:403-404) with no bound against the destination size.
- Destination: `struct of_phandle_args { ...; uint32_t args[MAX_PHANDLE_ARGS]; }`
  (`include/linux/of.h:70-75`), `MAX_PHANDLE_ARGS == NR_FWNODE_REFERENCE_ARGS
  == 16` (`include/linux/fwnode.h:100`). **`args[16]` holds 16 usable entries,
  indices 0..15** — not 15.

Overflow mechanism: crafted DT with `#pinctrl-cells = N >= 16` on the
controller parent/grandparent plus a pins property with at least `N+1` cells
(`nr_elements >= 1`) makes the copy write `N+1 >= 17` entries into a 16-entry
array. All in-tree callers allocate that array on the stack (below), so this
is a stack overwrite reachable from firmware/overlay-controlled DT at probe.
Executed boundary check (`artifacts/tmp-pinctrlfix/bounds.pl`):

```
nr_cells=0 allow writes=1 indices=0..0      (0 is rejected in parse, pre-existing)
nr_cells=1 allow writes=2 indices=0..1
nr_cells=2 allow writes=3 indices=0..2
nr_cells=15 allow writes=16 indices=0..15
nr_cells=16 REJECT -EINVAL
nr_cells=17 REJECT -EINVAL
nr_cells=2147483647 REJECT -EINVAL
```

## 2. Caller audit (all tree-wide callers of the exported API)

`pinctrl_copy_args` has exactly one caller (`pinctrl_parse_index_with_args`,
devicetree.c:432). The exported pair's in-tree callers:

| Caller | Stack arg | args_count check | Timing |
|---|---|---|---|
| `pinctrl-single.c:1026,1030` `pcs_parse_one_pinctrl_entry()` | `struct of_phandle_args pinctrl_spec` (:1026) | `args_count < 2 \|\| > 3` (:1034) | **after** copy |
| `pinctrl-single.c:1152,1158` `pcs_parse_bits_in_pinctrl_entry()` | same (:1152) | `args_count < 3` only (:1162), **no upper bound** | **after** copy |
| `ti/pinctrl-ti-iodelay.c:535,537` `ti_iodelay_dt_node_to_map()` | same (:535) | none in caller; iterator checks `args_count < reg_nr_per_pin` (`:450`) then reads `args[0..2]` | **after** copy |

The preceding `pinctrl_count_index_with_args()` calls return an *element*
count (`size / (cells+1)`), so the callers' `rows <= 0` / `rows < 0` checks
do not bound cells at all. **No caller bounds the copy; every check is
post-copy.** The fix is therefore placed at the copy site (callee), as
defence-in-depth regardless of present/future callers — and, for the
`INT_MAX` case, additionally before the `+1` in
`pinctrl_get_list_and_count()`, without which the copy-site check is
unreachable for that input. With the fix, count callers handle the new
error correctly (`pinctrl-single`: `rows <= 0` → `-EINVAL`;
`ti-iodelay`: `rows < 0` → returned).

## 3. Correct bound (mirror of tree conventions)

Total entries copied (and `args_count`) is `nr_cells + 1`. The exact,
non-off-by-one bound is therefore `nr_cells + 1 > MAX_PHANDLE_ARGS` to
reject, i.e. written pre-increment (to avoid the UB being fixed) as
`nr_cells >= MAX_PHANDLE_ARGS`: `nr_cells == 15` writes exactly 16 entries
(indices 0..15, fits), `16` writes 17 (overflows). In `args_count` terms:
reject `args_count > MAX_PHANDLE_ARGS` (16 entries fit; 17 do not).

Tree convention for the same constant, all returning `-EINVAL`:
`drivers/of/base.c:2261` (`cells > MAX_PHANDLE_ARGS` → `-EINVAL`),
`base.c:1636` (`new_size > MAX_PHANDLE_ARGS` → `-EINVAL`),
`base.c:1483-1485` + `:1446` (bounded copy into `MAX_PHANDLE_ARGS`),
`drivers/of/irq.c:142,299` (`> MAX_PHANDLE_ARGS` → `WARN_ON`).
`__of_parse_phandle_with_args()` (`base.c:1464`) also rejects `index < 0`
with `-EINVAL`, mirrored in the patch's copy-site condition.
Legitimate bindings use 1–2 cells (callers above expect totals of 2–3), so
rejecting `nr_cells >= 16` breaks nothing representable anyway.

## 4. The fix (2 hunks, 1 file, +6/−2)

1. `pinctrl_get_list_and_count()`: reject `*cells_size >= MAX_PHANDLE_ARGS`
   with `-EINVAL` right after the existing `< 0` → `-ENOENT` check, before
   `*cells_size + 1` at :347. (`linux/of.h` already included; `-EINVAL`
   matches this function's existing index-error style.)
2. `pinctrl_copy_args()` (authoritative copy-site defence): validate
   `index < 0 || index >= nr_elem || nr_cells < 0 ||
   nr_cells >= MAX_PHANDLE_ARGS` → `-EINVAL` **before** computing
   `args_count = nr_cells + 1` or copying; the assignment is moved below
   the check. No in-tree caller passes a negative index (loops start at 0),
   but the exported wrapper accepts any `index`, and the old code read
   before `list` for negative values.

Note on scope vs. the task brief ("fix in `pinctrl_copy_args`"): hunk 1 is
not optional duplication — `INT_MAX + 1` UB at :347 precedes the copy, so a
copy-site-only fix would leave F1's stated `INT_MAX` case unfixed. Both
checks use the identical bound and error.

## 5. Patch format

- Mbox `format-patch` style, assembled from an edited scratch copy via
  `git diff --no-index` (paths rewritten to `a/drivers/pinctrl/devicetree.c`).
- `From: Vaibhav Agarwal <contectforbusiness@proton.me>`,
  `Date: Mon, 14 Dec 2026 12:00:00 +0000`,
  `Subject: pinctrl: devicetree: reject #pinctrl-cells overflowing args array`
  (verbatim as prescribed; `git send-email` adds `[PATCH]` itself).
- Prefix justification (cheap check attempted): the local clone is shallow
  with a single unrelated commit (`36727e33d myri10ge: fix arm64 build
  error`), so recent pinctrl titles cannot be sampled locally and no web
  source was available in the hunt; `pinctrl: devicetree:` follows the
  `drivers/pinctrl/` + `devicetree.c` path components of the touched file.
- Body ≤75 cols: overflow mechanism (crafted DT), caller audit, exact-bound
  justification, tree-convention mirrors. **No `Fixes:` tag** — no
  introducing commit is identifiable from a 1-commit shallow tree.
  `Signed-off-by:` only.
- Diffstat (exact, verified against `git diff --no-index --stat/--numstat`
  on the edited copy: 6 insertions, 2 deletions):

```
 drivers/pinctrl/devicetree.c | 8 ++++++--
 1 file changed, 6 insertions(+), 2 deletions(-)
```

## 6. Validation (executed 2026-12-14)

```
$ git -C linux apply --check -v ../patches/pinctrl-copy-args-fix.patch
Checking patch drivers/pinctrl/devicetree.c...     → exit 0

$ (cd linux) D:\MSYS2\usr\bin\perl.exe scripts\checkpatch.pl --strict ../patches/pinctrl-copy-args-fix.patch
total: 0 errors, 0 warnings, 0 checks, 23 lines checked
../patches\pinctrl-copy-args-fix.patch has no obvious style problems and is ready for submission.
```

(checkpatch also prints two harmless perl "uninitialized value
`$maintained_status`" notices at checkpatch.pl:1183 from this environment;
the patch totals above are unaffected.)

```
$ git -C linux send-email --dry-run --from="Vaibhav Agarwal <contectforbusiness@proton.me>" \
      --to=linux-gpio@vger.kernel.org ../patches/pinctrl-copy-args-fix.patch
... Subject: pinctrl: devicetree: reject #pinctrl-cells overflowing args array
... Result: OK                                           → exit 0
```

LF/whitespace: patch is 2672 bytes, CR=0, LF=71, NUL=0; the only lines
>75 cols are the two git-generated `@@` hunk headers; the only
"trailing-space" lines are the 6 mandatory single-space diff-context
markers for blank source lines (checkpatch: 0 warnings, confirming).
Kernel tree untouched: `git -C linux status --porcelain --
drivers/pinctrl/devicetree.c` is empty.

## 7. KUnit feasibility (honest assessment — no harness built, per task)

**Not reachable as a simple unit test; feasible only heavily.**

- `pinctrl_copy_args()` is `static` (devicetree.c:387) with one caller, so a
  KUnit test in another TU cannot call it directly. Testing it would require
  either test code inside `devicetree.c` or going through the exported
  `pinctrl_parse_index_with_args()`.
- The exported path needs a real `device_node` tree: a property list on the
  node (`of_get_property`) and `#pinctrl-cells` on its parent/grandparent
  (`pinctrl_find_cells_size`, :306-309). Fabricating `device_node`/`property`
  objects by hand touches OF internals (`drivers/of/of_private.h`, not a
  public test API); the supported route is an OF overlay FDT via
  `drivers/of/of_kunit_helpers.c` (`of_overlay_fdt_apply_kunit`), which
  requires `CONFIG_OF_OVERLAY` + `CONFIG_OF_EARLY_FLATTREE` and a populated
  `of_root` — often absent under default UML KUnit configs (tests must
  `of_root_kunit_skip()`).
- No existing harness to reuse: there is no pinctrl devicetree KUnit test in
  tree (the only pinctrl test file, `drivers/pinctrl/qcom/tlmm-test.c`, is a
  hardware-in-the-loop module test), and `drivers/of/unittest.c` is a
  boot-time selftest (`CONFIG_OF_UNITTEST`), not KUnit.

Verdict: a regression test is *possible* via the exported API + overlay DT
with the OF KUnit helpers, but it is a substantial harness (embedded .dtbo,
config plumbing, root-node conditions) disproportionate to a 6-line bounds
check, and refactoring/exporting the static helper just for testing is not
justified here. The deterministic proof route remains the hunt's: QEMU/UML
with a crafted DTB (`#pinctrl-cells = <64>`, long `pinctrl-single,pins`)
under KASAN (stack-buffer-overflow pre-fix, `-EINVAL` post-fix). No harness
was built, per instructions — patch only.

## 8. Residual notes

- Duplicate status remains **UNVERIFIED** (inherited from the hunt: lore /
  PatchWork / syzbot unreachable there); re-check before actual submission.
- Proof (QEMU+KASAN) was not executed (build/run prohibited for this task);
  validation above is apply/checkpatch/send-email/whitespace only.
- Random note: this session's local `git send-email` config initially
  overrode the envelope `From:` in dry-run; with explicit `--from` the
  dry-run log shows the patch's author identity correctly. Patch file
  itself is unaffected.
