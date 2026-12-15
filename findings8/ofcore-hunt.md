# Wave 8 — devicetree core hunt (`drivers/of/base.c`, `fdt.c`, `address.c`, `irq.c`, `overlay.c`)

- Date: 2026-12-15. Kernel tree (read-only): `D:\bugs-in-linux\linux`,
  commit `36727e33dc6a7655d52370afb22696a0b418d70c` (shallow, 2026-12-07),
  Makefile claims 7.4.0-rc6. No kernel file modified, nothing built or run.
- Scope honored: only the five core files above. `property.c`, `dynamic.c`,
  `unittest.c`, `fdt_address.c`, etc. were read only to confirm ownership/API
  contracts. Findings6 pinctrl DT-consumer work is a distinct area and is
  not re-reported (its `fix-pinctrl-patch.md` cites the *presence* of the
  `cells > MAX_PHANDLE_ARGS` guard at old `base.c:2261` and the `irq.c`
  checks as the pattern to copy — findings 1–3 below are places that
  pattern is missing or defeatable).
- Every line citation was re-read at its final location before writing.

## Duplicate gate (HARD GATE) — UNVERIFIED for all findings

Searched 2026-12-15; all legitimate portals were blocked, so no finding can
be certified unsubmitted:

- `websearch` (lore/PatchWork/syzbot queries): HTTP 402.
- `https://lore.kernel.org/all/?q=of_parse_phandle_with_args_map+...` via
  fetch: Anubis bot-wall ("Making sure you're not a bot!").
- `https://patchwork.kernel.org/api/search/?q=...` via fetch: same Anubis wall.
- DuckDuckGo HTML search: bot challenge page.
- syzbot dashboard (`syzkaller.appspot.com/dashboards`) fetches, but offers
  no usable title/text search through this interface; no syzbot match is
  claimed either way.

Internal project search (grep over `findings/` … `findings7/` for
`of_parse_phandle|unflatten|of_irq_parse|of_overlay`): only the wave-6
pinctrl items above; no prior of-core hunt. **Before any submission, redo
lore/PatchWork/syzbot searches for the function names below and drop any
finding that turns out submitted.** Scores below assume no duplicate is
found; they are code-inspection scores, not runtime-confirmed repros
(building/running was out of bounds for this hunt).

## Proof feasibility, honestly (applies to all findings)

- **x86 QEMU `-dtb`: not feasible.** The x86 boot protocol has no DTB
  handoff and x86 does not call `unflatten_device_tree()` /
  `CONFIG_OF_EARLY_FLATTREE`; QEMU `-dtb` on x86 is ignored for the kernel
  proper. OF unflatten requires a DT-capable arch.
- **arm64 `virt` QEMU `-dtb`: feasible.** arm64 (and riscv `virt`) boot
  directly from a passed DTB, so crafted-DTB triggers for findings 1–5 are
  reachable on a stock arm64 kernel once a suitable consumer driver probes
  (or via OF unittest/KUnit synthetic trees in a test patch).
- Unprivileged-inside-the-guest trigger is *not* claimed: these are
  firmware/bootloader-supplied-DTB robustness bugs. The kernel's own
  precedent (existing `MAX_PHANDLE_ARGS`/`OF_CHECK_*` guards) is to reject
  malformed cell counts rather than corrupt memory, which is the
  mergeability argument for findings 1–4.

---

## Finding 1 — `of_irq_parse_one()` writes past `args[MAX_PHANDLE_ARGS]` for large `#interrupt-cells` — 4/5

**Location:** `drivers/of/irq.c:461-475` (re-read confirmed).

```c
461  if (!p || of_property_read_u32(p, "#interrupt-cells", &intsize))
462      return -EINVAL;
...
467  out_irq->np = p;
468  out_irq->args_count = intsize;
469  for (i = 0; i < intsize; i++) {
470      res = of_property_read_u32_index(device, "interrupts",
471                      (index * intsize) + i,
472                      out_irq->args + i);
473      if (res)
474          return res;
475  }
```

`intsize` (u32 from the interrupt-parent's `#interrupt-cells`) is never
checked against `MAX_PHANDLE_ARGS` (=16, `include/linux/of.h:70`,
`NR_FWNODE_REFERENCE_ARGS` in `include/linux/fwnode.h:100`) before writing
`out_irq->args[i]`. The only bound is the property length, enforced
indirectly per-iteration by `of_property_read_u32_index()` succeeding.
`struct of_phandle_args` is typically a stack local in callers
(`of_irq_get()`, `irq_of_parse_and_map()`), so this is a stack buffer
overflow with attacker-controlled cell values.

Trigger sketch (no `interrupts-extended`, so the `else` branch runs):

```dts
intc: interrupt-controller { #interrupt-cells = <32>; interrupt-controller; };
dev  { interrupt-parent = <&intc>; interrupts = <0 0 0 ... (32 cells)>; };
```

`#interrupt-cells = <17>` already suffices (no integer wrap needed; the
loop also has an `(index * intsize) + i` overflow for large index/intsize,
fixed by the same guard).

Fix: after line 461, `if (intsize > MAX_PHANDLE_ARGS) return -EINVAL;`
(the `__free(device_node) *p` at line 430 releases `p` on that path).

Proof: arm64 virt, `-dtb` with the above on any node whose driver calls
`platform_get_irq`/`of_irq_get` (most platform drivers do); expect
stack-protector/KASAN report or corruption in the `irq.c` frame. This is
the most reachable overflow of the set — `of_irq_get` is called by
essentially every OF platform driver at probe.

## Finding 2 — `of_parse_phandle_with_args_map()` re-reads `#*-cells` unchecked and overflows stack `initial_match_array` — 4/5

**Location:** `drivers/of/base.c:1586-1592`, with sibling OOB uses at
`base.c:1614-1615` (`match_array[i]`, `mask[i]`) and `base.c:1664-1666`
(`pass[i]`), on arrays sized `MAX_PHANDLE_ARGS` (`base.c:1564-1568`).

```c
1586  ret = of_property_read_u32(cur, cells_name, &list_size);
1587  if (ret < 0)
1588      goto put;
1590  /* Precalculate the match array - this simplifies match loop */
1591  for (i = 0; i < list_size; i++)
1592      initial_match_array[i] = cpu_to_be32(out_args->args[i]);
```

`list_size` is a fresh u32 from the provider's `#<stem>-cells` with no
`> MAX_PHANDLE_ARGS` check — unlike `new_size` in the *same function*
(`base.c:1636-1640`) and unlike `cells` in `of_map_id()` (`base.c:2261`).
The preceding `__of_parse_phandle_with_args()` does not save it: the
iterator checks the args fit in the *property* (`base.c:1410`,
`it->cur + count > it->list_end`), and `of_phandle_iterator_args()`
silently caps the copy to 16 with a `WARN_ON` (`base.c:1446-1447`), so a
provider declaring e.g. `#clock-cells = <32>` with a 32-cell `clocks`
list parses "successfully", then line 1591 writes 32 entries into a
16-entry stack array (and reads `out_args->args[16..31]` OOB). The
overflow happens even if the provider has no `-map` property at all,
before the loop at line 1595. Real in-tree callers that probe from DT:
`drivers/clk/clk.c:5326` (`clocks`/`clock`), `drivers/pwm/core.c:1797`,
`drivers/gpio/gpiolib-of.c:431`, `drivers/clk/clk-conf.c:28,50,124`.

Fix: after line 1586, `if (list_size > MAX_PHANDLE_ARGS) { ret = -EINVAL; goto put; }`
(`put:` at 1679 already releases `cur`). Note a `WARN_ON` splat from
`of_phandle_iterator_args()` should already appear in dmesg before the
corruption — a cheap observable even without KASAN stack instrumentation.

Proof: arm64 virt `-dtb`: a probed device with
`clocks = <&prov 0 … 0>` (32 cells) and `prov` node `#clock-cells = <32>`.

## Finding 3 — u32 wrap defeats the `addrsize + intsize > MAX_PHANDLE_ARGS` guards in `irq.c` — 3/5

**Locations:** `drivers/of/irq.c:142-154` (`of_irq_parse_imap_parent()`)
and the identical pattern at `drivers/of/irq.c:299-308`
(`of_irq_parse_raw()`). Re-read confirmed.

```c
110  u32 intsize, addrsize;
...
142  if (WARN_ON(addrsize + intsize > MAX_PHANDLE_ARGS)
143      || (len < (addrsize + intsize))) {
...
150  imap += addrsize + intsize;
153  for (int i = 0; i < intsize; i++)
154      out_irq->args[i] = be32_to_cpup(imap - intsize + i);
```

Both operands are u32 read from `#interrupt-cells`/`#address-cells`;
their sum wraps modulo 2³². With e.g. `#address-cells = <0xFFFFFFE0>`,
`#interrupt-cells = <32>`, the sum is 0: the WARN check and the
`len < sum` check both pass, `imap += 0`, and the loop writes 32 entries
into `args[16]` while reading 32 cells *backwards* from `imap`. In
`of_irq_parse_raw()` the same wrap lets `addrsize` (from an ancestor's
`#address-cells`, line 294) drive unbounded writes to
`initial_match_array[addrsize + i]` at line 305-306. Reachable via a
crafted `interrupt-map` entry: `of_irq_parse_raw()` calls
`of_irq_parse_imap_parent()` (line 364) before/regardless of match outcome.

Fix: validate each operand (`addrsize > MAX_PHANDLE_ARGS || intsize >
MAX_PHANDLE_ARGS || check_add_overflow(...)`) or compute the sum in u64,
at both sites. Note `of_irq_parse_one()`'s own path (finding 1) is fixed
independently; this finding is the guard-defeat in the map parsers.

Proof: arm64 virt `-dtb` with an interrupt-map whose target parent carries
the wrap values above; setup is heavier than finding 1 (needs the
interrupt-map walk to reach the entry), hence 3/5 despite the write
overflow.

## Finding 4 — `of_pci_range_parser_one()` signed overflow of `pna + na + ns` with huge `#size-cells` leads to wild `of_read_number()` — 3/5

**Locations:** `drivers/of/address.c:762,772-775` (init accepts any
`ns > 0`), `address.c:803` (`int np = parser->pna + na + ns;`),
`address.c:809` (bounds check), `address.c:826` (wild read).

`OF_CHECK_COUNTS(na, ns)` (`drivers/of/of_private.h:196`) checks only
`na` ∈ [1,4] and `ns > 0` — no upper bound on `ns`, which is the u32
`#size-cells` cast to `int` (`of_bus_n_size_cells()`, `base.c:139-155`).
With `#size-cells = <0x7fffffff>` on a node with a normal short `ranges`
property, `np` at line 803 overflows signed int (UB; wraps negative in
practice), the check `parser->range + np > parser->end` at line 809
passes (pointer moves backwards), and line 826
`of_read_number(parser->range + parser->pna + na, ns)` reads up to
2³¹−1 cells past the property — KASAN slab-out-of-bounds / crash.
The same unchecked-sum pattern exists in `of_translate_one()`
(`address.c:462`, `rone = na + pna + ns`).

Fix: use checked arithmetic for the stride (`check_add_overflow` in
`parser_init()`/`of_pci_range_parser_one()`, reject on overflow) rather
than inventing a semantic cap on `#size-cells`; apply the same to `rone`
in `of_translate_one()`. A libfdt-style "entry size must be sane" cap is
an alternative maintainers may prefer.

Proof: arm64 virt `-dtb`: PCI host bridge (or any `of_pci_range_parser_init`
consumer) node with `#size-cells = <0x7fffffff>` and a one-entry `ranges`;
expect KASAN OOB read in `of_read_number` from
`of_pci_range_parser_one()+0x…`. Read-only overflow (crash/DoS, no write),
hence 3/5. x86 QEMU `-dtb` not applicable (see feasibility note).

## Finding 5 — `of_flat_dt_get_addr_size_prop()` divides by zero when root `#*-cells` sum to 0 — 2/5

**Locations:** `drivers/of/fdt.c:631,634,639` (helper),
`fdt.c:1013-1021` (`early_init_dt_scan_root()` accepts any u32s),
with the consequence at `fdt.c:910-921` (empty usable-memory-range still
calls `memblock_cap_memory_range(0, 0)`).

```c
631  int len, elen = (dt_root_addr_cells + dt_root_size_cells) * sizeof(__be32);
634  if (!prop || len % elen) {
```

`early_init_dt_scan_root()` stores root `#address-cells`/`#size-cells`
verbatim (also discarding the property length, so a <4-byte property is
read as be32). A crafted DTB with both cells = 0 (or an empty
`linux,usable-memory-range` property, giving `entries == 0` at
`fdt.c:905-910`) reaches `len % 0`. On arm64, integer division by zero
returns 0 rather than trapping, so the practical effect is `entries = 0`
→ no memory nodes recognized / `memblock_cap_memory_range(0,0)` → boot
failure; on trapping arches it is a `#DE`/panic in early boot.
Reachable pre-unflatten via `early_init_dt_scan_memory()` /
`early_init_dt_check_for_usable_mem_range()` on a `-dtb`-booted arm64
kernel.

Fix: `if (!prop || !elen || len % elen)` in the helper (single choke
point), optionally sanity-check root cells in `early_init_dt_scan_root()`
and return early in `early_init_dt_check_for_usable_mem_range()` when
`len == 0`. Weakest of the set: a 0/0 root is spec-invalid firmware data,
and the arm64 symptom is a boot failure indistinguishable from "no valid
memory node", hence 2/5.

## Finding 6 (low, OOM-only) — overlay node leak when `of_changeset_attach_node()` fails — 2/5

**Location:** `drivers/of/overlay.c:451-453` (re-read confirmed).

```c
451  ret = of_changeset_attach_node(&ovcs->cset, tchild);
452  if (ret)
453      return ret;
```

`tchild` from `__of_node_dup()` (one creator reference; see
`drivers/of/dynamic.c:463-479`) is leaked on this path: the changeset
entry was not created (`of_changeset_action()` only fails on the entry
allocation, `dynamic.c:922-924`), so `free_overlay_changeset()` will never
put it. Contrast `add_changeset_property()` which frees `new_prop` on
error (`overlay.c:380-381`), and the success path's balancing
`of_node_put(tchild)` at line 459. Trigger requires ENOMEM in
`of_changeset_action()` during overlay apply (fault injection territory);
fix is one line (`of_node_put(tchild);` before `return ret;`).
No overlay UAF was confirmed: the `dup_and_fixup_symbol_prop()` pointer
compare after `of_node_put()` (`overlay.c:235-244`) is safe in practice
because the detached overlay tree is owned by `overlay_mem` for the whole
apply under `of_mutex`, though it is fragile style. Hence 2/5 and
presented last.

---

## Rejected / examined-clean (brief)

- `of_phandle_iterator_next()` (`base.c:1410`): property-length check is
  present and correct for sane counts; the map-path bug (finding 2) is
  the *re-read* in the caller, not the iterator.
- `of_map_id()` (`base.c:2261-2266`): correctly rejects
  `cells > MAX_PHANDLE_ARGS`; cited as the model fix.
- `unflatten_dt_nodes()` depth handling (`fdt.c:302-310`): `nps[]` writes
  are bounded by the `FDT_MAX_DEPTH` WARN-continue; no OOB confirmed.
  Short `phandle` properties are read as be32 without a length check
  (`fdt.c:138-149`) but stay inside the FDT allocation in practice —
  not reported as a standalone finding.
- `__of_translate_address()` refcounting (`address.c:496-583`): the
  `__free()`/`no_free_ptr` host-transfer at line 553 balances; only the
  stride-overflow of finding 4 was confirmed there.
- Overlay notify-state leak-by-design in `free_overlay_changeset()`
  (`overlay.c:898-902`) is documented behavior (caller must
  `of_overlay_remove()`), not a bug.

## Suggested submission order

Findings 1 and 2 first (one-line guards, clearest code proof, most
reachable). Finding 3 can ride along as "make the existing guards
overflow-safe" in the same series. Finding 4 needs the maintainers'
preference between checked arithmetic vs. a size-cells cap. Findings 5–6
are optional cleanups. **All subject to the UNVERIFIED duplicate gate
above being re-run successfully before posting.**
