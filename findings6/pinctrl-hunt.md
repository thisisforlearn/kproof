# kproof — pinctrl core hunt (BUG HUNTER)

- Date: 2026-12-14. Kernel (read-only): `D:\bugs-in-linux\linux`,
  HEAD `36727e33dc6a7655d52370afb22696a0b418d70c` (2026-12-07, shallow clone, 1 commit — no local history/blame available).
- Scope honoured (exclusive): `drivers/pinctrl/core.c`, `drivers/pinctrl/pinmux.c`,
  `drivers/pinctrl/pinconf.c`, and devicetree glue. **Name correction:** there is no
  `pinctrl-devicetree.c`; the file is `drivers/pinctrl/devicetree.c` (439 lines). Hunted that.
- Method: full read of all four files; every finalist below was re-read at the cited lines
  after drafting. No kernel files modified, no build/run (per task constraints); proof routes
  are described for the parent session to execute.
- Scoring: /5 overall = code confidence × reachability/impact × proof feasibility.

## Duplicate gate (HARD GATE) — status for ALL finalists: UNVERIFIED

Attempted per finalist (exact identifiers: `pinctrl_copy_args` / `pinctrl_parse_index_with_args`,
`pinctrl_gpioranges_show`, `pinmux_can_be_used_for_gpio`+`mux_setting`, `find_pinctrl`+`kref_get`,
`pinconf_groups_show`, `pinctrl_register_one_pin`+`dynamic_name`):

- `websearch` tool: HTTP 402 on every query. **Unreachable.**
- `lore.kernel.org/all/?q=...`, `patchwork.kernel.org` (list and `/api/patches/`), `git.kernel.org` cgit:
  all return the Anubis bot wall ("Making sure you're not a bot!"). **Unreachable.**
- DuckDuckGo HTML: bot challenge. Bing `site:lore.kernel.org` / `site:patchwork.kernel.org` queries:
  only irrelevant results, no lore/patchwork hit evidenced.
- Real-browser (`browse`): `connected:false, pairingState:"paired-offline"` — cannot drive lore.
- syzbot (`syzkaller.appspot.com/search?q=pinctrl+gpio-ranges`): returned the unfiltered dashboard;
  the query was evidently ignored and no pinctrl bug was evidenced in the returned page.

No duplicate was confirmed, but also **none can be ruled out**. Every finalist is therefore
marked **UNVERIFIED (duplicate search unreachable)** and must be re-checked on lore/PatchWork/syzbot
before submission. None were dropped on duplicate grounds (no dupe was actually found).

## Ranking

| # | ID | File:line | Bug | Score |
|---|----|-----------|-----|-------|
| 1 | DTREE-1 | `devicetree.c:342-347,396,401-404` | `#pinctrl-cells` ≥16 → stack overflow of `of_phandle_args.args[16]`; `INT_MAX+1` UB | 4/5 |
| 2 | RANGES-1 | `core.c:1871-1878` (+1875,1883-1885) | debugfs `gpio-ranges`: `npins==0` with `pins!=NULL` → OOB read loop; end-value underflow/overflow-prone arithmetic | 3/5 |
| 3 | PINMUX-1 | `pinmux.c:99-103,138-147` | `desc->mux_setting` read **outside** `mux_lock`, dereferenced inside → UAF race vs clear+free of setting | 3/5 |
| 4 | CORE-1 | `core.c:1079-1092,1196-1200` | `find_pinctrl()` drops `pinctrl_list_mutex` before `kref_get()` in caller → UAF/resurrection race | 3/5 |
| 5 | PINCONF-1 | `pinconf.c:347-372` | `pinconf_groups_show()` takes no lock (all sibling shows do) → race with generic group removal/free | 2/5 |
| 6 | LEAK-1 | `core.c:233-245,251-253` | `pinctrl_register_one_pin()`: dynamically allocated pin name leaked when `radix_tree_insert()` fails | 2/5 |

---

## 1. DTREE-1 — stack buffer overflow via oversized `#pinctrl-cells` (4/5) — UNVERIFIED dup

**Where (re-read confirmed):**
- `drivers/pinctrl/devicetree.c:342-347` — `cells_size` taken from DT `#pinctrl-cells`, then
  `*nr_elements = (size / sizeof(**list)) / (*cells_size + 1);`
- `drivers/pinctrl/devicetree.c:396,401,403-404` — `out_args->args_count = nr_cells + 1;` …
  `for (i = 0; i < nr_cells + 1; i++) out_args->args[i] = be32_to_cpup(list++);`
- `drivers/pinctrl/devicetree.c:420-433` — `pinctrl_parse_index_with_args()` only rejects `!nr_cells`; no upper bound.
- Destination: `include/linux/of.h:70-74` `args[MAX_PHANDLE_ARGS]`, `MAX_PHANDLE_ARGS == 16`
  (`include/linux/fwnode.h:100`). Callers allocate it **on the stack**:
  `pinctrl-single.c:1026` (+`:1030` parse, args_count sanity check only at `:1034`, i.e. after the overflow)
  and `ti/pinctrl-ti-iodelay.c:535,537`.

**Bug:** `#pinctrl-cells = N` with `N >= 16` and a property holding at least `N+1` u32s makes
`nr_elements >= 1`, so `pinctrl_copy_args()` writes `N+1` entries into a 16-entry stack array.
`N = INT_MAX` additionally makes `*cells_size + 1` (line 347, also 396/401/403) signed-overflow UB.
A negative `index` is likewise only checked as `index >= nr_elem` (line 398) — worth fixing in the same patch.

**Reachability:** `pinctrl_parse_index_with_args()`/`pinctrl_count_index_with_args()` are
`EXPORT_SYMBOL_GPL` and used during DT parsing of `pinctrl-single,pins` / `pinctrl-pin-array`.
Exploitation needs a crafted DTB/overlay (`#pinctrl-cells` on the controller/parent node plus a
long pins property) — i.e. firmware/overlay-controlled input, root-gated in practice, which is
also why this class is routinely fixed upstream as hardening rather than CVE material.
Legitimate bindings use 1–2 cells, so rejecting `>= MAX_PHANDLE_ARGS` breaks nothing.

**Suggested fix (not applied):** in `pinctrl_get_list_and_count()` after line 344 reject
`*cells_size >= MAX_PHANDLE_ARGS` (index cell makes it `+1`); defence-in-depth in
`pinctrl_copy_args()`: `if (index < 0 || index >= nr_elem || nr_cells < 0 || nr_cells >= MAX_PHANDLE_ARGS) return -EINVAL;`
(compare before `+1` to avoid the overflow). `linux/of.h` is already included.

**Proof feasibility (4/5):** QEMU with a pinctrl-single node, `#pinctrl-cells = <64>` and a
65-cell `pinctrl-single,pins` property, KASAN on → stack-buffer-overflow report in
`pinctrl_copy_args`. Deterministic, no race needed.

## 2. RANGES-1 — debugfs `gpio-ranges` OOB read when `npins == 0` (3/5) — UNVERIFIED dup

**Where (re-read confirmed):** `drivers/pinctrl/core.c:1871-1878`
```c
if (range->pins) {
    int a;
    seq_printf(s, "... GPIOS [%u - %u] PINS {", ..., range->base, (range->base + range->npins - 1));
    for (a = 0; a < range->npins - 1; a++)            /* npins is unsigned int */
        seq_printf(s, "%u, ", range->pins[a]);
    seq_printf(s, "%u}\n", range->pins[a]);
}
```
`struct pinctrl_gpio_range` (`include/linux/pinctrl/pinctrl.h:79-88`): `base/pin_base/npins` are
`unsigned int`, `pins` is `unsigned int const *`. `pinctrl_add_gpio_range()` (`core.c:427-434`)
performs **no validation**.

**Bug:** `npins == 0` + `pins != NULL` ⇒ `range->npins - 1` wraps to `UINT_MAX`; the loop reads
`pins[0..]` unbounded until it faults, and the trailing `pins[a]` is itself OOB. The linear
branch (`:1881-1885`) only misprints (`base + 0 - 1` underflow). Related overflow-prone end
computations in the same file: `core.c:315-316` (`range->base + range->npins`), `:354-355`,
`:500-501`, `:1774` — all should use subtraction form (`x - base < npins`).

**Reachability:** a range with `pins != NULL, npins == 0` is producible without any core change:
`gpiochip_add_pingroup_range()` (`drivers/gpio/gpiolib.c:2542-2550`, traced for reachability only)
copies `pins/num_pins` straight from `pinctrl_get_group_pins()` into a range and registers it.
A driver whose group has zero pins (e.g. generic group added with `num_pins == 0`, accepted by
`pinctrl_generic_add_group()` at `core.c:656-684`) therefore reaches the debugfs loop; reading
`/sys/kernel/debug/pinctrl/<dev>/gpio-ranges` (root) then walks off the array. Confidence is
high on the code path; the weak link is finding a stock driver/DT combination that yields a
zero-pin group, hence reachability 2–3.

**Suggested fix:** guard `npins == 0` in `pinctrl_gpioranges_show()` (print empty `{}`/`[ ]` and
continue); ideally also reject/ignore zero-length ranges in `pinctrl_add_gpio_range()` and convert
the match/end tests listed above to subtraction form.

**Proof feasibility (3/5):** needs a harness driver/test module registering an empty generic
group + `gpiochip_add_pingroup_range()`, then `cat` the debugfs file under KASAN. Straightforward
in UML/QEMU once such a test pinctrl exists; no stock-hardware repro identified.

## 3. PINMUX-1 — `mux_setting` read outside `mux_lock` (UAF race) (3/5) — UNVERIFIED dup

**Where (re-read confirmed):**
- `drivers/pinctrl/pinmux.c:99-103` (`pinmux_can_be_used_for_gpio`):
  `mux_setting = desc->mux_setting;` **then** `guard(mutex)(&desc->mux_lock);` …
  `ops->function_is_gpio(pctldev, mux_setting->func);`
- `drivers/pinctrl/pinmux.c:138,143-147` (`pin_request`): same pattern — pointer saved at `:138`,
  dereferenced (`mux_setting->func`) inside `scoped_guard` at `:146-147`.

`desc->mux_setting` points into a heap `struct pinctrl_setting` (`&(setting->data.mux)`, set at
`pinmux.c:488-489`). It is cleared under `mux_lock` in `pin_free()` (`:263-265`) and the setting
is then freed by `pinctrl_free()` (`core.c:1234-1235`, after `pinmux_disable_setting()` at
`core.c:1211-1214`) — neither path takes `desc->mux_lock` for the *free*, and the reader's
saved pointer is not revalidated after acquiring the lock.

**Bug:** thread A reads `mux_setting` (unlocked, `:99/:138`), thread B disables the setting
(clears the field) and frees it; A then takes `mux_lock` and dereferences the dangling pointer
at `:103/:147`. Every other site in this file reads the field *inside* the guard
(`pinmux_disable_setting:552-553`, `pinmux_pins_show:650-682`, enable `:488-489`) — these two
reads are the outliers, consistent with a `guard()/scoped_guard()` conversion oversight.

**Reachability:** `pinmux_can_be_used_for_gpio()` is called under `pctldev->mutex`
(`core.c:792-799`), but `pinctrl_commit_state()`/`pinctrl_free()` do not take `pctldev->mutex`
before clearing+freeing, so a consumer device being removed/put concurrently with a GPIO
request on the same controller (different devices, same controller) opens the window.
`pin_request()` is reachable from both mux-enable and GPIO-request paths.

**Suggested fix:** move the read inside the guard in both functions and drop the local:
`guard(mutex)(&desc->mux_lock); if (desc->mux_setting && ops->function_is_gpio) ... desc->mux_setting->func;`
(and analogously inside the `scoped_guard` block in `pin_request()`).

**Proof feasibility (2/5):** race is real but narrow; repro needs concurrent
`pinctrl_put()`/state-disable vs GPIO request under KASAN/KCSAN with stress. Code-audit proof
is strong; runtime proof is the weak part.

## 4. CORE-1 — `kref_get()` after dropping the list lock (3/5) — UNVERIFIED dup

**Where (re-read confirmed):**
- `drivers/pinctrl/core.c:1079-1092` — `find_pinctrl()` finds `p`, **unlocks** `pinctrl_list_mutex`, returns `p`.
- `drivers/pinctrl/core.c:1196-1200` — sole caller `pinctrl_get()` then does `kref_get(&p->users);`
- `drivers/pinctrl/core.c:1230-1246` — `pinctrl_free()` holds the *same* mutex for its entire
  free of `p`, and `pinctrl_release()` (`:1253-1258`) reaches it via the last `kref_put`.

**Bug:** between the unlock in `find_pinctrl()` and `kref_get()` in `pinctrl_get()`, a concurrent
`pinctrl_put()` dropping the last reference frees `p`; `kref_get()` then touches freed memory
(UAF / resurrecting a dead object). The lock already being held during `pinctrl_free()` makes
the fix trivially safe: increment the kref **inside** `find_pinctrl()` while still holding
`pinctrl_list_mutex`, and remove the caller's `kref_get()`. `find_pinctrl()` is `static` with
exactly one caller (verified by grep), so the contract change is safe.

**Reachability:** needs concurrent `pinctrl_get(dev)` vs final `pinctrl_put()` for the same
device — plausible with threaded drivers calling `pinctrl_get()` during teardown, but correct
callers normally keep the device alive, hence reachability 2. Severity if hit: UAF in core.

**Proof feasibility (2/5):** KCSAN/KASAN stress repro is possible in principle (two threads,
get vs put loop) but the window is a few instructions; expect audit-led submission.

## 5. PINCONF-1 — `pinconf_groups_show()` holds no lock (2/5) — UNVERIFIED dup

**Where (re-read confirmed):**
- `drivers/pinctrl/pinconf.c:347-372` — `pinconf_groups_show()` iterates
  `get_groups_count`/`get_group_name`/`pinconf_dump_group()` with **no mutex at all**.
- Contrasts: sibling `pinconf_pins_show()` locks at `pinconf.c:312`; core
  `pinctrl_groups_show()` locks at `core.c:1815`; `pinmux_functions_show()` locks at `pinmux.c:586`;
  `pinctrl_groups_show` in core is the model.

Generic groups are freed immediately on removal: `pinctrl_generic_remove_group()`
(`core.c:704-707`) does `radix_tree_delete` + `devm_kfree(group)`. The show path dereferences
`group->grp.name` (via `pinctrl_generic_get_group_name`, `core.c:564-570`) and dumps per-group
config at `pinconf.c:363-366`.

**Caveat (why only 2/5):** generic add/remove docs say "caller must take care of locking"
(`core.c:654,687-692`) and in-tree DT-parse callers hold *driver* mutexes (e.g.
`pinctrl-rzg2l.c:1046-1066`), not `pctldev->mutex`. Adding `pctldev->mutex` here aligns this
show with every sibling show and with `core.c:1815`, but cannot by itself serialize against a
remover holding only a driver lock. A maintainer may still take the consistency fix; expect
discussion. Concurrent debugfs read during probe-error group removal is the trigger scenario.

**Suggested fix:** `mutex_lock(&pctldev->mutex)` around the body of `pinconf_groups_show()`,
mirroring `pinconf_pins_show()`.

**Proof feasibility (2/5):** race repro needs simultaneous debugfs read + failing DT parse that
removes a group; KASAN slab-use-after-free expected but timing-dependent.

## 6. LEAK-1 — dynamic pin name leaked on radix-insert failure (2/5) — UNVERIFIED dup

**Where (re-read confirmed):** `drivers/pinctrl/core.c:233-245,251-253`
```c
pindesc->name = kasprintf(GFP_KERNEL, "PIN%u", pin->number);   /* :233, anonymous pins */
pindesc->dynamic_name = true;                                   /* :238 */
error = radix_tree_insert(&pctldev->pin_desc_tree, pin->number, pindesc);
if (error) goto failed;                                          /* :243-245 */
failed:
    kfree(pindesc);                                              /* :252 — name NOT freed */
```
`pinctrl_free_pindescs()` (`core.c:199-200`) shows the correct conditional free
(`if (pindesc->dynamic_name) kfree(pindesc->name);`) — the new-pin error path lacks it.
(The free must stay conditional: for named pins `pindesc->name` is a driver-owned static string.)

**Impact:** one small string per failed insert (ENOMEM in radix insertion; duplicate-pin
`EEXIST` is pre-checked at `:212-217` so not the trigger). Repeated failed probe attempts leak
repeatedly; `pinctrl_init_controller()`'s own cleanup (`core.c:2185-2191`) calls
`pinctrl_free_pindescs()` over the whole table, but the failed descriptor is already gone from
the tree by then, so nothing reclaims its name. Small but undeniable; one-line class of fix a
maintainer accepts without argument.

**Suggested fix:** in `failed:` add `if (pindesc->dynamic_name) kfree(pindesc->name);` before `kfree(pindesc);`
(NULL name on the kasprintf-failure path makes this safe as well).

**Proof feasibility (2/5):** needs fault injection targeted at the insert allocation
(`CONFIG_FAILSLAB` scoped to the probe) + kmemleak; deterministic to construct, fiddly to aim.

---

## Investigated and rejected (not finalists)

- **`dt_free_map` NULL leak (`devicetree.c:40-47`)**: if `pctldev` exists but `ops->dt_free_map`
  is NULL, core frees only `dev_name`s and not `map`. The sole in-tree
  `dt_node_to_map`-without-`dt_free_map` driver is `ti/pinctrl-ti-iodelay.c`, whose map/group/pins/cfg
  are all `devm_*` (freed at device detach) — intentional, no permanent leak. Rejected.
- **`dt_to_map_one_config()` `num_maps==0` leak (`devicetree.c:175-184`)**: generic helper sets
  `*map=NULL` when no maps are produced (`pinconf-generic.c:527-528`); no in-tree path found that
  returns success + 0 maps + a live allocation. Rejected.
- **`pinconf_show_setting()` NULL `desc` deref (`pinconf.c:270-273`)**: `desc` is unchecked, but a
  valid setting's pin was verified present at map time (`pinconf_map_to_setting`, `pinconf.c:117-124`);
  the descriptor only disappears with the whole `pctldev`, at which point `setting->pctldev` is
  already dangling — the NULL deref is not independently reachable in a sane lifetime. Rejected.
- **`pinmux_select_write()` takes no `pctldev->mutex` (`pinmux.c:720-793`)**: conspicuous vs the
  show paths, and it calls `set_mux()` directly (a root-only debugfs poke, `0200`, created only
  when `pmxops` exists). Locking contract for `set_mux` (core callers in
  `pinmux_enable_setting()` also don't take `pctldev->mutex`) is too ambiguous to claim a clean
  mergeable bug. Rejected as finalist; worth a maintainer question only.
- **GPIO-owner overwrite leak (`pinmux.c:167-168`)**: a second `gpio_range` request with
  `gpio_ok==true` overwrites `desc->gpio_owner`, leaking the first `kasprintf` owner
  (`pinmux_request_gpio:298`). gpiolib line-request exclusivity prevents double request in
  correct stacks. Rejected.
- **`pinmux_enable_setting()` error path clearing foreign `mux_setting`
  (`pinmux.c:500-507`)**: unconditional `NULL` clear can clobber another setting's record when a
  pin is shared (`mux_usecount>1`), which later breaks `pinmux_disable_setting()`'s `is_equal`
  check (`:552-556`). Real bookkeeping smell, but reaching it needs shared-pin +
  `set_mux()` failure across handles; not confident enough vs the cleaner PINMUX-1. Parked.
- **`pinctrl_find_cells_size()` NULL-parent deref (`devicetree.c:306-312`)**: only if `np` itself
  is the root/detached (parent NULL); in-tree callers pass controller/config children. Rejected.
- **Generic remove-middle-group selector reuse (`core.c:694-711`, `pinmux.c:981-998`)**:
  `num_groups--` on removing a non-last group makes the highest group invisible and the next
  `radix_tree_insert` collide. In-tree callers remove only the just-added (last) group or all
  groups, so this is an API-contract wart, not a reachable bug. Rejected.
- **`of_node_get`/`of_get_next_parent` walk (`devicetree.c:127-160`)**: refcounting verified
  correct against `of_get_next_parent()` semantics (`drivers/of/base.c:667-690`). Rejected.
- **`err_set_mux`/`pin_request` module-refcount pairing (`pinmux.c:167-220,500-513`)**: traced
  `try_module_get`/`module_put` and usecount up/down on all paths including the
  `usecount>1` early return — balanced. Rejected.

## Notes for parent session

- No builds/runs were performed (task constraint). Suggested proof order: DTREE-1 (QEMU+KASAN,
  deterministic) → LEAK-1 (failslab+kmemleak) → RANGES-1 (needs test pinctrl) → races
  PINMUX-1/CORE-1/PINCONF-1 (audit-led, KCSAN stress).
- Before any submission: redo the lore/PatchWork/syzbot duplicate search in a real browser —
  all finalists above are UNVERIFIED solely because those services were unreachable here.
- Tree hygiene: the only file written by this hunt is this report; the empty scratch dir
  `artifacts/tmp-w6-pinctrl/` was created and removed; `git diff` on the four scoped kernel
  files is empty (pre-existing unrelated modifications elsewhere in the checkout untouched).
