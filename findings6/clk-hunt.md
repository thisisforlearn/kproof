# clk core bug hunt — findings6/clk-hunt.md

- Date: 2026-12-14
- Kernel tree (read-only, not modified): `D:\bugs-in-linux\linux`,
  git HEAD `36727e33dc6a7655d52370afb22696a0b418d70c` (2026-12-07).
  The checkout is shallow (`--is-shallow-repository=true`, 1 commit), so no
  committed-history duplicate search was possible locally.
- Scope honoured: `drivers/clk/clk.c` (5705 lines, full read),
  `drivers/clk/clk-bulk.c` (250, full), `drivers/clk/clk-devres.c` (359,
  full), `drivers/clk/clk-conf.c` (259, full), `drivers/clk/clk.h` (39, full),
  plus only the inline helpers in `include/linux/clk.h`
  (`clk_prepare_enable`/`clk_disable_unprepare`/`clk_bulk_*_enable`, lines
  1188-1229 — checked, correct). No SoC clock drivers were audited; two
  out-of-scope files were read once each, read-only, only to confirm a
  helper's semantics (`drivers/base/devres.h` action-or-reset,
  `kernel/notifier.c` SRCU return values, `fs/debugfs/file.c` proxy
  lifetime, `include/linux/minmax.h` clamp definition — each noted where used).
- Method: targeted re-read of every candidate in a second pass on 2026-12-14;
  every line number below was re-confirmed. No kernel files modified,
  nothing built or run (per task constraints), so every "proof" below is a
  designed-but-not-executed repro.
- Duplicate gate (HARD GATE): per finalist, searches were attempted on
  2026-12-14 — web search (HTTP 402 on all four queries), lore.kernel.org
  and patchwork.kernel.org (both return an Anubis proof-of-work bot wall to
  this environment), and the syzbot dashboard (fetch failed / 404 endpoint).
  Duplicate status is therefore **UNVERIFIED for every finding**: no
  duplicate is claimed absent, and each item must be re-checked against
  lore/PatchWork/syzbot by a human before submission.

## Summary

| # | Finding | Location | Score /5 |
|---|---------|----------|----------|
| 1 | `clk_set_rate_range_nolock()` does not roll back `clk->min_rate/max_rate` when the boundary check fails — the rejected (inverted) range stays registered and poisons every later rate operation on that core | `drivers/clk/clk.c:2742-2751` | 4 |
| 2 | `clk_unregister()` ignores failure to reparent children to the orphan list; a multi-parent child without `.set_parent` always fails with `-EPERM`, leaving it attached to a freed parent core (UAF) | `drivers/clk/clk.c:4690-4697` (guard at `2973-2974`) | 3 |
| 3 | `clk_notifier_register()`/`clk_notifier_unregister()` adjust `core->notifier_count` even when the SRCU chain operation fails (`-EEXIST`/`-ENOENT`) — count leak, underflow to `UINT_MAX`, and silently suppressed notifications | `drivers/clk/clk.c:4931-4933, 4965-4967` | 3 |
| 4 | Per-clock debugfs `clk_possible_parents`/`clk_parent` reads dereference parent cores/clocks with no lock, racing parent `clk_unregister()` — UAF read and resurrection of an evicted parent-cache entry | `drivers/clk/clk.c:3684-3686, 3703-3722` (cache fill `562-585`) | 2 |

Scores weigh reachability, impact, mergeability of the fix, and proof
feasibility. KUnit exists and is extensive for this area:
`CONFIG_CLK_KUNIT_TEST` (`drivers/clk/Kconfig:560-566`, built from
`drivers/clk/clk_test.c`, 3902 lines, suites `clk-range-test` at
`clk_test.c:1775`, `clk-mux-notifier` at `clk_test.c:2503`,
`clk-multiple-parents-mux-test` at `clk_test.c:622`), which makes findings
1-3 cheap to prove deterministically.

---

## 1. Failed `clk_set_rate_range()` leaves a rejected, inverted range behind — 4/5

**Location:** `drivers/clk/clk.c:2718-2785`, key lines 2742-2751.
(Re-read confirmed.)

```c
2742	/* Save the current values in case we need to rollback the change */
2743	old_min = clk->min_rate;
2744	old_max = clk->max_rate;
2745	clk->min_rate = min;
2746	clk->max_rate = max;
2747
2748	if (!clk_core_check_boundaries(clk->core, min, max)) {
2749		ret = -EINVAL;
2750		goto out;
2751	}
```

The comment promises rollback, and the `clk_core_set_rate_nolock()` failure
path at 2774-2778 does restore `old_min/old_max`. The boundary-check failure
path at 2748-2751 does **not**: it returns `-EINVAL` with the new,
framework-rejected range stored in the consumer's `struct clk`, which is
still linked in `core->clks`.

**Trigger (no misuse, ordinary API error handling):**

1. Consumer A: `clk_set_rate_range(clkA, 1000, 2000)` — succeeds.
2. Consumer B: `clk_set_rate_range(clkB, 3000, 4000)` — correctly fails:
   `clk_core_check_boundaries()` (`clk.c:868-884`) sees
   `min_rate(3000) > userA->max_rate(2000)` and returns false.
3. B's stored range is now `[3000, 4000]` despite the error return.

**Consequence:** for every later request on that core,
`clk_core_get_boundaries()` (`clk.c:834-850`) computes
`min = max(core.min, A.min=1000, B.min=3000) = 3000` and
`max = min(core.max, A.max=2000, B.max=4000) = 2000` — an inverted
`[3000, 2000]` window. Then:

- `clk_round_rate(A, 1500)` returns `clamp(1500, 3000, 2000) = 3000`
  (`__clamp` is `val >= hi ? hi : val <= lo ? lo : val`,
  `include/linux/minmax.h:181-182`; determine path clamps at `clk.c:1651`) —
  outside A's own maximum.
- `clk_set_rate(A, 1500)` always fails: `clk_calc_new_rates()` checks the
  determined rate against `[min_rate, max_rate]` = `[3000, 2000]`
  (`clk.c:2373-2374`), which no value satisfies, so it returns NULL and
  `-EINVAL`. All consumers of the core are wedged until B calls
  `clk_put()` (which unlinks B before resetting its range, `clk.c:4868-4872`,
  masking the bug in tests that put immediately).

The same corruption occurs for a single consumer whose range is disjoint
from the core's own `clk_hw_set_rate_range()` limits
(`clk.c:876`: `min_rate > core->max_rate`).

**Fix:** restore `old_min/old_max` before `goto out` at 2748-2751 (two lines,
mirroring 2775-2777). Exclusivity protect/unprotect is already balanced via
the `out:` label (2780-2782).

**Proof (designed, not executed):** `clk_test.c:1495-1517`
(`clk_range_test_multiple_disjoints_range`) already performs steps 1-2 and
only asserts the `-EINVAL`, then puts both clocks. Extending it before the
puts — `KUNIT_EXPECT_EQ(clk_set_rate(user1, 1500), 0)` and
`clk_round_rate(user1, 1500)` within `[1000, 2000]` — should pass after the
fix and fail (returns `-EINVAL` / `3000`) before it, using the existing
dummy provider whose `determine_rate` is a pass-through
(`clk_test.c:44-49`).

Score 4: deterministic, triggered by correct error handling of a normal
`-EINVAL`, poisons unrelated consumers, trivially fixable, KUnit-ready.
Not 5 only because the effect is functional (wedged rates) rather than
memory-unsafe, and recovery happens at `clk_put()`.

---

## 2. `clk_unregister()` ignores failed child reparenting — dangling parent UAF — 3/5

**Location:** `drivers/clk/clk.c:4690-4697`, interacting with the guard at
`clk.c:2972-2974`. (Re-read confirmed.)

```c
4690	if (!hlist_empty(&clk->core->children)) {
4691		struct clk_core *child;
4692		struct hlist_node *t;
4693
4694		/* Reparent all children to the orphan list. */
4695		hlist_for_each_entry_safe(child, t, &clk->core->children, child_node)
4696			clk_core_set_parent_nolock(child, NULL);
4697	}
```

The return value is discarded. `clk_core_set_parent_nolock(child, NULL)`
fails, leaving the child attached to the clock being freed, in at least
these cases:

- **`-EPERM` (deterministic, common shape):** child has `num_parents > 1`
  and no `.set_parent` op (`clk.c:2973-2974`). This shape is legal and
  passes registration sanity checks, which only require
  `set_parent ⇒ get_parent` and `num_parents > 1 ⇒ get_parent`
  (`clk.c:4027-4046`) — the converse is not required. Read-only/strapped
  muxes with `.get_parent` only are exactly this shape. Note the guard
  fires even though the destination is NULL, where
  `__clk_set_parent()` would skip the hardware op entirely
  (`if (parent && core->ops->set_parent)`, `clk.c:2244`) and only topology
  would change.
- `-EBUSY`: child is `CLK_SET_PARENT_GATE` and prepared
  (`clk.c:2977-2978`), or rate-protected (`clk.c:2980-2981`, e.g. prepared
  with `CLK_SET_RATE_GATE`, which protects on every prepare at
  `clk.c:1209-1210`).
- PM-runtime get failure (`clk.c:2994-2996`), a notifier issuing
  `NOTIFY_STOP` in `__clk_speculate_rates()` (`clk.c:2999-3003`), or an
  internal `.set_parent` failure (topology reverted at `clk.c:2249-2256`).

Execution then continues: parent-cache eviction (`clk.c:4700`), removal
from hash/tree (`clk.c:4702-4703`), `clk_prepare_unlock()`, and
`kref_put(..., __clk_release)` at `clk.c:4714`. The registration reference
is normally the last one — parent-cache entries in children hold raw
`struct clk_core *` with no `kref_get` (`clk.c:584-585`) — so
`__clk_release()` (`clk.c:4405-4418`) frees the core and its parent map
while the child still has `child->parent` pointing at it and remains on
the freed core's `children` list, with stale `orphan = false`.

**Consequence:** any later use of the child dereferences freed memory:
`clk_get_parent()` reads `core->parent->hw->clk` (`clk.c:2904`);
rate recalculation walks `core->parent->rate` (`clk.c:2016-2019`); and
unregistering the child itself calls `hlist_del_init(&child_node)`
(`clk.c:4703`) whose `*pprev` write lands inside the freed parent core's
`children` head — a slab UAF write. The code's own comment at 4694 shows
the intent is to support unregistering a clock whose children are still
registered; discarding the result defeats it exactly for the children
that need it.

**Fix direction (needs maintainer choice on semantics):** teardown must
detach topology regardless of the public `clk_set_parent` guards — e.g.
call `__clk_set_parent(child, NULL, 0)` directly (it already migrates
prepare counts and skips the hw op for a NULL parent) plus the recalc
steps from `clk.c:3010-3013`, and `WARN_ON(ret)` if even that fails. For
protected children this changes exclusivity semantics, which is likely
why this needs discussion rather than a mechanical patch.

**Proof (designed, not executed):** under `CONFIG_CLK_KUNIT_TEST`, register
a dummy parent and a two-parent dummy child with ops
`{ .get_parent = return 0, .recalc_rate = ... }` and no `.set_parent`
(child attaches to parent at init, `clk.c:4076,4089`). Call
`clk_hw_unregister(parent_hw)`; then `clk_get_parent(child_clk)` is
non-NULL (dangling) instead of NULL, and unregistering the child under
KASAN reports a UAF write in `hlist_del_init`. Scaffolding exists in the
`clk-multiple-parents-mux-test` suite (`clk_test.c:622`).

Score 3: memory-unsafe and deterministic for the `-EPERM` shape, but
reachability depends on unregistering a parent before its children —
correctly-ordered devm teardown (children first) avoids it, which caps
real-world likelihood. The explicit reparent-to-orphan intent at 4694
keeps it mergeable-worthy.

---

## 3. Notifier count adjusted even when SRCU (un)registration fails — 3/5

**Location:** `drivers/clk/clk.c:4931-4933` and `clk.c:4965-4967`.
(Re-read confirmed.)

```c
4930	found:
4931		ret = srcu_notifier_chain_register(&cn->notifier_head, nb);
4932
4933		clk->core->notifier_count++;
```

```c
4965			ret = srcu_notifier_chain_unregister(&cn->notifier_head, nb);
4966
4967			clk->core->notifier_count--;
```

`srcu_notifier_chain_register()` returns `-EEXIST` for a duplicate `nb`
and `srcu_notifier_chain_unregister()` returns `-ENOENT` for an absent
`nb` (verified in `kernel/notifier.c` doc comments, read-only). Both clk
wrappers propagate that error to the caller **and** adjust
`core->notifier_count` (an `unsigned int`, `clk.c:150`) anyway.

**Failure sequences:**

- *Register leak:* register `nb1` twice. Second call returns `-EEXIST`
  (count = 2, one real notifier). One legitimate unregister frees the
  `clk_notifier` (`clk.c:4970-4973`) but leaves `notifier_count = 1`
  forever (visible in debugfs `clk_notifier_count`, `clk.c:3824`).
- *Notification suppression + underflow:* register `nb1`, `nb2`
  (count = 2). Unregister a never-registered (or double-unregistered)
  `nb3`: returns `-ENOENT`, count = 1. Unregister `nb1`: count = 0 while
  `nb2` is still on the chain. Every notification gate checks the count —
  `__clk_recalc_rates()` (`clk.c:2027`), `__clk_speculate_rates()`
  (`clk.c:2290`), `clk_propagate_rate_change()` (`clk.c:2428`),
  `clk_change_rate()` (`clk.c:2522`) — so `nb2` is now silently never
  called, including `PRE_RATE_CHANGE`, whose `NOTIFY_STOP` is the
  mechanism that can abort an unsafe rate/parent change. The final
  legitimate unregister of `nb2` decrements again: `0 - 1 = UINT_MAX`;
  a later register wraps it to 0 and suppression persists for the core's
  lifetime.

**Fix:** only increment on `!ret` after 4931, and only decrement (and
decide `clk_notifier` cleanup) on `!ret` after 4965. State must not change
when the function returns an error.

**Proof (designed, not executed):** extend the `clk-mux-notifier` KUnit
suite (`clk_test.c:2396-2506`, which already registers an `nb` and asserts
callback delivery with a timeout). Register a second `nb`, call
`clk_notifier_unregister` with a bogus `nb` (expect `-ENOENT`), unregister
the first, trigger a rate/parent change, and assert the second callback
fires. Buggy code: count is 0, callback never fires.

Score 3: trivial, obviously-correct guard fix and deterministic KUnit
proof, but the trigger is a failing duplicate/bogus (un)registration —
arguably caller misuse, mitigated by the APIs explicitly returning
`-EEXIST`/`-ENOENT` for these cases.

---

## 4. Debugfs parent listings race parent unregistration (UAF + cache resurrection) — 2/5

**Location:** `drivers/clk/clk.c:3666-3726`; parent-cache fill at
`clk.c:562-598`. (Re-read confirmed.)

`possible_parents_show()` (3703-3714) and `current_parent_show()`
(3717-3725) take **no lock**, unlike sibling shows: `clk_min_rate_show`/
`clk_max_rate_show` take `clk_prepare_lock()` (`clk.c:3780,3794`) and the
summary/dump shows hold it across the whole walk (`clk.c:3452,3515`).

```c
3684	parent = clk_core_get_parent_by_index(core, i);
3685	if (parent) {
3686		seq_puts(s, parent->name);
...
3721	if (core->parent)
3722		seq_printf(s, "%s\n", core->parent->name);
```

`clk_core_get_parent_by_index()` mutates the parent cache
(`clk_core_fill_parent_index()` writes `entry->core = parent` at
`clk.c:585`) also without any lock (no `lockdep_assert_held` there,
unlike the locked core paths).

**Race:** thread A reads `<mux>/clk_possible_parents` for child C while
thread B unregisters parent P via `clk_unregister()`:

1. A fills/reads the cache entry for P (`entry->hw->core`, `clk.c:568`).
2. B, under `prepare_lock`, evicts C's cache entry
   (`clk_core_evict_parent_cache()`, `clk.c:4700`, which writes
   `parents[i].core = NULL` at `clk.c:4635-4636`), removes P from the
   hash/tree, unlocks, and `kref_put`s (`clk.c:4714`) — freeing P's core
   (cache references are non-refcounted) and then its `clk_hw` via the
   provider's devm release.
3. A either dereferences the freed P at `clk.c:3686`/`3722`
   (`parent->name`), or — worse — writes `entry->core = P` at
   `clk.c:585` **after** B's eviction, resurrecting a dangling cache
   entry. Later locked core operations (`determine_rate`, `set_parent`,
   recalc) then return and dereference the freed P with no debugfs thread
   involved.

Checked counter-hypothesis: the child's *own* lifetime is safe — debugfs
proxy `file_get` blocks `debugfs_remove_recursive()` (called first in
`clk_unregister()`, `clk.c:4668`) while a file is active (verified in
`fs/debugfs/file.c`). That protects C's files, not P's core/hw, which is
the resource dereferenced here. The same unlocked pattern exists in the
`#ifdef CLOCK_ALLOW_WRITE_DEBUGFS` write path (`clk.c:3742` lookups before
locking at 3746), but that block is compiled out by default
(`clk.c:3534`) and is not relied on for this finding.

**Fix direction:** hold `clk_prepare_lock()` across the loop in
`possible_parents_show()` and the body of `current_parent_show()`
(copying `parent->name` into the seq buffer while locked;
`clk_prepare_lock` is the re-entrant owner-counted wrapper at
`clk.c:274-298`, and the min/max shows already take it in show handlers).
The exported unlocked `clk_hw_get_parent_by_index()` is a separate,
documented `FIXME` area in `clk-provider.h` and is not claimed here.

**Proof feasibility:** poor — needs `CONFIG_DEBUG_FS`, a concurrent
`cat clk_possible_parents` vs. provider removal, and KASAN/KCSAN to catch
a narrow window; there is no debugfs-race KUnit harness in `clk_test.c`.
A stress repro (repeated register/unregister of a parent while catting
the child's file) is the realistic route, hence the low score.

Score 2: real race with a persistent-corruption variant (cache
resurrection), but requires root-held debugfs reads racing driver
teardown, and proof is flaky. Fix is small and follows in-file precedent.

---

## Checked and rejected (no finding submitted)

- **`devm_clk_get_optional_enabled_with_rate()` error path**
  (`clk-devres.c:107-135`): suspected enable leak when
  `devm_add_action_or_reset()` fails, but that helper invokes the action
  on failure (`include/linux/device/devres.h:276-278`), so
  `clk_disable_unprepare()` does run; subsequent `devm_clk_put()` is
  correct. Not a bug.
- **Bulk prepare/enable rollback** (`clk-bulk.c:184-199, 234-249`) and the
  devres bulk-enable error paths (`clk-devres.c:198-231, 286-317`):
  enabled subset is disabled before the put; counts balance, including
  duplicate entries. Not a bug.
- **`__clk_put()` exclusive-count sanitisation** (`clk.c:4861-4866`):
  the direct `protect_count -= (exclusive_count - 1)` plus one
  `clk_core_rate_unprotect()` was checked for counts 1..n, multiple
  holders, and `CLK_SET_RATE_GATE` prepares; the arithmetic balances
  given the `protect_count ≥` exclusive-holders invariant. No underflow
  found. Not submitted.
- **`mux_is_better_rate()` absolute difference** (`clk.c:673-679`):
  `abs(now - rate)` on `unsigned long` relies on signed wraparound;
  correct for all rates < 2^63, i.e. every realistic clock. Fragile style,
  no reachable overflow. Dropped.
- **`clk_core_prepare()`/`clk_core_enable()` parent-error rollback**
  (`clk.c:1180-1218, 1322-1342`) and `CLK_OPS_PARENT_ENABLE` migration in
  `__clk_set_parent_before/after()` (`clk.c:2192-2230`): counts verified
  balanced on failure paths. Not a bug.
- **`ops->terminate` never called on failed registration**
  (`clk.c:4070-4074` vs. `4687-4688`): a provider allocating in `.init`
  would leak on the `clk.c:4121-4168` failure paths, but a tree-wide grep
  found zero in-tree `.terminate` (and effectively zero `.init` ops)
  users. Theoretical only; dropped.
- **NULL-deref API contracts:** `clk_hw_set_parent()` dereferences `hw`
  and `parent` unchecked (`clk.c:3022-3024`, no in-tree caller),
  `of_clk_get()` dereferences `np->full_name` before any NULL check
  (`clk.c:5433-5435`, unlike `of_clk_get_by_name`), and
  `clk_gate_restore_context()` calls `ops->enable/disable` unchecked
  (`clk.c:1367-1375`). All require a caller contract violation with no
  in-tree trigger found. Dropped.
- **`clk_hw_get_rate_range()`/`clk_hw_set_rate_range()` lack locking**
  (`clk.c:861-892`): the header already carries a `FIXME clock api
  without lock protection` note, and in-tree callers are within
  `clk_ops` (prepare_lock held) or probe-time setup. Known/documented;
  dropped.
- **Weak observation, not submitted:** `clk_set_min_rate()` reads
  `clk->max_rate` (`clk.c:2826`) and `clk_set_max_rate()` reads
  `clk->min_rate` (`clk.c:2844`) before `clk_set_rate_range()` takes
  `prepare_lock`, while the range fields are written under that lock —
  concurrent use of the *same* `struct clk` could lose an update.
  Proof would be KCSAN-only and the API normally expects the consumer to
  serialize its own clock. Recorded here for completeness.
- **`clk-conf.c`:** `u64` assigned rates truncate to `unsigned long` on
  32-bit (`clk-conf.c:118-121`), and malformed property counts are
  silently treated as absent in `__set_clk_parents`/`__set_clk_rates`/
  `__set_clk_spread_spectrum`. No memory-safety or clear functional
  impact identified; dropped.

## Coverage note

All four in-scope `.c` files were read end-to-end. The strongest material
centred on error-path state restoration (`clk.c:2748`), teardown
(`clk.c:4690`), and count bookkeeping (`clk.c:4933/4967`); the bulk and
devres helpers were largely clean, with every error path traced. No files
outside `findings6/clk-hunt.md` were written; no scratch artifacts were
created.
