# Regulator core bug hunt — findings6/regulator-hunt.md

- Date: 2026-12-14
- Kernel tree (read-only, not modified): `D:\bugs-in-linux\linux`,
  git HEAD `36727e33dc6a7655d52370afb22696a0b418d70c` (2026-12-07)
- Scope honoured: `drivers/regulator/core.c`, `drivers/regulator/devres.c`,
  `drivers/regulator/internal.h` only (no individual regulator drivers;
  `drivers/base/devres.c` was read once, read-only, only to verify
  `devm_release_action()` semantics for rejecting a hypothesis).
- Method: full read of `devres.c` (805 lines) and `internal.h` (138 lines);
  targeted re-reads of all of `core.c` (6917 lines) around voltage setting,
  enable/disable, get/put, bulk, power budget, coupling, register/unregister,
  sysfs/debugfs. Every line number below was re-read and confirmed in a
  second pass on 2026-12-14. No kernel files modified, nothing built/run.
- Duplicate gate (HARD GATE): committed-history search on the
  torvalds/linux GitHub mirror was performed per finalist (recorded under
  each finding). lore.kernel.org and patchwork.kernel.org return an Anubis
  proof-of-work bot wall to this environment, the web-search tool returned
  HTTP 402, and the syzbot dashboard fetch failed with a transport error —
  so lore/PatchWork/syzbot status is **UNVERIFIED for every finding** and
  must be re-checked before submission. No duplicate was found in
  committed history.

## Summary

| # | Finding | Location | Score /5 |
|---|---------|----------|----------|
| 1 | `regulator_set_voltage_unlocked()` does not restore consumer voltage on `max_uV_step` loop errors, and falls through after a failed first balance (error overwritten, record left stale) | `core.c:4101-4143` | 4 |
| 2 | `regulator_request_power_budget()` leaks the supply's budget when an intermediate/leaf budget check fails with `-ERANGE`; `pw_req` addition can also wrap in `int` | `core.c:4962-4991` | 4 |
| 3 | Supply-enable failure in `set_machine_constraints()` puts the supply without unregistering event forwarding (and without `regulator_list_mutex`): stale notifier, permanent `-EALREADY` wedge, potential dangling-notifier UAF after failed register | `core.c:1679-1686, 2358-2367, 1793-1794, 2675` | 3 |
| 4 | Signed overflow adding `uV_offset` to `INT_MAX` max-µV in `_regulator_do_set_voltage()` | `core.c:3931-3932` (mirror at `4836`) | 3 |
| 5 | `supply_map_show()` walks/frees-race on `regulator_map_list` with no lock taken | `core.c:6531-6543` | 2 |
| 6 | Exclusive-get failure path leaks `rdev->use_count = 1` when enabling the supply fails | `core.c:2526-2540` | 2 |

Scores weigh real-world reachability, impact, mergeability of the fix, and
proof feasibility (small mock-regulator test module in a VM; none of the
proofs were executed here, per task constraints).

---

## 1. Voltage-step loop in `regulator_set_voltage_unlocked()` corrupts consumer state on error — 4/5

**Location:** `drivers/regulator/core.c:4059-4147`, key lines 4101-4143.
(Re-read confirmed.)

```c
4101  /* restore original values in case of error */
4102  old_min_uV = voltage->min_uV;
4103  old_max_uV = voltage->max_uV;
4104  voltage->min_uV = min_uV;
4105  voltage->max_uV = max_uV;
4107  /* for not coupled regulators this will just set the voltage */
4108  ret = regulator_balance_voltage(rdev, state);
4109  if (ret < 0) {
4110      voltage->min_uV = old_min_uV;
4111      voltage->max_uV = old_max_uV;
4112  }
4114  if (rdev->constraints->max_uV_step > 0) {
4118      ret = regulator_get_voltage_delta(rdev, min_uV);
4119      if (ret < 0)
4120          goto out;
4125          ret = regulator_balance_voltage(rdev, state);
4126          if (ret < 0)
4127              goto out;
4129          ret = regulator_get_voltage_delta(rdev, min_uV);
4130          if (ret < 0)
4131              goto out;
4136          if (delta - new_delta < rdev->constraints->max_uV_step) {
4137              ret = -EWOULDBLOCK;
4138              goto out;
4139          }
```

Two defects, both reachable whenever `constraints->max_uV_step > 0`:

1. **Loop failures never restore.** The stated intent at line 4101
   ("restore original values in case of error") is implemented only for
   the first `regulator_balance_voltage()` failure. All failures inside
   the step loop (lines 4120, 4127, 4131, 4137) `goto out` with
   `voltage->{min,max}_uV` still holding the *new, unreached* range.
   Consequence: the identical-range fast path at lines 4073-4074
   (`if (voltage->min_uV == min_uV && ...) goto out;`) then reports
   success on every later retry of the same request without ever
   touching hardware, and `regulator_check_consumers()` (line 476) for
   *other* consumers/coupled regulators optimises against a voltage
   demand that was never achieved.
2. **Fall-through after first-balance failure.** If the first balance
   fails, the record is restored (4110-4111) but execution continues
   into the `max_uV_step` block, which overwrites `ret`. If the current
   voltage already equals `min_uV`, `regulator_get_voltage_delta()`
   returns 0, the loop is skipped, and the function returns **0
   (success)** despite the balance error — while the consumer record
   still holds the *old* range. If the loop does run and succeeds, the
   hardware is at the new voltage but the record was restored to the
   old range and is never updated, so `regulator_sync_voltage()` and
   other consumers keep using stale demands.

**Fix sketch:** on first-balance failure, restore and `goto out`
instead of falling through; and make every `goto out` after line 4104
restore `old_min_uV/old_max_uV` first (restoring the *record* is safe
even when hardware moved part-way: a retry of the same range must go
through `regulator_balance_voltage()` again, which is exactly what the
early-noop fast path is meant to avoid only for achieved ranges).

**Proof feasibility: high.** Register a mock regulator with
`max_uV_step > 0` (`set_voltage_sel`/`get_voltage_sel` counting calls)
in a small test module: variant A — first `set_voltage` fails but
reported voltage already equals the target minimum ⇒ expect error,
observe return 0. Variant B — voltage converges slower than
`max_uV_step` once (quantised discrete steps) ⇒ `-EWOULDBLOCK`, then
repeat the same `regulator_set_voltage()` and count driver calls
(observed: none, returns 0).

**Duplicate gate:** GitHub commit search `regulator max_uV_step` finds
only `10dfd36` ("correct convergence check", 2025-07-29 — the
`delta - new_delta` condition at line 4136, fetched and read; it does
not touch the restore logic) and `d511206`/`85254bc`. No committed fix
for the restore/fall-through. Lore/PatchWork/syzbot: **UNVERIFIED**
(bot wall / HTTP 402 / transport error, 2026-12-14). Recheck before
submitting; this exact area was touched in 2025 so check lore carefully.

## 2. Power-budget request leaks supply budget on `-ERANGE` — 4/5

**Location:** `drivers/regulator/core.c:4962-4991`. (Re-read confirmed.)

```c
4969  if (rdev->supply) {
4970      ret = regulator_request_power_budget(rdev->supply, pw_req);
4971      if (ret < 0)
4972          goto out;
4973  }
4975  pw_tot_req = rdev->pw_requested_mW + pw_req;
4976  if (pw_tot_req > rdev->constraints->pw_budget_mW) {
4983      ret = -ERANGE;
4984      goto out;            /* supply increment never rolled back */
4985  }
4987  rdev->pw_requested_mW = pw_tot_req;
```

The request recurses to the supply **first**, incrementing every
ancestor, then checks this node's own budget. When this node's check
fails, ancestors keep the allocation forever: callers that get
`-ERANGE` correctly do *not* call `regulator_free_power_budget()`
(the request failed). The in-tree PoE caller makes this worse:
`pse_pi_allocate_pw_budget_static_prio()` (`drivers/net/pse-pd/pse_core.c:559`)
loops on `-ERANGE`, disabling lower-priority ports and retrying — each
retry leaks another `pw_req` from each ancestor above the failing node,
until the grandparent budget is permanently exhausted and no port can
ever be powered again. Trigger needs a chain of depth ≥2 (consumer →
supply → supply-of-supply) where an intermediate node's budget is
tighter than its ancestors'; depth-1 variant (leaf fails after supply
succeeded) leaks the supply directly.

Secondary hardening in the same lines: `pw_req` is `unsigned int`
(line 4963) but `pw_tot_req`/`pw_requested_mW` are `int`
(`include/linux/regulator/driver.h:667`, `machine.h:189`).
`pw_tot_req = rdev->pw_requested_mW + pw_req` (4975) converts to
unsigned and back to `int` — a `pw_req` > `INT_MAX` wraps negative,
passes the `>` budget check, and *subtracts* from the requested total.
Symmetric issue in `regulator_free_power_budget()` line 5011
(`pw_requested_mW - pw` with unsigned `pw`). In-tree PSE callers bound
`pw_req` well below this, so treat overflow as hardening bundled with
the leak fix, not the headline.

**Fix sketch:** check this node's budget before recursing (using
unsigned-safe comparison, e.g. `pw_req > budget - requested` with the
`requested >= 0` invariant), or roll back with
`regulator_free_power_budget(rdev->supply, pw_req)` on the `-ERANGE`
path before `goto out`. Keep the `OVER_CURRENT_WARN` notifier semantics
in mind.

**Proof feasibility: high.** Two/three chained fixed regulators with
different `pw_budget_mW` via a test driver
(`regulator_request_power_budget()` on the leaf, then read
`power_requested_milliwatt` sysfs/debugfs counters on each ancestor
before/after a failing request).

**Duplicate gate:** GitHub commit search `regulator_request_power_budget`
finds exactly one committed result, the introducing commit `42d7c87`
("regulator: Add support for power budget", 2025-01-15) — i.e. the
recurse-first logic is original and unfixed upstream. Lore/PatchWork/
syzbot: **UNVERIFIED** (unreachable as above). The API is young (2025)
and PSE-related lore should be rechecked before submitting.

## 3. Supply-enable failure in `set_machine_constraints()` leaves event forwarding registered on a freed supply consumer — 3/5

**Location:** `drivers/regulator/core.c:1676-1686`, interacting with
`2358-2367`, `1793-1794`, `2675`, `6302-6308`. (Re-read confirmed.)

```c
1679  ret = (is_locked ? _regulator_enable(rdev->supply)
1680                     : regulator_enable(rdev->supply));
1682  if (ret < 0) {
1683      _regulator_put(rdev->supply);
1684      rdev->supply = NULL;
1685      return ret;
1686  }
```

Problems on this error path:

1. **Forwarding never unregistered.** `regulator_resolve_supply()`
   registers `rdev->supply_fwd_nb` on the supply before constraints
   are (re)tried (`register_regulator_event_forwarding()`, line 2318;
   helper at 1786-1807). The normal teardown invariant is visible in
   `regulator_unregister()` (6302-6308: unregister notifier, *then*
   put supply). Here the supply consumer is put and `rdev->supply`
   nulled with the notifier still chained on the supply rdev and
   `supply_fwd_nb.notifier_call` still set. Consequences:
   - Next resolve attempt: `register_regulator_event_forwarding()`
     returns `-EALREADY` (1793-1794) → `goto unset_supply` (2319-2324)
     → permanent resolution failure for this regulator.
   - The caller in `regulator_resolve_supply()` (2358-2367) treats
     `supply != rdev->supply` as "another task released it" and goes
     to `out` **without** `unregister_regulator_event_forwarding()` —
     that branch was written for the concurrent-task case, but the
     single-task `set_machine_constraints()` self-release lands in
     the same branch and skips cleanup.
   - Worst case, `regulator_register()` early-resolve path
     (6182-6192): supply enable fails inside the second
     `set_machine_constraints()` call, register goes to `wash:`,
     `put_device(&rdev->dev)` frees the child `rdev`, while the
     supply's notifier chain still contains `&rdev->supply_fwd_nb`
     pointing into freed memory. A later `REGULATOR_EVENT_UNDER_VOLTAGE`
     on the supply calls `regulator_event_forward_notifier()`
     (1747-1775) → `container_of()` on a dangling pointer → UAF.
2. **Locking:** `_regulator_put()` requires `regulator_list_mutex`
   (`lockdep_assert_held_once`, line 2675), but neither caller holds
   it here (`regulator_register()` at 6170/6184, and the
   `is_locked` path under `regulator_lock_dependent()` at 2336 has
   dropped the list mutex by then). PROVE_LOCKING builds splat on
   this path before the code above even matters.

Trigger: always-on/boot-on regulator whose supply's `enable` op
(transiently) fails during `set_machine_constraints()` — e.g. a supply
driver returning `-EIO` until its own dependencies are ready.

**Fix sketch:** before putting the supply in `set_machine_constraints()`,
call `unregister_regulator_event_forwarding(rdev)`; and use
`regulator_put()` (which takes `regulator_list_mutex`, line 2698)
instead of `_regulator_put()`, or hold the list mutex. Audit the
`2358` "another task" branch to unregister forwarding there too when
the supply was released by `set_machine_constraints()` itself.

**Proof feasibility: medium.** Test module registering a supply
(mock, `enable` fails on first call then succeeds) and an always-on
child with `supply_name`; register child (expect failure), then either
observe PROVE_LOCKING splat / `-EALREADY` on retry (wedge) or emit
`REGULATOR_EVENT_UNDER_VOLTAGE` on the supply under KASAN (UAF).

**Duplicate gate:** GitHub search `regulator set_machine_constraints
supply enable` finds related but distinct work (`fb1ebb1` "disable
supply if enabling main regulator fails", 2025-11-07 — that is the
`_regulator_do_enable()` failure at 1691-1695, not the supply-enable
failure at 1682; `8d38423`, `bdbdc4b` supply-resolve rework by the same
author, Jan 2026). The Sep 2026 `core.c` history page shows three
supply/coupling reference-leak fixes (`195bbe5`, `c41b69e`, `b9205f0`,
read `195bbe5` patch) — active area, none covers forwarding cleanup
on this path as far as titles/diffs show. Lore/PatchWork/syzbot:
**UNVERIFIED** — recheck is essential here because this code was
rewritten in Jan-Sep 2026 and may have in-flight fixes.

## 4. Signed-overflow: `uV_offset` added to `INT_MAX` in `_regulator_do_set_voltage()` — 3/5

**Location:** `drivers/regulator/core.c:3931-3932`; mirror subtraction
at `4836`. (Re-read confirmed.)

```c
3931  min_uV += rdev->constraints->uV_offset;
3932  max_uV += rdev->constraints->uV_offset;
```

`INT_MAX` is idiomatic "unbounded" in this API: the core itself passes
it as max-µV at lines 4189 and 4207
(`regulator_set_voltage_unlocked(rdev->supply, best_supply_uV, INT_MAX, state)`),
and consumers commonly pass `INT_MAX`. It survives
`regulator_check_voltage()` clamping (452-453) whenever
`constraints->max_uV == INT_MAX` — which the core itself sets for
single-voltage autoconfigured supplies (1258-1262:
`cmax = INT_MAX; constraints->max_uV = cmax;`), and
`set_machine_constraints()` applies constraints through this same
function (1326-1328, 1361-1362). With any positive `uV_offset`
(board compensation, `machine.h:182`), `INT_MAX + uV_offset` is signed
overflow (UB; in practice wraps negative), so
`regulator_map_voltage()`/`ops->set_voltage()` receive an inverted
range and the request fails spuriously — or a driver that trusts
`max_uV` is handed a negative bound. The mirror site at line 4836
(`return ret - rdev->constraints->uV_offset;`, `ret >= 0` checked at
4834) overflows for `uV_offset == INT_MIN`-adjacent values; the
`+offset` direction is the realistic one.

**Fix sketch:** saturate before adding — e.g. clamp each bound with
`check_add_overflow()`/saturating helper and return `-ERANGE` (or
clamp to `INT_MAX`/`INT_MIN`), at both 3931-3932 and, defensively, 4836.

**Proof feasibility: high.** Mock regulator, constraints
`max_uV = INT_MAX`, `uV_offset = 1`, one supported voltage;
`regulator_set_voltage(r, 1000000, INT_MAX)` under
CONFIG_UBSAN ⇒ signed-overflow splat at `core.c:3932` (and `-EINVAL`
from the map step without UBSan).

**Duplicate gate:** GitHub commit search `regulator uV_offset` finds
only an unrelated 2015 print fix (`c456b89`) and a merge tag. No
overflow fix in committed history. Lore/PatchWork/syzbot:
**UNVERIFIED** (see header). Maintainer risk: may be judged
"unrealistic constraints" — the `INT_MAX` internal callers above are
the rebuttal; cite them.

## 5. `supply_map_show()` walks `regulator_map_list` unlocked — 2/5

**Location:** `drivers/regulator/core.c:6531-6543`. (Re-read confirmed.)

All writers of `regulator_map_list` hold `regulator_list_mutex`:
add at 1893-1915 (`set_consumer_device_supply()`), free at
1926-1937 (`unset_regulator_supplies()`, called with the mutex held
from `regulator_unregister()` 6313-6317 and register error path
6269-6271), lookup at 2166-2179. The debugfs show at 6535 traverses
the same list and dereferences `map->regulator`/`map->dev_name`/
`map->supply` with **no lock at all**. Concurrent
`regulator_unregister()` (module unload / device removal) frees list
nodes under the reader ⇒ list corruption / UAF read in a root-only
debugfs file. Same pattern was already fixed for the sibling list in
`0cc15a1` ("Protect regulator_supply_alias_list with
regulator_list_mutex", 2025-11-27, per commit history) — this list was
missed.

**Fix sketch:** `mutex_lock(&regulator_list_mutex)` around the walk
in `supply_map_show()` (seq_file show is sleepable).

**Proof feasibility: low-medium.** Loop
`cat /sys/kernel/debug/regulator/supply_map` during repeated
load/unload of a driver registering consumer supplies; needs
KASAN/KCSAN to catch the narrow window. Code-inspection proof is
strong; runtime proof is racy.

**Duplicate gate:** GitHub commit search `"supply_map" regulator`
finds 10 results, only relevant one `dbc5595` (2017, PAGE_SIZE limit
that led to the current seq_file version) — no locking fix.
Lore/PatchWork/syzbot: **UNVERIFIED**; syzbot may have a known report
— check before submitting (this is the finding most likely to already
have a syzbot entry).

## 6. Exclusive-get supply-enable failure leaks `use_count` — 2/5

**Location:** `drivers/regulator/core.c:2526-2540`. (Re-read confirmed.)

```c
2526  ret = _regulator_is_enabled(rdev);
2527  if (ret > 0) {
2528      rdev->use_count = 1;
2529      regulator->enable_count = 1;
2532      if (rdev->supply) {
2533          ret = regulator_enable(rdev->supply);
2534          if (ret < 0) {
2535              destroy_regulator(regulator);   /* only open_count--, exclusive=0 */
2536              module_put(rdev->owner);
2537              put_device(&rdev->dev);
2538              return ERR_PTR(ret);
2539          }
2540      }
2541  }
```

`destroy_regulator()` (2642-2665) drops `open_count` and clears
`exclusive` but never rolls back `use_count = 1`. The regulator was
already enabled (bootloader/always-on), so `use_count` now permanently
reads 1 with no consumer: `regulator_late_cleanup()` will never
disable it, and a later normal consumer's enable/disable cycle goes
1→2→1 (`_regulator_enable()` 3187-3188, `_regulator_disable()`
3296-3297) and can never turn the hardware off. Trigger needs the
narrow conjunction: `regulator_get_exclusive()`, regulator reports
enabled, has a supply, and that supply's enable fails. (Related:
the `else` branch at 2541-2544 unconditionally zeroes `use_count`,
clobbering an always-on count from `set_machine_constraints()`
line 1699 if `is_enabled` errors — worth a maintainer's eye in the
same patch.)

**Fix sketch:** save/restore `use_count` around the supply-enable
attempt (restore the pre-get value on failure, rather than plain 0,
to preserve always-on accounting).

**Proof feasibility: medium.** Mock chain: supply mock with failing
`enable`, child mock reporting `is_enabled == 1` with `supply_name`;
`regulator_get_exclusive()` ⇒ error; read debugfs `use_count`
(expected 0/restored, observed 1), then normal get+enable+disable
and observe hardware never disabled.

**Duplicate gate:** GitHub commit search `regulator exclusive
use_count` finds only `c3e3ca0` (2022, `enable_count` imbalance for
exclusive get on an enabled regulator — the success-path accounting
this code came from; the failure path above is not covered by it). No committed fix for the supply-failure rollback. Lore/
PatchWork/syzbot: **UNVERIFIED**.

---

## Hypotheses checked and rejected (do not submit)

- **`devm_regulator_get_enable_read_voltage()` enable leak**
  (`devres.c:168-204`): rejected. The `err_release_action` path looked
  like remove-without-disable, but `devm_release_action()` in
  `drivers/base/devres.c:903-914` **does invoke** the action (line
  911) before freeing it, so `regulator_action_disable()` runs before
  `devm_regulator_put()`. `_regulator_put()`'s `WARN_ON(enable_count)`
  (`core.c:2678`) is not triggered.
- **`_devm_regulator_get_enable()`** (`devres.c:80-98`): correct.
  `devm_add_action_or_reset()` failing already ran the disable via
  reset semantics, then `devm_regulator_put()` balances the get.
- **`devm_regulator_bulk_get_enable()` unwind** (`devres.c:403-445`):
  correct. On enable failure at index `i`, `--i` disables exactly
  `0..i-1`; on `devm_add_action()` failure `i == num_consumers` and
  all are disabled; `devm_regulator_bulk_put()` then drops the gets.
- **`_regulator_bulk_get()` error path** (`core.c:5333-5370`): the
  `i++` before `goto err` on `init_load` failure (5357) is deliberate
  so the just-got consumer is also put; the `IS_ERR` path correctly
  excludes the failed slot (set NULL at 5349). Not a leak.
- **`devm_regulator_put(NULL)` / `devm_regulator_bulk_put()` empty
  deref** (`devres.c:229`, `370`: `regulator->dev`,
  `consumers[0].consumer`): no in-tree caller passes NULL/empty
  (verified `simplefb.c:408`, `stmfts.c:660`, `vctrl-regulator.c:523`,
  and internal `devres.c:95/201/442` all pass live pointers from a
  successful get). API-contract misuse only — dropped as not
  mergeably real.
- **`set_machine_constraints()` `-EINVAL` fall-through**
  (`core.c:1690-1699`): intentional — `_regulator_do_enable()` returns
  `-EINVAL` only when the regulator has no enable op/pin (3025-3026),
  i.e. not switchable and assumed on via its supply; counting
  `use_count` for always-on is correct there.
- **Aggregate-load signed overflow** (`core.c:1011-1015` DRMS sum,
  `800-801` sysfs sum): real arithmetic but needs >2 kA of aggregate
  `uA_load` across consumers to overflow `int` — rejected as
  unrealistic for board/driver-supplied loads.
- **Coupling-init failure in `regulator_register()`**
  (`core.c:6196-6198` → `wash:` 6273-6278 skips
  `regulator_remove_coupling()`): on the reachable sub-paths
  (`of_check_coupling_data()` false at 5960-5961, coupler lookup
  failure at 5967-5971) either no coupler was attached or
  `regulator_find_coupler()` already detached (5838-5845); a custom
  coupler leaking state on its own attach error is its contract
  problem, not core's. Dropped.

## Notes for whoever submits

1. Re-run the lore/PatchWork/syzbot duplicate gate from a non-bot-walled
   environment for each finding (search by function name + symptom:
   `regulator_set_voltage_unlocked`/`max_uV_step`, `power_budget`,
   `supply_fwd_nb`/`set_machine_constraints`, `uV_offset`,
   `supply_map_show`, `EXCLUSIVE_GET use_count`). Findings 1 and 3 sit
   in code rewritten in 2025-2026 — highest duplicate risk.
2. Findings 1 and 2 have the cheapest deterministic proofs (counting
   mock ops / sysfs counters) and the clearest "code says one thing,
   does another" evidence — submit these first.
3. Scratch search artifact was kept only under
   `artifacts/tmp-w6-reg/` during the hunt and removed after; no other
   files outside `findings6/regulator-hunt.md` were written.
