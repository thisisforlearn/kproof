# kproof — IRQ core hunt (kernel/irq only)

Date: 2026-12-15
Scope (exclusive): `linux/kernel/irq/manage.c`, `chip.c`, `resend.c`,
`spurious.c`, `proc.c` (supporting reads in `internals.h` / `irqdesc.c` /
`irqdomain.c` / `lib/bitmap-str.c` / `fs/proc` only to confirm lifetime and
parser contracts). Kernel tree was not modified, built, or run.
Tree state observed: shallow HEAD `36727e33d` ("myri10ge: fix arm64 build
error", 2026-12-07). All line numbers below were re-read and confirmed in
this tree before writing.

## Duplicate-search gate (HARD GATE) — BLOCKED, all findings UNVERIFIED

Attempted 2026-12-15, all routes blocked before any result could be read:

- `websearch` (lore/PatchWork/syzbot queries for each candidate): HTTP 402.
- lore.kernel.org (`webfetch` and `curl.exe`): Anubis bot-wall page
  ("Making sure you're not a bot!"), no search results returned.
- patchwork.kernel.org (`webfetch`): same Anubis bot wall.
- DuckDuckGo HTML search (`webfetch`): human-challenge page, no results.

Per instructions, no candidate is claimed duplicate-free. Every finding
below is marked **UNVERIFIED (duplicate search blocked)** and must be
re-checked on lore/PatchWork/syzbot by a human before submission.
None could be confirmed as a dupe either, so none was dropped on dupe
grounds.

## Summary

| # | Finding | Score /5 | Proof feasibility |
|---|---------|----------|-------------------|
| F1 | `__setup_irq` registers handler proc entry after dropping `request_mutex`; concurrent `free_irq` can free the `irqaction` first → UAF read/write + leaked proc entry | **4** | Good: KASAN stress module, threaded IRQ on a sim/loopback IRQ |
| F2 | SW-resend tasklet calls `desc->handle_irq(desc)` with no descriptor ref/RCU; popped-node window defeats `clear_irq_resend` | **3** | Hard: needs `HARDIRQS_SW_RESEND` + desc-teardown race |
| F3 | Spurious poller / misrouted-IRQ scan iterate `for_each_irq_desc` with no RCU or desc ref while sparse descs are RCU-freed | **3** | Hard: must arm spurious timer, then churn domain alloc/free |
| F4 | `default_affinity_write` copies `irq_default_affinity` unlocked vs. unlocked readers → torn mask (>1 word) / KCSAN race | **2** | KCSAN + `NR_CPUS>64`, root writer racing IRQ startup |
| F5 | `handle_nested_irq()` dereferences a possibly-NULL `desc` (sparse hole) and calls possibly-NULL `thread_fn` | **3** | Trivial: test module calling it with an unallocated sparse IRQ |
| F6 | Spurious-disable state (`IRQS_SPURIOUS_DISABLED` + `depth++`) is never retired by successful polling or by `enable_irq()` consuming the depth → enabled IRQ force-polled at 10 Hz forever | **2** | Feasible with irq_sim shared handler, needs maintainer ack on semantics |

---

## F1 — Proc handler registration races `free_irq`: UAF on freed `irqaction` (4/5, UNVERIFIED)

**Locations (re-read confirmed):**

- `kernel/irq/manage.c:1814-1823` — `__setup_irq()` success tail:
  ```c
  raw_spin_unlock_irqrestore(&desc->lock, flags);   // 1814
  chip_bus_sync_unlock(desc);                       // 1815
  mutex_unlock(&desc->request_mutex);               // 1816
  wake_up_and_wait_for_irq_thread_ready(desc, new); // 1818
  register_irq_proc(irq, desc);                     // 1821
  new->dir = NULL;                                  // 1822
  register_handler_proc(irq, new);                  // 1823
  ```
- `kernel/irq/proc.c:314-326` — `register_handler_proc()` reads
  `action->dir`/`action->name` (319), `strscpy(name, action->name)` (322),
  writes `action->dir = proc_mkdir(...)` (325), all with no lock held
  (`name_unique()` at proc.c:300-312 takes/releases `desc->lock` internally
  and does not extend protection past its return).
- Free side: `kernel/irq/manage.c:1942` (`unregister_handler_proc(irq, action)`,
  a no-op while `action->dir == NULL`), `:1997-2002` (mutex released,
  `kfree(action->secondary)`, `return action`), `:2040` (`kfree(action)` in
  `free_irq()`).

**Race:** thread A is in `request_threaded_irq()`/`__setup_irq()` past
line 1816 (window is wide: it includes `wake_up_and_wait_for_irq_thread_ready`
at 1818-1819, i.e. a thread-creation/scheduling wait). Thread B calls
`free_irq(irq, dev_id)` for the just-installed action: it acquires
`request_mutex`, unlinks the action, `unregister_handler_proc()` sees
`dir == NULL`, synchronizes, stops the thread, and `free_irq()` returns
after `kfree(action)` (2040). Thread A then resumes in
`register_handler_proc()`: UAF read of `action->name` (proc.c:319,322),
UAF write `action->dir = ...` (325) to freed slab, and a leaked
`/proc/irq/<n>/<name>` directory whose owner is gone.

**Why this is in-contract:** `__setup_irq()`'s own locking comment
(manage.c:1468-1476) states `desc->request_mutex` "Provides serialization
against a concurrent free_irq()", and the comment at 1565-1570 explicitly
designs for a concurrent `__free_irq()`. Dropping the mutex before the
proc-registration tail breaks that stated invariant. Note the free path
already calls `unregister_handler_proc()` at manage.c:1942 *while holding*
`request_mutex`, so holding the same mutex across registration is
precedented and deadlock-free w.r.t. proc (no `desc->lock` needed across
`proc_mkdir()`; `name_unique()` takes it briefly).

**Fix sketch:** move `register_irq_proc()`/`register_handler_proc()`
(1821-1823) under `request_mutex` (e.g. perform them before line 1816,
after the spin/bus unlocks), or re-acquire `request_mutex` around
1818-1823. Keep them outside `desc->lock` (proc may sleep).

**Proof feasibility:** high. `CONFIG_PROC_FS=y` (default), a threaded IRQ
(`thread_fn != NULL`) on an `irq_sim`/loopback IRQ: one kthread loops
`request_threaded_irq()` while another loops `free_irq()` with the same
`dev_id`, under KASAN. The 1818 wait makes the window large. Expected:
KASAN UAF write at proc.c:325 / read at 322.

**Duplicate status:** UNVERIFIED (blocked, see gate above).

## F2 — SW-resend tasklet runs a descriptor with no lifetime hold (3/5, UNVERIFIED)

**Locations:**

- `kernel/irq/resend.c:31-44` — `resend_irqs()` tasklet: pops the node
  (`hlist_del_init`, 38), drops `irq_resend_lock` (40), then calls
  `desc->handle_irq(desc)` (41) holding neither a desc refcount (`rcuref`)
  nor RCU protection.
- `kernel/irq/resend.c:49-83` — `irq_sw_resend()` enqueues `desc` (77-80)
  with no ref taken; for nested IRQs it silently substitutes the parent
  desc (`irq_to_desc(desc->parent_irq)`, 71) — looked up with no RCU/ref
  and without re-checking the parent's `irqd_is_handle_enforce_irqctx`
  (checked only on the child at 55) or parent activation state.
- `kernel/irq/resend.c:85-89` + `kernel/irq/chip.c:326-329` —
  `clear_irq_resend()` (called from `irq_shutdown()`) only removes the
  node *if still queued*. Once the tasklet has popped it (resend.c:38),
  clear is a no-op: shutdown proceeds while the tasklet is between
  lines 40-41 with a bare `desc` pointer.

**Impact:** concurrent last-action `free_irq()` + domain teardown
(`irq_free_descs()` → `free_desc()` → `irq_desc_put_ref()` /
`irq_desc_free_rcu()`, irqdesc.c:485-503,873-883 — supporting read) can
free the descriptor while the tasklet is about to dereference
`desc->handle_irq` (resend.c:41) or while a flow handler reads
`desc->irq_data.chip` etc. Also, for a nested child, `irq_shutdown(child)`
clears the child's (absent) node, not the queued parent node, so a
resend for a freed child still fires the parent handler.

`CONFIG_HARDIRQS_SW_RESEND` is selected on x86 (arch/x86/Kconfig:186) and
arm64 (arch/arm64/Kconfig:145), so the path is live on mainstream builds.

**Fix sketch:** mirror the established pattern in proc.c:614-626
(`guard(rcu)` + `irq_desc_get_ref()`): take a desc ref when enqueuing in
`irq_sw_resend()` (under RCU for the parent substitution), drop it in
`clear_irq_resend()` only when the node was actually queued/removed, and
drop it in the tasklet after the handler call for the popped node.

**Proof feasibility:** low-medium. Needs a resend-capable chip (no hw
retrigger), `irq_inject_interrupt()` or pending-IRQ resend, raced against
domain free under KASAN. The queued-vs-popped window is small.

**Duplicate status:** UNVERIFIED (blocked).

## F3 — Spurious/misrouted scans iterate descs with no RCU/ref (3/5, UNVERIFIED)

**Locations:**

- `kernel/irq/spurious.c:80-104` — `misrouted_irq()`: `for_each_irq_desc`
  (90) → `try_one_irq(desc, false)` (97).
- `kernel/irq/spurious.c:106-133` — `poll_spurious_irqs()` timer:
  `for_each_irq_desc` (115), unlocked `READ_ONCE(desc->istate)` (122),
  then `try_one_irq(desc, true)` (127) which takes `desc->lock`
  (spurious.c:33). The timer re-arms unconditionally every
  `POLL_SPURIOUS_IRQ_INTERVAL` (132) once any IRQ has ever been
  spurious-disabled (armed at spurious.c:377).
- Supporting: `for_each_irq_desc` is `irq_to_desc()` per index
  (include/linux/irqnr.h:13-20); sparse `irq_to_desc()` is an RCU maple
  tree load (irqdesc.c:420-423, tree created `MT_FLAGS_USE_RCU` +
  `MT_FLAGS_LOCK_EXTERN` at irqdesc.c:177-181). Descs are deleted and
  the initial `rcuref` dropped in `free_desc()` (irqdesc.c:485-503),
  with memory released via `call_rcu` (irqdesc.c:474-483) — protection
  that only helps RCU readers, which neither scan is.

**Race:** a desc being freed by `irq_free_descs()` (domain teardown)
during the 100 ms poller scan (or during an `irqfixup` misrouted scan
from hardirq context) can be traversed by the maple-tree load, read at
spurious.c:122, or locked at spurious.c:33 after its memory is released.
`__free_irq()` does not clear `IRQS_SPURIOUS_DISABLED`, so the poller
keeps visiting action-less descs until desc teardown.

**Fix sketch:** per-descriptor `rcu_read_lock()` + `irq_desc_get_ref()`
(the proc.c:614-626 pattern), `irq_desc_put_ref()` after `try_one_irq()`;
skip on failed ref acquisition.

**Proof feasibility:** medium-hard. Arm the timer once (force a spurious
disable via a misbehaving irq_sim handler), then churn
domain alloc/free (irq_sim create/destroy) under KASAN while the poller
scans every 100 ms. Window per desc is small but the scan repeats
forever and covers all descs.

**Duplicate status:** UNVERIFIED (blocked).

## F4 — Unlocked `irq_default_affinity` copy vs. readers (2/5, UNVERIFIED)

**Locations:**

- Writer: `kernel/irq/proc.c:235-264`, `cpumask_copy(irq_default_affinity,
  new_value)` at proc.c:258 — no lock of any kind.
- Readers: `kernel/irq/proc.c:229-233` (show, unlocked);
  `kernel/irq/manage.c:594-631` — `irq_setup_affinity()` takes a local
  static `mask_lock` (manage.c:599, `guard` at 606) but the writer never
  takes it, and `set = irq_default_affinity` is read at manage.c:596.
  (Also unlocked readers in kernel/irq/affinity.c:65,94 — supporting read.)

**Impact:** on masks wider than one unsigned long (`NR_CPUS >
BITS_PER_LONG`), a root write to `/proc/irq/default_smp_affinity` racing
an IRQ startup can produce a torn mask (old/new word mix) fed to
`irq_do_set_affinity()` (manage.c:631); if the torn mask has no online
CPU, startup fails silently (return ignored at chip.c:286-290 call
sites). On all configs it is a KCSAN-detectable data race on the mask
words. Root-only trigger, hence low score.

**Fix sketch:** one shared lock for `irq_default_affinity` contents
(e.g. promote manage.c:599's `mask_lock` to file scope via internals.h
and take it in `default_affinity_write()`/`default_affinity_show()`),
or an accessor pair in manage.c.

**Proof feasibility:** KCSAN with `NR_CPUS>64` while writing the proc
file in a loop during device probe/IRQ startup churn.

**Duplicate status:** UNVERIFIED (blocked).

## F5 — `handle_nested_irq()` NULL-desc deref (3/5, UNVERIFIED)

**Location:** `kernel/irq/chip.c:575-600`, re-read confirmed:

```c
struct irq_desc *desc = irq_to_desc(irq);          // 577
scoped_guard(raw_spinlock_irq, &desc->lock) { ... } // 583  <- NULL deref
```

No NULL check (compare `irq_wake_thread()`, manage.c:1303-1307, which
checks `!desc` and returns). On `CONFIG_SPARSE_IRQ` (default on x86/arm64),
`irq_to_desc()` returns NULL for holes/unallocated IRQs (irqdesc.c:420-423;
the non-sparse variant bounds-checks at irqdesc.c:628-631), so calling
the exported `handle_nested_irq()` with an unallocated IRQ number panics
in the guard. Secondary issue: the loop at chip.c:593-594 calls
`action->thread_fn(...)` per action with no NULL check; safe only if the
caller guarantees a nested-thread desc (setup enforces `thread_fn` at
manage.c:1517-1521), which the exported API does not state.

**Fix sketch:** `if (!desc) return;` after chip.c:577 (optionally
`WARN_ON_ONCE`), and guard `thread_fn` in the loop.

**Proof feasibility:** trivial — a test module calling
`handle_nested_irq()` with a large unallocated sparse IRQ number oopses
immediately under sparse IRQ. Maintainer risk: "caller must pass a valid
nested IRQ" — hence 3/5 despite easy proof; still strictly better than a
panic and consistent with sibling APIs.

**Duplicate status:** UNVERIFIED (blocked).

## F6 — Spurious-disable accounting never retires the state (2/5, UNVERIFIED)

**Locations:**

- `kernel/irq/spurious.c:372-377` — `note_interrupt()` disables:
  `IRQS_SPURIOUS_DISABLED` set, `desc->depth++`, `irq_disable(desc)`,
  poller armed.
- `kernel/irq/spurious.c:106-129` — poller calls `try_one_irq(desc, true)`
  and **ignores its return** (127): a handler that starts returning
  `IRQ_HANDLED` again never clears the flag or re-enables the line.
- `kernel/irq/manage.c:771-801` — `__enable_irq()` has no handling of
  `IRQS_SPURIOUS_DISABLED`: the `depth==1` case (779-796) starts the IRQ
  up while the flag stays set, so the poller keeps force-polling
  (`force=true` bypasses the disabled check at spurious.c:47-48) a now
  enabled IRQ at 10 Hz indefinitely. The flag is only cleared on handler
  (re)registration: manage.c:1748 (!shared) and 1808-1810 (shared).

**Impact:** shared handlers get invoked spuriously 10×/s forever after
any `enable_irq()` that consumed the spurious depth reference, and a
recovered device is never un-disabled by polling — accounting state and
hardware state diverge. This may be partly intended ("re-enable on new
handler" design at manage.c:1804-1806), so it needs maintainer
confirmation of intended lifecycle before submission; hence 2/5.

**Fix sketch (if maintainers agree):** clear `IRQS_SPURIOUS_DISABLED`
in `__enable_irq()`'s `depth==1` startup path, and/or retire the flag
(and `__enable_irq()`) in `poll_spurious_irqs()` when `try_one_irq()`
reports `IRQ_HANDLED` under the desc lock.

**Proof feasibility:** feasible with an irq_sim shared handler: return
`IRQ_NONE` ≥100k times to trip the disable, flip to `IRQ_HANDLED`,
`enable_irq()` from the test module, then count handler invocations
from polling with no interrupts raised.

**Duplicate status:** UNVERIFIED (blocked).

---

## Areas checked and rejected (no mergeable bug found)

- **Affinity-mask parsing overflow (`/proc/irq` writes):** `write_irq_affinity()`
  (proc.c:137-177) and `default_affinity_write()` (proc.c:235-264) delegate
  to `cpumask_parse_user`/`cpumask_parselist_user`, which are overflow-checked:
  list numbers reject `>UINT_MAX` and `>= nbits` (`-EOVERFLOW`/`-ERANGE`,
  lib/bitmap-str.c:209-228,198-207); hex chunks reject >32-bit chunks and
  excess chunks (`-EOVERFLOW`, lib/bitmap-str.c:432,468-469,486-487).
  Empty/offline-only masks are rejected or sent to the arch auto-selector
  (proc.c:162-172,253-256). No overflow found. (Write handlers ignoring
  `*pos` and re-parsing partial writes as whole masks is a root-only
  semantic wart shared with many proc handlers — not submitted.)
- **`/proc/irq` show NULL-desc:** `show_irq_affinity()` (proc.c:48-83),
  affinity-hint/node/spurious shows (proc.c:85-101,279-296) do not NULL-check
  `irq_to_desc()`, but procfs rundown (`proc_entry_rundown` force-closing
  openers before desc deletion; `free_desc()` unregisters proc *before*
  deleting the desc, irqdesc.c:490,502) makes this safe as the proc.c:20-36
  comment claims. `irq_spurious_proc_show()` (proc.c:288-296) reads counters
  unlocked — display-only benign race, not submitted.
- **Secondary-thread stop in `__free_irq()`** (manage.c:1973-1977): the
  `action->secondary` thread is only stopped when `action->thread` is set;
  a secondary without a primary thread is unreachable through the public
  API (both are created together at manage.c:1541-1550). Rejected.
- **`__free_percpu_irq()`** (manage.c:2418-2464) does not
  shutdown/deactivate/release resources like `__free_irq()` (1979-1995),
  but per-cpu-devid IRQs are documented as manually disabled per CPU
  before freeing (manage.c:2471-2474) and lines are reused in place;
  assessed as intentional contract, not submitted.
- **`irq_chip_*_parent` wrappers** (chip.c:1210-1500) dereference
  `parent_data`/`chip`/callbacks without NULL checks in several helpers
  (e.g. `irq_chip_pre_redirect_parent` chip.c:1210-1215,
  `irq_chip_enable_parent` chip.c:1304-1311). Callers are hierarchy chips
  that contractually guarantee a parent with the callback (cf. the checked
  variants at chip.c:1227-1238); no in-tree caller reaching them with a
  NULL parent was found. `irq_chip_redirect_set_affinity()` (chip.c:1503-1512)
  would store `nr_cpu_ids` as target for an empty mask, but the core
  never calls it with an empty mask on the non-force path
  (manage.c:284-290). Rejected as caller-contract, noted for completeness.
- **`note_interrupt()` arithmetic** (spurious.c:334-379): the
  `irqs_unhandled -= ok` misrouted credit (352) cannot underflow in
  practice (the `IRQ_NONE` path just set it ≥1; wrap needs ~4B unhandled
  IRQs inside the aging window). The 100k window/`>99900` threshold is
  as documented (spurious.c:144-151). No feasible accounting bug beyond F6.

## Method / caveats

Static audit only (per constraints: no build/run). Severity judgments for
F1-F3 rely on the desc `rcuref`/RCU lifetime model in irqdesc.c and on
`free_irq`/`irq_free_descs` reachability while other CPUs/contexts proceed
concurrently; each finding states the counter-argument (caller contract)
a maintainer may raise. All scores include proof feasibility as listed.
Re-run the duplicate gate (lore/PatchWork/syzbot) before submitting any
of F1-F6.
