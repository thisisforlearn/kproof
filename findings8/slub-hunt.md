# kproof wave8 — SLUB hunt (`mm/slub.c` only)

- Date: 2026-12-15
- Kernel: READ-ONLY at `D:\bugs-in-linux\linux`, HEAD
  `36727e33dc6a7655d52370afb22696a0b418d70c` (2026-12-07,
  "myri10ge: fix arm64 build error"; shallow/single-commit checkout,
  pre-existing worktree modifications outside scope untouched).
- Scope honoured: findings are located in `linux/mm/slub.c` only
  (incl. its kmem_cache sysfs stores). `mm/slab_common.c` is cited
  only as reachability context (sanity-check / alias / alignment
  helpers feeding `do_kmem_cache_create()`); no finding is filed
  there. Nothing in the kernel tree was modified, built or run.
- Method: line-by-line audit of cache creation
  (`calculate_sizes()`, `calculate_order()`, `calc_slab_order()`),
  all sysfs store handlers, partial-list accounting
  (`__add_partial`/`remove_partial`, `get_partial_node_bulk()`,
  `__refill_objects_node()`, `__slab_free()`,
  `free_to_partial_list()`, `__kmem_cache_do_shrink()`,
  `count_partial_free_approx()`, `validate_slab_node()`), and
  creation error paths (`do_kmem_cache_create()` →
  `__kmem_cache_release()`/`pcs_destroy()`/`free_kmem_cache_nodes()`).
  Every cited line was re-read after drafting.

## HARD GATE — duplicate search: **UNVERIFIED (blocked)**

No candidate below is cleared as a non-duplicate. Attempts on
2026-12-15, recorded verbatim:

| Source | Attempt | Result |
|---|---|---|
| Web search (5 queries: `calculate_sizes` overflow, PatchWork slub, syzbot slub, slub `min_partial` bound, `setup_slub_min_order` cap) | `websearch` tool | **HTTP 402 failure on all 5** |
| lore.kernel.org | `webfetch https://lore.kernel.org/all/?q=slub+calculate_sizes+overflow` | Anubis bot wall ("Making sure you're not a bot! … Proof of Work") |
| lore.kernel.org via real Chrome (browse) | navigate same URL, snapshot | Anubis PoW page (Difficulty 20); subsequent snapshot timed out — tab closed, no retry loop |
| patchwork.kernel.org | `webfetch https://patchwork.kernel.org/api/1.1/patches/?q=slub+calculate_sizes` | Same Anubis bot wall |
| DuckDuckGo HTML | two `webfetch` searches | Bot challenge ("bots use DuckDuckGo too") |
| syzkaller.appspot.com | `webfetch …/lookup?query=slub+calculate_sizes` | Returned generic syzbot dashboard only; no title-specific hit surfaced |

Disposition per instructions: with the gate blocked, all candidates
are marked **UNVERIFIED** below and must not be submitted until the
lore/PatchWork/syzbot searches are re-run successfully. No duplicate
was confirmed, so nothing was dropped on duplication grounds.

## Candidate summary

| # | Finding (all `linux/mm/slub.c`) | Gate | Score /5* |
|---|---|---|---|
| F1 | `calculate_sizes()` unchecked `unsigned int` wrapping: near-`UINT_MAX` object sizes wrap to a tiny/zero `s->size`; non-power-of-two / wrapping `align` breaks the `ALIGN()` precondition, yields misaligned objects or `s->size == 0` → `reciprocal_value(0)` divide-by-zero | UNVERIFIED | **3** |
| F2 | `min_partial_store()` accepts any `unsigned long` (0 … `ULONG_MAX`), unlike creation-time clamping to `[MIN_PARTIAL, MAX_PARTIAL]` = [5, 10] | UNVERIFIED | **2** |
| F3 | `setup_slub_min_order()` never caps `slub_min_order` at `MAX_PAGE_ORDER` (asymmetric with `setup_slub_max_order()`), allowing oversized shifts in `order_objects()` | UNVERIFIED | **2** |

\* Score = mergeability × proof feasibility combined. Rationale per
finding below; the decisive discounts are (a) all three need a
privileged actor (kernel module / root sysfs / bootloader cmdline),
and (b) F1 is unreachable when `CONFIG_DEBUG_VM=y` (see caveat).

---

## F1 — `calculate_sizes()` integer wrapping on object size and alignment — 3/5, UNVERIFIED

### Location (re-read confirmed)

`linux/mm/slub.c:8060-8214`, `calculate_sizes()`:

- `:8063` `unsigned int size = s->object_size;`
- `:8072` `size = ALIGN(size, sizeof(void *));` — unchecked wrap
- `:8093` `size += sizeof(void *);` (redzone) — unchecked
- `:8124` `size += sizeof(void *);` (freeptr relocation) — unchecked
- `:8143-8147` track/orig-size additions — unchecked
- `:8151` `kasan_cache_create(s, &size, &s->flags);` (receives wrapped size)
- `:8161-8165` redzone pad additions, `ALIGN(s->red_left_pad, s->align)` — unchecked
- `:8174` `aligned_size = ALIGN(size, s->align);`
- `:8176-8178` `(aligned_size - size >= cache_obj_ext_size(s))` — unsigned
  subtraction, true whenever `ALIGN` wrapped *below* `size`, spuriously
  setting `SLAB_OBJ_EXT_IN_OBJ` (64-bit + `CONFIG_SLAB_OBJ_EXT` only)
- `:8182-8184` `s->size = size; s->reciprocal_size = reciprocal_value(size);`
  — `reciprocal_value(0)` divides by zero (`lib/math/reciprocal_div.c:23-25`,
  `do_div(m, d)` with `d == 0`)
- `:8186-8187` the only rejection is `(int)order < 0` from
  `calculate_order()` — which a wrapped-to-small size *passes*
- `:8213` `return !!oo_objects(s->oo);` — non-zero for any small wrapped size

`ALIGN(x, a)` (`include/vdso/align.h:7-8`) documents "a is a power of 2
value"; `s->align` is never validated as a power of two anywhere on the
path into `calculate_sizes()` (`do_kmem_cache_create()` copies it
verbatim at `mm/slub.c:8868`).

### Triggers (arithmetic verified by uint32 simulation in PowerShell)

All sizes/alignments are `unsigned int` API parameters
(`include/linux/slab.h:390,394`).

1. **Object-size wrap, clean creation (best PoC):**
   `object_size = 0xFFFFFFF9`, any sane align (8), flags
   `SLAB_NO_MERGE | SLAB_TYPESAFE_BY_RCU`:
   `ALIGN(0xFFFFFFF9, 8) = 0x00000000` (verified: `FFFFFFF9 → 00000000`),
   `s->inuse = 0` (`:8100`), freeptr-relocation branch (`:8102-8124`)
   sets `s->offset = 0`, `size = 8`; final `ALIGN(8, 8) = 8`.
   `calculate_order(8)` succeeds → **cache creation succeeds** with
   `s->object_size = 4294967289` but `s->size = 8`, `s->inuse = 0`.
   (Without the TYPESAFE/POISON branch, `:8134` instead sets
   `s->offset = ALIGN_DOWN(0xFFFFFFF9/2, 8) = 0x7FFFFFF8`, and
   `s->size = 0` hits trigger 3.)
2. **Non-power-of-two align, silent misalignment:**
   `object_size = 64`, `align = 24` (survives the `ALIGN(align, 8)`
   normalisation in the caller, still 24):
   `ALIGN(64, 24) = 64` (verified), so `s->size = 64`, but object *n*
   sits at `n*64`, and `64 % 24 = 16` — every object after the first
   violates the requested 24-byte alignment. `/sys/kernel/slab/<cache>/align`
   (`mm/slub.c:9322-9326`) still reports 24.
3. **Wrapping align → divide-by-zero panic:**
   `align = 0xFFFFFFF9…0xFFFFFFFF` normalises to `s->align = 0` in the
   caller, so `ALIGN(size, 0) = 0` (`:8174`), `s->size = 0`, and
   `:8183 reciprocal_value(0)` panics (`do_div` by zero).
   `align = 0xFFFFFFF8` (non-power-of-two) likewise collapses
   `ALIGN(64, 0xFFFFFFF8)` to 0. Any align in
   `0x80000000…` range also produces a `s->size` far below `s->inuse`.

### Reachability caveats (must state in any submission)

- `mm/slab_common.c:103-122`: `kmem_cache_sanity_check()` rejects
  `!size || size > KMALLOC_MAX_SIZE` **only under `CONFIG_DEBUG_VM`**;
  the `#else` stub returns 0 unconditionally. `DEBUG_VM` defaults to
  `n` (`lib/Kconfig.debug:877-884`) and is absent from x86_64 defconfig,
  so the wrap path is reachable in a defconfig build — but **not**
  with `DEBUG_VM=y`. This config dependence is the main reason F1
  scores 3/5 rather than higher.
- Without `SLAB_NO_MERGE`, `find_mergeable()` (`mm/slab_common.c:194-230`)
  may alias a wrapped request onto an existing small cache *before*
  `calculate_sizes()` is reached (and would then inflate that cache's
  `object_size` at `mm/slab_common.c:284`). PoCs must use
  `SLAB_NO_MERGE`/`SLAB_NEVER_MERGE` to force the `create_cache()` →
  `do_kmem_cache_create()` path audited here. (Flagged as context
  only; that alias path is outside this hunt's scope.)
- Only code that can call `kmem_cache_create()` — i.e. kernel code /
  a loadable module — can trigger F1. No unprivileged path exists.
  The bug is therefore a robustness/API-contract defect (creation
  *succeeds* with an inconsistent cache, or panics) rather than an
  exploitable memory-safety hole from userspace: a caller that then
  writes `object_size` bytes into an 8-byte-stride object corrupts
  the heap, but that caller already passed a nonsensical size.

### Proof feasibility in QEMU — assessed, high

Module loading is **not** required and is the wrong vehicle: the
cleaner harness is a built-in probe (e.g. `late_initcall`) linked
into the test kernel, which avoids `.ko` signing/vermagic/packing
entirely; if a module is preferred, x86_64 defconfig has
`CONFIG_MODULES=y`, so a `.ko` built against the same tree and
`insmod`-ed as root from the initramfs (existing kproof guest
pattern) also works. Assertions, in one boot, none of which write
past the real stride before destroying the cache:

- Trigger 1: `kmem_cache_create("wrap1", 0xFFFFFFF9, 0, SLAB_NO_MERGE|SLAB_TYPESAFE_BY_RCU, NULL)`
  returns non-NULL; print `kmem_cache_size(s)` (4294967289) vs
  `/sys/kernel/slab/wrap1/slab_size` (8) and `object_size` (huge).
  `kmem_cache_alloc()` one object, touch byte 0 only, free, destroy.
  KASAN/`slub_debug` are *not* needed for the oracle (sysfs values
  suffice); with KASAN_GENERIC, `kasan_cache_create` adds metadata to
  the wrapped size (`mm/kasan/generic.c:364-388`) but `s->size` stays
  orders of magnitude below `object_size`, so the oracle still holds.
- Trigger 2: create with `align = 24`, allocate ≥4 objects, print
  successive pointer deltas (64) and `ptr % 24` (16 for the 2nd) —
  deterministic, crash-free.
- Trigger 3 (panic leg, separate boot, run last):
  `align = 0xFFFFFFFF` → expect divide-error oops in
  `reciprocal_value()` from `calculate_sizes()` (`mm/slub.c:8183`).

### Suggested fix (in `mm/slub.c`, `calculate_sizes()` only)

Reject before any arithmetic can wrap, returning 0 (creation fails
with `-EINVAL` via `do_kmem_cache_create():8875-8876`):

- `if (!s->object_size || !is_power_of_2(s->align)) return 0;` at entry
  (legitimate aligns reaching this point are powers of two ≥
  `sizeof(void *)` via the caller's `calculate_alignment()`).
- Accumulate `size` with `check_add_overflow()`/checked `ALIGN`
  (`size_add`, `align` helpers) for every addition at
  `:8072,8093,8124,8143-8147,8161-8165,8174`; on overflow return 0.
- Defence-in-depth invariant before `:8182`:
  `if (!size || size < s->inuse || size < s->object_size) return 0;`

This keeps the (out-of-scope) `kmem_cache_sanity_check()` untouched
and makes SLUB self-consistent regardless of `CONFIG_DEBUG_VM`.

**Score: 3/5** — real wrap-to-success/panic, deterministic crash-free
oracles, identical fix confined to one function; discounted for
trusted-caller-only reachability, the `DEBUG_VM=y` gate, and the
UNVERIFIED duplicate gate.

---

## F2 — `min_partial` sysfs store is unbounded — 2/5, UNVERIFIED

### Location (re-read confirmed)

`linux/mm/slub.c:9357-9369`:

```c
err = kstrtoul(buf, 10, &min);
if (err)
    return err;
s->min_partial = min;
```

Contrast creation-time clamping at `mm/slub.c:8901-8902`:
`s->min_partial` is forced into `[MIN_PARTIAL, MAX_PARTIAL]` =
[5, 10] (`mm/slub.c:278,285`; 0/0 under `SLUB_TINY`). The store
accepts the full `unsigned long` range. Sibling stores are bounded
where it matters: `remote_node_defrag_ratio_store()` rejects
`ratio > 100` (`:9591-9592`), `cpu_partial_store()` rejects any
non-zero value (`:9386-9387`).

Consequences of extreme values (all uses re-read):

- `min_partial = ULONG_MAX`: empty slabs are *never* discarded on
  free (`mm/slub.c:5761`, `:5916` — `nr_partial >= min_partial` never
  true), so partial lists retain every emptied slab until explicit
  `kmem_cache_shrink()`; remote-node stealing is disabled
  (`:4037`, `:7500`). Memory-retention footgun.
- `min_partial = 0`: every slab that empties is discarded
  immediately (`:5916`), defeating the partial-list cache entirely.

### Assessment

The ABI doc (`Documentation/ABI/testing/sysfs-kernel-slab:292-301`)
specifies no range, the file is mode 0600 (root-only), and root can
already consume memory directly — so this is at most a hardening /
consistency nit ("creation clamps, store doesn't"). A maintainer
may reasonably reply that 0 and oversized values are legitimate
administrator tuning. Worth a one-line `min > MAX_PARTIAL`-style
discussion, not a standalone security fix.

### Proof feasibility — trivial

`echo 18446744073709551615 > /sys/kernel/slab/<any>/min_partial`
succeeds and `cat` reads it back; then allocate/free a burst in the
probe cache and watch `partial` slabs only grow. No module needed.

**Score: 2/5** — trivially provable, weak mergeability (root-only,
arguably intentional tunability), UNVERIFIED gate.

---

## F3 — `slab_min_order` boot parameter is never capped — 2/5, UNVERIFIED

### Location (re-read confirmed)

- `linux/mm/slub.c:8373-8385` `setup_slub_min_order()`: parses with
  `kstrtouint`, then `if (slub_min_order > slub_max_order)
  slub_max_order = slub_min_order;` — **no cap**.
- Asymmetry: `setup_slub_max_order()` (`:8393-8407`) *does* cap:
  `slub_max_order = min_t(unsigned int, slub_max_order,
  MAX_PAGE_ORDER);` (`:8401`) and pulls `slub_min_order` down.
  Depending on cmdline order, `slab_min_order=32` (parsed first)
  raises `slub_max_order` to 32, bypassing that cap entirely.
- Downstream UB: `calculate_order()` calls
  `order_objects(min_order, size)` (`:7781`) with
  `min_order = max(slub_min_order, …)` (`:7779-7780`), and
  `order_objects()` (`:638-641`) does
  `((unsigned int)PAGE_SIZE << order) / size` — shift ≥ 31 is UB for
  32-bit `unsigned int` (and ≥ 20 already truncates the slab size to
  0 on 4K pages, corrupting the order search).

### Assessment

`slab_min_order` is a `__core_param_cb` (`:8390-8391`): settable only
from the kernel command line by whoever controls boot. Same
"trusted boot" objection as F2, plus the setter asymmetry is easy
to point at. One-line fix mirrors `:8401`:
`slub_min_order = min_t(unsigned int, slub_min_order, MAX_PAGE_ORDER);`
before the propagation at `:8381-8382`.

### Proof feasibility — easy, one boot

Boot QEMU with `slab_min_order=32` and `CONFIG_UBSAN_SHIFT=y`:
expect a UBSAN "shift exponent 32 is too large" report in
`order_objects` during early cache creation
(`calculate_sizes` → `calculate_order`), where the boot caches are
created. No module/sysfs access needed.

**Score: 2/5** — clean reproducer, but bootloader-trusted input and
a likely "won't fix / documentation" maintainer response; UNVERIFIED
gate.

---

## Areas audited and cleared (no finding)

- **Other sysfs stores** (`mm/slub.c:9377-9391, 9522-9534, 9544-9557,
  9565-9574, 9582-9598, 9647-9655, 9669-9684`): `cpu_partial`
  (rejects non-zero), `remote_node_defrag_ratio` (≤100, `*10` cannot
  overflow), `validate`/`shrink`/`failslab`/stat-clear/`skip_kfence`
  (single-char `buf[0]` contracts, consistent with kernfs and with
  decades of slab sysfs style). Plain (non-`WRITE_ONCE`) vs
  `WRITE_ONCE` flag updates (`failslab_store:9551-9553` vs
  `skip_kfence_store:9674-9677`) can lose an update under concurrent
  root sysfs writes — root-only, stats/feature toggles, not pursued.
- **Partial-list accounting**: `set/clear_node_partial_state`
  (`:3626-3655`, `nr_partial` inc/dec) is only mutated under
  `n->list_lock` at every callsite checked. The intricate
  bulk-refill interplay — `get_partial_node_bulk()` clearing state
  (`:3851-3917`) → `__refill_objects_node()` (`:7400-7471`) →
  `__slab_try_return_freelist()` (`:5800-5827`) re-adding via
  `add_partial`, and `__slab_free()`'s "offlist, bulk refill will
  put it back" case (`:5901-5911`) — was traced through the
  concurrent-free interleavings; in each, the concurrent free itself
  performs the `add_partial` (`:5938-5940`), and the
  `new.inuse == 0`-while-offlist case is unreachable because the
  refill took ≥1 object (`:7426-7433`). `__kmem_cache_do_shrink()`
  (`:8500-8567`) discards only slabs read as empty under
  `list_lock` (no live object can be freed into them, none can be
  allocated from the removed list entry). `count_partial_free_approx()`
  (`:4388-4421`) double-scans overlapping head/tail when
  `nr_partial` is just over `MAX_PARTIAL_TO_SCAN`, but it is an
  explicitly approximate OOM-report statistic, capped by
  `node_nr_objs` (`:4417`). `show_slab_objects()`/`get_slabinfo()`
  (`:9230-9299`, `:10208-10228`) mix atomic and locked snapshots and
  can transiently print wrapped/negative-derived counts under
  concurrent churn — informational only, same class as existing
  slabinfo raciness. No accounting bug confirmed.
- **Creation error paths**: `do_kmem_cache_create()` (`:8855-8952`)
  relies on `err` staying `-EINVAL`/`-ENOMEM` until `:8932`; every
  `goto out` before that reaches `__kmem_cache_release()` (`:8948-8950`),
  which safely unwinds partially-built caches
  (`cache_random_seq_destroy`, `pcs_destroy:3126-3171` — explicitly
  tolerates NULL/partial `pcs->main`, `free_kmem_cache_nodes:7937-7958`
  — frees barns and nodes independently, NULL-tolerant percpu frees).
  `init_kmem_cache_nodes()` barn-loop failure (`:7994-8004`) and
  `init_percpu_sheaves()` mid-loop failure (`:7844-7884`) both unwind
  through that path without leaks. `sysfs_slab_add()` failure is
  deliberately non-fatal (`:8938-8943`, skip-`kobject_put` rationale
  at `:9872-9878` referencing commit `2420baa8e046`) and balances at
  destroy via `sysfs_slab_release()`. The one acknowledged leak —
  `alloc_single_from_new_slab()` on `alloc_debug_processing()`
  failure (`:3811-3819`, comment says "Leak memory of allocated
  slab") — is corruption-triggered, documented in-code, and frees
  nothing reachable; not filed.
- **`calculate_order()` inner arithmetic** (`:7752-7813`):
  `min_objects * size` (`:7780`) is bounded by
  `max_objects = order_objects(slub_max_order, size)` (`:7776-7777`)
  for any non-wrapped `size`; `calc_slab_order()`'s
  `(unsigned int)PAGE_SIZE << order` (`:7740`) is bounded by the
  capped `slub_max_order` — broken only via F3's cmdline path.

## Recommendation

1. Re-run the HARD GATE (lore / PatchWork / syzbot) when unblocked;
   drop any of F1–F3 found to be duplicates.
2. F1 is the only candidate worth a patch series (single-function
   fix in `mm/slub.c:calculate_sizes()`, crash-free QEMU oracles for
   triggers 1–2). Frame it honestly: reachable with
   `CONFIG_DEBUG_VM=n` (defconfig default), trusted-caller trigger,
   impact = inconsistent cache creation success / divide-by-zero
   panic instead of `-EINVAL`.
3. F2/F3 are optional hardening one-liners; submit only bundled
   with, or after, maintainer signal — both are privileged-input
   only and may be closed as working-as-intended.
