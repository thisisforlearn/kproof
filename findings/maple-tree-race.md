# maple_tree: KCSAN data-race in mas_wr_store_entry / mtree_load

## Status

- syzbot bug `caa2ebc5f1f594970675`, **open** upstream ("KCSAN: data-race in
  mas_wr_store_entry / mtree_load").
- First crash 2026-07-26, C reproducer found 2026-09-24, still crashing on
  2026-11-25 (21 crashes on the dashboard, last crash ~12 days before the
  2026-12-08 snapshot). No cause bisection. Triage labels: `race:harmful`,
  `prio:high`.
- Local tree is mainline at `36727e33dc6a` (2026-12-07). The exact racy code is
  still present: `mte_set_node_dead()` / `ma_dead_node()` are unchanged, and
  there are no `READ_ONCE`/`WRITE_ONCE`/`data_race()` annotations on
  `node->parent` in `lib/maple_tree.c` or `include/linux/maple_tree.h`.
- No fix for this race is merged as of 2026-12-07.

## Race analysis (file:line)

Racing object: `struct maple_node.parent`, offset 0 of a 256-byte-aligned
`maple_node` (`include/linux/maple_tree.h:325-344`). It is one aligned machine
word (8 bytes on 64-bit, 4 on 32-bit). `MAPLE_NODE_MASK` is 255
(`include/linux/maple_tree.h:39`); the low bits of a live parent pointer encode
the parent node type and slot (`include/linux/maple_tree.h:41-68`).

Writer (marks the old node dead):

- `mte_set_node_dead()` `lib/maple_tree.c:303-307`
  - store: line 305 `mte_to_node(mn)->parent = ma_parent_ptr(mte_to_node(mn));`
  - `smp_wmb()`: line 306 (`/* Needed for RCU */`)
- Call chain in the report:
  `mas_wr_store_entry()` `lib/maple_tree.c:3552` (case `wr_node_store`,
  3568-3570) -> `mas_wr_node_store()` 3149 (RCU branch 3235-3239) ->
  `mas_replace_node()` 1626 (call 1630) -> `mas_put_in_tree()` 1596 (call
  1615).

Reader (dead-node check inside an RCU lookup):

- `ma_dead_node()` `lib/maple_tree.c:499-507`
  - `smp_rmb()`: line 504 (`/* Do not reorder reads from the node prior to the
    parent check */`)
  - load: line 505 `parent = (void *)((unsigned long) node->parent & ~MAPLE_NODE_MASK);`
  - returns `parent == node` (self-pointer means dead)
- Call chain in the report:
  `mtree_load()` `lib/maple_tree.c:5828` (`rcu_read_lock()` 5834, lookup at
  5847) -> `mtree_lookup_walk()` 2988 (dead check 3012).

The reported values match this exactly: the racing address is the node base
(256-byte aligned), the old value `0xffff888100b7f70e` is a live parent pointer
with low-bit type/slot encoding, and the new value `0xffff88810493bb00` is the
node's own address (dead marker, low bits zero). The report's line numbers are
from an earlier revision; the functions are the same.

## Harmful or not: verdict

**Benign protocol race / intentional lockless read. Not a torn-state or
memory-safety bug.** (It is a genuine C-level data race on plain accesses, so
KCSAN's report is technically accurate; the "harmful" inference is not.)

Justification:

1. **Documented design.** `include/linux/maple_tree.h:16-26`: "Removed nodes
   have their ->parent set to point to themselves. RCU readers check ->parent
   before relying on the value that they loaded from the slots array."
   The race is the handshake itself: a reader can only learn that a node died
   by reading the word the writer uses to kill it.
2. **Deliberate barrier protocol.** The store is followed by `smp_wmb()` and
   the check is preceded by `smp_rmb()`: writer "flag store -> wmb -> later node
   stores (rcu_head arming)"; reader "earlier node reads -> rmb -> flag load".
   This pairing was itself hardened upstream in 2023 ("maple_tree: fix write
   memory barrier of nodes once dead for RCU mode", "maple_tree: add smp_rmb()
   to dead node detection", "maple_tree: be more cautious about dead nodes").
   The 2023 changelog states the intent: readers must be able to identify a
   dead node "before using the pivot values".
3. **No tearing.** Both sides access one naturally aligned machine word. The
   only two possible values are a complete live parent pointer or the complete
   self-pointer; there is no partially-updated third state on any supported
   architecture.
4. **Lifetime is RCU-protected.** The old node is freed with `kfree_rcu()` via
   `ma_free_rcu()` (`lib/maple_tree.c:170-174`) from `mas_free()`
   (1111-1114), after the replacement is published. The reader holds
   `rcu_read_lock()`, so even a reader that misses the dead transition cannot
   touch freed memory; it can only return a stale but self-consistent RCU
   result, which is legal for `mtree_load()`.
5. **A missed dead check cannot expose rcu_head-corrupted data.** The
   `rcu_head` overlaps `slot[0..1]`/`pivot[0..1]`, not `parent`; its stores are
   ordered after the parent store by the `smp_wmb()`. A reader that consumed
   those stores must observe `parent == node` on the subsequent `smp_rmb()`
   check. (Pivot-vs-rcu_head races are a separate, also-benign class; see Hui
   Zhu's patch below.)
6. **No lock can remove the race** without abandoning the lockless RCU read
   path that `mtree_load()` is built around.

Residual concern: these are plain C accesses in a racy context (undefined
behaviour at the language level), so a compiler is in principle free to
reload/duplicate them. `READ_ONCE()`/`WRITE_ONCE()` (or `data_race()`) would
remove that freedom and silence KCSAN without adding any runtime cost.

## Existing discussion

- syzbot report, 2026-07-26:
  https://lore.kernel.org/all/6a65ac92.70955b6c.323240.002e.GAE@google.com/
- Thomas Gleixner, 2026-07-27: https://lore.kernel.org/all/87fr14ik28.ffs@fw13/
  - adds the maple-tree people and leaves the report quoted; no technical
  conclusion.
- syzbot, 2026-09-24 (C reproducer): https://lore.kernel.org/all/6ab592fa.7428d045.30104c.0009.GAE@google.com/
- Hui Zhu, "[PATCH] maple_tree: Annotate lockless pivot reads for KCSAN",
  2026-08-26: https://lore.kernel.org/all/20260826074430.1139325-1-hui.zhu@linux.dev/
  - a related but different race (pivots vs `rcu_head` arming); not merged.
  - Liam Howlett's reply 2026-08-27: https://lore.kernel.org/all/kpzm3pcwxwnzk5kngcsfcybzst5jtyrdcphd3hcpmoc6dbtswq@atn5yddl23qx/
    - "I don't agree that it is worth doing, especially half of it"; suggests
    a `__data_racy` type qualifier or a Makefile KCSAN option instead; "I also
    don't think a benign race needs a Fixes tag".
- Earlier reports of the same class: 2024-09-23 (`mas_wr_store_entry /
  mtree_range_walk`, Lorenzo Stoakes/Marco Elver), 2026-03-11 (Jianzhou Zhao),
  2026-04-17 (https://lore.kernel.org/all/twv35g3umuktagxixl7q4upjz6hxf2rkep2ophcwz2qzbschrf@dy7lcxu5wrly/)
  - Liam: "This will work unless we tear aligned unsigned long writes/reads";
  debating `data_race()` vs `READ_ONCE`/`WRITE_ONCE`.
  - Marco Elver: the compiler may reload pivots between two loads, so the
  annotation discussion is about compiler guarantees, not the barrier protocol.
- Adjacent 2026 RCU-mode fixes (merged, not this race): "maple_tree: fix
  maple_range_64 crashes in RCU mode" (CVE-2026-142895, Dimitris Charisis) and
  "maple_tree: fix rcu reader NULL dereference after the tree is emptied"
  (Liam Howlett).

## Fix sketch

Minimal annotation-only change (no functional or locking change), in
`lib/maple_tree.c`:

```c
static inline void mte_set_node_dead(struct maple_enode *mn)
{
	struct maple_node *node = mte_to_node(mn);

	/* Pairs with smp_rmb() in ma_dead_node(). Intentional KCSAN race. */
	WRITE_ONCE(node->parent, ma_parent_ptr(node));
	smp_wmb(); /* Needed for RCU */
}

static __always_inline bool ma_dead_node(const struct maple_node *node)
{
	struct maple_node *parent;

	/* Do not reorder reads from the node prior to the parent check */
	smp_rmb();
	parent = (void *)((unsigned long)READ_ONCE(node->parent) &
			  ~MAPLE_NODE_MASK);
	return (parent == node);
}
```

Notes:

- Alternative accepted style in the discussion: `data_race(node->parent)` on
  the read (and/or the write), or a `__data_racy` qualifier on the field, or a
  KCSAN Makefile option. `READ_ONCE`/`WRITE_ONCE` is preferable because it also
  constrains the compiler.
- Keep `smp_wmb()`/`smp_rmb()`. `smp_store_release()` would order *prior*
  stores before the parent store, but the protocol needs the parent store
  ordered before *later* rcu_head stores; `smp_load_acquire()` would order
  later loads after the parent load, but the protocol needs earlier pivot loads
  ordered before it.
- Do not add a lock to `mtree_load()`: the read side is deliberately lockless
  under RCU.
- A complete annotation would also cover the other `parent` reads on RCU walk
  paths (`mte_parent()`, `mas_ascend()`, ...), which is why maintainers have
  hesitated to do it piecemeal.
- Validation: syzbot C reproducer exists (`#syz test` with the patch), and
  `tools/testing/radix-tree/maple.c` contains RCU-mode concurrent
  reader/writer tests.

## Confidence

- High that the reported race is the documented dead-node handshake on
  `maple_node.parent` and is not a tearing/UAF bug (the barrier protocol,
  RCU lifetime, and value semantics are all explicit in code and history).
- Medium-high that the maintainer-accepted resolution is a KCSAN annotation
  rather than a functional change (stated in the August 2026 thread; nothing
  merged yet).
- Lower confidence on the exact annotation mechanism (`READ_ONCE`/`WRITE_ONCE`
  vs `data_race()` vs `__data_racy`), which is an open maintainer preference.

## Five-line summary

1. KCSAN reports `mte_set_node_dead()` storing `node->parent = node` racing with `ma_dead_node()` loading `node->parent` in `mtree_load()`.
2. This is the maple tree's documented dead-node flag: aligned word, only two complete values, with `smp_wmb()`/`smp_rmb()` pairing and RCU-delayed freeing.
3. Verdict: intentional lockless read, benign for memory safety and non-torn; it is a true C data race but not a harmful one.
4. Prior reports and a 2026 annotation patch exist; maintainers discussed `data_race()`/`READ_ONCE`/`__data_racy` but nothing is merged.
5. Minimal fix: annotate the parent store/load with `WRITE_ONCE`/`READ_ONCE` (or `data_race()`), keeping the barriers; do not add a lock.
