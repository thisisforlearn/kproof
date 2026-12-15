# kproof W8 — dma-buf core hunt (2026-12-15)

Scope audited line-by-line (kernel read-only, snapshot HEAD `36727e33d`):
`drivers/dma-buf/dma-buf.c` (1876 lines), `dma-fence.c` (1230),
`sync_file.c` (407), `dma-resv.c` (818; task's "reserved.c" — renamed in tree).
`dma-fence-chain.c` (288) also audited because the fence-chain hunt is
impossible without it; `dma-fence-unwrap.c`/headers/`mm/mmap.c` consulted
read-only only for iterator and caller-side semantics.

## HARD GATE — duplicate search: BLOCKED → all candidates UNVERIFIED

Attempts on 2026-12-15:

- `websearch` (4 queries: sync_file overflow, chain_walk UAF, resv copy race,
  mmap_internal overflow) → HTTP 402, no results.
- `https://lore.kernel.org/all/?q=...` → Anubis bot-wall ("could not load its
  JavaScript … Proof of Work"), no content.
- `https://patchwork.kernel.org/api/patches/?q=...` → same Anubis wall.
- `https://git.kernel.org/.../log/drivers/dma-buf/sync_file.c` → same wall.
- syzbot (`syzkaller.appspot.com/dashboard`) reachable, but no targeted
  per-candidate subsystem query was completed from the dashboard listing.

Per gate rules: no candidate below is confirmed duplicate **or** confirmed
clean. **All are marked UNVERIFIED — do not submit until a manual
lore/PatchWork/syzbot search is done.** No kernel files were modified; no
build/run/commit performed.

## Verdict up front

No high-confidence exploitable bug (≥4/5) was found in scope. The core is
heavily hardened (RCU refcounting, deferred `fput`, snapshot-bounded resv
iterators). Two low-score hardening candidates survive audit; the rest of
this file records the hypotheses that were tested and rejected, with reasons.

---

## Candidate 1 — `sync_file` fence-info allocation size truncates to `__u32` — 2/5, UNVERIFIED

- Location: `drivers/dma-buf/sync_file.c:332-333`, overflow write at
  `sync_file.c:338-342`, truncated copy at `sync_file.c:345-346` (re-read
  confirmed).
- Code: `size = num_fences * sizeof(*fence_info); fence_info = kzalloc(size, GFP_KERNEL);`
  where `size` is `__u32` (`sync_file.c:304`) and `num_fences` is the
  `unsigned int` counted at `sync_file.c:312-314`.
- `struct sync_fence_info` is 80 bytes (`include/uapi/linux/sync_file.h:46-52`:
  32+32+4+4+8). Arithmetic verified by execution: multiplication wraps the
  `__u32` at `num_fences = 53,687,092` (`2^32/80` floor = 53,687,091; next
  value ×80 mod 2^32 = 64). At/above that, `kzalloc` allocates a tiny/stunted
  buffer, then the fill loop `sync_fill_fence_info(fence, &fence_info[num_fences++])`
  (`sync_file.c:341`) writes past it — kernel heap overflow from an
  unprivileged `SYNC_IOC_FILE_INFO` caller (`sync_file.c:391-392` dispatch).
- Reachability caveat (why only 2/5): the count is not user-supplied —
  `info.num_fences < num_fences` is rejected at `sync_file.c:329-330`, and the
  allocation uses the *actual* counted fences. Reaching 53.7M actual fences
  requires a sync_file container already holding 53.7M fence objects
  (~430 MB of pointers in the container alone, plus per-fence objects), so
  memory exhaustion precedes the wrap in practice. The flaw is arithmetically
  certain but practically near-unreachable; reviewers may call it theoretical.
- Suggested fix (conventional, tiny): replace the `__u32 size` + `kzalloc`
  with `kmalloc_array(num_fences, sizeof(*fence_info), GFP_KERNEL)` (overflow
 checked → `-ENOMEM`), derive the `copy_to_user` length from the allocation,
  and bound the fill-loop index by the allocated count as defence in depth.
- Proof feasibility: **poor (2/5)**. No KUnit suite covers sync_file ioctls
  (see Proof section). A runtime reproducer needs ≥53.7M fences in one
  container — impractical. Proof is code/arithmetic inspection only.

## Candidate 2 — `dma_fence_chain_find_seqno` dereferences a possibly-NULL chain cast — 2/5, UNVERIFIED

- Location: `drivers/dma-buf/dma-fence-chain.c:101-104` (re-read confirmed):
  ```c
  if ((*pfence)->context != chain->base.context ||
      to_dma_fence_chain(*pfence)->prev_seqno < seqno)
  ```
  If the iterator lands on a non-chain fence (`to_dma_fence_chain()` returns
  NULL, `include/linux/dma-fence-chain.h:58-65`) **and** its context equals the
  chain head's context, the second operand dereferences NULL → panic.
  Callers are userspace-reachable via DRM syncobj waits (e.g.
  `drm_syncobj.c` calls `dma_fence_chain_find_seqno`, outside scope).
- Reachability caveat (why only 2/5): under current invariants this is
  unreachable — contexts come from the global counter
  (`dma-fence.c:177-181`, starts at 1, never reused), and
  `dma_fence_chain_init` reuses a context only from a previous *chain* node
  (`dma-fence-chain.c:253-262`), so the non-chain bottom fence of a chain
  always has a different context and short-circuit evaluation saves the cast.
  Triggering it needs a driver fabricating/duplicating context numbers, or a
  future change to context allocation.
- Suggested fix: hoist the cast, break on NULL:
  `struct dma_fence_chain *c = to_dma_fence_chain(*pfence); if (!c || (*pfence)->context != chain->base.context || c->prev_seqno < seqno) break;`
- Proof feasibility: **good artificially, poor in production (2/5)**.
  KUnit proof is easy (`st-dma-fence-chain.c` mock fences at line 46-58 use
  context 0; a test could set the bottom mock fence's context to the chain's
  allocated context and call find_seqno), but that constructs a state the
  production allocator cannot produce, so the test proves the guard, not a
  live bug.

---

## Hypotheses examined and rejected (with evidence)

1. **`dma_buf_mmap_internal` pgoff overflow** — `dma-buf.c:242-244`
   adds `vm_pgoff + vma_pages(vma)` with no wrap check, unlike the exported
   `dma_buf_mmap()` at `dma-buf.c:1617-1619`. **Rejected:** the file-mmap path
   is only entered via `do_mmap`, which already checks
   `(pgoff + (len >> PAGE_SHIFT)) < pgoff` (`mm/mmap.c:377-378`, re-read;
   NOMMU equivalent `mm/nommu.c:718`) before calling the file's mmap op, and
   `vma_pages(vma)` equals that checked `len >> PAGE_SHIFT`. Unreachable;
   at most defence-in-depth.
2. **`DMA_BUF_IOCTL_SYNC` fd/length validation** — `dma-buf.c:551-577`.
   The UAPI struct is only `__u64 flags` (`include/uapi/linux/dma-buf.h:55-85`);
   there are no fd/offset/length fields to validate in this tree. Flags are
   correctly masked (`DMA_BUF_SYNC_VALID_FLAGS_MASK`) and RW==0 is rejected
   (`dma-buf.c:555-570`). No bug.
3. **sync_file/dma-buf fd leaks on error paths** — traced every
   `get_unused_fd_flags` site in scope: `dma-buf.c:454-490`
   (export sync file: `err_put_file`/`err_put_fd` balanced, install only after
   successful `copy_to_user`), `dma-buf.c:795-802` (`dma_buf_fd` cannot fail
   after reserve), `sync_file.c:216-266` (merge: `err_put_fence3`/
   `err_put_fence2`/`err_put_fd` all take the right references; the reserved
   fd number cannot alias `data.fd2`). No leak found.
4. **Fence-info two-pass TOCTOU** (`sync_file.c:312-343` count → alloc → refill):
   second pass can only yield *fewer* fences — chain iteration garbage-collects
   signalled prev nodes (`dma-fence-chain.c:50-72`) and fence arrays are
   immutable — so the race cannot overrun the allocation. Only Candidate 1's
   arithmetic truncation remains.
5. **Fence-chain walk/release UAF** — `dma_fence_chain_walk`
   (`dma-fence-chain.c:50-76`): concurrent walkers are safe; the cmpxchg loser
   drops its own `replacement` reference (`:69-70`) and its `prev` reference
   (`:71`) exactly once. Release unlinking (`:186-203`) breaks at
   `kref_read(&prev->refcount) > 1` (`:189`) before touching a referenced node
   and pre-unlinks to prevent recursive double-put. No UAF found.
   `dma_fence_chain_find_seqno` refcount transfer (`:101-106`) was traced for
   break-on-first-node, advanced-node, and exhausted-loop cases against the
   KUnit contract in `st-dma-fence-chain.c:184-240` — balanced in all cases.
6. **Reservation copy/get-fences restart overrun** — `dma_resv_copy_fences`
   (`dma-resv.c:531-548`) allocates `cursor.num_fences` on restart and
   `dma_resv_get_fences` (`dma-resv.c:581-605`) allocates `cursor.num_fences + 1`;
   the unlocked walker's index is bounded by its snapshot
   (`dma-resv.c:387-395`), and in-place appends by a concurrent writer cannot
   push yields past the snapshot. Restart frees the partial list correctly.
   (Semantic note, not a memory bug: fences appended in-place mid-copy may be
   missed — the documented unlocked-iteration caveat,
   `dma-resv.c:414-416` doc.) `dma_resv_add_fence`'s `BUG_ON` (`dma-resv.c:319`)
   is safe on the import path because counting, `dma_resv_reserve_fences`, and
   adding all happen under the same resv lock (`dma-buf.c:518-531`) and chain
   GC only shrinks the count between passes. Caller-contract only.
7. **`dma_buf_iter_next` put-under-list-mutex deadlock** — `dma_buf.c:138-139`
   drops a reference while holding `dmabuf_list_mutex`, and release takes the
   same mutex (`dma-buf.c:74-82`). **Rejected today:** `fput` never runs the
   release synchronously — it defers via task_work/delayed work
   (`fs/file_table.c:587-591`, re-read). Fragile reliance, but not a live bug.
8. **sync_file poll/release callback UAF** — `sync_file.c:185-211` vs
   `dma_fence_signal_timestamp_locked` (`dma-fence.c:392-395`): callbacks run
   with the fence lock held and their list node is re-initialised before the
   call, while `dma_fence_remove_callback` (`dma-fence.c:784-788`) takes the
   same lock — release therefore cannot free the sync_file under a running
   callback, and poll holds a file reference throughout. No UAF found.
9. **`dma_buf_poll` file-reference pairing** — `dma-buf.c:303-405` traced both
   queued-callback and synchronous `dma_buf_poll_cb(NULL, …)` paths: the
   `get_file` at `:370/:393` is matched by the `fput` in the callback
   (`:315`), and `active` is cleared before that `fput` (`:311`), keeping the
   release-time `BUG_ON` (`:181`) sound. No leak/UAF found.
10. **`dma_fence_wait_any_timeout` callback cleanup** — `dma-fence.c:935-967`:
    the `goto fence_rm_cb` path correctly skips the callback that failed to
    add (its node was initialised empty by `dma_fence_add_callback`,
    `dma-fence.c:716-718`); removals precede `kfree(cb)` and serialise against
    any in-flight callback via each fence's lock. No UAF found.

## Proof feasibility (KUnit)

KUnit suites **do exist** for the fence core (verified in-tree):
`drivers/dma-buf/.kunitconfig` sets `CONFIG_KUNIT=y` +
`CONFIG_DMABUF_KUNIT_TEST=y`; `st-dma-fence.c:487-508` (12 cases incl.
`test_race_signal_callback`), `st-dma-fence-chain.c` (incl. `test_find_seqno`
:174), `st-dma-resv.c:298-312`, plus `st-dma-fence-unwrap.c`. So chain/resv
candidates are cheaply provable in KUnit. There is **no** KUnit suite for
`sync_file` ioctls or the dma-buf ioctl surface in `drivers/dma-buf` — those
need a UML/QEMU userspace reproducer, which makes Candidate 1
(≥53.7M fences) impractical to demonstrate at runtime.

## Recommendation

- Do not submit either candidate until the HARD GATE duplicate search can be
  completed manually (lore/PatchWork/syzbot were bot-walled/402 on
  2026-12-15); both remain **UNVERIFIED**.
- If one is submitted after that, Candidate 1 (`sync_file.c:332`) as a
  `kmalloc_array` conversion is the conventional kernel hardening pattern;
  frame it honestly as closing a theoretical truncation, not a demonstrated
  exploit. Candidate 2 is a one-line NULL guard whose production
  reachability is currently prevented by context-allocation invariants.
- No other mergeable bug was found in `dma-buf.c`, `dma-fence.c`,
  `sync_file.c`, `dma-resv.c`, or `dma-fence-chain.c` in this audit.
