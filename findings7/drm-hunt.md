# DRM core hunt — findings7 (2026-12-15)

Tree: `linux/` 7.4.0-rc6, HEAD `36727e33d` (shallow, 1 commit visible).
Scope audited (exclusive): `drivers/gpu/drm/drm_ioctl.c`, `drm_file.c`,
`drm_gem*.c`, `drm_syncobj.c`, `drm_atomic*.c`. No kernel files modified,
nothing built/run (per instructions). All line numbers re-read/confirmed
after the web searches below.

## Hard gate — duplicate search (lore / Patchwork / syzbot / GitHub)

`websearch` failed HTTP 402 (payment) on every query. `lore.kernel.org`
and `patchwork.freedesktop.org` returned an Anubis bot wall. Working
mirrors used instead: GitHub commit search (HTML + API, incl.
`lore-kernel-org-archives/*` mirrors of dri-devel/lkml), MARC
(`marc.info`), syzbot textsearch.

| # | Query (mirror) | Verdict |
|---|---|---|
| A | `drm_syncobj_import_sync_file_fence` (GitHub commits) | **DUPLICATE, submitted.** `[PATCH 1/2] drm/syncobj: fix fence and syncobj leak in drm_syncobj_import_sync_file_fence`, Julian Orth, 2026-10-10 (series also has `[PATCH 2/2] … flatten chains when importing sync_file into timeline point`). Christian König replied 2026-10-12. Not in this tree. |
| B | `"drm_gem_plane_helper_prepare_fb" "dma_fence_unwrap_merge"` (GitHub API) | total **0** |
| B | `"fix fence leak" "drm_gem_plane_helper_prepare_fb"` (GitHub API) | total **0** |
| B | `"prepare_fb" "fence" "leak" drm` (GitHub API) | Found `[PATCH] drm/gem-atomic-helper: Fix fence reference leaks in prepare_fb`, Ke Chen, 2026-09-01. Fetched patch: fixes (i) `dma_fence_get(state->fence)` before `!state->fb` early return, (ii) missing `dma_fence_put(new)` on `dma_fence_chain_alloc()` failure. **No `unwrap` anywhere in patch** (`unwrap_hits: []`). Leak parts = duplicate; unwrap part (candidate 1) = not in it. |
| B | `"drm_gem_plane_helper_prepare_fb" flatten chain fence` (GitHub API) | total 2, both a 2022 Chromium merge commit — irrelevant |
| B | MARC `s=drm_gem_plane_helper_prepare_fb unwrap&l=dri-devel` | No relevant subject hit (loose OR results only) |
| B | syzbot `textsearch?q=dma_fence_chain_init+prepare_fb` | UI ignored the query (returned all open bugs) — **UNVERIFIED** on syzbot |
| C | `"drm_gem_dma_dumb_create_internal" overflow` (GitHub API) | Found `5ab62dd3687b` "drm: prevent integer overflows in dumb buffer creation helpers" (2026-05-21, in torvalds/linux). Fetched: touches **only `drivers/gpu/drm/drm_dumb_buffers.c`** (core width/height/bpp limits + `roundup` check), **does not touch `drm_gem_dma_helper.c`**. Related-submitted; helper-specific fix not found. |
| D | `drm_gem_fb_init_with_funcs overflow` | GitHub API secondary rate-limit (403) — **UNVERIFIED**; candidate independently rejected on code grounds below |

Rate-limit note: GitHub API intermittently returned 403 secondary
rate-limit; queries above were re-run individually and succeeded where
marked with totals.

## Candidate 1 — `prepare_fb` wraps a possible chain fence as contained fence (UNSUBMITTED)

Score: **3/5** (fix is the accepted `dma_fence_unwrap_merge` pattern and
needs no fault injection; QEMU proof is weak — see below).

Location: `drivers/gpu/drm/drm_gem_atomic_helper.c:149-162`
(re-read confirmed):

```c
ret = dma_resv_get_singleton(obj->resv, usage, &new);
...
if (new && fence) {
    struct dma_fence_chain *chain = dma_fence_chain_alloc();
    if (!chain) { ret = -ENOMEM; goto error; }
    dma_fence_chain_init(chain, fence, new, 1);   // line 161: new = contained fence
    fence = &chain->base;
}
```

Why it is wrong: `dma_fence_chain_init()` requires the contained fence
not be a chain — `drivers/dma-buf/dma-fence-chain.c:286`
`WARN_ON(dma_fence_is_chain(fence));` (the `fence` parameter is our
`new`). `dma_resv_get_singleton()` returns the sole resv fence directly
when count==1 (`drivers/dma-buf/dma-resv.c:644-647`: `*fence =
fences[0]`), so if that sole fence is a `dma_fence_chain` (drivers may
`dma_resv_add_fence()` a chain; nothing in dma-resv forbids it), the
helper builds a nested chain and splats the WARN. The analogous core
site already does the right thing: `drm_syncobj.c:950`
`fence = dma_fence_unwrap_merge(tmp);` in
`drm_syncobj_transfer_to_timeline()`, and the submitted (duplicate,
above) syncobj patch 2/2 applies the same flattening to
`drm_syncobj_import_sync_file_fence()` — but not here.

Trigger (ioctl): `DRM_IOCTL_MODE_ATOMIC` with, on one plane,
`IN_FENCE_FD` set to a valid sync_file fd (sets `state->fence`,
`drm_atomic_uapi.c:551-560`) and `FB_ID` pointing at a GEM framebuffer
whose object's resv holds exactly one chain fence. Commit then calls
`drm_gem_plane_helper_prepare_fb()` (default path
`drm_atomic_helper.c:2853`, or drivers wiring it as `.prepare_fb`),
usage becomes `DMA_RESV_USAGE_KERNEL` because an explicit fence is
present (`drm_gem_atomic_helper.c:138`), singleton returns the chain,
line 161 wraps it → WARN_ON + nested-chain semantics.

Fix sketch (combine with the submitted Sep-2026 leak fix, which adds
`dma_fence_put(new)` on chain-alloc failure):

```c
if (new && fence) {
    struct dma_fence *tmp = dma_fence_unwrap_merge(new);
    struct dma_fence_chain *chain;
    dma_fence_put(new);
    if (!tmp) { ret = -ENOMEM; goto error; }
    new = tmp;
    chain = dma_fence_chain_alloc();
    if (!chain) { dma_fence_put(new); ret = -ENOMEM; goto error; }
    dma_fence_chain_init(chain, fence, new, 1);
    fence = &chain->base;
}
```

Proof feasibility: stock QEMU drivers (virtio-gpu, bochs/vkms via
`drm_gem_fb_create*`) put single fences, not chains, in resv, so the
WARN is not reachable on virtio-gpu in QEMU. Proof needs a driver that
stores a chain fence in a resv (amdgpu/etnaviv-class submitters) or a
test harness fabricating resv fence + explicit `state->fence`. Hence
3/5, not higher.

## Candidate 2 — u32 `width * bpp` overflow in `drm_gem_dma_dumb_create_internal` (related work submitted, helper fix unsubmitted)

Score: **2/5**.

Location: `drivers/gpu/drm/drm_gem_dma_helper.c:274,280-281`
(re-read confirmed):

```c
unsigned int min_pitch = DIV_ROUND_UP(args->width * args->bpp, 8);
...
if (args->size < args->pitch * args->height)
    args->size = args->pitch * args->height;
```

`width`, `bpp`, `height`, `pitch` are u32 from
`DRM_IOCTL_MODE_CREATE_DUMB` (`struct drm_mode_create_dumb`). The core
pre-checks in `drm_mode_create_dumb()` (`drm_dumb_buffers.c:204-217`,
context only — out of scope) bound `DIV_ROUND_UP(bpp,8) * width` and
`height * stride`, but **not** `width * bpp` before the u32 multiply
here. Example passing the core checks: `bpp=15, width=0x10000001,
height=1` → `cpp=2`, `stride=0x20000002` (fits), but
`width*bpp mod 2^32 = 0xF000000F`, so `min_pitch=0x1E000002` instead of
true `0x20000002` — undersized dumb buffer (~32 MiB short).
`bpp=8, width=0x40000000` → `min_pitch` wraps to 0, size stays 0.
Drivers reaching this helper without first calling
`drm_mode_size_dumb()` (e.g. vc4/meson-class wrappers; several wrappers
open-code the same pattern, out of scope) expose it;
`drm_gem_shmem_dumb_create`/`drm_gem_dma_dumb_create` are safe because
they call `drm_mode_size_dumb()` first.

Honest impact bound: downstream ADDFB2 validation
(`framebuffer_check` + GEM fb size check) blocks scanout of such an
undersized buffer, so proven impact is an incorrectly-sized dumb
allocation / inconsistent pitch, not a proven OOB. The May-2026
submitted commit `5ab62dd` addressed dumb overflows by bounding inputs
in core only (see table); a helper-local fix
(`cpp = DIV_ROUND_UP(bpp,8); min_pitch = cpp * width;` with
`check_mul_overflow` on `pitch * height`) is complementary but
reviewers may redirect it to core bounds. QEMU proof: no x86 QEMU
driver uses the internal helper directly (virtio/bochs/vkms use shmem
dumb-create) → 2/5.

## Submitted duplicates found in-tree (excluded, do not resubmit)

1. `drm_syncobj.c:754-758` — `drm_syncobj_import_sync_file_fence()`:
   `dma_fence_chain_alloc()` failure returns `-ENOMEM` without dropping
   `fence` (from `sync_file_get_fence`, line 742) or `syncobj` (from
   `drm_syncobj_find`, line 748). Submitted 2026-10-10 (patch 1/2,
   above). Its patch 2/2 also fixes the same function passing a chain
   sync_file fence straight into `drm_syncobj_add_point()` (line 760)
   instead of `dma_fence_unwrap_merge()` first.
2. `drm_gem_atomic_helper.c:117-123,154-159` — `prepare_fb` fence-ref
   leaks: `dma_fence_get(state->fence)` before the `!state->fb` return
   (leak per fence-only atomic commit, no OOM needed), and missing
   `dma_fence_put(new)` when `dma_fence_chain_alloc()` fails.
   Submitted 2026-09-01 by Ke Chen (above); not in this tree.
3. Dumb-buffer core limits — `5ab62dd3687b` (above), `drm_dumb_buffers.c`
   only; current tree instead carries cpp/stride `check_mul_overflow`
   style checks at `drm_dumb_buffers.c:204-217`.

## Investigated and rejected

- `drm_gem_framebuffer_helper.c:186-188` `min_size` u32 overflow
  (`(height-1)*pitch + min_pitch + offset`): **not reachable via
  ADDFB2**. `framebuffer_check()` already rejects
  `(u64)height * pitch + offset > UINT_MAX` and, for block formats,
  `pitch < min_pitch` (`drm_framebuffer.c:187-196`); for cpp==0 AFBC
  formats `min_pitch==0`. So the helper's u32 sum cannot wrap on the
  ioctl path. Hardening-only at best. AFBC helper
  (`drm_gem_framebuffer_helper.c:561-575`) likewise bounded by
  `mode_config.max_width/max_height` (≤8192 in-tree users).
- Syncobj query chain walk (`drm_syncobj.c:1664-1686`): tail non-chain
  fence always breaks via context mismatch; `to_dma_fence_chain(
  last_signaled)` deref is safe.
- Syncobj wait-entry cleanup (`drm_syncobj.c:1191-1199`): fence
  callbacks run under the fence lock (`dma-fence.c:392-395`), and
  `dma_fence_remove_callback()` serializes on the same lock — no
  entry UAF.
- Syncobj handle counts: capped by `DRM_SYNCOBJ_MAX_HANDLES`
  (`drm_syncobj.c:230-232,1252`) before all `kvmalloc_objs` uses in
  wait/timeline-signal/query paths.
- GEM handle-count pair (`drm_gem.c:257-361`): get-if-exists /
  put-unlocked are balanced incl. multi-plane same-object case.
- `drm_ioctl.c` dispatcher (`drm_ioctl_kernel`/`drm_ioctl`):
  `ksize = max(in,out,drv)` with zero-fill of the tail; no
  user-size-driven kernel OOB found. `drm_file.c` `drm_read` event
  accounting and `setup_out_fence` fd handling in
  `drm_atomic_uapi.c:1408-1422,1425-1552` balance on all paths checked.

## Bottom line

One unsubmitted, mergeable fix (candidate 1, needs the submitted
Sep-2026 leak patch as base or folded in), one low-score overflow
(candidate 2, related core work already submitted). The two most
obvious leaks in scope are already submitted upstream (Sep/Oct 2026)
and must not be resent.
