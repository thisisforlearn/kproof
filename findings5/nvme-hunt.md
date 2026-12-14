# NVMe host hunt — drivers/nvme/host/ (2026-12-14)

Kernel snapshot: `linux/` HEAD `36727e33dc6a7655d52370afb22696a0b418d70c`
("myri10ge: fix arm64 build error", 2026-12-07; single-commit snapshot in tree).
Scope audited: `drivers/nvme/host/` only — queue completion, refcounts,
ns add/remove, passthrough ioctl length validation, error-path leaks/UAF.
No kernel files modified; code-only audit, no build/run performed.

Scores are mergeability/confidence /5, not severity alone.

---

## F1. Fabrics `nr_write_queues`/`nr_poll_queues` unbounded → u32 wrap → undersized `queues[]` (TCP/RDMA heap OOB / ZERO_SIZE_PTR write) — 4/5

### Code (re-read confirmed)

- `drivers/nvme/host/fabrics.c:816-833` — `nr_io_queues` **is** clamped:
  `opts->nr_io_queues = min_t(unsigned int, num_online_cpus(), token);`
- `drivers/nvme/host/fabrics.c:952-975` — `nr_write_queues` (962) and
  `nr_poll_queues` (974) are stored raw (`opts->nr_* = token`, `token` is a
  positive `int`, only `token <= 0` rejected). No clamp, no upper bound.
  Fields are `unsigned int` (`fabrics.h:124,139-140`).
- The later negotiation helper *does* clamp all three
  (`fabrics.h:213-218`, `nvmf_nr_io_queues()`), but allocation uses the raw sum:
  - RDMA: `rdma.c:2334-2340`
    `ctrl->ctrl.queue_count = opts->nr_io_queues + opts->nr_write_queues +
    opts->nr_poll_queues + 1;` then `kzalloc_objs(*ctrl->queues, queue_count)`.
  - TCP: `tcp.c:129-130` (`NVME_TCP_OPT_NR_QUEUES` raw sum),
    `tcp.c:3323` (`queue_count = NVME_TCP_OPT_NR_QUEUES(opts)`),
    `tcp.c:3375-3376` (`nr_allocated_queues = queue_count; kzalloc_objs(...)`).
  - `queue_count` is `u32` (`nvme.h:405`), so the sum is mod-2^32 arithmetic.
- After a successful admin connect the count is reset to the *clamped*
  negotiated value and queues are indexed up to it:
  `rdma.c:879-894` (`queue_count = nr_io_queues + 1`, clamped) →
  `rdma.c:723-736` (`&ctrl->queues[first+i]`); TCP equivalents
  `tcp.c:2535-2551`, `tcp.c:2490-2507`, allocation entry `tcp.c:2139`.

In-tree precedent that this validation is expected:
`pci.c:252-260` (`io_queue_count_set`) rejects `n > blk_mq_num_possible_queues(0)`
for the analogous PCIe module parameters.

### Trigger

Root/CAP_SYS_ADMIN-equivalent write to `/dev/nvme-fabrics` (misc device,
root-only by default). Wrap-to-zero needs **no target and no RDMA hardware**:

```sh
echo 'transport=tcp,traddr=127.0.0.1,trsvcid=4420,nqn=test,\
nr_io_queues=1,nr_write_queues=2147483647,nr_poll_queues=2147483647' \
  > /dev/nvme-fabrics
```

`1 + INT_MAX + INT_MAX + 1 ≡ 0 (mod 2^32)` → `queue_count = 0` →
`kzalloc_objs(...,0)` returns `ZERO_SIZE_PTR` (`mm/slab_common.c:449`, non-NULL,
so the `if (!ctrl->queues)` checks at `rdma.c:2341`/`tcp.c:3377` pass) →
setup immediately dereferences `queues[0]`:

- TCP: `nvme_tcp_alloc_queue()` `tcp.c:2139-2144` (`init_llist_head(&queue->req_list)`)
  before socket creation/connect.
- RDMA: `rdma.c:800` (`ctrl->queues[0].queue_size = NVME_AQ_DEPTH`) — likewise
  before any device/target use.

Wrap-to-small-positive (choose values so wrapped `queue_count = K` with
`1 < K <= clamped-negotiated` count, CPU-count dependent) instead reaches
IO-queue setup after admin connect and writes `queues[1..negotiated]` past a
K-element heap allocation (`rdma.c:736`, `tcp.c:2476/2480` via qid).

### Impact / fix

Heap OOB write / null-area write → crash, KASAN slab-out-of-bounds in the
wrap-to-positive case. Fix: clamp `nr_write_queues`/`nr_poll_queues` to
`num_online_cpus()` at parse time in `fabrics.c` (mirroring `nr_io_queues`),
and/or allocate with `nvmf_nr_io_queues(opts)+1` using checked arithmetic in
`tcp.c`/`rdma.c` so allocation size can never diverge from the negotiated count.

### QEMU feasibility: HIGH (wrap-to-zero, TCP)

Boot a VM with `CONFIG_NVME_TCP` (or module; `request_module("nvme-tcp")` at
`fabrics.c:1342` autoloads), root shell, one `echo` above. No NVMe device,
target, RDMA NIC, or network peer needed — crash occurs in admin-queue queue
setup before connect. Loopback-only (127.0.0.1) parsing still happens first
(`inet_pton_with_scope`, `tcp.c:3342`).

### Duplicate gate

Queries attempted 2026-12-14: websearch queries
`nvme fabrics nr_write_queues nr_poll_queues overflow … site:lore.kernel.org`,
`"nr_write_queues" "nr_poll_queues" nvme patch overflow`,
`syzbot nvme_tcp nr_write_queues queue_count` — all failed HTTP 402.
Direct fetches: `lore.kernel.org/all/?q=nvme+nr_write_queues+overflow` and
`patchwork.kernel.org/api/1.2/patches/?name=…` returned an Anubis bot-wall;
`git.kernel.org` search likewise. **Verdict: UNVERIFIED (lore/Patchwork
unreachable).** syzbot subsystem page
`https://syzkaller.appspot.com/upstream/s/nvme` fetched successfully;
keyword grep of listed titles for `write_queues|queue_count|passthru|
submit_user|nr_poll|fabrics|nr_write` found no matching bug title
(limited to titles listed on that page — not a full-text search).

---

## F2. Passthrough: mapping skipped when `addr==0` (and metadata-only) → command submitted with null DMA buffer instead of `-EFAULT`/`-EINVAL` — 3/5

### Code (re-read confirmed)

- `ioctl.c:210-215`, `nvme_submit_user_cmd()`:
  `if (ubuffer && bufflen) { ret = nvme_map_user_request(...) }` — if
  `bufflen > 0 && ubuffer == 0`, the request is submitted anyway
  (`ioctl.c:220-221`) with no bio mapped. The metadata validation inside
  `nvme_map_user_request()` (`ioctl.c:164-168`: reject metadata on a
  non-integrity namespace) is likewise bypassed whenever:
  `data_len == 0 && metadata_len > 0` (metadata-only passthrough is silently
  dropped; the built command's metadata pointer stays 0).
- Reachable from all sync entry points: `NVME_IOCTL_IO_CMD`/`IO64_CMD`
  (`ioctl.c:352-354`, `399-401`) and `NVME_IOCTL_SUBMIT_IO`, which always
  computes `length = (nblocks+1) << lba_shift > 0` (`ioctl.c:259`) and passes
  the user-supplied `io.addr` through (`ioctl.c:299-300`) — `addr=0` with a
  valid read/write opcode reaches the same skipped mapping.
- io_uring passthrough is inconsistent: it maps based on `data_len` alone
  (`ioctl.c:555-561`), so `addr==0, data_len>0` correctly fails in
  `blk_rq_map_user_io` there — but metadata-only (`data_len==0`,
  `metadata_len>0`) is silently dropped in the uring path too.
- Command permission gating exists (`ioctl.c:61-119`) but does not check
  pointer/length consistency; an allowed read (or any CAP_SYS_ADMIN admin
  command) with a declared data length and a null buffer is submitted to the
  device with PRP/SGL address 0.

### Trigger

On an NVMe namespace char/block device: `NVME_IOCTL_IO_CMD` (or
`NVME_IOCTL_SUBMIT_IO` with `opcode=READ, nblocks=0, addr=0`), or admin
`NVME_IOCTL_ADMIN64_CMD` Identify with `data_len=4096, addr=0`. Expected:
immediate `-EFAULT`/`-EINVAL`, no device command. Actual (pre-fix): command
executes; device DMA targets IOVA/GPA 0 (IOMMU fault/abort on IOMMU systems,
low-memory write in a VM without a strict IOMMU domain), user buffer untouched,
success status returned if the device accepts it.

### Impact / fix

Missing length/pointer validation in the passthrough ioctl surface;
device-dependent DMA to a null address instead of a clean error. Fix in
`nvme_submit_user_cmd()`: reject `(bufflen && !ubuffer)`,
`(meta_len && !meta_buffer)`, and `meta_len && !bufflen` before allocating/
submitting; mirror the metadata-only rejection in
`nvme_uring_cmd_io()` (`ioctl.c:555`). No legitimate command transfers
metadata without data, so this should not break valid userspace.

### QEMU feasibility: HIGH (observability), impact bounded

QEMU's NVMe device is a sufficient oracle: issue `SUBMIT_IO`/`IO_CMD` read
with `addr=0` against a QEMU-backed namespace — pre-fix the command reaches
the device emulation (success, user buffer unchanged, low guest RAM written);
post-fix it must fail in-kernel with no command issued (QEMU trace shows no
command). Root/`disk`-group device access is typically needed to open the
namespace device, which bounds the unprivileged reach; CAP_SYS_ADMIN admin
passthrough is root by design anyway. Severity therefore depends on IOMMU
configuration — hence 3/5, not higher.

### Duplicate gate

Queries attempted: websearch
`nvme passthrough data_len addr NULL nvme_submit_user_cmd bufflen validation patch`
— HTTP 402. Lore/Patchwork direct fetches bot-walled as in F1.
**Verdict: UNVERIFIED (lore/Patchwork unreachable).** syzbot nvme subsystem
page (above): no listed title matching `passthru|submit_user|queue_count|…`.

---

## F3. Minor: uninitialized `res` passed to `nvmf_log_connect_error()` on local submit failure — 2/5

### Code (re-read confirmed)

- `fabrics.c:450` / `fabrics.c:529`: `union nvme_result res;` uninitialized.
- `fabrics.c:461-469` and `539-547`: on `__nvme_submit_sync_cmd()` failure,
  `nvmf_log_connect_error(ctrl, ret, le32_to_cpu(res.u32), …)` reads `res.u32`.
- `__nvme_submit_sync_cmd()` only sets `*result` when `ret >= 0`
  (`core.c:1215-1217`); local failures (request allocation failure,
  `core.c:1203-1204`; `blk_rq_map_kern` failure, `core.c:1209-1212`) return
  negative with `res` untouched.
- Runtime effect is nil — `nvmf_log_connect_error()` returns early for
  `errval < 0` before using `offset` (`fabrics.c:315-319`) — but the by-value
  argument evaluation reads uninitialized stack (KMSAN-class report).

### Fix

Initialize `res = {}` at `fabrics.c:450` and `fabrics.c:529` (or pass `0`
when `ret < 0`). One-line, zero-risk cleanup.

### QEMU feasibility: LOW observability

Needs a fabrics admin/IO connect that fails locally (allocation failure or
dying queue) under KMSAN to observe; normal QEMU run shows no symptom.
Presented only as a minor sanitizer/cleanup candidate.

### Duplicate gate

Queries attempted: websearch
`"nvmf_log_connect_error" uninitialized software patch nvme` — HTTP 402.
Lore fetch `lore.kernel.org/linux-nvme/?q=nvmf_log_connect_error+uninitialized`
bot-walled. **Verdict: UNVERIFIED (lore/Patchwork unreachable).** syzbot
nvme subsystem page: no matching title in listed bugs.

---

## Investigated and rejected (re-read confirmed safe / not bugs)

- **Multipath delayed-removal race**: `nvme_remove_head_work()`
  (`multipath.c:759-775`) checks `list_empty()` under `subsys->lock` and
  deletes the `nsheads` entry *before* unlocking; `nvme_init_ns_head()`
  (`core.c:4229-4279`) searches that list under the same lock, so a new path
  either cancels pending work or finds the head already unlinked and allocates
  a fresh one. No live-head deletion / UAF.
- **PCI `nvme_create_queue()` trylock-failure path** (`pci.c:2487-2489`):
  CQ/SQ created on-device are not deleted when `nvme_setup_io_queues_trylock()`
  fails; judged benign/intentional because the failure implies controller
  disable/reset (`shutdown_lock` held or state ≠ CONNECTING), which clears
  device-side queues. Not presented as a bug.
- **Batch completion skipping disposition** (`core.c:520-526`,
  `nvme.h:911-921`): safe — batching is restricted to successful regular I/O
  (error excluded at `pci.c:1826-1829`) and passthrough requests, which are
  failfast (`REQ_FAILFAST_DRIVER`, `core.c:765`) and therefore disposition
  COMPLETE anyway; `end_io` is still invoked by `blk_mq_end_request_batch()`.
- **Head char-device lifetime**: `nvme_ns_head_chr_fops` has no `.open`/
  `.release` (`multipath.c:672-678`), but `cdev_set_parent()` pins the device
  kobject for open files (`fs/char_dev.c:547-548,607-614`), deferring
  `nvme_cdev_rel()`/head free until close. No UAF found.
- **Namespace alloc error paths** (`core.c:4327-4436`): ctrl/head/disk refs
  balance on the `device_add_disk` failure and frozen-queue paths; AUTH/FDP
  descriptor walkers (`auth.c:166-295`, `core.c:2268-2346`) bounds-check
  device-controlled lengths against their buffers.
- **`nvme_queue_rqs()` leftover list** (`pci.c:1727-1748`): leftovers fall
  through to per-request `queue_rq` handling in blk-mq
  (`blk_mq_dispatch_queue_requests`), which completes permanent errors —
  no infinite requeue loop.

## Summary

| # | Title | Score/5 | Dupe verdict |
|---|-------|---------|--------------|
| F1 | Fabrics queue-count u32 wrap → undersized `queues[]` (TCP/RDMA) | 4 | UNVERIFIED (lore/Patchwork unreachable; no syzbot title match) |
| F2 | Passthrough null-addr/metadata-only mapping skipped | 3 | UNVERIFIED (same) |
| F3 | Uninitialized `res` in connect-error logging | 2 | UNVERIFIED (same) |

All three require re-checking lore/Patchwork once reachable before submission;
none is claimed novel here.
