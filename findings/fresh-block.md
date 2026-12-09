# Fresh block-driver hunt — NBD / loop (2026-12-09)

Tree: `36727e33dc6a7655d52370afb22696a0b418d70c` (2026-12-07), read-only audit of
`drivers/block/nbd.c`, `loop.c`, `brd.c` (+ spot checks of `ublk_drv.c`/`zloop.c`).
No code was modified and no QEMU run was performed; every line reference below is
from code actually read in this pass. Confidence = confidence the flaw exists in
code (not confidence of a crash every run).

## Ranked candidates

| # | Site | Class | Guest trigger primitive | Confidence | Severity if hit |
|---|------|-------|-------------------------|------------|-----------------|
| 1 | `nbd.c:979-1037,1348-1410` | stale recv thread vs socket generation (deadlock/corruption of new conn) | NBD timeout + genl-reconfigure with fresh socket while old recv exits | Medium-High | new connection shut down by stale thread; I/O hang |
| 2 | `nbd.c:817-852` (esp. 839-848) | request completed while holding `cmd->lock`, then `cmd` touched | stalled NBD server, partial send, then close; req deadline passes | Medium | UAF of request/`nbd_cmd` (KASAN) |
| 3 | `loop.c:973-1033,518-527` | failed `LOOP_CONFIGURE` leaves dangling backing file + stripped mapping GFP mask | `LOOP_CONFIGURE` with invalid `block_size` (e.g. 1000) | High (omission) / Med (crash) | latent UAF pointer; persistent inode gfp-mask corruption |
| 4 | `nbd.c:1625-1632,2258-2262,2452-2456` | `timeout * HZ` overflow / narrowing | `NBD_SET_TIMEOUT`/genl timeout ≈ `ULLONG_MAX/HZ` | High (arithmetic) | spurious tiny timeout or infinite reconnect wait (privileged) |
| 5 | `loop.c:2136-2149,1946-1957,2004-2006` | unchecked `LOOP_CTL_ADD` index (`i+1`, `i<<part_shift`) | write `/dev/loop-control`, `LOOP_CTL_ADD` with `INT_MAX` / ≥ minor space | Medium-Low | UB / `add_disk` failure path (privileged) |
| 6 | `nbd.c:2295-2309,1487-1492` | `nbd->backend` leak on `device_create_file` failure | fault-inject sysfs create failure on genl connect, reconnect with new backend | High (code) | small kernel memory leak (privileged + injection) |

---

## 1. NBD: stale `recv_work` thread can kill the *new* socket generation after reconnect

**Evidence.**

- `nbd_mark_nsock_dead()` (`nbd.c:306-333`) acts on whatever socket is current in
  the reused `nbd_sock`: if `!nsock->dead` it calls
  `kernel_sock_shutdown(nsock->sock, SHUT_RDWR)` (319), decrements
  `live_connections` (320), sets `nsock->dead = true` (330).
- Reconnect (`nbd_genl_reconnect_sock_cb`, `nbd.c:1348-1410`) reuses the same
  `nbd_sock` slot: under `nsock->tx_lock` it swaps `nsock->sock = sock`,
  `nsock->dead = false`, bumps `nsock->cookie++` (1383-1391), `sockfd_put(old)`
  (1393), queues a **new** `recv_work` (1400). `struct recv_thread_args`
  (`nbd.c:68-73`) carries only `nbd`, `nsock`, `index` — **no cookie/generation**.
- `recv_work()` (`nbd.c:979-1037`) on exit unconditionally does
  `mutex_lock(&nsock->tx_lock); nbd_mark_nsock_dead(nbd, nsock, 1);` (1029-1031)
  for its (possibly stale) generation.
- The authors already guard the analogous race in the timeout path:
  `nbd_xmit_timeout` only marks dead if `cmd->cookie == nsock->cookie`
  (`nbd.c:505-512`, comment explicitly about already-reconnected sockets).
  The `recv_work` exit path has no such guard.

**Trace / consequence.** (a) Old recv thread blocked in `nbd_read_reply`
(994) on sockA. (b) Timeout thread marks nsock dead + shuts down sockA
(511-512/319). (c) Genl reconfigure swaps in sockB, `dead=false`, queues new
recv thread. (d) Old recv wakes with error, breaks the loop, takes `tx_lock`
at 1029 and calls `nbd_mark_nsock_dead`: now `dead==false` (sockB generation),
so it **shuts down the brand-new sockB** and decrements `live_connections`
again. The new recv thread then errors out. Secondary variant: if the swap
happens while the old thread is processing a reply (not blocked in a read),
it loops back to `nbd_read_reply` at 994, evaluates `nsock->sock` = sockB, and
two threads recv on one stream (header/data splitting across readers).
`sockfd_put(old)` at 1393 also drops the old socket's file reference while the
old thread may still be inside `__sock_xmit` on the raw pointer (994/580);
I do **not** claim a proven socket UAF (in-flight recvmsg may pin the sk),
only the generation-confusion above, which needs no such assumption.

**Trigger (guest).** Root in QEMU: create NBD via netlink (`nbd-client` or raw
genl) against a controlled local NBD server; set a short req timeout; stall
server replies so a second request times out and marks the socket dead;
immediately issue `NBD_CMD_RECONFIGURE` with a fresh connected socket; repeat
under load (many threads issuing I/O so a reply is being processed as the
socket dies). Expected signature: new connection immediately shut down
(`shutting down sockets` / dead-link multicast), `live_connections` dropping
without a disconnect request, I/O hang/EIO on a healthy new socket.

**Fix sketch (not applied).** Capture the generation (`nsock->cookie` and sock
pointer) in `recv_thread_args` at queue time; on recv exit only
`nbd_mark_nsock_dead` if generation still matches (mirror 511). Longer term:
allocate a fresh `nbd_sock` per generation, or flush/wait the old recv thread
before swapping, and `sockfd_put(old)` only after the old reader has exited.

**Existing patches.** Cookie guard exists only in `nbd_xmit_timeout`
(`nbd.c:511`); no guard in `recv_work` exit in HEAD. Historical NBD deadlock
reports do not cover this generation race.

**Disproof attempt.** In the common idle case the old thread is blocked in
read, wakes on shutdown, and usually grabs `tx_lock` (1029) before reconfigure
can swap — then `mark_dead` sees `dead==true` and no-ops. The bug needs the
window between loop-break (994) and `tx_lock` (1029), or the processing-a-reply
window. Real but racy; hence Medium-High, not High.

## 2. NBD: pending-work completes the request while holding `cmd->lock`, then touches `cmd`

**Evidence.**

- `nbd_pending_cmd_work()` (`nbd.c:817-852`): locks `cmd->lock` (826), then
  `nsock->tx_lock` (832), loops in `nbd_send_cmd` (834). On deadline
  (839-843): `cmd->status = BLK_STS_IOERR; blk_mq_complete_request(req); break;`
  — completion **while both locks are held**. After the loop it touches `cmd`
  again: `clear_bit(NBD_CMD_PARTIAL_SEND, &cmd->flags)` (848) and
  `mutex_unlock(&cmd->lock)` (850).
- Contrast the two correct sites in the same file: `nbd_clear_req`
  (`nbd.c:1047-1055`) clears the flag and **unlocks before**
  `blk_mq_complete_request(req)`; `recv_work` (`nbd.c:1019-1024`) clears
  INFLIGHT under lock, unlocks, then completes.

**Trace / consequence.** `blk_mq_complete_request` → `nbd_complete_rq`
(`nbd.c:394-402`) → `blk_mq_end_request` can return the request to the tag
pool. Program order after 841 still writes `cmd->flags` (in the freed/reused
request PDU) and unlocks `cmd->lock`. If completion runs synchronously (or the
IPI lands) before 848, this is a use-after-free / lock-corruption on a reused
tag. The partial-send loop is reachable deterministically enough: server reads
part of the header, fills the socket buffer, stops reading (writer gets
`-ERESTARTSYS`/`-EINTR` in user-context `nbd_queue_rq` → `nbd_sched_pending_work`,
634-648), then closes the socket; pending work retries (`send_cmd` requeue path
returns `BLK_STS_OK` when `PARTIAL_SEND` is set, 805-806) with doubling
`msleep` (844-845) until the request deadline fires the 839 branch.

**Trigger (guest).** Controlled NBD server: accept, read <28-byte header
partially, stop reading until send buffer full, signal the writer process to
force interrupted send, then close the socket. Set a short request timeout
(`NBD_SET_TIMEOUT`) so the deadline branch fires quickly. Expected signature:
KASAN UAF in `nbd_pending_cmd_work` (`clear_bit`/`mutex_unlock`) or corrupted
request reuse; often benign when completion is IPI-deferred past the unlocks.

**Fix sketch.** In the deadline branch: set `cmd->status, clear
INFLIGHT/PARTIAL_SEND and `nsock->pending` under the locks, unlock tx+cmd,
*then* `blk_mq_complete_request(req)`, then `nbd_config_put` — exactly the
`nbd_clear_req` pattern.

**Existing patches.** None in HEAD; the neighbouring completion sites already
follow the safe pattern, so this looks like a missed conversion when the
pending-work retry loop was added.

**Disproof attempt.** `blk_mq_complete_request` normally defers via remote/IPI
completion on process-context callers, so the request is usually not freed
until after 850 — explains why this can survive in the wild. The race window
(841→848, including `mutex_unlock(tx_lock)`) is small but real.

## 3. Loop: failed `LOOP_CONFIGURE` leaves dangling backing file and a stripped inode GFP mask

**Evidence.**

- `loop_configure()` (`loop.c:902-1034`): after the state check it calls
  `loop_assign_backing_file(lo, file)` (980), which sets
  `lo->lo_backing_file = file` and **strips** `__GFP_IO|__GFP_FS` from the
  inode mapping (518-527). It then commits queue limits (982-987); on error it
  goes to `out_unlock` → `out_putf: fput(file)` (1024-1033) **without**
  clearing `lo->lo_backing_file`, `lo->lo_device` (set 979), `lo->lo_flags`
  (957), or restoring the mapping mask. `dev_set_uevent_suppress(...,1)` (974)
  is likewise only cleared on the success path (1012).
- The only restore of the mapping mask is in `__loop_clr_fd` (`loop.c:1069`),
  reachable only for a *bound* device being cleared — a never-bound device
  after a failed configure never passes through it.
- Commit failure is expected API behaviour: `loop_set_block_size` handles the
  same `queue_limits_commit_update` error (1400-1403).

**Trigger (guest).** Regular file, `open("/dev/loopX")`, `LOOP_CONFIGURE` with
that fd and `block_size = 1000` (not a power of two → limits commit rejects).
Returns `EINVAL`, but `lo->lo_backing_file` still points at the `fget`'d file
whose extra reference was just dropped at 1030; closing the userspace fd frees
it. `lo_state` stays `Lo_unbound`. A second successful configure overwrites
the pointer but first records `old_gfp_mask` from the **already-stripped**
mapping (521), so `__loop_clr_fd` later "restores" the stripped mask
permanently for that inode.

**Expected signature.** No immediate crash (see disproof): persistent
inode-mask corruption (`__GFP_IO|__GFP_FS` gone from the backing file's
mapping after a *failed* ioctl), uevent suppression stuck on the device, and a
dangling `lo_backing_file`/`lo_device` in an unbound device.

**Fix sketch.** Validate limits (or commit to a scratch `lim`) before
assigning the backing file; on the error path after assignment, under
`lo_lock`: restore `mapping_set_gfp_mask(..., lo->old_gfp_mask)`, set
`lo_backing_file = NULL`, `lo_device = NULL`, reset flags and uevent
suppression, before `fput(file)`.

**Existing patches.** None in HEAD for this rollback; `loop_set_status_from_info`
already validates offset/size overflow (834-836) but nothing validates
`config->block_size` before assignment.

**Disproof attempt.** I audited all 20 `lo_backing_file` uses in `loop.c`:
workers (254/278/347), `loop_get_status` (1220), `loop_set_capacity` (1329),
`loop_set_dio` (1350), `loop_set_status` (1186) are bound-state gated under
`lo_mutex`; `loop_validate_file` (507-511) stops at non-bound before
dereferencing another device's backing file; the sysfs `backing_file`(group is
absent in the unbound/failed state (created only at 997, removed at 1066).
So the dangling pointer is latent, not a demonstrated instant crash — the
concrete, deterministic harm is the un-restored mapping mask + stuck uevent
suppression. A future/other reader would turn the latent pointer into a UAF.

## 4. NBD: `timeout * HZ` and `dead_conn_timeout * HZ` overflow

**Evidence.** `nbd_set_cmd_timeout` (`nbd.c:1625-1632`):
`nbd->tag_set.timeout = timeout * HZ;` and `blk_queue_rq_timeout(..., timeout * HZ)`
with `timeout` fully user-controlled (`NBD_SET_TIMEOUT` arg at 1657-1659,
genl `NBD_ATTR_TIMEOUT` u64 at 2255-2257 — both `CAP_SYS_ADMIN`-gated at
1689/2176). Genl paths also do `config->dead_conn_timeout *= HZ`
(2261, 2455) with no bound, and `wait_for_reconnect` passes that u64 field to
`wait_event_timeout` (1107-1111) while the caller holds `cmd->lock`
(`nbd_handle_cmd` 1149, called from `nbd_queue_rq` 1199-1208).

**Trigger.** `NBD_SET_TIMEOUT` with `timeout ≈ ULLONG_MAX/HZ + 1` wraps the
product to a small value → near-instant spurious request timeouts/requeues.
For dead-conn: a value whose product exceeds `LONG_MAX` but not `ULLONG_MAX`
becomes a negative signed-long wait in `wait_event_timeout` semantics →
reconnect wait can become effectively unbounded while holding `cmd->lock`
(timeout handler for that request then only `BLK_EH_RESET_TIMER`s, 466-467),
until disconnect/live-connection wakes it.

**Fix sketch.** Reject `timeout > UINT_MAX/HZ` in `nbd_set_cmd_timeout` and
`dead_conn_timeout > LONG_MAX/HZ` in both genl paths (or clamp with
`check_mul_overflow`), before any assignment.

**Existing patches.** None; note the file *does* overflow-check the sibling
case `NBD_SET_SIZE_BLOCKS` (1654), so the timeout cases look overlooked.

**Disproof / severity.** Privileged-only (`CAP_SYS_ADMIN`); a root user
shooting themselves. Ranked low, but the wrapped-to-tiny-timeout failure mode
is a genuine correctness bug, not merely theoretical UB (unsigned wrap).

## 5. Loop: `LOOP_CTL_ADD` index never range-checked

**Evidence.** `loop_control_ioctl` passes the raw ioctl `parm` to
`loop_add(parm)` (`loop.c:2136-2149`); `loop_add(int i)` does
`idr_alloc(..., i, i+1, ...)` (1948, signed-overflow at `INT_MAX`), then
`disk->first_minor = i << part_shift` (2005) with no bound. Compare the guard
the NBD driver applies to the identical concept (`nbd.c:2182-2190`: index vs
`MINORMASK >> part_shift`, with a comment about `MKDEV`/duplicate sysfs), and
loop's own init-time check (2193-2196) which only covers module-load
`max_loop`, not the ioctl path.

**Trigger.** Root write to `/dev/loop-control`, `LOOP_CTL_ADD` with
`INT_MAX` (or any index ≥ minor space). Expected: UBSAN signed-overflow in
`i+1`, or `add_disk` failure exercising the cleanup at 2025-2036.

**Fix sketch.** In `loop_add` (or the ioctl): reject `i < -1` and
`i > (MINORMASK >> part_shift)` (mirror `nbd.c:2187`) before `idr_alloc`.

**Disproof.** `idr_alloc` will in practice likely reject the wrapped
`end <= start` range and return an error cleanly; `/dev/loop-control` is
privileged. Unproven beyond the source-level UB/missing check — included for
the QEMU confirm-or-refute step, hence Medium-Low.

## 6. NBD genl: backend string leaked when `device_create_file` fails

**Evidence.** `nbd_genl_connect` allocates `nbd->backend = nla_strdup(...)`
(2295-2301) then `device_create_file(..., &backend_attr)`; on failure it goes
to `out` (2303-2308) without freeing. `nbd_config_put` only `kfree(nbd->backend)`
when `NBD_RT_HAS_BACKEND_FILE` is set (1487-1492), which is set only *after*
successful creation (2309). The stale pointer survives into the next connect,
where a new backend attr overwrites it (2296) — leak.

**Trigger.** Fault-inject `device_create_file` failure (sysfs ENOMEM via fault
injection) on a genl connect carrying `NBD_ATTR_BACKEND_IDENTIFIER`, then
reconnect with a different backend; kmemleak reports the first string.
Severity low (privileged + injection); fix is to free+NULL `nbd->backend` on
the create-failure path (or free it in `nbd_config_put` regardless of the
file flag). No fix present in HEAD.

## Examined and rejected (disproofs)

- **NBD `nbd_release` NULL-config deref** (`nbd.c:1794`): rejected. Every
  successful `nbd_open` holds a config reference (alloc under `config_lock`,
  1771-1778, or `nbd_get_config_unlocked` inc, 1764), so `nbd->config` cannot
  be freed before that open's own `nbd_config_put` in release (1798). Same
  argument defuses the pre-lock `config` read in `nbd_ioctl` (1686) as a
  standalone UAF/NULL.
- **NBD genl index, `NBD_SET_SIZE_BLOCKS`**: bounds/overflow checks present
  (`nbd.c:2187`, `1654`); `NBD_SET_SIZE` negative check in `nbd_set_size`
  (366-367). No candidate.
- **Loop nested-validate race**: `loop_validate_file` traversal is serialized
  by `loop_validate_mutex` taken in `loop_configure`/`loop_clr_fd`
  (`loop.c:110-136,937,1121`) plus the bound-state check before following
  `lo_backing_file` (507-511). Rejected (except candidate 3's latent pointer).
- **Loop `lo_offset`/`lo_sizelimit` overflow**: rejected in
  `loop_set_status_from_info` (834-836).
- **ublk params copy**: `ph.len` clamped to `sizeof(struct ublk_params)` and
  partial copies zeroed (`ublk_drv.c:5195-5199,5225-5241`). Rejected.
- **`put_disk` + `kfree(private)` in add-error paths** (`loop.c:2025-2036`,
  `nbd.c:2038-2051`, `brd.c:346-350`): suspicious-looking if `put_disk` runs
  `free_disk`, but gendisk refcount semantics live outside `drivers/block/`
  and were not verified in this pass — **not** claimed. Needs a `block/genhd.c`
  audit or fault-injection `add_disk` failure to confirm/refute.
- **NBD `index_mutex` vs `config_lock` inversion**: `nbd_put` (which takes
  `nbd_index_mutex` via `nbd_dev_remove`, 276-278) is called only after
  `config_lock` is dropped (1507-1508; genl paths 2233/2243/2318); open's
  `index→config` order (1753/1766) has no counterpart holding config→index.
  Rejected; the historical NBD deadlocks I could verify against current code
  are the flush-under-`config_lock` hazards in candidates 1–2, which survive
  only because extra config refs are held (comments at 1556-1567, 2332-2336).

## Suggested QEMU confirmation order

1. Candidate 3 (deterministic ioctl, inspect `/sys` + kmemleak/KASAN on close).
2. Candidate 1 stress loop (timeout + immediate reconfigure, watch for new-conn shutdown).
3. Candidate 2 with a scripted stalling/closing NBD server + short timeout (KASAN).
4. Candidates 4–5 as quick privileged ioctl probes; 6 needs fault injection.
