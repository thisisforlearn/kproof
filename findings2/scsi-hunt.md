# SCSI core + scsi_debug broad hunt (kproof)

Date: 2026-12-10. Tree: `D:\bugs-in-linux\linux`, HEAD `36727e33dc6a`
(2026-12-07, shallow/single-commit checkout — no usable blame history).
Scope read in full where relevant: `drivers/scsi/scsi_debug.c`
(10k lines), `scsi_lib.c` completion path, `scsi.c`/`hosts.c` teardown,
`sd.c` capacity/limits parsing, `include/scsi/scsi_cmnd.h`, `scsi_tcq.h`.

Duplicate check (finalists): attempted 2026-12-10 — web search failed
(HTTP 402, no quota), lore.kernel.org returned an Anubis bot-wall, and the
guessed syzbot dashboard URL 404'd. **No duplicate was found, but external
checking was inconclusive**; re-check syzbot/lore before reporting any item
below. Nothing was built, run, or modified; all triggers are guest-side
recipes for QEMU (`CONFIG_SCSI_DEBUG=y/m`, root in guest).

Mergeability: 5 = trivial/obvious fix a maintainer would take as-is;
1 = hardening only, likely "won't fix / root-only config".

---

## Ranked candidates

### 1. `scsi_debug_abort_cmd()`: NULL command dereferenced before its NULL check — merge 5/5

Evidence (`drivers/scsi/scsi_debug.c:9588-9613`):

```c
to_be_aborted_scmd = scsi_host_find_tag(shost, unique_tag);
to_be_aborted_sdsc = scsi_cmd_priv(to_be_aborted_scmd);   // <-- before check
...
if (!to_be_aborted_scmd) { pr_err(...); return; }
...
scoped_guard(spinlock_irqsave, &to_be_aborted_sdsc->lock) ...
```

`scsi_cmd_priv(cmd)` is `return cmd + 1;` (`include/scsi/scsi_cmnd.h:156-159`),
so on NULL it yields `(void *)sizeof(struct scsi_cmnd)`, and the
`scoped_guard` then takes a spinlock at that low, fixed offset. The NULL
check 4 lines later is dead for this purpose. `scsi_host_find_tag()`
(`include/scsi/scsi_tcq.h:22-40`) returns NULL when the tag is
`SCSI_NO_TAG`, the hwq/tag slot is empty, or the request is no longer
started — i.e. whenever the target command completed between
`scsi_debug_abort_cmnd()` capturing `blk_mq_unique_tag()` (`:7099`) and the
reserved internal command being dispatched (`:7116-7119`, executed via
`blk_execute_rq` → `scsi_debug_process_reserved_command:9616`).

Guest trigger (race, stress): `modprobe scsi_debug delay=-1` (workqueue
deferral, `schedule_resp:7617-7638`), flood the device (fio randread,
queue depth ≥ 32), repeatedly issue device/host reset from another thread
(`sg_reset --device /dev/sgN`, or timeout injection via debugfs `error`
type 0 then let EH run `eh_abort_handler`). Reset/abort paths
(`sdebug_stop_cmnd:7127`, `scsi_debug_stop_all_queued*_iter:7202`) abort
every busy tag serially while the not-yet-aborted ones keep completing via
the workqueue — widening the capture→dispatch window.

Expected signature: NULL-pointer/semantic oops in
`scsi_debug_abort_cmd` (`spin_lock_irqsave` on `NULL+sizeof(scsi_cmnd)`)
instead of the intended `pr_err("command with tag %#x not found")`.

Fix sketch (not applied): move the check above `scsi_cmd_priv()`:

```c
if (!to_be_aborted_scmd) { pr_err(...); set_host_byte(scp, DID_ERROR); return; }
to_be_aborted_sdsc = scsi_cmd_priv(to_be_aborted_scmd);
```

Note `scsi_debug_process_reserved_command()` still calls `scsi_done(scp)`
afterwards, so the reserved command must be failed, not leaked.

### 2. ZBC: zero-length / wrapping commands reach `zbc_zone()` out of bounds — merge 4/5

Evidence:

- `check_zbc_access_params():3934-3935` unconditionally does
  `zsp_end = zbc_zone(devip, lba + num - 1)` — with `num == 0` this is
  `lba - 1`, and at `lba == 0` it is `U64_MAX`.
- `zbc_zone():3763-3782` has **no bounds check**: it truncates
  `lba >> zsize_shift` to `u32`, `WARN_ONCE`s if `zno >= nr_zones`, and
  still returns `&devip->zstate[zno]`. Callers then read `z_type/z_cond`
  and can *write* (`zbc_open_zone()` side effect at `:4003`).
- The only gate is `check_device_access_params():4016`
  (`if (lba + num > sdebug_capacity)`), which (a) passes for `num==0`,
  and (b) wraps for `lba` near `U64_MAX` (e.g. `lba=2^64-2, num=5`).

Guest trigger (deterministic, no race): `modprobe scsi_debug
zbc=host-managed`, then raw SG_IO to `/dev/sgN`:
READ(16) `0x88`, LBA=0, transfer length 0 (`resp_read_dt0:4719-4723`
does not reject 0), or WRITE SAME(16) `0x93` with num=0
(`resp_write_same_16:5644-5649` only rejects `num > write_same_length`).

Expected signature: `WARNING` at `zbc_zone:3777` ("4294967295 > nr_zones")
followed by KASAN slab-out-of-bounds read at `:3935` (or page fault),
`zstate` is a `kzalloc_objs` array (`:6823`).

Fix sketch: in `check_device_access_params()` use
`check_add_overflow(lba, num, &end) || end > capacity`; reject/handle
`num==0` before ZBC checks (several callers already early-return on 0,
e.g. VERIFY `:6133`); make `zbc_zone()` return NULL/clamp and audit its
~10 callers. The overflow fix also covers `resp_sync_cache:5931` and
`resp_pre_fetch:5970`, which use the same open-coded `lba+num > capacity`.

### 3. LBP + `virtual_gb >` backing store: `map_state()` OOB read, `unmap_region()` OOB write — merge 4/5

Geometry mismatch: capacity is virtual (`get_sdebug_capacity():2364`,
`virtual_gb` sysfs store `:8416` updates `sdebug_capacity` only), but the
provisioning bitmap / store are sized from `sdebug_store_sectors`
(`sdebug_add_store():9163`, `map_size` bits). Data paths tolerate this by
wrapping (`do_device_access:4356` does `do_div(lba, store_sectors)`), but
the LBP paths do not:

- `map_state():4931` does `test_bit(index, sip->map_storep)` with
  **no `index < map_size` guard** (contrast `map_region:4956` /
  `unmap_region:4974`, which do guard). For `lba` beyond the store but
  inside virtual capacity, `find_next_*_bit(..., map_size, index)` is
  also handed an out-of-range start index, and `*num = end - lba`
  (`:4939`) underflows to a huge `u32` when `lba > store_sectors`.
- `unmap_region():4972-4986`: the full-granularity `memset()`s (storep
  under `lbprz`, `dif_storep` under DIF) are guarded only by
  `index < map_size`, not by `lba + granularity <= store_sectors`. A
  descriptor covering the last partial map block runs the memset past
  the `vzalloc`'d store.

Guest triggers (deterministic, SG_IO):

```text
modprobe scsi_debug lbpu=1 virtual_gb=1 dev_size_mb=8   # store=16384 sectors, cap=2M sectors
# GET LBA STATUS: 0x9e/0x12, LBA=200000, alloc_len=32   -> resp_get_lba_status:5851 -> map_state test_bit(200000)
#   bitmap is 2 KiB; read lands ~25 KiB past the vmalloc allocation.
modprobe scsi_debug lbpu=1 lbprz=1 virtual_gb=1 unmap_granularity=1000 dev_size_mb=8
# UNMAP: desc LBA=16000 blocks=1000 (passes vs virtual cap, index 16 < map_size 17)
#   -> memset(storep+16000*512, …, 1000*512) overruns the 8 MiB store by ~384 KiB.
```

Expected signature: KASAN `vmalloc-out-of-bounds` read in `map_state`
(resp. write in `unmap_region:4977/4983`); without KASAN, possible fault /
silent corruption of adjacent vmalloc pages. The debugfs `corrupt`
knob reaches the same `map_state` bug via `__corrupt_lbas:5066` (it bounds
against `sdebug_capacity`, `:5061`, not the store).

Fix sketch: pick one semantic and enforce it everywhere — either clamp
capacity to the store when LBP is on (reject `virtual_gb` ≫ store at init
and in `virtual_gb_store`), or size the bitmap from capacity; plus guard
`map_state()` (`index >= map_size` ⇒ unmapped/0) and clamp both memsets
in `unmap_region()` to `sdebug_store_sectors`.

### 4. `resp_unmap()`: `BUG_ON` on attacker-controlled CDB/buffer contents — merge 4/5

Evidence (`:5773-5802`): three `BUG_ON`s on values that come straight off
the wire / userspace buffer of an SG_IO issue:

```c
payload_len = get_unaligned_be16(scp->cmnd + 7);
BUG_ON(scsi_bufflen(scp) != payload_len);                    // :5784
...
BUG_ON(get_unaligned_be16(&buf[0]) != payload_len - 2);      // :5800
BUG_ON(get_unaligned_be16(&buf[2]) != descriptors * 16);     // :5801
```

Guest trigger (deterministic panic): `modprobe scsi_debug lbpu=1`, SG_IO
UNMAP (`0x42`) with CDB payload length 24 and `dxfer_len=24` but an
all-zero data-out buffer (header fields 0 ≠ 22) — or simply
`dxfer_len=16` with CDB payload 24 for the first `BUG_ON`. The normal
`sd` discard path builds a consistent header and never trips this; raw
SG_IO (the standard way to fuzz a target) does. Note the preceding checks
are fine: `payload_len < 8` underflows `descriptors` to a huge value that
is then rejected against `sdebug_unmap_max_desc` (`:5786-5790`, clamped
≤256 at init `:8968`) before any copy.

Expected signature: `kernel BUG at drivers/scsi/scsi_debug.c:5784/5800`.

Fix sketch: replace the three `BUG_ON`s with validation returning
`check_condition_result` + `mk_sense_invalid_fld()` (pattern already used
at `:5788`), including `payload_len < 8` and `scsi_bufflen < payload_len`.

### 5. `sdebug_fail_cmd()`: RCU list entry dereferenced after `rcu_read_unlock()` — merge 4/5

Evidence (`:9544-9585`): on a match it copies only `ret` under RCU, then
`goto out_handle`, where **after** `rcu_read_unlock()` it reads
`err->cnt`, increments it, reads six sense/status bytes, and does
`*info = *err` (`:9576-9581`). Concurrent `sdebug_err_add()` (`:1017`) /
`sdebug_err_remove()` (`:1041`) / `sdev_destroy` (`:7018`) `list_del_rcu`
+ `call_rcu(kfree)` the entry; once the grace period passes the
post-unlock reads are use-after-free. The sibling helpers
(`sdebug_fail_abort:7148`, `sdebug_timeout_cmd:9488`,
`sdebug_fail_queue_cmd:9516`) all return primitives computed under lock —
only `fail_cmd` escapes.

Guest trigger (race): install `2 -1 28 00 00 02 00 00 00` (FAIL_CMD,
opcode 0x28) in
`/sys/kernel/debug/scsi_debug/hostN/target0/lun0/error`, run read I/O,
and simultaneously toggle the entry from another thread
(`- 2 28` to remove, or re-write to replace, which frees the old entry).

Expected signature: KASAN use-after-free in `sdebug_fail_cmd`
(`*err` copy at `:9581`) / `mk_sense_buffer` sense fields.

Fix sketch: copy the needed fields into a local `struct
sdebug_err_inject` (and do the `cnt++`) while still holding
`rcu_read_lock()`, then unlock and run `out_handle` on the copy.

### 6. `fake_rw=1` + zoned: `zbc_rwp_zone()` memsets through a NULL store pointer (and store-erase UAF race) — merge 3/5

Two facets of the same incomplete `fake_rw` handling:

(a) Deterministic NULL deref. `devip2sip():4046-4049` returns NULL under
`fake_rw` (without BUG for `bug_if_fake_rw=false` callers), and the
meta-lock helpers tolerate NULL (`sdeb_meta_*_lock:4240-4296` falls back
to `sdeb_fake_rw_lck`). But `zbc_rwp_zone():6631-6633` does not:

```c
if (zsp->z_wp > zsp->z_start)
    memset(sip->storep + zsp->z_start * sdebug_sector_size, 0, ...);
```

ZONE OUT opcodes carry only `F_M_ACCESS`, no `F_FAKE_RW` (`:694-704`), so
`queuecommand:9794` does not bypass them under `fake_rw`.

Guest trigger: `modprobe scsi_debug zbc=host-managed`; write one block
into a sequential zone (WP advances); `echo 1 >
/sys/bus/pseudo/drivers/scsi_debug/fake_rw`; SG_IO ZONE OUT(16)
`0x94` SA=4 RESET WRITE POINTER on that zone. Expected: NULL deref at
`memset` (`sip == NULL`, fault at `offsetof(storep)`).

(b) Race / UAF. `fake_rw_store():8117-8158` transitions to `fake_rw=1`
by calling `sdebug_erase_all_stores(true)` (`:8152`) →
`sdebug_erase_store():9083-9087` (`vfree`×3, `xa_erase`, `kfree(sip)`)
with **no queue blocking and no busy check** — unlike `delay_store:7978`
/ `ndelay_store:8019`, which `block_unblock_all_queues()` and return
`-EBUSY`. In-flight `resp_*` functions hold a raw `sip` from
`devip2sip():4050` (`xa_load`, no refcount) while copying.
Trigger: `per_host_store=1`, ≥2 hosts (`add_host=2`), fio write load on
the second host, toggle `fake_rw` 0→1→0 in a loop. Expected: KASAN UAF
in `do_device_access()` / the `sdeb_data_*_lock(sip)` helpers.

Fix sketch: make zone ops either carry `F_FAKE_RW` or NULL-check `sip`
in `zbc_rwp_zone()` (skip the memset); gate `fake_rw_store` transitions
with `block_unblock_all_queues(true)` + `scsi_host_busy()` check like
`delay_store`, and/or give stores a refcount taken by `devip2sip`
callers. Also note `/sys/module/scsi_debug/parameters/fake_rw`
(writable, `:7668`) bypasses the drv-attr handler entirely — the
comment at `:7652` acknowledges drv attrs vs module params diverge.

### 7. Unchecked module parameters: UB shifts / signed overflows — merge 2/5 (hardening bundle)

Each is root-only (modprobe/sysfs), hence the low score, but several fire
automatically at probe/scan or on the first command:

- `opt_xferlen_exp` is never validated (contrast `physblk_exp` checked
  `0..15` at `:8852`; `sector_size` restricted to {512,1024,2048,4096} at
  `:8812`). `inquiry_vpd_b0:1973` does `gran = 1 << sdebug_opt_xferlen_exp`
  — `opt_xferlen_exp=32` is a UB shift, hit during ordinary INQUIRY VPD
  0xb0 caching in scan. UBSan: "shift exponent 32 is too large".
  Fix: validate `0..15` at init like `physblk_exp`.
- `devs_per_host = sdebug_num_tgts * sdebug_max_luns` (`:9206`, both
  `int`): `num_tgts` has no upper bound (`num_tgts_store:8187` only
  checks `>=0`; init `:8837` likewise), `max_luns` may be 16384
  (`:8863`). E.g. `num_tgts=INT_MAX` → signed overflow (UBSan), negative
  loop bound → silently zero devices; `hpnt->max_id = num_tgts + 1`
  (`:9940`, `:1385`) overflows the same way. Large-but-sane values
  (10⁵ tgts × 256 luns) instead spin in `sdebug_device_create` until OOM.
- `every_nth=-2147483648` (sysfs `every_nth_store:8248` accepts any int):
  `abs(INT_MIN)` in `tweak_cmnd_count:7466` (called from the store
  itself), `inject_on_this_cmd:7490`, `fake_timeout:9331` is UB.
- ZBC geometry: `zone_size_mb=4096` passes `is_power_of_2` (`:6775`) then
  `(4096 * SZ_1M)` overflows `int` at `:6779` (UB), yielding `zsize=0`,
  which slips past `zsize >= capacity` (`:6781`) into `ilog2(0)` at
  `:6787`. `zone_cap_mb<0` has the same shape at `:6793`. Probe fails
  rather than corrupting (kzalloc of a nonsense `nr_zones` fails), so
  impact is a confusing load failure + UBSan.

Fix sketch: one init-time validation block in `scsi_debug_init()`:
range-check `opt_xferlen_exp`, `num_tgts`, `zone_*_mb`, `zbc_nr_conv`,
and use `check_mul_overflow`/`abs` guards for `devs_per_host`; reject
`INT_MIN` for `every_nth`.

### 8. `sd.c` limit multiplications wrap with extreme scsi_debug VPD values — merge 2/5, speculative

`sd_config_discard():161-163` computes
`discard_alignment = unmap_alignment * logical_block_size` and
`discard_granularity = max(phys, unmap_granularity * logical_block_size)`
in 32-bit `unsigned int`; `sd_config_atomic():1085-1088` computes
`max_atomic * logical_block_size` etc. With
`modprobe scsi_debug lbpu=1 unmap_granularity=16777216` (or
`atomic_wr=1 atomic_wr_max_length=2147483647 sector_size=4096`) the
products wrap to small/zero values that then feed block-layer limits.
These values are only reachable because scsi_debug lets a tester dial
them in and reflects them verbatim into VPD pages
(`inquiry_vpd_b0:1987-2010`, LB provisioning page `:2028ff`); a real
device doing this would hit the same `sd.c` code. Expected signature is
*not* memory corruption in my reading — queue-limit validation rejecting
the disk / WARN in `blk_validate_limits`, or an absurd
`discard_granularity=0` — needs a runtime confirm in QEMU before
reporting. Fix sketch if confirmed: saturating `mul_u32_sat`/overflow
checks in `sd_config_discard`/`sd_config_atomic`, and clamp the
corresponding knobs in scsi_debug init (note the existing clamps at
`:8964-8979` only run when LBP was on at load time and clamp
granularity to `0xffffffff`, i.e. not at all).

---

## Investigated, no bug found (to save the next hunter time)

- **Double completion**: `scsi_done_internal()` (`scsi_lib.c:1782`)
  `test_and_set_bit(SCMD_STATE_COMPLETE)` makes a second `scsi_done()`
  (deferred hrtimer/work vs `sdebug_blk_mq_poll_iter:9467`, which drops
  `sdsc->lock` before calling it) a no-op for request completion. The
  poll path can over-count `num_entries`, but I could not construct a
  double-free from it; the request itself is protected by the tagset.
- **Store wrapping**: `do_device_access:4356`, `comp_write_worker:4404`,
  `dif_store:1370` all `do_div` by `sdebug_store_sectors`, so
  `lba >= store` (virtual devices, wrapped LBA+num from candidate 2)
  stays inside the allocation on the plain data path. The failures are
  in the *auxiliary* structures (zone array, LBP bitmap) — candidates 2–3.
- **`sector_size` geometry vs `sd`**: init restricts it to
  {512,1024,2048,4096} (`:8812`); `sd_read_capacity` (`sd.c:2976`)
  additionally `blk_validate_block_size`s whatever a device reports.
  No mismatch found; `physblk_exp` is range-checked (`:8852`).
- **Error-inject list lifetime** (other than candidate 5): entries are
  `call_rcu`-freed (`sdebug_err_free:1001`) and readers in
  `sdebug_error_show:1062`, `sdebug_fail_*:7159/9499/9527` hold
  `rcu_read_lock` — correct except `sdebug_fail_cmd`.
- **Host/device teardown**: `scsi_remove_host` (`hosts.c:166`) waits for
  the tagset (`:193-194`) before `sdebug_driver_remove:10006` frees the
  `dev_info` list, and `sdev_destroy` only marks slots reusable
  (`:7031`). I found no refcount hole here beyond the deferred-command
  abort race in candidate 1; command timers/work are drained because
  requests cannot complete teardown until `scsi_done`.
- **`resp_write_scat` sg bookkeeping** (`:5431-5502`): the in-tree
  comment at `:5505` shows the `sg_off` over-count case was already
  analysed; `cum_lb` can wrap at absurd descriptor counts but
  `sg_copy_buffer` short-reads terminate the copy safely.

## Suggested reporting order

1 and 2 first (one-line/small fixes, deterministic-ish triggers, clear
syzbot-style signatures), then 4 (trivial `BUG_ON`→error conversion),
3 (needs the virtual-geometry reasoning spelled out), 5–6 (races, bring
KASAN logs), 7–8 only as a bundled hardening series if maintainers bite.
