# scsi_debug ZBC: num==0 / wrapping LBA reaches unchecked `zbc_zone()` OOB — VERIFIED (code)

Date: 2026-12-11. Tree: `D:\bugs-in-linux\linux`, HEAD `36727e33dc6a`
(2026-12-07, shallow). Prior candidate: `findings2/scsi-hunt.md` #2,
lines 70–100 (task brief said `findings3/scsi-hunt.md`; that file does not
exist — the section is in findings2). No build/run (read-only brief);
verdict below is a complete code trace, runtime confirmation still owed
in CI (§5). No `include/scsi/scsi_debug.h` exists; all state is in
`drivers/scsi/scsi_debug.c`.

**Verdict: CONFIRMED as written, with two corrections to the prior
candidate** (see §1): (a) in the default geometry there is *no* WARN —
`zbc_zone()`'s `zcap==zsize` branch returns `&zstate[zno]` with no bounds
check at all, the `WARN_ONCE` only fires in the gap-zone branch; (b)
`num==0` only goes OOB at `lba==0` (underflow) or `lba==capacity`
(one-past-end), not for arbitrary `lba`.

## 1. Duplicate check (done first, 2026-12-11)

- Web search (`zbc_zone` / scsi_debug ZBC / syzbot): HTTP 402 (no quota) —
  inconclusive, same failure as the prior hunt.
- lore.kernel.org (`?q=zbc_zone+scsi_debug`) and Patchwork
  (`project/linux-scsi/list/?q=zbc_zone`): both returned the Anubis
  bot-wall page. **Inconclusive — re-check lore/patchwork manually
  before posting.**
- syzbot dashboard, scsi subsystem page (explicitly fetched, not a
  search): open titles are `WARNING in free_percpu`, `INFO: task hung in
  scsi_scan_host_selected`, `UBSAN: shift-out-of-bounds in
  sg_build_indirect`, two deadlocks — none mentions `zbc_zone`/
  `scsi_debug`. Fixed-scsi list (8 entries: sg/scsicore/proc fixes) —
  none ZBC-related.
- Result: **no existing patch or syzbot report found → not a DROP**, but
  lore/patchwork remain unverified due to the bot-wall/quota above.

## 2. Bug mechanics

Gate — `check_device_access_params():4009-4035`:

```c
if (lba + num > sdebug_capacity) { ... LBA_OUT_OF_RANGE ... }  // :4016
if (num > sdebug_store_sectors) { ... INVALID_FIELD_IN_CDB ... } // :4022
...
if (sdebug_dev_is_zoned(devip))
    return check_zbc_access_params(scp, lba, num, write);       // :4031-32
```

(a) `num==0` passes both lines trivially. (b) `lba+num` wraps in u64
when `lba` is within `num` of `U64_MAX`; wrapped sum ≤ capacity passes.

Sink — `check_zbc_access_params():3929-3935` unconditionally:

```c
zsp     = zbc_zone(devip, lba);
zsp_end = zbc_zone(devip, lba + num - 1);   // num==0,lba==0 → U64_MAX
```

`zbc_zone():3763-3783`:

```c
u32 zno = lba >> devip->zsize_shift;                    // :3766 truncation
if (devip->zcap == devip->zsize || zno < devip->nr_conv_zones)
    return &devip->zstate[zno];                         // :3769-70 NO check
zno = 2 * zno - devip->nr_conv_zones;                   // :3776 gap mapping
WARN_ONCE(zno >= devip->nr_zones, "%u > %u\n", ...);    // :3777
zsp = &devip->zstate[zno];                              // :3778 still OOB
if (lba >= zsp->z_start + zsp->z_size) zsp++;           // :3779 OOB deref
```

- Default geometry (`zone_cap_mb` unset=0 ⇒ `zcap=zsize`, `:6790-91`):
  the first branch is taken for almost every LBA and there is **no
  WARN and no bounds check** — the prior candidate's "WARN_ONCE then
  OOB" only describes the gap branch (`zone_cap_mb < zone_size_mb`),
  where the OOB deref happens inside `zbc_zone()` itself at :3779.
- Callers then dereference immediately: read path
  `zsp->z_type != zsp_end->z_type` (`:3939`), write path
  `zbc_zone_is_gap(zsp)` (`:3948`, reads `z_type`), conv check
  `zbc_zone_is_conv(zsp_end)` (`:3956`), and a *write* side effect
  `zbc_open_zone()` (`:4003`) if the OOB type/cond bytes happen to look
  like a seq zone.

### Truncation: wrap-to-in-bounds (wrong zone) vs reachable OOB

`u32 zno = lba >> shift` discards high bits, so a huge LBA *could* alias
to a small in-bounds zone — but not through this gate:

- Wrapping requires `lba > U64_MAX - num`. Every handler's `num` is a
  u32 CDB field (≤2³²−1), and gate :4022 further requires
  `num ≤ sdebug_store_sectors`. The aliasing period is
  2^(32+shift) LBAs (shift ≥ 11 for ≥1 MiB zones at 512 B sectors) —
  far larger than any reachable `num`. So `lba` stays within a few
  thousand LBAs of `U64_MAX`, `lba>>shift` stays near 2^(64−shift), and
  the truncated `zno` stays near `0xFFFFFFFF`. Reachable outcome is
  **massive OOB, not wrong-zone aliasing**.
- Non-wrapping huge LBA is rejected at :4016 before ZBC, so truncation
  wrong-zone is latent only — it needs a future caller that bypasses
  the gate. (Other direct callers guard `lba < capacity`, §4.)
- Concrete default geometry (plain `zbc=host-managed`: dev 128 MiB =
  262144 sectors, zone shrunk to 32768 sectors/16 MiB, shift=15,
  nr_conv=1, nr_zones=8 — §5): `U64_MAX >> 15` truncated to u32 =
  `0xFFFFFFFF`. `zstate` element is 32 B (`struct sdeb_zone_state`
  :279-286: 2 enums + bool + u32 + 2×sector_t), so the pointer is
  ~137 GB past the allocation. Expect a wild paging fault/GPF on deref,
  **not** necessarily a tidy KASAN slab report (see §5 caveat; the
  `lba==capacity` leg below lands one element past the end and is the
  clean KASAN-redzone case).

### `num==0` precise edges

- `lba==0, num==0`: `zsp_end = zone(U64_MAX)` → huge OOB (above).
- `lba==capacity, num==0`: gate passes (`lba+0` not `> capacity`);
  `zsp = zone(capacity)` → `zno == nr_zones` (when capacity is a
  zone-size multiple) → one-past-end `&zstate[nr_zones]`.
- `1 ≤ lba < capacity, num==0`: both zones in-bounds, `zsp_end` is the
  previous LBA's zone; no crash, command proceeds as a 0-block no-op
  on the data path. So "num==0 reaches OOB" must be stated with the
  `lba==0` (or `==capacity`) qualifier.

## 3. Reachability per handler (all 9 `check_device_access_params` calls)

| Caller (line) | num==0 reaches check? | u64-wrap reaches check? |
|---|---|---|
| `resp_read_dt0:4779` READ(16/10/12/32), XDWRITEREAD(10) | **Yes** — be32/be16 fields, no OR-guard (`:4719-4755`); READ(6) No (0→256, `:4735`) | **Yes, READ(16)/(32)** be64 LBA (`:4721/:4751`); 10/12 have 32-bit LBA, cannot wrap u64 |
| `__resp_write_dt0:5182` via `resp_write_dt0` WRITE(16/10/12/32) | **Yes** — same shape (`:5229-5270`); WRITE(6) No (0→256) | **Yes, WRITE(16)/(32)** be64 (`:5231/:5266`) |
| `resp_write_scat:5425` WRITE SCATTERED | **No** — `if (num==0) continue;` (`:5423-24`) before the call | Yes, per-descriptor be64 LBA (`:5417`) |
| `__resp_write_same:5532` WRITE SAME(10)/(16) | **Yes both** — only `num > sdebug_write_same_length` rejected (`:5617/:5645`, default 0xFFFF `:116`), 0 passes | Yes for (16) be64 (`:5643`); (10) 32-bit LBA No |
| `resp_comp_write:5728` COMPARE AND WRITE | **No** — `if (0==num) return 0;` (`:5716-17`) | Yes in principle (be64 LBA, u8 num ≤255) |
| `resp_unmap:5811` UNMAP descriptors | **Yes** — descriptor `blocks` (be32) unchecked for 0; needs LBP on (`:5781` early-return otherwise) and valid header to pass the `BUG_ON`s (`:5784/5800-01`) | Yes (be64 desc LBA) |
| `resp_get_lba_status:5844` GET LBA STATUS | **No** — num hardcoded 1 | **Yes** — `lba=U64_MAX`, `lba+1` wraps to 0; reaches `check_zbc_access_params` read path |
| `resp_verify:6137` VERIFY(10/16) | **No** — `if (vnum==0) return 0;` (`:6133-34`) | Yes for VERIFY(16) be64 (`:6122`) |
| `resp_atomic_write:6375` ATOMIC WRITE | Code-yes (be16 `len`, no 0-guard) but **unreachable on a zoned device**: init rejects `atomic_wr`+ZBC (`:8935-38`) and handler gates on `scsi_debug_atomic_write()` (`:6333`) | Same — moot on zoned |

Downstream note (why the fix must *reject*, not silently pass, num==0):
`__resp_write_same` after a passing check still memsets/fetches one
whole block (`:5546-5550`) and calls `zbc_inc_wp(devip, lba, num)`
unconditionally (`:5569-70`, which itself calls `zbc_zone(lba)` at
`:3890`). A central "return success for num==0" in the gate would
leave WRITE SAME doing 1-block side effects at an unchecked LBA.

## 4. Fix design (minimal, preferred)

One function — `check_device_access_params()` is the single chokepoint
for all 9 callers above. Sketch (not applied):

```c
static inline int check_device_access_params(...)
{
    unsigned long long end;

    if (check_add_overflow(lba, num, &end) || end > sdebug_capacity) {
        mk_sense_buffer(scp, ILLEGAL_REQUEST,
                        LOGICAL_BLOCK_ADDRESS_OUT_OF_RANGE);
        return check_condition_result;
    }
    if (num == 0) {
        mk_sense_buffer(scp, ILLEGAL_REQUEST, INVALID_FIELD_IN_CDB);
        return check_condition_result;
    }
    ... existing store/wp/zoned checks unchanged ...
}
```

- `check_add_overflow` does not appear in `scsi_debug.c` today (grep:
  only an unrelated "overflow arrays" comment), but the idiom is used
  in the same subsystem at `drivers/scsi/sd.c:2083-2085`
  (`check_mul_overflow`/`check_add_overflow` pair). `<linux/overflow.h>`
  is already pulled in transitively via `<linux/slab.h>:18` /
  `<linux/string.h>:13` (included at `scsi_debug.c:23-25`); an explicit
  include is optional style.
- This kills both legs: wrap (overflow ⇒ LBA_OUT_OF_RANGE) and
  num==0-at-LBA-0/capacity (explicit reject before ZBC). With
  `num ≥ 1` and `lba+num ≤ capacity` proven, `lba+num-1` in
  `check_zbc_access_params` can neither underflow nor exceed capacity,
  restoring `zbc_zone()`'s implicit `lba < capacity` contract.
- num==0 semantics decision: rejecting with CHECK CONDITION is the
  sketch above and the CI expectation in §5. Sibling handlers
  (VERIFY `:6133`, COMPARE `:5716`, SCATTERED `:5423`) treat 0 as a
  silent no-op success — a maintainer might prefer that for
  READ/WRITE too. If so, the no-op must be implemented per-handler
  (or in the gate *plus* a `num==0` early-out at the top of
  `__resp_write_same` before `:5546`, and skipping 0-block UNMAP
  descriptors like SCATTERED does) — a bare gate-level success return
  is unsafe for WRITE SAME per §3. Flag to maintainer; don't silently
  pick success in the gate alone.
- Out-of-scope/stretch, *not* covered by the central fix (correcting
  the prior candidate): `resp_sync_cache:5931` and `resp_pre_fetch:5970`
  open-code the same wrapping `lba+num > capacity`, but neither calls
  `zbc_zone()` — worst case is a false-success status (prefetch then
  `do_div`-wraps into the store). Same `check_add_overflow` idiom
  there is a fine separate hunk, not needed to close this bug.
- Optional defense-in-depth in `zbc_zone()` (return NULL): **out of
  scope for the minimal patch.** Call-site audit — 10 call expressions
  in 8 functions: `zbc_inc_wp:3890` and `do_device_access:4345` (only
  reached post-check on data paths), `check_zbc_access_params:3934-35`
  (this bug), `resp_report_zones:6226/6228` (guarded by
  `zs_lba < sdebug_capacity :6203` + loop bound), and
  open/close/finish/RWP zone handlers `:6457/:6524/:6597/:6677` (each
  guarded by `z_id >= sdebug_capacity` reject at
  `:6450/:6517/:6590/:6670`). Every caller and the
  `zbc_zone_is_*()` helpers (`:3785-3798`) dereference the result
  unconditionally, so a NULL return without auditing all 10 sites just
  moves the crash. If a maintainer wants it, it's a follow-up patch
  with the audit above; clamping to the last zone instead would
  silently return the wrong zone — worse than the gate fix.

## 5. CI repro (guest-side, not run here)

Config: `CONFIG_SCSI=y`, **`CONFIG_SCSI_DEBUG=y`** (built-in leg) or
`=m`, `CONFIG_CHR_DEV_SG=y` (provides `/dev/sgN`, `Makefile:153`),
**`CONFIG_KASAN=y` + `CONFIG_KASAN_GENERIC=y`** recommended for this
leg (see caveat). Built-in parameter mechanism: `zbc` is a plain
`module_param_named(zbc, sdeb_zbc_model_s, charp)` (`:7729`) on object
`scsi_debug` (`Makefile:160`); the file has no `early_param`/`__setup`,
so for `=y` the standard built-in module-param syntax applies —
kernel cmdline **`scsi_debug.zbc=host-managed`** (values
`host-managed|managed|2` all parse, `:8676-8707`). Verify at runtime
via `/sys/module/scsi_debug/parameters/zbc` or the driver attr
`/sys/bus/pseudo/drivers/scsi_debug/zbc` (`:8714`). Module leg
equivalent: `modprobe scsi_debug zbc=host-managed` (defaults: 128 MiB
dev, 16 MiB zones, 8 zones, 1 conventional — §2).

Guest C helper sketch (SG_IO, `/dev/sgN` for the scsi_debug LUN):

```c
#include <scsi/sg.h>
struct sg_io_hdr h = { .interface_id='S', .mx_sb_len=32,
    .cmd_len=16, .dxfer_direction=SG_DXFER_FROM_DEV,
    .dxfer_len=512 /* ≥ num*512; CDB num is what the driver checks */,
    .sbp=sense, .cmdp=cdb16 };
/* Leg A (num==0): */  cdb[0]=0x88; put_be64(cdb+2, 0); put_be32(cdb+10, 0);
/* Leg B (wrap):   */  cdb[0]=0x88; put_be64(cdb+2, 0xFFFFFFFFFFFFFFFEull);
                      put_be32(cdb+10, 2);
/* Leg E (1-past): */  cdb[0]=0x88; put_be64(cdb+2, 262144); put_be32(cdb+10, 0);
ioctl(fd, SG_IO, &h);   /* inspect h.status / sense */
```

Expected unpatched signatures:
- Legs A/B, default geometry: kernel paging fault / GPF dereferencing
  `zsp_end` (A: `check_zbc_access_params:3939`) or `zsp` (B: `:3939`
  read / `:3948` write) — **no WARNING first** (default branch).
  Honest KASAN caveat: at ~137 GB offset the access is far outside the
  slab object, so KASAN may report a wild-access/paging fault rather
  than "slab-out-of-bounds"; KASAN still earns its keep on Leg E
  (one-past-end → redzone hit in the same lines).
- Leg A/B with `zone_cap_mb=64 zone_size_mb=128` (gap branch): clean
  anchor signature — `WARNING ... at zbc_zone ... "4294967294 > 8"`
  (`:3777`, values per geometry) immediately before the fault at
  `:3779`. Use this leg if a deterministic textual signature is needed.
- Leg E (`lba==capacity, num==0`): KASAN slab-out-of-bounds read of
  4 bytes (`z_type`) at `check_zbc_access_params:3939` /
  `zbc_zone_is_*`, one element past the `kzalloc_objs` array (`:6823`).

Expected patched: all legs return CHECK CONDITION with ILLEGAL
REQUEST sense (LBA_OUT_OF_RANGE `05/21/00` for overflow/wrap,
INVALID_FIELD_IN_CDB for num==0 per §4 sketch), **no WARNING, no
KASAN report, no panic**, guest stays alive. If the maintainer adopts
no-op-success semantics for num==0 instead, legs A/E would return GOOD
— assert "no WARNING/KASAN/panic" as the invariant and CHECK
CONDITION specifically for the wrap leg B (which must error under
either semantics).

## 6. Attacker model / benefit (honest framing)

`/dev/sgN` access is permission-gated (udev node, typically
root/`disk`), so this is **not** an unprivileged-user bug. Within that:
an opener without `CAP_SYS_RAWIO` may still issue read-safe opcodes
(`scsi_cmd_allowed()`, `drivers/scsi/scsi_ioctl.c:276-384` — READ(16)
allowed at `:290` even read-only; WRITE_SAME(16)/WRITE(16) need
write-open, `:353-358/:380`), so Leg A/B need only sg read access.
Block-layer I/O never generates num==0-at-0 or u64-wrapping CDBs —
raw SG_IO passthrough is the only realistic source. Benefit is
robustness of a *test* driver (`CONFIG_SCSI_DEBUG` "Mainly used for
testing", `Kconfig:1239`): a deterministic WARN/panic/OOB-read from a
2-command sequence is exactly what fuzzers (syzkaller with
scsi_debug) would eventually trip over. Mergeability **4/5** —
trivial one-function fix a maintainer would take; not CVE-worthy,
don't oversell.
