# SPI core hunt — findings (2026-12-14)

Scope audited (read-only): `linux/drivers/spi/spi.c`, `linux/drivers/spi/spi-mem.c`
(kernel tree HEAD `36727e33dc6a7655d52370afb22696a0b418d70c`, shallow clone).
`drivers/spi/spidev.c` was read only as the ioctl entry path into the core
(`SPI_IOC_MESSAGE` -> `spi_sync`); no finding is located in spidev.c or in any
controller driver. No kernel files were modified; no build/run was performed.

Score = overall merger/confidence score out of 5, including proof feasibility
in QEMU (fake/loopback SPI controller + spidev, or a small test module /
KUnit-style harness calling the exported core API).

## Duplicate-search gate (HARD GATE) — status for every finalist

All finalists below are **UNVERIFIED** for duplicates, because the search
services were unreachable from this environment:

- `websearch` (4 queries: finalize/cur_msg_completion ordering,
  spi_mem_calc_op_duration divide-by-zero, spi_split_transfers_maxsize
  maxsize==0, spi_mem_check_op addr.nbytes) — all failed `HTTP 402`.
- `lore.kernel.org/all/?q=...` and `patchwork.kernel.org/project/linux-spi/`
  — returned an Anubis bot-wall ("Making sure you're not a bot!").
- DuckDuckGo HTML search — captcha challenge. Google search — blocked/empty.
- syzbot dashboard (`syzkaller.appspot.com`) was reachable but no targeted
  SPI bug query could be extracted (`/subsys/spi` returned 404).

Per instructions, unreachable => UNVERIFIED (not dropped). **Re-run
lore/PatchWork/syzbot searches for each title below before submitting any
of them.** No duplicate was confirmed for any finalist.

---

## F1. Completion callback can run after the next message starts (ordering guarantee violated)

Score: **3/5** (impact 3, code confidence 4, proof 3) — Duplicate: UNVERIFIED

Location: `drivers/spi/spi.c:2404-2413` (`spi_finalize_current_message()`),
against the API contract at `drivers/spi/spi.c:4911-4917`
("Until returning from the associated message completion callback, no other
spi_message queued to that device will be processed").

```c
2404  WRITE_ONCE(ctlr->cur_msg_incomplete, false);
2405  smp_mb();
2406  if (READ_ONCE(ctlr->cur_msg_need_completion))
2407      complete(&ctlr->cur_msg_completion);
2408
2409  trace_spi_message_done(mesg);
2410
2411  mesg->state = NULL;
2412  if (mesg->complete)
2413      mesg->complete(mesg->context);
```

Analysis: for controllers with a custom `transfer_one_message()` that
finalizes from IRQ/threaded context, the pump thread is blocked in
`wait_for_completion(&ctlr->cur_msg_completion)` (`spi.c:2050-2053`). Line
2407 wakes it **before** `mesg->complete()` is invoked (2412). The pump then
returns to `__spi_pump_messages()`, clears `cur_msg`, unlocks `io_mutex` and
can dequeue and start the next queued message (`spi.c:2127-2144`) — including
a second message for the same device sharing the same DMA buffer — while the
previous completion callback has not run yet, let alone returned. On SMP
this only needs the finalize thread to be preempted (or its callback to do
real work) between 2407 and 2413; the callback itself is also inside the
window, so even a long callback races with the next transfer. A driver that
queued two reads into one buffer and consumes each buffer in its completion
callback (the pattern the documented guarantee exists to protect) can have
the buffer overwritten by message 2 before callback 1 reads it: data
corruption, and a KCSAN-visible race on the buffer. The comment at
`spi.c:2029-2031` only promises the pump waits until finalize is "done
accessing ctlr->cur_msg", which is a weaker property than the documented
`spi_async()` contract.

Trigger: kernel protocol driver using `spi_async()` with two queued messages
to one device on a controller whose `transfer_one_message()` finalizes from
another context (typical DMA controllers); shared buffer consumed in the
completion callback. spidev is not directly affected (its `spi_lock`
serialises ioctls; its queued-path callback is just `spi_complete`).

Proof feasibility (QEMU, 3/5): boot QEMU `-smp 4` with a small fake async SPI
controller test module (`transfer_one_message()` schedules a delayed
finalize work item; second message's entry point records whether the first
message's callback flag is set) + a test protocol driver queueing two
messages sharing one RX buffer, callback 1 flagging completion after a short
spin. Deterministic enough on SMP; KCSAN build would also flag the buffer
race. A spidev-only proof is not realistic (see above), which caps the score.

Suggested fix direction: invoke `mesg->complete()` (after trace/`state=NULL`)
before signalling `cur_msg_completion`, ensuring finalize touches no `mesg`
field after the callback (callback may free/requeue the message).

## F2. Divide-by-zero in transfer splitting when max transfer/message size is 0

Score: **3/5** (impact 3, confidence 5 in the arithmetic, reachability 2 via
a controller returning 0; proof 4) — Duplicate: UNVERIFIED

Location: `drivers/spi/spi.c:4148`
`count = DIV_ROUND_UP(xfer->len, maxsize);` in
`__spi_split_transfer_maxsize()`.

Callers that can supply `maxsize == 0`:

- `spi.c:4701-4702` — core path `spi_split_transfers()` passes
  `spi_max_transfer_size(msg->spi)`. That helper
  (`include/linux/spi/spi.h:1368-1380`, invoked from spi.c) returns
  `min(controller->max_transfer_size(spi), controller->max_message_size(spi))`,
  i.e. 0 if either controller callback returns 0. Guard is at
  `spi.c:4226` (`xfer->len > maxsize` true for any non-empty transfer).
- `spi.c:4270-4273` — exported `spi_split_transfers_maxwords()`: `maxsize`
  is 0 if the controller's `optimize_message()` passes `maxwords == 0`, or
  if `spi_bpw_to_bytes(bits_per_word)` yields 0.

No in-tree controller callback was found that returns 0 (all inspected
`max_*_size` implementations return constants/limits), so this needs a buggy
controller callback — but the core should return an error, not panic, on a
bad callback value, exactly as it already guards other callback results.

Trigger (ioctl path): bind spidev to a controller whose
`max_transfer_size()`/`max_message_size()` returns 0 (e.g. a test/fake
controller in a QEMU VM), then
`ioctl(fd, SPI_IOC_MESSAGE(1), &xfer)` with `xfer.len = 1..4096`, tx/rx set.
Call chain: `spidev_message()` -> `spi_sync()` -> `spi_maybe_optimize_message()`
(`spi.c:4764-4767`) -> `__spi_optimize_message()` (`spi.c:4729-4733`) ->
`spi_split_transfers()` -> divide-by-zero panic in the ioctl syscall context.

Proof feasibility (4/5): QEMU VM with `CONFIG_SPI_SPIDEV=y`, a trivial fake
platform SPI controller test module returning 0 from `max_transfer_size`,
spidev child created via the SPI_DYNAMIC `new_device` sysfs (or DT), then
the ioctl above. Even simpler: a test module calling the exported
`spi_split_transfers_maxsize(ctlr, msg, 0)` with one len>0 transfer.

Suggested fix: `if (!maxsize) return -EINVAL;` at the top of
`__spi_split_transfer_maxsize()` (covers both callers).

## F3. Empty `spi-tx-bus-width`/`spi-rx-bus-width` DT property: uninitialized switch + num_lanes == 0

Score: **3/5** (impact 3, confidence 4, proof 3) — Duplicate: UNVERIFIED

Location: `drivers/spi/spi.c:2622-2684` (TX) and `drivers/spi/spi.c:2713-2775`
(RX) in `of_spi_parse_dt()`; `value` is declared uninitialized at
`spi.c:2588`.

Analysis: `of_property_count_u32_elems()` returns the element count, which
is **0** for a present-but-empty property (`drivers/of/property.c:95-112`:
length 0 is a multiple of 4, returns `0`). spi.c only special-cases
`rc == -EINVAL` (absent). For `rc == 0` it sets
`spi->num_tx_lanes = rc` (= 0, line 2641 / RX line 2732), the read loop runs
zero times, and then `switch (value)` (lines 2663 / 2754) reads the
**uninitialized stack variable `value`**, potentially OR-ing arbitrary
mode bits (`SPI_NO_TX`, `SPI_TX_DUAL/QUAD/OCTAL`, RX equivalents) into
`spi->mode` depending on stack garbage. The device is then registered with
`num_tx_lanes`/`num_rx_lanes == 0`, despite the parse code's own invariant
of defaulting to 1 when absent; downstream users of the lane counts
(e.g. `spi-axi-spi-engine` gen_xfer loops) receive a nonsensical 0.
Secondary issue in the same blocks: a malformed property whose length is
not a multiple of 4 also returns `-EINVAL` from the OF helper and is
silently treated as "absent" at lines 2623/2714 instead of being rejected
(`of_property_present()` would distinguish the cases).

Trigger: a device-tree node for an SPI peripheral (under any SPI controller
enumerated via `of_register_spi_devices()` -> `of_spi_parse_dt()`) containing
e.g. `spi-tx-bus-width = <>;` (zero-length property in the DTB, or via a
runtime OF overlay applied by root).

Proof feasibility (QEMU, 3/5): boot QEMU (e.g. `virt`) with a custom DTB /
overlay adding an `spi-gpio` (or fake) controller child carrying the empty
property; KMSAN reports the uninitialized read at the switch, and the
resulting `num_tx_lanes == 0`/mode corruption is observable in sysfs/debug.
Non-KMSAN builds show nondeterministic mode bits, hence 3/5 not higher.

Suggested fix: treat `rc == 0` (and present-but-malformed `-EINVAL` via
`of_property_present()`) as `-EINVAL` before the switch / lane assignment.

## F4. `spi_mem_calc_op_duration()` divides by buswidth 0 for empty phases

Score: **3/5** (impact 2, confidence 5, proof 5) — Duplicate: UNVERIFIED

Location: `drivers/spi/spi-mem.c:672-679`.

```c
672 ncycles += ((op->cmd.nbytes * 8) / op->cmd.buswidth) / ...;
673 ncycles += ((op->addr.nbytes * 8) / op->addr.buswidth) / ...;
676 if (op->dummy.nbytes)
677     ncycles += ((op->dummy.nbytes * 8) / op->dummy.buswidth) / ...;
679 ncycles += ((op->data.nbytes * 8) / op->data.buswidth) / ...;
```

Analysis: addr and data terms are unconditional (unlike dummy, guarded at
676). A perfectly ordinary op with no address phase and no data phase —
e.g. a register-read template `cmd={1,1}, addr={0,0}, dummy={0,0}, data={0,0}`
— computes `0 / 0` and panics with a divide error. `spi_mem_check_op()`
(`spi-mem.c:231-234`) intentionally permits buswidth 0 when `nbytes == 0`,
and `spi_mem_supports_op()` therefore accepts such ops, so nothing in the
API contract tells callers to fill in dummy buswidths for absent phases.
Reachability caveat: the sole in-tree caller,
`spinand_select_op_variant()` (`drivers/mtd/nand/spi/core.c:1601-1606`),
pre-checks `spi_mem_supports_op()` and its variant ops all carry addr/data
buswidths, so no in-tree trigger was found; this is an exported-API
robustness bug (other/future callers, config-only ops).

Proof feasibility (5/5): trivial — a test module or KUnit case calling
`spi_mem_calc_op_duration()` with the template above (needs only a valid
`spi_mem` for the freq adjustment at line 662) panics deterministically;
fixed build returns a cmd-only duration.

Suggested fix: skip phases with `!nbytes` (mirroring dummy), and/or guard
each division with a nonzero buswidth.

## F5. `spi_mem_check_op()` does not enforce documented cmd/addr size limits (UB shift in exec fallback)

Score: **2/5** (impact 2, confidence 4, proof 3) — Duplicate: UNVERIFIED

Location: validation gap at `drivers/spi/spi-mem.c:226-252`
(`spi_mem_check_op()`), consequences at `drivers/spi/spi-mem.c:459-474` and
`spi-mem.c:467` (`spi_mem_exec_op()` generic fallback).

Analysis:

- Header documentation states cmd.nbytes "only 1 or 2 are valid"
  (`include/linux/spi/spi-mem.h:142`), and `spi_mem_dirmap_create()` enforces
  addr.nbytes in 1..8 (`spi-mem.c:751-753`, because `addr.val` is u64).
  `spi_mem_check_op()` — the common gate called by both
  `spi_mem_supports_op()` (`spi-mem.c:292`) and `spi_mem_exec_op()`
  (`spi-mem.c:415`) — enforces neither.
- Default supports (`spi_mem_default_supports_op`, `spi-mem.c:182-197`)
  restricts cmd to 1 (or 2 for octal DTR), but a controller's own
  `supports_op()` replaces the default entirely (`spi-mem.c:259-262`), so
  the check in `spi_mem_check_op()` is the only common guard.
- With `addr.nbytes > 8` the fallback loop at `spi-mem.c:472-474` computes
  `op->addr.val >> (8 * (nbytes - i - 1))` with shift >= 64 at i=0:
  undefined behaviour (UBSAN splat; on x86 the shift count is masked to 6
  bits and garbage address bytes are emitted).
- The fallback layout also assumes a 1-byte cmd: only `tmpbuf[0]` is loaded
  with the opcode (line 459), addr is written from `tmpbuf + 1`
  (lines 472-476), and `totalxferlen++` (line 467) instead of
  `+= cmd.nbytes` miscounts a 2-byte cmd — so out-of-contract cmd sizes
  silently produce wrong on-wire bytes rather than `-EINVAL`.

No in-tree caller sets addr.nbytes > 8 or cmd.nbytes > 2 (spi-nor max 4 via
`addr_nbytes`; spi-nand macros 1-4), hence the low score.

Proof feasibility (3/5): UBSAN QEMU kernel + test module with a fabricated
`spi_mem` over a loopback/fake controller calling `spi_mem_exec_op()` with
`addr.nbytes = 9, addr.buswidth = 1` (controller without `mem_ops->exec_op`
so the fallback runs): UBSAN reports the >=64 shift at `spi-mem.c:473`
before transfer. KUnit-style direct test of the validation fix is easy once
the check exists.

Suggested fix: in `spi_mem_check_op()` reject `cmd.nbytes > 2` and
`addr.nbytes > 8` with `-EINVAL`.

## F6. Divide-by-zero on Apple ACPI `spiSclkPeriod` == 0

Score: **2/5** (impact 2, confidence 5 in the arithmetic, reachability 1 —
malformed firmware only; proof 2) — Duplicate: UNVERIFIED

Location: `drivers/spi/spi.c:3064-3066`
(`acpi_spi_parse_apple_properties()`):

```c
3064 if (!acpi_dev_get_property(dev, "spiSclkPeriod", ACPI_TYPE_BUFFER, &obj)
3065     && obj->buffer.length >= 4)
3066     lookup->max_speed_hz = NSEC_PER_SEC / *(u32 *)obj->buffer.pointer;
```

If the firmware buffer's first u32 is 0 (period 0 ns), this is an integer
divide-by-zero (`#DE` panic on x86) during SPI controller registration,
reached from `acpi_spi_device_alloc()` at `spi.c:3215-3219` when
`max_speed_hz` is still 0 and the device is nested under the controller
parent on an Apple machine (`x86_apple_machine`, DMI vendor "Apple Inc.",
`arch/x86/kernel/quirks.c:669`). Real Apple firmware presumably never emits
0, so this is a malformed-firmware robustness bug of the kind routinely
fixed with a one-line guard.

Proof feasibility (2/5): QEMU with `-smbios` reporting vendor
"Apple Inc.", a custom ACPI table describing an SPI controller with a child
device carrying `_DSD` `spiSclkPeriod = Buffer(4){0,0,0,0}`, and a matching
controller driver (e.g. spi-pxa2xx class) so registration enumerates it.
Doable but fiddly; hence 2/5.

Suggested fix: only divide when the u32 period is nonzero.

---

## Areas examined and NOT promoted (with reasons)

- **spidev `SPI_IOC_MESSAGE` array validation (spidev.c:204-346, entry to
  core):** `total` is gated to `INT_MAX` before bounce-buffer accounting
  (lines 239-248), so `len_aligned` also cannot wrap `tx_total`/`rx_total`
  for `len <= INT_MAX`; n_ioc is bounded by the ioctl `_IOC_SIZE`. No
  overflow/OOB found in the core handling of spidev-sized messages, and
  core `__spi_validate()` (`spi.c:4560`) frame-length accumulation cannot
  overflow for spidev inputs because of that gate. (For direct kernel
  callers bypassing spidev, `frame_length`/`actual_length` are u32 fields
  at `spi.h:1245-1246` accumulated unchecked at `spi.c:4560`/`spi.c:1922`;
  no in-tree caller passes >INT_MAX total lengths, and buffers for such
  lengths are unrealistic — hardening only, not promoted.)
- **`bits_per_word` > 32 via spidev:** accepted by the core when
  `bits_per_word_mask == 0`, but `spi.h:434-438` documents this as
  driver-validated territory ("ignored … up to the individual driver").
  Not a core bug per its own contract.
- **Message lifetime in `__spi_sync()` queued path:** stack completion
  (`spi.c:4990,5033-5045`) is safe — the waiter sleeps until the callback
  and clears `complete/context` afterwards; the only defect found there is
  the callback/next-message ordering in F1.
- **Controller unregister refcount (`spi.c:3880-3947`):** children are
  unregistered (line 3922) before `spi_destroy_queue()` (line 3928), and
  unregister proceeds even if queue destruction times out
  (`spi.c:2462-2482`, ~5 s). Not promoted: well-behaved protocol drivers
  must quiesce their own async messages in `remove()` (spidev does, via its
  `spi_lock`), and no in-scope owner violating that was verified; the
  continue-on-timeout behaviour appears to be a deliberate
  avoid-hang-on-stuck-hardware trade-off. The new `userspace_clients`
  drain (lines 3911-3919) under `add_lock`, paired with the sysfs-group
  removal before `add_lock` (lines 3891-3901) and list insertion under the
  same lock in `new_device_store()` (`spi.c:410-420`), showed no remaining
  use-after-free.
- **`spi_write_then_read()` size sum (`spi.c:5201-5228`):** `n_tx + n_rx`
  can wrap for absurd (>4 GiB claimed) lengths leading to a small bounce
  allocation and huge `memcpy`. Not promoted: callers must pass valid
  buffers of the claimed sizes, so any real caller is already broken; no
  userspace reachability.
- **`spi_delay_to_ns()` (`spi.c:1742-1767`):** u32 multiplication can wrap
  for large kernel-supplied delays, shortening a delay. spidev supplies
  u16 microsecond values (max 65,535,000 ns, no wrap). Hardening only.
- **spi-mem `data.dir` inconsistencies** (`spi-mem.c:159-162` vs `503-506`:
  NO_DATA-with-nbytes is treated as OUT on the fallback path) and
  **const-cast mutation of `op->max_freq`** in `spi_mem_exec_op()`
  (`spi-mem.c:402`): all in-tree callers pass local, well-formed ops;
  no concrete reachable failure verified.
- **`acpi_spi_device_alloc()` `lookup.ctlr` NULL deref hypothesis**
  (`spi.c:3217`): the only NULL caller (`serial-multi-instantiate.c:134`)
  passes an index guaranteed by `acpi_spi_count_resources()` to match a
  SpiSerialBus resource, which sets `lookup.ctlr` or aborts — not
  reachable as far as verified.
