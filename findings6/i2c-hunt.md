# I2C core hunt — findings6 (2026-12-14)

Scope (exclusive, per assignment): `drivers/i2c/i2c-core-*.c`, `i2c-dev.c`,
`i2c-smbus.c` in the READ-ONLY kernel tree at `D:\bugs-in-linux\linux`
(single-snapshot checkout, `36727e33d`, `Makefile`: 7.4.0-rc6).
No kernel file was modified; nothing was built or run. Every line citation
below was re-read in the final pass (grep-verified line numbers).

Files read in full: `i2c-core-base.c` (2766), `i2c-core-smbus.c` (748),
`i2c-core-acpi.c` (855), `i2c-core-of.c` (213), `i2c-dev.c` (809),
`i2c-smbus.c` (492), `i2c-core-slave.c` (127), `i2c-boardinfo.c` (93),
`i2c-core-of-prober.c` (415). Adapter files were consulted only to
confirm/deny reachability (i2c-stub, i2c-algo-bit, at91, stm32f7, parport).

## Duplicate gate (hard gate, recorded)

- lore.kernel.org: **UNVERIFIED** — Anubis bot wall ("Making sure you're
  not a bot") on search and on git.kernel.org log pages.
- PatchWork API (`patchwork.kernel.org/api/patches/?search=…`): **UNVERIFIED**
  — same Anubis wall.
- Web search tool: failed HTTP 402 on all queries.
- syzbot dashboard direct URL: 404 (wrong endpoint shape).
- Substitute actually performed: GitHub REST API commit search and per-file
  commit history for `torvalds/linux` (merged history only). Per-finalist
  results are recorded inline. **No merged duplicate was found for any
  finalist; unmerged submissions could not be excluded → every finalist is
  marked UNVERIFIED for duplicate status.** Relevant already-merged fixes
  found this way (all present in this tree, excluded as dupes):
  - `3051cd06` "i2c: smbus: reject oversized block transfers in the common
    path" (Weiming Shi, 2026-05) — the caller-side validation now at
    `i2c-core-smbus.c:578-588`.
  - `68f38264` "i2c: smbus: make i2c_smbus_read_block_data() safer"
    (Torokhov, 2026-07) — length check now at `i2c-core-smbus.c:232-243`.
  - `b15b548d` "i2c: core: fix debugfs UAF on adapter removal"
    (Almpanis, 2026-08) — sysfs `new_device` drain now at
    `i2c-core-base.c:1824`. F1 is the residual non-sysfs path of this bug.
  - Hovold registration/deregistration race series (2026-05/07), I2C_TIMEOUT
    overflow fix `617eb7c0`, RDWR leak fix `48730a9d` — all in tree.

## Scoring

`/5` overall = code validity (re-read proof), mergeability (fix size /
maintainer precedent), and proof feasibility in QEMU, with i2c-stub
specifically assessed. **No runtime reproduction was performed** (assignment
forbids build/run); "proof feasibility" is reachability analysis only.

---

## F1. Client creation races adapter deletion via OF/ACPI reconfig — debugfs UAF + `i2c_del_adapter()` hang

**Score: 3/5** (validity 4, mergeability 3, stub/QEMU proof 2) — UNVERIFIED duplicate status.

### Sites

- `drivers/i2c/i2c-core-base.c:1828` `i2c_deregister_clients(adap);`
- `drivers/i2c/i2c-core-base.c:1837` `debugfs_remove_recursive(adap->debugfs);`
- `drivers/i2c/i2c-core-base.c:1846-1848`
  `init_completion(&adap->dev_released); device_unregister(&adap->dev);
  wait_for_completion(&adap->dev_released);`
- `drivers/i2c/i2c-core-base.c:590-591` (probe)
  `client->debugfs = debugfs_create_dir(dev_name(&client->dev), client->adapter->debugfs);`
- `drivers/i2c/i2c-core-of.c:170-187` OF reconfig ADD: finds adapter, calls
  `of_i2c_register_device()` → `i2c_new_client_device()` → `device_register()`
  → probe → line 590 above. No check that deletion has begun.
- `drivers/i2c/i2c-core-acpi.c:495-500` ACPI reconfig ADD: same pattern
  (`i2c_acpi_find_adapter_by_handle()` → `i2c_acpi_register_device()`).

### Bug

`i2c_del_adapter()` first removes the adapter from the IDR (1811-1813) and
drains the sysfs `new_device` writer (1824, the recently merged fix), then
deregisters all clients (1828), then frees the adapter debugfs directory
(1837), then unregisters the adapter device and waits for its release
completion (1847-1848). Between 1828 and the moment the adapter leaves the
bus in `device_unregister()`, the adapter device is still findable via
`bus_find_device*` (OF/ACPI notify paths do not use the IDR) and
`i2c_new_client_device()` has no "adapter is dying" check. A client created
in that window is never seen by the already-finished deregistration pass:

1. If created after 1837, `i2c_device_probe()` calls
   `debugfs_create_dir(..., adap->debugfs)` with a freed parent dentry —
   the exact KASAN slab-use-after-free shape of the merged sysfs fix
   (`lookup_noperm_common` ← `debugfs_create_dir` ← `i2c_device_probe`).
2. If created between 1828 and 1837, the newline's debugfs dentry is a
   child of the adapter directory and is freed by
   `debugfs_remove_recursive(adap->debugfs)` at 1837, leaving
   `client->debugfs` dangling for the later `debugfs_remove_recursive()`
   in `i2c_device_remove()` (`i2c-core-base.c:636`).
3. In both sub-windows the new client is a child device holding a parent
   reference, so `wait_for_completion(&adap->dev_released)` at 1848 can
   never complete: the deleting thread hangs until something else
   unregisters a client it no longer knows about. The merged sysfs commit
   message names this hang explicitly for the sysfs path; the OF/ACPI paths
   have the identical structure and were not covered by that fix.

### Trigger

Racing thread A: `rmmod` the adapter driver (or unbind the adapter platform
device) → `i2c_del_adapter()`. Racing thread B: apply a DT overlay
(`CONFIG_OF_DYNAMIC`, configfs overlay) adding a child node under the I2C
controller node → `of_i2c_notify(OF_RECONFIG_CHANGE_ADD)` → F1 window.
ACPI analogue: `ACPI_RECONFIG_DEVICE_ADD` notification during removal.

### Fix sketch (for the eventual patch; not applied here)

Reject client creation once deletion has begun: set an "unregistering"
state at the top of `i2c_del_adapter()` (and in the registration-failure
teardown) and check it in `i2c_new_client_device()` before
`device_register()`, returning `-ENODEV`. Centralising in
`i2c_new_client_device()` covers sysfs, OF, ACPI and ad-hoc kernel callers
at once. (A flag in `struct i2c_adapter` would be needed; alternative
weaker mitigation: NULL `adap->debugfs` after removal — fixes only the
UAF, not the hang, so not recommended alone.)

### Duplicate record

GitHub commit search `repo:torvalds/linux i2c of_reconfig adapter removal`
→ 0 results; `… prevent client creation adapter unregister` → 0. Only the
sysfs-scoped merged fix `b15b548d` exists. Lore/PatchWork/syzbot:
UNVERIFIED (Anubis/402, see gate above).

### Proof feasibility

i2c-stub is not usable directly (no OF node on the stub adapter, no
`master_xfer`). Feasible QEMU route: aarch64 `virt` with a DT I2C adapter
(e.g. gpio-i2c on PL061), `CONFIG_OF_DYNAMIC=y`, loop overlay-add/remove
against adapter unbind; the observable is a hung `rmmod`/unbind plus KASAN
debugfs UAF. Estimated effort is the highest of the finalists, hence 2/5
for proof despite 4/5 code validity.

---

## F2. Core trusts adapter-filled `block[0]` on SMBus read replies — tracepoint overflow + unchecked `memcpy`

**Score: 2.5/5** (validity 3, mergeability 3, stub/QEMU proof 1) — UNVERIFIED duplicate status.

### Sites

- `drivers/i2c/i2c-core-smbus.c:634-635` `trace_smbus_reply(...)` fires for
  every successful read with no validation of the reply length.
  Consumer `include/trace/events/smbus.h:167-169` does
  `__entry->len = data->block[0] + 1; memcpy(__entry->buf, data->block, __entry->len);`
  into a 34-byte event buffer (`I2C_SMBUS_BLOCK_MAX + 2`).
- `drivers/i2c/i2c-core-smbus.c:291-292`
  `memcpy(values, &data.block[1], data.block[0]); return data.block[0];`
  in `i2c_smbus_read_i2c_block_data()` — no comparison against the
  (already clamped) requested `length`, unlike the sibling
  `__i2c_smbus_read_block_data()` at lines 241-245 which returns
  `-EMSGSIZE` when `ret_len > length`. Callers pass exact-size buffers
  (e.g. regmap-i2c, ina238 with 3/5-byte stack arrays, pmbus core).

### Bug

The merged caller-side validation (`i2c-core-smbus.c:578-588`, commit
`3051cd06`) correctly scopes itself to caller-supplied lengths and notes
"data->block[0] is filled in by the device on SMBus block reads". That
device/adapter-filled value is then consumed unchecked at both sinks
above. The emulated path is safe (it checks `msg[1].buf[0] >
I2C_SMBUS_BLOCK_MAX` and returns `-EPROTO` at lines 512-518 before touching
`data`), but a **native** `smbus_xfer` implementation that returns success
with `block[0] > 32` (buggy driver, or a hardware length register fed by a
misbehaving slave and not range-checked by that driver) causes:

- with the `smbus_reply` tracepoint enabled: a 34-byte trace-buffer
  overflow by up to 221 bytes (same shape as Bug 1 of `3051cd06`, mirror
  image on the reply side);
- via `i2c_smbus_read_i2c_block_data()`: a `memcpy` of up to 255 bytes
  from the 34-byte on-stack union into the caller's `length`-byte buffer.

Adapter mutation of `block[0]` is expected API behaviour, not hypothetical:
i2c-stub itself shrinks it (`i2c-stub.c:222-223`,
`if (data->block[0] > 256 - command) data->block[0] = 256 - command;`).

### Trigger

`I2C_SMBUS` ioctl, `size=I2C_SMBUS_BLOCK_DATA`, `read_write=READ`
(`/dev/i2c-N`, after `I2C_SLAVE`), on an adapter whose native `smbus_xfer`
returns 0 with `data->block[0]` > 32, with `smbus:smbus_reply` tracing
enabled; or any kernel caller of `i2c_smbus_read_i2c_block_data(client,
cmd, len, buf)` on such an adapter with `block[0]` grown past `len`.

### Fix sketch

Validate once in `__i2c_smbus_xfer()` after a successful native/emulated
transfer and before the reply tracepoints: for block-read protocols
(`BLOCK_DATA`/`BLOCK_PROC_CALL` reads, `I2C_BLOCK_DATA`), reject
`data->block[0] > I2C_SMBUS_BLOCK_MAX` with `-EPROTO` (mirrors the
emulated path). Additionally add the sibling-style `data->block[0] >
length → -EMSGSIZE` check in `i2c_smbus_read_i2c_block_data()` before its
`memcpy` (covers growth to a still-≤32 but larger-than-requested value).

### Duplicate record

GitHub search `i2c smbus_reply block length` → 0; `i2c_smbus_read_i2c_block_data`
shows only the Torokhov BLOCK_DATA hardening (`68f38264`, merged) and
pmbus wrapper commits — no reply-side or I2C-block variant. Lore/
PatchWork/syzbot: UNVERIFIED (unreachable, see gate).

### Proof feasibility

**Blocked by i2c-stub**: the stub only shrinks/validates (write path
rejects `len > I2C_SMBUS_BLOCK_MAX` at `i2c-stub.c:254`, read returns
stored `b->len` ≤ 32). Reproduction needs a deliberately misbehaving test
adapter (out-of-tree module returning oversized `block[0]`) — doable in a
QEMU guest with a ~50-line test `smbus_xfer`, but cannot be done with stock
i2c-stub, hence 1/5. This also caps mergeability confidence: maintainers
may argue the adapter contract already requires the check (several drivers
do it, e.g. piix4 at `i2c-piix4.c:677-678`).

---

## F3. `i2c_handle_smbus_alert()` dereferences NULL clientdata if the ARA client is unbound/deferred

**Score: 2.5/5** (validity 4, mergeability 4, QEMU proof 1) — UNVERIFIED duplicate status.

### Sites

- `drivers/i2c/i2c-smbus.c:248-253`
  `struct i2c_smbus_alert *alert = i2c_get_clientdata(ara);
  return schedule_work(&alert->alert);` — no NULL check.
  `alert` is only set at the very end of probe, `i2c-smbus.c:207`
  (`i2c_set_clientdata(ara, alert)`), after the threaded IRQ request.
- Callers enable the alert interrupt immediately after creating the ARA
  client, without waiting for probe: stm32f7
  (`i2c-stm32f7.c:2103-2110` creates the client then sets `CR1_ALERTEN`;
  IRQ handler calls the API at `:1539`) and i2c-parport
  (`i2c-parport.c:348-352`, then `parport_enable_irq()`; handler at `:258`).

### Bug

`i2c_new_smbus_alert_device()` returns as soon as the client is registered;
binding to the `smbus_alert` driver is a separate step. If i2c-smbus is a
module that is not yet loaded, or probe defers/fails (e.g. GPIO deferral in
the no-setup path at `i2c-smbus.c:185-191`, or threaded-IRQ request failure
at `:201-204`), `i2c_get_clientdata()` returns NULL while the adapter IRQ
is already live. The next alert IRQ calls `schedule_work(NULL)`
(`&alert->alert` is offset 0), a NULL dereference in the IRQ path.
Contrast `i2c-core-smbus.c:830`-style defensive checks elsewhere and the
2022 syzbot fix "Check for parent device before dereference" in the same
area — the NULL check is idiomatic here.

### Trigger

Adapter with SMBus alert enabled whose `smbus_alert` driver is unbound at
IRQ time (module not loaded / probe deferred): alert IRQ → adapter handler
→ `i2c_handle_smbus_alert(ara)` → NULL-deref.

### Fix sketch

`if (!alert) return -ENODEV;` (or 0 = not queued) before `schedule_work()`
in `i2c_handle_smbus_alert()`. Three lines, no ABI change.

### Duplicate record

GitHub search `i2c_handle_smbus_alert NULL` → only the 2017 threaded-IRQ
conversion, no NULL-guard fix. Lore/PatchWork/syzbot: UNVERIFIED.

### Proof feasibility

No stm32f7/parport-alert hardware in QEMU by default; a synthetic test
adapter module that creates an ARA client and calls
`i2c_handle_smbus_alert()` before binding would reproduce the NULL deref
in a guest, but that is test-module work, not stock i2c-stub (stub has no
alert support). 1/5.

---

## F4. `i2c_handle_smbus_host_notify()` misses the NULL-domain guard — falls back to the default IRQ domain

**Score: 2/5** (validity 3, mergeability 4, QEMU proof 1) — UNVERIFIED duplicate status.

### Sites

- `drivers/i2c/i2c-core-base.c:1511`
  `irq = irq_find_mapping(adap->host_notify_domain, addr);` in
  `i2c_handle_smbus_host_notify()` — no domain check.
- Sibling `i2c_smbus_host_notify_to_irq()` at `:482-483` correctly returns
  `-ENXIO` when `!adap->host_notify_domain`; the teardown helper at
  `:1451-1452` likewise returns early. The domain is NULL whenever the
  adapter lacks `I2C_FUNC_SMBUS_HOST_NOTIFY` (`:1478-1479`).
- `irq_find_mapping(NULL, hwirq)` substitutes the **default** IRQ domain
  (`__irq_resolve_mapping`, `kernel/irq/irqdomain.c:1063-1066`).
- Entry point: slave host-notify callback in `i2c-smbus.c:281-284` passes a
  wire-supplied first byte as `addr` without any domain precondition.

### Bug

On an adapter without a host-notify domain, a received host-notify packet
does not fail cleanly with `-ENXIO`; instead the wire byte is looked up in
the machine's default IRQ domain. If that hwirq happens to be mapped, the
core calls `generic_handle_irq_safe()` on an unrelated real IRQ, i.e. a
slave device can inject spurious interrupts by sending host-notify packets
to the SMBus host-notify address (0x08) on a slave-capable adapter whose
driver registered the notify device but which has no host-notify domain.

### Fix sketch

Add `if (!adap->host_notify_domain) return -ENXIO;` at the top of
`i2c_handle_smbus_host_notify()`, mirroring `:482`.

### Duplicate record

GitHub search `i2c host notify domain NULL` → 0 merged results.
Lore/PatchWork/syzbot: UNVERIFIED.

### Proof feasibility

Very low: needs a `reg_slave`-capable adapter with a registered
host-notify device but no `I2C_FUNC_SMBUS_HOST_NOTIFY`, plus a sending
slave; none exists in the stock QEMU i2c-stub setup (stub has no slave
support). 1/5.

---

## F5. `i2c_get_dma_safe_msg_buf()` under-allocates bounce buffers for `I2C_M_RECV_LEN` reads

**Score: 2/5** (validity 3, mergeability 2, QEMU proof 1) — UNVERIFIED duplicate status.

### Sites

- `drivers/i2c/i2c-core-base.c:2739-2742`
  read bounce buffer is `kzalloc(msg->len, GFP_KERNEL)` — exactly the
  *initial* length.
- `drivers/i2c/i2c-core-base.c:2757-2758` (put helper)
  `memcpy(msg->buf, buf, msg->len);` uses the *post-transfer* length.
- Contract: `include/uapi/linux/i2c.h:46-51` — for `I2C_M_RECV_LEN` reads
  `msg->len` "will be incremented by the number of block data bytes
  received" (up to `I2C_SMBUS_BLOCK_MAX` = 32). The SMBus-emulated and
  i2c-dev paths both pre-set `I2C_M_DMA_SAFE` with sufficiently large
  buffers (`i2c-core-smbus.c:316`, `i2c-dev.c:272`), so the helper returns
  `msg->buf` directly there; the exposure is a direct kernel
  `i2c_transfer()` of a non-DMA-safe RECV_LEN message (initial `len` = 1
  or 2) into an adapter that obtains a bounce buffer via this helper
  (e.g. at91-master DMA path, `i2c-at91-master.c:707`, whose functionality
  advertises `I2C_FUNC_SMBUS_READ_BLOCK_DATA`).

### Bug

For such a message the bounce buffer is 1-2 bytes, but the adapter is
contractually allowed to write the length byte plus up to 32 data bytes
(plus PEC) into it, and the put helper then copies the grown `msg->len`
bytes back out of the undersized allocation. Heap write/read overflow in
core helper code, triggered in the adapter's transfer. Honest caveat:
today's in-tree producers of RECV_LEN messages (SMBus emulation, i2c-dev)
both set DMA_SAFE, so a current in-tree trigger needs a direct kernel
caller; this is rated accordingly.

### Fix sketch

Size the read bounce allocation as `msg->len +
((msg->flags & I2C_M_RECV_LEN) ? I2C_SMBUS_BLOCK_MAX : 0)` (PEC already
accounts in the initial len where applicable), and/or return NULL for
RECV_LEN messages so callers fall back to PIO with the caller's
contract-sized buffer.

### Duplicate record

GitHub search `i2c_get_dma_safe_msg_buf` → 10 merged commits, none about
RECV_LEN sizing. Lore/PatchWork/syzbot: UNVERIFIED.

### Proof feasibility

1/5: needs an at91-class DMA adapter (not in QEMU) plus a synthetic kernel
caller; i2c-stub cannot be used (no `master_xfer`/DMA path).

---

## F6. `I2C_RDWR` accepts out-of-range per-message addresses and ungated protocol flags

**Score: 2/5** (validity 2, mergeability 2, QEMU proof 2) — UNVERIFIED duplicate status.

### Sites

- `drivers/i2c/i2c-dev.c:258-272` — the only per-message validations are
  `len > 8192` (260) and the RECV_LEN pre-checks (285-296, audited correct,
  incl. the 2018 ZERO_SIZE_PTR guard). `msgs[i].addr` and `msgs[i].flags`
  pass through unvalidated (flags only gain `I2C_M_DMA_SAFE` at :272).
- Contrast the same file's `I2C_SLAVE` ioctl at `:411-413`, which rejects
  `arg > 0x3ff`, and `arg > 0x7f` without `I2C_M_TEN` — the RDWR path has
  no equivalent, and does not gate `I2C_M_TEN` / `I2C_M_NOSTART` /
  protocol-mangling bits / `I2C_M_RECV_LEN` on the adapter's
  `I2C_FUNC_*` bits (only `I2C_FUNC_I2C` is checked, :250).

### Bug / gap

A userspace `I2C_RDWR` transfer (needs only access to `/dev/i2c-N`, the
normal syzbot threat model for this driver) can present e.g. `addr=0x1ff`
without `I2C_M_TEN`, or set `I2C_M_REV_DIR_ADDR`/`I2C_M_STOP`/`I2C_M_NOSTART`
on adapters that do not advertise the corresponding functionality.
Behaviour then depends on each adapter's private truncation/checking;
several adapters mask to 8 bits (`i2c_8bit_addr_from_msg`) silently
addressing a different slave than requested, and mangling flags can alter
bus behaviour the adapter never claimed to support. This is a
validation-consistency gap in core rather than a single demonstrated
memory error — hence the low score — but the fix is the obvious one and
the `I2C_SLAVE` precedent is in the same file.

### Trigger

```c
struct i2c_msg msgs[1] = {{ .addr = 0x1ff, .flags = I2C_M_RD,   /* no TEN */
                            .len = 4, .buf = buf }};
struct i2c_rdwr_ioctl_data d = { .msgs = msgs, .nmsgs = 1 };
ioctl(fd, I2C_RDWR, &d);   /* reaches adapter master_xfer unchecked */
```

### Fix sketch

In `i2cdev_ioctl_rdwr()`, reject `addr > 0x3ff` with `I2C_M_TEN` or
`addr > 0x7f` without it, mirroring `:411-413`; optionally mask flags to
the adapter's advertised functionality. Keep the existing RECV_LEN
handling unchanged.

### Duplicate record

GitHub searches `i2c RDWR validate address`, `i2cdev validate msgs flags`,
`i2c core validate i2c_msg address` → 0 merged results each; RDWR search
overall (21 hits) shows no validation fix (leak fix `48730a9d` and the
2023 `memdup_array_user` conversion are already in tree). Lore/
PatchWork/syzbot: UNVERIFIED.

### Proof feasibility

2/5: i2c-stub cannot demonstrate it (no `I2C_FUNC_I2C`, RDWR returns
`-EOPNOTSUPP` at `i2c-dev.c:250` before validation). A QEMU guest with a
bit-banged/gpio adapter would show the transfer reaching the wire with a
truncated address — observable with a logic-analyser-style trace but no
crash expected; hence no better than 2.

---

## Rejected hypotheses (audited, no bug — recorded to prevent re-triage)

1. **RDWR RECV_LEN validation arithmetic** (`i2c-dev.c:285-296`): correct.
   `buf[0]` is `u8`, `buf[0] + 32` cannot overflow; `len < 1` short-circuits
   before the `buf[0]` deref (the 2018 ZERO_SIZE_PTR fix); the `i++` before
   `break` makes the error-path `kfree` loop include the current message.
   Error paths for `len > 8192` and `memdup_user` failure correctly exclude
   the non-allocated slot. No leak (cf. merged `48730a9d`).
2. **RDWR partial-transfer `copy_to_user`** (`i2c-dev.c:307-314`): copying
   read buffers for messages the adapter did not execute (`0 <= res <
   nmsgs`) copies back the `memdup_user`'d user bytes into the same user's
   buffer — no information leak, lengths bounded by allocation. Cosmetic
   at most.
3. **SMBus-emulated early returns leak DMA buffers**
   (`i2c-core-smbus.c:413-417, 427-431, 444-448`): all three return before
   any `i2c_smbus_try_get_dmabuf()` allocation in their branch; the
   `cleanup:` path correctly frees only `I2C_M_DMA_SAFE` buffers (stack
   `msgbuf0/1` otherwise). PEC accounting (`add_pec` at `:72-76`) stays
   within the 35-byte write / 34-byte read buffers for all lengths ≤ 32,
   including the exact-fit BLOCK_PROC_CALL+PEC case.
4. **`i2cdev_ioctl_smbus` temp leakage** (`i2c-dev.c:323`): `temp = {}`
   zero-initialisation plus fixed-size `datasize` copies mean block reads
   copy zeroes, never stack residue, to userspace. Oversized
   caller-supplied block lengths are rejected centrally at
   `i2c-core-smbus.c:581-588` before tracepoints/native drivers (merged
   `3051cd06`).
5. **`i2c_dev_get_by_minor()` without a device reference**
   (`i2c-dev.c:53-66, 98-106`): racy-looking but safe — the only deref
   caller is the sysfs `name` show, and kernfs `__kernfs_remove()` drains
   active show callbacks (`kernfs_drain`) before `put_i2c_dev()` drops the
   final device reference and frees the struct.
6. **sysfs `new_device` vs `i2c_del_adapter` race**: closed in-tree —
   `device_remove_file()` at `i2c-core-base.c:1824` drains in-flight
   writers via kernfs; `delete_device_store()` is serialised by
   `userspace_clients_lock` against the deregistration loop. (F1 is the
   remaining non-sysfs creator paths.)
7. **`i2c_transfer_buffer_flags()` count truncation**
   (`i2c-core-base.c:2413-2431`): `msg.len = count` (u16) would truncate
   counts > 65535, but the API documents the <64k precondition and the
   sole in-tree caller passes a fixed token size. Not a demonstrable bug.
8. **SPD instantiation cap** (`i2c-smbus.c:418,455`): `slot_count` clamping
   to 8 can skip populated slots beyond the first 8 addresses; this is
   the documented per-bus maximum (comment `:413-416`), not a safety bug.
9. **`i2c_of_probe_simple_*` NULL supply/gpio cleanup**
   (`i2c-core-of-prober.c:214-246, 300-407`): `gpiod_put(NULL)` and
   `regulator_put(NULL)`-style helpers are NULL-tolerant and the ctx
   fields are nulled after each put; error ladders at `:359-367` are
   balanced. No double-put found.
10. **Host-notify teardown with NULL domain** (`i2c-core-base.c:1446-1459`):
    correctly early-returns on `!domain` — which is precisely the guard
    missing at `:1511` (F4).

## Bottom line

All six finalists are code-proven by re-read but **none is runtime-reproduced
and none is duplicate-cleared for unmerged patches (lore/PatchWork
unreachable from this environment)**. Ranked: F1 (adapter-deletion client
creation race, residual of a just-fixed syzbot bug) is the strongest
submission candidate; F3 is the smallest, safest fix; F2/F4/F5 are
defense-in-depth core hardening in the exact direction the last two merge
windows took; F6 should only be submitted with a concrete adapter
consequence attached. Per assignment constraints this hunt made no patch,
no commit, and no build/run; the only file written is this report.
