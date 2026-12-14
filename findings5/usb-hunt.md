# USB core/host hunt — 2026-12-14

- Scope (exclusive): `drivers/usb/core/`, `drivers/usb/host/` in the
  read-only tree at `D:\bugs-in-linux\linux` (shallow HEAD
  `36727e33d`). No kernel files were modified.
- Excluded per instructions: PCI BAR-type `iomap` class.
- Method: manual audit of sysfs/store handlers, descriptor parsing,
  URB/devio paths, hub lifetime, HCD/DbC teardown; every candidate
  below was re-read in-tree to confirm the exact call path. Several
  initially-suspicious spots were investigated and **dropped as
  invalid** (see "Investigated and dropped").

## Finalists

| # | Bug | Score /5 | Proof feasibility |
|---|-----|----------|-------------------|
| 1 | xHCI DbC: `event_work` can run/fire after `struct xhci_dbc` is freed (DS_DISABLED stop path never cancels it; `dbc_poll_interval_ms_store` schedules it while disabled) | **3/5** | Needs DbC-capable xHCI (rare/absent in QEMU); code-trace is conclusive, runtime proof is hardware-bound |
| 2 | EHCI `companion_store`: signed negation of user input (`-INT_MIN`) is UB | **3/5** | 5/5 deterministic: QEMU EHCI + UBSAN, one sysfs write. Impact low (wraps and is then rejected) |
| 3 | `ledtrig-usbport`: `ports` list is accessed with no lock from sysfs store/show vs USB notifier add/remove (list_del + kfree) | **2/5** | Needs a real LED with the usbport trigger + hotplug churn concurrent with sysfs writes; elaborate QEMU setup |

---

## 1. xHCI DbC — delayed work survives `xhci_dbc_remove()` (UAF)

**Files:** `drivers/usb/host/xhci-dbgcap.c`

### Mechanism (confirmed in-tree)

1. `dbc_poll_interval_ms_store()` (`xhci-dbgcap.c:1470-1491`) has
   **no state check and no `enable_mutex`** (unlike the other stores,
   which at least check `dbc->state != DS_DISABLED`). It unconditionally
   does:
   ```c
   dbc->poll_interval = value;
   mod_delayed_work(system_percpu_wq, &dbc->event_work, 0);
   ```
   So the work can be queued while the DbC is `DS_DISABLED`.
2. `xhci_dbc_stop()` (`xhci-dbgcap.c:731-756`) early-returns for
   `DS_DISABLED` (lines 740-743) **without** reaching
   `cancel_delayed_work_sync(&dbc->event_work)` at line 756.
3. `xhci_dbc_remove()` (`xhci-dbgcap.c:1556-1569`, called via
   `xhci_dbc_tty_remove()` from `xhci_remove_dbc_dev()` in
   `xhci.c:704` on xHCI removal) takes `enable_mutex`, calls
   `xhci_dbc_stop()`, removes the sysfs groups, then `kfree(dbc)` —
   with **no unconditional `cancel_delayed_work_sync()` of its own**.
   The comment at line 1561 even claims "stop hw, stop wq", but the
   stop path skips the wq cancel exactly in the disabled case where
   step 1 can have queued the work.
4. `xhci_dbc_handle_events()` (`xhci-dbgcap.c:1069-1116`) dereferences
   the (possibly freed) DbC immediately:
   `dbc = container_of(to_delayed_work(work), struct xhci_dbc, event_work);`
   (line 1077) then `poll_interval = dbc->poll_interval;` (line 1078),
   before `xhci_dbc_do_handle_events()` would return `EVT_ERR` for
   `DS_DISABLED` (lines 932-935).

Result: write `dbc_poll_interval_ms` (sysfs, root) while DbC is
disabled → work queued → unbind/remove the xHCI device before the
work runs → `kfree(dbc)` → worker fires → slab-use-after-free read
in `xhci_dbc_handle_events`. A second, related race in the same
lifecycle: a handler that was running during `xhci_dbc_stop()`'s
`cancel_delayed_work_sync()` may re-queue itself at line 1114 after
the cancel has returned, because the stop path cancels *before*
setting `DS_DISABLED` (line 767) and the handler never re-checks
state before rescheduling.

Secondary observation (same fix): the newer stores
(`dbc_idVendor_store` :1196, `dbc_idProduct_store` :1238,
`dbc_bcdDevice_store` :1279, string stores :1318/:1352/:1386,
`dbc_bInterfaceProtocol_store` :1423,
`dbc_poll_interval_ms_store` :1470) check/use `dbc->state` and MMIO
without `enable_mutex`, racing `dbc_store`
enable/disable/suspend/resume/remove (`xhci-dbgcap.c:1559-1564`,
1617-1630). The June-2026 "serialize enabling and disabling" series
(see dup check) added the mutex to those paths but missed the
attribute stores and the remove-time cancel.

### Proposed fix direction (not applied — read-only hunt)

- In `xhci_dbc_remove()`: `cancel_delayed_work_sync(&dbc->event_work)`
  unconditionally before `kfree(dbc)` (sysfs removal already waits
  for active callbacks, so this closes the queued-work hole).
- In `xhci_dbc_stop()` `DS_DISABLED` case: cancel instead of bare
  return, or rely on the remove-time cancel.
- In `xhci_dbc_handle_events()`: only re-schedule when
  `dbc->state != DS_DISABLED` (re-checked under `dbc->lock`), so a
  handler racing stop cannot re-queue after the cancel.
- Optionally take `enable_mutex` in the attribute stores for a
  coherent "DbC lifecycle is serialized" patch.

### Duplicate check (hard gate)

- MARC bodies search
  `https://marc.info/?l=linux-usb&w=2&r=1&s=xhci_dbc_remove&q=b`
  and `s=dbc_poll_interval&q=b`, `s=xhci_dbc+event_work&q=b`:
  hits are the June-2026 serialize series
  (`[PATCH 08/15] xhci: dbc: serialize enabling and disabling dbc`,
  Mathias Nyman, 2026-06-03,
  `https://marc.info/?l=linux-usb&m=178047835062200&w=2` — fetched
  and read: it adds `enable_mutex` to start/stop/suspend/resume and
  preserves the `DS_DISABLED` early return **without** cancelling;
  it does not touch `dbc_poll_interval_ms_store` or add a
  remove-time cancel — pre-existing in this tree, **not a dup**),
  the Dec-2026 xHCI series cover
  `[PATCH 00/12] xhci features and fixes for v7.5-rc1`
  (`m=179700558577764`, fetched: `xhci-dbgcap.c | 1 +` only, a
  dequeue-pointer patch — **not a dup**), and unrelated DbC
  ring/string patches.
  **Verdict on MARC: no submitted/pending fix for this mechanism found.**
- lore direct (`https://lore.kernel.org/all/?q=...`): Anubis bot wall.
  Patchwork (`https://patchwork.kernel.org/project/linux-usb/list/?q=...`
  and `/api/projects/`): Anubis bot wall. Websearch tool: HTTP 402.
  DuckDuckGo html: bot challenge. Bing exact-symbol query: generic
  unrelated results. **Patchwork/lore-direct: UNVERIFIED**
  (MARC, the alternate linux-usb mirror, was searched as above).
- syzbot: `https://syzkaller.appspot.com/upstream/s/usb` open-bug
  list inspected — no title mentioning DbC/`xhci_dbc`/`event_work`
  among the listed USB bugs (partial/first-page evidence only).
  **syzbot: UNVERIFIED by exact-title search, no matching open title seen.**

---

## 2. EHCI `companion_store` — `-INT_MIN` signed overflow (UB)

**File:** `drivers/usb/host/ehci-sysfs.c:33-57`

```c
if (sscanf(buf, "%d", &portnum) != 1)
    return -EINVAL;
if (portnum < 0) {
    portnum = -portnum;          /* line 45 */
    new_owner = 0;
}
if (portnum <= 0 || portnum > HCS_N_PORTS(...))
    return -ENOENT;
```

Writing `-2147483648` yields `portnum == INT_MIN`; negating it is
signed-integer-overflow UB (caught deterministically by
`CONFIG_UBSAN_SIGNED_OVERFLOW`). In a non-UBSAN build it wraps back
to `INT_MIN` and is rejected by the `<= 0` check, so there is no
OOB — which is why this scores only 3/5 despite trivial proof.
The neighbouring `autosuspend_store` in `sysfs.c:413-414` already
guards the analogous `value * 1000` overflow, showing the pattern
maintainers expect for sysfs `%d` input.

Trigger: on any EHCI controller without integrated TT
(`ehci_is_TDI()` false, `ehci-sysfs.c:149` — the common PCI case,
including QEMU's piix3/ich9 EHCI):
`echo -2147483648 > /sys/bus/pci/devices/<ehci>/companion`
(root-owned sysfs attribute).

Fix direction: parse as unsigned / reject `INT_MIN` before
negating, e.g. handle the sign via `strtol` range check or
`if (portnum < 0) { if (portnum == INT_MIN) return -EINVAL; ... }`
— or switch to `kstrtoint` with an explicit
`portnum == INT_MIN` guard.

### Duplicate check

- MARC: `s=companion_store&q=t` (subjects): **no hits**.
  `s=companion_store+INT_MIN&q=b` and `s=ehci+companion+portnum&q=b`:
  only unrelated EHCI companion-handoff/fotg210 patches
  (e.g. `[PATCH] usb: ehci: skip companion handoff...`, 2026) —
  none touch the sysfs negation. `s=ehci-sysfs+companion&q=b`: no hits.
  **Verdict on MARC: no dup found.**
- lore/Patchwork direct: Anubis-walled (see above) — **UNVERIFIED**.
- syzbot USB open list: no `companion_store`/`ehci-sysfs` title seen
  — **UNVERIFIED by exact search, none seen**.

---

## 3. `ledtrig-usbport` — `ports` list walked unlocked vs freed entries

**File:** `drivers/usb/core/ledtrig-usbport.c`

- No lock exists anywhere in the file. The list is walked from
  sysfs context in `usbport_trig_port_store()` (:94-112, via
  `usbport_trig_update_count()` :71-78 →
  `usbport_trig_usb_dev_check()` :58-66 →
  `usbport_trig_usb_dev_observed()` :41-56, `list_for_each_entry`)
  and in `usbport_trig_port_show()` (:84-92).
- `usbport_trig_remove_port()` (:249-259) does `list_del()` +
  `kfree(port->port_name)` + `kfree(port)` from USB notifier context
  (`usbport_trig_notify()` USB_DEVICE_REMOVE, :293-297), and
  `usbport_trig_add_usb_dev_ports()` (:236-247) inserts new entries
  from USB_DEVICE_ADD.
- A sysfs write to `ports/<hub>-port<N>` concurrent with USB
  hotplug/unplug therefore iterates a list whose entries are being
  removed and freed underneath it (UAF / list corruption in KASAN
  terms). `sysfs_remove_group()` in deactivate does not help: the
  racing notifier is not a sysfs callback.

Fix direction: add a mutex (or lockless-safe snapshot) around all
`usbport_data->ports` accesses — store, show, update_count, notify
add/remove, deactivate — i.e. a small `usbport_trig_data.lock`.

Overlap warning: a submitted omnibus patch (see dropped item D2)
already touches this file for two *different* things
(`show` returning `sysfs_emit(...)+1`, and unregister-before-free
ordering in deactivate). This candidate is the remaining
unlocked-list race in store/show vs notify, which that patch does
not address; check that thread's fate before submitting to avoid
collision.

### Duplicate check

- MARC: `s=usbport_trig&q=t`: no hits. `s=ledtrig+usbport&q=b`:
  the 2026-09-19 Hui Peng omnibus patch (`m=178985755833285`,
  fetched — its ledtrig hunks are only the `+1` removal and the
  deactivate unregister reorder; **no list locking**) and old
  (2016-2023) ledtrig API patches. **Verdict: partial overlap
  submitted (different hunks), this mechanism not submitted.**
- lore/Patchwork direct: Anubis-walled — **UNVERIFIED**.
- syzbot USB open list: no `usbport_trig`/`ledtrig` title seen —
  **UNVERIFIED by exact search, none seen**.

---

## Investigated and dropped

### D1. `usb3_lpm_permit_store` unlocked `port_dev->child` — SUBMITTED, dropped by hard gate

`drivers/usb/core/port.c:277-320` snapshots `port_dev->child`
without a refcount or the hub lock and then `usb_lock_device(udev)`
+ `usb_disable_lpm/enable_lpm` — unlike `disable_store` (:116-178)
in the same file, which takes `hub_get`, autopm, break-active
protection and `usb_lock_device(hdev)`. The race vs
`usb_disconnect()` (`hub.c:2325-2404`, sets `*pdev = NULL` at
2395 and `put_device` at 2403) is real. **However** it was already
submitted: Hui Peng, `[PATCH] usb: core: fix descriptor parsing
OOB, port/bos locking, and devio/ledtrig races`, 2026-09-19,
`https://marc.info/?l=linux-usb&m=178985755833285&w=2` (item 2
covers exactly this function, albeit with a weaker fix —
`device_lock(dev)` + `usb_get_dev()` rather than the hdev lock).
Alan Stern's reply (`m=178987075238802`, 2026-09-20) rejected the
omnibus patch's style/most hunks; no v2 was found in MARC searches
above. Per the hard gate this is **dropped as a finalist**;
recorded here so nobody re-submits it blindly. (If resubmitted
someday, the correct serialization is the `disable_store` pattern
in the same file, not the submitted `device_lock()` variant.)

### D2. Other hunks of the same submitted omnibus patch — dropped

SS-companion `bLength` checks (`config.c`), `bos->desc` NULL check
(`sysfs.c`), devio `1U << bulk_addr` / `find_memory_area`
`vma_use_count` skip / `async_newpending` ordering, message.c
control-endpoint clearing (already present in this tree), devices.c
`ret < 0`, ledtrig `show` `+1` and deactivate ordering — all
submitted 2026-09-19 (above), reviewed skeptically by Alan Stern.
Not pursued.

### D3. `descriptors_read` (sysfs.c:855-892) without device lock — INVALID

Initially looked like a race with `usb_destroy_configuration()`.
Re-reading `usb_get_configuration()` (`config.c:907`) shows
`dev->config`/`rawdescriptors` are populated once during
enumeration (`hub.c:2541-2548`, only when `config == NULL`) and
only freed in `usb_release_dev()` (`usb.c:486-502`); they are
immutable for the device lifetime while sysfs is visible, and the
open sysfs file holds the device. No UAF. (BOS read at
`sysfs.c:895-922` locks, but that is belt-and-braces, not a bug.)

### D4. `usb_alloc_dev` devpath-truncation double-`usb_put_hcd` — INVALID

`usb.c:719-722` calls `usb_put_hcd()` then `usb_put_dev(())`.
`usb_release_dev()` also puts the HCD (`usb.c:497`), but at that
point `dev->bus` is still NULL (assigned at `usb.c:739`), and
`bus_to_hcd(NULL) == NULL` because `struct usb_bus self` is at
offset 0 in `struct usb_hcd` (`hcd.h:68-74`), so the release-path
put is a no-op and the explicit put correctly balances the
`usb_get_hcd` at `usb.c:655`. Fragile, but correct. (Trigger would
also need a 6-tier topology with two-digit ports: `devpath[16]`,
`usb.h:663`.)

### D5. Descriptor `bLength == 0` infinite loops in config parsing — INVALID

`find_next_descriptor()` (`config.c:22-44`) and
`usb_parse_eusb2_isoc_endpoint_companion()` (`config.c:66-95`)
would not advance on `bLength == 0`, but the first pass in
`usb_parse_configuration()` (`config.c:698-711`) rejects
`bLength < 2` and truncates `size` at the offending descriptor
(line 785) before any second-pass parsing within that size.
BOS parsing (`config.c:1105-1155`) is bounded by `bNumDeviceCaps`.
No reachable hang/OOB found.

### D6. `devices.c` sprintf-into-8K-buffer — not proven, dropped

`usb_device_dump()` (`devices.c:391-508`) checks `start > end`
only at function entry, but reserves 256 bytes of slack
(end = buffer+8192-256, line 470) while every individual
`sprintf` line is well under that (string fields are `%.100s`).
No line-length driver-controlled value was found that exceeds
the slack. Not a demonstrable overflow.

### D7. DbC June-2026 serialize series overlap — checked, not a dup

`[PATCH 08/15] xhci: dbc: serialize enabling and disabling dbc`
(MARC `m=178047835062200`, fetched and read) is already in this
tree and is the reason `enable_mutex` exists; it does not fix
F1. Recorded to prevent a false "already fixed" dismissal.

## Duplicate-check log (exact queries / verdicts)

Global channel status on 2026-12-14:
- `websearch` tool: HTTP 402 (failed) for all queries.
- lore direct `https://lore.kernel.org/all/?q=...`: Anubis bot wall.
- Patchwork `https://patchwork.kernel.org/project/linux-usb/list/?q=...`
  and `https://patchwork.kernel.org/api/projects/`: Anubis bot wall
  → **Patchwork UNVERIFIED for every finalist** (never claimed clean).
- DuckDuckGo html exact-symbol query: bot challenge. Bing
  `site:patchwork.kernel.org usb3_lpm_permit`: generic noise.
- MARC (alternate linux-usb mirror, `s=` search text, `q=b` bodies /
  `q=t` subjects, `https://marc.info/?l=linux-usb&w=2&r=1&s=<q>&q=<mode>`):
  working — results above per finalist.
- syzbot `https://syzkaller.appspot.com/upstream/s/usb`: open USB
  bug list inspected; no matching titles for F1/F2/F3 (partial-list
  evidence; exact title search unavailable) → **UNVERIFIED**.

Per-finalist MARC queries:
- F1 DbC: `xhci_dbc_remove`(b), `dbc_poll_interval`(b),
  `xhci_dbc+event_work`(b), `xhci+dbc+serialize+enabling`(t).
  Verdict: **no dup found on MARC**; Patchwork/syzbot UNVERIFIED.
- F2 EHCI companion: `companion_store`(t: none), `companion_store`(b),
  `companion_store+INT_MIN`(b), `ehci+companion+portnum`(b),
  `ehci-sysfs+companion`(b: none).
  Verdict: **no dup found on MARC**; Patchwork/syzbot UNVERIFIED.
- F3 ledtrig: `usbport_trig`(t: none), `ledtrig+usbport`(b),
  `usbport_trig`(b). Verdict: **partial-overlap submitted patch
  found** (different hunks, Hui Peng 2026-09-19); Patchwork/syzbot
  UNVERIFIED.
- D1 (dropped): `usb3_lpm_permit`(b) surfaced the 2026-09-19 Hui
  Peng patch + Alan Stern reply (both fetched and read).
  Verdict: **SUBMITTED — dropped by hard gate.**
