# Bluetooth core hunt — findings6/bluetooth-hunt.md

- Date: 2026-12-14
- Kernel (read-only): `D:\bugs-in-linux\linux`, HEAD `36727e33dc6a7655d52370afb22696a0b418d70c` (2026-12-07, shallow tree — no local blame history)
- Scope audited (exclusive): `net/bluetooth/hci_core.c`, `hci_conn.c`, `l2cap_core.c`, `sco.c`, `mgmt.c`
  (read-only cross-references to `mgmt_util.c`/`hci_sync.c`/`hci_sock.c` only where needed to prove a path)
- Method: static audit of parsing, socket/conn lifecycle and mgmt error paths; every finalist re-read at the cited lines before writing. No kernel modified, built or run (per task rules) — proof feasibility is assessed from the code paths and stated honestly per finding.
- Duplicate gate: see "Duplicate-search log" at the end. No merged duplicate was found for any finalist; unmerged lore/PatchWork posting status is **UNVERIFIED** (Anubis bot wall, see log).

## Summary

| # | Finding | Site(s) | Score /5 | Trigger needs |
|---|---------|---------|----------|---------------|
| 1 | `mgmt_pending_remove()` called on a `mgmt_pending_new()` command → `list_del()` on a zeroed list (NULL-deref/list corruption) on the `hci_cmd_sync_queue()` failure path | `mgmt.c:4619` (Set PHY Configuration), `mgmt.c:8830` (Read Local OOB Ext Data) | **3** | Trusted mgmt socket (CAP_NET_ADMIN); queue failure (ENOMEM / !RUNNING / unregister race) |
| 2 | `__add_adv_patterns_monitor()`: on queue failure the listed pending cmd is leaked (cmd + param + socket ref), `user_data` is left dangling to the freed monitor, and the leaked cmd wedges all later adv-monitor adds with `MGMT_STATUS_BUSY` | `mgmt.c:5714-5739` | **3** | Trusted mgmt socket; valid patterns-monitor request; queue failure as above |
| 3 | LE conn `le_rx_def_phys` initialised from `hdev->le_tx_def_phys` (copy typo) → asymmetric default PHYs are not honoured for new LE conns | `hci_conn.c:1152` | **2** | vhci LE controller; asymmetric default PHY set via mgmt; then an outgoing LE connection |
| 4 | (minor) `add_uuid()` leaks the new UUID into `hdev->uuids` if cmd allocation / sync submit then fails | `mgmt.c:2996-3011` | **2** | ENOMEM only (fault injection) |

Score = mergeability × impact × proof feasibility, /5. All four are small, obvious-fix error-path/typo bugs of the kind this subsystem has been merging steadily through 2026 (see duplicate log) — none is a remote/unprivileged exploit, and the report does not claim otherwise.

---

## Finding 1 — `mgmt_pending_remove()` on an unlisted (`mgmt_pending_new`) cmd: `list_del()` on a zeroed list node

**Score 3/5**

### Evidence (re-read confirmed)

The two pending-cmd constructors differ in exactly one respect (`mgmt_util.c`, read-only reference):

- `mgmt_pending_new()` (`mgmt_util.c:260-285`): `kzalloc_obj(*cmd)` (list node zeroed, never linked), `sock_hold(sk)`, returns cmd **not** on any list.
- `mgmt_pending_add()` (`mgmt_util.c:287-302`): calls `_new()` then `list_add_tail(&cmd->list, &hdev->mgmt_pending)`.
- `mgmt_pending_free()` (`mgmt_util.c:304-309`): `sock_put`, `kfree(param)`, `kfree(cmd)` — correct for `_new` cmds (and for `_add` cmds already unlinked by `mgmt_pending_valid()`).
- `mgmt_pending_remove()` (`mgmt_util.c:311-318`): `list_del(&cmd->list)` then `_free()` — correct only for `_add` cmds still on the list.

Both bug sites allocate with `_new`, queue with `hci_cmd_sync_queue()`, and on queue failure call `_remove`:

Site A — `set_phy_configuration()`:

```c
4605:	cmd = mgmt_pending_new(sk, MGMT_OP_SET_PHY_CONFIGURATION, hdev, data, len);
4607:	if (!cmd) err = -ENOMEM;
4610:	else err = hci_cmd_sync_queue(hdev, set_default_phy_sync, cmd, set_default_phy_complete);
4613:	if (err < 0) {
4614:		err = mgmt_cmd_status(... MGMT_STATUS_FAILED);
4618:		if (cmd) mgmt_pending_remove(cmd);	/* BUG: cmd was never listed */
```

Its completion callback correctly uses the `_free` semantics: `set_default_phy_complete()` ends with `mgmt_pending_free(cmd)` (`mgmt.c:4455`).

Site B — `read_local_ssp_oob_req()`:

```c
8821:	cmd = mgmt_pending_new(sk, MGMT_OP_READ_LOCAL_OOB_EXT_DATA, hdev, cp, sizeof(*cp));
8826:	err = hci_cmd_sync_queue(hdev, read_local_oob_data_sync, cmd, read_local_oob_ext_data_complete);
8829:	if (err < 0) {
8830:		mgmt_pending_remove(cmd);		/* BUG: same as above */
8831:		return err;
```

Its completion callback `read_local_oob_ext_data_complete()` likewise ends with `mgmt_pending_free(cmd)` (`mgmt.c:8812`).

Contrast with the neighbouring correct sites, which show this is a copy-paste slip from the `_add` handlers:

- `_add` + `_remove` (correct): `set_ssp()` `mgmt.c:2163` → `2175`; `set_le()` `2804` → `2816`; `set_powered()` `1518` → `1536`; `start_discovery_internal()` `6343` → `6352`.
- `_new` + `_free` (correct): `disconnect()` `3531` → `3542`; `remove_adv_monitor()` `5939` → `5949`; `mgmt_hci_cmd_sync()` `2875` → `2887`.

An audit of all 38 `mgmt_pending_new/add` sites in `mgmt.c` found exactly these two mismatches (plus Finding 2's missing cleanup).

### Impact

`list_del()` on a zeroed `list_head` (`next == prev == NULL`): `__list_del()` writes through the NULL `next` pointer → kernel NULL-deref oops (with `CONFIG_DEBUG_LIST` it BUGs/warns first). Either way a crash in mgmt handling, reached from a normal bluetoothd-style mgmt socket whenever the sync queue fails (below). Also note `set_phy_configuration()`'s own duplicate guard `pending_find(MGMT_OP_SET_PHY_CONFIGURATION)` at `mgmt.c:4541` can never fire for `_new` cmds (they are not listed) — a secondary symptom of the same mismatch; the minimal correct fix does not need to change that (concurrent phy commands still serialise on the cmd_sync workqueue), but the author may want to note it.

### Trigger (honest feasibility)

- Caller: mgmt socket. In the handler table (`mgmt.c:9920+`) these opcodes are *not* flagged `HCI_MGMT_UNTRUSTED`, i.e. they require a trusted socket (CAP_NET_ADMIN, as bluetoothd runs). **Not** unprivileged, **not** remote.
- Prerequisites, Set PHY (site A): hdev powered (`mgmt.c:4534`), `selected_phys` a valid subset of supported (`4515-4525`), and LE-mask differing from current (`4593-4602` early-complete avoided) so execution reaches line 4605. With vhci: advertise LE 1M/2M in the fake controller's LE features, power on, `MGMT_OP_SET_PHY_CONFIGURATION` with e.g. LE 1M TX|RX deselected.
- Prerequisites, OOB (site B): powered, type `BIT(BDADDR_BREDR)`, `lmp_ssp_capable`, `HCI_SSP_ENABLED` (`mgmt.c:8880-8894` call path into `read_local_ssp_oob_req` at `8894`).
- Queue failure (`hci_cmd_sync_queue`, `hci_sync.c:778-788` read-only ref): returns `-ENETDOWN` if `!HCI_RUNNING`, else `hci_cmd_sync_submit()` returns `-ENODEV` if `HCI_UNREGISTER` (`hci_sync.c:748-750`) or `-ENOMEM` on the entry allocation (`753-756`).
  - Deterministic proof in a test kernel: failslab/`FAILSLAB` injection on that small allocation while sending the mgmt command — a standard syzbot-style repro.
  - Without fault injection: race loop — thread 1 spams the mgmt opcode, thread 2 repeatedly removes/recreates the vhci device (or powers off) so `HCI_UNREGISTER`/`!HCI_RUNNING` lands between the handler's powered check and the queue call. Flaky but plausible; the fault-injection route is the honest primary proof.
- vhci/HCI-ioctl feasibility: **feasible with root vhci + a trusted mgmt socket**; no peer device needed (the failure is before any HCI traffic for this command).

### Fix (one line each, suggested)

```c
-			mgmt_pending_remove(cmd);
+			mgmt_pending_free(cmd);
```

at `mgmt.c:4619` and `mgmt.c:8830`. Both completion callbacks already use `_free`, confirming `_free` is the intended semantics for these `_new` cmds. Submit as one patch (same bug, two sites).

---

## Finding 2 — `__add_adv_patterns_monitor()`: queue failure leaks the pending cmd, leaves dangling `user_data`, and permanently wedges adv-monitor adds

**Score 3/5**

### Evidence (re-read confirmed)

```c
5714:	cmd = mgmt_pending_add(sk, op, hdev, data, len);   /* listed on hdev->mgmt_pending */
5715:	if (!cmd) { status = MGMT_STATUS_NO_RESOURCES; goto unlock; }
5720:	cmd->user_data = m;	/* m = adv_monitor allocated by caller */
5721:	err = hci_cmd_sync_queue(hdev, mgmt_add_adv_patterns_monitor_sync, cmd,
5722:				 mgmt_add_adv_patterns_monitor_complete);
5723:	if (err) {
5724:		if (err == -ENOMEM) status = MGMT_STATUS_NO_RESOURCES;
5726:		else status = MGMT_STATUS_FAILED;
5729:		goto unlock;	/* <-- cmd never removed/freed here */
5730:	}
...
5736:unlock:
5737:	hci_free_adv_monitor(hdev, m);	/* monitor + patterns freed */
5738:	hci_dev_unlock(hdev);
5739:	return mgmt_cmd_status(sk, hdev->id, op, status);
```

Every other `_add` handler in the file removes the cmd on this path (see Finding 1 contrasts). The sibling `remove_adv_monitor()` (`mgmt.c:5939-5957`, `_new` based) correctly calls `mgmt_pending_free(cmd)` on submit failure.

### Consequences

1. **Leak**: `cmd`, `cmd->param` (`kmemdup` in `_new`) and the `sock_hold()` from `mgmt_pending_new` are never released by this path. The cmd stays on `hdev->mgmt_pending` until the wholesale cleanups (`__mgmt_power_off`/`mgmt_index_removed` → `mgmt_pending_foreach(0, ..., true, cmd_complete_rsp, ...)` at `mgmt.c:10088/10169`), so the leaked socket ref keeps the mgmt socket alive meanwhile.
2. **Dangling pointer**: the leaked, still-listed cmd's `user_data` points at `m`, freed at `5737` (monitor and all its `adv_pattern`s, `hci_core.c:1935-1955`). Latent UAF: today the wholesale cleanup (`cmd_complete_rsp`, `mgmt.c:1573-1588`) does not dereference `user_data` for this cmd (`cmd_complete` is NULL here), and the sync completion callback is never invoked because the entry was never queued — but a listed cmd with a freed `user_data` is one future/other-path change away from a UAF, and is wrong on its face.
3. **Sticky BUSY wedge** (deterministically observable): the leaked cmd matches `pending_find(MGMT_OP_ADD_ADV_PATTERNS_MONITOR[_RSSI])` in `__add_adv_patterns_monitor()` itself (`mgmt.c:5707-5709`) and in `remove_adv_monitor()` (`5932-5934`). Every subsequent add/remove-adv-monitor request therefore fails with `MGMT_STATUS_BUSY` until a power-off/index-removed cleanup — long after the failed request already returned `MGMT_STATUS_FAILED`/`NO_RESOURCES` to userspace.

### Trigger (honest feasibility)

Same caller/failure conditions as Finding 1 (trusted mgmt socket; `hci_cmd_sync_queue` failure via ENOMEM injection or unregister/!RUNNING race). Request prerequisites: `MGMT_OP_ADD_ADV_PATTERNS_MONITOR[_RSSI]` with `len == sizeof(*cp) + pattern_count * sizeof(mgmt_adv_pattern)` (checked at `mgmt.c:5808-5817` / `5845-5854`), patterns passing `parse_adv_monitor_pattern()` (`5777-5789`), no pending `SET_LE`/adv-monitor-add. vhci suffices (no controller traffic is reached when queueing fails; controller only needs to be powered/running for the handler to reach line 5721 — note this handler checks neither powered nor `HCI_RUNNING` itself, which is precisely why the `-ENETDOWN` queue failure is reachable in the powered-down-but-open window as well).

### Fix (suggested)

Remove the cmd in the `err` branch before `goto unlock` (it was added with `_add`, so `_remove` is correct here):

```c
	if (err) {
		mgmt_pending_remove(cmd);
		if (err == -ENOMEM) ...
		goto unlock;
	}
```

(`unlock:` then frees the monitor; order vs. `hci_free_adv_monitor` is immaterial once the cmd is unlinked.)

---

## Finding 3 — LE `le_rx_def_phys` initialised from the TX default (copy typo)

**Score 2/5**

### Evidence (re-read confirmed)

`__hci_conn_add()`, LE_LINK case (`hci_conn.c:1144-1153`):

```c
1148:		/* Use the controller supported PHYS as default until the
1149:		 * remote features are resolved. */
1151:		conn->le_tx_def_phys = hdev->le_tx_def_phys;
1152:		conn->le_rx_def_phys = hdev->le_tx_def_phys;   /* BUG: should be le_rx_def_phys */
```

`hdev->le_rx_def_phys` exists and is maintained separately (init `hci_core.c:2555-2556`, LE Set Default PHY complete `hci_event.c:1447-1448` — read-only refs). A tree-wide grep shows this is the only `rx = …le_tx` assignment in `net/bluetooth/`.

Consumers that therefore get the TX mask as RX: CIS QoS setup fallback (`hci_conn.c:2576-2578`, `le->le_rx_def_phys ? le->le_rx_def_phys : hdev->le_rx_def_phys` — the fallback never triggers because the field is wrongly non-zero whenever TX is set), `hci_conn_get_phy()` mask building (`3152-3169`), and the LE create-connection parameter building in the sync layer. Note the LE connection-complete event later overwrites both fields with the negotiated PHYs (`hci_event.c:2998-2999`, read-only ref), which bounds the impact to connection-parameter selection (and the pre-event window) rather than long-term state.

### Trigger / proof (honest feasibility)

Root + vhci LE controller advertising 1M and 2M: (1) `MGMT_OP_SET_PHY_CONFIGURATION` selecting an asymmetric default, e.g. TX=2M only, RX=1M only (valid per `mgmt.c:4511-4525`); (2) initiate an outgoing LE connection (mgmt Pair Device / L2CAP LE connect); (3) capture the HCI LE Enhanced/Create Connection command at the vhci userspace side — preferred RX PHYs will wrongly mirror the TX selection (2M) instead of 1M. Fully deterministic, no fault injection, but root-only setup and no crash/memory impact — hence 2/5. GitHub commit search (see log) shows the `le_{tx,rx}_def_phys` fields were introduced by `129d1ef3c5e6` "Bluetooth: hci_conn: Fix using conn->le_{tx,rx}_phy as supported PHYs" — consistent with the typo being born there; no later fix commit was found.

### Fix (suggested)

```c
-		conn->le_rx_def_phys = hdev->le_tx_def_phys;
+		conn->le_rx_def_phys = hdev->le_rx_def_phys;
```

---

## Finding 4 (minor) — `add_uuid()` leaves the UUID registered on cmd/submit failure

**Score 2/5**

`add_uuid()` allocates the `bt_uuid`, copies and `list_add_tail(&uuid->list, &hdev->uuids)` at `mgmt.c:2996`, *then* allocates the pending cmd (`2998`). If `mgmt_pending_new()` fails (`2999-3002`) or `hci_cmd_sync_submit()` fails (`3009-3012`, which correctly `mgmt_pending_free(cmd)`s), control reaches `failed:` with the UUID still on `hdev->uuids` — a phantom service UUID (leaked allocation, advertised in EIR/class updates) despite the request having failed. Trigger needs ENOMEM at exactly those allocations (fault injection only); no status reply is sent on these two paths either (handler just returns the negative `err`). Suggested fix: allocate the cmd first, or `list_del`+`kfree(uuid)` on both failure exits. Included for completeness; Findings 1–2 are the stronger submissions.

---

## Areas audited and found guarded (negative results)

To bound the negative space (all in-scope files):

- **L2CAP conf-option parsing**: `l2cap_get_conf_opt()` validates header+value fit before touching `opt->val` (`l2cap_core.c:3223-3228`); RFC/EFS copies are length-checked against the destination structs (e.g. `3641-3643`, `3896-3898`); conf-req MTU/TX-window validation (`3738-3744`, `3784-3795`). ERTM reassembly overrun paths free the SDU on `>= sdu_len` (`6278-6322`); LE/ecred SDU length checks before append (`7240-7263`, `7288-7293`); fragment reassembly in `l2cap_recv_len/frag` is tailroom-checked (`8159-8176`). Remote `remote_mps` setters validate minimums (LE rsp `5092-5095`, ecred req `5490`, ecred rsp `5743-5747`, reconf `5789-5797`).
- **Mgmt VAR_LEN handlers**: `load_link_keys`, `load_long_term_keys`, `load_irks`, `load_conn_param`, `load_conn_subrate`, `set_blocked_keys`, `start_service_discovery` all clamp the count to `U16_MAX`-derived maxima and require `expected_len == len` before indexing (e.g. `mgmt.c:3189-3215`, `8478-8500`). `set_mesh_sync`'s flex copy is bounded by `min(__struct_size(cp), len)` and the `len <= sizeof(mesh_ad_types)` guard (`2311`, `2328-2329`) — missing `num_ad_types`-vs-`len` strictness is semantic only, no memory error found. `mgmt_hci_cmd_sync` validates `params_len` vs `len` and `<= U8_MAX` (`2861-2872`).
- **HCI adv-data copies**: `hci_set_adv_instance_data()` copies are only reached after `tlv_data_is_valid()` caps lengths to `max_adv_len` (≤251 into 251-byte fields) at the mgmt callers (`mgmt.c:9337-9354`, `9707-9719`; `hci_core.c:1844-1856`). `hci_get_conn_list`/`hci_get_dev_list` ioctl loops break on their pre-checked `conn_num`/`dev_num` bounds (`hci_conn.c:2897-2924`, `hci_core.c:760-786`).
- **SCO**: socket/conn lifetime and `bt_codec` sockopt paths (`sco_sock_setsockopt` BT_CODEC struct-size check `sco.c:1109-1132`; `sco_sock_getsockopt` BT_CODEC length accounting `1310-1334`) showed no unchecked copy; conn dereferences in `sco_send_frame`/`SCO_CONNINFO` are state-gated under `lock_sock`. No finalist-worthy issue found.
- **Adv-monitor pattern parser**: offset/length validated (`mgmt.c:5777-5780`) before the 31-byte `memcpy` (`5789`), and partially-built monitors are freed via `hci_free_adv_monitor()` on the `__add_adv_patterns_monitor` status path (`5737`) — the leak in Finding 2 is specifically the *pending cmd*, not the patterns.

---

## Duplicate-search log (hard gate)

Per finalist, via web mirrors. **No merged duplicate was found for any finalist. Unmerged lore/PatchWork status is UNVERIFIED** (see unreachable entries) — re-check on lore before submitting.

| Query / target | Mirror | Result / verdict |
|---|---|---|
| `linux bluetooth mgmt set_phy_configuration mgmt_pending_remove mgmt_pending_new fix` (+ 3 sibling queries) | built-in `websearch` tool | **Failed**: HTTP 402 for every query (service unreachable) |
| `mgmt_pending_remove set_phy_configuration`, `patchwork bluetooth mgmt_pending`, `git.kernel.org … mgmt.c qt=grep q=mgmt_pending` | lore.kernel.org, patchwork.kernel.org, git.kernel.org | **Unreachable**: Anubis bot-wall ("Making sure you're not a bot!") on all three → UNVERIFIED for unmerged posts |
| `le_rx_def_phys bluetooth patch`, site: variants | Bing (webfetch) | Tokenisation ignored quotes/`site:` (MGMT-band and generic Linux results) → no relevant hit, low evidentiary value |
| `mgmt_pending_remove` (from: linux-bluetooth list) | mail-archive.com search | 0 matches — but the same search returns 0 for generic controls (`bluetooth phy`, `MGMT_OP_SET_PHY_CONFIGURATION`), i.e. the mirror's index/search is broken → treated as **no evidence**, not a negative |
| `repo:torvalds/linux mgmt_pending_remove` (GitHub commit search API) | api.github.com/search/commits (torvalds/linux = kernel.org mirror) | 50 hits; sampled top items are *different* pending-cmd fixes — `8f2f6285` EIR/SET_LOCAL_NAME UAF, `d0a7b48a` pair-cancel UAF, `5548fb51` adv instance pending state, `c0bb764f` remove-adv-monitor cancel reply, `17f89341` adv-monitor complete double-`list_del` — none touches the Set-PHY or OOB-ext queue-failure `_remove` sites. **No duplicate.** |
| `repo:torvalds/linux "set_phy_configuration"` | GitHub commit search | 7 hits total; first page = 2018 feature commits + 2021 `71efbb08` hci_sync conversion. No pending-cleanup fix. **No duplicate.** |
| `repo:torvalds/linux "adv_patterns_monitor" pending` | GitHub commit search | 6 hits; first 3 = `384a4b2f` (2026-06 MSFT add-failure cleanup), `5f5fa4cd` (dangling ptr in complete), `17f89341` (complete double-`list_del`) — all already in this tree and all different from Finding 2's queue-failure leak. **No duplicate.** |
| `repo:torvalds/linux "read_local_oob" pending` | GitHub commit search | 0 hits. **No duplicate.** |
| `repo:torvalds/linux le_rx_def_phys` | GitHub commit search | 2 hits: `129d1ef3c5e6` (2025-12-10, introduces `le_{tx,rx}_def_phys` — the likely birth of Finding 3's typo) + an unrelated ATA bindings commit. No fix. **No duplicate.** |
| `syzbot bluetooth mgmt SET_PHY_CONFIGURATION list_del` | syzkaller.appspot.com/upstream/s/bluetooth (fetched directly) | Open-bug titles inspected (delayed_work_timer_fn, rfcomm deadlocks, mesh_send_sync UAF, l2cap_le_flowctl_send UAF, bt_accept_unlink UAF, …) — none matches any finalist in the fetched portion; list was truncated → **partial UNVERIFIED** |

Net: Findings 1–4 are unsubmitted as far as merged history (GitHub/kernel.org mirror) shows. Before posting, re-run the lore/PatchWork queries from a non-bot-blocked host; if a duplicate series exists there, drop or fold into it.

## Submission sketch

- Patch 1 (Findings 1+2, same root cause — mgmt pending-cmd cleanup): `Bluetooth: mgmt: Fix pending cmd cleanup on queue failure` — `mgmt_pending_free` at `mgmt.c:4619` and `:8830`; `mgmt_pending_remove(cmd)` in the `err` branch at `mgmt.c:5723-5729`. Fixes tags need the introducing commits (not derivable from this shallow tree; `mgmt_pending_valid` rework `302a1f674c00`, referenced by the related 2026 fixes above, is the likely neighbourhood — confirm from full history before posting).
- Patch 2 (Finding 3): `Bluetooth: hci_conn: Fix le_rx_def_phys initialisation` — `Fixes: 129d1ef3c5e6` (subject to confirming the typo is in that commit's diff).
- Finding 4 can ride along in Patch 1 or be dropped; it is ENOMEM-only.

*No kernel files were modified. This file is the only output written.*
