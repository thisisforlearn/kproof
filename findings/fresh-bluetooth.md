# Bluetooth fresh hunt — 2026-12-09

Tree: mainline HEAD `36727e33dc6a` (2026-12-07), `D:\bugs-in-linux\linux`, read-only.
Scope read: `net/bluetooth/**`, `include/net/bluetooth/**`. No kernel tree files modified.

## Ranked candidates

| rank | title | type | confidence bug exists | CI-feasible in QEMU (no radio)? | trigger |
|---|---|---|---|---|---|
| 1 | `hci_conn` hold/drop refcount goes negative → `WARN_ON` in `hci_conn_timeout` (syzbot `panic_on_warn`, still open) | refcount underflow / lost disconnect | **High** (syzbot crash + in-code FIXME admission) | Yes — `/dev/vhci`, syzbot C repro already does this | vhci fake ACL/LE connect completions + pairing-failure teardown |
| 2 | `le_conn_timeout` queued on a borrowed `hci_conn*` with no device ref, and only `cancel_delayed_work` (not sync) in `hci_conn_del` | UAF / double-`hci_conn_del` race | Medium-high (code asymmetry is conspicuous; race window small) | Yes — vhci + MGMT LE connect with short timeout, looped | LE peripheral connect timeout racing conn deletion |
| 3 | HIDP mouse report reads `sdata[3]` after pulling only 3 bytes | OOB-ish read beyond pulled data (frag-dependent) | Medium (logic bug clear; impact low) | Yes, more effort — vhci + HIDP session + segmented L2CAP SDU | Fragmented HIDP mouse report |

---

## 1. `hci_conn` refcount underflows below zero (`hci_conn_timeout` WARN)

**Evidence (code actually read)**

`net/bluetooth/hci_conn.c:647-668` — the exact WARN from the syzbot stack (`hci_conn_timeout+0xff`, old line 641 → now 655):

```c
static void hci_conn_timeout(struct work_struct *work)
{
	struct hci_conn *conn = container_of(work, struct hci_conn, disc_work.work);
	int refcnt = atomic_read(&conn->refcnt);
	...
	WARN_ON(refcnt < 0);

	/* FIXME: It was observed that in pairing failed scenario, refcnt
	 * drops below 0. Probably this is because l2cap_conn_del calls
	 * l2cap_chan_del for each channel, and inside l2cap_chan_del conn is
	 * dropped. After that loop hci_chan_del is called which also drops
	 * conn. For now make sure that ACL is alive if refcnt is higher then 0,
	 * otherwise drop it.
	 */
	if (refcnt > 0)
		return;
	hci_abort_conn(conn, hci_proto_disconn_ind(conn));
}
```

Refcount lifecycle:

- Starts at 0: `hci_conn.c:1198` `atomic_set(&conn->refcnt, 0)`.
- `include/net/bluetooth/hci_core.h:1744-1752` `hci_conn_hold()`: `atomic_inc` + `cancel_delayed_work(disc_work)`.
- `hci_core.h:1754-1782` `hci_conn_drop()`: `atomic_dec_and_test` at :1758 — **only** the transition to exactly 0 schedules `disc_work` (:1780-1781). Header comment at :1728-1730 already admits: *"The hold()/drop() ref-count is known to drop below 0 sometimes … (FIXME)."*
- Holds taken per L2CAP channel in `__l2cap_chan_add` (`l2cap_core.c:684-687`, non-fixed or `FLAG_HOLD_HCI_CONN`), dropped per channel in `l2cap_chan_del` (`l2cap_core.c:723-725`, guarded by `FLAG_DEL` test-and-set at :713).
- One hold for the `hci_chan`: `hci_chan_create` does `chan->conn = hci_conn_get(conn)` (`hci_conn.c:3003` — note: device ref, dropped by `hci_conn_put` in `hci_chan_del` :3026; the *atomic* hold for hchan is the one taken by its creator, e.g. `l2cap_chan_connect` drops its own at `l2cap_core.c:7786` after `__l2cap_chan_add`).
- `l2cap_conn_del` (`l2cap_core.c:1951-1966`): iterates chans calling `l2cap_chan_del` (drop each), then `hci_chan_del(conn->hchan)` (:1965, put). `l2cap_conn_free` (:1980) does `hci_conn_put` (device ref — separate from atomic).
- SMP pairing holds separately: `smp_chan_create` `hci_conn_hold(hcon)` (`smp.c:1401`), dropped in `smp_chan_destroy` (`smp.c:775`). Destroy callers: `smp_failure` (:789-790, guarded by `chan->data`), `smp_teardown_cb` (:3103-3104, guarded), and `smp_distribute_keys` completion (:1364, **not** guarded by a data check — relies on caller state).

**Trace / consequence**

Any drop without a matching hold drives refcnt to −1 (or lower). Two bad outcomes:
1. The WARN fires when `disc_work` next runs (syzbot: `panic_on_warn` → panic; 193 crashes, last seen 2026-12-01, first 127d ago at fetch time 2026-12-09 — bug page `extid=fe5ea83cdd7fc263f452`, still open, only bot monthly reports in Discussions plus one Aug-2026 community patch test request).
2. Worse, once negative the counter is poisoned: a later hold brings it to 0, and the matching drop goes 0→−1, so `atomic_dec_and_test` never fires again → `disc_work` is never queued → ACL/LE connection is never timed out/aborted (leaked connection, hung state machine).

Candidate extra-drop sites to audit first (hypotheses, not proven — the pairing-failed path in the FIXME is the known reproducer shape):
- `smp_chan_destroy` double-drop: `smp_distribute_keys` (:1364) vs `smp_failure`/`smp_teardown_cb` both ultimately keyed off `chan->data`, which destroy clears (:773) — a path that destroys without checking `chan->data` first, or re-enters after failure, drops twice.
- `__l2cap_chan_add` early return (`l2cap_core.c:642-643`, `WARN_ON_ONCE(chan->conn || FLAG_DEL)`) returns **without** holding, while `l2cap_chan_connect` unconditionally drops at :7786 assuming add held. Today the :7770-7775 pre-check (same lock) makes this hard to reach; any new caller that skips the pre-check reintroduces the underflow. (In `l2cap_new_connection` :4302 the same early-return would NULL-deref `chan->conn` — currently unreachable for a fresh chan.)

**Confidence:** High that refcnt goes negative in the wild (syzbot crash stack lands exactly on the WARN; `panic_on_warn` kernels panic). Medium on which specific drop is extra — needs an instrumented run (below).

**CI feasibility:** Yes, proven. The syzbot C repro uses `/dev/vhci`: opens vhci, `HCIDEVUP`, injects fake `HCI_EV_CONN_REQUEST`/`HCI_EV_CONN_COMPLETE` (ACL, handle 200) and LE meta conn-complete (handle 201) events, then streams fuzzed HCI packets via vhci writes. No radio needed. Repro: boot QEMU with `CONFIG_BT_HCI_VHCI`, KASAN + `panic_on_warn=1`, run syzbot C repro.

**Disproof test:** Add a debug-only `WARN_ON(atomic_read(&conn->refcnt) <= 0)` (with stack) inside `hci_conn_drop` before decrementing, rerun repro: the stack at the *extra drop* identifies the culprit. If no drop ever goes negative under the repro while the timeout WARN still fires, the imbalance is on the hold side (lost hold) instead.

**Fix sketch (not applied):** Fix the specific extra drop found above; make `__l2cap_chan_add` return success/failure and have callers drop only on success; consider converting the atomic hold/drop counter to `refcount_t` semantics only after the pairing audit (blind conversion would BUG on the underflow). Do **not** just delete the WARN.

**Existing patches:** None in tree at HEAD (WARN + FIXME still present). Syzbot page shows one community patch test-request (2026-08-30); result not verified in this pass. Syzbot AI cause-bisect blamed an unrelated LL-features commit — treat as noise.

---

## 2. `le_conn_timeout` work queued without a conn reference; only plain-cancelled in `hci_conn_del`

**Evidence**

Queue sites borrow the conn from an RCU lookup and take **no** device ref:

- `hci_event.c:1620-1624` (`hci_cc_le_set_adv_enable`): `conn = hci_lookup_le_connect(hdev); queue_delayed_work(hdev->workqueue, &conn->le_conn_timeout, conn->conn_timeout);`
- `hci_event.c:1698-1702` (`hci_cc_le_set_ext_adv_enable`): same pattern.
- `hci_lookup_le_connect` (`hci_core.h:1594-1612`) is a plain RCU list walk returning a borrowed pointer — no `hci_conn_get`.

Handler `hci_conn.c:731-754` dereferences `conn` with no ref and, on the master path, **no hdev lock**:

```c
static void le_conn_timeout(struct work_struct *work)
{
	struct hci_conn *conn = container_of(work, struct hci_conn, le_conn_timeout.work);
	struct hci_dev *hdev = conn->hdev;
	if (conn->role == HCI_ROLE_SLAVE) {
		le_disable_advertising(hdev);
		hci_dev_lock(hdev);
		hci_conn_failed(conn, HCI_ERROR_ADVERTISING_TIMEOUT);   /* -> hci_conn_del */
		hci_dev_unlock(hdev);
		return;
	}
	hci_abort_conn(conn, HCI_ERROR_REMOTE_USER_TERM);            /* reads/writes conn->abort_reason */
}
```

Deletion path `hci_conn_del` (`hci_conn.c:1346-1348`) sync-disables the other three conn works but **not** this one:

```c
disable_delayed_work_sync(&conn->disc_work);
disable_delayed_work_sync(&conn->auto_accept_work);
disable_delayed_work_sync(&conn->idle_work);
```

`le_conn_timeout` only gets a plain `cancel_delayed_work` much later, inside the `LE_LINK` unacked-frames switch (`hci_conn.c:1371-1372`), after `hci_conn_hash_del` (:1353). Plain cancel returns false if the work is already running — the deleter then proceeds (`hci_conn_cleanup` → sysfs del; owners `hci_conn_put` → `bt_link_release` `kfree(conn)` at `hci_sysfs.c:13-20`) concurrently with a running handler that still dereferences `conn`/`conn->hdev` and, on the slave path, re-enters `hci_conn_failed → hci_conn_del` a second time (double `hci_conn_hash_del`/`list_del_rcu`, double cleanup/`hci_dev_put`).

Contrast: `auto_accept_work` is queued the same ref-less way (`hci_event.c:5647-5648`) but *is* sync-disabled at delete (:1347). The one cleanup path that does flush `le_conn_timeout` — `hci_sync.c:7827` — runs with its own `hci_conn_get` (:7841) / put (:7833), i.e. ref-safe by accident of that caller.

**Consequence:** UAF read/write on `conn` (incl. `conn->abort_reason` write in `hci_abort_conn`, `hci_conn.c:3312`) and possible double-delete list corruption, when LE conn creation-as-peripheral/central times out concurrently with conn teardown (device disconnect event, mgmt disconnect, adapter down).

**CI feasibility:** Yes, vhci-only: bring up vhci adapter, start an LE connection attempt as peripheral (directed advertising via MGMT connect with a short `conn_timeout`, or central create-conn with short timeout), then race teardown (inject Disconnect Complete / delete conn via mgmt) against expiry; loop many times under KASAN. Race window is small — expect flakiness; a test build with an added delay at `le_conn_timeout` entry would widen it deterministically (test-only instrumentation).

**Disproof test:** If every `hci_conn_del` caller could be shown to hold a device ref for the whole del *and* the handler re-validated under `hdev->lock` before touching conn, the race closes. It doesn't: master path touches `conn->role`/`abort_reason` outside `hdev->lock`, and the final `hci_conn_put` that frees the conn (e.g. from `l2cap_conn_free`, `l2cap_core.c:1980`) is not serialized by `hdev->lock` either.

**Fix sketch (not applied):** Do **not** just add `disable_delayed_work_sync` in `hci_conn_del` — the slave handler itself calls `hci_conn_del`, so a sync-disable there self-deadlocks. Correct shape: `hci_conn_get` at both queue sites (under `hdev->lock`, after re-validating the conn is still the pending LE connect), `hci_conn_put` at the end of both handler paths, keep plain cancel in del (now safe: the queued ref keeps the conn alive), and re-validate with `hci_conn_valid()` under lock before abort/fail — mirroring `abort_conn_sync` (`hci_conn.c:3286`).

**Existing patches:** None in tree at HEAD (no sync-disable/ref for this work anywhere; lore not checked).

---

## 3. HIDP mouse report reads one byte past the pulled data

**Evidence** — `net/bluetooth/hidp/core.c:221-237` (`hidp_input_report`, mouse case):

```c
case 0x02:	/* Mouse report */
	sdata = skb_pull_data(skb, 3);          /* guarantees 3 bytes */
	if (!sdata)
		break;
	...
	input_report_rel(dev, REL_X, sdata[1]);
	input_report_rel(dev, REL_Y, sdata[2]);

	if (skb->len > 0)
		input_report_rel(dev, REL_WHEEL, sdata[3]);   /* byte 4 was never pulled */
```

`sdata[3]` is only covered if the 4th byte happens to be contiguous in the skb head. Reachable fragmented: HIDP receives via L2CAP (`hidp_recv_intr_frame` → `hidp_input_report` if `session->input`, `core.c:615-616`; ctrl channel same at :527-528), and L2CAP ERTM/flowctl reassembly builds SDUs with `frag_list` (`l2cap_core.c:6212-6229` `append_skb_frag`). With a segmented SDU whose head carries <5 bytes, `skb_pull_data(skb,3)` succeeds (3 bytes present logically) while `sdata[3]` reads beyond the guaranteed head data — in practice usually within the skb allocation (garbage wheel movement), not a reliable crash. The `skb->len > 0` check shows the author intended "a wheel byte follows" but indexed the pulled buffer instead of pulling it.

**Confidence:** Medium that the code is wrong (clear mismatch between pull length and index); low security impact (wrong/garbage REL_WHEEL value; no proven OOB allocation overrun).

**CI feasibility:** Yes with effort: vhci adapter + L2CAP connection to HIDP interrupt PSM + local root issuing HIDP_CONNADD (legacy input device), then send a segmented (SAR) mouse report. No radio needed, but setup is the most involved of the three.

**Disproof test:** Send the same 5-byte mouse report (a) as a single linear skb — works by accident (byte is contiguous); (b) segmented so the wheel byte starts a new frag — if wheel value is still correct, `skb_pull_data` linearization semantics cover it and this is a non-issue; if garbage/UAF/KASAN, confirmed.

**Fix sketch (not applied):** Pull the wheel byte properly:
```c
if (skb->len > 0) {
	s8 *wheel = skb_pull_data(skb, 1);
	if (wheel)
		input_report_rel(dev, REL_WHEEL, *wheel);
}
```

**Existing patches:** None in tree at HEAD.

---

## Examined and cleared (no finding)

- **L2CAP chan timers** (`chan_timer`/`retrans`/`monitor`/`ack`): `l2cap_set_timer` (`l2cap.h:862-873`) holds a chan ref per queue; clear puts if cancelled, handlers put at exit and check `FLAG_DEL` — `l2cap_chan_destroy` (`l2cap_core.c:499-513`) is safe. The `CONF_NOT_COMPLETE` early return in `l2cap_chan_del` (:728) merely delays destroy until ERTM timers fire and self-put.
- **SCO timeout** (`sco.c:141-171`): handler holds via `sco_conn_hold_unless_zero`; `sco_conn_free` (:95) `disable_delayed_work_sync`s before `kfree`. **ISO timeout** (`iso.c:185-226`): work lives in the sock `pinfo`; release/kill paths (`iso_sock_close` :979, `iso_sock_kill` :882, `iso_conn_del` :324) sync-disable before free.
- **RFCOMM timers**: dlc timer holds a ref on set (`core.c:272-273`), timeout/clear put; session timer is sync-deleted before `kfree(s)` (`core.c:781-783`).
- **Radio-facing parsers** — L2CAP signaling dispatch (`l2cap_core.c:6034`, :6132 length checks; per-command `cmd_len` guards at :4257…:5916), SMP (`smp.c` per-handler `skb->len` checks), RFCOMM MCC (`skb_pull_data` in `rfcomm_recv_pn/rpn/rls/msc`), BNEP (`core.c:266-291`), HCI adv reports (`hci_event.c:6677-6698`, `process_adv_report` len cap :6465), `hci_codec.c` (`flex_array_size` checks :153, :222), H4 reassembly (`hci_h4.c:114,130` tailroom checks): all length-guarded at HEAD. Recent hardening (e.g. per-adv-report pull at `hci_event.c:6898`) is already in.
- **`hci_recv_event_data`** (`hci_core.c:3293-3321`) reads the LE subevent byte with no explicit length check, but `recv_event` is only cloned after a `len >= sizeof(hdr)` gate (`hci_event.c:8139-8146`) and every ISO caller runs under a handler whose `min_len` pull (:8104-8119, :7835-7848) already validated the same bytes — no reachable OOB found. Fragile-by-design; worth a defensive length check, not counted as a bug.
- **EIR/advertising builders** (`eir.c`, `hci_sync.c:1408/1670/1917`): legacy/ext buffers are sized to `max_adv_len()` and mgmt TLV validation (`mgmt.c:9097-9186`) reserves the managed flags/tx-power/name/appearance bytes — no overflow found.
