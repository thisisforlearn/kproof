# Bridge hunt — findings (2026-12-15)

Scope audited (read-only, exclusive per assignment): `linux/net/bridge/`
`br.c`, `br_if.c`, `br_fdb.c`, `br_netlink.c`, `br_stp.c`, `br_stp_bpdu.c`,
`br_stp_if.c`, `br_stp_timer.c`. Headers in that directory and a few
callers outside it (`br_input.c` packet path, `br_vlan.c` unpublish,
`net/core/dev.c` rx-handler unregister, vxlan flush for comparison) were
read only to confirm reachability/lifetime of in-scope code; no bug below
is located outside the exclusive file list. `br_sysfs_*.c`/`br_mdb.c`/
`br_multicast*.c` logic itself was **not** promoted (outside the exclusive
list); where sysfs stores delegate to in-scope setters that is noted.
Kernel HEAD `36727e33dc6a7655d52370afb22696a0b418d70c` (7.4-rc6, shallow
clone). Pre-existing unrelated tree modifications (netfilter uapi etc.)
were present at start and untouched. No kernel files modified; no
build/run performed.

Score = overall merger confidence /5 including QEMU proof feasibility
(bridge + veth pairs in guest unless stated otherwise).

## Duplicate-search gate (HARD GATE) — status for every finalist

All finalists are **UNVERIFIED** for duplicates:

- `websearch` (3 queries: lore bridge FDB port-removal UAF, syzbot bridge
  FDB UAF, PatchWork STP timer race) — all failed `HTTP 402`.
- `lore.kernel.org/all/?q=bridge+fdb+port+removal+UAF` and
  `patchwork.kernel.org/project/netdev/list/?q=bridge+fdb` — both returned
  an Anubis bot-wall.
- syzbot dashboard reachable and read in full: bridge subsystem page
  (`syzkaller.appspot.com/upstream/s/bridge`) has 6 open titles —
  `general protection fault in br_del_frame` (PATCH, 481 reports),
  `INFO: rcu detected stall in br_handle_frame (6)`,
  `INFO: task hung in br_ioctl_stub (2)`,
  `WARNING in nf_ct_bridge_post`, `INFO: rcu detected stall in sys_socket (10)`,
  `INFO: rcu detected stall in sys_unlink (3)`. None is an exact title
  match for F1–F4. Caution: `br_del_frame` does not exist in this tree
  (renamed by the forwarding refactor), is PATCH-tagged, and could be a
  downstream symptom of forwarding to a dead port — F1 **must** be
  re-checked against that thread/patch before submitting.

Per instructions, unreachable => UNVERIFIED (not dropped). **Re-run
lore/PatchWork/syzbot searches for each title below before submitting.**

---

## F1. FDB cleanup on port removal runs before rx-handler unregister; a switchdev external-learn can resurrect a dangling FDB dst

Score: **3/5** (impact 4, code confidence 4, reachability 2 — switchdev
learner only, see refuted packet vector below; proof 2)
— Duplicate: UNVERIFIED

Location: `net/bridge/br_if.c:358-380` (`del_nbp()` ordering),
`net/bridge/br.c:169-186` + `net/bridge/br_fdb.c:1599-1679`
(`br_switchdev_event()` → `br_fdb_external_learn_add()` creating the entry).

```c
358  vg = nbp_vlan_group(p);
359  nbp_vlan_group_unpublish(p);
360  br_fdb_cleanup_by_dst(br, br_port_to_dst(p), 0, 1);   // delete all FDB for p
361  nbp_vlan_flush(p, vg);
362  switchdev_deferred_process();
363  nbp_backup_clear(p);
367  netdev_upper_dev_unlink(dev, br->dev);
369  dev->priv_flags &= ~IFF_BRIDGE_PORT;
371  netdev_rx_handler_unregister(dev);                    // synchronize_net()
373  br_multicast_del_port(p);
380  call_rcu(&p->rcu, destroy_nbp_rcu);                   // p freed hereafter
```

```c
176  case SWITCHDEV_FDB_ADD_TO_BRIDGE:                     // br.c, "RTNL or RCU"
178      err = br_fdb_external_learn_add(br, p, fdb_info->addr, ...);
```

Analysis: `br_fdb_cleanup_by_dst(..., do_all=1)` at `br_if.c:360` deletes
every FDB entry whose dst is the dying port — but this is the *last*
cleanup; nothing re-cleans after line 360. The switchdev atomic notifier
(`br.c:159` "called with RTNL or RCU") takes no RTNL in the RCU case,
resolves the port with `br_port_get_rtnl_rcu()` (`br.c:169`) and calls
`br_fdb_external_learn_add()`, which under `hash_lock` creates a new
reachable entry with `dst = br_port_to_dst(p)` (`br_fdb.c:1603,1628`) if
none exists. A learner event arriving after line 360 but before
`IFF_BRIDGE_PORT` is cleared (line 369) — a window that includes
`switchdev_deferred_process()` (362) and `netdev_upper_dev_unlink()`
(367), both of which can generate switchdev activity — therefore inserts
a brand-new FDB entry pointing at `p` *after* the cleanup that was
supposed to remove all such entries. `netdev_rx_handler_unregister()`
at 371 (`synchronize_net()`, net/core/dev.c:6160-6171) only waits for the
event to finish; it does not redo the cleanup. `p` is then freed via
`call_rcu`/`destroy_nbp()` (`br_if.c:282-298,380`: `p->dev = NULL`,
`kobject_put` → `kfree(p)`), leaving a dangling raw port pointer in the
bridge FDB hash (dst is a bare tagged pointer, no refcount —
`br_private.h:705-753`). Subsequent lookups decode it
(`br_fdb_dst_port()`, `br_fdb.c:110,699-700,1114`) and dereference freed
`p->dev` — UAF. Contrast `br_multicast_del_port(p)` at line 373, which
correctly sits *after* unregister/synchronize.

Refuted sub-vector (checked, packet path is safe): ordinary RX learning
cannot resurrect the entry this way, because
`nbp_vlan_group_unpublish()` (br_vlan.c:1401-1407, called at
`br_if.c:359` *before* cleanup) does `synchronize_net()`, draining
in-flight `br_handle_frame_finish` readers, and any later packet is
dropped at the `BR_STATE_DISABLED` check set by
`br_stp_disable_port()` (br_if.c:347-349) before learning. The deferred
local-finish learner also rechecks `nbp_state_should_learn()`. So this
needs the **switchdev** learner, not a plain veth flood — hence
reachability 2. Netlink `NTF_EXT_LEARNED` adds are RTNL-serialized with
`del_nbp()` and cannot race it.

Trigger: switchdev-offloaded bridge port (netdevsim/ASIC) actively
reporting external learns while the port is removed from the bridge
(`ip link set dev <swp> nomaster` / port `NETDEV_UNREGISTER`); the learn
event lands in the 360→369 window. Later traffic to that MAC (or
`bridge fdb show`) walks the dangling dst.

Proof feasibility (2/5): plain bridge+veth in QEMU does **not** reproduce
(refuted above — that is the point). Needs a switchdev-capable port in
the guest (netdevsim switchdev or an ASIC model) generating
`SWITCHDEV_FDB_ADD_TO_BRIDGE` in a loop while another thread flaps the
port out of the bridge; KASAN slab-use-after-free on the next lookup to
the learned MAC is the observable. Deterministic by code inspection,
racy to trigger.

Suggested fix direction: move the `br_fdb_cleanup_by_dst(...,1)` call to
after `netdev_rx_handler_unregister()` (mirroring
`br_multicast_del_port()` at 373, still before `call_rcu` at 380 so `p`
and `p->dev` are alive for switchdev notify/dev_uc_del), or repeat it
there. Verify the intervening `nbp_vlan_flush`/`switchdev_deferred_process`
ordering still holds (vlan-dst entries are RCU-freed and replaced by
`br_fdb_cleanup_by_dst` itself).

---

## F2. STP port-timer callbacks dereference the port before taking the bridge lock; port timers are only `timer_delete()`d, never synced

Score: **2/5** (impact 3, code confidence 4 in the code shape,
reachability 2 — timer must expire inside the removal window; proof 1)
— Duplicate: UNVERIFIED

Location: `net/bridge/br_stp_timer.c:46-59` (message-age),
`:80-88` (forward-delay), `:131-138` (hold);
teardown at `net/bridge/br_stp_if.c:112-114`, free at
`net/bridge/br_if.c:282-291,380`.

```c
54   if (p->state == BR_STATE_DISABLED)          // unlocked, no RCU
55       return;
57   br_info(br, "port %u(%s) neighbor ...", p->port_no, p->dev->name, ...);
66   spin_lock(&br->lock);
67   if (p->state == BR_STATE_DISABLED) goto unlock;   // recheck exists...
```

```c
112  timer_delete(&p->message_age_timer);        // br_stp_disable_port, bri lock held
113  timer_delete(&p->forward_delay_timer);
114  timer_delete(&p->hold_timer);
```

Analysis: all three port-timer callbacks touch `p->br`, `p->dev->name`,
`p->port_no` and (message-age) `p->designated_bridge` *before* acquiring
`br->lock` and without `rcu_read_lock` (`br_sysfs`-style protection is
absent; `br_forward_delay_timer_expired` only takes RCU later, at
`br_stp_timer.c:99-101`, around the notify). The comment in
`del_nbp()` ("That deletes all the timers", `br_if.c:325-330`) relies on
`timer_delete()` in `br_stp_disable_port()` plus the under-lock
`BR_STATE_DISABLED` rechecks. But `timer_delete()` does not wait for a
callback that is already running (returns "timer was running"), and a
callback that has been dequeued but is preempted/delayed in the pre-lock
section is not an RCU reader — so `del_nbp()` can proceed through
`call_rcu(&p->rcu, destroy_nbp_rcu)` and the RCU callback can complete
(`destroy_nbp()`: `p->br = NULL; p->dev = NULL; netdev_put(...);
kobject_put()` → `kfree(p)`, `br_if.c:286-290`) while the callback is
still about to evaluate `p->dev->name`. Observable outcomes: NULL deref
after `p->dev = NULL`, or read of freed/reused `p`. Bridge-level timers
do not have this problem — `br_dev_delete()` uses
`timer_shutdown_sync()` (`br_if.c:398-400`) and
`br_stp_disable_bridge()` drops `br->lock` before
`timer_delete_sync()` (`br_stp_if.c:73-87`); port timers have neither.

Trigger: kernel STP on, port in listening/learning (forward-delay timer
armed, `br_stp.c:169,478`) or awaiting a neighbour (message-age timer
armed from a received BPDU, `br_stp.c:267-268`); remove the port
(`ip link set dev vethX nomaster`, or lower-dev unregister) in the
sub-jiffy window around expiry. The window is tiny on a normal kernel
(the callback spins on `br->lock` held by the deleter and usually wins
the lock right after unlock, long before the RCU free completes), which
keeps this at 2/5 — but the pre-lock derefs are objectively unprotected,
unlike every other port-lifetime user.

Proof feasibility (1/5): with bridge+veth pairs, arm the forward-delay
timer (port transitions listening→learning at `forward_delay`, min 2s
when STP on) and loop port remove/re-add centred on expiry with a
KASAN kernel, many iterations; expected hit rate is low. A BPDU peer can
arm message-age to 1 tick (`message_age ≈ max_age`, br_stp_bpdu.c:225-239)
to tighten one vector. No deterministic repro is claimed.

Suggested fix direction: move the `br_info/br_debug` calls under
`br->lock` after the disabled recheck (message-age already rechecks at
67; forward-delay/hold need the equivalent), and/or enter
`rcu_read_lock()` at callback entry so the RCU free of `p` cannot
complete underneath a running callback. Note `timer_delete_sync()` from
inside `br_stp_disable_port()` would deadlock (callback needs
`br->lock`), so a sync, if added, must happen after dropping the lock in
`del_nbp()` before `call_rcu` — mirroring `br_stp_disable_bridge()`.

---

## F3. Bridge FDB bulk-flush merges state/flags masks into one mask: cross-dimension requests flush nothing (or everything), silently

Score: **2/5** (impact 1, code confidence 5 in the arithmetic,
reachability 3 — admin netlink only; proof 5, deterministic)
— Duplicate: UNVERIFIED

Location: `net/bridge/br_fdb.c:706` (matcher), `:839-850` (conversion),
`:830-837` (validation that never checks flags ⊆ mask).

```c
839  desc.flags |= __ndm_state_to_fdb_flags(ndm->ndm_state);
840  desc.flags |= __ndm_flags_to_fdb_flags(ndm_flags);
844      desc.flags_mask |= __ndm_state_to_fdb_flags(ndm_state_mask);   // if present
849      desc.flags_mask |= __ndm_flags_to_fdb_flags(ndm_flags_mask);   // if present
...
706  if (desc->flags_mask && (f->flags & desc->flags_mask) != desc->flags)
707      return false;
```

Analysis: state bits (`NUD_PERMANENT→LOCAL`, `NUD_NOARP→STATIC`) and flag
bits (`NTF_USE→ADDED_BY_USER`, `NTF_EXT_LEARNED`, `NTF_OFFLOADED`,
`NTF_STICKY`) are folded into a single internal `flags`/`flags_mask`
pair, unlike vxlan which keeps `state_mask`/`flags_mask` separate
(vxlan_core.c:3100-3104, comparison only). Two observable failures,
both returning success (0) from `br_fdb_delete_bulk()`:

1. Cross-dimension (bridge-specific): request
   `ndm_state=NUD_NOARP` plus only `NDA_NDM_FLAGS_MASK=NTF_EXT_LEARNED`
   (ndm_flags=0). Then `desc.flags={STATIC}`, `desc.flags_mask=
   {EXT_LEARNED}`. `(f->flags & mask)` can never contain the STATIC bit,
   so it never equals `desc.flags` — **nothing is flushed**, exit 0.
2. No masks at all: `ndm_state=NUD_NOARP`, no mask attrs ⇒
   `flags_mask==0`, the guard at 706 is skipped entirely and the
   state selection is ignored — **everything** (subject to vlan/port)
   is flushed. (Case 2 also occurs in vxlan's design, where masks are
   the documented opt-in; case 1 does not — there, state and flags
   dimensions are independent.) The kernel never validates
   `desc.flags & ~desc.flags_mask` (lines 830-850 validate each
   dimension only against its own allowed-bits list), and the mask
   attrs themselves are not range-checked against the allowed sets
   either (policy at `br_fdb.c:791-796` is bare `NLA_U16`/`NLA_U8`;
   excess bits are silently dropped by the `__ndm_*_to_fdb_flags`
   converters).

`iproute2 bridge fdb flush … static/dynamic` always sends matching
state+mask pairs (and the in-tree selftest `fdb_flush.sh` only exercises
flush-by-state on vxlan, lines 326-399, and by dev/vlan on bridge,
lines 623-681 — no bridge by-state coverage), so stock tools don't hit
this; a raw netlink client (or a future tool) that sets a state/flag
word with a mask for only one dimension gets a silent no-op/full flush.

Trigger (guest, deterministic): bridge with a static and a dynamic FDB
entry on a veth port; send RTM_DELNEIGH bulk (NLM_F_BULK via
`ndo_fdb_del_bulk`) with `ndm_state=NUD_NOARP`,
`NDA_NDM_FLAGS_MASK=NTF_EXT_LEARNED` ⇒ returns 0, static entry survives.
Variant without any mask ⇒ dynamic entry also deleted.

Proof feasibility (5/5 for the logic): pure netlink against
bridge+veth in QEMU, no races; entries checked with `bridge fdb show`.
Impact is admin-only correctness (no memory safety), hence 2/5 overall.

Suggested fix direction: in `br_fdb_delete_bulk()`, reject
inconsistent requests (`desc.flags & ~desc.flags_mask` after a mask was
supplied in either dimension) with `-EINVAL` + extack, or derive the
missing dimension's mask from its flags value. At minimum validate the
mask attrs against `FDB_FLUSH_ALLOWED_NDM_STATES/FLAGS` like the value
words at 830-837.

---

## F4. `br_setport()` mutates port flags (and flushes locked FDB) before validating cost/priority/state/group-fwd-mask/backup-port

Score: **2/5** (impact 2, code confidence 5, reachability 4 — single
admin netlink message; proof 4, deterministic)
— Duplicate: UNVERIFIED

Location: `net/bridge/br_netlink.c:997-1020` (flush + commit) before
`:1022-1044` (cost/priority/state), `:1076-1099` (fwd mask/backup).

```c
997   if (!(flags & BR_PORT_MAB) && (old_flags & BR_PORT_MAB))
1004      br_fdb_flush(p->br, &desc);              // irreversible, pre-validation
1009  err = br_switchdev_set_port_flag(p, flags, changed_mask, extack);
1010  if (err) return err;                          // ...but flush already done
1013  do { ... } while (!try_cmpxchg(&p->flags, &old_flags, flags));
1020  br_port_flags_change(p, changed_mask);
1022  if (tb[IFLA_BRPORT_COST])      err = br_stp_set_path_cost(...);   // ERANGE
1030  if (tb[IFLA_BRPORT_PRIORITY])  err = br_stp_set_port_priority(...);
1038  if (tb[IFLA_BRPORT_STATE])     err = br_set_port_state(...);
1079      if (fwd_mask & BR_GROUPFWD_MACPAUSE) return -EINVAL;
1092      if (!backup_dev) return -ENOENT;
```

Analysis: one RTM_SETLINK slave-data message is applied sequentially:
the flag word is committed (`try_cmpxchg`, 1013-1015), promisc/neigh
recalcs run (`br_port_flags_change`, 1020; note `changed_mask` is
computed once at 1007 and goes stale if the cmpxchg retries against a
concurrent flag change), and only then are cost (range 1..65535,
`br_stp_if.c:339-341`), priority (≤63, `br_stp_if.c:318-319`), state
(≤`BR_STATE_BLOCKING` + STP/link checks, `br_netlink.c:917-929`),
group-fwd-mask and backup-port validated. Any failure returns an error
to userspace while the earlier mutations persist. Worst sub-case: the
MAB-disable path flushes all locked FDB entries for the port
(997-1005) *before* `br_switchdev_set_port_flag()` is even consulted —
if switchdev then rejects the flag change (1010), the request fails but
the locked entries are already gone and `p->flags` still has MAB set,
i.e. state the user was told did not change.

Trigger (guest, deterministic): bridge + veth port; one netlink
RTM_SETLINK with slave data `IFLA_BRPORT_GUARD=1, IFLA_BRPORT_COST=0`
⇒ returns `-ERANGE`, but `bridge link`/sysfs shows bpdu_guard now on.
With `IFLA_BRPORT_COST=0` + `IFLA_BRPORT_GROUP_FWD_MASK=BR_GROUPFWD_MACPAUSE`
the flags commit and the mask change is refused while cost also fails —
all-or-nothing is violated in both directions. Raw netlink or
`ip link set dev vethX master br0 guard 1 cost 0` style invocation in
the guest is sufficient; veth has no switchdev, which is fine for the
cost/guard variant (switchdev call is a no-op success there).

Proof feasibility (4/5): deterministic state check after a failed
request, bridge+veth only. Downgraded from 5 because rtnetlink
changelink handlers are generally non-transactional in the kernel and
maintainers may accept part of this as-by-design; the MAB flush before
switchdev validation (997-1010) is the hardest part to defend, so a
fix focused there is the most mergeable slice.

Suggested fix direction: pre-validate the scalar attrs (cost range,
priority range, state value, fwd-mask bit, backup ifindex exists and
belongs to the same bridge) before line 997; move the MAB locked-FDB
flush to after the successful `try_cmpxchg` commit. Recompute
`changed_mask` inside the cmpxchg retry loop.

---

## Areas examined and NOT promoted (with reasons)

- **Packet-learning FDB resurrection on port removal** (the obvious
  reading of F1): refuted — `nbp_vlan_group_unpublish()` +
  `synchronize_net()` (br_vlan.c:1401-1407) at `br_if.c:359` drains
  in-flight RX readers before the cleanup at 360, and
  `BR_STATE_DISABLED` (set at 347-349) drops later packets before
  learning (br_input.c:100-103,146). Only the switchdev vector in F1
  survives.
- **VLAN-dst FDB entries outliving their vlan** (`br_fdb_cleanup_by_dst`,
  br_fdb.c:877-924): checked — static/ext-learned entries are explicitly
  fallen back to the raw port dst (911-913), dynamic ones deleted, and
  the vlan itself is `call_rcu`-freed (br_vlan.c:470) so in-flight
  forwarders decoding a copied dst stay safe. `nbp_vlan_delete` drains
  republishers with `synchronize_net()` before cleanup (br_vlan.c:1389-1395).
- **`br_fdb_changeaddr()` deleting during iteration** (br_fdb.c:473-487):
  uses plain `hlist_for_each_entry` while `fdb_delete_local()` may
  delete the current node, but `hlist_del_init_rcu()` deliberately
  preserves `n->next` (rculist.h:235-241; `__hlist_del` list.h:1040-1048)
  and freeing is `kfree_rcu`, so traversal continues correctly on a
  normal kernel. Only a PREEMPT_RT/theoretical concern; not promoted.
  (Note the asymmetry vs `br_fdb_cleanup_by_dst` which uses `_safe`.)
- **BPDU timer underflow**: `br_record_config_information`
  (br_stp.c:267-268) computes `max_age - message_age`, but the receiver
  rejects `message_age > max_age` first (br_stp_bpdu.c:230-239). BPDU
  timer fields are u16 ticks → bounded (~64k jiffies); recorded
  hello/max-age/forward-delay (br_stp.c:272-279) cannot overflow
  `jiffies + …` timers. `root_path_cost` sign/overflow games
  (br_stp_bpdu.c:210-214 → u32 sums in br_stp.c:134-139,196-197) only
  distort STP elections, which a hostile BPDU sender controls anyway.
- **Netlink time-value overflow**: `clock_t_to_jiffies()` saturates
  (kernel/time/time.c:694-708) and hello/max-age/forward-delay setters
  range-check after conversion (br_stp.c:584-613,709-725); oversized
  forward-delay while STP is off is clamped on STP start
  (br_stp_if.c:162-165). `br_set_ageing_time` has no range check
  (br_stp.c:641-658) but the converted value is bounded/saturating and
  only affects expiry times — semantics, not safety, on 64-bit.
- **Backup-port counter/lifetime** (`nbp_backup_change`,
  br_if.c:180-230): `backup_redirected_cnt` is u16 but ports are capped
  at `BR_MAX_PORTS` = 1024 (br_private.h:29) and same-value sets are
  no-ops (200-201), so no wrap; removal clears all referrers under RTNL
  (`nbp_backup_clear`, called at br_if.c:363) and readers are RCU-safe.
  Self-backup rejected (197-198), cross-bridge rejected (193-194).
- **Sysfs parsing**: the store handlers themselves live in
  `br_sysfs_br.c`/`br_sysfs_if.c` (outside the exclusive file list, not
  promoted). The in-scope setters they call are range-checked
  (`br_stp_set_path_cost`/`br_stp_set_port_priority`, br_stp_if.c:314-348);
  remaining sysfs quirks found (u16 truncation in group_fwd_mask stores,
  `simple_strtoul` without end-pointer validation in brport_store) are
  admin-only value truncation, no memory-safety issue constructed.
- **Dump size accounting** (`br_port_info_size`/`br_get_size`/
  `br_get_link_af_size_filtered`, br_netlink.c:93-232,1619-1676):
  cross-checked filled vs sized attrs including backup-port/nhid and
  the 64-bit timer attrs; worst case is `-EMSGSIZE` truncation, no
  undersized-buffer write constructed. The link-xstats resume logic
  (br_netlink.c:1885,1909) has an off-by-one flavour between the vlan
  and mcast sections (`<` vs `>=`) that can only drop stats on resume
  after a fill failure with >~1000 VLANs — not promoted.
- **`br_stp_set_enabled` calls `call_usermodehelper` from netlink**
  (br_stp_if.c:128-146,204-224): gated to `init_net` + explicit mode,
  `UMH_WAIT_PROC` under RTNL — long-standing bridge-stp behaviour, no
  new flaw constructed within scope.
- **FDB bulk-flush local/static semantics via `iproute2`**: stock
  `bridge fdb flush … static|dynamic|permanent` sends matched
  state+mask pairs and behaves (covered by value checks at
  br_fdb.c:1273-1289 against `fdb_to_nud`); only the raw-netlink
  mismatched-mask cases in F3 are broken.
