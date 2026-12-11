# net/sched (tc) broad hunt — 2026-12-11

Tree: `D:\bugs-in-linux\linux` @ `36727e33d` (2026-12-07, shallow snapshot).
Scope read in full (relevant functions): `linux/net/sched/{act_gate,act_police,
sch_cbs,sch_etf,sch_taprio,sch_netem,sch_hfsc,sch_tbf,sch_htb,sch_fq,sch_cake,
sch_dualpi2,sch_ets,sch_sfb,sch_drr,sch_qfq,sch_mqprio*,cls_u32,cls_flow,
cls_cgroup,act_pedit,act_mpls,act_vlan,act_tunnel_key,act_sample,sch_api,
sch_generic}.c`, `include/net/sch_generic.h`, `include/uapi/linux/pkt_sched.h`,
`net/sched/Kconfig`.

Threat model (honest): all triggers need CAP_NET_ADMIN/root in the guest
(standard for tc netlink; same model as most syzbot tc reports). Value is
preventing a privileged-but-delegated/containerized configurer (CI, TSN
provisioning tools, syzkaller-in-guest) from wedging a CPU/softirq.

## Duplicate check (attempted first, per candidate)

- Local tree (2026-12-07) already contains the *sibling* hardenings and none
  of the fixes below: gate entry-list cap `GATE_ENTRIES_MAX`
  (`act_gate.c:26,287`), taprio `cycle_time` signed range 0..INT_MAX
  (`sch_taprio.c:1028-1042`), qfq weight range min 1 (`sch_qfq.c:227`),
  htb `rate2quantum<1` clamp (`sch_htb.c:1118`), dualpi2 `coupling` policy
  min 1 (`sch_dualpi2.c:781`). Absence in-tree is the primary evidence these
  four are not yet fixed upstream as of the snapshot.
- External: lore.kernel.org and patchwork.kernel.org returned bot-check
  (Anubis PoW) pages to `webfetch`; `websearch` returned HTTP 402; the syzbot
  dashboard body exceeded the fetch size cap. **Re-run lore/patchwork/syzbot
  searches by hand before submitting any of these** — the queries used were:
  `act_gate cycle_time`, `sch_cbs idleslope`, `sch_taprio cycle_time_extension`,
  `sch_netem packet_overhead`, plus 2026 `net sched` + each kind name.

## Guest harness (shared sketch; busybox guest has no `tc`)

Static C netlink helper (`tc-hunt` binary in initramfs), syscalls only:

1. `socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE)`, `bind`, then
   `sendmsg`/`recvmsg` with `NLMSG_ERROR` ack parsing (log `extack` string —
   post-fix expectation is `-EINVAL` with the new message).
2. Link setup without busybox `ip`: `RTM_NEWLINK` with
   `IFLA_IFNAME=veth0`, `IFLA_LINKINFO{ IFLA_INFO_KIND="veth",
   IFLA_INFO_DATA{VETH_INFO_PEER_NAME=veth1} }`, then `RTM_SETLINK` flags
   `IFF_UP` on both; poll `RTM_GETLINK` until `IFF_RUNNING`.
   (Fallback: busybox `ip link add … type veth` if present in guest.)
3. Qdisc/action/filter creation: `RTM_NEWQDISC` (`tcmsg` parent/handle,
   `TCA_KIND`, `TCA_OPTIONS` nest) / `RTM_NEWACTION`
   (`TCA_ACT_TAB` → `TCA_ACT_KIND` + `TCA_ACT_OPTIONS`) /
   `RTM_NEWTFILTER` on a `clsact` ingress qdisc for bound-action variants.
4. Traffic: plain `socket(AF_INET,SOCK_DGRAM)` bound to veth0, `sendto()`
   loop to the peer address (60–1500 B datagrams), optionally a second
   thread hammering `RTM_CHANGEQDISC`/`RTM_DELQDISC`+recreate.
5. Watchdog: helper heartbeat to serial console every 2 s; CI greps serial
   log for `soft lockup` / `rcu: INFO: rcu_sched self-detected stall` /
   missing heartbeats.

Config: `CONFIG_NET_SCH_CBS, CONFIG_NET_SCH_NETEM, CONFIG_NET_SCH_TAPRIO,
CONFIG_NET_ACT_GATE, CONFIG_VETH` (+ `NET_SCH_HTB/TBF` for regression).

---

## Candidate 1 — `act_gate`: unrestricted u64 cycle/basetime wraps to negative ktime → hrtimer spin

**Evidence**
- Policy accepts any u64: `net/sched/act_gate.c:176-186`
  (`TCA_GATE_CYCLE_TIME`/`_EXT`/`BASE_TIME` = `{ .type = NLA_U64 }`, no range),
  while sibling taprio caps cycle_time to 0..INT_MAX (`sch_taprio.c:1028-1042`).
- Values stored verbatim into `ktime_t` (s64) fields: `act_gate.c:484-494`
  (`nla_get_u64`), `:519-520`.
- Start-time math: `gate_get_start_time()` `act_gate.c:44-63` —
  `div64_u64(ktime_sub_ns(now, base), cycle)` (`:61`) and
  `ktime_add_ns(base, (n + 1) * cycle)` (`:62`, signed multiply overflow).
  `ns_to_ktime(param->tcfg_basetime)` at `:51` casts u64→s64.
- Timer re-arm with the same computation: `act_gate.c:108-126`
  (`gate_timer_func`, recompute `:116-117`, `hrtimer_set_expires` `:122`,
  `return HRTIMER_RESTART` `:126`); initial arm at `:528-541`.

**Trigger (deterministic, no traffic needed):** standalone gate action via
`RTM_NEWACTION`: one entry `{GATE flag, INTERVAL=1_000_000}`,
`TCA_GATE_BASE_TIME=0`, `TCA_GATE_CYCLE_TIME=1ULL<<63`. As ktime_t the cycle
is `INT64_MIN`; `n=0`, start = `INT64_MIN` (far past). `hrtimer_start(ABS)`
with a past expiry fires immediately; the callback recomputes the same past
`close_time` and returns `HRTIMER_RESTART` — loop in timer/softirq context.

**Expected signature (confirm in guest):** creation ack == 0 pre-fix, then
`NMI watchdog: BUG: soft lockup - CPU#x stuck for 23s` /
`rcu_sched self-detected stall`, stack in `gate_timer_func`/`__hrtimer_run_queues`;
serial heartbeat stops. Post-fix: creation fails `-EINVAL`.

**Fix sketch:** cap the three time attrs to `INT64_MAX` (legit CLOCK_REALTIME/
TAI ns-since-epoch values are ≪ 9.2e18 until year 2262), e.g.
`NLA_POLICY_FULL_RANGE(NLA_U64, &gate_time_range)` with
`.max = INT64_MAX`; plus defensive saturating in `gate_get_start_time()` /
`gate_timer_func()` (`cycle <= 0` → `KTIME_MAX`) for the computed-from-intervals
path. Dump path already emits u64_64bit, unchanged.

**Benefit:** robustness (hang prevention). **Mergeability: 4/5** — small,
precedent (taprio range), no ABI break for sane values (values ≥2^63 are
currently misinterpreted as negative cycles).

## Candidate 2 — `sch_cbs`: no slope/credit validation; three distinct overflows incl. watchdog `now+S64_MAX`

**Evidence**
- `cbs_change()` `net/sched/sch_cbs.c:375-413` stores all four i32 slopes/
  credits unchecked (no `idleslope>0`, `sendslope<0`, `hicredit>=locredit`
  checks; iproute2 validates some of this in userspace only).
- Signed-overflow multiply on store: `:408-409`
  `qopt->idleslope * BYTES_PER_KBIT` (s32×int before widening to the s64 field;
  wraps for |slope| ≳ 1.7e7 kbit/s).
- `cbs_set_port_rate()` `:338`: `speed * 1000 * BYTES_PER_KBIT` in `int` —
  overflows s32 for link speeds ≳17 Gbit/s (25G/40G/100G NICs are the CBS
  target hardware), producing a negative `port_rate` used at `:216-226`.
- Dequeue math: `timediff_to_credits()` `:140-143` (`timediff * slope` s64
  overflow), `delay_from_credits()` `:145-151` returns `S64_MAX` when
  `slope==0`, then `:199-200` `qdisc_watchdog_schedule_ns(…, now + delay)` —
  signed overflow to a past time → immediate re-fire loop (same class as #1).

**Trigger:** `cbs` root qdisc on veth0 txq (offload=0),
`hicredit=0, locredit=-10000, idleslope=0, sendslope=-1000000` (kbit/s;
magnitude chosen so `credits_from_len` is nonzero at both the 10 Mbit/s
default and a 10 Gbit/s veth port_rate).
Packet 1 dequeues and drives credits negative (`credits_from_len`, `:216-220`);
packet 2 (sender loop covers any veth port_rate) hits the `credits<0` branch
at `:190-205`: credits never recover (idleslope 0), `delay=S64_MAX`,
watchdog scheduled at wrapped-past `now+S64_MAX`.

**Expected signature:** soft-lockup/RCU stall with CPU in
`cbs_dequeue_soft`/`qdisc_watchdog`/`__dev_queue_xmit` retry, or at minimum a
pegged CPU + frozen serial heartbeat. Post-fix: qdisc creation `-EINVAL`.

**Fix sketch:** in `cbs_change()` reject `idleslope <= 0 || sendslope >= 0 ||
hicredit < locredit` (and cast slopes to s64 before `*BYTES_PER_KBIT`);
compute port_rate as `(s64)speed * 1000 * BYTES_PER_KBIT`; in
`cbs_dequeue_soft()` saturate `now+delay` (check_add_overflow → `KTIME_MAX`)
and use `div64_s64` on a saturated `timediff*slope`.
**Benefit:** robustness. **Mergeability: 3/5** — overflow fixes are
uncontroversial; slope-relation validation may draw maintainer debate
(keep it minimal: idleslope≤0 / sendslope≥0 are indefensible per 802.1Q-2014
definitions documented at `sch_cbs.c:20-50`).

## Candidate 3 — `sch_netem`: signed `packet_overhead`/`cell_overhead` underflow + `len*NSEC_PER_SEC` wrap in `packet_time_ns()`

**Evidence**
- `get_rate()` `net/sched/sch_netem.c:936-948` copies
  `packet_overhead` (s32), `cell_size`, `cell_overhead` (s32) with zero
  validation; policy `net/sched/sch_netem.c:1008-1020` only bounds lengths.
- `packet_time_ns()` `:367-379`: `len += q->packet_overhead` on a u64 (`:369`)
  — a sufficiently negative overhead wraps len to ~2^64; the cell branch
  (`:371-376`) then truncates/wraps through `reciprocal_divide` and u32
  `cells * (cell_size + cell_overhead)`; finally
  `div64_u64(len * NSEC_PER_SEC, q->rate)` (`:379`) multiplies before dividing
  with no overflow check. Result feeds per-packet `time_to_send` in the tfifo
  (`:588+`), so tx-times become arbitrary (instant release or wedged queue)
  rather than the configured rate.

**Trigger:** netem root on veth0, `TCA_NETEM_RATE{rate=1_000_000,
packet_overhead=-100000, cell_size=100, cell_overhead=0}` +
`RATE64=1_000_000_000`; send one 60 B UDP datagram. Measure peer-side
inter-arrival (helper `recvmsg` timestamps): sane expectation is ≥ packet
serialization time at 1 Gbit/s; pre-fix the computed tx-time is a wrapped
value (near-instant or stuck in tfifo).

**Expected signature:** no crash claimed — deterministic wrong tx-time /
watchdog mis-scheduling. Post-fix: `-EINVAL` at qdisc creation (or clamped
len ≥ 0 with sane time).

**Fix sketch:** validate in `netem_change()` (get_rate is void): require
`cell_size + cell_overhead > 0` when `cell_size != 0`; in `packet_time_ns()`
do signed math — `s64 adj = (s64)len + packet_overhead; len = adj > 0 ? adj : 0;`
— and `check_mul_overflow(len, NSEC_PER_SEC, &tmp)` saturating to `U64_MAX`.
**Benefit:** robustness. **Mergeability: 3/5** — negative overhead is a
documented-ish knob (header compensation), so clamp-don't-reject is the
safer shape; reviewers may prefer reject-only for cell fields.

## Candidate 4 — `sch_taprio`: `cycle_time_extension` is the only time attr without the 0..INT_MAX range its siblings got

**Evidence**
- `net/sched/sch_taprio.c:1028-1031` defines `taprio_cycle_time_range`
  (0..INT_MAX) applied to `CYCLE_TIME` at `:1041-1042`, but
  `CYCLE_TIME_EXTENSION` at `:1043` is plain `{ .type = NLA_S64 }` and
  `BASE_TIME` at `:1038` likewise. Copied unchecked at `:1162-1166`.
- Uses do `ktime_add`/`ktime_add_ns` with the extension:
  `get_interval_end_time()` `:252` and `should_change_schedules()` `:919`.
  `INT64_MAX` extension wraps the sum negative (admin schedule never taken
  as “within extension”); negative extension makes the `:256-258` window
  condition dead. No crash — silent schedule-switch misbehavior.

**Trigger:** taprio root on veth0 with valid mqprio priomap + clockid
(mandatory, `:1709`), one entry, `cycle_time=1000000`,
`cycle_time_extension=INT64_MAX` (or `-1`). Pre-fix creation succeeds;
post-fix `-EINVAL`.

**Expected signature:** acceptance of out-of-range value (primary repro);
secondary: second (admin) schedule with base_time inside the extension
window is not adopted at the expected cycle boundary (observe via
`RTM_GETQDISC` dump / packet gate timing).

**Fix sketch:** one line — apply the existing range:
`[TCA_TAPRIO_ATTR_SCHED_CYCLE_TIME_EXTENSION] =
NLA_POLICY_FULL_RANGE_SIGNED(NLA_S64, &taprio_cycle_time_range);`
(extension > INT_MAX ns ≈ 2.1 s has no sane use; cycle_time itself is
already capped there, so gate durations can't exceed it either).
**Benefit:** robustness. **Mergeability: 3/5** — trivially small; impact is
functional-only, so frame explicitly as consistency/overflow hardening.

---

## Investigated and rejected (already guarded — do not re-report)

- `sch_qfq` weight=0 div-by-zero: policy range min 1 (`sch_qfq.c:227`),
  `wsum` divisions guarded (`:314,341-342`).
- `sch_htb` `rate2quantum` divisor: clamped ≥1 at init (`sch_htb.c:1118-1119`);
  `buffer/cbuffer` products fit s64 (u32 ticks).
- `sch_tbf`/`act_police` rate64×burst products: `psched_ratecfg_precompute`
  reciprocal scheme bounds intermediates (`sch_generic.c:1587-1604`,
  `sch_tbf.c:397-427` caps at `~0U`); police burst wrap only truncates the
  policer's own burst (functional, no memory unsafety).
- `sch_ets` offload `q_sum` division (`sch_ets.c:139`): division only when a
  quantum is nonzero, which implies `q_sum>0`; priomap/quanta lists bounded
  (`:522-565`).
- `sch_dualpi2` `MAX_PROB/coupling_factor` (`:709`): policy min 1 (`:781`).
- `act_pedit` nkeys: u8 in UAPI and in `tcf_pedit_keys_ex_parse(…, u8 n, …)`
  (`act_pedit.c:45-46`) — matched widths, no truncation.
- `sch_sfb` change/enqueue: all fields written under `sch_tree_lock`
  (`sch_sfb.c:534-559`), parent qdisc is tree-locked (no `TCQ_F_NOLOCK`
  qdisc kinds besides ingress/clsact in-tree: `sch_generic.c:1015`,
  `sch_ingress.c:164,340`).
- `sch_api` graft/replace (`sch_api.c:1162-1237`): RTNL + `dev_deactivate`
  around `dev_graft_qdisc`; ingress path destroys old before grafting new
  (`:1220-1227`). No race found by reading.
- `cls_flow` divisor (`cls_flow.c:337-338` guarded), `sch_fq` buckets_log
  range (`sch_fq.c:1132`), `sch_fq_codel` flows ≤65536 (`sch_fq_codel.c:422`).
- `act_gate`/`sch_taprio` entry-list counts: capped at 1024
  (`act_gate.c:287`, `sch_taprio.c:1120`).
- `sch_hfsc` service-curve conversions use 64-bit intermediates
  (`sch_hfsc.c:429-487`); `rtsc_min` divisor `dsm>0` in the concave branch
  (`:608-610`). Residual wrap is scheduling-math only — not proposed.
- `act_vlan`/`act_mpls`/`act_tunnel_key`/`cls_flower` enc-opts:
  exact-length/range policies and `new_len` caps present
  (`act_mpls.c:130-156`, `cls_flower.c:1292-1312`, `act_tunnel_key.c:106-131`).
