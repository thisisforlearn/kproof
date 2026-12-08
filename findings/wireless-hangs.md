# Wireless regulatory hangs: `crda_timeout_work` and `reg_process_self_managed_hints`

Tree analysed: mainline `D:\bugs-in-linux\linux`, HEAD `36727e33dc6a` ("myri10ge: fix arm64 build error", 2026-12-07), shallow clone (no history).

## Status

| Bug | syzbot | First / last crash | State |
|---|---|---|---|
| `INFO: task hung in crda_timeout_work (8)` | extid `d41f74db64598e0b5016` | 2024-09-27 / still reproducing (dashboard: last crash hours ago) | OPEN, prio:high, C repro, 1400+ crashes. Cause bisect to `5f6bd380c7bd` "sched/rt: Remove default bandwidth control" is not credible. Fix bisect failed. |
| `INFO: task hung in reg_process_self_managed_hints` | extid `1f16507d9ec05f64210a` | 2023-08-21 / still reproducing | OPEN, prio:high, syz+C repro, 2500+ crashes. Cause bisect to `d15121be7485` Revert "softirq: Let ksoftirqd do its job" is not credible. |

Both bugs have a C repro and are still being hit on current kernels. No patch in the tree names either bug, and no fix for the underlying lock dependency is merged as of this HEAD.

## TL;DR

This is one failure mode, not two independent bugs: the regulatory core takes the **global regulatory lock** (RTNL historically, `cfg80211_mutex` since Oct 2026) and then acquires **per-wiphy mutexes** (`wiphy->mtx`) for every registered radio. If any radio's wiphy mutex is held by someone who never gets to finish, the regulatory worker holds the global lock forever. Every other regulatory/rtnetlink user then piles up behind it, and the hung-task detector reports whichever waiter it happens to catch:

- `reg_process_self_managed_hints` - the waiter on `wiphy->mtx` (holds RTNL in 2023, RTNL + `cfg80211_mutex` today).
- `crda_timeout_work` - an indirect waiter on the same global lock (RTNL in 2024, `cfg80211_mutex` today).
- `reg_check_chans_work`, `addrconf_dad_work`, `rtnetlink` users - collateral waiters seen in the same reports.

The final owner of the wiphy mutex is not recoverable from the syzbot console logs (they are truncated right after the waiter's stack), but the structural defect is clear and is exactly what the upstream patches discussed below target.

## 1. What the reports actually show

### Bug 1f16507d9ec05f64210a (original report, 2023-08-21, 6.5.0-rc6)

From https://lore.kernel.org/all/000000000000a249880603717c15@google.com/:

```
INFO: task syz-executor296:5042 blocked for more than 143 seconds.
task:syz-executor296 state:D stack:24336 pid:5042 ppid:5038 flags:0x00004002
Call Trace:
 __schedule
 schedule_preempt_disabled
 __mutex_lock
 wiphy_lock include/net/cfg80211.h:5776 [inline]
 reg_process_self_managed_hints+0x78/0x170 net/wireless/reg.c:3181
```

So the waiter is a userspace task inside `wiphy_lock()`, in the all-rdev loop of `reg_process_self_managed_hints()`. In 6.5 that function was reached from `wiphy_regulatory_register()` during `wiphy_register()`, which holds RTNL. It is waiting for one particular radio's `wiphy->mtx`.

### Bug d41f74db64598e0b5016 (original report, 2024-09-27, 6.11.0-syzkaller)

From https://lore.kernel.org/all/66f6e307.050a0220.38ace9.002c.GAE@google.com/:

```
INFO: task kworker/1:1:46 blocked for more than 144 seconds.
Workqueue: events_power_efficient crda_timeout_work
Call Trace:
 __schedule
 schedule_preempt_disabled
 __mutex_lock
 crda_timeout_work+0x15/0x50 net/wireless/reg.c:540
```

`reg.c:540` in 6.11 is `rtnl_lock()` (confirmed by `? rtnl_lock+0x9/0x20` in the stack of the same crash at
https://syzkaller.appspot.com/x/log.txt?x=111db784980000 and by the v3 19/19 patch context, which shows `rtnl_lock()` as the first statement of `crda_timeout_work`).

The same log shows this is not a lone waiter - RTNL was held for >143 s by someone else:

```
INFO: task kworker/u8:3:51 blocked ... Workqueue: ipv6_addrconf addrconf_dad_work
INFO: task syz-executor.4:5104 blocked ... __mutex_lock -> rtnl_lock -> rtnetlink_rcv_msg
INFO: task syz-executor.0:5105 blocked ...
```

A later instance of the same bug (https://syzkaller.appspot.com/x/log.txt?x=161a54c6580000) catches a worker on the same power-efficient workqueue:

```
INFO: task kworker/1:1:49 blocked for more than 146 seconds.
Workqueue: events_power_efficient reg_check_chans_work
```

`reg_check_chans_work` was the other regulatory worker that, before Sep 2026, held RTNL while walking all radios and taking their wiphy locks (see §5, patch 8/8). So the RTNL holder is regulatory work; the hung tasks are everyone queued behind it.

All these logs end immediately after the first stack frames. syzbot kills the VM at crash detection, so the stack of the *holder* of the wiphy mutex never made it to the console.

## 2. The code today (file:line)

HEAD has already absorbed the big regulatory locking rework, so RTNL is no longer used in most of `reg.c`; `cfg80211_mutex` took its place. Key paths:

Global-lock-first, then wiphy:

- `net/wireless/reg.c:527-534` `crda_timeout_work()`: `mutex_lock(&cfg80211_mutex)` (530) -> `restore_regulatory_settings()` -> unlock.
- `net/wireless/reg.c:3551-3656` `restore_regulatory_settings()`: takes each CUSTOM_REG radio's wiphy mutex at **3607** (`guard(wiphy)`), and in the cached branch calls `update_all_wiphy_regulatory()` at 3616; finally `schedule_work(&reg_work)` at 3655.
- `net/wireless/reg.c:2584-2599` `update_all_wiphy_regulatory()`: `lockdep_assert_held(&cfg80211_mutex)` (2588), then `guard(wiphy)(wiphy)` for **every** rdev (2593).
- `net/wireless/reg.c:3259-3272` `reg_process_self_managed_hints()`: `lockdep_assert_held(&cfg80211_mutex)` (3263), then `guard(wiphy)(&rdev->wiphy)` for **every** rdev (3266).
- `net/wireless/reg.c:3274-3281` `reg_todo()` (the `reg_work`): `guard(mutex)(&cfg80211_mutex)` (3276), then pending hints, beacon hints and self-managed hints.
- `net/wireless/reg.c:473-494` `reg_regdb_apply()` and `999-1044` `regdb_fw_cb()`: also `cfg80211_mutex` -> `set_regdom()`/`restore_regulatory_settings()` -> wiphy locks.
- `net/wireless/mlme.c:1146-1254` `cfg80211_dfs_channels_update_work()`: `mutex_lock(&cfg80211_mutex)` (1166) then `wiphy_lock(wiphy)` (1167), later `regulatory_propagate_dfs_state()` takes other radios' locks while still holding `cfg80211_mutex` (1242-1246).
- `net/wireless/sme.c:705-713` `disconnect_work()`: `cfg80211_mutex` -> `cfg80211_is_all_idle()` -> wiphy locks.

RTNL-first (RTNL is still held by `wiphy_register`/`wiphy_unregister`):

- `net/wireless/core.c:1219-1307` `wiphy_register()`: `rtnl_lock()` (1219) -> `mutex_lock(&cfg80211_mutex)` (1220) -> `wiphy_lock()` (1221) -> ... `wiphy_unlock()` (1261) -> `wiphy_regulatory_register(wiphy)` (**1264**, still under RTNL + cfg80211_mutex) -> ... `mutex_unlock(&cfg80211_mutex)` (1306), `rtnl_unlock()` (1307).
- `net/wireless/reg.c:4163-4192` `wiphy_regulatory_register()`: `lockdep_assert_held(&cfg80211_mutex)` (4167); `scoped_guard(wiphy, wiphy)` (4169) around `wiphy_update_regulatory()` and `wiphy_all_share_dfs_chan_state()`; **after** the guard it calls `reg_process_self_managed_hints()` (4191), which re-acquires every radio's wiphy mutex, including this one.
- `net/wireless/core.c:1377-1411` `wiphy_unregister()`: `rtnl_lock()` -> `cfg80211_mutex` -> `wiphy_lock()` -> `cfg80211_process_wiphy_works(rdev, NULL)` (1408) executes pending wiphy works inline while holding all three.
- `net/wireless/core.c:1795-1949` netdev notifier (called under RTNL): takes `wiphy->mtx` at 1821, 1832, 1838, 1848, 1869.
- `net/wireless/nl80211.c:20134-20137, 20182-20193` `nl80211_pre_doit()`: for `NEED_RTNL` ops, RTNL -> wiphy.
- `net/wireless/core.c:422-459` `cfg80211_shutdown_all_interfaces()`: `ASSERT_RTNL()` (427), `dev_close()` (436), then `guard(wiphy)` (441).

The wiphy-work engine:

- `net/wireless/core.c:586-613` `cfg80211_wiphy_work()`: worker holds `wiphy->mtx` for the whole execution of `wk->func()`.
- `net/wireless/core.c:1971-1985` `wiphy_work_queue()`: list insert under `wiphy_work_lock`, then `queue_work(system_dfl_wq, ...)`.
- `net/wireless/reg.c:2477-2501` `reg_leave_invalid_nan_wk()`: plain work, RTNL first (2486) then wiphy (2494) - deliberately, because stopping NAN needs RTNL.
- `net/wireless/reg.c:2503-2537` `reg_leave_invalid_chans_wk()` / `reg_check_chans_work()`: the per-wiphy work runs under `wiphy->mtx` and calls `cfg80211_leave_locked()`; the outer worker only queues wiphy work now.

Documented lock order: **RTNL -> cfg80211_mutex -> wiphy->mtx** (see `net/wireless/core.c:1219-1221`, `1377-1379`, and the v3 11/19 patch that introduced `cfg80211_mutex` "held inside RTNL").

## 3. Reconstructed hang

The mutex graph implied by the reports:

1. A radio's `wiphy->mtx` is held by task H and H does not finish.
2. Task W1 (`reg_process_self_managed_hints`, or in older kernels `reg_check_chans_work`) holds the global lock (RTNL then, RTNL+cfg80211_mutex now) and sleeps on `wiphy->mtx` in `guard(wiphy)` (reg.c:3266 today; reg.c:3181 in 6.5).
3. Task W2 (`crda_timeout_work`) wants the same global lock (reg.c:530 today; `rtnl_lock()` in 6.11) and sleeps behind W1.
4. Other tasks wanting RTNL (`addrconf_dad_work`, rtnetlink senders, `reg_check_chans_work`) queue behind W1 as well.
5. The hung-task detector fires on W1/W2 (and sometimes on the syz-executor itself), never on H unless H is also in an uninterruptible sleep long enough.

What H is doing is the missing piece. Two families are consistent with all evidence:

(a) **Lock inversion**: H holds `wiphy->mtx` and needs RTNL (or `cfg80211_mutex`). This is exactly what the Oct 2026 patch describes: "wiphy_work callbacks hold wiphy->mtx and can acquire RTNL in dependent work or driver paths, this creates an ABBA lock inversion between rtnl_mutex and wiphy->mtx". The hwsim/mac80211 stack is the only driver stack in the repro, so the offending driver path would be in mac80211 or hwsim (not inspected here because of the read scope).

(b) **Owner stuck in a non-lockdep-visible wait**: H holds `wiphy->mtx` and waits for a work/completion/timer that can never make progress (e.g., a worker on the same ordered workqueue). Lockdep cannot see completions or plain workqueue ordering, which would explain why PROVE_LOCKING=y but no "possible circular locking dependency" appears in any of these logs.

Both families share the same fatal property: the regulatory worker holds the global lock across a blocking `wiphy_lock()` on *foreign* radios. Note that `PROVE_LOCKING=y`, `DEBUG_MUTEXES=y` in both bug configs; the absence of a lockdep splat in every log we checked is evidence against a plain two-mutex inversion but not against (a) if the reverse order was never observed in the same boot.

## 4. Do the two bugs share a root cause?

Yes for the part that matters: both are waiters on the same global regulatory lock, and both can only stay hung while some wiphy mutex stays held. The 1f16 title is the direct wiphy waiter; the d41f title is the indirect global-lock waiter. The d41f bug also has `crda_timeout_work` itself taking wiphy locks in `restore_regulatory_settings()` (reg.c:3607/3616), so even after it gets the global lock it can join the same wait. The dashboard even cross-lists each bug as a "similar bug" of the other.

They are not literally the same stack, and syzbot's grouping is stack-driven, so they are filed separately.

## 5. Genuine deadlock or syzbot nonsense?

Genuine kernel defect, but syzbot-specific trigger:

- Not a "fake device" hang: the repro uses real mac80211_hwsim/mac80211 radios and real cfg80211 code; the blocked tasks are in real mutex waits.
- The trigger is artificial multi-radio churn: syzkaller's wifi setup creates hwsim radios, brings up IBSS interfaces and repeats, while arbitrary programs run. The C repros barely matter (`socketpair` + `SIOCBRADDIF`, or UFFD + USB + netfilter); the common denominator is the implicit `initialize_wifi_devices()` hwsim setup.
- The RCU-stall variants (e.g., 1f16's current report: `rcu_preempt detected expedited stalls ... { P5564 }`) are aggravated by the repro's bridge packet storm (logs are full of "bridge0: received packet ... own address" and tens of thousands of suppressed callbacks), so those are noisy manifestations of the same stuck task, not necessarily a separate RCU bug.
- The bisections are almost certainly artifacts (scheduler/softirq commits change timing, not the mutex graph).

So: real deadlock/stall in the regulatory locking design, reachable through an artificial but legitimate multi-wiphy configuration; not nonsense, but the exact final holder is obscured by syzbot's truncated logs.

## 6. Existing patches (lore)

Merged / already in this tree:

- `[PATCH wireless-next v3 19/19] wifi: cfg80211: regulatory: stop using RTNL` (Johannes Berg, 2026-10-06) - https://lore.kernel.org/all/20261006120655.df1d3d28cfa2.I637dbd328886b52bed511fb798172a2d57521263@changeid/ - replaced RTNL by `cfg80211_mutex` in regulatory code; also removed nested `wiphy_lock()` from ath12k/rtw89 reg notifiers (the notifier is now called under wiphy mutex).
- `[PATCH wireless 8/8] wifi: cfg80211: reduce RTNL holding in regulatory enforcement` (Johannes Berg, 2026-09-04) - https://lore.kernel.org/all/20260904165614.f65bd4d9fa35.I82dac71371d87f39e459fce931b0e5321e4f9767@changeid/ - removed RTNL from `reg_check_chans_work()` for non-NAN and split out `reg_leave_invalid_nan_wk()`. It explicitly says "can block the RTNL for a long time, which syzbot can hit and report hung tasks" and closes two other syzbot bugs. This is the architecture in the current tree.

Posted, **not** merged as of this HEAD:

- `[PATCH] wifi: cfg80211: defer self-managed regulatory processing to wiphy_work` (Omokefe Emmanuel Onanaroghene, 2026-10-09) - https://lore.kernel.org/all/20261009223123.10536-1-emmaonana18@gmail.com/ - directly targets the 1f16 stack: it claims an ABBA between `rtnl_mutex` and `wiphy->mtx` from `reg_process_self_managed_hints()` and defers processing to a per-wiphy `reg_self_managed_wk`.
- `[PATCH wireless-next v2 6/6] wifi: cfg80211: fix regdomain vs. wiphy registration` (Johannes Berg, 2026-11-05) - https://lore.kernel.org/all/20261105082451.ad7f9d872e6f.I68140f259882756698561ad3b94793b6ea57e5d8@changeid/ - says processing self-managed hints for *all* wiphys when one registers "never really made much sense"; applies the regdomain only to the wiphy being registered and warns on self-managed wiphys without a regdomain.
- `[PATCH wireless-next] wifi: cfg80211: keep the DFS state when a self-managed wiphy applies its domain again` (2026-12-01) - related self-managed handling, not a hang fix.

Syzbot-side: the only human follow-up on 1f16 is a Dec 2026 attempt to get a baseline test run (https://lore.kernel.org/all/6b0ed214.449a30c8.3a672f.00ea.GAE@google.com/); it says the C repro ran 25 minutes under KASAN+lockdep locally without hanging, and `#syz test` is currently disabled. No accepted fix exists.

## 7. Fix sketch (not applied)

Minimal, targeted at the reported stacks:

1. In `wiphy_regulatory_register()` (reg.c:4163), do not call `reg_process_self_managed_hints()` over all rdevs. The wiphy being registered is already locked in the `scoped_guard` at 4169; process only `rdev->requested_regd` for that wiphy, e.g. call `reg_process_self_managed_hint(wiphy)` there and `reg_check_channels()` only if something was applied. This is essentially the v2 6/6 patch.
2. Better (avoids taking any wiphy mutex synchronously while RTNL/global mutex is held): add `struct wiphy_work reg_self_managed_wk` per rdev, queue it from `reg_process_self_managed_hints()` after a cheap `reg_requests_lock` check of `rdev->requested_regd`, and cancel it in `wiphy_regulatory_deregister()`. This is the Oct 2026 wiphy_work patch.

Follow-up (needed to close the whole class, larger):

3. `reg_todo()` (3274) and `update_all_wiphy_regulatory()` (2584) still take foreign wiphy mutexes under `cfg80211_mutex`. Convert them to per-wiphy work or snapshot the regulatory state under the global lock, drop it, and apply per wiphy.
4. Do not hold RTNL across `wiphy_regulatory_register()` in `wiphy_register()` (core.c:1219-1307); RTNL is only needed for the device/list manipulation, not for applying a regdomain.
5. Keep the documented order RTNL -> cfg80211_mutex -> wiphy->mtx and add lockdep assertions (`lockdep_assert_held`/`lockdep_assert_not_held`) at every wiphy acquisition in the regulatory path so a future inversion is caught.

## 8. Confidence

- Both bugs are the same class (global regulatory lock held while waiting for a per-wiphy mutex), and the reported tasks are waiters, not owners: **high**. Direct stacks + `rtnl_lock` symbol in the crda stack + the same lock architecture after the 2026 rework.
- Failure is a genuine kernel locking/stall issue rather than a fake-device artifact: **high** (real hwsim/mac80211 devices, real mutex waits), though the trigger is syzbot's artificial multi-radio setup.
- Exact task holding the wiphy mutex and whether it waits on RTNL or on a work/completion: **low-medium**. The console logs end before the holder's stack; no lockdep splat appears in any collected log; driver internals (mac80211/hwsim) were out of the allowed read scope.
- Proposed minimal fixes (defer to per-wiphy work / process only the registering wiphy) remove the reported wait: **medium-high**. They do not by themselves prove the entire class is gone because `reg_todo`/`update_all_wiphy_regulatory` keep the same lock pattern.
