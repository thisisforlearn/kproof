# io_uring: WARNING in io_ring_exit_work (2) — investigation (2026-12-11)

**Verdict: DROP as a kproof fix target (investigation DONE).**
The bug is still open and actively crashing (below), so this is not a PASS/DROP because a
fix merged. It is a DROP because (a) there is no fast, deterministic reproducer — the
WARN by construction needs >5 minutes of held ring refs, (b) the warning site is a
deliberate "complaint timeout" that the in-code comment already predicts will fire for
legitimate userspace behaviour (SIGSTOPped task needing task_work), so a warn-downgrade
patch is acceptance-risky and could mask a genuine ref leak, and (c) distinguishing
"benign slow drain" from "leaked percpu_ref" needs new instrumentation that does not
exist at the warn site today. Details and the conditional fix sketch are below if the
maintainers want it pursued anyway.

All line numbers are against the local tree HEAD `36727e33dc6a` (2026-12-07), which is
shallow; `git blame` there is useless, so history claims below come only from fetched
syzbot/lore-mirror pages, marked as such.

## 1. Status FIRST (fetched 2026-12-11 from syzbot bug page)

Bug: https://syzkaller.appspot.com/bug?extid=557a278955ff3a4d3938
("WARNING in io_ring_exit_work (2)", extid 557a278955ff3a4d3938, subsystem io-uring,
label prio:high)

Fetched facts:

- **Status: still open.** `upstream: reported syz repro on 2024/02/22 09:35`.
  First crash 1027d ago, last crash 2h35m before fetch.
- **Crashes: 13565** at fetch (triage on 2026-12-09 said 13550, findings/fresh-syzbot.md:42).
- **Still crashing after the local Dec-07 tree**: the fetched crash table lists
  2026-12-08 crashes on commit `36727e33dc6a` itself (ci-upstream-kasan-gce), and
  2026-12-11 crashes on upstream `b3b75d4f18c4` (12:50, ci-upstream-kasan-gce-386),
  `17e6e84b2d0a` (03:58), and linux-next `0caf783ff13f` (11:15). No fix landed
  Dec 07–11 in anything fetched.
- **Discussions (10, fetched list): every thread is syzbot-generated** — the original
  report plus monthly io-uring reports (Apr 2024 … Aug 2026, last reply 2026/08/24).
  No PATCH thread, no maintainer reply shown. The Google Groups mirror of the lore
  thread (https://groups.google.com/d/msgid/syzkaller-bugs/0000000000008441e70611f52901@google.com,
  fetched) shows exactly two posts: syzbot's 2024-02-22 report ("Unfortunately, I don't
  have any reproducer for this issue yet", linux-next 6.8-rc4-next-20240214) and
  syzbot's 2026-08-24 "syzbot has found a reproducer" post. Zero human replies fetched.
- **AI jobs (4, fetched): no patching job with a result.**
  - `repro-c` ×2 (2026-08-05, 2026-08-09): both 💥 failed — no C reproducer produced.
  - `repro` (2026-03-08): ❓ inconclusive.
  - `assessment-security` (2026-05-17): "DenialOfService: ✅ Exploitable: ❌ …
    Unprivileged: ✅ UserNamespace: ✅" — i.e. AI rates it a local DoS only.
- **Bisects: none.** Cause-bisection attempts (2026-09-20, 2026-11-11) both ended in
  `error` with 0m duration. No fix bisect.
- **Syz repro found 2026-08-24** (commit 4352b8ae, upstream); fetched verbatim below
  in §4. Dashboard repro column is **syz only** — no C repro ever attached.

Lore fetch caveat (fetched vs inferred): direct fetches of
`lore.kernel.org/all/0000000000008441e70611f52901@google.com/T/`,
`git.kernel.org` io_uring.c log, and `patchwork.kernel.org/project/io-uring/list/?search=io_ring_exit_work`
all returned the kernel.org Anubis bot page via webfetch ("Making sure you're not a
bot!"), and websearch returned HTTP 402 (quota). So "no patch posted/merged" rests on:
(i) the syzbot page's own Discussions table (fetched, shows no PATCH), (ii) the
Google Groups mirror of the same lore msgid (fetched, bot posts only), and
(iii) crashes continuing on 2026-12-11 upstream/linux-next commits (fetched). That is
strong but not a direct lore search — main agent should re-verify on lore via browser
before final disposition, per task instructions.

Related older variant (fetched): "WARNING in io_ring_exit_work" (no suffix,
id=a9146cf5bac94adf014cb40935c07dde04a6552c) was auto-obsoleted 2023/07/28 after a
fix-bisect blaming commit d808459b ("io_uring: Adjust mapping wrt architecture
aliasing requirements", 2023-02-16) — an implausible/spurious bisect for a timing
warning, and in any case a different syzbot signature that stopped crashing in 2023.
It is **not** evidence of a fix for this (2) bug, which was first reported 2024-02-22.

## 2. Mechanism in current code (re-verified locally)

The warning is **not** a refcount WARN (no `WARN_ON` in any `io_rings_ref_put` — there
is no such helper in this tree; refs are `percpu_ref` on `ctx->refs`). It is the
5-minute complaint timeout in the exit-work drain loop. Fetched sample (Dec 2026
crashes, identical in the 2026-08-24 report modulo line number):

```
------------[ cut here ]------------
time_after(jiffies, timeout)
WARNING: io_uring/io_uring.c:2590 at io_ring_exit_work+0x164/0x690 io_uring/io_uring.c:2590, CPU#1: kworker/u8:2/1273
Tainted: [L]=SOFTLOCKUP
Workqueue: iou_exit io_ring_exit_work
RIP: 0010:io_ring_exit_work+0x164/0x690 io_uring/io_uring.c:2590
Call Trace:
 <TASK>
 process_one_work kernel/workqueue.c:3512 [inline]
 process_scheduled_works+0xc5d/0x1650 kernel/workqueue.c:3595
 worker_thread+0xa47/0xfb0 kernel/workqueue.c:3676
 ...
```

(Local HEAD io_uring/io_uring.c:2590 is the same statement; the Aug-2026 sample shows
it at :2356 in that kernel. Two distinct Dec-11 fetched reports — commits
17e6e84b2d0a and b3b75d4f18c4 — both hit :2590, `io_ring_exit_work+0x164`, first loop.)

The code (io_uring/io_uring.c:2578-2605, quoted):

```c
static __cold void io_ring_exit_work(struct work_struct *work)
{
	struct io_ring_ctx *ctx = container_of(work, struct io_ring_ctx, exit_work);
	unsigned long timeout = jiffies + IO_URING_EXIT_WAIT_MAX;
	unsigned long interval = HZ / 20;
	...
	do {
		io_ring_ctx_cancel(ctx);

		if (WARN_ON_ONCE(time_after(jiffies, timeout))) {
			/* there is little hope left, don't run it too often */
			interval = HZ * 60;
		}
		/*
		 * This is really an uninterruptible wait, as it has to be
		 * complete. But it's also run from a kworker, which doesn't
		 * take signals, so it's fine to make it interruptible. This
		 * avoids scenarios where we knowingly can wait much longer
		 * on completions, for example if someone does a SIGSTOP on
		 * a task that needs to finish task_work to make this loop
		 * complete. That's a synthetic situation that should not
		 * cause a stuck task backtrace, and hence a potential panic
		 * on stuck tasks if that is enabled.
		 */
	} while (!wait_for_completion_interruptible_timeout(&ctx->ref_comp, interval));
```

- `IO_URING_EXIT_WAIT_MAX` = `HZ * 60 * 5` (io_uring/io_uring.h:102, "Complaint timeout
  for io_uring cancelation exits, and for io-wq exit worker waiting"). So the WARN
  fires iff `percpu_ref_kill()` (io_uring/io_uring.c:2664 in
  `io_ring_ctx_wait_and_kill()`, called from `io_uring_release()`:2697-2704) does not
  drain to zero within 5 minutes. Drain completion is signalled by
  `io_ring_ctx_ref_free()` → `complete(&ctx->ref_comp)` (io_uring/io_uring.c:187-192).
- Each loop iteration re-runs `io_ring_ctx_cancel()` (io_uring/io_uring.c:2466-2499):
  cancel requests, park sqpoll / cancel io-wq work for the sqpoll task, free req caches.
  After the refs drain, a second loop drains `ctx->tctx_list` via task_work to each
  attached task (io_uring/io_uring.c:2613-2642) and has a **second, identical**
  `WARN_ON_ONCE(time_after(jiffies, timeout))` at line 2614 reusing the same deadline.
- Who holds `ctx->refs` that long? In-flight requests (`percpu_ref_get_many` at submit,
  io_uring/io_uring.c:1082; put at completion :2287), task_work/tctx refs (e.g.
  io_uring/tw.c:93 `percpu_ref_get` while running task_work, dropped in
  `ctx_flush_and_put`/`io_uring_drop_tctx_refs`), registered-ring/msg_ring references,
  sqpoll (`percpu_ref_is_dying` gates submission, io_uring/sqpoll.c:250-252, explicitly
  "relied upon by io_ring_exit_work()"). Any of: a stopped (SIGSTOP) submitter that must
  run task_work to drop its refs, an unkillable/long storage or network request, or a
  stuck io-wq worker, legitimately exceeds 5 minutes. The comment at :2599-2601 names
  the SIGSTOP case verbatim — i.e. the code authors already knew this wait can be
  arbitrarily long for synthetic-but-legal userspace behaviour, and made the *wait*
  interruptible to avoid hung-task panics, but left the `WARN_ON_ONCE` complaint in.
- syzbot configs (fetched one config, x=d07b2352498f5906): `CONFIG_IO_URING=y`,
  `CONFIG_HZ=100`, `CONFIG_PREEMPT=y`, cmdline includes `panic_on_warn=1` and
  `sysctl.kernel.hung_task_all_cpu_backtrace=1` — so under syzbot this WARN is fatal to
  the test VM, hence "crash" counting, even though on a normal kernel it is a one-time
  splat and the kworker keeps looping (interval relaxed to 60s) until refs drain.

Open mechanistic question (cannot be settled from fetched material): in the fuzzing
context, are the refs merely slow (stopped task / long IO — benign, warn is noise) or
leaked (a `percpu_ref_get` with no matching put — real bug, warn is the only symptom,
and the ctx + iou_exit kworker are pinned forever)? The minimized syz repro below does
not obviously encode either; it looks like fuzzing-harness context (executor stops /
kills procs slowly, VM lives long enough for jiffies to pass 5 min) rather than a
precise trigger. No fetched report dumps `nr_req_allocated`, tctx task states, or
percpu ref counts at warn time.

## 3. Fix design sketch (conditional, small — but needs evidence first)

If instrumentation shows refs are legitimately held (stopped task / long-running
unkillable IO), the small, precedent-backed change is to downgrade both complaint
WARNs to a non-WARN diagnostic, mirroring io-wq's already-landed treatment of the
identical timeout (io_uring/io-wq.c:1526-1535: after `IO_URING_EXIT_WAIT_MAX` it does
`DO_ONCE_LITE(io_wq_show_stuck_workers, wq)` — no WARN — with a comment citing a lore
hung-task complaint):

```c
/* io_uring/io_uring.c:2590 and :2614 — sketch only, not applied */
if (time_after(jiffies, timeout)) {
	pr_warn_once("io_uring: ring exit taking >5min, refs still held (ctx=%p flags=%x inflight=%u)\n",
		     ctx, ctx->flags, io_ring_ctx_inflight(ctx));
	interval = HZ * 60;
}
```

Rationale to put in the commit message: exit completeness is mandatory (cannot free
the ring early), userspace can legally delay it indefinitely (SIGSTOP an attached
task, per the existing comment; unkillable IO), so a WARN_ON_ONCE is a false-positive
generator — 13.5k syzbot crashes over 1027 days with no code defect identified.
Risk: maintainers may keep the WARN precisely to catch leaked refs; a bare downgrade
without a "refs drained eventually / holder identified" data point is likely to be
rejected or ignored. Hence DROP unless the instrumentation below is run first.

Instrumentation needed to make it fixable (exact):
1. At both warn sites, dump: `io_ring_ctx_inflight(ctx)`
   (`nr_req_allocated - nr_notifs`, io_uring/io_uring.c:2502-2507), `ctx->flags`,
   sqpoll state (`ctx->sq_data`), and for each node in `ctx->tctx_list` the task's
   `comm` + `state` (stopped? exiting? in io-wq?). One-line `pr_warn_once` suffices;
   optionally a debugfs/io-wq-style stuck-worker dump for the sqpoll/io-wq side.
2. Test kernel only: temporarily redefine `IO_URING_EXIT_WAIT_MAX` to e.g. `HZ * 5`
   (io_uring/io_uring.h:102) so the complaint fires in seconds; do not ship that.
3. Config: syzbot's fetched config is a good base (`CONFIG_IO_URING=y`, PREEMPT,
   KASAN=y, lockdep available). KASAN/lockdep are not expected to fire — the stack is
   a plain list of waiters — but keep them on to catch any leaked-ref UAF on force-free
   paths if that route is ever explored. `panic_on_warn=0` locally so the test can
   observe whether refs eventually drain after SIGCONT.
4. Discriminator: SIGCONT the stopped task (or let the long IO finish). If
   `ref_comp` completes shortly after → benign slow drain → downgrade patch above.
   If it never completes with no task in a runnable/blocked-on-IO state →
   real `percpu_ref` leak; then bisect holders by opcode/submit path instead.

## 4. CI feasibility

Fetched syz repro (syzkaller.appspot.com/text?tag=ReproSyz&x=139f3549580000, the
2026-08-24 minimized repro; header: `repeat:true, procs:1, sandbox:none,
tun/netdev/cgroups/binfmt_misc/usb/...:true`). Relevant tail:

```
r0 = io_uring_setup(0x1b7b, &(0x7f0000000040)={0x0, 0x400970, 0x1f280, 0xfffffffe, 0x399})
...
io_uring_enter(r0, 0x8ae, 0xfbb9, 0x35, 0x0, 0x0)
```

(preceded by noise: `prctl$PR_SET_MM_MAP`, `sendmsg$NFT_BATCH`, two `bpf` calls —
not obviously related). Assessment:

- **syz repro: not plain-C replayable.** It needs the syzkaller executor
  (syzlang `io_uring_setup`/`io_uring_enter` semantics, `close_fds`, repeat loop).
  Syzbot's own AI `repro-c` jobs failed twice (💥, Aug 2026) to turn it into C.
- **Hand-written C trigger: feasible in principle, slow and timing-based.**
  Shape per the in-code comment: process A creates a ring, submits an async op that
  completes via task_work (e.g. async recv/read), gets SIGSTOPped before running
  task_work; process/thread B holding a dup of the ring fd closes it → queues
  `io_ring_exit_work`; wait >5 min (`IO_URING_EXIT_WAIT_MAX`) → WARN_ON_ONCE at
  io_uring.c:2590 fires once; SIGCONT A → drain completes → ring freed via RCU work
  (io_uring/io_uring.c:2654-2655). Needs only `CONFIG_IO_URING=y`, no hardware.
  But each CI run costs >5 minutes (or a test-only shortened timeout, which then
  doesn't test the shipped constants), and correctness depends on the stopped task
  actually retaining a `ctx->refs` reference — plausible per tw.c/tctx.c, unverified
  without running it (out of scope here: read-only investigation).
- Verdict: **CI-NO (practical)** — a >5-minute, timing-dependent WARN-once test whose
  pass/fail criterion ("did it splat") is exactly the behaviour under dispute makes a
  poor kproof regression test, especially combined with the acceptance risk in §3.

## 5. Bottom line

- Open upstream, 13565 crashes, last seen hours before 2026-12-11, crashing on
  2026-12-11 commits and on the local HEAD commit. No patch found in fetched syzbot
  Discussions or the lore-thread mirror; direct lore/patchwork fetch was Anubis-blocked
  (main agent: browser re-verify before closing).
- Mechanism is fully understood at the warn-site level: 5-minute complaint timeout
  (`WARN_ON_ONCE(time_after(jiffies, timeout))`, io_uring/io_uring.c:2590, twin at
  :2614) on draining `ctx->refs` in ring exit; code comment at :2599-2601 already
  documents a legitimate >5min case (SIGSTOP). Whether syzbot's holders are benign or
  leaked refs is unknown — no report dumps holder state.
- **DROP** for kproof: no fast deterministic repro (syz-only, AI C-repro failed),
  fix is a judgement-call warn downgrade needing instrumentation + maintainer buy-in,
  and 1027 days of prio:high openness with only bot mail suggests io-uring maintainers
  are not treating this signature as actionable. Revisit only with the §3
  instrumentation data showing refs drain after SIGCONT (then the smaller patch is
  the §3 sketch, io-wq precedent io_uring/io-wq.c:1516-1535).

Sources fetched 2026-12-11: syzbot bug page extid=557a278955ff3a4d3938 (status, count,
discussions, AI jobs, crash table, sample stack); syzbot crash reports
x=1400abd5580000 and x=14cb7aff980000 (:2590 stacks); syz repro x=139f3549580000;
kernel config x=d07b2352498f5906 (partial, first ~1900 lines); Google Groups mirror of
lore msgid 0000000000008441e70611f52901@google.com; syzbot variant bug
id=a9146cf5bac94adf014cb40935c07dde04a6552c (2023 auto-obsoleted). Lore/patchwork/
git.kernel.org direct fetches returned Anubis bot pages; websearch returned HTTP 402.
Local code read: io_uring/{io_uring.c,io_uring.h,io-wq.c,sqpoll.c,tctx.c,tw.c} at
36727e33dc6a. Nothing was built, run, or modified.
